from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from threading import Event, Lock
from time import monotonic

from ..errors import ModelAccessError, ModelError, RateLimitError
from .base import Completion, T

Tell = Callable[[str], None]

# All in seconds. Most rate limits are counted per minute.
_FIRST_WAIT = 15
_LONGEST_WAIT = 60  # unless the server asks for more
_PATIENCE = 600  # without a single answer


def ask_all(
    requests: Sequence[Callable[[], Completion[T]]],
    concurrency: int,
    tell: Tell = lambda _: None,
) -> list[Completion[T] | str]:
    """Send every request and keep their order. A failed one becomes its error message.

    A rate limit pauses all of them, and from then on they are sent one at a time.
    After a problem that no request can survive, or after Ctrl-C, nothing more is sent.
    """
    pace = _Pace(tell)
    lock = Lock()
    done = 0

    def ask(request: Callable[[], Completion[T]]) -> Completion[T] | str:
        nonlocal done
        answer = _ask(request, pace)
        if answer is None:
            return "not sent, because an earlier request showed that no request can work"
        with lock:
            done += 1
            tell(f"{done} of {len(requests)} requests done")
        return answer

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        try:
            return list(pool.map(ask, requests))
        except BaseException:
            pace.stop.set()
            raise


def _ask(request: Callable[[], Completion[T]], pace: "_Pace") -> Completion[T] | str | None:
    """Return the answer, an error message, or None if the request was not sent."""
    while True:
        with pace.turn if pace.is_limited else nullcontext():
            if not pace.wait():
                return None
            sent_at = monotonic()
            try:
                answer: Completion[T] | str = request()
            except RateLimitError as error:
                if pace.slow_down(sent_at, error.wait):
                    request = error.resume or request
                    continue
                return f"{error} Try again later, or scan less with --max-chunks."
            except ModelError as error:
                if isinstance(error, ModelAccessError):
                    pace.stop.set()
                answer = str(error)
            pace.answered()
            return answer


class _Pace:
    """What parallel requests share, so that one rate limit slows all of them down."""

    def __init__(self, tell: Tell) -> None:
        self.stop = Event()
        self.turn = Lock()
        self.is_limited = False
        self._tell = tell
        self._lock = Lock()
        self._limited_at = 0.0
        self._resume_at = 0.0
        self._waits = 0  # since the last answer
        self._waiting_since: float | None = None

    def wait(self) -> bool:
        """Sit out the current pause. Returns False if nothing more should be sent."""
        return not self.stop.wait(max(0, self._resume_at - monotonic()))

    def answered(self) -> None:
        with self._lock:
            self._waits = 0
            self._waiting_since = None

    def slow_down(self, sent_at: float, asked: float | None) -> bool:
        """Start a pause. Returns False, and stops everything, if it would take too long."""
        with self._lock:
            now = monotonic()
            is_known = self.is_limited and sent_at < self._limited_at  # sent before the pause
            wait = asked or min(_FIRST_WAIT * 2**self._waits, _LONGEST_WAIT)
            if is_known and asked is None:
                return True
            if self._waiting_since is None:
                self._waiting_since = now
            if now + wait - self._waiting_since > _PATIENCE:
                self.stop.set()
                return False
            self._resume_at = max(self._resume_at, now + wait)
            if not is_known:
                self.is_limited = True
                self._limited_at = now
                self._waits += 1
                self._tell(f"the model API is limiting requests, so waiting {wait:.0f} seconds")
            return True
