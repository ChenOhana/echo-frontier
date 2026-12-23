from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock

from ..errors import ModelAccessError, ModelError
from .base import Completion, T

# Called after every answer with the number of requests done and the total.
OnAnswer = Callable[[int, int], None]


def ask_all(
    requests: Sequence[Callable[[], Completion[T]]],
    concurrency: int,
    on_answer: OnAnswer | None = None,
) -> list[Completion[T] | str]:
    """Send every request and keep their order. A failed one becomes its error message.

    After a problem that no request can survive, or after Ctrl-C, nothing more is sent.
    """
    stop = Event()
    lock = Lock()
    done = 0

    def ask(request: Callable[[], Completion[T]]) -> Completion[T] | str:
        nonlocal done
        if stop.is_set():
            return "not sent, because an earlier request showed that no request can work"
        try:
            answer: Completion[T] | str = request()
        except ModelError as error:
            if isinstance(error, ModelAccessError):
                stop.set()
            answer = str(error)
        with lock:
            done += 1
            if on_answer:
                on_answer(done, len(requests))
        return answer

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        try:
            return list(pool.map(ask, requests))
        except BaseException:
            stop.set()
            raise
