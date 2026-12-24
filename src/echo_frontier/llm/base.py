import json
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import partial
from typing import Any, Generic, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from ..errors import ModelError, ModelOutputError, ModelUnavailableError, RateLimitError

T = TypeVar("T", bound=BaseModel)
Sleep = Callable[[float], None]


@dataclass(frozen=True)
class Completion(Generic[T]):
    value: T
    # The model that really answered. An alias such as "opus" can hide which one it was.
    model: str
    # The list that each malformed item was left out of, such as ("candidates", "candidates").
    dropped: tuple[str, ...] = ()


class LLMProvider(Protocol):
    def complete(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        """Return an answer that matches `schema`, or raise a ModelError."""
        ...


def with_retries(
    call: Callable[[], Completion[T]], retries: int, sleep: Sleep, first_attempt: int = 0
) -> Completion[T]:
    """Try again after a problem that can pass. If no answer is fully valid, use the best part."""
    best: Completion[T] | None = None
    for attempt in range(first_attempt, retries + 1):
        try:
            return call()
        except ModelError as error:
            usable = getattr(error, "usable", None)
            if usable and (best is None or len(usable.dropped) < len(best.dropped)):
                best = usable
            can_pass = isinstance(error, (ModelUnavailableError, ModelOutputError))
            if attempt == retries or not can_pass:
                if best:
                    return best
                if isinstance(error, RateLimitError):
                    error.resume = partial(with_retries, call, retries, sleep, attempt)
                raise
            sleep(2**attempt)
    raise AssertionError("unreachable")


def parse_answer(text: str, schema: type[T], model: str) -> Completion[T]:
    """Validate the answer. A wrong shape is an error, never something to patch up."""
    data = _read_json(text, schema)
    try:
        return Completion(schema.model_validate_json(json.dumps(data)), model)
    except ValidationError as error:
        raise ModelOutputError(
            f"The model's answer does not match the required format ({error.error_count()} problems).",
            usable=_without_malformed_items(data, error, schema, model),
        ) from error


def _read_json(text: str, schema: type[BaseModel]) -> Any:
    """Some models write a sentence or a code fence around the JSON."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        required = set(schema.model_json_schema().get("required", ()))
        found = [value for value in _objects(text) if required <= value.keys()]
    if len(found) != 1:  # with two, choosing one would be a guess
        raise ModelOutputError("The model's answer does not contain one clear JSON object.")
    return found[0]


def _objects(text: str) -> Iterator[dict[str, Any]]:
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start >= 0:
        try:
            value, end = decoder.raw_decode(text, start)
            yield value
        except (ValueError, RecursionError):
            end = start + 1
        start = text.find("{", end)


def _without_malformed_items(
    data: Any, error: ValidationError, schema: type[T], model: str
) -> Completion[T] | None:
    """Leave out each list item, such as a claim, that has a problem. Nothing is corrected.

    Returns nothing if a problem is outside such an item.
    """
    malformed: dict[str, set[int]] = {}
    for problem in error.errors():
        match problem["loc"]:
            case (str(name), int(index), _, *_):
                malformed.setdefault(name, set()).add(index)
            case _:
                return None
    kept = {
        name: [item for index, item in enumerate(data[name]) if index not in indexes]
        for name, indexes in malformed.items()
    }
    return Completion(
        schema.model_validate_json(json.dumps(data | kept)),
        model,
        dropped=tuple(name for name, indexes in malformed.items() for _ in indexes),
    )


real_sleep: Sleep = time.sleep
