import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from ..errors import ModelOutputError, ModelUnavailableError

T = TypeVar("T", bound=BaseModel)
Sleep = Callable[[float], None]

_LONGEST_WAIT = 60  # seconds, whatever the server asks for


@dataclass(frozen=True)
class Completion(Generic[T]):
    value: T
    # The model that really answered. An alias such as "opus" can hide which one it was.
    model: str


class LLMProvider(Protocol):
    def complete(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        """Return an answer that matches `schema`, or raise a ModelError."""
        ...


def with_retries(call: Callable[[], Completion[T]], retries: int, sleep: Sleep) -> Completion[T]:
    for attempt in range(retries + 1):
        try:
            return call()
        except (ModelUnavailableError, ModelOutputError) as error:
            if attempt == retries:
                raise
            sleep(max(2**attempt, min(getattr(error, "wait", 0), _LONGEST_WAIT)))
    raise AssertionError("unreachable")


def parse_answer(text: str, schema: type[T]) -> T:
    """Validate the answer. A wrong shape is an error, never something to patch up."""
    body = text.strip()
    if body.startswith("```") and body.endswith("```"):
        body = body.partition("\n")[2].removesuffix("```")
    try:
        return schema.model_validate_json(body)
    except ValidationError as error:
        raise ModelOutputError(
            f"The model's answer does not match the required format ({error.error_count()} problems)."
        ) from error


real_sleep: Sleep = time.sleep
