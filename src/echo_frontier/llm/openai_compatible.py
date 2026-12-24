import json
from dataclasses import dataclass
from typing import Any, Generic

import httpx
from pydantic import SecretStr

from ..errors import ModelAccessError, ModelError, ModelOutputError, ModelUnavailableError, RateLimitError
from .base import Completion, Sleep, T, parse_answer, real_sleep, with_retries

_FORMATS = ("json_schema", "json_object", "none")


@dataclass
class _Question(Generic[T]):
    system: str
    user: str
    schema: type[T]
    format: int = 0  # formats before this one were refused. Remembered during a pause


class OpenAICompatibleProvider:
    """Any server with an OpenAI-style /chat/completions endpoint, paid for with an API key."""

    def __init__(
        self,
        model: str,
        api_key: SecretStr,
        base_url: str,
        timeout: float,
        retries: int,
        transport: httpx.BaseTransport | None = None,
        sleep: Sleep = real_sleep,
    ) -> None:
        self._model = model
        self._url = f"{base_url}/chat/completions"
        self._retries = retries
        self._sleep = sleep
        self._client = httpx.Client(
            transport=transport,
            timeout=timeout,
            headers={"Authorization": f"Bearer {api_key.get_secret_value()}"},
        )
        # Not every compatible server supports every mode. The first that works is kept.
        self._format = 0

    def complete(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        question = _Question(system, user, schema)
        return with_retries(lambda: self._ask(question), self._retries, self._sleep)

    def _ask(self, question: _Question[T]) -> Completion[T]:
        json_schema = question.schema.model_json_schema()
        # Always in the prompt as well, for servers that ignore response_format.
        system = f"{question.system}\n\nAnswer only with JSON that matches this schema:\n{json.dumps(json_schema)}"
        while True:
            question.format = max(self._format, question.format)
            body: dict[str, Any] = {
                "model": self._model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": question.user},
                ],
            }
            if _FORMATS[question.format] == "json_schema":
                body["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {"name": question.schema.__name__, "schema": json_schema},
                }
            elif _FORMATS[question.format] == "json_object":
                body["response_format"] = {"type": "json_object"}

            response = self._post(body)
            if response.status_code not in (400, 422) or question.format == len(_FORMATS) - 1:
                break
            question.format += 1
        if response.status_code != 200:
            raise _problem(response)
        # Only now is it clear that the format was the problem, and not this request.
        # Never go back: a parallel request can have learned more in the meantime.
        self._format = max(self._format, question.format)
        return self._read(response, question.schema)

    def _post(self, body: dict[str, Any]) -> httpx.Response:
        try:
            return self._client.post(self._url, json=body)
        except httpx.TransportError as error:
            raise ModelUnavailableError(
                f"Could not reach the model API ({type(error).__name__})."
            ) from error

    def _read(self, response: httpx.Response, schema: type[T]) -> Completion[T]:
        try:
            data = response.json()
            choice = data["choices"][0]
            text = choice["message"].get("content")
            refused = choice.get("finish_reason") == "content_filter" or choice["message"].get("refusal")
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
            raise ModelOutputError("The model API returned an unexpected response.") from error
        if refused:
            raise ModelError("The model refused to answer this request.")
        if choice.get("finish_reason") == "length":
            raise ModelOutputError("The model's answer was cut off by its length limit.")
        if not isinstance(text, str) or not text.strip():
            raise ModelOutputError("The model gave no answer.")
        return parse_answer(text, schema, str(data.get("model") or self._model))


def _problem(response: httpx.Response) -> ModelError:
    status = response.status_code
    if status == 401:
        return ModelAccessError("The model API rejected the key. Check OPENAI_API_KEY.")
    if status == 404:
        return ModelAccessError(
            "The model API does not know this model or address. "
            "Check OPENAI_MODEL and OPENAI_BASE_URL."
        )
    if status == 429:
        if "insufficient_quota" in response.text:
            return ModelAccessError("Your model API account has no credit left.")
        asked = response.headers.get("retry-after", "")
        wait = float(asked) if asked.isdecimal() else None
        return RateLimitError("The model API is limiting requests (HTTP 429).", wait)
    if status in (408, 409) or status >= 500:
        return ModelUnavailableError(f"The model API is busy or failing (HTTP {status}).")
    if status in (400, 403, 413, 422):
        # Often a content filter or the size, so other requests can still work.
        return ModelError(
            f"The model API refused this request (HTTP {status}). "
            "If all are refused, run `echo-frontier check-model`."
        )
    return ModelAccessError(f"The model API refused the request (HTTP {status}).")
