import json
from typing import Any

import httpx
from pydantic import SecretStr

from ..errors import ModelAccessError, ModelError, ModelOutputError, ModelUnavailableError
from .base import Completion, Sleep, T, parse_answer, real_sleep, with_retries

_RATE_LIMIT_WAIT = 15  # seconds, if the server does not say. Most limits are per minute
_FORMATS = ("json_schema", "json_object", "none")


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
        return with_retries(lambda: self._ask(system, user, schema), self._retries, self._sleep)

    def _ask(self, system: str, user: str, schema: type[T]) -> Completion[T]:
        json_schema = schema.model_json_schema()
        # Always in the prompt as well, for servers that ignore response_format.
        system = f"{system}\n\nAnswer only with JSON that matches this schema:\n{json.dumps(json_schema)}"
        while True:
            attempt = self._format
            body: dict[str, Any] = {
                "model": self._model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            }
            if _FORMATS[attempt] == "json_schema":
                body["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {"name": schema.__name__, "schema": json_schema},
                }
            elif _FORMATS[attempt] == "json_object":
                body["response_format"] = {"type": "json_object"}

            response = self._post(body)
            if response.status_code in (400, 422) and attempt + 1 < len(_FORMATS):
                # Not "+= 1": parallel requests can fail together and would skip a mode.
                self._format = max(self._format, attempt + 1)
                continue
            if response.status_code != 200:
                raise _problem(response)
            return self._read(response, schema)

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
            text = choice["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as error:
            raise ModelOutputError("The model API returned an unexpected response.") from error
        if choice.get("finish_reason") == "length":
            raise ModelOutputError("The model's answer was cut off by its length limit.")
        if not isinstance(text, str) or not text.strip():
            raise ModelOutputError("The model gave no answer.")
        return Completion(parse_answer(text, schema), str(data.get("model") or self._model))


def _problem(response: httpx.Response) -> ModelError:
    status = response.status_code
    if status in (401, 403):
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
        wait = float(asked) if asked.isdecimal() else _RATE_LIMIT_WAIT
        return ModelUnavailableError("The model API is limiting requests (HTTP 429).", wait)
    if status in (408, 409) or status >= 500:
        return ModelUnavailableError(f"The model API is busy or failing (HTTP {status}).")
    return ModelAccessError(f"The model API refused the request (HTTP {status}).")
