import hashlib
import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlsplit

import httpx

from .. import __version__
from ..errors import (
    ArtifactTooLargeError,
    RegistryResponseError,
    RegistryUnavailableError,
    VersionNotFoundError,
)

T = TypeVar("T")

MAX_METADATA_BYTES = 20_000_000
MAX_RETRY_WAIT_SECONDS = 10


class RegistryClient:
    """HTTP access to package registries: HTTPS only, no redirects, bounded in size and retries."""

    def __init__(
        self,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_retries: int = 2,
    ) -> None:
        self._client = httpx.Client(
            transport=transport,
            timeout=30,
            follow_redirects=False,
            headers={"User-Agent": f"echo-frontier/{__version__}", "Accept-Encoding": "identity"},
        )
        self._sleep = sleep
        self._max_retries = max_retries

    def __enter__(self) -> "RegistryClient":
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def get_json(self, url: str) -> Any:
        return self._json(url)

    def post_json(self, url: str, body: dict[str, Any]) -> Any:
        """Send a query. Only for services where this changes nothing, because it can be repeated."""
        return self._json(url, body)

    def _json(self, url: str, body: dict[str, Any] | None = None) -> Any:
        def read(response: httpx.Response) -> bytes:
            return b"".join(_limited(response, MAX_METADATA_BYTES))

        try:
            return json.loads(self._request(url, read, body))
        except ValueError as error:
            raise RegistryResponseError("The registry returned invalid JSON.") from error

    def download(
        self, url: str, dest: Path, *, host: str, max_bytes: int, algorithms: set[str]
    ) -> tuple[int, dict[str, str]]:
        """Save `url` to `dest` and return its size and hex digests.

        The URL comes from registry metadata, so it is checked against the one
        host that the registry is known to serve files from.
        """
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.netloc != host:
            raise RegistryResponseError(f"The registry pointed to a download outside https://{host}.")

        def save(response: httpx.Response) -> tuple[int, dict[str, str]]:
            hashes = {name: hashlib.new(name, usedforsecurity=False) for name in algorithms}
            size = 0
            with dest.open("wb") as file:
                for block in _limited(response, max_bytes):
                    file.write(block)
                    size += len(block)
                    for digest in hashes.values():
                        digest.update(block)
            return size, {name: digest.hexdigest() for name, digest in hashes.items()}

        return self._request(url, save)

    def _request(
        self, url: str, read: Callable[[httpx.Response], T], body: dict[str, Any] | None = None
    ) -> T:
        method = "GET" if body is None else "POST"
        for attempt in range(self._max_retries + 1):
            is_last = attempt == self._max_retries
            wait = float(2**attempt)
            try:
                with self._client.stream(method, url, json=body) as response:
                    if response.status_code == 200:
                        return read(response)
                    problem = _problem(response)
                    wait = max(wait, _retry_after(response))
            except httpx.TransportError as error:
                problem = RegistryUnavailableError(
                    f"Could not reach the registry ({type(error).__name__})."
                )
            retryable = isinstance(problem, RegistryUnavailableError)
            if is_last or not retryable or wait > MAX_RETRY_WAIT_SECONDS:
                raise problem
            self._sleep(wait)
        raise AssertionError("unreachable")


def _limited(response: httpx.Response, max_bytes: int) -> Iterator[bytes]:
    """Yield the raw body. The size is counted, because Content-Length can be absent or wrong."""
    size = 0
    for block in response.iter_raw():
        size += len(block)
        if size > max_bytes:
            raise ArtifactTooLargeError(f"The download is larger than the {max_bytes:,} byte limit.")
        yield block


def _problem(response: httpx.Response) -> Exception:
    code = response.status_code
    if code == 404:
        return VersionNotFoundError("The registry has no such package or version.")
    if code == 429:
        return RegistryUnavailableError("The registry is rate limiting requests. Try again later.")
    if code >= 500:
        return RegistryUnavailableError(f"The registry failed with HTTP {code}.")
    return RegistryResponseError(f"The registry answered with unexpected HTTP {code}.")


def _retry_after(response: httpx.Response) -> float:
    value = response.headers.get("Retry-After", "")
    return float(value) if value.isascii() and value.isdigit() else 0
