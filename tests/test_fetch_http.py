import httpx
import pytest
from registry import FakeRegistry

from echo_frontier.errors import (
    ArtifactTooLargeError,
    RegistryResponseError,
    RegistryUnavailableError,
    VersionNotFoundError,
)

URL = "https://registry.npmjs.org/x"


def download(registry, dest, url=URL, max_bytes=100):
    with registry.client() as client:
        return client.download(
            url, dest, host="registry.npmjs.org", max_bytes=max_bytes, algorithms={"sha256"}
        )


def get_json(registry):
    with registry.client() as client:
        return client.get_json(URL)


@pytest.mark.parametrize("failure", [503, 429, httpx.ConnectError("down"), httpx.ReadTimeout("slow")])
def test_temporary_failures_are_retried(failure):
    registry = FakeRegistry({URL: [failure, {"ok": True}]})
    assert get_json(registry) == {"ok": True}
    assert registry.waits == [1]


def test_retries_are_bounded():
    registry = FakeRegistry({URL: 503})
    with pytest.raises(RegistryUnavailableError, match="HTTP 503"):
        get_json(registry)
    assert len(registry.requested) == 3


def test_missing_versions_are_not_retried():
    registry = FakeRegistry({})
    with pytest.raises(VersionNotFoundError):
        get_json(registry)
    assert len(registry.requested) == 1


def test_short_retry_after_is_respected():
    limited = httpx.Response(429, headers={"Retry-After": "7"})
    registry = FakeRegistry({URL: [limited, {"ok": True}]})
    get_json(registry)
    assert registry.waits == [7]


def test_long_retry_after_fails_at_once():
    registry = FakeRegistry({URL: httpx.Response(429, headers={"Retry-After": "3600"})})
    with pytest.raises(RegistryUnavailableError, match="rate limiting"):
        get_json(registry)
    assert registry.waits == []


def test_redirects_are_refused():
    redirect = httpx.Response(302, headers={"Location": "https://evil.example/"})
    registry = FakeRegistry({URL: redirect})
    with pytest.raises(RegistryResponseError, match="HTTP 302"):
        get_json(registry)
    assert registry.requested == [URL]


def test_invalid_json_is_reported():
    with pytest.raises(RegistryResponseError, match="invalid JSON"):
        get_json(FakeRegistry({URL: b"<html>"}))


@pytest.mark.parametrize(
    "url",
    [
        "http://registry.npmjs.org/x",
        "https://evil.example/x",
        "https://registry.npmjs.org@evil.example/x",
        "https://registry.npmjs.org.evil.example/x",
        "https://registry.npmjs.org:8443/x",
        "file:///etc/passwd",
    ],
)
def test_downloads_only_from_the_expected_host(url, tmp_path):
    registry = FakeRegistry({url: b"data"})
    with pytest.raises(RegistryResponseError, match="outside"):
        download(registry, tmp_path / "a", url=url)
    assert registry.requested == []


def test_oversized_download_stops_without_trusting_the_header(tmp_path):
    lying = httpx.Response(
        200, headers={"Content-Length": "1"}, stream=httpx.ByteStream(b"x" * 101)
    )
    with pytest.raises(ArtifactTooLargeError):
        download(FakeRegistry({URL: lying}), tmp_path / "a")


def test_interrupted_download_starts_over(tmp_path):
    class Broken(httpx.SyncByteStream):
        def __iter__(self):
            yield b"partial"
            raise httpx.ReadError("cut")

    registry = FakeRegistry({URL: [httpx.Response(200, stream=Broken()), b"whole"]})
    size, _ = download(registry, tmp_path / "a")
    assert (size, (tmp_path / "a").read_bytes()) == (5, b"whole")
