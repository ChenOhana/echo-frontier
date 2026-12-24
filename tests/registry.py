"""A fake registry. Responses copy the shape of real npm and PyPI answers."""

import base64
import hashlib
import json

import httpx

from echo_frontier.fetch.http import RegistryClient

ARCHIVE = b"synthetic archive bytes"
NPM_META = "https://registry.npmjs.org/synthetic-pkg/1.0.0"
NPM_FILE = "https://registry.npmjs.org/synthetic-pkg/-/synthetic-pkg-1.0.0.tgz"
PYPI_META = "https://pypi.org/pypi/synthetic-pkg/1.0/json"
OSV = "https://api.osv.dev/v1/query"
PYPI_FILES = "https://files.pythonhosted.org/packages/aa/bb/"


class FakeRegistry:
    """Serves fixed responses and records what was requested."""

    def __init__(self, responses):
        self.responses = {
            url: list(r) if isinstance(r, list) else [r] for url, r in responses.items()
        }
        self.requested = []
        self.bodies = []
        self.waits = []

    def client(self):
        return RegistryClient(httpx.MockTransport(self._answer), sleep=self.waits.append)

    def _answer(self, request):
        url = str(request.url)
        self.requested.append(url)
        self.bodies.append(json.loads(request.content) if request.content else None)
        queue = self.responses.get(url, [404])
        answer = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return httpx.Response(answer)
        if isinstance(answer, httpx.Response):
            return answer
        body = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
        return httpx.Response(200, stream=httpx.ByteStream(body))


def sri(data, algorithm="sha512"):
    digest = hashlib.new(algorithm, data).digest()
    return f"{algorithm}-{base64.b64encode(digest).decode()}"


def npm_manifest(data=ARCHIVE, **overrides):
    dist = {"tarball": NPM_FILE, "integrity": sri(data), "shasum": hashlib.sha1(data).hexdigest()}
    dist |= overrides.pop("dist", {})
    return {"name": "synthetic-pkg", "version": "1.0.0", "dist": dist} | overrides


def pypi_file(filename, packagetype="sdist", data=ARCHIVE, **overrides):
    return {
        "filename": filename,
        "packagetype": packagetype,
        "size": len(data),
        "url": PYPI_FILES + filename,
        "digests": {"sha256": hashlib.sha256(data).hexdigest()},
    } | overrides


def pypi_release(*files, **info):
    return {"info": {"name": "synthetic-pkg", "version": "1.0"} | info, "urls": list(files)}
