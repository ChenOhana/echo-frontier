import json

import httpx
import pytest
from pydantic import BaseModel, SecretStr

from echo_frontier.errors import ModelAccessError, ModelOutputError, ModelUnavailableError
from echo_frontier.llm.openai_compatible import OpenAICompatibleProvider


class Answer(BaseModel):
    value: int


class Claim(BaseModel):
    title: str
    score: int


class Claims(BaseModel):
    claims: list[Claim]
    note: str


def reply(content='{"value": 1}', finish="stop"):
    choice = {"message": {"content": content}, "finish_reason": finish}
    return httpx.Response(200, json={"model": "model-a-2026", "choices": [choice]})


class Api:
    """Plays back fixed responses and records the requests."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests = []
        self.waits = []

    def ask(self, schema=Answer):
        return self.provider().complete("system text", "user text", schema)

    def provider(self):
        return OpenAICompatibleProvider(
            "model-a", SecretStr("test-key"), "https://api.example/v1", timeout=5, retries=2,
            transport=httpx.MockTransport(self._answer), sleep=self.waits.append,
        )  # fmt: skip

    def _answer(self, request):
        self.requests.append((request, json.loads(request.content)))
        response = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(response, Exception):
            raise response
        return response


def test_sends_key_and_schema_and_reports_the_real_model():
    api = Api(reply())
    completion = api.ask()
    request, body = api.requests[0]
    assert (completion.value.value, completion.model) == (1, "model-a-2026")
    assert str(request.url) == "https://api.example/v1/chat/completions"
    assert request.headers["Authorization"] == "Bearer test-key"
    assert body["response_format"]["json_schema"]["name"] == "Answer"
    assert body["messages"][1] == {"role": "user", "content": "user text"}


def test_falls_back_when_the_server_lacks_structured_output():
    api = Api(httpx.Response(400), httpx.Response(400), reply())
    provider = api.provider()
    provider.complete("s", "u", Answer)
    provider.complete("s", "u", Answer)
    formats = [body.get("response_format", {}).get("type") for _, body in api.requests]
    assert formats == ["json_schema", "json_object", None, None]


def test_requests_that_fail_together_do_not_skip_a_format():
    """Two parallel requests both learn that json_schema is refused."""
    api = Api(reply())
    provider = api.provider()

    def refuse_schema(request):
        body = json.loads(request.content)
        kind = body.get("response_format", {}).get("type")
        api.requests.append((request, body))
        if kind == "json_schema":
            if len(api.requests) == 1:
                provider.complete("s", "u", Answer)  # the other request, finishing first
            return httpx.Response(400)
        return reply()

    api._answer = refuse_schema
    provider = api.provider()
    provider.complete("s", "u", Answer)
    formats = [body.get("response_format", {}).get("type") for _, body in api.requests]
    assert formats == ["json_schema", "json_schema", "json_object", "json_object"]


@pytest.mark.parametrize(
    "text",
    [
        '```json\n{"value": 3}\n```',
        'Here is my answer:\n{"value": 3}\nLet me know if you need more.',
        'The call f({}) and the object {"other": 1} are harmless.\n```json\n{"value": 3}\n```',
    ],
)
def test_text_around_the_json_is_ignored(text):
    api = Api(reply(text))
    assert api.ask().value.value == 3
    assert len(api.requests) == 1


@pytest.mark.parametrize("text", ['{"value": 1} or {"value": 2}', "no JSON", '{"value": 1', "{" * 5000])
def test_unclear_json_is_refused(text):
    with pytest.raises(ModelOutputError, match="one clear JSON object"):
        Api(reply(text)).ask()


GOOD, BAD, WORSE = {"title": "a", "score": 1}, {"title": "b", "score": "high"}, {"title": "c"}


def claims(*items, **other):
    return reply(json.dumps({"claims": items, "note": "n"} | other))


def test_one_malformed_claim_does_not_cost_the_others():
    api = Api(claims(BAD, GOOD, WORSE))
    completion = api.ask(Claims)
    assert [claim.title for claim in completion.value.claims] == ["a"]
    assert completion.dropped == ("claims", "claims")
    assert len(api.requests) == 3  # a complete answer would have been better


def test_a_complete_answer_is_preferred():
    completion = Api(claims(GOOD, BAD), claims(GOOD, GOOD)).ask(Claims)
    assert (len(completion.value.claims), completion.dropped) == (2, ())


@pytest.mark.parametrize("later", [httpx.Response(503), httpx.Response(401), claims(GOOD, note=5), claims(BAD, WORSE)])
def test_good_claims_survive_a_later_failure(later):
    completion = Api(claims(GOOD, BAD), later).ask(Claims)
    assert [claim.title for claim in completion.value.claims] == ["a"]


def test_a_problem_outside_the_claims_is_not_ignored():
    with pytest.raises(ModelOutputError):
        Api(claims(GOOD, note=5)).ask(Claims)


@pytest.mark.parametrize(
    "failure", [httpx.Response(429), httpx.Response(503), httpx.ReadTimeout("slow"), reply("oops")]
)
def test_temporary_failures_are_retried(failure):
    api = Api(failure, reply())
    assert api.ask().value.value == 1
    assert api.waits in ([1], [15])  # longer after a rate limit


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (reply('{"value": "many"}'), ModelOutputError),
        (reply('{"value": 1', finish="length"), ModelOutputError),
        (reply(None), ModelOutputError),
        (httpx.Response(200, json={"choices": []}), ModelOutputError),
        (httpx.Response(200, text="<html>"), ModelOutputError),
        (httpx.Response(500), ModelUnavailableError),
    ],
)
def test_lasting_failures_stop_after_bounded_retries(response, error):
    api = Api(response)
    with pytest.raises(error):
        api.ask()
    assert len(api.requests) == 3


@pytest.mark.parametrize(("status", "hint"), [(401, "OPENAI_API_KEY"), (404, "OPENAI_MODEL")])
def test_setup_problems_are_not_retried(status, hint):
    api = Api(httpx.Response(status, text="test-key echoed back"))
    with pytest.raises(ModelAccessError, match=hint) as caught:
        api.ask()
    assert len(api.requests) == 1
    assert "test-key" not in str(caught.value)


@pytest.mark.parametrize(("header", "wait"), [("7", 7), ("9999", 60), ("Wed, 21 Oct", 15), (None, 15)])
def test_a_rate_limit_is_waited_out(header, wait):
    limited = httpx.Response(429, headers={"retry-after": header} if header else {})
    api = Api(limited, reply())
    assert api.ask().value.value == 1
    assert api.waits == [wait]


def test_an_empty_account_is_not_retried():
    api = Api(httpx.Response(429, json={"error": {"code": "insufficient_quota"}}))
    with pytest.raises(ModelAccessError, match="credit"):
        api.ask()
    assert api.waits == []
