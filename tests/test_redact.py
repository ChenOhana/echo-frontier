import time

import pytest

from echo_frontier.extraction.redact import MARKER, redact

# Built from pieces, so no scanner mistakes these synthetic values for real ones.
BODY = "MIIEpAIBAAKCAQEA" + "x7Yz" * 12
BEGIN, END = "-----BEGIN RSA PRIVATE" + " KEY-----", "-----END RSA PRIVATE" + " KEY-----"


@pytest.mark.parametrize(
    "secret",
    [
        "AKIA" + "ABCDEFGH12345678",
        "ghp_" + "a1B2" * 9,
        "npm_" + "a1B2" * 9,
        "sk-" + "a1B2c3" * 5,
        "xoxb-" + "123456789012-abc",
    ],
)
def test_known_token_formats(secret):
    text, count = redact(f"const k = f('{secret}')\n")
    assert (text, count) == (f"const k = f('{MARKER}')\n", 1)


@pytest.mark.parametrize(
    "line",
    ["api_key = '{}'", '"clientSecret": "{}"', "password: `{}`", "AUTH_TOKEN = \"{}\""],
)
def test_assigned_secrets_keep_the_surrounding_code(line):
    text, count = redact(line.format("9f8e7d6c5b4a39281706"))
    assert (text, count) == (line.format(MARKER), 1)


@pytest.mark.parametrize(
    "line",
    [
        "token = 'authorization_header'",
        "password = getpass()",
        "secret = 'short1'",
        "if (key.startsWith('" + BEGIN + "')) {",
        "url = 'https://example.com:8080/a@b'",
    ],
)
def test_ordinary_code_is_untouched(line):
    assert redact(line) == (line, 0)


def test_url_password():
    assert redact("db = 'postgres://app:hunter2@host/x'")[0] == (
        f"db = 'postgres://app:{MARKER}@host/x'"
    )


def test_private_key_keeps_every_line_number():
    source = f"before\nKEY = '''{BEGIN}\n{BODY}\n{BODY}\n{END}'''\nafter = 1\n"
    text, count = redact(source)
    assert BODY not in text and count == 2
    assert text.count("\n") == source.count("\n")
    assert text.split("\n")[5] == "after = 1"


def test_private_key_inside_one_string():
    text, _ = redact(f'const k = "{BEGIN}\\n{BODY}\\n{END}";')
    assert BODY[5:] not in text


def test_code_after_a_key_check_survives():
    source = f"if key.startswith('{BEGIN}'):\n    return parse(key)\n"
    assert redact(source) == (source, 0)


@pytest.mark.parametrize(
    "hostile",
    [
        BEGIN * 15_000,
        (BEGIN + "\n") * 15_000,
        "token" * 100_000,
        "token = '" + "a" * 490_000,
        "://" + "a" * 490_000,
        "://a:" * 100_000,
        "ghp_" * 120_000,
        "A" * 500_000,
    ],
)
def test_hostile_input_cannot_stall_the_scan(hostile):
    started = time.perf_counter()
    redact(hostile)
    assert time.perf_counter() - started < 2
