"""The request loop only passes answers on, so plain values are enough here."""

import threading
import time

import pytest

from echo_frontier.errors import ModelAccessError, ModelError, ModelOutputError, RateLimitError
from echo_frontier.llm import ask_all, batch


def failing(error):
    def request():
        raise error

    return request


def test_results_keep_their_order_when_requests_run_in_parallel():
    def request(n):
        return lambda: time.sleep((12 - n) / 500) or n

    assert ask_all([request(n) for n in range(12)], concurrency=4) == list(range(12))


def test_requests_really_run_in_parallel():
    meet = threading.Barrier(3, timeout=5)
    assert len(ask_all([meet.wait] * 3, concurrency=3)) == 3


@pytest.mark.parametrize("error", [ModelOutputError("bad format"), ModelError("refused")])
def test_a_failed_request_costs_only_itself(error):
    assert ask_all([failing(error), lambda: 2], 1) == [str(error), 2]


def test_no_more_requests_once_none_can_work():
    sent = []
    requests = [lambda: 1, failing(ModelAccessError("limit used up")), lambda: sent.append(3)]
    first, second, third = ask_all(requests, 1)
    assert (first, second) == (1, "limit used up")
    assert "not sent" in third
    assert sent == []


def test_progress_counts_failures_too():
    told = []
    ask_all([lambda: 1, failing(ModelOutputError("x"))], 1, told.append)
    assert told == ["1 of 2 requests done", "2 of 2 requests done"]


def test_an_interruption_stops_the_rest():
    sent = []
    with pytest.raises(KeyboardInterrupt):
        ask_all([failing(KeyboardInterrupt()), lambda: sent.append(2)], 1)
    assert sent == []


class Limited:
    """An API that accepts one request, and then refuses all others for a while."""

    def __init__(self, seconds, asked=None):
        self.seconds, self.asked = seconds, asked
        self.free_at = 0
        self.refused = 0

    def request(self, n):
        def send():
            if time.monotonic() < self.free_at:
                self.refused += 1
                raise RateLimitError("limited", self.asked)
            self.free_at = time.monotonic() + self.seconds
            return n

        return send


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(batch, "_FIRST_WAIT", 0.02)
    monkeypatch.setattr(batch, "_LONGEST_WAIT", 0.08)
    monkeypatch.setattr(batch, "_PATIENCE", 1)


@pytest.mark.parametrize("asked", [None, 0.05])
def test_every_request_gets_through_a_small_allowance(quick, asked):
    api = Limited(0.05, asked)
    told = []
    assert ask_all([api.request(n) for n in range(17)], 4, told.append) == list(range(17))
    assert api.refused < 17 * 3
    assert any("limiting requests, so waiting" in line for line in told)


def test_after_a_rate_limit_requests_are_sent_one_at_a_time(quick):
    together = threading.Barrier(3, timeout=5)  # the first three really run in parallel
    lock = threading.Lock()
    sent = active = most = 0

    def request():
        nonlocal sent, active, most
        with lock:
            sent += 1
            is_early = sent <= 3
        if is_early:
            together.wait()
            raise RateLimitError("limited")
        with lock:
            active += 1
            most = max(most, active)
        time.sleep(0.01)
        with lock:
            active -= 1
        return "done"

    assert ask_all([request] * 6, 3) == ["done"] * 6
    assert most == 1


def test_a_paused_request_is_resumed_and_not_repeated(quick):
    error = RateLimitError("limited")
    error.resume = lambda: "resumed"
    assert ask_all([failing(error)], 1) == ["resumed"]


def test_a_lasting_rate_limit_ends_the_scan(quick, monkeypatch):
    monkeypatch.setattr(batch, "_PATIENCE", 0.1)
    first, second = ask_all([failing(RateLimitError("limited")), lambda: 2], 1)
    assert "Try again later" in first
    assert "not sent" in second


def test_a_very_long_wait_is_not_even_started():
    started = time.monotonic()
    (answer,) = ask_all([failing(RateLimitError("limited", wait=3600))], 1)
    assert "Try again later" in answer
    assert time.monotonic() - started < 1


def test_an_interruption_ends_a_long_wait():
    """The first request waits for a minute, unless Ctrl-C reaches it."""
    waiting = threading.Event()

    def interrupt():
        waiting.wait(5)
        raise KeyboardInterrupt

    def limited():
        raise RateLimitError("limited", wait=60)

    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        ask_all([interrupt, limited], 2, lambda _: waiting.set())
    assert time.monotonic() - started < 5
