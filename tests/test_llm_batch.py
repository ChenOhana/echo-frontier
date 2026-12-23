"""The request loop only passes answers on, so plain values are enough here."""

import threading
import time

import pytest

from echo_frontier.errors import ModelAccessError, ModelOutputError
from echo_frontier.llm import ask_all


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


def test_a_failed_request_costs_only_itself():
    assert ask_all([failing(ModelOutputError("bad format")), lambda: 2], 1) == ["bad format", 2]


def test_no_more_requests_once_none_can_work():
    sent = []
    requests = [lambda: 1, failing(ModelAccessError("limit used up")), lambda: sent.append(3)]
    first, second, third = ask_all(requests, 1)
    assert (first, second) == (1, "limit used up")
    assert "not sent" in third
    assert sent == []


def test_progress_counts_failures_too():
    told = []
    ask_all([lambda: 1, failing(ModelOutputError("x"))], 1, lambda *counts: told.append(counts))
    assert told == [(1, 2), (2, 2)]


def test_an_interruption_stops_the_rest():
    sent = []
    with pytest.raises(KeyboardInterrupt):
        ask_all([failing(KeyboardInterrupt()), lambda: sent.append(2)], 1)
    assert sent == []
