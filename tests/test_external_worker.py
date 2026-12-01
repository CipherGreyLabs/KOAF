"""Offline tests for isolated external lookup workers."""

import time

import pytest

from koaf.checks.external import _bounded_lookup


def _slow_worker(sender, *_args):
    with sender:
        time.sleep(30)


def _successful_worker(sender, *_args):
    with sender:
        sender.send_bytes(b"\x00fixture")


def _failed_worker(sender, *_args):
    with sender:
        sender.send_bytes(b"\x01")


def test_lookup_uses_disposable_worker():
    assert _bounded_lookup(
        "https://api.ipify.org", 5, False, worker=_successful_worker,
    ) == b"fixture"


def test_lookup_has_deadline_without_network():
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        _bounded_lookup("https://api.ipify.org", 0.5, False, worker=_slow_worker)
    assert time.monotonic() - start < 4


def test_lookup_worker_failure_is_generic():
    with pytest.raises(ValueError, match="External lookup failed"):
        _bounded_lookup("https://api.ipify.org", 5, False, worker=_failed_worker)


def test_lookup_validates_url_before_starting_worker():
    with pytest.raises(ValueError, match="not permitted"):
        _bounded_lookup("https://example.invalid", 5, False, worker=_successful_worker)
