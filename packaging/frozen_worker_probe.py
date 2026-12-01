"""Offline multiprocessing probe built with the same PyInstaller toolchain."""

import multiprocessing
import time

from koaf.checks.external import _bounded_lookup


def success(sender, *_args):
    with sender:
        sender.send_bytes(b"\x00fixture")


def failure(sender, *_args):
    with sender:
        sender.send_bytes(b"\x01")


def oversized(sender, *_args):
    with sender:
        sender.send_bytes(b"\x00" + b"x" * 65537)


def slow(sender, *_args):
    with sender:
        time.sleep(30)


def main():
    # The injected workers do not perform DNS or network requests.
    url = "https://api.ipify.org"
    assert _bounded_lookup(url, 10, False, worker=success) == b"fixture"
    for worker in (failure, oversized):
        try:
            _bounded_lookup(url, 10, False, worker=worker)
        except ValueError:
            pass
        else:
            raise AssertionError("Unexpected successful lookup")
    start = time.monotonic()
    try:
        _bounded_lookup(url, 2, False, worker=slow)
    except TimeoutError:
        assert time.monotonic() - start < 8
    else:
        raise AssertionError("Deadline was not enforced")
    assert not multiprocessing.active_children()
    print("Frozen offline worker: success, failure, oversized response, deadline, cleanup passed")


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
