"""Guard tests: deadline firing, benign passthrough, mechanism reporting.

Guard tests deliberately use SMALL pump sizes (n=24, native re ~2s): the
thread-fallback mechanism cannot kill its worker, so a full-size pumper
(4k chars) would leave a runaway CPU-bound thread behind for the rest of
the suite.  Deadline behavior is identical at any pump size above the
deadline; the full-size hang is proven separately by the selfcheck's
subprocess isolation.
"""
import threading
import time

import pytest

from regexfence.corpus import EVIL_CORPUS
from regexfence.guard import (
    guarded_fullmatch, guarded_match, guarded_search,
)

# native re on this input needs ~2s: past any test deadline, but finite
SMALL_EVIL = EVIL_CORPUS[0].pump_unit * 24 + EVIL_CORPUS[0].suffix
EVIL_PATTERN = EVIL_CORPUS[0].pattern


def _wait_threads_to_settle(baseline, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        alive = [t for t in threading.enumerate()
                 if t is not threading.main_thread() and t.is_alive()
                 and not t.daemon or (t.daemon and t.is_alive()
                                      and t.name == "regexfence")]
        if not alive:
            return True
        time.sleep(0.2)
    return False


class TestDeadlineFires:
    def test_evil_pattern_times_out(self):
        res = guarded_search(EVIL_PATTERN, SMALL_EVIL, deadline_s=0.4)
        assert res.exceeded and res.match is None
        assert res.mechanism in ("sigalrm", "thread")
        assert res.elapsed_ms >= 350
        assert _wait_threads_to_settle(1)

    def test_sigalrm_used_on_main_thread(self):
        if threading.current_thread() is not threading.main_thread():
            pytest.skip("not on the main thread")
        res = guarded_search(EVIL_PATTERN, SMALL_EVIL, deadline_s=0.4)
        assert res.mechanism == "sigalrm"

    def test_thread_fallback_off_main_thread(self):
        # honest expectation: off the main thread there is no sigalrm, and
        # a GIL-bound C loop can delay the join -- so we assert the
        # mechanism and a sane result, NOT a precise deadline (that limit
        # is documented in the guard module and exercised here).
        results = {}

        def run():
            results["res"] = guarded_search(EVIL_PATTERN, SMALL_EVIL,
                                            deadline_s=0.4)

        t = threading.Thread(target=run)
        t.start()
        t.join(60)
        res = results["res"]
        assert res.mechanism == "thread"
        assert res.match is None
        assert res.error is None or "best-effort" in res.error


class TestBenignPassthrough:
    def test_search(self):
        res = guarded_search(r"\d+", "abc 123")
        assert not res.exceeded and res.match is not None
        assert res.match.group(0) == "123"

    def test_match(self):
        res = guarded_match(r"\w+", "hello world")
        assert res.match.span() == (0, 5)      # match anchors at 0

    def test_search(self):
        res = guarded_search(r"\w+", "  hello  ")
        assert res.match.span() == (2, 7)

    def test_fullmatch(self):
        res = guarded_fullmatch(r"\d+", "12345")
        assert res.match is not None
        res2 = guarded_fullmatch(r"\d+", "1234x")
        assert res2.match is None and not res2.exceeded

    def test_elapsed_is_measured(self):
        res = guarded_search(r"\d+", "123")
        assert res.elapsed_ms >= 0

    def test_invalid_pattern_reported_not_raised(self):
        res = guarded_search("(ab", "x")
        assert res.match is None
        assert res.error and "invalid pattern" in res.error


class TestSignalRestoration:
    def test_previous_handler_restored(self):
        import signal
        def original(_sig, _frm):
            pass
        old = signal.signal(signal.SIGALRM, original)
        try:
            guarded_search(EVIL_PATTERN, SMALL_EVIL, deadline_s=0.3)
            assert signal.getsignal(signal.SIGALRM) is original
        finally:
            signal.signal(signal.SIGALRM, old)

    def test_pending_timer_cleared(self):
        res = guarded_search(EVIL_PATTERN, SMALL_EVIL, deadline_s=0.3)
        assert res.exceeded
        # a fresh benign call must not be killed by a stale timer
        res2 = guarded_search(r"\d+", "456", deadline_s=1.0)
        assert res2.match is not None
