"""regexfence.guard -- deadline-bounded execution for native ``re``.

For patterns outside the bounded subset (lookarounds, backreferences, ...)
the only protection against catastrophic backtracking is a deadline.  Two
mechanisms are provided, chosen automatically:

* ``sigalrm`` -- on POSIX, in the main thread: ``signal.setitimer`` raises
  inside the hung ``re`` call (verified working on CPython 3.10-3.13).
  The previous handler and timer are always restored.
* ``thread`` -- everywhere else (Windows, non-main threads): the match
  runs in a daemon worker thread joined with a timeout.

Honest limitations of the thread path, verified by tests:

* a Python thread cannot be killed -- the worker keeps consuming CPU
  until ``re`` finishes;
* worse, a GIL-bound C loop like a hung ``re.search`` prevents the
  waiting thread from regaining control on schedule, so the deadline in
  thread mode is BEST-EFFORT: the result may arrive only once the native
  call finishes.  For guaranteed deadlines use the sigalrm path (POSIX
  main thread), the bounded engine, or subprocess isolation (the
  selfcheck proves the hang that way).
"""
from __future__ import annotations

import re
import signal
import sys
import threading
import time

__all__ = ["TimeoutExceeded", "GuardedResult", "DEFAULT_DEADLINE_S",
           "guarded_search", "guarded_match", "guarded_fullmatch"]

DEFAULT_DEADLINE_S = 1.0


class TimeoutExceeded(RuntimeError):
    """The native match exceeded its deadline."""


class GuardedResult:
    __slots__ = ("match", "elapsed_ms", "exceeded", "mechanism", "error")

    def __init__(self, match, elapsed_ms, exceeded, mechanism, error=None):
        self.match = match
        self.elapsed_ms = elapsed_ms
        self.exceeded = exceeded
        self.mechanism = mechanism
        self.error = error

    def __bool__(self):
        return bool(self.match)

    def __repr__(self):
        return ("GuardedResult(matched=%r, elapsed_ms=%.1f, exceeded=%r, "
                "mechanism=%r)" % (bool(self.match), self.elapsed_ms,
                                   self.exceeded, self.mechanism))


def _run_sigalrm(fn, deadline_s):
    t0 = time.perf_counter()
    old_handler = signal.getsignal(signal.SIGALRM)
    fired = False

    def _handler(_sig, _frm):
        nonlocal fired
        fired = True
        raise TimeoutExceeded("native re exceeded %.2fs deadline"
                              % deadline_s)

    try:
        signal.signal(signal.SIGALRM, _handler)
        signal.setitimer(signal.ITIMER_REAL, deadline_s)
        try:
            match = fn()
            error = None
        except TimeoutExceeded as exc:
            match = None
            error = str(exc)
        except re.error as exc:
            match = None
            error = "invalid pattern: %s" % exc
        except Exception as exc:              # noqa: BLE001 - envelope it
            match = None
            error = "%s: %s" % (type(exc).__name__, exc)
        elapsed = (time.perf_counter() - t0) * 1000.0
        return GuardedResult(match, elapsed, fired, "sigalrm", error)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)


def _run_thread(fn, deadline_s):
    t0 = time.perf_counter()
    box = {}

    def worker():
        try:
            box["match"] = fn()
            box["error"] = None
        except re.error as exc:
            box["match"] = None
            box["error"] = "invalid pattern: %s" % exc
        except Exception as exc:              # noqa: BLE001 - isolated worker
            box["match"] = None
            box["error"] = "%s: %s" % (type(exc).__name__, exc)

    thread = threading.Thread(target=worker, daemon=True, name="regexfence")
    thread.start()
    thread.join(deadline_s)
    elapsed = (time.perf_counter() - t0) * 1000.0
    if thread.is_alive():
        return GuardedResult(None, elapsed, True, "thread",
                             "native re exceeded %.2fs deadline; the worker "
                             "thread is still running in the background"
                             % deadline_s)
    error = box.get("error")
    if elapsed > deadline_s * 1000 * 1.5 and error is None:
        # the GIL blocked our join: the deadline overshot -- say so
        error = ("thread-mode deadline was best-effort: the native call "
                 "held the GIL and finished after %.0fms (deadline %.0fms)"
                 % (elapsed, deadline_s * 1000))
    return GuardedResult(box.get("match"), elapsed, False, "thread",
                         error)


def _use_sigalrm() -> bool:
    return (sys.platform != "win32" and hasattr(signal, "setitimer")
            and threading.current_thread() is threading.main_thread())


def _guarded(op, pattern, string, flags, deadline_s):
    def fn():
        return getattr(re, op)(pattern, string, flags)

    if _use_sigalrm():
        return _run_sigalrm(fn, deadline_s)
    return _run_thread(fn, deadline_s)


def guarded_search(pattern, string, flags=0, deadline_s=DEFAULT_DEADLINE_S):
    return _guarded("search", pattern, string, flags, deadline_s)


def guarded_match(pattern, string, flags=0, deadline_s=DEFAULT_DEADLINE_S):
    return _guarded("match", pattern, string, flags, deadline_s)


def guarded_fullmatch(pattern, string, flags=0,
                      deadline_s=DEFAULT_DEADLINE_S):
    return _guarded("fullmatch", pattern, string, flags, deadline_s)
