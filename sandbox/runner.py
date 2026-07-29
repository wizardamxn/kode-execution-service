"""Runs one submission against every test case inside a single sandbox.

The whole point of this file is that the interpreter starts once and the
user's imports happen once, then N test cases run as plain function calls.
A problem with 100 cases costs one container start, not 100.

Protocol: one JSON job on stdin, one SENTINEL-prefixed JSON line on stdout.
Everything the user prints is captured into a capped buffer instead, so it
can never corrupt the result channel or flood the host.
"""

import json
import os
import resource
import signal
import sys
import time
import traceback
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

SENTINEL = "___JUDGE_RESULT___"

# Duplicated before any user code exists, so the result channel survives even
# if the submission closes or reassigns sys.stdout.
RESULT_FD = os.dup(1)
os.set_inheritable(RESULT_FD, False)

# Then point fd 1 itself at stderr. A submission that writes a forged result
# line straight to the file descriptor - bypassing sys.stdout and every Python
# level redirect - lands on the diagnostic channel instead of the result one,
# where the host can see the attempt and name it rather than silently
# discarding it. Legitimate print() output is captured at the Python layer.
os.dup2(2, 1)

# Set from the job payload. The host only accepts a result line carrying this
# run's random token, so a guessed sentinel is not enough.
MARKER = None


class CappedBuffer(StringIO):
    """Absorbs unlimited writes but only ever retains `cap` characters."""

    def __init__(self, cap):
        super().__init__()
        self.cap = cap
        self.used = 0
        self.truncated = False

    def write(self, s):
        room = self.cap - self.used
        if room <= 0:
            self.truncated = True
            return len(s)
        if len(s) > room:
            super().write(s[:room])
            self.used = self.cap
            self.truncated = True
            return len(s)
        self.used += len(s)
        return super().write(s)


class CaseTimeout(Exception):
    pass


def _on_alarm(signum, frame):
    raise CaseTimeout()


def peak_memory_kb():
    # Reported for display only. The real enforcement is the cgroup limit,
    # which kills the container outright and cannot be faked from in here.
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def jsonable(value):
    """Normalise a return value so it compares cleanly against JSON expectations."""
    try:
        return json.loads(json.dumps(value))
    except (TypeError, ValueError):
        return repr(value)


def emit(payload):
    if MARKER is None:
        # Never learned this run's token, so we cannot produce a result the host
        # will accept. Exit loudly; the host reports it as a crash.
        os._exit(70)
    os.write(RESULT_FD, (MARKER + json.dumps(payload) + "\n").encode())
    # os._exit, not sys.exit: SystemExit would be caught by our own outer
    # handler (and by any try/except the submission wrapped around itself),
    # producing a second, bogus result line. The write above is unbuffered,
    # so there is nothing left to flush.
    os._exit(0)


def main():
    global MARKER
    job = json.loads(sys.stdin.read())
    MARKER = SENTINEL + job["nonce"] + ":"
    code = job["code"]
    cases = job.get("cases", [])
    entrypoint = job.get("entrypoint", "solve")
    per_case_s = job.get("perCaseMs", 2000) / 1000.0
    out_cap = job.get("maxOutputBytes", 65536)

    stdout_buf = CappedBuffer(out_cap)
    stderr_buf = CappedBuffer(out_cap)

    def captured_output():
        return {
            "stdout": stdout_buf.getvalue(),
            "stderr": stderr_buf.getvalue(),
            "truncated": stdout_buf.truncated or stderr_buf.truncated,
        }

    namespace = {"__name__": "__main__"}

    # Phase 1 - load the submission once. Imports and module-level work happen
    # here, and are paid for once regardless of how many cases follow.
    try:
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            exec(compile(code, "<submission>", "exec"), namespace)
    except BaseException:
        emit({
            "status": "compile_error",
            "message": traceback.format_exc(limit=5),
            "results": [],
            "passed": 0,
            "total": len(cases),
            "peakMemoryKb": peak_memory_kb(),
            **captured_output(),
        })

    fn = namespace.get(entrypoint)
    if not callable(fn):
        emit({
            "status": "compile_error",
            "message": f"submission defines no callable named {entrypoint!r}",
            "results": [],
            "passed": 0,
            "total": len(cases),
            "peakMemoryKb": peak_memory_kb(),
            **captured_output(),
        })

    # Soft per-case limit. User code can install its own SIGALRM handler and
    # defeat this; that is fine, the host's wall-clock kill is the real one.
    # This exists only to attribute a hang to a specific test case.
    signal.signal(signal.SIGALRM, _on_alarm)

    # Phase 2 - N cases, no further process or interpreter starts.
    #
    # Note there is no pass/fail decision anywhere in here. This process only
    # reports what the submission returned; the host compares that against the
    # expected answers, which were deliberately never sent into the sandbox.
    results = []
    for index, case in enumerate(cases):
        args = case.get("input", [])
        record = {"index": index, "cpuMs": 0.0, "output": None, "error": None}
        start_cpu = time.process_time()
        signal.setitimer(signal.ITIMER_REAL, per_case_s)
        try:
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                returned = fn(*args)
            record["output"] = jsonable(returned)
        except CaseTimeout:
            record["error"] = f"time limit exceeded (>{per_case_s:.2f}s)"
        except BaseException:
            record["error"] = traceback.format_exc(limit=5)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            record["cpuMs"] = round((time.process_time() - start_cpu) * 1000, 3)
        results.append(record)

    emit({
        "status": "ok",
        "results": results,
        "peakMemoryKb": peak_memory_kb(),
        **captured_output(),
    })


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        emit({
            "status": "internal_error",
            "message": traceback.format_exc(limit=5),
            "results": [],
            "passed": 0,
            "total": 0,
            "peakMemoryKb": peak_memory_kb(),
        })
