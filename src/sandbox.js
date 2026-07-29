/**
 * The only place that knows how code actually gets executed.
 *
 * Everything else in the system calls runInSandbox() and gets a verdict back.
 * Swapping Docker for gVisor is an env var; swapping it for Firecracker or
 * isolate later means rewriting this one file, not re-architecting the app.
 *
 * TRUST MODEL: everything arriving from the sandbox is attacker-controlled.
 * The submission shares a stdout file descriptor with our runner and can write
 * to it directly, so it can forge or corrupt anything on that channel. Two
 * rules follow, and both are load-bearing:
 *
 *   1. This process decides pass/fail, by comparing reported outputs against
 *      the expected values it already holds. The sandbox's own claims about
 *      how many cases passed are read as data, never as a verdict.
 *   2. No shape of input may throw. A crash here kills the worker, and with
 *      retries enabled one submission would crash-loop and block every user.
 */

import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { config } from './config.js';

const SENTINEL = '___JUDGE_RESULT___';

/**
 * Verdicts. Each names who is responsible, so a log line is never ambiguous
 * about whether the submission misbehaved or we did.
 *
 *   The submission was judged
 *     accepted               every case matched
 *     wrong_answer           ran clean, output did not match
 *     runtime_error          a case raised, or the process died
 *     compile_error          code would not load, or defined no entrypoint
 *
 *   The submission hit a limit
 *     time_limit_exceeded
 *     memory_limit_exceeded
 *     output_limit_exceeded
 *
 *   The submission attacked the harness
 *     sandbox_violation      forged a result line, or killed the runner early
 *
 *   We broke
 *     internal_error         our runner misbehaved
 *     infra_error            could not start a sandbox at all (retried)
 *
 * `internal_error` and `infra_error` are the only two that mean "our fault".
 * Nothing a submission does may produce either.
 */

function dockerArgs(containerName, s) {
  return [
    'run',
    '--rm',
    '-i',                                    // job payload arrives on stdin
    '--name', containerName,
    '--runtime', s.runtime,                  // runc -> runsc is the whole gVisor swap

    // --- network: the single highest-value control ---------------------
    // No interface at all. Kills cloud-metadata credential theft, crypto
    // mining, exfiltration and lateral movement in one flag.
    '--network', 'none',

    // --- privileges ----------------------------------------------------
    '--user', '65534:65534',                 // nobody, never root
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges:true',

    // --- filesystem ----------------------------------------------------
    // Read-only root, one small tmpfs for scratch. No bind mounts, so no
    // host path is reachable and .env simply does not exist in here.
    '--read-only',
    '--tmpfs', `/tmp:rw,noexec,nosuid,size=${s.tmpfsMb}m`,

    // --- resources: all six, not just CPU and RAM ----------------------
    '--memory', `${s.memoryMb}m`,
    '--memory-swap', `${s.memoryMb}m`,       // equal value disables swap, so a
                                             // memory hog is OOM-killed rather
                                             // than left thrashing the disk
    '--cpus', String(s.cpus),
    '--pids-limit', String(s.pidsLimit),     // fork bombs
    '--ulimit', 'nofile=256:256',            // fd exhaustion

    // Deliberately absent: -e, --env-file, -v, --mount, --privileged.
    // The container inherits no environment and sees no host path.
    s.image,
  ];
}

function kill(containerName) {
  spawn('docker', ['kill', containerName], { stdio: 'ignore' }).on('error', () => {});
}

/**
 * Scores the run here, outside the sandbox, from expected values the
 * submission never had access to. This is what makes a forged result useless:
 * to claim a pass, code must actually produce the right output.
 */
function scoreCases(cases, reported) {
  const rows = Array.isArray(reported) ? reported : [];
  return cases.map((testCase, i) => {
    const row = rows[i];
    if (!row || typeof row !== 'object') {
      return {
        index: i,
        passed: false,
        cpuMs: 0,
        output: null,
        error: 'sandbox reported no result for this case',
      };
    }
    const error = typeof row.error === 'string' ? row.error : null;
    const output = row.output ?? null;
    return {
      index: i,
      passed: error === null && isDeepStrictEqual(output, testCase.expected ?? null),
      cpuMs: Number.isFinite(row.cpuMs) ? row.cpuMs : 0,
      output,
      error,
    };
  });
}

/**
 * @returns {Promise<{verdict: string, passed?: number, total?: number,
 *                    results?: object[], stdout?: string, peakMemoryKb?: number,
 *                    wallMs: number, message?: string}>}
 */
export function runInSandbox({ code, cases, entrypoint = 'solve' }) {
  const s = config.sandbox;
  const containerName = `judge-${randomUUID().slice(0, 12)}`;

  // Per-run token the submission has to guess to even be considered. This is
  // defence in depth, not the boundary - code sharing the interpreter can in
  // principle dig it out. scoreCases() above is the actual protection.
  const nonce = randomBytes(16).toString('hex');
  const marker = `${SENTINEL}${nonce}:`;

  const payload = JSON.stringify({
    code,
    entrypoint,
    nonce,
    perCaseMs: s.perCaseMs,
    maxOutputBytes: s.maxOutputBytes,
    // Inputs only. Expected answers never enter the sandbox, so code running
    // in there cannot read them and echo them back as a forged result - it
    // has no way to know what a passing output even looks like.
    cases: cases.map((c) => ({ input: c.input ?? [] })),
  });

  // Host-side backstop. runner.py caps output too, but that cap lives inside
  // the sandbox and a submission can bypass it by writing to fd 1 directly.
  const hostOutputCap = s.maxOutputBytes * 4;

  return new Promise((resolve) => {
    const startedAt = Date.now();
    const child = spawn('docker', dockerArgs(containerName, s));

    let stdout = '';
    let stderr = '';
    let outputBytes = 0;
    let killReason = null;
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ...result, wallMs: Date.now() - startedAt });
    };

    // Enforced from outside the sandbox, where the code being timed cannot
    // reach it.
    const timer = setTimeout(() => {
      killReason = 'timeout';
      kill(containerName);
    }, s.wallClockMs);

    // One budget across both channels: the submission's own fd 1 is pointed at
    // stderr inside the sandbox, so flooding either must trip the same cap.
    const absorb = (chunk, append) => {
      outputBytes += chunk.length;
      if (outputBytes > hostOutputCap) {
        if (!killReason) {
          killReason = 'output_limit';
          kill(containerName);
        }
        return;
      }
      append(String(chunk));
    };

    child.stdout.on('data', (chunk) => absorb(chunk, (s) => { stdout += s; }));
    child.stderr.on('data', (chunk) => absorb(chunk, (s) => { stderr += s; }));

    child.on('error', (err) => {
      finish({ verdict: 'infra_error', message: `could not spawn docker: ${err.message}` });
    });

    child.on('close', (exitCode) => {
      // Nothing a submission can produce may escape this handler. An uncaught
      // throw here takes the worker process down with it.
      try {
        if (killReason === 'timeout') return finish({ verdict: 'time_limit_exceeded' });
        if (killReason === 'output_limit') return finish({ verdict: 'output_limit_exceeded' });

        // Last line bearing this run's marker. Lines the submission wrote
        // itself will not carry the token.
        const line = stdout
          .split('\n')
          .reverse()
          .find((l) => l.includes(marker));

        if (!line) {
          // SIGKILL with no report: the cgroup OOM killer.
          if (exitCode === 137) return finish({ verdict: 'memory_limit_exceeded' });

          // The runner never learned this run's token - it could not have been
          // started correctly. Genuinely our problem.
          if (exitCode === 70) {
            return finish({
              verdict: 'internal_error',
              message: 'runner started without a result token',
            });
          }

          // An unsigned sentinel on the diagnostic channel means the submission
          // wrote a result line itself. Name it for what it is.
          if (stderr.includes(SENTINEL) || stdout.includes(SENTINEL)) {
            return finish({
              verdict: 'sandbox_violation',
              message: 'submission wrote a forged result line instead of returning a value',
            });
          }

          // Exited cleanly having reported nothing: the runner was terminated
          // early, e.g. os._exit() from inside the submission.
          if (exitCode === 0) {
            return finish({
              verdict: 'sandbox_violation',
              message: 'submission exited without returning a result',
            });
          }

          // Non-zero exit with no report: the process died. Segfault in a C
          // extension, an explicit os._exit(n) - either way the submission's
          // process, not ours.
          return finish({
            verdict: 'runtime_error',
            message:
              stderr.slice(0, 2000) || `submission process exited with code ${exitCode}`,
          });
        }

        // Past this point the token matched, so the report came from our
        // runner. Anything wrong with it now is genuinely our bug.
        let report;
        try {
          report = JSON.parse(line.slice(line.indexOf(marker) + marker.length));
        } catch {
          return finish({ verdict: 'internal_error', message: 'unparseable result from runner' });
        }
        if (!report || typeof report !== 'object') {
          return finish({ verdict: 'internal_error', message: 'malformed result from runner' });
        }

        const stdoutText = typeof report.stdout === 'string' ? report.stdout : '';
        const peakMemoryKb = Number.isFinite(report.peakMemoryKb) ? report.peakMemoryKb : null;
        const base = { stdout: stdoutText, peakMemoryKb, total: cases.length };

        if (report.status === 'compile_error' || report.status === 'internal_error') {
          return finish({
            ...base,
            verdict: report.status,
            message: typeof report.message === 'string' ? report.message.slice(0, 4000) : '',
            results: [],
            passed: 0,
          });
        }

        if (!Array.isArray(report.results) || report.results.length !== cases.length) {
          return finish({
            ...base,
            verdict: 'internal_error',
            message: `runner returned ${report.results?.length ?? 0} results for ${cases.length} cases`,
            results: [],
            passed: 0,
          });
        }

        // Scored here, against expected values the sandbox was never given.
        // Any pass count the report claims is deliberately ignored.
        const results = scoreCases(cases, report.results);
        const passed = results.filter((r) => r.passed).length;
        const timedOut = results.some((r) => r.error?.startsWith('time limit'));
        const errored = results.some((r) => r.error && !r.error.startsWith('time limit'));

        return finish({
          ...base,
          verdict: timedOut
            ? 'time_limit_exceeded'
            : errored
              ? 'runtime_error'
              : passed === cases.length
                ? 'accepted'
                : 'wrong_answer',
          results,
          passed,
          truncated: Boolean(report.truncated),
        });
      } catch (err) {
        return finish({
          verdict: 'internal_error',
          message: `result handling failed: ${err.message}`,
        });
      }
    });

    // The container can exit before we finish writing (a submission that reads
    // nothing, for instance). That EPIPE is expected, not an error.
    child.stdin.on('error', () => {});
    child.stdin.end(payload);
  });
}
