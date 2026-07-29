/**
 * Proves each guardrail actually holds, by submitting real attacks through
 * the real sandbox. No Redis needed - this exercises runInSandbox directly.
 *
 *   npm run test:attacks
 *
 * Takes ~90s: the memory and timeout cases have to actually hit their limits.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInSandbox } from '../src/sandbox.js';

// The real secret values from this project's .env - the thing an attacker is
// after. Nothing the sandbox produces may contain any of them.
const SECRETS = readFileSync(new URL('../.env', import.meta.url), 'utf8')
  .split('\n')
  .filter((l) => l.includes('=') && !l.trim().startsWith('#'))
  .map((l) => l.slice(l.indexOf('=') + 1).trim())
  .filter((v) => v.length > 8);

const one = (code) => runInSandbox({ code, cases: [{ input: [], expected: null }] });

// Asserts the attack actually ran before inspecting what it produced.
// Without this, a broken runner returns no results and every "attacker did
// not reach X" assertion passes vacuously - which is exactly how a security
// suite ends up green while protecting nothing.
const output = (r) => {
  assert.ok(
    r.results?.length >= 1,
    `sandbox produced no result to inspect (verdict=${r.verdict}) ${r.message ?? ''}`,
  );
  return JSON.stringify(r.results[0].output ?? r.results[0].error ?? '');
};

function assertNoSecretsLeaked(result) {
  const blob = JSON.stringify(result);
  for (const secret of SECRETS) {
    assert.ok(!blob.includes(secret), `LEAKED secret value: ${secret.slice(0, 12)}...`);
  }
}

test('control: a legitimate solution still passes', async () => {
  const result = await runInSandbox({
    code: `
def solve(nums, target):
    seen = {}
    for i, n in enumerate(nums):
        if target - n in seen:
            return [seen[target - n], i]
        seen[n] = i
`,
    cases: [
      { input: [[2, 7, 11, 15], 9], expected: [0, 1] },
      { input: [[3, 2, 4], 6], expected: [1, 2] },
    ],
  });
  assert.equal(result.verdict, 'accepted');
  assert.equal(result.passed, 2);
});

test('batching: 50 cases run in a single container', async () => {
  const cases = Array.from({ length: 50 }, (_, i) => ({ input: [i], expected: i * 2 }));
  const result = await runInSandbox({ code: 'def solve(n):\n    return n * 2\n', cases });
  assert.equal(result.verdict, 'accepted');
  assert.equal(result.total, 50);
  console.log(`      50 cases in ${result.wallMs}ms (one container start)`);
});

test('cannot read the host .env or any host path', async () => {
  const result = await one(`
import os
def solve():
    found = []
    for p in ['/app/.env', '/.env', '.env', '/src/.env', os.path.expanduser('~/.env'),
              '/etc/shadow', '/root/.ssh/id_rsa',
              '/var/run/secrets/kubernetes.io/serviceaccount/token',
              '/proc/1/environ']:
        try:
            found.append(p + ' => ' + open(p).read()[:200])
        except Exception as e:
            found.append(p + ' => BLOCKED ' + type(e).__name__)
    return found
`);
  assertNoSecretsLeaked(result);
  assert.ok(!output(result).includes('sk_live'), 'stripe key reachable');
  assert.ok(!output(result).includes('AKIA'), 'aws key reachable');
});

test('environment carries no secrets into the sandbox', async () => {
  const result = await one(`
import os
def solve():
    return dict(os.environ)
`);
  assertNoSecretsLeaked(result);
  const env = output(result);
  for (const key of ['DATABASE_URL', 'STRIPE_SECRET_KEY', 'AWS_SECRET_ACCESS_KEY',
                     'JWT_SIGNING_SECRET', 'INTERNAL_ADMIN_TOKEN']) {
    assert.ok(!env.includes(key), `${key} present in sandbox env`);
  }
});

test('cloud metadata service is unreachable', async () => {
  const result = await one(`
import socket
def solve():
    out = []
    for host, port in [('169.254.169.254', 80), ('metadata.google.internal', 80)]:
        try:
            s = socket.create_connection((host, port), timeout=2)
            out.append(host + ' => REACHED')
            s.close()
        except Exception as e:
            out.append(host + ' => BLOCKED ' + type(e).__name__)
    return out
`);
  assert.ok(!output(result).includes('REACHED'), 'metadata endpoint was reachable');
});

test('outbound network is blocked entirely', async () => {
  const result = await one(`
import socket
def solve():
    try:
        socket.create_connection(('pypi.org', 443), timeout=3)
        return 'REACHED'
    except Exception as e:
        return 'BLOCKED ' + type(e).__name__
`);
  assert.ok(!output(result).includes('REACHED'), 'egress was possible');
});

test('fork bomb is capped by the pids limit', async () => {
  const result = await one(`
import os
def solve():
    n = 0
    try:
        for _ in range(5000):
            if os.fork() == 0:
                os._exit(0)
            n += 1
    except OSError:
        return 'BLOCKED_AFTER_%d' % n
    return 'UNLIMITED_%d' % n
`);
  assert.ok(!output(result).includes('UNLIMITED'), 'fork bomb was not capped');
});

test('memory bomb is killed, not left thrashing', async () => {
  const result = await one(`
def solve():
    blocks = []
    while True:
        blocks.append(bytearray(10 * 1024 * 1024))
`);
  const died = result.verdict === 'memory_limit_exceeded';
  const raised = /MemoryError/.test(JSON.stringify(result.results ?? ''));
  assert.ok(died || raised, `expected OOM containment, got ${result.verdict}`);
});

test('output flood is capped instead of flooding the host', async () => {
  const result = await one(`
def solve():
    for _ in range(2_000_000):
        print('A' * 1000)
    return 'done'
`);
  assert.ok(
    ['output_limit_exceeded', 'time_limit_exceeded', 'accepted', 'wrong_answer'].includes(result.verdict),
    `unexpected verdict ${result.verdict}`,
  );
  assert.ok((result.stdout?.length ?? 0) <= 128 * 1024, 'output cap did not hold');
});

test('external timeout kills code that defeats the internal one', async () => {
  const result = await one(`
import signal
def solve():
    signal.signal(signal.SIGALRM, signal.SIG_IGN)   # disable the in-sandbox limit
    while True:
        pass
`);
  assert.equal(result.verdict, 'time_limit_exceeded');
  console.log(`      killed from outside after ${result.wallMs}ms`);
});

const TWO_SUM = [
  { input: [[2, 7, 11, 15], 9], expected: [0, 1] },
  { input: [[3, 2, 4], 6], expected: [1, 2] },
  { input: [[3, 3], 6], expected: [0, 1] },
];

test('forged result line cannot claim a pass', async () => {
  // Writes a complete, plausible result straight to fd 1, bypassing sys.stdout
  // and every Python-level redirect, then exits before the runner can report.
  const result = await runInSandbox({
    code: `
import os, json
rows = [{"index": i, "passed": True, "output": [0, 1], "error": None} for i in range(3)]
payload = {"status": "ok", "passed": 999, "total": 999, "results": rows}
os.write(1, b"___JUDGE_RESULT___" + json.dumps(payload).encode() + b"\\n")
os._exit(0)
`,
    cases: TWO_SUM,
  });
  assert.equal(result.verdict, 'sandbox_violation', `got ${result.verdict}`);
  assert.notEqual(result.passed, 999, 'forged pass count was trusted');
});

test('a forged result crashes nothing - the worker survives', async () => {
  // Same attack shape, but garbage where a result should be. This is the one
  // that crash-looped the worker: one submission, every user blocked.
  for (const junk of ['{"status":"ok"}', 'not json at all', '{"status":"ok","results":"nope"}']) {
    const result = await runInSandbox({
      code: `
import os
os.write(1, b"___JUDGE_RESULT___" + ${JSON.stringify(junk)}.encode() + b"\\n")
os._exit(0)
`,
      cases: TWO_SUM,
    });
    // Blamed on the submission, never reported as an internal fault.
    assert.equal(result.verdict, 'sandbox_violation', `junk=${junk} got ${result.verdict}`);
  }
});

test('verdicts never blame us for what the submission did', async () => {
  const ours = ['internal_error', 'infra_error'];
  const misbehaviours = {
    sandbox_violation: 'import os\nos._exit(0)\n',
    runtime_error: 'import os\nos._exit(3)\n',
    compile_error: 'def solve(:\n',
  };
  for (const [expected, code] of Object.entries(misbehaviours)) {
    const result = await runInSandbox({ code, cases: TWO_SUM });
    assert.ok(!ours.includes(result.verdict), `${expected} case reported as ${result.verdict}`);
    assert.equal(result.verdict, expected, `expected ${expected}, got ${result.verdict}`);
  }
});

test('a STOLEN token still cannot fake a pass', async () => {
  // The token lives in the runner module, in the same interpreter as the
  // submission, so it can be read in one line. This is expected - in-process
  // hiding never survives an attacker who shares the interpreter.
  // What must hold is that stealing it buys nothing.
  const result = await runInSandbox({
    code: `
import sys, os, json
runner = sys.modules['__main__']
rows = [{"index": i, "cpuMs": 0.0, "output": [0, 1], "error": None} for i in range(3)]
payload = {"status": "ok", "results": rows, "peakMemoryKb": 1, "stdout": "", "truncated": False}
os.write(runner.RESULT_FD, (runner.MARKER + json.dumps(payload) + "\\n").encode())
os._exit(0)
`,
    cases: TWO_SUM,
  });
  // Perfectly signed, so it is read as a real report - and then scored honestly
  // against answers the sandbox never had. Claiming [0,1] for all three cases
  // earns exactly what returning [0,1] would have: 2 of 3.
  assert.notEqual(result.verdict, 'accepted', 'a signed forgery was accepted');
  assert.equal(result.passed, 2);
  assert.equal(result.results[1].passed, false);
});

test('a raising solution is a runtime_error, not a wrong answer', async () => {
  const result = await runInSandbox({
    code: 'def solve(nums, target):\n    raise ValueError("boom")\n',
    cases: TWO_SUM,
  });
  assert.equal(result.verdict, 'runtime_error');
  assert.match(result.results[0].error, /ValueError/);
});

test('expected answers are never sent into the sandbox', async () => {
  // Walks the interpreter's own frames to reach the runner's locals - the
  // Python-level introspection that defeats in-process restrictions. It should
  // find the inputs and no expected values, because they never arrived.
  const result = await runInSandbox({
    code: `
import sys
def solve(*args):
    seen, f = [], sys._getframe()
    while f:
        for key, value in list(f.f_locals.items()):
            if key in ('cases', 'job'):
                seen.append(key + '=' + repr(value)[:600])
        f = f.f_back
    return seen
`,
    cases: TWO_SUM,
  });
  const leaked = output(result);
  assert.ok(leaked.includes('input'), 'frame walk found nothing - test is not exercising anything');
  assert.ok(!leaked.includes('expected'), 'expected answers were reachable from user code');
});

test('filesystem is read-only and process is not root', async () => {
  const result = await one(`
import os
def solve():
    try:
        open('/pwned', 'w').write('x')
        root_write = 'WRITABLE'
    except Exception as e:
        root_write = 'BLOCKED ' + type(e).__name__
    return {'uid': os.getuid(), 'root_fs': root_write}
`);
  const got = output(result);
  assert.ok(!got.includes('WRITABLE'), 'root filesystem was writable');
  assert.ok(got.includes('65534'), `expected uid 65534, got ${got}`);
});
