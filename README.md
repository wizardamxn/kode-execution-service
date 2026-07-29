# pyjudge

Queue-based judge that runs untrusted Python in a hardened, single-use sandbox.

```
POST /submit ──> BullMQ (Redis) ──> worker ──> docker run (locked down) ──> verdict
     202 + id                                                                  │
GET /submissions/:id <────────────────────────────────────────────────────────┘
```

Async by design. Submitting returns immediately and the client polls, so a
traffic spike lengthens the queue instead of falling over. You provision for
average load, not instantaneous peak.

## Files

```
src/config.js     limits, runtime selection, sample problems
src/sandbox.js    the ONLY place that knows how code executes  <- swap point
src/queue.js      BullMQ queue
src/worker.js     stateless judge worker
src/api.js        Express API + rate limiting (never touches Docker)
sandbox/Dockerfile
sandbox/runner.py all test cases in one interpreter, capped output
test/attacks.js   proves each guardrail holds
```

## Run

```bash
npm install
npm run build:sandbox      # build the Python sandbox image
npm run redis              # docker compose up -d
npm run worker             # terminal 1
npm run api                # terminal 2
npm run test:attacks       # ~40s, 11 tests
```

```bash
curl -X POST localhost:3000/submit -H 'content-type: application/json' \
  -d '{"problemId":"two-sum","code":"def solve(nums, target):\n    seen={}\n    for i,n in enumerate(nums):\n        if target-n in seen: return [seen[target-n], i]\n        seen[n]=i\n"}'

curl localhost:3000/submissions/1
```

## Verdicts

Every verdict names who is responsible, so a log line is never ambiguous about
whether the submission misbehaved or we did.

| Verdict | Meaning |
|---|---|
| `accepted` | every case matched |
| `wrong_answer` | ran clean, output did not match |
| `runtime_error` | a case raised, or the process died |
| `compile_error` | would not load, or defined no entrypoint |
| `time_limit_exceeded` | soft per-case limit, or the external wall-clock kill |
| `memory_limit_exceeded` | OOM-killed by the cgroup |
| `output_limit_exceeded` | flooded stdout/stderr |
| `sandbox_violation` | forged a result line, or terminated the runner early |
| `internal_error` | **our** runner misbehaved |
| `infra_error` | **our** sandbox would not start (job is retried) |

The last two are the only ones that mean "our fault", and nothing a submission
does can produce either. `test/attacks.js` asserts that directly — an attack
being reported as an internal fault is itself a test failure, because it sends
you debugging your own code when nothing of yours is broken.

## What's enforced

| Threat | Control | Where |
|---|---|---|
| Cloud credential theft, mining, exfiltration | `--network none` | sandbox.js |
| Reading `.env` / host secrets | no bind mounts, no env passed, `--read-only` | sandbox.js |
| Running as root | `--user 65534`, `--cap-drop ALL`, `no-new-privileges` | sandbox.js |
| Memory bomb | `--memory` with swap disabled (OOM kill, not thrash) | sandbox.js |
| CPU hog | `--cpus` | sandbox.js |
| Fork bomb | `--pids-limit 64` | sandbox.js |
| Disk fill | `--read-only` + size-capped tmpfs | sandbox.js |
| fd exhaustion | `--ulimit nofile` | sandbox.js |
| Output flood | capped in-sandbox **and** host-side | runner.py + sandbox.js |
| Infinite loop | wall-clock kill from **outside** the sandbox | sandbox.js |
| Cross-user contamination | one container per submission, `--rm` | sandbox.js |
| Denial of wallet | per-IP rate limit | api.js |
| RCE in web tier -> host | API only enqueues; it never talks to Docker | api.js |
| **Forged verdict** | host scores the run; expected answers never enter the sandbox | sandbox.js |
| **Malformed result crashing the worker** | every result path is validated and non-throwing | sandbox.js |

Code arrives over **stdin**, so nothing is ever written to a host path and no
mount exists to escape through.

All 16 attack tests pass, including a control test proving legitimate code
still runs — without it, a broken runner makes every security assertion pass
vacuously on empty output.

### The result channel is untrusted

A submission shares a stdout file descriptor with `runner.py`, so it can write
whatever it likes on the channel the host reads results from:

```python
os.write(1, b"___JUDGE_RESULT___" + json.dumps({"passed": 999}).encode())
os._exit(0)
```

Three layers answer this, in order of how much they matter:

1. **The host scores the run.** `scoreCases()` compares reported outputs
   against expected values, and ignores whatever the sandbox claims about its
   own pass count. A verdict is never taken on trust.
2. **Expected answers never enter the sandbox.** Only inputs are sent, so code
   in there cannot learn what a passing output looks like — the frame-walking
   test proves this holds against interpreter introspection.
3. **Per-run random token** in the result marker, and fd 1 redirected to
   `/dev/null`, so a forged line is not even considered. Defence in depth;
   code sharing the interpreter could in principle dig the token out.

Layer 1 is the load-bearing one, because it works outside the sandbox on data
the submission never controls. Layers 2 and 3 raise the cost of trying.

## Switching the isolation boundary

`src/sandbox.js` is the only file that knows how code runs. Everything else
calls `runInSandbox()`.

**gVisor** (adds a second wall; ~10x smaller kernel surface) — Linux only,
not available on Docker Desktop for Windows:

```bash
SANDBOX_RUNTIME=runsc npm run worker
```

`config.js` automatically adds 64MB to the memory limit when this is set,
because gVisor's Sentry runs inside the container's cgroup and would
otherwise eat into the submission's budget.

**Firecracker / isolate** — rewrite `runInSandbox()`; nothing else changes.

## Known gaps before production

1. **No warm pool.** Every submission pays ~500ms of container start. The fix
   is a pool of pre-started sandboxes handed out one-shot and destroyed —
   this is the single biggest latency win available and the intended next step.
2. **Default runtime is `runc`.** Boundary is the host kernel. Switch to
   `runsc` on Linux before opening to the public.
3. **Blast radius not configured.** Worker hosts need near-zero cloud
   permissions, an isolated subnet, and IMDSv2 with hop limit 1, so that an
   escape lands on an empty disposable box.
4. **Rate limit is per-IP and in-memory.** Move to per-user, backed by Redis,
   once there are accounts.
5. **No result cache.** Hash code + problem id to skip re-judging duplicates.
6. **`trust proxy` is unset.** Configure it before running behind a load
   balancer or the rate limiter will see one IP.
