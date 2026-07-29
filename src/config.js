import 'dotenv/config';

const runtime = process.env.SANDBOX_RUNTIME ?? 'runc';
const baseMemoryMb = Number(process.env.SANDBOX_MEMORY_MB ?? 256);

// gVisor's Sentry runs inside the container's cgroup, so it eats 30-50MB of
// whatever limit you set. Without this bump, solutions that passed under runc
// start getting OOM-killed the day you flip the runtime.
const memoryMb = runtime === 'runsc' ? baseMemoryMb + 64 : baseMemoryMb;

export const config = {
  port: Number(process.env.PORT ?? 3000),
  redis: {
    host: process.env.REDIS_HOST ?? '127.0.0.1',
    port: Number(process.env.REDIS_PORT ?? 6379),
  },
  queueName: 'judge',
  workerConcurrency: Number(process.env.WORKER_CONCURRENCY ?? 4),

  limits: {
    maxCodeBytes: 64 * 1024,
    maxCases: 200,
    submissionsPerMinute: 20,
  },

  sandbox: {
    image: process.env.SANDBOX_IMAGE ?? 'pyjudge-sandbox:1',
    runtime,
    memoryMb,
    cpus: process.env.SANDBOX_CPUS ?? '1',
    pidsLimit: 64,
    tmpfsMb: 32,
    // Hard kill for the whole submission, enforced from outside the sandbox.
    // Never trust a timer that lives in the same process as the code it limits.
    wallClockMs: Number(process.env.SANDBOX_WALL_MS ?? 10_000),
    // Soft, per-test-case. Only there so we can report *which* case hung.
    perCaseMs: Number(process.env.SANDBOX_PER_CASE_MS ?? 2_000),
    maxOutputBytes: 64 * 1024,
  },
};

// Two sample problems so the MVP is runnable immediately. In a real system
// these live in a database keyed by problem id.
export const PROBLEMS = {
  'two-sum': {
    entrypoint: 'solve',
    cases: [
      { input: [[2, 7, 11, 15], 9], expected: [0, 1] },
      { input: [[3, 2, 4], 6], expected: [1, 2] },
      { input: [[3, 3], 6], expected: [0, 1] },
    ],
  },
  'reverse-string': {
    entrypoint: 'solve',
    cases: [
      { input: ['hello'], expected: 'olleh' },
      { input: [''], expected: '' },
      { input: ['a'], expected: 'a' },
    ],
  },
};
