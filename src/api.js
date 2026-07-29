/**
 * Submission API.
 *
 * This process may hold secrets. It never touches Docker - it only puts jobs
 * on a queue. An RCE here therefore does not hand anyone the ability to start
 * containers on the host, which is the failure mode that turns a web bug into
 * a full compromise.
 *
 * Submissions are async by design: submit returns immediately, the client
 * polls. That decoupling is what lets you provision for average load instead
 * of instantaneous peak.
 */

import express from 'express';
import rateLimit from 'express-rate-limit';
import { config, PROBLEMS } from './config.js';
import { judgeQueue } from './queue.js';

const app = express();
app.use(express.json({ limit: '128kb' }));

const submitLimiter = rateLimit({
  windowMs: 60_000,
  limit: config.limits.submissionsPerMinute,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'too many submissions, slow down' },
});

app.get('/health', (_req, res) => res.json({ ok: true }));

app.get('/problems', (_req, res) =>
  res.json(
    Object.entries(PROBLEMS).map(([id, p]) => ({
      id,
      entrypoint: p.entrypoint,
      cases: p.cases.length,
    })),
  ),
);

app.post('/submit', submitLimiter, async (req, res) => {
  const { code, problemId, cases: rawCases } = req.body ?? {};

  if (typeof code !== 'string' || code.length === 0) {
    return res.status(400).json({ error: 'code must be a non-empty string' });
  }
  if (Buffer.byteLength(code) > config.limits.maxCodeBytes) {
    return res.status(413).json({ error: 'code too large' });
  }

  let cases;
  let entrypoint = 'solve';

  if (problemId) {
    const problem = PROBLEMS[problemId];
    if (!problem) return res.status(404).json({ error: 'unknown problemId' });
    ({ cases, entrypoint } = problem);
  } else if (Array.isArray(rawCases)) {
    if (rawCases.length === 0 || rawCases.length > config.limits.maxCases) {
      return res.status(400).json({ error: `cases must be 1..${config.limits.maxCases}` });
    }
    cases = rawCases;
  } else {
    return res.status(400).json({ error: 'provide either problemId or cases[]' });
  }

  // All cases go into ONE job, so they share a single container start and a
  // single interpreter. 100 cases cost one sandbox, not 100.
  const job = await judgeQueue.add('submission', { code, cases, entrypoint });

  res.status(202).json({ submissionId: job.id, status: 'queued' });
});

app.get('/submissions/:id', async (req, res) => {
  const job = await judgeQueue.getJob(req.params.id);
  if (!job) return res.status(404).json({ error: 'not found' });

  const state = await job.getState();
  if (state === 'completed') return res.json({ status: 'completed', result: job.returnvalue });
  if (state === 'failed') return res.json({ status: 'failed', error: job.failedReason });
  return res.json({ status: state });
});

app.listen(config.port, () => {
  console.log(`api up on :${config.port}`);
});
