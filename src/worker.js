/**
 * Stateless judge worker.
 *
 * Deployment note: in production this process runs on a machine that holds no
 * secrets, has near-zero cloud permissions and sits in an isolated subnet.
 * That is what keeps a sandbox escape boring - the attacker lands on an empty
 * disposable box. Because it is stateless, it is also safe to run on spot
 * instances: an interruption just requeues the job.
 */

import { Worker } from 'bullmq';
import { config } from './config.js';
import { runInSandbox } from './sandbox.js';

const worker = new Worker(
  config.queueName,
  async (job) => {
    const { code, cases, entrypoint } = job.data;
    const result = await runInSandbox({ code, cases, entrypoint });

    // Infra failures throw so BullMQ retries them. Verdicts about the user's
    // code are results, and must not be retried.
    if (result.verdict === 'infra_error') throw new Error(result.message);
    return result;
  },
  { connection: config.redis, concurrency: config.workerConcurrency },
);

worker.on('completed', (job, result) => {
  console.log(`[done] ${job.id} ${result.verdict} ${result.wallMs}ms`);
});
worker.on('failed', (job, err) => {
  console.error(`[fail] ${job?.id} ${err.message}`);
});

console.log(
  `worker up | queue=${config.queueName} concurrency=${config.workerConcurrency} ` +
    `runtime=${config.sandbox.runtime} mem=${config.sandbox.memoryMb}MB`,
);

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, async () => {
    console.log('draining...');
    await worker.close();
    process.exit(0);
  });
}
