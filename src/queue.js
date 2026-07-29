import { Queue } from 'bullmq';
import { config } from './config.js';

export const judgeQueue = new Queue(config.queueName, {
  connection: config.redis,
  defaultJobOptions: {
    // Retries cover infra failures only - a worker being killed mid-job puts
    // the submission back on the queue. Timeouts and wrong answers are
    // returned as results, not thrown, so they are never retried.
    attempts: 2,
    backoff: { type: 'fixed', delay: 1000 },
    removeOnComplete: { age: 3600, count: 5000 },
    removeOnFail: { age: 3600, count: 1000 },
  },
});
