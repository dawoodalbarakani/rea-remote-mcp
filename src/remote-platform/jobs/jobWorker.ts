import { setTimeout as delay } from "node:timers/promises";
import type { RemoteJob } from "./jobRepository.js";
import { JobRepository } from "./jobRepository.js";

export interface JobExecutionContext {
  readonly signal: AbortSignal;
}

export interface JobExecutor {
  execute(job: RemoteJob, context: JobExecutionContext): Promise<void>;
}

export interface JobWorkerOptions {
  readonly concurrency?: number;
  readonly pollIntervalMs?: number;
  readonly jobTimeoutMs?: number;
  readonly cancellationPollMs?: number;
}

export class JobWorker {
  readonly #concurrency: number;
  readonly #pollIntervalMs: number;
  readonly #jobTimeoutMs: number;
  readonly #cancellationPollMs: number;

  constructor(
    private readonly jobs: JobRepository,
    private readonly executor: JobExecutor,
    options: JobWorkerOptions = {},
  ) {
    this.#concurrency = Math.max(1, Math.min(Math.trunc(options.concurrency ?? 2), 8));
    this.#pollIntervalMs = Math.max(100, Math.min(options.pollIntervalMs ?? 500, 10_000));
    this.#jobTimeoutMs = Math.max(1_000, Math.min(options.jobTimeoutMs ?? 15 * 60_000, 24 * 60 * 60_000));
    this.#cancellationPollMs = Math.max(100, Math.min(options.cancellationPollMs ?? 500, 10_000));
  }

  async run(signal: AbortSignal): Promise<void> {
    while (!signal.aborted) {
      const results = await Promise.all(
        Array.from({ length: this.#concurrency }, () => this.#runOne(signal)),
      );
      if (!results.some(Boolean)) {
        try {
          await delay(this.#pollIntervalMs, undefined, { signal });
        } catch {
          if (!signal.aborted) throw new Error("Job worker polling failed");
        }
      }
    }
  }

  async #runOne(shutdownSignal: AbortSignal): Promise<boolean> {
    if (shutdownSignal.aborted) return false;
    const job = this.jobs.claimNext();
    if (!job) return false;

    const controller = new AbortController();
    let timedOut = false;
    let cancellationRequested = false;
    const abortForShutdown = (): void => controller.abort(shutdownSignal.reason);
    const rejectOnAbort = (): void => {
      // The race below enforces deadlines even when an executor ignores AbortSignal.
    };
    shutdownSignal.addEventListener("abort", abortForShutdown, { once: true });
    controller.signal.addEventListener("abort", rejectOnAbort, { once: true });

    const aborted = new Promise<never>((_resolve, reject) => {
      const rejectExecution = (): void =>
        reject(controller.signal.reason instanceof Error
          ? controller.signal.reason
          : new Error("Job execution aborted"));
      controller.signal.addEventListener("abort", rejectExecution, { once: true });
      if (controller.signal.aborted) rejectExecution();
    });

    const timeout = setTimeout(() => {
      timedOut = true;
      controller.abort(new Error("Job execution timed out"));
    }, this.#jobTimeoutMs);
    const cancellationPoll = setInterval(() => {
      try {
        if (this.jobs.isCancellationRequested(job.id)) {
          cancellationRequested = true;
          controller.abort(new Error("Job cancellation requested"));
        }
      } catch {
        controller.abort(new Error("Job state could not be checked"));
      }
    }, this.#cancellationPollMs);

    try {
      await Promise.race([this.executor.execute(job, { signal: controller.signal }), aborted]);
      if (timedOut) {
        this.jobs.finish(job.id, {
          status: "failed",
          errorCode: "JOB_TIMEOUT",
          errorSummary: "Job exceeded its execution time limit",
        });
      } else if (cancellationRequested || shutdownSignal.aborted) {
        this.jobs.finish(job.id, { status: "cancelled" });
      } else {
        this.jobs.finish(job.id, { status: "succeeded" });
      }
    } catch (error) {
      if (timedOut) {
        this.jobs.finish(job.id, {
          status: "failed",
          errorCode: "JOB_TIMEOUT",
          errorSummary: "Job exceeded its execution time limit",
        });
      } else if (cancellationRequested || shutdownSignal.aborted) {
        this.jobs.finish(job.id, { status: "cancelled" });
      } else {
        const message = error instanceof Error ? error.message : "Execution failed";
        this.jobs.finish(job.id, {
          status: "failed",
          errorCode: "JOB_EXECUTION_FAILED",
          errorSummary: message.slice(0, 1000),
        });
      }
    } finally {
      clearTimeout(timeout);
      clearInterval(cancellationPoll);
      shutdownSignal.removeEventListener("abort", abortForShutdown);
      controller.signal.removeEventListener("abort", rejectOnAbort);
    }
    return true;
  }
}
