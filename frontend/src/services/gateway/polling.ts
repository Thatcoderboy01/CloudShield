export interface PollingScheduler {
  trigger: () => Promise<void>;
  stop: () => void;
}

export function createPollingScheduler(
  task: () => Promise<void>,
  intervalMs: number,
  onError: (error: unknown) => void,
  canRun: () => boolean = () => true,
): PollingScheduler {
  let stopped = false;
  let inFlight: Promise<void> | null = null;

  const trigger = (): Promise<void> => {
    if (stopped || !canRun()) return Promise.resolve();
    if (inFlight) return inFlight;

    inFlight = Promise.resolve()
      .then(task)
      .finally(() => {
        inFlight = null;
      });
    return inFlight;
  };

  const runScheduled = () => {
    void trigger().catch(onError);
  };
  const timer = setInterval(runScheduled, intervalMs);
  runScheduled();

  return {
    trigger,
    stop: () => {
      stopped = true;
      clearInterval(timer);
    },
  };
}
