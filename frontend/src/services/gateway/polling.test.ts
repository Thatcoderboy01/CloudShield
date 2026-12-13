import { afterEach, describe, expect, it, vi } from "vitest";
import { createPollingScheduler } from "./polling";

afterEach(() => {
  vi.useRealTimers();
});

describe("gateway polling scheduler", () => {
  it("coalesces overlapping refreshes and stops its timer on cleanup", async () => {
    vi.useFakeTimers();
    const releases: (() => void)[] = [];
    const task = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          releases.push(resolve);
        }),
    );
    const scheduler = createPollingScheduler(task, 1_000, vi.fn());
    const first = scheduler.trigger();
    const duplicate = scheduler.trigger();
    await Promise.resolve();

    expect(duplicate).toBe(first);
    expect(task).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(3_000);
    expect(task).toHaveBeenCalledTimes(1);

    releases[0]();
    await first;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(task).toHaveBeenCalledTimes(2);

    scheduler.stop();
    releases[1]();
    await Promise.resolve();
    await vi.advanceTimersByTimeAsync(5_000);
    expect(task).toHaveBeenCalledTimes(2);
  });

  it("does not make requests while the page is inactive", async () => {
    vi.useFakeTimers();
    const task = vi.fn(async () => undefined);
    const scheduler = createPollingScheduler(task, 1_000, vi.fn(), () => false);
    await vi.advanceTimersByTimeAsync(4_000);
    expect(task).not.toHaveBeenCalled();
    scheduler.stop();
  });
});
