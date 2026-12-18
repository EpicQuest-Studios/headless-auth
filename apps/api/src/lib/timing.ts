import { randomInt } from "node:crypto";

/**
 * Pad an endpoint's response latency to at least `minMs + rand[0..jitterMs]`
 * so lookup-hit vs lookup-miss paths reveal no coarse database timing signal.
 */
export async function equalizeTiming(
  startedAtMs: number,
  minMs = 25,
  jitterMs = 10,
): Promise<void> {
  const targetMs = minMs + randomInt(0, jitterMs + 1);
  const remaining = targetMs - (performance.now() - startedAtMs);
  if (remaining > 0) {
    await new Promise<void>((resolve) => setTimeout(resolve, remaining));
  }
}
