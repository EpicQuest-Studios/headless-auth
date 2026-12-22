import type { AppDeps } from "../app.js";

/** Send what a request has just queued. Call it after the commit; the timer picks up the rest. */
export function kickOutboxes(deps: Pick<AppDeps, "emailOutbox" | "eventOutbox">): void {
  deps.emailOutbox!.kick();
  deps.eventOutbox!.kick();
}
