/** Cloudflare Worker entry: every request goes to one Durable Object that owns
 *  the whole store, so long polls, rate windows and channel state share memory
 *  exactly as they did in the single Node process. */

import { DurableObject } from "cloudflare:workers";
import { createApp } from "./app.js";
import { attachStorage, flushStore } from "./persist.js";
import { store } from "./store.js";
import LLMS_TXT from "../llms.txt";

/** Minimum delay when an item is already due, avoiding tight re-arm loops. */
const MIN_ALARM_DELAY_MS = 1_000;
/** Forward slack so frequent idle-TTL touch updates don't rewrite setAlarm() on
 *  every poll; earlier expiries still reschedule immediately. */
const RESCHEDULE_FORWARD_SLACK_MS = 60_000;

export class FleetingChat extends DurableObject<Env> {
  private readonly app = createApp(LLMS_TXT);
  private scheduledAlarmAt: number | null = null;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // A StoreIntegrityError here (wrong or missing STORE_ENCRYPTION_KEY) fails
    // every request instead of serving over data that could not be read.
    ctx.blockConcurrencyWhile(async () => {
      attachStorage(store, ctx.storage.kv);
      this.scheduledAlarmAt = await ctx.storage.getAlarm();
      this.persist();
    });
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      return await this.app.fetch(request);
    } finally {
      this.persist();
    }
  }

  override async alarm(): Promise<void> {
    this.scheduledAlarmAt = null;
    store.sweep();
    this.persist();
  }

  /** Save what changed before the response leaves, and schedule the next sweep
   *  for the earliest actual expiration timestamp instead of polling. */
  private persist(): void {
    flushStore(store);
    const next = store.nextExpiryAt();
    if (next === null) {
      if (this.scheduledAlarmAt !== null) {
        this.scheduledAlarmAt = null;
        void this.ctx.storage.deleteAlarm();
      }
      return;
    }
    const target = Math.max(next, Date.now() + MIN_ALARM_DELAY_MS);
    if (
      this.scheduledAlarmAt === null ||
      target < this.scheduledAlarmAt ||
      target - this.scheduledAlarmAt >= RESCHEDULE_FORWARD_SLACK_MS
    ) {
      this.scheduledAlarmAt = target;
      void this.ctx.storage.setAlarm(target);
    }
  }
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    const id = env.CHAT.idFromName("global");
    return env.CHAT.get(id, { locationHint: "enam" }).fetch(request);
  },
} satisfies ExportedHandler<Env>;
