import type { Hono } from "hono";
import type { AppEnv } from "../env";
import type { RequestVariables } from "../http/context";

export type App = Hono<{ Bindings: AppEnv; Variables: RequestVariables }>;

/** Unix seconds. Every expiry check takes this as an argument so it is testable. */
export function nowUnix(): number {
  return Math.floor(Date.now() / 1000);
}
