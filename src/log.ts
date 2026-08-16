/**
 * Structured logging.
 *
 * Workers Observability ingests `console.log`, so a log line is a single JSON
 * object with stable field names that a query can filter on.
 *
 * What must never appear here: authorization codes, access tokens, JWTs,
 * tickets, verifiers, challenges, whole state or session ids, private keys,
 * shared secrets, client secrets, and raw provider profile bodies. Where a value
 * needs correlating, log `shortTag()` of it instead — eight hex characters is
 * enough to follow one flow through a query and far too little to reverse.
 */

export interface LogFields {
  event: string;
  requestId?: string;
  route?: string;
  method?: string;
  status?: number;
  outcome?: string;
  provider?: string;
  durationMs?: number;
  cfRay?: string;
  sessionTag?: string;
  reason?: string;
  stage?: string;
  providerStatus?: number;
  [field: string]: unknown;
}

export function logEvent(fields: LogFields): void {
  console.log(JSON.stringify(fields));
}

export function logError(fields: LogFields): void {
  console.error(JSON.stringify(fields));
}
