/**
 * Rate limiting: abuse damping, nothing more.
 *
 * These counters are per Cloudflare location and eventually consistent, so a
 * client able to reach several locations gets several times the nominal budget.
 * That is acceptable for what this is — a damper on floods — and unacceptable as
 * an authorization or accounting input, so nothing here ever decides whether a
 * caller *may* do something, only whether it is asking too often.
 *
 * A missing or failing binding **allows** the request. Losing the damper is a
 * degradation; refusing every login because a counter is unavailable would be an
 * outage.
 */

/** The client address Cloudflare observed. Never read from a client-supplied header. */
export function clientIp(request: Request): string {
  return request.headers.get("cf-connecting-ip") ?? "unknown";
}

/**
 * The rate-limit key for an address.
 *
 * IPv6 is aggregated to a /64 because a single subscriber is routinely handed
 * one and can rotate freely inside it; keying on the full /128 would be the same
 * as not limiting IPv6 at all.
 */
export function rateLimitKey(scope: string, ip: string): string {
  if (ip.includes(":")) {
    const groups = ip.split(":");
    return `${scope}:${groups.slice(0, 4).join(":")}::/64`;
  }
  return `${scope}:${ip}`;
}

export async function withinRateLimit(
  limiter: RateLimit | undefined,
  key: string,
): Promise<boolean> {
  if (!limiter) return true;
  try {
    const { success } = await limiter.limit({ key });
    return success;
  } catch {
    return true;
  }
}
