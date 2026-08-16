/**
 * The pages the *browser* sees at the end of the redirect.
 *
 * Self-contained by requirement: no stylesheet, script, font or image is
 * fetched, so a page renders identically inside an in-app browser with no
 * network left, and the `default-src 'none'` CSP the handler sets can be honest
 * rather than aspirational.
 *
 * These pages are informational only. **Nothing here carries the ticket** — the
 * game client fetches that over its own polling channel, proving possession with
 * the verifier. A player who screenshots this page leaks nothing, and a browser
 * history, a shared screen or a shoulder-surfer sees no credential.
 */

const CSP =
  "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

export function pageResponse(status: number, html: string): Response {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": CSP,
      "referrer-policy": "no-referrer",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

export function successPage(): string {
  return page(
    "Signed in",
    "&#10004;",
    "#2f7d32",
    "Signed in — return to the game",
    "The game finishes logging you in within a few seconds. You can close this page.",
  );
}

export function deniedPage(): string {
  return page(
    "Authorization cancelled",
    "&#10005;",
    "#b3261e",
    "Authorization cancelled",
    "Nothing was authorized. Return to the game and try again.",
  );
}

/**
 * Rendered when the redirect itself cannot be honoured — an unknown or
 * already-used `state`, a mismatched provider, or a failed code exchange.
 *
 * `detail` is short and deliberately vague: this page is reachable by anyone, so
 * it must not become a probe for which sessions exist.
 */
export function failurePage(detail: string): string {
  return page(
    "Authorization failed",
    "&#33;",
    "#b3261e",
    "Authorization failed",
    `${htmlEscape(detail)}Return to the game and start the login again.`,
  );
}

function page(title: string, glyph: string, accent: string, heading: string, body: string): string {
  return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
<style>
:root{color-scheme:light dark}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f6f7f9;color:#1a1c1e}
@media (prefers-color-scheme:dark){body{background:#121417;color:#e3e2e6}.card{background:#1e2125!important;box-shadow:none!important}}
.card{background:#fff;border-radius:14px;padding:40px 44px;max-width:26rem;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.12),0 8px 24px rgba(0,0,0,.08)}
.mark{font-size:44px;line-height:1;color:${accent}}
h1{font-size:1.25rem;margin:18px 0 10px;font-weight:600}
p{margin:0;font-size:.9rem;line-height:1.6;opacity:.75}
</style>
</head><body>
<div class="card"><div class="mark">${glyph}</div><h1>${heading}</h1><p>${body}</p></div>
</body></html>
`;
}

/** These pages never interpolate attacker data, but the escape stays as a guard. */
function htmlEscape(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
