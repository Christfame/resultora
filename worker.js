// ============================================================
// Resultora — Cloudflare Worker
// Step 2 (accounts): serves the static app in ./public and a
// small health check. Later steps add API routes here (Gmail
// sign-in, research, sending). Secrets will live in Worker
// environment variables / secrets — never in this repo and
// never in the browser.
// ============================================================

const SECURITY_HEADERS = {
  "Content-Security-Policy": [
    "default-src 'self'",
    "script-src 'self' https://cdn.jsdelivr.net",
    "connect-src 'self' https://*.supabase.co wss://*.supabase.co",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; "),
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

function withHeaders(response) {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    headers.set(name, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return withHeaders(
        new Response(
          JSON.stringify({
            ok: true,
            app: "resultora",
            step: "2-accounts",
            realSendingDefault: false,
          }),
          { headers: { "Content-Type": "application/json" } }
        )
      );
    }

    if (url.pathname.startsWith("/api/")) {
      return withHeaders(
        new Response(JSON.stringify({ ok: false, error: "Not built yet." }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        })
      );
    }

    // Everything else is the static app (public/). The assets
    // config in wrangler.toml falls back to index.html so the
    // team link works as a single-page app.
    const assetResponse = await env.ASSETS.fetch(request);
    return withHeaders(assetResponse);
  },
};
