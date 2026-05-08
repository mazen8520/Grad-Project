// @lovable.dev/vite-tanstack-config already includes the following — do NOT add them manually
// or the app will break with duplicate plugins:
//   - tanstackStart, viteReact, tailwindcss, tsConfigPaths, cloudflare (build-only),
//     componentTagger (dev-only), VITE_* env injection, @ path alias, React/TanStack dedupe,
//     error logger plugins, and sandbox detection (port/host/strictPort).
// You can pass additional config via defineConfig({ vite: { ... } }) if needed.
import { defineConfig } from "@lovable.dev/vite-tanstack-config";

const devSecurityHeaders = {
  "Content-Security-Policy": [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    "connect-src 'self' http://localhost:* http://127.0.0.1:* ws://localhost:* ws://127.0.0.1:* https://*.supabase.co wss://*.supabase.co",
    "form-action 'self'",
  ].join("; "),
  "Permissions-Policy":
    "accelerometer=(), autoplay=(), camera=(), clipboard-write=(self), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
};

const httpsSecurityHeaders = {
  ...devSecurityHeaders,
  "Content-Security-Policy": [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    "connect-src 'self' https: wss:",
    "form-action 'self'",
    "upgrade-insecure-requests",
  ].join("; "),
};

function applySecurityHeaders(headers: Record<string, string>) {
  return (
    _req: unknown,
    res: { setHeader: (name: string, value: string) => void },
    next: () => void,
  ) => {
    for (const [name, value] of Object.entries(headers)) {
      res.setHeader(name, value);
    }

    next();
  };
}

function securityHeadersPlugin() {
  return {
    name: "vulnscan-security-headers",
    configureServer(server: {
      middlewares: { use: (handler: ReturnType<typeof applySecurityHeaders>) => void };
    }) {
      server.middlewares.use(applySecurityHeaders(devSecurityHeaders));
    },
    configurePreviewServer(server: {
      middlewares: { use: (handler: ReturnType<typeof applySecurityHeaders>) => void };
    }) {
      server.middlewares.use(applySecurityHeaders(httpsSecurityHeaders));
    },
  };
}

export default defineConfig({
  vite: {
    plugins: [securityHeadersPlugin()],
    server: {
      headers: devSecurityHeaders,
    },
    preview: {
      headers: httpsSecurityHeaders,
    },
  },
});
