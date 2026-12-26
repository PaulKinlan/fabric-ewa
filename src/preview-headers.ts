// Response headers for unmerged pull request content.
//
// Anyone can open a pull request, so every byte under /demos/<app>/_preview/pr/<id>/ is
// untrusted, whatever its path or content type. HTML and SVG both run script when opened
// directly, so the policies below go on every response, not only app.html.

const FRAME_ANCESTORS = "frame-ancestors 'self' https://aifoc.us http://localhost:* http://127.0.0.1:*";

// Static PR files: `sandbox` without allow-same-origin gives the document an opaque origin,
// so its script cannot use the visitor's session, OPFS or IndexedDB. Browsers ignore this
// header on subresources such as plugin scripts and stylesheets.
export function buildPreviewCsp(origin: string): string {
  return [
    "sandbox allow-scripts allow-forms",
    `default-src ${origin} data: blob:`,
    `script-src ${origin} blob:`,
    `worker-src ${origin} blob:`,
    `style-src ${origin} 'unsafe-inline'`,
    `img-src ${origin} data: blob:`,
    `connect-src ${origin}`,
    "object-src 'none'",
    `base-uri ${origin}`,
    "form-action 'none'",
    FRAME_ANCESTORS,
  ].join("; ");
}

export function previewFileHeaders(origin: string): Record<string, string> {
  return {
    "Content-Security-Policy": buildPreviewCsp(origin),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex, nofollow",
    "Cache-Control": "no-store",
  };
}

// Server-plugin previews are shown to a signed-in owner and must keep the page's origin, or
// the browser would not send the owner's SameSite=Strict cookie when the form is submitted.
// Script is blocked instead, and forms can only post back to the preview itself.
export function buildServerPreviewCsp(origin: string, previewPath: string): string {
  return [
    "sandbox allow-forms allow-same-origin",
    "default-src 'none'",
    "script-src 'none'",
    `style-src ${origin} 'unsafe-inline'`,
    `img-src ${origin} data:`,
    "base-uri 'none'",
    `form-action ${origin}${previewPath}`,
    FRAME_ANCESTORS,
  ].join("; ");
}

// PR code must not receive the owner's cookies or bearer token. Pass on only what the plugin
// harness needs to parse a form.
export function serverPreviewRequestHeaders(source: Headers): Headers {
  const headers = new Headers();
  const contentType = source.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  return headers;
}

// PR code can return any headers it likes, including Set-Cookie or a weaker CSP. Keep its
// status, body and content type, and set the rest here.
export function secureServerPreviewResponse(res: Response, origin: string, previewPath: string, prId: number): Response {
  return new Response(res.body, {
    status: res.status,
    headers: {
      "Content-Type": res.headers.get("content-type") ?? "text/plain; charset=utf-8",
      "Content-Security-Policy": buildServerPreviewCsp(origin, previewPath),
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "X-Fabric-Preview-PR": String(prId),
      "X-Robots-Tag": "noindex, nofollow",
      "Cache-Control": "no-store",
    },
  });
}
