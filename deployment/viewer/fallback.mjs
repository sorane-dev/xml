// SPDX-License-Identifier: MIT OR Apache-2.0
// Only the two entry aliases and requests without a static asset need code.
// A route ending in /viewer* also matches unrelated names like /viewers.
export default {
  fetch(request) {
    const { pathname } = new URL(request.url);
    const alias = pathname === "/viewer" || pathname === "/viewer.html";
    if (!alias && !pathname.startsWith("/viewer/")) {
      return fetch(request);
    }
    const read = request.method === "GET" || request.method === "HEAD";
    const redirect = alias && read;
    return new Response(null, {
      status: redirect ? 302 : read ? 404 : 405,
      headers: {
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "X-Frame-Options": "DENY",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        ...(redirect && { Location: "/viewer/" }),
        ...(!read && { Allow: "GET, HEAD" }),
      },
    });
  },
};
