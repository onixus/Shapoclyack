/** @type {import('next').NextConfig} */
const nextConfig = {
  // Static HTML for FastAPI/aio hosting on :8080 (no Node process at runtime).
  output: "export",
  // Flight payloads embed this id. The default is random, so a second build of
  // the same source would rewrite every externalized script hash. A fixed id
  // keeps /_next/static/csp/<sha256>.js stable across rebuilds. "ad" is
  // rejected by Next's own build-id filter (ad blockers).
  generateBuildId: async () => "shapoclyack-export",
  async rewrites() {
    // Applied by `next dev` only; ignored for `output: "export"` production builds.
    const target = process.env.API_PROXY_TARGET || "http://127.0.0.1:8080";
    return [
      {
        source: "/api/:path*",
        destination: `${target}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
