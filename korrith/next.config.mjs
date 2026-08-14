// RECONSTRUCTED config (originals live in the suspended GitHub repo, not the
// prod runtime that this source was recovered from). `output: 'standalone'` is
// inferred from the recovered root server.js / docker-entrypoint.sh and the
// gate's expectation of .next/standalone/server.js.
/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "standalone",
  eslint: {
    // No canonical ESLint config was recovered; skip lint during build so it
    // does not mask the real question ("does the code type-check/compile?").
    // TypeScript type-checking stays ON (ignoreBuildErrors defaults to false).
    ignoreDuringBuilds: true,
  },
};

export default nextConfig;
