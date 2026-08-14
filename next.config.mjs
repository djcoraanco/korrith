/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "standalone",
  // playwright-core launches a separate Chromium binary; pptxgenjs bundles JSZip
  // and reads template assets at runtime. Keep both external so Next does not try
  // to bundle them into the server build.
  serverExternalPackages: ["playwright-core", "pptxgenjs"],
  eslint: {
    // Linting runs in CI; do not block production builds on lint.
    ignoreDuringBuilds: true,
  },
};

export default nextConfig;
