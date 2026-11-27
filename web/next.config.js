/** Static export: deploy lên Vercel, hoặc để FastAPI phục vụ thư mục out/ khi chạy docker compose. */
module.exports = {
  output: "export",
  trailingSlash: true,
  images: { unoptimized: true },
  reactStrictMode: true,
};
