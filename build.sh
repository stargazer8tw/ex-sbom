#!/usr/bin/env bash
mkdir -p ./static/assets

# 下載最新版 HTMX (2.x)
curl -L https://unpkg.com -o ./static/assets/htmx.min.js

# 下載 Tailwind Play CDN (開發測試用) 或使用 Tailwind CLI 產出的 CSS (推薦)
# 注意：Tailwind Play CDN 腳本非常大且不建議生產環境使用。
# curl -L https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4 -o static/js/tailwindcss.js

# 建議生產環境改用 Tailwind CLI 編譯出的靜態 CSS。
npm install --no-package-lock -D tailwindcss @tailwindcss/cli
npx @tailwindcss/cli -i ./src/style.css -o ./static/assets/style.css --minify

GOOS=linux GOARCH=amd64 go build -o dist/ex-sbom-linux-amd64
GOOS=windows GOARCH=amd64 go build -o dist/ex-sbom-windows-amd64.exe
GOOS=darwin GOARCH=arm64 go build -o dist/ex-sbom-darwin-arm64
