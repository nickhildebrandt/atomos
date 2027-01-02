#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# All 20 projects, four ecosystem lanes in parallel, each project sequential.
set -u
L=/var/tmp/ecosystemrecipes-lab; mkdir -p $L/logs $L/out
R="bash docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/run.sh"
npm_lane() {
  $R npm 11ty-website 9a1be69bbf9b782cb5a344663b603bb37761c5d2 plain -- npm run build
  $R npm eslint.org 6fcb62f68c120a7c7862bcd3305b1113c0d3b6f4 plain -- npm run build
  $R npm jellyfin-web 4ea10c0501d56812edf5d5f079cb5afcf419c65b plain -- npm run build:production
  $R npm uptime-kuma 90ad84f78c9f4ae9a00b0dc38cc90496694e6b73 plain -- bash -c "npm run build && node -e \"console.log(new (require('better-sqlite3'))(':memory:').prepare('select sqlite_version() v').get())\""
  $R npm node-red 3d7a7c4b7432a52189bce4fc53fbdd8b8e281252 plain -- npm run build
}
uv_lane() {
  $R uv flask 49943b5a94413a530761350f04e896f76e8d620e sync -- bash -c 'flask --version'
  $R uv flask 49943b5a94413a530761350f04e896f76e8d620e plain -- bash -c 'flask --version && python -m pytest --collect-only -q tests | tail -2'
  $R uv mitmproxy 484d8a5b4f1354834435fcb6cb57e81d542a9e98 plain -- bash -c 'mitmdump --version'
  $R uv posting 0ce7d887c90a02c24562bc9650add5037e393029 plain -- bash -c 'posting --help | head -5'
  $R uv fastapi a2041abbd9a840b67d3e0567852ac548303bbdde plain -- bash -c 'python -c "import fastapi; print(fastapi.__version__)" && python -m pytest --collect-only -q tests | tail -2'
  PROJECT_PATH=skip $R uv paperless-ngx 1965f35d70899bfe21f256463d4a222ac278edde plain -- bash -c 'cd src && PAPERLESS_DATA_DIR=/var/tmp/ecosystemrecipes-lab/out/pd PAPERLESS_MEDIA_ROOT=/var/tmp/ecosystemrecipes-lab/out/pm python manage.py check'
}
cargo_lane() {
  $R cargo ripgrep 496a9db8afade4e21334133af92fabff15f7cf4e plain -- cargo build --release --offline --locked
  $R cargo fd d5e53849ce96ee1dd8a9a8daa50942bc820d7811 plain -- cargo build --release --offline --locked
  $R cargo bat 61398f0338a76f4d0295ef0abe0b326b514322a9 plain -- cargo build --release --offline --locked
  $R cargo helix ffcec2edeb996a0169ca50e5d3e707cf1a1fb4b4 plain -- cargo build --release --offline --locked
  $R cargo typst 172df910adba27499c471d187b2b4461ea109828 plain -- cargo build --release --offline --locked -p typst-cli
}
go_lane() {
  $R go fzf 1ae21f2e1d85d7a9f1065bb4f2ac1ab38df90c45 plain -- go build -o $L/out/fzf .
  $R go cli 0c8853fe5d5b5ec65e967daaf026b1f8ea130771 plain -- go build -o $L/out/gh ./cmd/gh
  $R go hugo 6db7f67a95e7fe431df9c2b83e88aa4befdd832e plain -- go build -o $L/out/hugo .
  $R go caddy 5d7ae8cad6598afddddab8fe68dcae058d67b0d6 plain -- go build -o $L/out/caddy ./cmd/caddy
  $R go glow 6ede681f674bf55802295860dd53cd43cdbfb50e plain -- go build -o $L/out/glow .
}
npm_lane > $L/logs/lane-npm.log 2>&1 &
uv_lane > $L/logs/lane-uv.log 2>&1 &
cargo_lane > $L/logs/lane-cargo.log 2>&1 &
go_lane > $L/logs/lane-go.log 2>&1 &
wait
grep -h '^RESULT\|fetch exit\|bytes' $L/logs/lane-*.log
