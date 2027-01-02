#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Round 2: remedies for each round-1 failure.
set -u
L=/var/tmp/ecosystemrecipes-lab; mkdir -p $L/logs $L/out
R="bash docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/run.sh"
timeout 300 python3 -I docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/backends.py $L/backends setuptools wheel flit-core hatchling packaging pathspec pluggy trove-classifiers pdm-backend > $L/logs/backends.log 2>&1; echo "backends exit=$?"; cat $L/logs/backends.log
npm_lane() {
  PRE_ONLINE="npm run build && rm -rf _site" $R npm 11ty-website 9a1be69bbf9b782cb5a344663b603bb37761c5d2 precache -- npm run build
  ALLOW="gifsicle jpegtran-bin optipng-bin" $R npm eslint.org 6fcb62f68c120a7c7862bcd3305b1113c0d3b6f4 scripts -- npm run build
  ALLOW_SHA1=1 ALLOW_HOSTS=github.com $R npm jellyfin-web 4ea10c0501d56812edf5d5f079cb5afcf419c65b weakhash -- npm run build:production
  ALLOW="better-sqlite3" $R npm uptime-kuma 90ad84f78c9f4ae9a00b0dc38cc90496694e6b73 scripts -- bash -c "npm run build && node -e \"console.log(new (require('better-sqlite3'))(':memory:').prepare('select sqlite_version() v').get())\""
}
uv_lane() {
  BACKENDS=$L/backends $R uv flask 49943b5a94413a530761350f04e896f76e8d620e backends -- bash -c 'set -o pipefail; flask --version && python -m pytest --collect-only -q tests | tail -2'
  BACKENDS=$L/backends $R uv posting 0ce7d887c90a02c24562bc9650add5037e393029 backends -- bash -c 'set -o pipefail; posting --help | head -5'
  BACKENDS=$L/backends $R uv fastapi a2041abbd9a840b67d3e0567852ac548303bbdde backends -- bash -c 'set -o pipefail; python -c "import fastapi, jieba; print(fastapi.__version__)" && python -m pytest --collect-only -q tests | tail -2'
  EXPORT_ARGS=--no-dev ALLOW_HOSTS=github.com,download.pytorch.org BACKENDS=$L/backends PROJECT_PATH=skip $R uv paperless-ngx 1965f35d70899bfe21f256463d4a222ac278edde hosts -- bash -c 'cd src && PAPERLESS_DATA_DIR=/var/tmp/ecosystemrecipes-lab/out/pd PAPERLESS_MEDIA_ROOT=/var/tmp/ecosystemrecipes-lab/out/pm python manage.py check'
}
cargo_lane() {
  EXTRA_ENV=HELIX_DISABLE_AUTO_GRAMMAR_BUILD=1 $R cargo helix ffcec2edeb996a0169ca50e5d3e707cf1a1fb4b4 nogrammars -- cargo build --release --offline --locked
  PRE_ONLINE="cargo fetch --locked" $R cargo typst 172df910adba27499c471d187b2b4461ea109828 gitfetch -- cargo build --release --offline --locked -p typst-cli
}
npm_lane > $L/logs/lane2-npm.log 2>&1 &
uv_lane > $L/logs/lane2-uv.log 2>&1 &
cargo_lane > $L/logs/lane2-cargo.log 2>&1 &
wait
grep -h '^RESULT\|fetch exit\|preonline exit' $L/logs/lane2-*.log
