#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Round 4: paperless with its required secret; node-red runtime-only; tamper trials (Go zip, vendored crate).
set -u
L=/var/tmp/ecosystemrecipes-lab; T=$L/tamper; mkdir -p $L/logs $T
R="bash docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/run.sh"
NET=(timeout 1200 unshare --user --map-root-user --net --)
REWRITE_URLS=1 EXPORT_ARGS=--no-dev ALLOW_HOSTS=github.com,download.pytorch.org BACKENDS=$L/backends3 PROJECT_PATH=skip $R uv paperless-ngx 1965f35d70899bfe21f256463d4a222ac278edde hostsfiles2 -- bash -c 'cd src && PAPERLESS_SECRET_KEY=lab-trial-key-0123456789abcdefghijklmnopqrstuvwxyz PAPERLESS_DATA_DIR=/var/tmp/ecosystemrecipes-lab/out/pd PAPERLESS_MEDIA_ROOT=/var/tmp/ecosystemrecipes-lab/out/pm python manage.py check' > $L/logs/lane4-uv.log 2>&1 &
NPM_CI_ARGS=--omit=dev $R npm node-red 3d7a7c4b7432a52189bce4fc53fbdd8b8e281252 omitdev -- bash -c 'cd packages/node_modules/node-red && timeout 30 node red.js --help | head -n 5' > $L/logs/lane4-npm.log 2>&1 &
(
echo "== Go tamper: one .go file in a module zip changed, go.sum unchanged"
rm -rf $T/goproxy-fzf; cp -a $L/goproxy/fzf $T/goproxy-fzf
z=$(ls $T/goproxy-fzf/github.com/rivo/uniseg/@v/*.zip | head -n 1); python3 -I docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/tamper.py zip "$z"
for sumdb in default off; do
  E=(env -i HOME=$T/h PATH=$L/tools/go/go/bin:/usr/bin:/bin GOPROXY=file://$T/goproxy-fzf GOTOOLCHAIN=local GOMODCACHE=$T/gomod-$sumdb GOCACHE=$T/gocache CGO_ENABLED=0)
  [ $sumdb = off ] && E+=(GOSUMDB=off GONOSUMDB=* GOFLAGS=-mod=mod)
  (cd $L/src/go-fzf && "${NET[@]}" "${E[@]}" go build -o $T/fzf-$sumdb . > $T/go-$sumdb.log 2>&1; echo "RESULT go-tamper sumdb=$sumdb exit=$?"; tail -n 6 $T/go-$sumdb.log)
done
for mode in package file; do
  echo "== Cargo tamper ($mode) in vendored memchr"
  rm -rf $T/vendor-rg-$mode; cp -a $L/vendor/ripgrep $T/vendor-rg-$mode
  python3 -I docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/tamper.py crate $(ls -d $T/vendor-rg-$mode/memchr-* | head -n 1) $mode
  CH=$T/cargo-$mode; mkdir -p $CH; printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "%s"\n' $T/vendor-rg-$mode > $CH/config.toml
  (cd $L/src/cargo-ripgrep && "${NET[@]}" env -i HOME=$T/h PATH=$(dirname "$(command -v cargo)"):/usr/bin:/bin CARGO_HOME=$CH RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup} RUSTUP_TOOLCHAIN=1.101.0 CARGO_TARGET_DIR=$T/target-$mode cargo build --release --offline --locked > $T/cargo-$mode.log 2>&1; echo "RESULT cargo-tamper $mode exit=$?"; tail -n 6 $T/cargo-$mode.log)
done
) > $L/logs/lane4-tamper.log 2>&1 &
wait
cat $L/logs/lane4-tamper.log
grep -h '^RESULT\|fetch exit' $L/logs/lane4-*.log
