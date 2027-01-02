#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Round 5: Cargo local-registry form (unextracted .crate files) for ripgrep and bat.
set -u
L=/var/tmp/ecosystemrecipes-lab; T=$L/localreg; mkdir -p $T
NET=(timeout 1200 unshare --user --map-root-user --net --)
for p in ripgrep bat; do
  rm -rf $T/$p; timeout 600 python3 -I docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/localreg.py $L/src/cargo-$p/Cargo.lock $T/$p; echo "localreg $p exit=$?"; du -sb $T/$p
  CH=$T/cargo-$p; rm -rf $CH; mkdir -p $CH; printf '[source.crates-io]\nreplace-with = "lr"\n[source.lr]\nlocal-registry = "%s"\n' $T/$p > $CH/config.toml
  (cd $L/src/cargo-$p && git clean -fdxq && "${NET[@]}" env -i HOME=$T/h PATH=$(dirname "$(command -v cargo)"):/usr/bin:/bin CARGO_HOME=$CH RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup} RUSTUP_TOOLCHAIN=1.101.0 CARGO_TARGET_DIR=$T/target-$p cargo build --release --offline --locked > $T/build-$p.log 2>&1; echo "RESULT cargo-localreg $p exit=$?"; tail -n 4 $T/build-$p.log)
  ls $CH; du -sh $CH/registry 2>/dev/null
done
REWRITE_URLS=1 EXPORT_ARGS=--no-dev ALLOW_HOSTS=github.com,download.pytorch.org BACKENDS=$L/backends3 PROJECT_PATH=skip bash docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/run.sh uv paperless-ngx 1965f35d70899bfe21f256463d4a222ac278edde hostsfiles3 -- bash -c 'mkdir -p consume /var/tmp/ecosystemrecipes-lab/out/pd /var/tmp/ecosystemrecipes-lab/out/pm && cd src && PAPERLESS_SECRET_KEY=lab-trial-key-0123456789abcdefghijklmnopqrstuvwxyz PAPERLESS_DATA_DIR=/var/tmp/ecosystemrecipes-lab/out/pd PAPERLESS_MEDIA_ROOT=/var/tmp/ecosystemrecipes-lab/out/pm python manage.py check && python manage.py migrate --noinput | tail -n 3'
