#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Round 6: tamper trials for npm's content-only cache and uv's --require-hashes.
set -u
L=/var/tmp/ecosystemrecipes-lab; T=$L/tamper; mkdir -p $T
NET=(timeout 1200 unshare --user --map-root-user --net --)
NODE=$(echo $L/tools/node/node-*-linux-x64); UV=$(echo $L/tools/uv/uv-*/uv)
echo "== npm: one content file in the cache changed (one byte appended)"
rm -rf $T/npmcache; cp -a $L/npmcache/11ty-website $T/npmcache
f=$(find $T/npmcache/_cacache/content-v2/sha512 -type f | sort | head -n 1); echo "tampered $f"; rm -f "$f.tmp"; cp "$f" "$f.tmp"; printf x >> "$f.tmp"; mv "$f.tmp" "$f"
P=$L/src/npm-11ty-website; git -C $P clean -fdxq
(cd $P && "${NET[@]}" env -i HOME=$T/h PATH=$NODE/bin:/usr/bin:/bin npm ci --offline --ignore-scripts --no-audit --no-fund --cache $T/npmcache > $T/npm.log 2>&1; echo "RESULT npm-tamper exit=$?"; grep -i "integrity\|EINTEGRITY\|error" $T/npm.log | head -n 6)
echo "== uv: werkzeug wheel changed (one byte appended), installed with --require-hashes"
rm -rf $T/wheels; cp -a $L/wheels/flask $T/wheels; w=$(ls $T/wheels/werkzeug-*.whl); printf x >> $w; echo "tampered $w"
P=$L/src/uv-flask; git -C $P clean -fdxq
(cd $P && env -i HOME=$T/h PATH=/usr/bin:/bin UV_CACHE_DIR=$T/uvcache UV_NO_CONFIG=1 $UV export --frozen --no-emit-project -o $T/req.txt > /dev/null 2>&1
 "${NET[@]}" env -i HOME=$T/h PATH=/usr/bin:/bin UV_CACHE_DIR=$T/uvcache UV_PYTHON_DOWNLOADS=never UV_NO_CONFIG=1 $UV venv --offline --python /usr/bin/python3 $T/venv > /dev/null 2>&1
 "${NET[@]}" env -i HOME=$T/h PATH=/usr/bin:/bin UV_CACHE_DIR=$T/uvcache UV_PYTHON_DOWNLOADS=never UV_NO_CONFIG=1 VIRTUAL_ENV=$T/venv $UV pip install --offline --no-index --find-links $T/wheels --require-hashes -r $T/req.txt > $T/uv.log 2>&1; echo "RESULT uv-tamper exit=$?"; tail -n 6 $T/uv.log)
echo "== cargo local-registry: memchr .crate changed (one byte appended)"
rm -rf $T/lr; cp -a $L/localreg/ripgrep $T/lr; c=$(ls $T/lr/memchr-*.crate); printf x >> $c; echo "tampered $c"
CH=$T/cargo-lr; rm -rf $CH; mkdir -p $CH; printf '[source.crates-io]\nreplace-with = "lr"\n[source.lr]\nlocal-registry = "%s"\n' $T/lr > $CH/config.toml
(cd $L/src/cargo-ripgrep && git clean -fdxq && "${NET[@]}" env -i HOME=$T/h PATH=$(dirname "$(command -v cargo)"):/usr/bin:/bin CARGO_HOME=$CH RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup} RUSTUP_TOOLCHAIN=1.101.0 CARGO_TARGET_DIR=$T/target-lr cargo build --release --offline --locked > $T/cargo-lr.log 2>&1; echo "RESULT cargo-localreg-tamper exit=$?"; grep -v "^\s*$" $T/cargo-lr.log | tail -n 6)
