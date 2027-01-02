#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# One project: fetch its lock's entries (lockfetch.py, outside the sandbox), then
# install and build it with NO network (a user+network namespace, loopback only).
#   run.sh <eco> <name> <commit> <variant> -- <build command...>
# variant: plain | <eco-specific remedy name>
set -u
eco=$1 name=$2 commit=$3 variant=$4; shift 5
L=/var/tmp/ecosystemrecipes-lab
lab=$(pwd)/docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts
P=$L/src/$eco-$name
LOG=$L/logs/$eco-$name; mkdir -p "$LOG"
H=$L/home/$eco-$name; rm -rf "$H"; mkdir -p "$H"
NODE=$(echo $L/tools/node/node-*-linux-x64)
UV=$(echo $L/tools/uv/uv-*/uv)
GO=$L/tools/go/go/bin/go
NET=(timeout 1200 unshare --user --map-root-user --net --)
step() { echo "@@ $(date '+%H:%M:%S') $*"; }
res() { echo "RESULT $eco-$name $variant $1 exit=$2"; }

[ -f "$LOG/summary.json" ] && mv "$LOG/summary.json" "$LOG/summary-plain.json"
git -C "$P" checkout -q --detach "$commit" || { echo "checkout failed"; exit 2; }
git -C "$P" clean -fdxq; git -C "$P" checkout -q -- .
cd "$P"

case $eco in
npm)
    C=$L/npmcache/$name; rm -rf "$C"
    step fetch; timeout 1200 python3 -I "$lab/lockfetch.py" npm package-lock.json "$C" "$LOG/summary-$variant.json"; echo "fetch exit=$?"
    du -sb "$C" | sed 's/^/cache bytes /'
    E=(env -i HOME=$H PATH=$NODE/bin:/usr/bin:/bin npm_config_nodedir=$NODE npm_config_update_notifier=false TERM=dumb)
    extra=(); [ "$variant" = scripts ] && extra=()
    step install; "${NET[@]}" "${E[@]}" npm ci --offline --ignore-scripts --no-audit --no-fund ${NPM_CI_ARGS:-} --cache "$C" > "$LOG/install-$variant.log" 2>&1
    rc=$?; tail -25 "$LOG/install-$variant.log"; res install $rc
    if [ "$variant" = scripts ] && [ -n "${ALLOW:-}" ]; then
        step "rebuild allowed: $ALLOW"
        "${NET[@]}" "${E[@]}" npm rebuild $ALLOW --offline --cache "$C" --foreground-scripts > "$LOG/rebuild.log" 2>&1
        rc=$?; tail -40 "$LOG/rebuild.log"; res rebuild $rc
    fi
    [ -n "${EXTRA_ENV:-}" ] && E+=($EXTRA_ENV)
    if [ -n "${PRE_ONLINE:-}" ]; then step "ONLINE pre-step (remedy trial, network on): $PRE_ONLINE"; timeout 1200 "${E[@]}" bash -c "$PRE_ONLINE" > "$LOG/preonline-$variant.log" 2>&1; echo "preonline exit=$?"; tail -5 "$LOG/preonline-$variant.log"; fi
    step build; "${NET[@]}" "${E[@]}" "$@" > "$LOG/build-$variant.log" 2>&1
    rc=$?; tail -40 "$LOG/build-$variant.log"; res build $rc
    ;;
uv)
    W=$L/wheels/$name
    step fetch; timeout 1200 python3 -I "$lab/lockfetch.py" uv uv.lock "$W" "$LOG/summary-$variant.json" "${CPV:-313}"; echo "fetch exit=$?"
    du -sb "$W" | sed 's/^/wheel dir bytes /'
    UC=$H/uvcache
    E=(env -i HOME=$H PATH=/usr/bin:/bin UV_CACHE_DIR=$UC UV_PYTHON_DOWNLOADS=never UV_NO_CONFIG=1 TERM=dumb)
    if [ "$variant" = sync ]; then
        step "uv sync --frozen --offline --no-index --find-links"
        "${NET[@]}" "${E[@]}" "$UV" sync --frozen --offline --no-index --find-links "$W" --python /usr/bin/python3 > "$LOG/install-$variant.log" 2>&1
        rc=$?; tail -25 "$LOG/install-$variant.log"; res install $rc
    else
        step export; "${E[@]}" "$UV" export --frozen --no-emit-project ${EXPORT_ARGS:-} -o "$H/req.txt" > "$LOG/export.log" 2>&1; echo "export exit=$?"; grep -c '==' "$H/req.txt"
        if [ -n "${REWRITE_URLS:-}" ]; then
            python3 -I -c 'import re,sys,urllib.parse as u; p,w=sys.argv[1:]; s=open(p).read(); s=re.sub(r"@ (https://\S+/)([^/\s]+\.whl)", lambda m: "@ file://"+w+"/"+u.unquote(m.group(2)), s); open(p,"w").write(s)' "$H/req.txt" "$W"
            grep -n "file://" "$H/req.txt" | head -5
        fi
        "${NET[@]}" "${E[@]}" "$UV" venv --offline --python /usr/bin/python3 .venv > "$LOG/venv.log" 2>&1; echo "venv exit=$?"; tail -3 "$LOG/venv.log"
        FL=(--find-links "$W"); [ -n "${BACKENDS:-}" ] && FL+=(--find-links "$BACKENDS")
        step "uv pip install --offline --no-index --require-hashes"
        "${NET[@]}" "${E[@]}" VIRTUAL_ENV=$P/.venv "$UV" pip install --offline --no-index "${FL[@]}" --require-hashes -r "$H/req.txt" > "$LOG/install-$variant.log" 2>&1
        rc=$?; tail -25 "$LOG/install-$variant.log"; res install $rc
        step "project itself, --no-deps"
        [ "${PROJECT_PATH:-.}" = skip ] || "${NET[@]}" "${E[@]}" VIRTUAL_ENV=$P/.venv "$UV" pip install --offline --no-index "${FL[@]}" --no-deps ${PROJECT_PATH:-.} > "$LOG/project-$variant.log" 2>&1
        rc=$?; tail -25 "$LOG/project-$variant.log"; res project $rc
    fi
    [ -n "${EXTRA_ENV:-}" ] && E+=($EXTRA_ENV)
    if [ -n "${PRE_ONLINE:-}" ]; then step "ONLINE pre-step (remedy trial, network on): $PRE_ONLINE"; timeout 1200 "${E[@]}" bash -c "$PRE_ONLINE" > "$LOG/preonline-$variant.log" 2>&1; echo "preonline exit=$?"; tail -5 "$LOG/preonline-$variant.log"; fi
    step build; "${NET[@]}" "${E[@]}" PATH=$P/.venv/bin:/usr/bin:/bin "$@" > "$LOG/build-$variant.log" 2>&1
    rc=$?; tail -30 "$LOG/build-$variant.log"; res build $rc
    ;;
cargo)
    V=$L/vendor/$name
    step fetch; timeout 1200 python3 -I "$lab/lockfetch.py" cargo Cargo.lock "$V" "$LOG/summary-$variant.json"; echo "fetch exit=$?"
    du -sb "$V" | sed 's/^/vendor bytes /'
    CH=$H/cargo; mkdir -p "$CH"
    printf '[source.crates-io]\nreplace-with = "vendored"\n\n[source.vendored]\ndirectory = "%s"\n' "$V" > "$CH/config.toml"
    [ -f "${GITCONF:-/nonexistent}" ] && cat "$GITCONF" >> "$CH/config.toml"
    cat "$CH/config.toml"
    E=(env -i HOME=$H PATH=$(dirname "$(command -v cargo)"):/usr/bin:/bin CARGO_HOME=$CH RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup} RUSTUP_TOOLCHAIN=${TC:-1.101.0} CARGO_TARGET_DIR=$L/target/$name CARGO_BUILD_JOBS=${JOBS:-24} TERM=dumb)
    [ -n "${EXTRA_ENV:-}" ] && E+=($EXTRA_ENV)
    if [ -n "${PRE_ONLINE:-}" ]; then step "ONLINE pre-step (remedy trial, network on): $PRE_ONLINE"; timeout 1200 "${E[@]}" bash -c "$PRE_ONLINE" > "$LOG/preonline-$variant.log" 2>&1; echo "preonline exit=$?"; tail -5 "$LOG/preonline-$variant.log"; fi
    step build; "${NET[@]}" "${E[@]}" "$@" > "$LOG/build-$variant.log" 2>&1
    rc=$?; tail -30 "$LOG/build-$variant.log"; res build $rc
    ;;
go)
    PX=$L/goproxy/$name
    step fetch; timeout 1200 python3 -I "$lab/lockfetch.py" go go.sum "$PX" "$LOG/summary-$variant.json"; echo "fetch exit=$?"
    du -sb "$PX" | sed 's/^/proxy dir bytes /'
    E=(env -i HOME=$H PATH=$(dirname $GO):/usr/bin:/bin GOPROXY=file://$PX GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOMODCACHE=$H/gomod GOCACHE=$H/gocache CGO_ENABLED=${CGO:-0} TERM=dumb)
    [ "$variant" = sumdboff ] && E+=(GOSUMDB=off)
    [ -n "${EXTRA_ENV:-}" ] && E+=($EXTRA_ENV)
    if [ -n "${PRE_ONLINE:-}" ]; then step "ONLINE pre-step (remedy trial, network on): $PRE_ONLINE"; timeout 1200 "${E[@]}" bash -c "$PRE_ONLINE" > "$LOG/preonline-$variant.log" 2>&1; echo "preonline exit=$?"; tail -5 "$LOG/preonline-$variant.log"; fi
    step build; "${NET[@]}" "${E[@]}" "$@" > "$LOG/build-$variant.log" 2>&1
    rc=$?; tail -30 "$LOG/build-$variant.log"; res build $rc
    ;;
esac
