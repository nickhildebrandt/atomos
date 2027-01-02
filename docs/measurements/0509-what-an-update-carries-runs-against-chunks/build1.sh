# SPDX-License-Identifier: Apache-2.0
set -uo pipefail
S=${TMPDIR:-/tmp}/deltaupdates; mkdir -p $S/out; cd $S
log() { echo "[$(date +%T)] $*"; }
log "host $(hostname) load $(cut -d' ' -f1-3 /proc/loadavg) nproc $(nproc) free $(df -h --output=avail /srv/work | tail -1)"
block=$(git -C "$OLDPWD" rev-parse --show-toplevel)
programs() { # <name> <commit>
  local src=$S/src-$1
  if [ ! -x $src/target/release/atomos ]; then
    [ -d $src/.git ] || git clone -q --no-checkout $block $src || return 1
    git -C $src checkout -q --detach $2 || return 1
    log "programs $1 at $(git -C $src log -1 --format='%h %cI')"
    ( cd $src && export CARGO_TARGET_DIR=$src/target && /usr/bin/time -f "programs $1 %e s wall %U user" timeout 5000 nice -n 19 cargo xtask release programs > $S/out/programs-$1.log 2>&1 && . ci/release-flags.sh && release_lay "$PWD" target >> $S/out/programs-$1.log 2>&1 ) || { log "programs $1 failed"; tail -40 $S/out/programs-$1.log; return 1; }
  fi
  log "programs $1 ready: $(ls $src/target/release | wc -l) entries"
}
image() { # <srcname> <label> <project dir>
  local src=$S/src-$1 proj=$3 out=$S/img/$2
  [ -s $out/kq7zvx.root.raw ] && { log "image $2 exists"; return 0; }
  mkdir -p $out
  ( cd $proj && export ATOMOS_ADMIN_KEY=$S/admin.key && /usr/bin/time -f "image $2 %e s wall %U user" timeout 5000 nice -n 19 $src/target/release/atomos build kq7zvx.atomos.yaml --programs $src/target/release --cache $S/cache --keys $S/keys --output $out/kq7zvx > $S/out/image-$2.log 2>&1 ) || { log "image $2 failed"; tail -60 $S/out/image-$2.log; return 1; }
  log "image $2: $(ls -la $out)"
}
programs D0 fb96b963e0062136f024f54081a1b4c19a9a1cf5 || exit 1
p=$S/proj-D0; if [ ! -d $p ]; then cp -r $S/src-D0/examples/laptop-desktop $p; fi
cd $p; A=$S/src-D0/target/release/atomos
$A key create --help 2>&1 | head -30
$A build --help 2>&1 | grep -E "keys|output|cache" | head
image D0 N0 $p
