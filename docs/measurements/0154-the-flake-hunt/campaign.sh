#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# campaign.sh <rounds.tsv> <out>: every round of the table, in order, on this VM.
# Columns: id tree(s|l) threads(-: default) tz umask tmp(s|l) par cpus(-: all) load offset(-|fresh|+N)
set -uo pipefail
table=$1 out=$2
H=/srv/work/hunt
SHORT=$H/s
LONG=$H/a-worktree-whose-path-is-long-enough-to-push-unix-socket-addresses-over-the-limit
mkdir -p "$out"
while read -r id tree threads tz umask tmp par cpus load offset; do
    case "$id" in ''|\#*) continue ;; esac
    [ -e "$out/$id/summary.tsv" ] && [ -e "$out/$id/failed.tsv" ] && continue
    root=$SHORT; [ "$tree" = l ] && root=$LONG
    tmpdir=$H/tmp-s; [ "$tmp" = l ] && tmpdir=$H/tmp-a-directory-for-temporary-files-whose-path-is-long-enough-to-matter
    [ "$threads" = - ] && threads=""
    [ "$cpus" = - ] && cpus=""
    vars=(ROOT="$root" ROUND="$id" OUT="$out" THREADS="$threads" TZV="$tz" UMASKV="$umask"
          TMPV="$tmpdir" PAR="$par" CPUS="$cpus" LOAD="$load" FILTER="${FILTER:-.}" HOME="$HOME" PATH="$PATH" USER="$USER"
          LOGNAME="$USER" LANG=C.UTF-8 XDG_RUNTIME_DIR="/run/user/$(id -u)")
    if [ "$offset" = - ]; then
        env -i "${vars[@]}" bash "$H/round.sh"
    else
        up=$(cut -d. -f1 /proc/uptime)
        case "$offset" in
            fresh) off=$(( 20 - up )) ;;   # the clocks read 20 s: a machine just booted
            *) off=${offset#+} ;;
        esac
        sudo -n unshare --time --fork --monotonic="$off" --boottime="$off" \
            setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --inh-caps=-all -- \
            env -i "${vars[@]}" bash "$H/round.sh"
    fi
    echo "$(date -Is) $id done" >> "$out/progress"
done < "$table"
echo "$(date -Is) campaign done" >> "$out/progress"
