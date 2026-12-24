#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The reference project's administrators and recovery key, written by the
# commands that write them in every project: ada admits herself and makes
# the recovery key, typing its words back; bert, carl and dora ask; ada
# admits bert as an owner, the recovery key admits carl to roll out the
# gateway, which bert acknowledges, and ada admits dora, an external, to
# read the machines' state and lock berlin's devices (decision 0096); ada
# renews her key and replaces the recovery key. The private halves are
# thrown away with the scratch project.
# A key is good for a year at most (Q-389): run it again before the
# reference's expire, from anywhere, with ATOMOS naming the atomos to run.
# It replaces everything after the line atomos.project.yaml marks for it.
set -euo pipefail

atomos="${ATOMOS:-atomos}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
phrase=reference-only-never-a-secret

cd "$work"
printf 'name: reference\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - name: gateway\n    instances: one\n' >atomos.project.yaml
printf '# nothing to build\n' >gateway.atomos.yaml

# As whom, and with which lines on standard input, each command runs.
as() {
    local who="$1" lines="$2"
    shift 2
    local line
    for ((line = 0; line < lines; line++)); do printf '%s\n' "$phrase"; done |
        ATOMOS_ADMIN_KEY="$work/keys/$who" "$atomos" "$@" >/dev/null
}
fingerprint() {
    ssh-keygen -lf "$work/keys/$1.pub" | cut -d' ' -f2
}
# As whom a recovery key is made, written to the file named last: the
# passphrase typed, then -- once atomos has shown the box that says where
# the words are, the first box it shows -- the words typed back from that
# file, as from the paper, before anything is made.
made() {
    local who="$1" file="${*: -1}"
    shift
    local line pid
    coproc making { ATOMOS_ADMIN_KEY="$work/keys/$who" "$atomos" "$@"; }
    # Bash forgets the name of a coprocess once it ends: kept now.
    pid="$making_PID"
    printf '%s\n' "$phrase" >&"${making[1]}"
    while IFS= read -r line <&"${making[0]}"; do
        [[ "$line" == └* ]] && break
    done
    printf '%s\n' "$(tr '\n' ' ' <"$file")" >&"${making[1]}"
    cat <&"${making[0]}" >/dev/null
    wait "$pid"
}

as ada 2 admin init ada --mail ada@example.org
made ada admin recovery-key --recovery-key-file "$work/recovery"
as bert 2 admin init bert --mail bert@example.org
as carl 2 admin init carl --mail carl@example.org
as dora 2 admin init dora --mail dora@service.example.net
as ada 1 admin add bert --right full --fingerprint "$(fingerprint bert)"
as ada 0 admin add carl --right rollout:machines=gateway --recovery --recovery-key-file "$work/recovery" --fingerprint "$(fingerprint carl)"
as bert 1 admin recovery-key --acknowledge carl --because 'ada was away for a month, and nobody else could admit carl in time'
as ada 1 admin add dora --right diagnostics --right lock:sites=berlin --external --fingerprint "$(fingerprint dora)"
as ada 3 admin renew
made ada admin recovery-key --rotate --recovery-key-file "$work/recovery-next"

marker='# Written by make-administrators.sh from here to the end of the file.'
{
    sed -n "1,/^$marker\$/p" "$here/atomos.project.yaml"
    sed -n '/^administrators:/,$p' atomos.project.yaml
} >"$work/reference.yaml"
grep -qxF "$marker" "$work/reference.yaml"
mv "$work/reference.yaml" "$here/atomos.project.yaml"
