#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# What root runs on the booted kiosk to read where a system service's
# session lives (DQ-3): the unit, its logind session and the session's
# scope, every part printed under a line of its own that starts with $READ.
# The QEMU test `a_session_s_processes_live_in_logind_s_scope` hands it over
# SSH (crates/atomos-cli/tests/acceptance/session_scope.rs), the names it
# reads them by in its environment first: READ, UNIT, MAIN (the unit's main
# process), UNIT_CG, SESSIONS, ACCOUNT_UID, ACCOUNT_GID, SCOPE, SCOPE_CG.

# The tools' own words in English, whatever locale the login hands on: the
# test reads them.
LC_ALL=C
export LC_ALL

show() { printf '\n%s %s\n' "$READ" "$1"; shift; "$@" 2>&1; printf '(exit %s)\n' "$?"; }
parent() { sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f2; }
under() {
    q=$1
    while [ -n "$q" ] && [ "$q" -gt 1 ]; do
        [ "$q" = "$MAIN" ] && return 0
        q=$(parent "$q")
    done
    return 1
}
at=/sys/fs/cgroup$SCOPE_CG
show "unit: systemctl show" systemctl show -p MainPID,ControlGroup,User,PAMName,TTYPath,Delegate,ProtectControlGroups,NoNewPrivileges "$UNIT"
show "unit: /proc/MainPID/cgroup" cat "/proc/$MAIN/cgroup"
show "unit: /proc/MainPID/status" grep -E '^(Name|PPid|Uid|Gid|NoNewPrivs|Seccomp):' "/proc/$MAIN/status"
show "unit: its own cgroup's cgroup.procs" cat "/sys/fs/cgroup$UNIT_CG/cgroup.procs"
show "unit: the cgroup mounts in its namespace" grep cgroup "/proc/$MAIN/mountinfo"
show "logind: loginctl list-sessions --no-legend" loginctl list-sessions --no-legend
for s in $SESSIONS; do
    show "logind: /run/systemd/sessions/$s" cat "/run/systemd/sessions/$s"
    show "logind: loginctl show-session $s" loginctl show-session "$s"
    leader=$(sed -n 's/^LEADER=//p' "/run/systemd/sessions/$s")
    show "logind: session $s's leader $leader: comm and cgroup" sh -c "cat /proc/$leader/comm /proc/$leader/cgroup"
done
show "logind: /run/systemd/users/$ACCOUNT_UID" cat "/run/systemd/users/$ACCOUNT_UID"
show "logind: loginctl show-user $ACCOUNT_UID" loginctl show-user "$ACCOUNT_UID"
show "scope: systemctl show $SCOPE" systemctl show -p Delegate,DelegateControllers,DelegateSubgroup,ControlGroup,Slice,User,Group "$SCOPE"
show "scope: ls -ld" ls -ld "$at"
show "scope: ls -l" ls -l "$at"
show "scope: cgroup.subtree_control" cat "$at/cgroup.subtree_control"
show "scope: cgroup.procs, processes" wc -l "$at/cgroup.procs"
show "scope: cgroup.threads, threads" wc -l "$at/cgroup.threads"
show "user manager: systemctl show user@$ACCOUNT_UID.service" systemctl show -p ControlGroup,Delegate,DelegateControllers,ActiveState "user@$ACCOUNT_UID.service"
show "tools" sh -c 'command -v setpriv nsenter'
show "mkdir as uid $ACCOUNT_UID, in root's namespace" setpriv --reuid="$ACCOUNT_UID" --regid="$ACCOUNT_GID" --init-groups mkdir "$at/probe"
if [ -d "$at/probe" ]; then
    show "probe: ls -ld" ls -ld "$at/probe"
    show "probe: rmdir as uid $ACCOUNT_UID" setpriv --reuid="$ACCOUNT_UID" --regid="$ACCOUNT_GID" --init-groups rmdir "$at/probe"
fi
show "mkdir as uid $ACCOUNT_UID, in the unit's mount namespace" nsenter -t "$MAIN" -m setpriv --reuid="$ACCOUNT_UID" --regid="$ACCOUNT_GID" --init-groups mkdir "$at/probe"
if [ -d "$at/probe" ]; then
    show "probe: rmdir" rmdir "$at/probe"
fi
printf '\n%s %s\n' "$READ" "scope: its processes (pid ppid uid comm, below-MainPID or not)"
while read -r p; do
    if under "$p"; then where=below-MainPID; else where=NOT-below-MainPID; fi
    printf '%s %s %s %s %s\n' "$p" "$(parent "$p")" "$(stat -c %u "/proc/$p")" "$(cat "/proc/$p/comm")" "$where"
done <"$at/cgroup.procs"
printf '\n%s %s\n' "$READ" "MainPID's descendants: their cgroups"
all=0; inside=0
for d in /proc/[0-9]*; do
    p=${d#/proc/}
    under "$p" || continue
    all=$((all + 1))
    cg=$(cut -d: -f3 "$d/cgroup" 2>/dev/null)
    if [ "$cg" = "$SCOPE_CG" ]; then
        inside=$((inside + 1))
    else
        printf 'elsewhere: %s %s %s\n' "$p" "$(cat "$d/comm")" "$cg"
    fi
done
printf 'MainPID and its descendants: %s, in the scope: %s\n' "$all" "$inside"
