#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# stormqueues experiment, never committed: the guest's half of the SSH
# login under exhaustion:fork_bomb's storm. `start <storm> <cond>` starts the
# claim's four bomb units in workload.slice (cond sshd-in-workload first
# moves ssh.service into workload.slice by a drop-in and a restart: the
# breaker candidate "sshd placed as the workload is"); `stop` ends them;
# `read` prints sshd's and logind's journal lines in monotonic time and the
# census of PID 1, sshd and logind.
set -u
export LC_ALL=C
work=/sys/fs/cgroup/workload.slice
d=/run/storm
mkdir -p $d
up() { local a; read -r a _ < /proc/uptime; echo "$a"; }
case $1 in
start)
    storm=$2 cond=$3
    if [ "$cond" = sshd-in-workload ]; then
        mkdir -p /run/systemd/system/ssh.service.d
        printf '[Service]\nSlice=workload.slice\n' > /run/systemd/system/ssh.service.d/storm.conf
    else
        rm -f /run/systemd/system/ssh.service.d/storm.conf
    fi
    timeout 30 systemctl daemon-reload
    timeout 30 systemctl restart ssh.service
    script='exec 2>/dev/null; bomb() { bomb | bomb & }; bomb; while :; do wait; done'
    for i in 1 2 3 4; do
        systemd-run --quiet --slice=workload.slice --unit="atomos-attack-$storm$i" --expand-environment=no \
            -p RuntimeMaxSec=55 bash -c "$script" || echo "unit $i did not start"
    done
    echo "storm $storm $cond began $(up); sshd in $(cat /proc/$(systemctl show -P MainPID ssh.service)/cgroup); workload pids.max $(cat $work/pids.max)"
    ;;
stop)
    storm=$2 cond=$3
    for group in $work/atomos-attack-*.service; do
        [ ! -e "$group/cgroup.kill" ] || echo 1 > "$group/cgroup.kill"
    done
    timeout --foreground 20 systemctl stop 'atomos-attack-*' > /dev/null 2>&1
    timeout --foreground 10 systemctl reset-failed 'atomos-attack-*' > /dev/null 2>&1
    echo "storm $storm $cond ended $(up)"
    ;;
read)
    journalctl -o short-monotonic --no-pager -u ssh.service -t sshd -t sshd-session -t systemd-logind \
        | grep -E 'Accepted publickey|session opened|New session|Connection from|Server listening' | tail -400
    ;;
esac
