// SPDX-License-Identifier: Apache-2.0

//! The router's resolver, DHCP server and lease-naming service started on
//! what the build wrote for them, as the oracles of a lease's name start
//! them, and the logs they keep for a failure to say.

use atomos_modulekit::rootfs::Rootfs;
use atomos_testkit::timeout::Timeout;

use super::NAMING;
use super::common::units::{confined, unbound_unit};

/// The router's resolver, DHCP server and the service between them, each
/// started on what this build wrote for it, as the machine starts them --
/// laid over the environment in a mount namespace, the resolver as root of
/// the namespace rather than its own user, which the namespace has not --
/// and a client of the network asking Kea for an address and a name with
/// busybox's DHCP client, over a pair of cards from a network namespace of
/// its own. Each daemon is started in its unit's sandbox as far as the
/// address families it may open (`RestrictAddressFamilies=`, as the seccomp
/// filter systemd installs for it, written into `at`): a family its unit
/// leaves out fails it here, as it failed Unbound on the first router booted
/// (stage 3 at 0637d332). The files a breaker of a lease's name changes are
/// written over, as `/etc` is on a running machine, before anything reads
/// them; and `systemctl restart` of Kea's unit, which a breaker runs,
/// restarts the Kea the script started.
///
/// Kea is started again as systemd starts it again: once the Kea before it
/// has ended -- told to stop itself, and waited for through bubblewrap,
/// which ends with it. Bubblewrap stopped instead leaves Kea to the
/// kernel's death signal, and Kea still held its port when the next one
/// bound it: "failed to bind fallback socket to address 192.168.10.1, port
/// 67 ... Address already in use", and no socket again for the five seconds
/// of `service-sockets-retry-wait-time`, which 44 of 56 restarts on a build
/// machine waited out and the client's five tries a second apart did not
/// always (`mail-broken=` in 14 stage-2 runs of 9 lanes, 2026-12-21/22);
/// since keavlan such a Kea ends instead, as it tries no socket again.
/// And a Kea started is one that listens: its socket at 192.168.10.1:67,
/// as the kernel lists the namespace's sockets. Unbound and the naming
/// service are stopped the same way, waited for to their end: Unbound
/// started again while the one before still held port 53 would not bind
/// it, and the naming service still running would see what it is to find
/// when it starts again.
pub(super) fn serving_router_script(image: &Rootfs, at: &std::path::Path) -> String {
    let unbound = confined(image, &unbound_unit(), &at.join("unbound.bpf"));
    let kea = confined(
        image,
        "/etc/systemd/system/atomos-kea@lan.service",
        &at.join("kea.bpf"),
    );
    let naming = confined(image, NAMING, &at.join("naming.bpf"));
    // A tenth of a second each, within a program's start.
    let tries = Timeout::Start.duration().as_millis() / 100;
    format!(
        "\
start() {{ {unbound} unbound -d >/run/unbound.log 2>&1 & unbound=$!; i=0; until unbound-control \
status >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || {{ cat /run/unbound.log; exit 1; }}; \
sleep 0.1; done; }}
stop() {{ unbound-control stop >/dev/null && {{ wait $unbound || :; }}; }}
name() {{ setsid {naming} env STATE_DIRECTORY=/var/lib/names RUNTIME_DIRECTORY=/run/names \
/usr/lib/atomos/lease-names >>/run/names.log 2>&1 & naming=$!; }}
renamed() {{ {naming} env STATE_DIRECTORY=/var/lib/names RUNTIME_DIRECTORY=/run/names \
/usr/lib/atomos/lease-names again; }}
unname() {{ kill -s TERM -- -$naming; wait $naming || :; }}
client() {{ nsenter -t $client -n \"$@\"; }}
lease() {{ client ip address flush dev client && client ip link set client address $1 && client \
busybox udhcpc -i client -q -n -t 5 -T 1 -x hostname:$2 -s /run/bound >/dev/null 2>&1; }}
release() {{ client ip address flush dev client && client ip link set client address $1 && {{ \
nsenter -t $client -n busybox udhcpc -i client -f -R -n -t 5 -T 1 -x hostname:$2 -s /run/bound \
>/dev/null 2>&1 & }} && releasing=$! && i=0 && until client ip -br address show client | grep -q \
192.168; do i=$((i + 1)); [ $i -lt 100 ] || break; sleep 0.1; done; kill $releasing; wait \
$releasing || :; }}
asked() {{ dig +short +time=1 +tries=1 -b 192.168.10.1 @192.168.10.1 $* | tr '\\n' ' '; }}
until_said() {{ i=0; until grep -q \"$2\" /run/names.log || [ $i -ge 200 ]; do i=$((i + 1)); \
sleep 0.1; done; if grep -q \"$2\" /run/names.log; then echo \"$1=said\"; else echo \"$1=unsaid\"; fi; }}
until_asked() {{ i=0; while [ \"$(asked $2)\" != \"$3\" ] && [ $i -lt 200 ]; do i=$((i + 1)); \
sleep 0.1; done; echo \"$1=$(asked $2)\"; }}
held() {{ if unbound-control list_local_data | grep -q \"$2\"; then echo \"$1=held\"; else echo \
\"$1=none\"; fi; }}
mount -t tmpfs tmpfs /run && mkdir -p /run/unbound /run/kea/lan /run/names
printf '#!/bin/sh\\n[ \"$1\" = bound ] && ip address replace \"$ip/$mask\" dev \"$interface\"\\nexit 0\\n' \
> /run/bound && chmod 755 /run/bound
mount -t tmpfs tmpfs /var/lib && mkdir -p /var/lib/kea /var/lib/names
for kept in /etc/atomos/lease-names /etc/kea/subnets; do mkdir -p /run/kept$kept && cp -a $kept/. \
/run/kept$kept/ && mount -t tmpfs tmpfs $kept && cp -a /run/kept$kept/. $kept/; done
ip link set lo up && ip link add lan type veth peer name client
namespaced client unshare --net sleep 600
ip link set client netns $client
ip address add 192.168.10.1/24 dev lan && ip link set lan up
nsenter -t $client -n ip link set lo up && nsenter -t $client -n ip link set client up
dhcp() {{ {kea} env KEA_LOCKFILE_DIR=none KEA_PIDFILE_DIR=/run/kea/lan \
kea-dhcp4 -c /etc/kea/kea-dhcp4-lan.conf \
>>/run/kea.log 2>&1 & kea=$!; i=0; until grep -q ' 010AA8C0:0043 ' /proc/net/udp; do \
i=$((i + 1)); [ $i -lt {tries} ] || {{ echo 'kea: not listening at 192.168.10.1:67'; \
cat /run/kea.log; exit 1; }}; sleep 0.1; done; }}
systemctl() {{ [ \"$*\" = 'restart atomos-kea@lan.service' ] || return 1; \
own=$(cat /proc/$kea/task/$kea/children 2>/dev/null); [ -n \"$own\" ] || {{ \
echo 'kea: ended before it was restarted'; cat /run/kea.log; exit 1; }}; kill $own; \
wait $kea || :; rm -f /run/kea/lan/*.pid; dhcp; }}
start
dhcp
sleep 1 && name"
    )
}

/// What a script of [`serving_router_script`]'s runs last to keep its
/// Kea's and its naming service's logs in `at`, beside the test's own.
pub(super) fn keeping_logs(at: &std::path::Path) -> String {
    format!("cp /run/kea.log /run/names.log {}/; ", at.display())
}

/// The logs [`keeping_logs`] kept in `at`, for a failure to say.
pub(super) fn kept_logs(at: &std::path::Path) -> String {
    use std::fmt::Write as _;

    let mut said = String::new();
    for log in ["kea.log", "names.log"] {
        let kept = std::fs::read_to_string(at.join(log)).unwrap_or_default();
        let _ = write!(said, "--- {log}:\n{kept}");
    }
    said
}
