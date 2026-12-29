// SPDX-License-Identifier: Apache-2.0

//! The kernel's PPP driven through atomos-syscall as a PPPoE client drives
//! it (roadmap M21.7, decision 0145): what only a machine whose kernel has
//! PPP can show -- a build machine's cloud kernel has none -- and what
//! only root may do there, `/dev/ppp` being `CAP_NET_ADMIN`'s. A guest of
//! Debian's kernel loads PPP's modules and runs the shipped `atomos-testd
//! attach-ppp` on its loopback, as root: a PPPoE session connected on the
//! card, its channel attached and connected to a new unit, the unit set
//! and read, a packet written to the channel and seen leaving as the
//! session's frame, and a frame arriving in the session read from the
//! channel -- and each refusal the kernel answers on the way, the
//! capability's among them.

use std::collections::BTreeMap;

use atomos_image::initramfs::Content as Entry;
use atomos_syscall_process::Errno;
use atomos_testkit::qemu::{Machine, Machines, booted_from, declared, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::drivers::measured_script;
use super::{
    Parts, SMALL_GUEST_MEMORY, add_with_its_libraries, disk_guest, machine, reported, uki_of,
    vm_disk,
};

/// PPP's modules, below the kernel's `kernel/` directory, in the order
/// each needs the one before: the header compression `ppp_generic` links,
/// PPP itself, its sockets' family and PPPoE.
pub(super) const FOR_PPP: [&str; 4] = [
    "drivers/net/slip/slhc.ko.xz",
    "drivers/net/ppp/ppp_generic.ko.xz",
    "drivers/net/ppp/pppox.ko.xz",
    "drivers/net/ppp/pppoe.ko.xz",
];

/// The guest's script: PPP's modules loaded, the loopback up, the daemon's
/// steps run and each said as a `PROBE` line.
const PPP_GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
for module in slhc ppp_generic pppox pppoe; do $B insmod /modules/$module.ko.xz; done
$B ip link set lo up
/usr/bin/atomos-testd attach-ppp lo > /ppp.txt 2>&1
echo "PROBE attach-ppp $?"
while read -r step rest; do echo "PROBE $step $rest"; done < /ppp.txt
$B sync
echo PROBE done
$B sleep 1
$B poweroff -f
"#;

/// The guest's UKI: its script, busybox, PPP's modules and the shipped
/// `atomos-testd`.
fn ppp_guest_image(parts: &Parts) -> Vec<u8> {
    let mut fs = disk_guest(parts, PPP_GUEST);
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    for module in FOR_PPP {
        let name = module.rsplit('/').next().expect("a file's name");
        fs.add(
            &format!("modules/{name}"),
            0o644,
            Entry::File(parts.module(module)),
        )
        .unwrap();
    }
    add_with_its_libraries(
        &mut fs,
        "usr/bin/atomos-testd",
        std::fs::read(atomos_testkit::measured::program("atomos-testd"))
            .expect("atomos-testd is readable"),
    );
    // Measured in a measured run: the guest runs `atomos-testd`.
    let line = measured_script(
        parts,
        &mut fs,
        &format!("console=ttyS0 panic=1 {}", atomos_testkit::qemu::FITTING),
    );
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// An error number of the kernel's as the daemon says it.
fn refused(errno: Errno) -> String {
    format!("error {}", errno.raw_os_error())
}

/// Verifies: REQ-ARG-17. Technique: partition -- the guest's one start of the daemon.
/// Oracle: specification (the guest's words; atomos-testd's own tests read the golden by its
/// tree).
#[test]
fn the_guest_starts_the_daemon_as_held_for_its_tree() {
    let line = PPP_GUEST
        .lines()
        .find_map(|line| line.strip_prefix("/usr/bin/atomos-testd "))
        .expect("the guest starts the daemon");
    let words: Vec<String> = line
        .split_once(" > ")
        .map_or(line, |(command, _)| command)
        .split(' ')
        .map(str::to_owned)
        .collect();
    assert_eq!(words, ["attach-ppp", "lo"]);
    atomos_testkit::command_line::held_starts(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        atomos_programs::TESTD.name,
        "ppp",
        &[words],
    );
}

/// Verifies: REQ-SYSCALL-4. Technique: scenario, partition. Oracle: observation.
#[test]
fn the_kernel_s_ppp_carries_a_pppoe_session_s_channel_through_a_unit_and_refuses_what_it_must() {
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let parts = Parts::fetched();
    let disk = vm_disk(&at, &ppp_guest_image(&parts), Vec::new());
    let mut machine = Machine::start(
        &super::firmware(&at),
        &at,
        &machine::Machine {
            memory: SMALL_GUEST_MEMORY,
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    drop(machine);
    let probe: BTreeMap<&str, &str> = reported(&said);
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    assert_eq!(probe.get("attach-ppp"), Some(&"0"), "{said}");
    let step = |name: &str| probe.get(name).copied().unwrap_or("not said");
    // The session: connected on the loopback once, refused on a card there
    // is none of (ENODEV) and again (EBUSY); the channel attached by its
    // index alone (ENXIO for another) and connected to the unit once
    // (EINVAL again); without CAP_NET_ADMIN, `/dev/ppp` refused (EPERM).
    for (name, expected) in [
        ("card", "ok 1".to_owned()),
        ("socket", "ok".to_owned()),
        ("connect-no-card", refused(Errno::NODEV)),
        ("connect", "ok".to_owned()),
        ("connect-again", refused(Errno::BUSY)),
        ("attach-no-channel", refused(Errno::NXIO)),
        ("attach", "ok".to_owned()),
        ("interface", "ok".to_owned()),
        ("unit-handed", "ok 0".to_owned()),
        ("channel-handed", refused(Errno::NOTTY)),
        ("connect-unit", "ok".to_owned()),
        ("connect-unit-again", refused(Errno::INVAL)),
        ("mru", "ok".to_owned()),
        ("np-mode-ipv4", "ok".to_owned()),
        ("np-mode-ipv6", "ok".to_owned()),
        ("session-frames", "ok".to_owned()),
        ("write", "ok 10".to_owned()),
        ("drop-capabilities", "ok".to_owned()),
        ("unit-unprivileged", refused(Errno::PERM)),
        ("attach-unprivileged", refused(Errno::PERM)),
    ] {
        assert_eq!(step(name), expected, "{name}:\n{said}");
    }
    // ENOTCONN, which only a socket's calls answer.
    let unconnected = step("channel-unconnected")
        .strip_prefix("error ")
        .and_then(|number| number.parse().ok())
        .and_then(Errno::new)
        .map(Errno::kind);
    assert_eq!(
        unconnected,
        Some(std::io::ErrorKind::NotConnected),
        "{said}"
    );
    assert!(step("channel").starts_with("ok "), "{said}");
    assert_eq!(step("unit"), "ok 0", "the first unit is ppp0:\n{said}");
    // Idle times: none either way before the unit carried a data packet --
    // the kernel's count then starts at no time of the unit's --, and once
    // one went each way, a few seconds at most.
    assert_eq!(step("idle-unused"), "ok never never", "{said}");
    assert_eq!(step("data-written"), "ok 22", "{said}");
    assert_eq!(step("data-injected"), "ok 42", "{said}");
    let idle: Vec<u64> = step("idle")
        .strip_prefix("ok ")
        .unwrap_or_default()
        .split(' ')
        .filter_map(|seconds| seconds.parse().ok())
        .collect();
    assert!(
        idle.len() == 2 && idle.iter().all(|seconds| *seconds < 60),
        "{said}"
    );
    // RFC 2516 4: the packet written to the channel left as a session
    // frame -- to the concentrator, from the loopback's address, nought;
    // `ETH_P_PPP_SES`; version and type 1, code nought, the session's
    // number and the payload's length; the packet, its protocol field
    // first -- which shows the kernel read the session's address as
    // `SocketAddrPppoe` wrote it.
    let echo = "c0210901000800000000";
    let sent = format!("02000000000a000000000000886411001234000a{echo}");
    assert_eq!(step("sent"), format!("ok {sent}"), "{said}");
    // And a frame from the concentrator in the session, on the card, read
    // from the channel as the packet it carries.
    assert_eq!(step("inject"), "ok 30", "{said}");
    assert_eq!(step("received"), format!("ok {echo}"), "{said}");
    // The same frame heard by a packet socket of the session's protocol on
    // the card, beside the kernel's PPPoE that handed its packet to the
    // channel: what an engine reads its session's control packets by
    // (decision 0145, item 2 as amended 2026-12-30).
    let injected = format!("00000000000002000000000a886411001234000a{echo}");
    assert_eq!(step("tapped"), format!("ok {injected}"), "{said}");
}
