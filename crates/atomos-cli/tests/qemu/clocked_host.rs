// SPDX-License-Identifier: Apache-2.0

//! The clock of a machine of [`super`]'s tests read against the host's,
//! as root asks it over SSH: the time it reads, how far behind the host's
//! it is, and the hypervisor clock's driver that systemd's own unit loads
//! (decision 0207, M5.7). Split from that file (CONTRIBUTING.md §5d rule
//! 10).

use std::path::Path;
use std::time::{Duration, SystemTime};

use super::SET_WITHIN;
use crate::acceptance::pooled::as_root;
use crate::acceptance::shipped;

/// systemd's unit that loads the hypervisor clock's driver, and what
/// systemd says of it: where it was read from, what was laid over it, how
/// its command ended and what the unit's result was.
const THE_DRIVER_S_UNIT: &str = "systemctl show --property=FragmentPath --property=DropInPaths \
                                 --property=ExecMainCode --property=ExecMainStatus \
                                 --property=Result modprobe@ptp_kvm.service";

/// That the hypervisor clock's driver, on the machine behind `port` read
/// as root by `key`, was loaded by systemd's own unit as systemd ships it
/// (decision 0207, M5.7): read from systemd's template with nothing laid
/// over it, its `modprobe` run and exited 0 (`CLD_EXITED`, 1, with status
/// 0) -- on KVM the driver loads -- and the unit's result a success. A
/// one-shot unit without `RemainAfterExit=` ends `inactive (dead)` once it
/// finished, so its state says no more than that.
pub(super) fn the_driver_is_loaded_by_systemd_s_own_unit(port: u16, key: &Path) {
    let shown = as_root(port, key, THE_DRIVER_S_UNIT);
    eprintln!("the driver's unit:\n{shown}");
    let mut read: Vec<&str> = shown.lines().map(str::trim_end).collect();
    read.sort_unstable();
    assert_eq!(
        read,
        [
            "DropInPaths=",
            "ExecMainCode=1",
            "ExecMainStatus=0",
            "FragmentPath=/usr/lib/systemd/system/modprobe@.service",
            "Result=success",
        ],
        "{shown}"
    );
}

/// That the machine behind `port`, asked as root by `key`, reads the
/// host's time, within the second the kernel's mark allows.
pub(super) fn reads_the_host_s_time(port: u16, key: &Path) {
    reads_the_time(port, key, Duration::ZERO);
}

/// That the machine behind `port`, read as root by `key`, reads the world's
/// time -- the host's, `ahead` -- within [`SET_WITHIN`].
pub(super) fn reads_the_time(port: u16, key: &Path, ahead: Duration) {
    let before = SystemTime::now() + ahead;
    let read = as_root(port, key, "date +%s%N");
    let after = SystemTime::now() + ahead;
    let read: i128 = read
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no time in {read:?}"));
    let within = i128::try_from(SET_WITHIN.as_nanos()).expect("a second fits");
    assert!(
        (i128::from(shipped::nanoseconds(before)) - within
            ..=i128::from(shipped::nanoseconds(after)) + within)
            .contains(&read),
        "the machine reads {read} ns, the world between {} and {} ns",
        i128::from(shipped::nanoseconds(before)),
        i128::from(shipped::nanoseconds(after))
    );
}

/// The host's clock less the machine's behind `port`, read as root by
/// `key`, in nanoseconds, and the half of the reading's round trip it is
/// known within.
pub(super) fn behind_the_host_s(port: u16, key: &Path) -> (i128, i128) {
    let before = i128::from(shipped::nanoseconds(SystemTime::now()));
    let read = as_root(port, key, "date +%s%N");
    let after = i128::from(shipped::nanoseconds(SystemTime::now()));
    let read: i128 = read
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no time in {read:?}"));
    (i128::midpoint(before, after) - read, (after - before) / 2)
}
