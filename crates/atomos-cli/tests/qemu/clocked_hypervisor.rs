// SPDX-License-Identifier: Apache-2.0

//! The hypervisor's clock kept from a virtual machine as it starts
//! (decision 0207 as amended 2026-12-27; M5.250): its driver withheld, so
//! that the kernel holds no such clock at the time service's first look,
//! which says so at once and leaves the clock to the servers; or its name
//! in `/dev` withheld by udev until the service runs, which waits for
//! udev's naming and reads the clock once it is named.
//!
//! Technique: fault injection -- a drop-in of modprobe's and a rule of
//! udev's, laid over the machine's root by the test alone. Oracles: the
//! synchronising process's and the steerer's lines on the console, the
//! service's status, its invocation and restarts as systemd says them,
//! and the claims.

use std::time::Duration;

use atomos_testkit::qemu::{plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::world::{Hidden, PAST_ITS_END, TWO_OPERATORS, kept_by_the_world, withheld};
use super::{
    KEYS_AGREED, Off, STEPPED, UNITS, a_second_s_pause, as_the_clock_starts, each_held,
    monotonic_microseconds, slewed_away, stepped_by_what_it_was_off, stepped_once_on_the_console,
    stepped_soon_after_the_keys, the_time_service_s,
};
use crate::acceptance::booted::tail;
use crate::acceptance::pooled::{as_root, pooled_built_laying, pooled_started_as};
use crate::acceptance::vm::root_logs_in;

/// The rule of udev's that withholds the hypervisor clock's name from a
/// virtual machine, laid over its root by the test alone: the kernel holds
/// the clock, and `/dev/ptp_kvm`, which systemd's own rule makes, is taken
/// away again (`SYMLINK-=`, udev(7)).
const UNNAMED: (&str, &str) = (
    "/etc/udev/rules.d/99-atomos-test-ptp-kvm-unnamed.rules",
    "SUBSYSTEM==\"ptp\", ATTR{clock_name}==\"KVM virtual PTP\", SYMLINK-=\"ptp_kvm\"\n",
);

/// The rule the test writes as root once the time service started, where
/// udev reads rules written while it runs, after [`UNNAMED`]'s: the name
/// given back.
const NAMED: (&str, &str) = (
    "/run/udev/rules.d/99-zz-atomos-test-ptp-kvm-named.rules",
    "SUBSYSTEM==\"ptp\", ATTR{clock_name}==\"KVM virtual PTP\", SYMLINK+=\"ptp_kvm\"\n",
);

/// What the synchronising process says at once where the kernel holds no
/// hypervisor's clock and servers are configured.
const NOT_THERE: &str = "the hypervisor's clock is not there, and the clock is kept from its \
                         servers alone: the kernel holds no PTP clock of KVM's";

/// What it says once as it begins to wait for udev to name the clock the
/// kernel holds.
const AWAITED: &str =
    "the hypervisor's clock is awaited: the kernel holds it, and udev has not named it yet";

/// Verifies: REQ-TIME-196, M5.250. Technique: scenario, fault-injection. Oracle: observation.
#[test]
fn a_virtual_machine_whose_hypervisor_s_clock_is_withheld_is_set_by_its_servers_alone() {
    // KVM's virtual machine, its kernel on KVM's clock, and the driver of
    // the hypervisor's clock withheld ([`WITHHELD`]): the kernel holds no
    // such clock as the time service starts, which says so at once and
    // waits for nothing; the world's servers step the clock back once, as
    // on a bench.
    let off = Off::Ahead(PAST_ITS_END);
    let ((said, _), starts_at, around) =
        kept_by_the_world(TWO_OPERATORS, off, (Hidden::Withheld, &[]));
    assert!(
        said.contains("Booting paravirtualized kernel on KVM"),
        "not KVM's virtual machine:\n{}",
        tail(&said)
    );
    let told = the_time_service_s(&said);
    assert_eq!(told.matches(NOT_THERE).count(), 1, "{told}");
    assert!(
        !told.contains("the hypervisor's clock is awaited"),
        "{told}"
    );
    // At once: before the first keys were agreed with a server.
    let at = |words: &str| {
        told.lines()
            .find(|line| line.contains(words))
            .and_then(monotonic_microseconds)
            .unwrap_or_else(|| panic!("{words:?} was not said:\n{told}"))
    };
    assert!(at(NOT_THERE) <= at(KEYS_AGREED), "{told}");
    let (step, _) = stepped_once_on_the_console(&told);
    stepped_soon_after_the_keys(&told);
    stepped_by_what_it_was_off(step, off, starts_at, around);
    each_held(
        &said,
        &[
            "time:kept",
            "time:synchronised",
            "time:sync_target",
            "time:synchronised_target",
        ],
    );
}

/// Verifies: REQ-TIME-196, M5.250. Technique: scenario, state-transition. Oracle: observation.
#[test]
fn a_hypervisor_s_clock_named_after_the_time_service_started_is_read_once_udev_names_it() {
    // The pooled machine, KVM's, its clock three days ahead and the
    // hypervisor's clock its one source; the kernel holds the clock, and
    // udev's name of it is withheld at boot ([`UNNAMED`]): the time service
    // says once that it waits for it, and nothing sets the clock. Root
    // gives the name back ([`NAMED`]) while the service runs: udev's
    // naming wakes it, it reads the clock and steps it back once -- the
    // same process, never started again.
    let at = workspace();
    let own = pooled_built_laying(&at, &[withheld(UNNAMED)]);
    let off = Off::Ahead(Duration::from_hours(72));
    let (machine, port) = pooled_started_as(
        &at,
        &at,
        &own,
        (Some(&as_the_clock_starts(off.of_now())), &[]),
    );
    let awaiting = plain(&machine.until(&[AWAITED], Timeout::Boot.duration()));
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    let before = as_root(
        port,
        &root,
        "cat /sys/class/ptp/*/clock_name; test -e /dev/ptp_kvm || echo unnamed; \
         systemctl show --property=InvocationID atomos-time.service",
    );
    eprintln!("before the name:\n{before}");
    assert!(
        before.contains("KVM virtual PTP") && before.contains("unnamed"),
        "{before}"
    );
    // Nothing stepped the clock before it was named: the whole console
    // up to now.
    let unnamed = plain(&machine.said());
    assert!(
        !the_time_service_s(&unnamed).contains(STEPPED),
        "stepped before the clock was named:\n{unnamed}"
    );
    assert_eq!(
        the_time_service_s(&awaiting).matches(AWAITED).count(),
        1,
        "{awaiting}"
    );
    let named = as_root(
        port,
        &root,
        &format!(
            "mkdir -p /run/udev/rules.d && printf '%s' '{}' > {} && udevadm control --reload && \
             udevadm trigger --settle --action=add --subsystem-match=ptp && ls -l /dev/ptp_kvm",
            NAMED.1, NAMED.0
        ),
    );
    eprintln!("named:\n{named}");
    let stepped = plain(&machine.until(&[STEPPED], Timeout::Scenario.duration()));
    // The service's record follows the step at its next round: asked until
    // it names the hypervisor's offset within what is slewed away.
    let status = slewed_away(
        || as_root(port, &root, "/usr/lib/atomos/atomos-time status"),
        30,
        a_second_s_pause,
    );
    let after = status
        + &as_root(
            port,
            &root,
            &format!(
                "systemctl show --property=InvocationID --property=NRestarts \
                 atomos-time.service; journalctl --boot --no-pager --output=cat {UNITS}"
            ),
        );
    eprintln!("after the name:\n{after}");
    assert!(after.contains("source hypervisor kvm agreeing "), "{after}");
    assert!(after.contains("NRestarts=0"), "{after}");
    let invocation = before
        .lines()
        .find(|line| line.starts_with("InvocationID="))
        .unwrap_or_else(|| panic!("no invocation:\n{before}"));
    assert!(
        after.lines().any(|line| line == invocation),
        "started again:\n{after}"
    );
    assert_eq!(after.matches(AWAITED).count(), 1, "{after}");
    assert!(
        !after.contains("the hypervisor's clock is not there"),
        "{after}"
    );
    assert_eq!(
        the_time_service_s(&stepped).matches(STEPPED).count(),
        1,
        "{stepped}"
    );
    drop(machine);
}
