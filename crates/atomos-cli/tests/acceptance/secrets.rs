// SPDX-License-Identifier: Apache-2.0

//! A desktop session's secrets (decision 0242): `ada`, logged in, keeps a
//! secret with `secret-tool`, the command-line client of libsecret -- the
//! library an app keeps its secrets through -- and reads it back, while a
//! capture of her session bus records everything on it. The secret is
//! nowhere in the capture, and the attribute it is found by is there: the
//! control that the capture saw the traffic. The store on disk does not
//! hold it either; the journal says who read and kept it, told by the
//! cgroup of its process; and `plain`, asked for on the bus, is refused.
//! The service holds it in secret memory, none of its memory leaves it for
//! a swap device or a core dump, and the machine offers no hibernation.
//!
//! `secret-tool` is the test's oracle, laid on the test's machine alone
//! ([`CLIENT`]): the desktop lays no command-line client of the secrets.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_config::schema::Target;
use atomos_journal::message::secret_service::{
    COLLECTION, CONNECTION, PROGRAM, SECRET_SERVICE_SECRET_GIVEN, SECRET_SERVICE_SECRET_KEPT,
};
use atomos_testkit::timeout::Timeout;

use super::alarms::{Desktop, a_desktop_with};
use super::desktop::its_hardware;
use super::entries;
use crate::common::value_of;

/// What the test adds to the desktop's configuration: libsecret's
/// command-line client, which speaks the Secret Service API on the
/// session bus as every app linking libsecret does -- the test's client,
/// never the product's.
pub(crate) const CLIENT: &str = "packages: [libsecret-tools]\n";

/// A desktop to log in to ([`super::alarms::a_desktop_to_log_in_to`]), with
/// [`CLIENT`] laid on it.
pub(crate) fn a_desktop_with_a_client_of_its_secrets(at: &Path) -> Desktop {
    a_desktop_with(
        at,
        "",
        CLIENT,
        |network| its_hardware(at, network),
        &[],
        Target::Vm,
    )
    .0
}

/// The secret: no other message of the machine carries it.
const SECRET: &str = "qemu-secret-4f1c9a27d03b";

/// The attribute it is kept and found by, which is no secret.
const CONTROL: &str = "qemu-control-77e25b10c9a4";

/// The label the person reads it as, which no entry of the journal holds.
const LABEL: &str = "QEMU secret";

/// How the provider's records name a process of the person's login
/// session, which runs outside her service manager.
const OUTSIDE: &str = "outside";

/// What the capture of `ada`'s session bus and her store hold of the
/// secret and of its attribute, while she keeps it and reads it back: the
/// lines `read=`, `secret=`, `control=` and `sealed=`.
fn kept_and_read(desktop: &Desktop) -> String {
    desktop.as_ada(&format!(
        "busctl --user capture > /tmp/secrets.pcap 2>/dev/null & watcher=$!\n\
         sleep 2\n\
         printf %s '{SECRET}' | secret-tool store --label='{LABEL}' purpose {CONTROL}\n\
         echo \"read=$(secret-tool lookup purpose {CONTROL})\"\n\
         sleep 2\n\
         kill $watcher; wait $watcher\n\
         echo \"secret=$(grep -c -a {SECRET} /tmp/secrets.pcap)\"\n\
         echo \"control=$(grep -c -a {CONTROL} /tmp/secrets.pcap)\"\n\
         echo \"sealed=$(grep -c -a {SECRET} ~/.local/share/atomos-secret-service/secrets)\"\n\
         rm -f /tmp/secrets.pcap\n"
    ))
}

/// The journal's selection of the provider's records of the secrets of
/// the collection `login` given to or kept for a process of ada's login
/// session: by the records' fields, each quoted for the shell the
/// selection is read by -- each record written as JSON with the connection
/// it names, whose message its reader finds by its identity ([`entries`]).
fn selection() -> String {
    format!(
        "_SYSTEMD_USER_UNIT=atomos-secret-service.service \
         \"{}=login\" \"{}={OUTSIDE}\" {}",
        COLLECTION.word(),
        PROGRAM.word(),
        entries::json_options(&[CONNECTION.word()]),
    )
}

/// The step: kept, read, never on the bus in the clear, sealed on disk,
/// said in the journal; and `plain` refused on the bus.
pub(crate) fn a_secret_is_kept_and_read_and_never_seen_on_the_bus(desktop: &Desktop) {
    let said = kept_and_read(desktop);
    println!("{said}");
    assert_eq!(value_of(&said, "read"), SECRET, "{said}");
    assert_eq!(
        value_of(&said, "secret"),
        "0",
        "the secret crossed the bus in the clear"
    );
    assert_ne!(
        value_of(&said, "control"),
        "0",
        "the capture saw nothing: {said}"
    );
    assert_eq!(
        value_of(&said, "sealed"),
        "0",
        "the store holds the secret unsealed"
    );

    // `secret-tool` runs in ada's login session, not under her service
    // manager: the provider tells it so, by the cgroup of its process,
    // and never as a process it could not tell. Each record is found by
    // its message and its fields (decision 0256): the program it was given
    // to or kept for, and the connection on the session bus it asked on: a
    // unique name, which begins with `:1.`. It names the item by its number
    // in its collection, never by the label the person reads it as: a
    // name a person gave is their content (CONTRIBUTING §12d,
    // REQ-SEC-250), and the label stands in no field of the service's
    // entries, at any level.
    for message in [&SECRET_SERVICE_SECRET_GIVEN, &SECRET_SERVICE_SECRET_KEPT] {
        let said = desktop.line_of(
            &selection(),
            |line| {
                entries::Said::of_line(line).is_some_and(|said| {
                    said.is(message)
                        && said
                            .field(CONNECTION.word())
                            .is_some_and(|connection| connection.starts_with(":1."))
                })
            },
            Timeout::Answer.duration(),
        );
        println!("{said}");
    }
    let labelled = desktop.as_root(&format!(
        "echo \"labelled=$(journalctl -b -q --no-pager -o verbose \
         _SYSTEMD_USER_UNIT=atomos-secret-service.service | grep -c -F '{LABEL}')\""
    ));
    assert_eq!(
        value_of(&labelled, "labelled"),
        "0",
        "the service's entries name the item by its label: {labelled}"
    );

    // The breaker's other half: asked for on the bus, `plain` is refused.
    let plain = desktop.as_ada(
        "busctl --user call org.freedesktop.secrets /org/freedesktop/secrets \
         org.freedesktop.Secret.Service OpenSession sv plain s '' 2>&1; echo status=$?",
    );
    assert!(!plain.contains("status=0"), "{plain}");
    assert!(plain.contains("plain"), "{plain}");

    the_secrets_are_in_memory_nothing_else_reads(desktop);
}

/// The Secret Service holding the secret it kept: in secret memory, which
/// the kernel itself does not map (`memfd_secret(2)`, the secretmemory
/// block), within the memory-lock limit it runs with, which the step says;
/// none of its memory for a swap device, the compressed cache or a core
/// dump (its unit's `MemorySwapMax=0`, `MemoryZSwapMax=0`, `LimitCORE=0`);
/// and the machine never hibernating while it does -- the kernel offers no
/// hibernation where it is locked down or secret memory is in use
/// (kernel/power/hibernate.c's `hibernation_available`), so `disk` is no
/// state of `/sys/power/state`.
fn the_secrets_are_in_memory_nothing_else_reads(desktop: &Desktop) {
    let unit = "atomos-secret-service.service";
    let ran = desktop.as_ada(&format!(
        "echo \"pid=$(systemctl --user show -P MainPID {unit})\"\n\
         echo \"group=$(systemctl --user show -P ControlGroup {unit})\"\n"
    ));
    println!("{ran}");
    let (pid, group) = (value_of(&ran, "pid"), value_of(&ran, "group"));
    // Root reads them: the service made itself undumpable, so its records
    // in `/proc` are root's.
    let held = desktop.as_root(&format!(
        "echo \"swap=$(cat /sys/fs/cgroup{group}/memory.swap.max)\"\n\
         echo \"zswap=$(cat /sys/fs/cgroup{group}/memory.zswap.max)\"\n\
         echo \"core=$(grep 'Max core file size' /proc/{pid}/limits)\"\n\
         echo \"memlock=$(grep 'Max locked memory' /proc/{pid}/limits)\"\n\
         echo \"secretmem=$(grep -c secretmem /proc/{pid}/maps)\"\n\
         echo \"states=$(cat /sys/power/state)\"\n"
    ));
    println!("{held}");
    assert_eq!(value_of(&held, "swap"), "0", "{held}");
    assert_eq!(value_of(&held, "zswap"), "0", "{held}");
    // `Max core file size  0  0  bytes`: soft and hard alike.
    let core: Vec<&str> = value_of(&held, "core").split_whitespace().collect();
    assert_eq!(core.get(4..), Some(&["0", "0", "bytes"][..]), "{held}");
    assert_ne!(value_of(&held, "secretmem"), "0", "{held}");
    // `Max locked memory  8388608  8388608  bytes`: systemd's default, the
    // room the person's secret memory has, counted over all their
    // processes (decision 0156 as amended 2026-12-27).
    let memlock: Vec<&str> = value_of(&held, "memlock").split_whitespace().collect();
    assert_eq!(
        memlock.get(3..),
        Some(&["8388608", "8388608", "bytes"][..]),
        "{held}"
    );
    assert!(
        !value_of(&held, "states")
            .split_whitespace()
            .any(|state| state == "disk"),
        "{held}"
    );
}
