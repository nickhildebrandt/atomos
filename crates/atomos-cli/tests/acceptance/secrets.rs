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
//! Nothing starts the service but a call for its name (decision 0242 point
//! 1, as amended 2027-01-01): her graphical session reached, her service
//! manager has started it no time, and once the first call for
//! `org.freedesktop.secrets` is answered, once. The breaker: with its bus
//! file read as empty, the same call finds no owner and starts nothing.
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
use atomos_modules::desktop::SECRETS_BUS_FILE;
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

/// The Secret Service's unit of the person's service manager.
const UNIT: &str = "atomos-secret-service.service";

/// The journal's match of a unit's run beginning, said by its service
/// manager as the start job begins (the catalogue's `UNIT_STARTING`,
/// systemd's `SD_MESSAGE_UNIT_STARTING`).
fn unit_starting() -> String {
    let id = atomos_journal::message::id(&atomos_catalogue::journal::systemd::UNIT_STARTING);
    format!("MESSAGE_ID={id}")
}

/// The journal's match of a unit of a person's service manager reached, a
/// target's included, said by the manager as its start job ends (the
/// catalogue's `UNIT_STARTED`, systemd's `SD_MESSAGE_UNIT_STARTED`).
fn unit_started() -> String {
    let id = atomos_journal::message::id(&atomos_catalogue::journal::systemd::UNIT_STARTED);
    format!("MESSAGE_ID={id}")
}

/// The call the bus starts the service for: `plain`, asked for on the
/// bus, which the service refuses and names; with the line `status=`.
const OPEN_PLAIN: &str = "busctl --user call org.freedesktop.secrets /org/freedesktop/secrets \
                          org.freedesktop.Secret.Service OpenSession sv plain s '' 2>&1; \
                          echo status=$?";

/// `ada`'s bus told to read its service files again (`ReloadConfig`),
/// which it answers once it has.
fn bus_files_read_again(desktop: &Desktop) {
    let said = desktop.as_ada(
        "busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus \
         ReloadConfig 2>&1; echo status=$?",
    );
    println!("{said}");
    assert_eq!(value_of(&said, "status"), "0", "{said}");
}

/// How many times `ada`'s service manager began to start the Secret
/// Service this boot, as the manager's own records say: one
/// [`unit_starting`] record each.
fn secret_service_starts(desktop: &Desktop) -> usize {
    desktop
        .journal(&format!("{} USER_UNIT={UNIT}", unit_starting()))
        .lines()
        .count()
}

/// The step: started by its first call alone; kept, read, never on the
/// bus in the clear, sealed on disk, said in the journal; and `plain`
/// refused on the bus.
pub(crate) fn a_secret_is_kept_and_read_and_never_seen_on_the_bus(desktop: &Desktop) {
    // Her graphical session reached, which starts the session's other
    // infrastructure, and the service not started: no unit wants it.
    let reached = desktop.line_of(
        &format!("{} USER_UNIT=graphical-session.target", unit_started()),
        |_| true,
        Timeout::Answer.duration(),
    );
    println!("{reached}");
    assert_eq!(
        secret_service_starts(desktop),
        0,
        "started before anything called it"
    );

    // The breaker: its bus file read as empty -- an empty file bound over
    // it by root, as the image's own is read-only -- and the bus told to
    // read its files again. The call finds no owner and starts nothing.
    let bound = desktop.as_root(&format!(
        "mount --bind /dev/null {SECRETS_BUS_FILE} && echo bound=yes"
    ));
    assert_eq!(value_of(&bound, "bound"), "yes", "{bound}");
    bus_files_read_again(desktop);
    let unowned = desktop.as_ada(OPEN_PLAIN);
    println!("{unowned}");
    assert!(
        unowned.contains("org.freedesktop.secrets was not provided by any .service files"),
        "{unowned}"
    );
    assert_eq!(
        secret_service_starts(desktop),
        0,
        "started with its bus file read as empty"
    );
    let given_back = desktop.as_root(&format!("umount {SECRETS_BUS_FILE} && echo given-back=yes"));
    assert_eq!(value_of(&given_back, "given-back"), "yes", "{given_back}");
    bus_files_read_again(desktop);

    // The first call for its name, which the bus starts it for: `plain`,
    // asked for on the bus, refused -- by the service, which names it.
    let plain = desktop.as_ada(OPEN_PLAIN);
    println!("{plain}");
    assert!(!plain.contains("status=0"), "{plain}");
    assert!(plain.contains("plain"), "{plain}");
    let started = desktop.line_of(
        &format!("{} USER_UNIT={UNIT}", unit_starting()),
        |_| true,
        Timeout::Answer.duration(),
    );
    println!("{started}");
    assert_eq!(
        secret_service_starts(desktop),
        1,
        "the first call started it other than once"
    );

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

    the_secrets_are_in_memory_nothing_else_reads(desktop);
    // One start served every call.
    assert_eq!(
        secret_service_starts(desktop),
        1,
        "started again while it served"
    );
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
    let ran = desktop.as_ada(&format!(
        "echo \"pid=$(systemctl --user show -P MainPID {UNIT})\"\n\
         echo \"group=$(systemctl --user show -P ControlGroup {UNIT})\"\n"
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
