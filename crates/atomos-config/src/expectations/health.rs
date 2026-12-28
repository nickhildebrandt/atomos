// SPDX-License-Identifier: Apache-2.0

//! The claims about the machine's hardware every image makes (V5): on real
//! hardware `smartd` runs and watches every disk that answers SMART, and none
//! of them says it is failing; on a virtual machine `smartd` is left out, as
//! the owner decided (round 15), whose disks are the host's to watch. That it
//! runs under its ceiling is the hardening's claim, as for every daemon of
//! Debian's atomos confines. And every memory controller's error counters
//! are checked every day, and nought (Q-294); systemd keeps the hardware
//! watchdog, where there is one, which resets a hung machine; and the
//! temperatures and fans are watched against their limits, and within them.
//! And `smartd` changes no disk, and the disks atomos holds whole are given their
//! self-tests on their schedule (roadmap M7.92).

use super::{
    Breaker, Check, Expectation, Level, Origin, Outcome, Section, Why, dropped_in_sections, quoted,
};

/// `smartd`'s unit, as Debian names it.
pub(super) const UNIT: &str = "smartmontools.service";

/// `smartd` left out where it was meant to be: on a virtual machine, skipped
/// by its unit's own condition, and not running. A shell condition.
const SKIPPED: &str = "{ systemd-detect-virt --quiet && \
                       [ \"$(systemctl show --property=ConditionResult --value smartmontools.service)\" = no ] && \
                       [ \"$(systemctl show --property=ActiveState --value smartmontools.service)\" = inactive ]; }";

/// The check of the memory controllers' error counters.
const MEMORY_ERRORS: &str = "atomos-memory-errors";

/// What `smartd` is told of every disk, the whole of `/etc/smartd.conf`
/// (roadmap M7.92): every disk found, all of SMART asked, a sleeping disk
/// not woken -- each read, and none changed: no self-test, no setting. The
/// health module writes it from its closed list of what reads.
pub const SMARTD_WATCHES: &str = "DEVICESCAN -a -n standby,q";

/// Where `smartd` reads what it watches.
const SMARTD_CONF: &str = "/etc/smartd.conf";

/// Where the breaker keeps `smartd`'s line while it is broken.
const SMARTD_CONF_KEPT: &str = "/run/atomos-smartd.conf.kept";

/// The line every image wrote before roadmap M7.92, which gave every disk
/// `smartd` found -- another system's too -- its self-tests and changed its
/// settings: what the breaker puts back.
const SMARTD_TESTED_EVERY_DISK: &str =
    "DEVICESCAN -a -o on -S on -n standby,q -s (S/../../7/03|L/../15/./04)";

/// The self-tests of the disks atomos holds whole, each kind its timer's
/// (roadmap M7.92): `atomos-disk-self-test-<kind>.timer`.
pub const SELF_TESTS: [&str; 2] = ["short", "extended"];

/// The service of the self-test `kind` of the disks atomos holds whole.
#[must_use]
pub fn self_test_unit(kind: &str) -> String {
    format!("atomos-disk-self-test-{kind}.service")
}

/// systemd's manager, asked and told over the bus: the watchdog's time.
const MANAGER: &str = "busctl set-property org.freedesktop.systemd1 /org/freedesktop/systemd1 \
                       org.freedesktop.systemd1.Manager RuntimeWatchdogUSec t";

/// The service that watches the sensors.
const SENSORS: &str = "atomos-sensors.service";

/// The persistent store a kernel writes its last messages to as it panics,
/// on every machine (decision 0250): the firmware's UEFI variable store,
/// through Debian's `efi_pstore` -- named on the kernel command line as the
/// one backend `pstore` takes (`pstore.backend=`), so that no other store
/// the platform offers registers first.
pub const CRASH_STORE: &str = "efi_pstore";

/// The firmware's variables, as efivarfs shows them: where `efi_pstore`
/// writes a panic's record, one variable a part.
const VARIABLES: &str = "/sys/firmware/efi/efivars";

/// What `efi_pstore` names a part of a record in the firmware's store, before
/// its numbers and the GUID the kernel files crash records under
/// (`LINUX_EFI_CRASH_GUID`).
const RECORD_PART: &str = "dump-type0-";

/// `LINUX_EFI_CRASH_GUID`, which every variable `efi_pstore` writes is filed
/// under.
const CRASH_GUID: &str = "cfc8fc79-be2e-4ddc-97f0-9f98bfe298a0";

/// The least room the firmware's store must have left for a panic's record,
/// in bytes, as efivarfs says it: the firmware's own figure less the 5 KiB
/// the kernel keeps free whatever it is asked to write (`EFI_MIN_RESERVE`),
/// which efivarfs leaves out of what it calls available. A record is the
/// kernel's log up to `kmsg_bytes`, 10 KiB, compressed into variables of
/// 1 KiB each with their names and headers: some 12 KB of the store,
/// measured under OVMF (decision 0250); 16 KiB leaves room for one with a
/// margin.
const CRASH_ROOM: u64 = 16 << 10;

/// A breaker's crash record: a part of one written into the firmware's store
/// as `efi_pstore` names it, a variable non-volatile and seen at runtime
/// (attributes 7, little-endian before the data), that says whose it is --
/// and taken away again. A machine that resets before it is taken away
/// reads it at its next start as a record of a crash, saying so.
const FORGED_PART: &str = "dump-type0-1-1-1-D";

/// What every image claims about its hardware's health.
pub(super) fn derive() -> Vec<Expectation> {
    let mut out = sensors().to_vec();
    out.push(watchdog());
    out.extend(memory());
    out.extend(disks());
    out.push(disks_only_read());
    out.extend(SELF_TESTS.map(self_tested));
    out.extend(crashes());
    out
}

/// A kernel that panics leaves its record (decision 0250): written to the
/// firmware's store as it panics, with room there for it, and read into the
/// journal at the next start by `systemd-pstore`, which takes it out of the
/// store again -- nothing left there unread.
fn crashes() -> [Expectation; 4] {
    let module = format!("/sys/module/{CRASH_STORE}");
    let record = format!("{VARIABLES}/{FORGED_PART}-{CRASH_GUID}");
    [
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("rmmod {CRASH_STORE}"),
                mends: format!("modprobe {CRASH_STORE}"),
                outcome: Outcome::Otherwise,
            },
            id: "health:crash_store".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("health"),
            // The backend pstore took is the firmware's store, its module
            // loaded and not told to write nothing, and pstore's file system
            // there for the records it reads back.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "backend=$(cat /sys/module/pstore/parameters/backend) && \
                         [ \"$backend\" = {CRASH_STORE} ] || \
                         {{ echo \"pstore writes to ${{backend:-nothing}}\"; exit 1; }}; \
                         [ \"$(cat {module}/initstate)\" = live ] && \
                         [ \"$(cat {module}/parameters/pstore_disable)\" = N ] || \
                         {{ echo '{CRASH_STORE} is not loaded, or writes nothing'; exit 1; }}; \
                         findmnt -n -t pstore /sys/fs/pstore >/dev/null || \
                         {{ echo 'no pstore file system at /sys/fs/pstore'; exit 1; }}"
                    ),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Hardware,
                "the firmware's own store, which only writing it full would break -- and a \
                 firmware whose store is full may not start again",
            ),
            id: "health:crash_room".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // What efivarfs says is free in the store (QueryVariableInfo),
            // at least a record's room.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "free=$(stat -f -c '%a %S' {VARIABLES} | {{ read -r blocks size && \
                         echo $((blocks * size)); }}) && [ \"$free\" -ge {CRASH_ROOM} ] || \
                         {{ echo \"the firmware's store has ${{free:-no}} bytes free, and a \
                         panic's record needs {CRASH_ROOM}\"; exit 1; }}"
                    ),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "printf '\\007\\000\\000\\000atomos breaker, no crash' > {}",
                    quoted(&record)
                ),
                mends: format!("rm {}", quoted(&record)),
                outcome: Outcome::Otherwise,
            },
            id: "health:crash_records_read".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // Nothing pstore shows, and no part of a record in the
            // firmware's store: systemd-pstore took every record there was
            // at this start, and nothing crashed since. A part is one
            // efivarfs reads whole -- its attributes, four bytes, and data:
            // efivarfs lists what the store held as it was mounted, and
            // keeps listing a variable `efi_pstore` erased since, which
            // reads as empty (measured, decision 0250).
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "left=$(ls -A /sys/fs/pstore; cd {VARIABLES} && for part in {RECORD_PART}*-{CRASH_GUID}; do \
                         [ \"$(head -c 5 \"$part\" 2>/dev/null | wc -c)\" -eq 5 ] && echo \"$part\"; \
                         done); [ -z \"$left\" ] || {{ echo \"crash records unread:\" $left; exit 1; }}"
                    ),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mkdir -p /run/systemd/pstore.conf.d && printf '[PStore]\\nStorage=external\\n' \
                         > /run/systemd/pstore.conf.d/zz-atomos-broken.conf"
                    .to_owned(),
                mends: "rm /run/systemd/pstore.conf.d/zz-atomos-broken.conf".to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "health:crash_records_journalled".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("health"),
            // systemd-pstore writes a record into the journal, which is kept
            // where the machine keeps it, and nowhere else; and takes it out
            // of the store, which has room for the next.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "said=$(systemd-analyze cat-config systemd/pstore.conf) && \
                     [ \"$(printf '%s\\n' \"$said\" | sed -n 's/^Storage=//p' | tail -n 1)\" = journal ] \
                     && [ \"$(printf '%s\\n' \"$said\" | sed -n 's/^Unlink=//p' | tail -n 1)\" = yes ] \
                     || { echo 'systemd-pstore keeps its records elsewhere than the journal, or \
                     leaves them in the store'; exit 1; }"
                        .to_owned(),
                ],
            },
        },
    ]
}

/// The temperatures and fans watched, and within their limits.
fn sensors() -> [Expectation; 2] {
    [
        Expectation {
            breaker: super::stopped(SENSORS, Outcome::Otherwise),
            id: "health:sensors_watched".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "systemctl".to_owned(),
                    "is-active".to_owned(),
                    "--quiet".to_owned(),
                    SENSORS.to_owned(),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::Hardware,
                "the machine's own sensors, which nothing on it changes short of the machine \
                 running too hot or a fan stopping",
            ),
            id: "health:sensors_within_limits".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // No critical alarm a sensor's driver raised -- a critical mark's,
            // a fan's, a temperature's own -- and no temperature at its
            // critical mark: what the service says at its critical level,
            // asked once. A high mark passed is the journal's warning, not
            // this; a machine with no sensors -- a virtual one -- has none.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "past=''; for alarm in /sys/class/hwmon/hwmon*/*_alarm; do \
                     [ -r \"$alarm\" ] || continue; read -r raised < \"$alarm\" || continue; \
                     [ \"$raised\" = 1 ] || continue; case \"${alarm##*/}\" in \
                     *_crit_alarm|*_lcrit_alarm|*_emergency_alarm|fan*_alarm|temp[0-9]_alarm|temp[0-9][0-9]_alarm) \
                     past=\"$past $alarm\" ;; esac; done; \
                     for input in /sys/class/hwmon/hwmon*/temp*_input; do \
                     critical=\"${input%_input}_crit\"; \
                     [ -r \"$input\" ] && [ -r \"$critical\" ] || continue; \
                     read -r reading < \"$input\" && read -r limit < \"$critical\" || continue; \
                     [ \"$reading\" -ge \"$limit\" ] 2>/dev/null && past=\"$past $input\"; done; \
                     [ -z \"$past\" ] || { echo \"past its limit:$past\"; exit 1; }"
                        .to_owned(),
                ],
            },
        },
    ]
}

/// systemd keeping the hardware watchdog.
fn watchdog() -> Expectation {
    Expectation {
        // The watchdog let go, by systemd, and kept again: the minute
        // in microseconds.
        breaker: Breaker::Commands {
            breaks: format!("{MANAGER} 0"),
            mends: format!("{MANAGER} 60000000"),
            outcome: Outcome::Otherwise,
        },
        id: "health:watchdog".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("health"),
        // A minute asked for; and where the machine has a watchdog,
        // systemd has pinged it -- a machine with none goes on as it
        // would.
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "[ \"$(systemctl show --property=RuntimeWatchdogUSec --value)\" = 1min ] || \
                 { echo 'systemd keeps no watchdog'; exit 1; }; \
                 [ -e /dev/watchdog0 ] || exit 0; \
                 [ -n \"$(systemctl show --property=WatchdogLastPingTimestamp --value)\" ] || \
                 { echo 'the watchdog is there and systemd does not ping it'; exit 1; }"
                    .to_owned(),
            ],
        },
    }
}

/// The memory controllers' error counters, checked every day and nought.
fn memory() -> [Expectation; 2] {
    let timer = format!("{MEMORY_ERRORS}.timer");
    [
        Expectation {
            breaker: super::stopped(timer.clone(), Outcome::Otherwise),
            id: "health:memory_errors_watched".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "systemctl".to_owned(),
                    "is-active".to_owned(),
                    "--quiet".to_owned(),
                    timer,
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Hardware,
                "the memory controllers' own count of the errors they met, which nothing short \
                 of failing memory raises",
            ),
            id: "health:memory_errors".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // The check run once, under its confinement, to its end: every
            // count nought, or no controller EDAC knows -- a virtual
            // machine's.
            check: Check::CommandSucceeds {
                argv: vec![
                    "systemctl".to_owned(),
                    "start".to_owned(),
                    format!("{MEMORY_ERRORS}.service"),
                ],
            },
        },
    ]
}

/// The disks that answer SMART, watched and healthy.
fn disks() -> [Expectation; 2] {
    [
        Expectation {
            breaker: failed_to_start(),
            id: "health:disks_watched".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // Skipped where it is meant to be; anywhere else running, and
            // every disk smartctl finds said by its run as one it took into
            // its list -- its own lines, by the run's id, so that a run before
            // it does not answer. A disk it could not open under its
            // confinement it says it could not.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "{SKIPPED} && exit 0; \
                         [ \"$(systemctl show --property=ActiveState --value {UNIT})\" = active ] || \
                         {{ echo 'smartd does not run'; exit 1; }}; \
                         run=$(systemctl show --property=InvocationID --value {UNIT}) && \
                         said=$({read}) && \
                         smartctl --scan | while read -r disk _; do \
                         printf '%s\\n' \"$said\" | grep -F -e \"Device: $disk,\" -e \"Device: $disk [\" \
                         | grep -qF 'Adding to \"monitor\" list' \
                         || {{ echo \"smartd does not watch $disk\"; exit 1; }}; done",
                        read = super::reading::read("-q -o cat _SYSTEMD_INVOCATION_ID=\"$run\""),
                    ),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::Hardware,
                "each disk's own verdict on itself, which nothing on the machine changes short \
                 of the disk failing",
            ),
            id: "health:disks_healthy".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // Each disk asked for its health as smartctl finds it: failing
            // (8) or a figure past the point the maker says it fails at (16)
            // is a disk to replace. The rest of what smartctl's status says
            // -- a log with an old error in it -- is not.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "smartctl --scan | while read -r disk _ kind _; do \
                     smartctl -q silent -H -d \"$kind\" \"$disk\"; said=$?; \
                     [ $((said & 24)) -eq 0 ] || { echo \"$disk says it is failing\"; exit 1; }; done"
                        .to_owned(),
                ],
            },
        },
    ]
}

/// `smartd` reads every disk and changes none (roadmap M7.92): its line
/// is the one of what reads alone. A disk atomos does not hold whole --
/// another system's -- is given no self-test and has no setting changed.
fn disks_only_read() -> Expectation {
    Expectation {
        // The line before roadmap M7.92 put back, and taken away again.
        breaker: Breaker::Commands {
            breaks: format!(
                "cp {SMARTD_CONF} {SMARTD_CONF_KEPT} && echo {} > {SMARTD_CONF}",
                quoted(SMARTD_TESTED_EVERY_DISK)
            ),
            mends: format!("cp {SMARTD_CONF_KEPT} {SMARTD_CONF} && rm {SMARTD_CONF_KEPT}"),
            outcome: Outcome::Otherwise,
        },
        id: "health:disks_only_read".to_owned(),
        level: Level::One,
        origin: Origin::defaulted("health"),
        // The line whole, on a line of its own: `-s`, `-o`, `-S` or `-e`
        // added to it is another line, which this does not find. A line
        // added beside it is not seen here: that no configuration writes
        // one is the modules' test's (`no_machine_s_smartd_tests_or_sets_a_disk`).
        check: Check::FileContains {
            path: SMARTD_CONF.to_owned(),
            needle: format!("\n{SMARTD_WATCHES}\n"),
        },
    }
}

/// The disks atomos holds whole given their self-test of `kind` on its
/// schedule: its timer waiting (roadmap M7.92). On a virtual machine too,
/// whose service the condition skips when it comes.
fn self_tested(kind: &str) -> Expectation {
    let timer = self_test_unit(kind).replace(".service", ".timer");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("systemctl stop {}", quoted(&timer)),
            mends: format!("systemctl start {}", quoted(&timer)),
            outcome: Outcome::Otherwise,
        },
        id: format!("health:held_disks_self_tested/{kind}"),
        level: Level::Three,
        origin: Origin::defaulted("health"),
        check: Check::CommandSucceeds {
            argv: vec![
                "systemctl".to_owned(),
                "is-active".to_owned(),
                "--quiet".to_owned(),
                timer,
            ],
        },
    }
}

/// `smartd` started where it would not have been, and failing as it starts:
/// on a virtual machine and on hardware alike its claim no longer holds. A
/// drop-in where systemd reads it and nothing writes, taken away again, and
/// `smartd` started as it was. Its claim, a script that asks systemd and
/// the journal, meets another answer: smartd does not run.
fn failed_to_start() -> Breaker {
    dropped_in_sections(
        UNIT,
        &[
            (Section::Unit, "ConditionVirtualization=\n"),
            (Section::Service, "ExecStart=\nExecStart=/bin/false\n"),
        ],
        Some((
            &format!("{{ systemctl restart {UNIT} || true; }}"),
            &format!("systemctl restart {UNIT}"),
        )),
    )
}
