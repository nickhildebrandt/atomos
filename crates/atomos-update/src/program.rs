// SPDX-License-Identifier: Apache-2.0

//! The program's parts, and which of them runs: its first argument says
//! (decision 0067). What each says goes to the journal, a line with its
//! priority on standard error (§5d rule 27); what the fetcher fetches goes
//! to its standard output, the socket, and what a device is linked by to
//! udev's.
//!
//! | Started as | By | It |
//! | --- | --- | --- |
//! | `atomos-update free <slot>` | nothing on a machine today: the fetcher's way of decision 0067, which a machine takes again once a Management Server hands it an address to fetch from (M9.2), the writer's instance for `<slot>` as its first `ExecCondition=` | exits 0 where `<slot>` is the free slot, 1 where it is the one the machine runs from, or none -- systemd then starts nothing -- and 255 where the machine runs from no slot |
//! | `atomos-update newer` | nothing on a machine today: the same way's writer instance, as its second `ExecCondition=` | exits 0 where a newer version is signed for the machine and the velocity brake passed it -- said as a warning where its acts reach half a limit -- or one is written and in place, never started, the version that runs not yet ranked below it -- the write's last step cut short -- which `write` then finishes; 1 where there is none, where the version that runs is on trial, where the newest one's writing failed and it waits to be tried again, where it is written already and another version was started over it, where the update address could not be reached or handed a file over in part -- a warning, tried again at the next pass -- where the manifest is past its day, a warning too, or where the velocity brake blocked the newest version -- said at the highest priority with how to release it, at every pass until an approval names it; and 255 where the manifest is refused otherwise, or the brake could not judge it |
//! | `atomos-update write <slot>` | nothing on a machine today: the same way's writer instance | writes it into `<slot>`, which has to be the free one -- or ranks the version that runs below the one written there -- 0; 1 where nothing was written |
//! | `atomos-update fetch` | nothing on a machine today: the same way's fetcher, once for each question | reads the question on its standard input, fetches the file onto its standard output; 1 where it could not |
//! | `atomos-update floor held` | `atomos-update-floor.service`, before `boot-complete.target`, once `tpm2-tools` read the TPM's counter and chrony was asked whether it set the clock -- and `atomos-update-raise.service` once it raised it | says the minimum version the TPM holds, 0; 0 too where it is ahead of a clock chrony set, said at the highest priority and not enforced; 1 where the TPM refused the unit -- the cause named: not reached, an owner authorization, NV memory full, busy -- the counter is not atomos's, the manifest beside the UKI of the version that runs refuses it -- or none is there and the minimum is anchored, a proven version having raised it -- or the version is of an earlier day: a version on trial then falls back, and one marked good is said, a unit failed. Of an earlier day and chrony did not set the clock: 1, said at the highest priority. No manifest there and the minimum not anchored -- taken away before the first boot was marked good --: its name held to the minimum instead, said at the highest priority (decision 0078) |
//! | `atomos-update floor raise` | `atomos-update-raise.service`, once the version that runs is marked good and the clock set | says on its standard output the count the counter is raised to, the day of the version that runs as the manifest beside its UKI proves it, 0 -- the count it has where no manifest is there and the minimum is not anchored, said at the highest priority; 1 where it is raised to none: for a version the manifest refuses, or none proves once the minimum is anchored, of no day, one built after tomorrow, or a minimum ahead of the clock -- said at the highest priority, the unit failed on every start |
//! | `atomos-update trial` | the unit that starts the machine again, as its `ExecCondition=`, outside the sandbox | exits 0 where the boot that runs is counted, not marked since, and a version's UKI on the ESP keeps a try; 1 where it is not counted or marked, and 1 where no version keeps one -- said at the highest priority: the machine stays where it is rather than start again into what has no try left; 255 where the ESP or the firmware's variable does not read |
//! | `atomos-update take <slot>` | the writer of a push, systemd's instance for each connection accepted on `<slot>`'s socket, the connection its standard input and output (decision 0098) | writes into `<slot>`, which has to be the free one, what the administrator's command hands over as it asks -- the manifest first, an approval of it where the velocity brake blocks it, then each file, as it asks the fetcher -- and says its verdict on the connection last: 0 where it wrote, said as a warning where its acts reach half a limit; 3 where it took nothing and nothing is wrong with the machine -- a manifest it refuses, one the velocity brake blocks, said at the highest priority with how to release it, a version on trial, nothing newer, a connection cut and what was written of it cleared -- which its unit counts as a success, so that a push a machine refuses fails no unit, and no trial; 1 where writing failed |
//! | `atomos-update restart` | the reboot each push's writer starts as it ends (`OnSuccess=`), told how the writer ended (`$MONITOR_EXIT_STATUS`) | where the writer wrote, restarts the machine into the version at the moment its maintenance windows, its deadline, a person's session and logind's inhibitors decide ([`crate::restart`], M9.63) -- waiting on logind's changes and the wall clock -- 0 once logind is asked to restart it, and 0 where the writer took nothing; 1 where its settings, the version written, its manifest or the zone do not read, or logind could not be asked |
//! | `atomos-update report` | the report's unit, for each connection accepted on its socket, the connection its standard output | says what the machine is ([`crate::report`]) on its standard output, 0; 1 where it could not be read, said |
//! | `atomos-update receive` | the receiver, systemd's instance for each connection accepted on its port, the connection its standard input (decision 0098) | completes mutual TLS on the connection under the key its credential holds, admitting an administrator's certificate for the machine's `update:` or `report:` principal alone, and hands it to the free slot's push socket or to the report's ([`crate::receive`]): 0 however the connection ended for its client -- refused, cut, or the version refused by the writer --, said; 1 where the machine's settings, administrators or key could not be read, or its writer or report could not be reached |
//! | `atomos-update hardware` | `atomos-update-hardware.service`, at every start and again before each of the writer's instances, which want and start after it, where the machine's network interfaces can be seen (decision 0099) | reads the hardware the machine has -- its processor's answer to CPUID, its kernel's files -- and records it for the writer, the last record taken away first; then holds it to what the version that runs needs, as the manifest that proves it signs it: 0 where it holds; 1, each cause said at the highest priority, where it could not be read or recorded -- the writer then holds each version to what the version that runs needs alone -- where Secure Boot is off or in setup mode, or where the machine was read to lack what the version that runs needs: a reader misread it, or the machine changed, and no update is refused for it |
//! | `atomos-update slot-of <device>` | udev, for each disk and partition the machine could start from | says `ATOMOS_SLOT=<link>` where the device is one of the slots' partitions of the disk the machine started from ([`Machine::linked`]), nothing for any other; 0 always |
//! | `atomos-update brake` | a person, or a test, on the machine | says on its standard output what the velocity brake counts (decision 0097): an epoch and the publishes still blocked first, as alerts, then each class's limits -- one administrator's and all together -- and the counts in both windows, then the plans and releases, from the ledger on the ESP, which it reads and never writes; 0, 1 where the ledger or what the image carries do not read |
//! | `atomos-update brake metrics` | monitoring, on the machine | the same, in the OpenMetrics text exposition ([`atomos_brake::metrics`]), every class, scope, window and administrator at every reading; 0, 1 where the ledger or what the image carries do not read |
//! | `atomos-update brake anchor` | the brake's unit, before each writer's pass, once it read the anchor | says what the unit does to the ledger's anchor in the TPM ([`atomos_image::floor::LEDGER_ANCHOR`]): `begin` -- reset the record beside it, define and count it once, and write its count into the record ([`atomos_image::floor::first`]) -- where the ledger asks for it and the TPM holds none, the count to raise it to where the ledger's last anchor is the one above the counter's, which the pass before asked for, and `none` otherwise; 0, 1 where the ledger or what the image carries do not read, which the unit takes as `none` |

use std::ffi::OsString;
use std::io::{BufRead, Read as _, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::Priority;
use atomos_vault::administrator::Day;

use crate::anchor;
use crate::fetch::{self, Request};
use crate::floor::{Ahead, Clock, Lost, Minimum, Proven};
use crate::machine::{Machine, Runs, Sensing, SlotName};
use crate::proof::Unproven;
use crate::push::{Pushed, Verdict};
use crate::source::{self, Fetcher};
use crate::written::{self, Delivery, Newest};

/// What `take` exits with where it took nothing and nothing is wrong with
/// the machine: what its unit counts as a success (`SuccessExitStatus=`),
/// `atomos_config::schema::update::TAKE_REFUSED`.
pub const REFUSED: u8 = 3;

/// Where systemd listens for a push into a slot, under the machine's root:
/// this followed by the slot's name.
pub const PUSHED_AT: &str = "run/atomos-update/push-";

/// Where systemd listens for the report's connections, under the machine's
/// root.
pub const REPORTED_AT: &str = "run/atomos-update/report";

/// What a run is given beside its arguments: on a machine, its root, the
/// HTTPS client, today, how long the fetcher may be silent and where
/// systemd put the unit's credentials; in a test, what the test stands in
/// for.
#[derive(Debug, Clone)]
pub struct Context {
    /// The machine's root: `/`.
    pub root: PathBuf,
    /// What the fetcher asks with.
    pub agent: ureq::Agent,
    /// The day a signature is judged on.
    pub today: Day,
    /// How long the writer waits on a fetcher that says nothing.
    pub idle: Duration,
    /// The unit's credentials, where systemd gave it any
    /// (`$CREDENTIALS_DIRECTORY`): the receiver's key.
    pub credentials: Option<PathBuf>,
}

/// The name the receiver's key is given under, among its credentials:
/// `atomos_config::schema::update::RECEIVER_KEY`.
pub const RECEIVER_KEY: &str = "receiver.key";

/// The program's run with `arguments`, its first the name it was started
/// under, on the machine whose root is `root`: its exit status.
pub fn run(arguments: impl IntoIterator<Item = OsString>, root: &Path) -> u8 {
    let context = Context {
        root: root.to_path_buf(),
        agent: fetch::agent(),
        today: Day::of(std::time::SystemTime::now()),
        idle: source::IDLE,
        credentials: atomos_secret::credential::directory(),
    };
    run_with(
        arguments,
        &context,
        &mut std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
    )
}

/// [`run`], given its context, its standard input and its standard output.
pub fn run_with(
    arguments: impl IntoIterator<Item = OsString>,
    context: &Context,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> u8 {
    let rest: Vec<OsString> = arguments.into_iter().skip(1).collect();
    let machine = Machine::under(&context.root);
    let fetcher = Fetcher::at(&context.root.join(source::SOCKET), context.idle);
    match rest
        .iter()
        .map(|argument| argument.to_str())
        .collect::<Vec<_>>()[..]
    {
        [Some("free"), Some(slot)] => free(&machine, slot),
        [Some("newer")] => newer(&machine, &fetcher, context.today),
        [Some("write"), Some(slot)] => write(&machine, &fetcher, context.today, slot),
        [Some("take"), Some(slot)] => {
            connection().map_or_else(unconnected, |stream| take(&machine, context, slot, stream))
        }
        [Some("report")] => report(&machine, output),
        [Some("receive")] => receive(&machine, context),
        [Some("brake")] => brake(&machine, Shown::Plainly, output),
        [Some("brake"), Some("metrics")] => brake(&machine, Shown::AsMetrics, output),
        [Some("brake"), Some("anchor")] => brake(&machine, Shown::Anchor, output),
        [Some("fetch")] => fetched(&machine, &context.agent, input, output),
        [Some("slot-of"), Some(device)] => slot_of(&machine, device, output),
        [Some("floor"), Some("held")] => floor_held(&machine, context.today),
        [Some("trial")] => trial(&machine),
        [Some("floor"), Some("record")] => floor_record(&machine, context.today),
        [Some("floor"), Some("raise")] => floor_raise(&machine, context.today, output),
        [Some("hardware")] => hardware(&machine),
        [Some("restart")] => restart(
            &machine,
            std::env::var("MONITOR_EXIT_STATUS").ok().as_deref(),
            std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
                .ok()
                .as_deref()
                .unwrap_or(atomos_dbus::address::SYSTEM_BUS),
        ),
        _ => {
            say(
                Priority::Error,
                format_args!(
                    "asked {rest:?}: atomos-update is started as `free <slot>`, `newer`, \
                     `write <slot>`, `take <slot>`, `report`, `receive`, `fetch`, `floor held`, \
                     `floor record`, `floor raise`, `hardware`, `restart` or `trial` by its units, as \
                     `slot-of <device>` by udev, as `brake anchor` by the brake's units, and as \
                     `brake` or `brake metrics` by a person or monitoring"
                ),
            );
            2
        }
    }
}

/// Says `text` to the journal at `priority`, on standard error, which
/// journald reads: the one place the program writes a line (§5d rule 27).
pub(crate) fn say(priority: Priority, text: impl std::fmt::Display) {
    eprintln!("{priority}atomos-update: {text}");
}

/// `free <slot>`: whether `slot` is the free slot -- the condition systemd
/// starts the writer's instance for it on, so that of the two instances the
/// timer's unit asks for, the free slot's alone runs.
fn free(machine: &Machine, slot: &str) -> u8 {
    let free = match machine.free_slot() {
        Ok(free) => free,
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            return 255;
        }
    };
    if SlotName::read(slot) == Some(free) {
        return 0;
    }
    say(
        Priority::Info,
        format_args!(
            "slot {slot:?} is not the free one, {free}: its writer writes nothing, and the \
             slot the machine runs from is never written"
        ),
    );
    1
}

/// What the machine's hardware says of `version` as it is written
/// (decision 0099): why its record was not read, and each thing it was
/// read to lack of what the version that runs needs as well, at the
/// highest priority -- a reader of atomos's that misread it, or a platform
/// changed under it, which refusing would leave unpatched for good -- and
/// each dimension in which it falls short of what `version` recommends, a
/// warning.
fn said_hardware(version: &str, hardware: &written::Hardware) {
    let held = &hardware.held;
    match &hardware.unread {
        Some(unread) => say(
            Priority::Critical,
            format_args!(
                "the machine's hardware was not read -- {unread} -- and {version} is held to \
                 what the version that runs needs alone, which it is written past: see the unit \
                 atomos-update-hardware.service and `atomos doctor`"
            ),
        ),
        None => {
            for contradicted in &held.contradicted {
                say(
                    Priority::Critical,
                    format_args!(
                        "{version} is written, and the machine was read to lack what the \
                         version that runs needs as well -- {contradicted} -- so a reader of \
                         atomos's misread it, or the machine changed under it: see `atomos \
                         doctor`"
                    ),
                );
            }
        }
    }
    for shortfall in &held.judgement.shortfalls {
        say(
            Priority::Warning,
            format_args!(
                "{version} recommends more of this machine than it has -- {shortfall} -- and is \
                 written all the same: it runs, as the minimum is met"
            ),
        );
    }
}

/// What is said of the minimum version before a pass: one ahead of
/// tomorrow, and a version that runs that no manifest proves.
fn minimum_said(machine: &Machine, today: Day) {
    if let Ok(Minimum::Ahead { day, tomorrow }) = machine.minimum(today) {
        say(Priority::Critical, Ahead { day, tomorrow });
    }
    if let Ok(Runs {
        proof: Err(unproven),
        ..
    }) = machine.runs()
    {
        if unproven.absent() {
            say(Priority::Critical, Unanchored(&unproven));
        } else {
            say(Priority::Critical, Refuted(&unproven));
        }
    }
}

/// `newer`: whether a newer version is signed for the machine -- a minimum
/// version ahead of the clock said first, at the highest priority, as the
/// writer then holds a version to the one that runs alone.
fn newer(machine: &Machine, fetcher: &Fetcher, today: Day) -> u8 {
    minimum_said(machine, today);
    match fetching(today).and_then(|pass| written::newest(machine, fetcher, pass)) {
        Ok(Newest::Newer {
            manifest,
            signer,
            hardware,
            braked,
            ..
        }) => {
            said_hardware(&manifest.version, &hardware);
            passed_the_brake(&manifest.version, &braked);
            say(
                Priority::Notice,
                format_args!(
                    "{} is newer than the version that runs, signed by {signer}: it is written \
                     into the free slot",
                    manifest.version
                ),
            );
            0
        }
        Ok(Newest::Blocked {
            version,
            signer,
            blocked,
        }) => {
            blocked_by_the_brake(&version, &signer, &blocked);
            1
        }
        Ok(Newest::Unranked {
            version, running, ..
        }) => {
            say(
                Priority::Notice,
                format_args!(
                    "{version} is written and in place, was never started, and {running}, which \
                     runs, counts no boots: it was not ranked below it -- the write cut short \
                     before its last step, or {running} chosen once at the boot loader's menu. \
                     It is ranked below, and the machine started again into {version}"
                ),
            );
            0
        }
        Ok(Newest::Running { version }) => {
            say(
                Priority::Info,
                format_args!("nothing newer than {version}, which runs"),
            );
            1
        }
        Ok(Newest::Failed { version }) => {
            say(
                Priority::Warning,
                format_args!(
                    "{version} is the newest version, and it did not start here three times, or \
                     its bytes were not what it was signed as: it is not tried again, and the \
                     machine stays on the version that runs"
                ),
            );
            1
        }
        Ok(Newest::Passed {
            version,
            running,
            tried,
        }) => {
            passed(&version, &running, tried);
            1
        }
        Ok(Newest::Waiting { version, until }) => {
            say(
                Priority::Notice,
                format_args!(
                    "{version} is the newest version, and writing it failed for what was no \
                     fault of its: it is tried again on {until}"
                ),
            );
            1
        }
        // The version that runs on trial: written once it is marked good.
        Err(error @ written::Error::OnTrial { .. }) => {
            say(Priority::Info, atomos_error::said(&error));
            1
        }
        // Nothing wrong on the machine: the address unreachable for now, or
        // offering nothing signed for a month. Said, and the unit not
        // failed for it.
        Err(
            error @ (written::Error::Asked { .. }
            | written::Error::Refused(crate::judged::Refusal::Expired { .. })),
        ) => {
            say(Priority::Warning, atomos_error::said(&error));
            1
        }
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            255
        }
    }
}

/// `hardware`: the hardware the machine has, read where it can be seen --
/// the processor's answer to CPUID, the kernel's files -- recorded for the
/// writer, which holds a version to it, and held itself to what the
/// version that runs needs, as the manifest that proves it signs it
/// (decision 0099): 0 where it holds; 1 where it was not read, where
/// Secure Boot is off on the machine, or where the machine was read to lack
/// what the version that runs needs -- each said at the highest priority,
/// as no update is refused for it.
fn hardware(machine: &Machine) -> u8 {
    let read = match machine.record_hardware(atomos_hardware::cpuid::capabilities()) {
        Ok(read) => read,
        Err(error) => {
            say(
                Priority::Critical,
                format_args!(
                    "{}: nothing is recorded for the writer, which holds each version to what \
                     the version that runs needs alone",
                    atomos_error::said(&error)
                ),
            );
            return 1;
        }
    };
    say(
        Priority::Info,
        format_args!(
            "the machine has {} MiB of memory, {} processors, {} disks and {} wired ports, \
             recorded for the writer",
            read.memory >> 20,
            read.cores,
            read.disks.len(),
            read.ports.len()
        ),
    );
    let mut held = true;
    if matches!(
        read.secure_boot,
        atomos_hardware::sysfs::SecureBoot::Off | atomos_hardware::sysfs::SecureBoot::SetupMode
    ) {
        held = false;
        say(
            Priority::Critical,
            format_args!(
                "Secure Boot is {} in this machine's firmware: nothing it starts is held to the \
                 project's signature, and a boot entry may hand the kernel a command line of its \
                 own, which atomos-init refuses only while the image is the project's own. Its \
                 updates are written all the same, as refusing them \
                 would leave it unpatched -- turn Secure Boot on in the firmware's setup",
                read.secure_boot
            ),
        );
    }
    match machine.runs() {
        Ok(runs) => match runs.proof {
            Ok(proof) => {
                let needs = atomos_hardware::requirements::Requirements::new(
                    &proof.minimum,
                    &proof.minimum,
                );
                let judgement = atomos_hardware::judged::judged(&needs, &read);
                for shortfall in judgement.below(atomos_hardware::requirements::Bound::Minimum) {
                    held = false;
                    say(
                        Priority::Critical,
                        format_args!(
                            "the machine was read to lack what {}, which runs here, needs -- \
                             {shortfall} -- so a reader of atomos's misread it, or the machine \
                             changed under it: updates are written all the same, each held to \
                             what it needs beyond {}",
                            runs.version, runs.version
                        ),
                    );
                }
            }
            Err(unproven) => say(
                Priority::Notice,
                format_args!(
                    "{}: what it needs of the machine is not known, and not compared",
                    atomos_error::said(&unproven)
                ),
            ),
        },
        Err(error) => {
            held = false;
            say(
                Priority::Critical,
                format_args!(
                    "{}: what the version that runs needs of the machine is not compared",
                    atomos_error::said(&error)
                ),
            );
        }
    }
    u8::from(!held)
}

/// `restart`, which each writer starts as it ends (M9.63): where the writer
/// wrote -- `ended` is its exit status, as systemd tells it -- the machine
/// started again into the version, at the moment [`crate::restart`]
/// decides, asking and waiting on logind on the bus at `address` (the
/// system bus: `$DBUS_SYSTEM_BUS_ADDRESS`, or its own, reached anew while
/// it fails): 0 once the restart is asked, and where the writer took
/// nothing; 1 where what it restarts by does not read -- the settings, the
/// version written or its manifest, the zone -- each said.
fn restart(machine: &Machine, ended: Option<&str>, address: &str) -> u8 {
    if ended != Some("0") {
        say(
            Priority::Info,
            "the writer wrote no version: nothing to restart into",
        );
        return 0;
    }
    match restarting(machine) {
        Ok(restarting) => {
            crate::restart::logind::run(&mut crate::restart::logind::Bus { address }, &restarting);
            0
        }
        Err(unread) => {
            say(
                Priority::Error,
                format_args!(
                    "the machine is not restarted into what it wrote: {}",
                    atomos_error::said(&unread)
                ),
            );
            1
        }
    }
}

/// What the machine restarts by: its settings' policy and zone, and the
/// deadline the manifest of the version written signs ([`written_version`]).
fn restarting(
    machine: &Machine,
) -> Result<crate::restart::logind::Restarting, crate::restart::Error> {
    let (policy, zone) = restarted_by(machine)?;
    let running = machine.version().map_err(crate::restart::Error::Running)?;
    let (_, deadline) = written_version(machine, &running)?;
    Ok(crate::restart::logind::Restarting {
        policy,
        zone,
        // No machine has a PIN yet (Q-585's PIN is not built): M9.65 says
        // which does, through the settings, where it lands.
        unlock: crate::restart::Unlock::Unattended,
        deadline,
    })
}

/// The settings' policy of the restart, and the zone of its windows.
fn restarted_by(
    machine: &Machine,
) -> Result<(crate::restart::Policy, jiff::tz::TimeZone), crate::restart::Error> {
    use crate::restart::Error;
    let settings = machine.settings().map_err(Error::Settings)?;
    let policy = settings.restart.ok_or(Error::NoPolicy)?;
    let zone = settings.timezone.ok_or(Error::NoZone)?;
    let zone = jiff::tz::TimeZone::get(&zone).map_err(|_| Error::Zone(zone.clone()))?;
    Ok((policy, zone))
}

/// The version written and not yet run -- the newest on the ESP newer than
/// `running` whose UKI keeps a try, so never one the machine fell back from
/// -- and the deadline its manifest signs.
fn written_version(
    machine: &Machine,
    running: &str,
) -> Result<(String, crate::deadline::Deadline), crate::restart::Error> {
    use crate::restart::Error;
    let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
    let mut newer: Vec<String> = esp
        .images_of_versions()
        .map_err(Error::Esp)?
        .into_iter()
        .map(|(version, _)| version)
        .filter(|version| version.as_str() > running)
        .collect();
    newer.dedup();
    let mut written = None;
    while let Some(version) = newer.pop() {
        if !esp.failed(&version).map_err(Error::Esp)? {
            written = Some(version);
            break;
        }
    }
    let written = written.ok_or_else(|| Error::Unwritten(running.to_owned()))?;
    let at = machine
        .path(crate::machine::ESP)
        .join(atomos_image::disk::boot_manifest(&written));
    let bytes = match std::fs::read(&at) {
        Ok(bytes) => bytes,
        Err(cause) => return Err(Error::Read { at, cause }),
    };
    let signed = match crate::manifest::read(&bytes) {
        Ok(signed) => signed,
        Err(cause) => return Err(Error::Manifest { at, cause }),
    };
    let crate::manifest::Purpose::Update(deadline) = signed.manifest.purpose else {
        return Err(Error::Proof(at));
    };
    Ok((written, deadline))
}

/// What the report says is pending: the version written and not yet run,
/// its deadline and when the machine restarts into it from `now` on; none
/// where nothing is written.
fn pending(
    machine: &Machine,
    running: &str,
    now: jiff::Timestamp,
) -> Result<Option<crate::report::Pending>, crate::restart::Error> {
    let (version, deadline) = match written_version(machine, running) {
        Ok(written) => written,
        Err(crate::restart::Error::Unwritten(_)) => return Ok(None),
        Err(other) => return Err(other),
    };
    let (policy, zone) = restarted_by(machine)?;
    Ok(Some(crate::report::Pending {
        version,
        deadline,
        restarts: crate::restart::restarts(&policy, &zone, deadline, now),
    }))
}

/// `trial`: whether the machine is to start again, the boot that runs on
/// trial and its boot not complete -- the condition of the unit that starts
/// it again (decision 0067): 0 where a version's UKI keeps a try, so that a
/// start again starts this version's next try or the version before; 1
/// where the boot is not counted, or marked since, and 1 where no version
/// keeps a try -- a start again would start this one again, or one no
/// better, for ever -- said at the highest priority: the machine stays
/// where it is, and a person decides. 255 where the ESP or the firmware's
/// variable does not read.
fn trial(machine: &Machine) -> u8 {
    use crate::esp::{Esp, Trial};
    let variable = machine
        .path(crate::machine::EFIVARS)
        .join(atomos_init::slot::LOADER_BOOT_COUNT_PATH);
    let counted = match std::fs::read(&variable) {
        Ok(variable) => atomos_init::slot::counted_file(&variable).map(|counted| counted.name),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            say(
                Priority::Error,
                format_args!(
                    "{} does not read, so the machine is not started again: {error}",
                    variable.display()
                ),
            );
            return 255;
        }
    };
    match Esp::at(&machine.path(crate::machine::ESP)).trial(counted.as_deref()) {
        Ok(Trial::Restarted) => {
            say(
                Priority::Warning,
                "the version that runs is on trial, and its boot did not complete: the machine \
                 starts again, a try counted off",
            );
            0
        }
        Ok(Trial::Uncounted | Trial::Marked) => 1,
        Ok(Trial::Exhausted) => {
            say(
                Priority::Critical,
                "the version that runs is on trial, its boot did not complete, and no version \
                 on the ESP has a try left: starting the machine again would start this one \
                 again, or one no better, so it stays where it is, a unit failed -- a person \
                 decides",
            );
            1
        }
        Err(error) => {
            say(
                Priority::Error,
                format_args!(
                    "{}, so the machine is not started again",
                    atomos_error::said(&error)
                ),
            );
            255
        }
    }
}

/// What `newer` says of `version`, written and in place while `running`
/// runs, started where `tried` says: neither written again nor the machine
/// started again for it.
fn passed(version: &str, running: &str, tried: bool) {
    if tried {
        say(
            Priority::Notice,
            format_args!(
                "{version} is written and in place, was started, and {running} was started \
                 after it -- a choice at the boot menu: it is not written again, nor the \
                 machine started again for it"
            ),
        );
    } else {
        say(
            Priority::Warning,
            format_args!(
                "{version} is written and in place, and was never started: the machine was \
                 not started again after it was written, or the boot loader started \
                 {running} instead -- a choice at its menu: it is not written again, nor the \
                 machine started again for it"
            ),
        );
    }
}

/// `write <slot>`: the newest version written into `slot`, the free one.
fn write(machine: &Machine, fetcher: &Fetcher, today: Day, slot: &str) -> u8 {
    let Some(slot) = SlotName::read(slot) else {
        say(
            Priority::Error,
            format_args!("asked to write into {slot:?}, which is no slot: nothing is written"),
        );
        return 1;
    };
    match fetching(today).and_then(|pass| written::written(machine, fetcher, pass, slot)) {
        Ok(written) => {
            said_written(&written, Delivery::Fetched);
            0
        }
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            1
        }
    }
}

/// How a pass of the fetcher's way judges what it is offered, `today`.
fn fetching(today: Day) -> Result<written::Pass, written::Error> {
    Ok(written::Pass {
        today,
        now: now()?,
        delivery: Delivery::Fetched,
    })
}

/// The two clocks the program reads itself, now: the wall clock and
/// `CLOCK_BOOTTIME`, in milliseconds.
///
/// # Errors
///
/// Where the kernel would not say `CLOCK_BOOTTIME`.
fn now() -> Result<crate::braked::Clocks, atomos_syscall_process::Errno> {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        });
    let boottime = atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::Boottime)?;
    let boottime = u64::try_from(boottime.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1_000)
        .saturating_add(u64::try_from(boottime.tv_nsec / 1_000_000).unwrap_or(0));
    Ok(crate::braked::Clocks { wall, boottime })
}

/// What is said where the boot's clock, which the velocity brake counts
/// by, did not read: `error`, the kernel's answer.
fn unclocked(error: atomos_syscall_process::Errno) -> String {
    format!(
        "reading the boot's clock (CLOCK_BOOTTIME), which the velocity brake counts by: {}",
        atomos_error::said(&error)
    )
}

/// What is said where the boot's identifier and the TPM's clock were not
/// read, `why`.
struct Unsensed<'a>(&'a str);

impl std::fmt::Display for Unsensed<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: without the boot's identifier and the TPM's clock, the velocity brake holds \
             every act of an earlier boot in its windows",
            self.0
        )
    }
}

/// What `newer` says of the brake's passing `version`: an epoch begun, at
/// the highest priority; an approval that let it pass; and every act at
/// half a limit or more, a warning -- what every administrator reading the
/// machine sees.
fn passed_the_brake(version: &str, braked: &crate::braked::Passed) {
    for (priority, line) in passed_said(version, braked) {
        say(priority, line);
    }
}

/// What a pass says of the ledger and the clocks, whatever was decided.
fn kept_said(kept: &crate::braked::Kept) -> Vec<(Priority, String)> {
    let mut said = Vec::new();
    if let Some(why) = &kept.unread {
        said.push((Priority::Critical, Unread(why).to_string()));
    }
    for cause in &kept.epochs {
        said.push((
            Priority::Critical,
            format!(
                "the velocity brake begins an epoch: {} -- every act is held for an approval \
                 for a day, as no count is known, and the ledger is never taken for one with \
                 nothing in it (decision 0097)",
                cause.said()
            ),
        ));
    }
    if let Some(why) = &kept.unsensed {
        said.push((Priority::Warning, Unsensed(why).to_string()));
    }
    if let Some(why) = &kept.unanchored {
        said.push((
            Priority::Warning,
            format!(
                "{why}: the velocity brake's ledger is not held to its anchor in the TPM at \
                 this pass, only to the machine's history"
            ),
        ));
    }
    said
}

/// The lines [`passed_the_brake`] says, each with its priority.
fn passed_said(version: &str, braked: &crate::braked::Passed) -> Vec<(Priority, String)> {
    let mut said = kept_said(&braked.kept);
    if let Some(by) = &braked.approvers {
        said.push((
            Priority::Warning,
            format!(
                "{version} passes the velocity brake approved by {}: its acts are recorded as \
                 approved, and counted",
                atomos_brake::ledger::signers_said(&by.recorded())
            ),
        ));
        if by.recovery {
            said.push((
                Priority::Critical,
                format!(
                    "the recovery key approved {version}: every use of it is said, as it gives \
                     every consent alone (Q-384)"
                ),
            ));
        }
    }
    for judgement in &braked.judgements {
        if judgement.stage == atomos_brake::decision::Stage::Alerted {
            said.push((
                Priority::Warning,
                format!(
                    "{version} reaches half a limit of the velocity brake -- {judgement}: it is \
                     written, and every administrator is told; the next past the limit is \
                     blocked"
                ),
            ));
        }
    }
    said
}

/// What `newer` says of the brake's blocking `version`, signed by
/// `signer`: which acts past which limit or wanting which consent, and how
/// it is released -- at every pass, until an approval names it.
fn blocked_by_the_brake(version: &str, signer: &str, blocked: &crate::braked::Blocked) {
    for (priority, line) in blocked_said(version, signer, blocked) {
        say(priority, line);
    }
}

/// The lines [`blocked_by_the_brake`] says, each with its priority.
fn blocked_said(
    version: &str,
    signer: &str,
    blocked: &crate::braked::Blocked,
) -> Vec<(Priority, String)> {
    let mut said = kept_said(&blocked.kept);
    let statement = hex::encode(blocked.statement);
    let counts: Vec<String> = blocked.judgements.iter().map(ToString::to_string).collect();
    let since = if blocked.before {
        "it was blocked at an earlier pass and stays blocked until approved, as waiting is no \
         release"
    } else {
        "it is blocked"
    };
    let by = match blocked.wants {
        atomos_brake::decision::Consent::Recovery => "signed with the recovery key",
        _ => {
            "signed by two administrators where the project has several -- one of them neither \
             the signer nor one the signer added in the last day -- or with the recovery key"
        }
    };
    said.push((
        Priority::Critical,
        format!(
            "{version}, signed by {signer}, is not written: the velocity brake holds its acts -- \
             {} -- and {since}. The machine keeps the version it runs. Release it with `atomos \
             approve {statement}`, {by}; or revoke {signer}'s key where it was not theirs",
            counts.join("; ")
        ),
    ));
    if let Some(why) = &blocked.unapproved {
        said.push((
            Priority::Warning,
            format!("the approval offered for {version} does not release it: {why}"),
        ));
    }
    said
}

/// A ledger that did not read, put aside and begun anew.
struct Unread<'a>(&'a str);

impl std::fmt::Display for Unread<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the velocity brake's ledger on the ESP did not read ({}): it is put aside, a new one \
             begun, and every act held for an approval for a day, as no count is known",
            self.0
        )
    }
}

/// How `brake` shows what the brake counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    /// For a person.
    Plainly,
    /// For monitoring.
    AsMetrics,
    /// The count the units raise the ledger's anchor in the TPM to.
    Anchor,
}

/// `brake`, `brake metrics` and `brake anchor`: what the velocity brake
/// counts on this machine, onto `output` -- read, never written: a ledger
/// that does not read is said, and put aside only by the writer.
fn brake(machine: &Machine, shown: Shown, output: &mut dyn Write) -> u8 {
    let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
    let sensing = now().map(|clocks| machine.reading(clocks.wall, clocks.boottime));
    if let (
        Ok(Sensing {
            unsensed: Some(why),
            ..
        }),
        false,
    ) = (&sensing, shown == Shown::Anchor)
    {
        say(Priority::Warning, Unsensed(why));
    }
    let read = sensing
        .map_err(unclocked)
        .and_then(|sensing| {
            esp.read_ledger()
                .map_err(|error| atomos_error::said(&error))
                .map(|read| (read, sensing))
        })
        .and_then(|(read, sensing)| {
            read.map(|ledger| (ledger, sensing))
                .map_err(|error| atomos_error::said(&error))
        })
        .and_then(|(ledger, sensing)| {
            machine
                .declared()
                .map(|declared| (ledger, declared, sensing))
                .map_err(|error| atomos_error::said(&error))
        });
    let (ledger, declared, sensing) = match read {
        Ok(read) => read,
        Err(why) => {
            say(Priority::Error, why);
            return 1;
        }
    };
    let names: Vec<String> = declared
        .administrators
        .iter()
        .map(|administrator| administrator.name.clone())
        .collect();
    let text = match shown {
        Shown::AsMetrics => {
            atomos_brake::metrics::exposition(&ledger, &declared.limits, &sensing.now, &names)
        }
        Shown::Plainly => format!(
            "The velocity brake on this machine (decision 0097): {} entries in its ledger, {}.\n{}",
            ledger.length(),
            match ledger.anchor() {
                Some(count) => format!("anchored at {count} in the TPM"),
                None => "never anchored in the TPM".to_owned(),
            },
            crate::braked::overview(&ledger, &declared.limits, &sensing.now)
        ),
        Shown::Anchor => format!(
            "{}\n",
            anchor::asked(ledger.anchor(), machine.anchor().ok())
        ),
    };
    match output.write_all(text.as_bytes()) {
        Ok(()) => 0,
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            1
        }
    }
}

/// `fetch`: the file the writer asks for on `input`, fetched with `agent`
/// onto `output`.
fn fetched(
    machine: &Machine,
    agent: &ureq::Agent,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> u8 {
    let mut asked = || -> Result<(String, u64), fetch::Error> {
        let settings = machine.settings()?;
        let mut line = String::new();
        input
            .take(256)
            .read_line(&mut line)
            .map_err(fetch::Error::Asked)?;
        let request = Request::read(&line)?;
        let copied = fetch::fetched(agent, &settings, &request, output)?;
        Ok((settings.url(&request.file()).unwrap_or_default(), copied))
    };
    match asked() {
        Ok((url, copied)) => {
            say(
                Priority::Info,
                format_args!("{url}: {copied} bytes handed on"),
            );
            0
        }
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            1
        }
    }
}

/// `slot-of <device>`: what udev links the device the kernel names `device`
/// by, said on `output` as udev imports it -- nothing for a device that is
/// neither the disk the machine started from nor one of its slots'.
fn slot_of(machine: &Machine, device: &str, output: &mut dyn Write) -> u8 {
    match machine.linked(device) {
        Ok(Some(link)) => {
            if let Err(error) = writeln!(output, "ATOMOS_SLOT={link}") {
                say(
                    Priority::Error,
                    format_args!("saying {device}'s link: {error}"),
                );
            }
        }
        Ok(None) => {}
        Err(error) => say(Priority::Info, atomos_error::said(&error)),
    }
    0
}

/// `floor held`: the minimum version the TPM holds, said, and the version
/// that runs held to it -- the check `boot-complete.target` waits for
/// (decision 0078) -- by the clock, `today`, where chrony set it
/// ([`Machine::synchronised`]). A minimum ahead of the clock is said at the
/// highest priority, and never fails the check; a version below the
/// minimum with no clock chrony set fails it, said at the highest priority.
/// The version that runs is the one the manifest beside its UKI proves
/// ([`Machine::runs`]): one the manifest refuses, or none there once the
/// minimum is anchored, fails the check -- on trial the machine falls back;
/// where none is there and the minimum is not anchored -- a disk an older
/// build laid -- the name it was started under is held to the minimum
/// instead, said at the highest priority.
fn floor_held(machine: &Machine, today: Day) -> u8 {
    let held = || -> Result<(atomos_image::floor::Floor, Runs), crate::machine::Error> {
        Ok((machine.floor()?, machine.runs()?))
    };
    let (floor, runs) = match held() {
        Ok(held) => held,
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            return 1;
        }
    };
    let (running, proven, taken) = match runs.proof {
        Ok(proof) => (
            runs.version,
            "as the manifest signed for it proves",
            admitting(&proof),
        ),
        Err(unproven) if unproven.absent() => {
            say(Priority::Critical, Unanchored(&unproven));
            (runs.version, "as its name says, which nothing proves", None)
        }
        Err(unproven) => {
            say(
                Priority::Error,
                format_args!(
                    "{}: {} is not the version a manifest proves, and the check of this start \
                     fails -- a version on trial is not kept, and the version before starts",
                    atomos_error::said(&unproven),
                    runs.version
                ),
            );
            return 1;
        }
    };
    let clock = if machine.synchronised() {
        Clock::Synchronised(today)
    } else {
        Clock::Unsynchronised
    };
    // What a version is held to beside the minimum, and in its place while
    // it is ahead of the clock: a record not read is no record, and never
    // taken for one taken away.
    let record = machine.proven();
    let recorded = record
        .as_ref()
        .map_or(Proven::Lost(Lost::Unread), |proven| *proven);
    let taken_until = taken.map(|(expires, _)| expires);
    match crate::floor::held(floor, &running, clock, recorded, taken_until) {
        Ok(Minimum::InForce(floor)) => {
            if let Err(unread) = &record {
                say(
                    Priority::Warning,
                    format_args!(
                        "{}: {running} is held to the minimum alone on this start",
                        atomos_error::said(unread)
                    ),
                );
            }
            say(
                Priority::Info,
                format_args!(
                    "the minimum version this machine's TPM holds is of {floor}, and {running} \
                     runs, {proven}"
                ),
            );
            0
        }
        Ok(Minimum::Ahead { day, tomorrow }) => {
            say(Priority::Critical, Ahead { day, tomorrow });
            if let (Proven::Lost(lost), Some((expires, signed))) = (recorded, taken) {
                if let Err(unread) = &record {
                    say(Priority::Critical, atomos_error::said(unread));
                }
                say(
                    Priority::Critical,
                    format_args!(
                        "no record of the last version proven and marked good holds {running} \
                         in the minimum's place: {lost}. It passes as {signed} for this machine \
                         and taken until {expires}, proves it, and records itself once it is \
                         marked good (decision 0094)"
                    ),
                );
            }
            0
        }
        Err(
            error @ (crate::floor::Error::Unsynchronised { .. }
            | crate::floor::Error::BelowProven { .. }
            | crate::floor::Error::Unrecorded { .. }),
        ) => {
            if let Err(unread) = &record {
                say(Priority::Critical, atomos_error::said(unread));
            }
            say(Priority::Critical, error);
            1
        }
        Err(error) => {
            say(Priority::Error, error);
            1
        }
    }
}

/// What admits the version `proof` proves where the TPM holds no record of
/// the last version proven and the minimum is ahead of the clock (decision
/// 0094): the last day the manifest is taken on
/// ([`crate::proof::Proof::taken_until`]), and what it is, as a sentence
/// names it.
fn admitting(proof: &crate::proof::Proof) -> Option<(Day, &'static str)> {
    let signed = match proof.purpose {
        crate::manifest::Purpose::Update(_) => "an update an administrator signed",
        crate::manifest::Purpose::Proof => {
            "the proof of its build, which an administrator signed on the day it was built,"
        }
    };
    proof.taken_until().map(|expires| (expires, signed))
}

/// What is said of the version that runs where no manifest beside its UKI
/// proves it and the minimum is not anchored ([`Unproven::Absent`]): held
/// to the minimum by its name alone, raising none, and an update held to
/// the minimum and that name -- the one state in which a name nothing signs
/// is believed, so said at the highest priority.
struct Unanchored<'a>(&'a Unproven);

impl std::fmt::Display for Unanchored<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: the version that runs is held to the minimum by the name it was started \
             under alone -- an older UKI renamed newer would pass -- raises none, and an \
             update is held to the minimum and that name, until an update brings a version \
             with its manifest; installing the machine again from a build of this atomos \
             lays the manifest at once (decision 0078)",
            atomos_error::said(self.0)
        )
    }
}

/// What is said of the version that runs where the manifest beside its UKI
/// refuses it, or none is there once the minimum is anchored: no version
/// is believed to run, and an update is held to the minimum alone, its own
/// manifest proving it on its trial -- rather than every update refused
/// until the machine is installed again -- so said at the highest priority.
struct Refuted<'a>(&'a Unproven);

impl std::fmt::Display for Refuted<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: the version that runs is not proven, so no version is believed to run -- an \
             update is judged by the minimum this machine's TPM holds alone, and proves itself \
             by its own manifest on its trial, and the minimum is raised by no version until \
             one is proven (decision 0078)",
            atomos_error::said(self.0)
        )
    }
}

/// `floor record`: the record of the last version proven and marked good
/// beside the minimum raised to the day of the version that runs, marked
/// good and proven by the manifest beside its UKI -- where it is of a later
/// day than the record, or the record is none or lost as the TPM said it,
/// and not of a day after tomorrow by the clock chrony set -- left for the
/// unit's commands to write into the TPM
/// ([`atomos_image::floor::proven::record_commands`]), whatever the counter
/// does: what holds a version beside the minimum and in its place while it
/// is ahead of the clock (decision 0094). Nothing left where it is not to be
/// raised, nor where the record was not read or is another program's index.
/// Ends well where nothing is to be recorded, so that the raise goes on; a
/// record not left is said as a warning.
fn floor_record(machine: &Machine, today: Day) -> u8 {
    let running = match machine.runs() {
        Ok(Runs {
            proof: Ok(_),
            version,
        }) => version,
        Ok(_) => return 0,
        Err(error) => {
            say(Priority::Warning, atomos_error::said(&error));
            return 0;
        }
    };
    let Some(built) = crate::floor::day_of(&running).filter(|built| *built <= today.days_later(1))
    else {
        say(
            Priority::Warning,
            format_args!(
                "{running} is of no day, or of one after tomorrow, {}: it is not recorded as \
                 the last version proven, as the minimum is raised to no such version",
                today.days_later(1)
            ),
        );
        return 0;
    };
    // A record not read, or another program's index, is never written: it
    // may hold a later day than the version that runs (the review of
    // 2026-12-16, finding 3).
    let recorded = match machine.proven() {
        Ok(recorded) => recorded,
        Err(error) => {
            say(
                Priority::Warning,
                format_args!(
                    "{}: {running} is not recorded as the last version proven",
                    atomos_error::said(&error)
                ),
            );
            return 0;
        }
    };
    match machine.record_next(built, recorded) {
        Ok(true) => say(
            Priority::Info,
            format_args!(
                "{running} is recorded as the last version proven and marked good in this \
                 machine's TPM, which a version is held to while the minimum is ahead of the \
                 clock"
            ),
        ),
        Ok(false) => {}
        Err(error) => say(
            Priority::Warning,
            format_args!(
                "{}: a version is held to an earlier record while the minimum is ahead of the \
                 clock",
                atomos_error::said(&error)
            ),
        ),
    }
    0
}

/// `floor raise`: the count the TPM's counter is raised to so that the
/// minimum version is the day of the version that runs, marked good --
/// said on `output`, for the unit's commands to count it up to.
fn floor_raise(machine: &Machine, today: Day, output: &mut dyn Write) -> u8 {
    let read = || -> Result<(atomos_image::floor::Floor, Runs), crate::machine::Error> {
        Ok((machine.floor()?, machine.runs()?))
    };
    let (floor, runs) = match read() {
        Ok(read) => read,
        Err(error) => {
            say(Priority::Error, atomos_error::said(&error));
            return 1;
        }
    };
    // Raised to a version the manifest beside its UKI proves alone: with
    // none there and the minimum not anchored, to the count it has; with
    // one refused, or none once anchored, to none.
    let running = match runs.proof {
        Ok(_) => runs.version,
        Err(unproven) if unproven.absent() => {
            say(Priority::Critical, Unanchored(&unproven));
            return said_count(floor.count, output);
        }
        Err(unproven) => {
            say(
                Priority::Error,
                format_args!(
                    "{}: the minimum version is raised to no version that is not proven",
                    atomos_error::said(&unproven)
                ),
            );
            return 1;
        }
    };
    let target = match crate::floor::target(floor, &running, today) {
        Ok(target) => target,
        Err(error @ crate::floor::Error::Ahead(_)) => {
            say(Priority::Critical, error);
            return 1;
        }
        Err(error) => {
            say(Priority::Error, error);
            return 1;
        }
    };
    if target > floor.count {
        say(
            Priority::Notice,
            format_args!(
                "{running} is marked good: the minimum version this machine's TPM holds is \
                 raised from {} by {} day(s), and no version of an earlier day is taken again",
                crate::floor::day(floor),
                target - floor.count
            ),
        );
    }
    said_count(target, output)
}

/// `count` said on `output`, the count the unit's commands raise the
/// counter to: 0, and 1 where it could not be said.
fn said_count(count: u64, output: &mut dyn Write) -> u8 {
    if let Err(error) = writeln!(output, "{count}") {
        say(
            Priority::Error,
            format_args!("saying the count the minimum is raised to: {error}"),
        );
        return 1;
    }
    0
}

/// The process's standard input as the connection it is: a socket systemd
/// accepted.
fn connection() -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::AsFd as _;
    Ok(std::io::stdin().as_fd().try_clone_to_owned()?.into())
}

/// What a writer said once it wrote, `delivery` as the version came: what
/// it left untidy, and the version it wrote and where.
fn said_written(written: &written::Written, delivery: Delivery) {
    said_hardware(&written.version, &written.hardware);
    for untidy in &written.untidy {
        say(Priority::Warning, untidy);
    }
    // What the velocity brake decided of a pushed version, said as the
    // fetcher's `newer` says it before the same pass writes.
    if delivery == Delivery::Pushed {
        passed_the_brake(&written.version, &written.braked);
    }
    let how = match delivery {
        Delivery::Fetched => "signed",
        Delivery::Pushed => "pushed and signed",
    };
    say(
        Priority::Notice,
        format_args!(
            "{}, {how} by {}, is written into {} and {}: the machine starts it next, and keeps it \
             once it starts with no unit failed",
            written.version,
            written.signer,
            written.system.display(),
            written.uki.display()
        ),
    );
}

/// What `take` and `receive` end with where their standard input is no
/// connection they can hold: said, 1.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the error arm of a `map_or_else`, which hands the error over by value"
)]
fn unconnected(error: std::io::Error) -> u8 {
    say(
        Priority::Error,
        format_args!("the connection, its standard input: {error}"),
    );
    1
}

/// `take <slot>`: what an administrator pushes over `stream`, written into
/// `slot`, the free one, and the verdict said on it last (decision 0098):
/// 0 where it wrote, [`REFUSED`] where it took nothing and nothing is
/// wrong with the machine, 1 where writing failed.
#[must_use]
pub fn take(
    machine: &Machine,
    context: &Context,
    slot: &str,
    stream: std::os::unix::net::UnixStream,
) -> u8 {
    let pushed = Pushed::over(stream, context.idle);
    let (verdict, status) = match SlotName::read(slot) {
        None => (
            Verdict::Failed {
                said: format!("asked to write into {slot:?}, which is no slot"),
            },
            1,
        ),
        // Nothing judged by a clock nobody set: the manifest's thirty days
        // and the administrator's key's are days of the clock.
        Some(_) if !machine.clock_set() => {
            let said = UNSET_CLOCK.to_owned();
            say(Priority::Notice, &said);
            (Verdict::Refused { said }, REFUSED)
        }
        Some(slot) => {
            let written = now().map_err(written::Error::from).and_then(|now| {
                let pass = written::Pass {
                    today: context.today,
                    now,
                    delivery: Delivery::Pushed,
                };
                written::written(machine, &pushed, pass, slot)
            });
            match written {
                Ok(written) => {
                    said_written(&written, Delivery::Pushed);
                    (
                        Verdict::Written {
                            version: written.version,
                        },
                        0,
                    )
                }
                // Blocked by the velocity brake: said as `newer` says it, at
                // the highest priority, and refused -- nothing is wrong
                // with the machine.
                Err(
                    ref error @ written::Error::Blocked {
                        ref version,
                        ref signer,
                        ref blocked,
                    },
                ) => {
                    blocked_by_the_brake(version, signer, blocked);
                    (
                        Verdict::Refused {
                            said: atomos_error::said(error),
                        },
                        REFUSED,
                    )
                }
                Err(error) if refused(&error) => {
                    let said = atomos_error::said(&error);
                    say(Priority::Notice, &said);
                    (Verdict::Refused { said }, REFUSED)
                }
                Err(error) => {
                    let said = atomos_error::said(&error);
                    say(Priority::Error, &said);
                    (Verdict::Failed { said }, 1)
                }
            }
        }
    };
    if let Err(error) = pushed.told(&verdict) {
        say(
            Priority::Warning,
            format_args!("telling the administrator's command what was done: {error}"),
        );
    }
    status
}

/// What a push is refused with where chrony did not set the clock when the
/// clock's unit asked it -- for five minutes, or once where nothing the
/// machine reaches can set it (decision 0098).
pub const UNSET_CLOCK: &str = "the clock is not set by a source that proved who it is -- chrony \
                               was asked for five minutes after the push arrived, or once where \
                               nothing this machine reaches can set its clock -- and a version's \
                               days and its signer's are judged by it: nothing is judged before \
                               it is -- chrony's sources, and the network to them, say why";

/// Whether `error` is a refusal of what was pushed -- nothing written, and
/// nothing wrong with the machine: what was pushed is not taken, or the
/// connection it came over was cut, and what was written in part cleared --
/// rather than a failure of the machine's.
fn refused(error: &written::Error) -> bool {
    matches!(
        error,
        written::Error::Refused(_)
            | written::Error::Asked { .. }
            | written::Error::OnTrial { .. }
            | written::Error::Nothing { .. }
            | written::Error::Pinned { .. }
            | written::Error::Running { .. }
            | written::Error::Manifest(_)
    )
}

/// `report`: what the machine is, said on `output` ([`crate::report`]).
fn report(machine: &Machine, output: &mut dyn Write) -> u8 {
    let read = || -> Result<crate::report::Report, Box<dyn std::error::Error + Send + Sync>> {
        let settings = machine.settings()?;
        // The report all the same where the minimum was not read -- a TPM
        // out of reach, or one whose owner another system set: `minimum
        // unread`, which the administrator is shown.
        let stated = machine.stated()?;
        let esp = crate::esp::Esp::at(&machine.path(crate::machine::ESP));
        let boot = if esp.on_trial(&stated.version)? {
            crate::report::Boot::OnTrial
        } else {
            crate::report::Boot::Good
        };
        let pending = pending(machine, &stated.version, jiff::Timestamp::now())?;
        Ok(crate::report::Report {
            project: settings.project,
            machine: settings.machine,
            proven: stated.proven,
            version: stated.version,
            root_hash: machine.root_hash()?,
            boot,
            minimum: machine.floor().ok().map(crate::floor::day),
            pending,
        })
    };
    match read() {
        Ok(report) => match output.write_all(report.text().as_bytes()) {
            Ok(()) => 0,
            Err(error) => {
                say(
                    Priority::Warning,
                    format_args!("saying the report: {error}"),
                );
                1
            }
        },
        Err(error) => {
            say(Priority::Error, atomos_error::said(error.as_ref()));
            1
        }
    }
}

/// `receive`: the connection systemd accepted, its standard input, served
/// by the receiver under the key among the unit's credentials
/// ([`crate::receive`]).
fn receive(machine: &Machine, context: &Context) -> u8 {
    let Some(credentials) = &context.credentials else {
        say(
            Priority::Error,
            "the receiver was given no credentials, and its key is one: it is started by its \
             unit alone",
        );
        return 1;
    };
    crate::receive::connection().map_or_else(unconnected, |(stream, peer)| {
        crate::receive::served(machine, credentials, (stream, &peer))
    })
}

#[cfg(test)]
mod tests {
    use atomos_brake::approval::Approvers;
    use atomos_brake::class::Class;
    use atomos_brake::decision::{Act, Consent, Count, Judgement, Stage};
    use atomos_brake::ledger::Cause;
    use atomos_brake::limits::{Scope, Window};
    use atomos_journal::Priority;

    use super::{blocked_said, passed_said, unclocked, unconnected};
    use crate::braked::{Blocked, Kept, Passed};

    #[test]
    fn a_boot_clock_that_did_not_read_is_said_with_the_kernel_s_answer() {
        assert_eq!(
            unclocked(atomos_syscall_process::Errno::INVAL),
            format!(
                "reading the boot's clock (CLOCK_BOOTTIME), which the velocity brake counts by: {}",
                atomos_syscall_process::Errno::INVAL
            )
        );
    }

    /// Two grants by nick, judged at `stage` with `with` of a limit of 5.
    fn judgement(stage: Stage, with: u64) -> Judgement {
        let count = |scope, window| Count {
            scope,
            window,
            before: with - 2,
            with,
            limit: 5,
        };
        Judgement {
            act: Act {
                class: Class::AdministratorGrants,
                actor: "nick".to_owned(),
                weight: 2,
                objects: vec!["anna".to_owned(), "ben".to_owned()],
                consent: Consent::Counted,
            },
            counts: [
                count(Scope::Actor, Window::Hour),
                count(Scope::Actor, Window::Day),
                count(Scope::Project, Window::Hour),
                count(Scope::Project, Window::Day),
            ],
            unsound: None,
            stage,
        }
    }

    #[test]
    fn a_pass_below_half_a_limit_says_nothing_and_one_at_half_says_so() {
        let quiet = Passed {
            judgements: vec![judgement(Stage::Passed, 2)],
            ..Passed::default()
        };
        assert_eq!(passed_said("20261216T0100Z", &quiet), []);
        let alerted = Passed {
            judgements: vec![judgement(Stage::Passed, 2), judgement(Stage::Alerted, 3)],
            kept: Kept {
                unsensed: Some("no clock".to_owned()),
                unanchored: Some("no anchor".to_owned()),
                ..Kept::default()
            },
            ..Passed::default()
        };
        let said = passed_said("20261216T0100Z", &alerted);
        assert_eq!(
            said.iter()
                .map(|(priority, _)| *priority)
                .collect::<Vec<_>>(),
            [Priority::Warning, Priority::Warning, Priority::Warning]
        );
        assert!(said[1].1.starts_with("no anchor: "), "{said:?}");
        assert!(
            said[2].1.starts_with("20261216T0100Z reaches half a limit"),
            "{said:?}"
        );
        // Approved by the recovery key: said at the highest priority.
        let recovered = Passed {
            approvers: Some(Approvers {
                names: Vec::new(),
                recovery: true,
                passed_over: Vec::new(),
            }),
            ..Passed::default()
        };
        let said = passed_said("20261216T0100Z", &recovered);
        assert_eq!(said[0].0, Priority::Warning);
        assert!(
            said[0].1.contains("approved by the recovery key:"),
            "{said:?}"
        );
        assert_eq!(said[1].0, Priority::Critical);
        // By four eyes: one line, no use of the recovery key to say.
        let approved = Passed {
            approvers: Some(Approvers {
                names: vec!["nick".to_owned(), "anna".to_owned()],
                recovery: false,
                passed_over: Vec::new(),
            }),
            ..Passed::default()
        };
        let said = passed_said("20261216T0100Z", &approved);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].1.contains("approved by nick and anna:"), "{said:?}");
    }

    #[test]
    fn a_block_says_how_it_is_released_and_only_what_else_there_is() {
        let blocked = Blocked {
            statement: [0xab; 32],
            judgements: vec![judgement(Stage::Blocked, 6)],
            wants: Consent::FourEyes,
            before: false,
            unapproved: None,
            kept: Kept::default(),
        };
        let said = blocked_said("20261216T0100Z", "nick", &blocked);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, Priority::Critical);
        assert!(
            said[0]
                .1
                .contains(&format!("`atomos approve {}`", "ab".repeat(32))),
            "{said:?}"
        );
        assert!(said[0].1.contains("and it is blocked."), "{said:?}");
        assert!(said[0].1.contains("neither the signer nor one"), "{said:?}");
        let again = Blocked {
            before: true,
            wants: Consent::Recovery,
            unapproved: Some("signed by a stranger".to_owned()),
            kept: Kept {
                unread: Some("not a ledger".to_owned()),
                epochs: vec![Cause::Lost],
                ..Kept::default()
            },
            ..blocked
        };
        let said = blocked_said("20261216T0100Z", "nick", &again);
        assert!(said[0].1.contains("did not read"), "{said:?}");
        assert!(
            said[1].1.starts_with("the velocity brake begins an epoch"),
            "{said:?}"
        );
        assert!(
            said[2].1.contains("stays blocked until approved"),
            "{said:?}"
        );
        assert!(
            said[2].1.contains("signed with the recovery key;"),
            "{said:?}"
        );
        assert_eq!(
            said[3],
            (
                Priority::Warning,
                "the approval offered for 20261216T0100Z does not release it: signed by a \
                 stranger"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_push_whose_stream_cannot_be_held_ends_one() {
        // A process with too many files open: what dup(2) says of the
        // descriptor it cannot copy.
        assert_eq!(unconnected(std::io::Error::from_raw_os_error(24)), 1);
    }

    /// `restart` and what it reads (M9.63).
    mod restarted {
        use atomos_vault::administrator::PrivateKey;

        use super::super::{pending, restart, restarting};
        use crate::machine::Machine;

        /// A machine in `root` that runs `20261201T0000Z`, with the settings'
        /// `lines` and, where `written` says, a newer version on its ESP with
        /// its manifest, of `purpose`.
        fn machine(
            root: &std::path::Path,
            lines: &str,
            written: Option<crate::manifest::Purpose>,
        ) -> Machine {
            let at = |relative: &str| {
                let path = root.join(relative);
                std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
                path
            };
            std::fs::write(
                at(crate::settings::FILE),
                format!("project office\nmachine gw\n{lines}"),
            )
            .expect("written");
            std::fs::write(at("etc/os-release"), "IMAGE_VERSION=20261201T0000Z\n")
                .expect("written");
            if let Some(purpose) = written {
                let esp = |relative: String| at(&format!("{}/{relative}", crate::machine::ESP));
                std::fs::write(esp(atomos_image::disk::boot_image("20261213T1200Z")), b"MZ")
                    .expect("written");
                let manifest = crate::manifest::Manifest {
                    purpose,
                    ..crate::manifest::tests::manifest()
                };
                let key = PrivateKey::generate().expect("a key");
                std::fs::write(
                    esp(atomos_image::disk::boot_manifest("20261213T1200Z")),
                    manifest.signed(&key).expect("signed"),
                )
                .expect("written");
            }
            Machine::under(root)
        }

        #[test]
        fn a_writer_that_took_nothing_restarts_nothing() {
            // Technique: equivalence partitioning over how the writer ended,
            // as systemd tells it; oracle: decision 0098 (a refused push
            // restarts nothing).
            let root = tempfile::tempdir().expect("a directory");
            let machine = machine(root.path(), "", None);
            for ended in [None, Some("3"), Some("1")] {
                assert_eq!(restart(&machine, ended, "unix:path=/nonexistent"), 0);
            }
        }

        #[test]
        fn what_a_restart_is_decided_by_is_read_from_the_settings_and_the_version_written() {
            // Technique: equivalence partitioning over what is there to read,
            // each missing piece refused with why; oracle: M9.63 (the device
            // computes its deadline from its signed manifest).
            let update = crate::manifest::Purpose::Update(crate::deadline::Deadline {
                at: jiff::Timestamp::constant(1_798_761_600, 0),
                urgency: crate::deadline::Urgency::Exploited,
            });
            let read = |lines: &str, written| {
                let root = tempfile::tempdir().expect("a directory");
                restarting(&machine(root.path(), lines, written)).map(|restarting| {
                    (
                        restarting.policy.to_string(),
                        restarting.deadline,
                        restarting.unlock,
                    )
                })
            };
            let full = "restart weekdays 02:00-04:00\ntimezone Europe/Berlin\n";
            let (policy, deadline, unlock) = read(full, Some(update)).expect("read");
            assert_eq!(policy, "weekdays 02:00-04:00");
            assert_eq!(deadline.urgency, crate::deadline::Urgency::Exploited);
            assert_eq!(unlock, crate::restart::Unlock::Unattended);
            for (lines, written, why) in [
                ("timezone UTC\n", Some(update), "say no `restart`"),
                ("restart any\n", Some(update), "say no `timezone`"),
                (
                    "restart any\ntimezone Mars/Olympus\n",
                    Some(update),
                    "not in the tz database",
                ),
                (full, None, "no version newer than 20261201T0000Z"),
                (
                    full,
                    Some(crate::manifest::Purpose::Proof),
                    "is no update's manifest",
                ),
                ("colour blue\n", Some(update), "no setting of an update"),
            ] {
                let refused = atomos_error::said(&read(lines, written).expect_err("refused"));
                assert!(refused.contains(why), "{refused}");
            }
            // Where what it restarts by does not read, it says so and fails
            // its unit -- the one way it fails: a bus out of reach is
            // reached anew (`restart::logind::run`).
            let root = tempfile::tempdir().expect("a directory");
            let unread = machine(root.path(), "", Some(update));
            assert_eq!(restart(&unread, Some("0"), "unix:path=/nonexistent/bus"), 1);
        }

        #[test]
        fn a_version_written_whose_manifest_does_not_read_is_no_deadline() {
            // Technique: error guessing -- the written version's manifest
            // gone, and not a manifest. Oracle: M9.63 (the device restarts
            // by the deadline its signed manifest says, and by nothing
            // else).
            let update = crate::manifest::Purpose::Update(crate::deadline::Deadline {
                at: jiff::Timestamp::constant(1_798_761_600, 0),
                urgency: crate::deadline::Urgency::Ordinary,
            });
            let full = "restart any\ntimezone UTC\n";
            let root = tempfile::tempdir().expect("a directory");
            let machine = machine(root.path(), full, Some(update));
            let manifest = root
                .path()
                .join(crate::machine::ESP)
                .join(atomos_image::disk::boot_manifest("20261213T1200Z"));
            std::fs::write(&manifest, b"not a manifest").expect("written");
            let garbled = atomos_error::said(&restarting(&machine).expect_err("refused"));
            assert!(garbled.contains("is no manifest"), "{garbled}");
            std::fs::remove_file(&manifest).expect("taken away");
            let gone = atomos_error::said(&restarting(&machine).expect_err("refused"));
            assert!(gone.contains("does not read"), "{gone}");
        }

        #[test]
        fn the_report_says_the_version_written_and_not_yet_run_but_none_fallen_back_from() {
            // Requirement: M9.63 reading 5 -- the pending version, its
            // deadline and its window in the machine's report -- and the
            // review's sixth finding: a version the machine fell back from
            // is no pending one. Technique: equivalence partitioning over
            // the ESP -- nothing newer; a version written; the same, its
            // tries used up -- and over what it restarts by. Oracle: the
            // ESP's names as systemd-boot counts them, and the window's
            // opening as atomos-maintenance proves it.
            let deadline = crate::deadline::Deadline {
                at: jiff::Timestamp::constant(1_798_761_600, 0),
                urgency: crate::deadline::Urgency::Ordinary,
            };
            let lines = "restart daily 02:00-04:00\ntimezone UTC\n";
            let now = jiff::Timestamp::constant(1_798_675_200, 0);
            let root = tempfile::tempdir().expect("a directory");
            let nothing = machine(root.path(), lines, None);
            assert_eq!(
                pending(&nothing, "20261201T0000Z", now).expect("read"),
                None
            );
            let root = tempfile::tempdir().expect("a directory");
            let written = machine(
                root.path(),
                lines,
                Some(crate::manifest::Purpose::Update(deadline)),
            );
            let said = pending(&written, "20261201T0000Z", now)
                .expect("read")
                .expect("pending");
            assert_eq!(
                (said.version.as_str(), said.deadline, said.restarts),
                (
                    "20261213T1200Z",
                    deadline,
                    crate::restart::Restarts::At(jiff::Timestamp::constant(1_798_682_400, 0))
                )
            );
            // Its manifest unread: said, as the report fails.
            std::fs::write(
                root.path()
                    .join(crate::machine::ESP)
                    .join(atomos_image::disk::boot_manifest("20261213T1200Z")),
                b"not a manifest",
            )
            .expect("written");
            let garbled =
                atomos_error::said(&pending(&written, "20261201T0000Z", now).expect_err("refused"));
            assert!(garbled.contains("is no manifest"), "{garbled}");
            // What it restarts by unread: said, as the report fails.
            let root = tempfile::tempdir().expect("a directory");
            let unread = machine(
                root.path(),
                "timezone UTC\n",
                Some(crate::manifest::Purpose::Update(deadline)),
            );
            let refused =
                atomos_error::said(&pending(&unread, "20261201T0000Z", now).expect_err("refused"));
            assert!(refused.contains("say no `restart`"), "{refused}");
            // Its tries used up: fallen back from, never pending.
            let root = tempfile::tempdir().expect("a directory");
            let fell = machine(
                root.path(),
                lines,
                Some(crate::manifest::Purpose::Update(deadline)),
            );
            let esp = root.path().join(crate::machine::ESP);
            std::fs::rename(
                esp.join(atomos_image::disk::boot_image("20261213T1200Z")),
                esp.join("EFI/Linux/atomos_20261213T1200Z+0-3.efi"),
            )
            .expect("its tries used up");
            assert_eq!(pending(&fell, "20261201T0000Z", now).expect("read"), None);
        }

        #[test]
        fn a_version_written_is_restarted_into_where_logind_takes_the_restart() {
            // Technique: the program's one success, against a logind of the
            // test's own that keeps nobody's session and no inhibitor, and
            // takes the restart. Oracle: M9.63 (any window, nobody there: the
            // restart at once) and org.freedesktop.login1(5).
            use atomos_dbus::connection::Connection;
            use atomos_dbus::message::{Kind, Message};
            use atomos_dbus::signature::Type;
            use atomos_dbus::value::{Array, Value};
            use atomos_testkit::timeout::Timeout;

            let bus = atomos_testkit::bus::Bus::configured(
                "update-restart-taken",
                atomos_testkit::bus::Configuration::system().owning(crate::restart::logind::LOGIND),
            );
            let address = bus.address().to_owned();
            let mut logind =
                Connection::open(&address, Timeout::Answer.duration()).expect("connected");
            logind
                .request_name(
                    crate::restart::logind::LOGIND,
                    0,
                    Timeout::Answer.duration(),
                )
                .expect("logind's name");
            let answering = std::thread::spawn(move || {
                let mut restarts = Vec::new();
                // Until the restart is taken, or nothing is asked any more.
                while let Ok(Some(call)) = logind.receive(Timeout::Answer.duration()) {
                    if call.kind() != Kind::MethodCall {
                        continue;
                    }
                    let member = call
                        .member()
                        .map_or_else(String::new, |member| member.as_ref().to_owned());
                    let body = match member.as_str() {
                        "ListSessions" => vec![Value::Array(
                            Array::new(
                                Type::Struct(vec![
                                    Type::String,
                                    Type::Uint32,
                                    Type::String,
                                    Type::String,
                                    Type::ObjectPath,
                                ]),
                                Vec::new(),
                            )
                            .expect("an array"),
                        )],
                        "Get" => vec![Value::Variant(Box::new("".into()))],
                        _ => Vec::new(),
                    };
                    let answer = Message::method_return(&call)
                        .and_then(|answer| answer.with_body(body))
                        .expect("an answer");
                    logind
                        .send(&answer, Timeout::Answer.duration())
                        .expect("answered");
                    if member == "RebootWithFlags" {
                        restarts.push(member);
                        break;
                    }
                }
                restarts
            });
            let update = crate::manifest::Purpose::Update(crate::deadline::Deadline {
                at: jiff::Timestamp::constant(1_798_761_600, 0),
                urgency: crate::deadline::Urgency::Ordinary,
            });
            let root = tempfile::tempdir().expect("a directory");
            let written = machine(root.path(), "restart any\ntimezone UTC\n", Some(update));
            assert_eq!(restart(&written, Some("0"), &address), 0);
            assert_eq!(
                answering.join().expect("logind answered"),
                ["RebootWithFlags"]
            );
        }
    }
}
