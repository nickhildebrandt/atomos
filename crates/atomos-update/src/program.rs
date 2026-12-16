// SPDX-License-Identifier: Apache-2.0

//! The program's parts, and which of them runs: its first argument says
//! (decision 0067). What each says goes to the journal, a line with its
//! priority on standard error (§5d rule 27); what the fetcher fetches goes
//! to its standard output, the socket, and what a device is linked by to
//! udev's.
//!
//! | Started as | By | It |
//! | --- | --- | --- |
//! | `atomos-update free <slot>` | the writer's instance for `<slot>`, as its first `ExecCondition=` -- the timer's unit asks systemd for both | exits 0 where `<slot>` is the free slot, 1 where it is the one the machine runs from, or none -- systemd then starts nothing -- and 255 where the machine runs from no slot |
//! | `atomos-update newer` | the writer's instance, as its second `ExecCondition=` | exits 0 where a newer version is signed for the machine, or one is written and in place, never started, the version that runs not yet ranked below it -- the write's last step cut short -- which `write` then finishes; 1 where there is none, where the version that runs is on trial, where the newest one's writing failed and it waits to be tried again, where it is written already and another version was started over it, where the update address could not be reached or handed a file over in part -- a warning, tried again at the timer's next pass -- or where the manifest is past its day, a warning too; and 255 where the manifest is refused otherwise |
//! | `atomos-update write <slot>` | the writer's instance | writes it into `<slot>`, which has to be the free one -- or ranks the version that runs below the one written there -- 0; 1 where nothing was written |
//! | `atomos-update fetch` | the fetcher's unit, once for each question | reads the question on its standard input, fetches the file onto its standard output; 1 where it could not |
//! | `atomos-update floor held` | `atomos-update-floor.service`, before `boot-complete.target`, once `tpm2-tools` read the TPM's counter and chrony was asked whether it set the clock -- and `atomos-update-raise.service` once it raised it | says the minimum version the TPM holds, 0; 0 too where it is ahead of a clock chrony set, said at the highest priority and not enforced; 1 where the TPM refused the unit -- the cause named: not reached, an owner authorization, NV memory full, busy -- the counter is not atomos's, the manifest beside the UKI of the version that runs refuses it -- or none is there and the minimum is anchored, a proven version having raised it -- or the version is of an earlier day: a version on trial then falls back, and one marked good is said, a unit failed. Of an earlier day and chrony did not set the clock: 1, said at the highest priority. No manifest there and the minimum not anchored -- a disk an older build laid --: its name held to the minimum instead, said at the highest priority (decision 0078) |
//! | `atomos-update floor raise` | `atomos-update-raise.service`, once the version that runs is marked good and the clock set | says on its standard output the count the counter is raised to, the day of the version that runs as the manifest beside its UKI proves it, 0 -- the count it has where no manifest is there and the minimum is not anchored, said at the highest priority; 1 where it is raised to none: for a version the manifest refuses, or none proves once the minimum is anchored, of no day, one built after tomorrow, or a minimum ahead of the clock -- said at the highest priority, the unit failed on every start |
//! | `atomos-update trial` | the unit that starts the machine again, as its `ExecCondition=`, outside the sandbox | exits 0 where the boot that runs is counted, not marked since, and a version's UKI on the ESP keeps a try; 1 where it is not counted or marked, and 1 where no version keeps one -- said at the highest priority: the machine stays where it is rather than start again into what has no try left; 255 where the ESP or the firmware's variable does not read |
//! | `atomos-update slot-of <device>` | udev, for each disk and partition the machine could start from | says `ATOMOS_SLOT=<link>` where the device is one of the slots' partitions of the disk the machine started from ([`Machine::linked`]), nothing for any other; 0 always |

use std::ffi::OsString;
use std::io::{BufRead, Read as _, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::Priority;
use atomos_vault::administrator::Day;

use crate::fetch::{self, Request};
use crate::floor::{Ahead, Clock, Lost, Minimum, Proven};
use crate::machine::{Machine, Runs, SlotName};
use crate::proof::Unproven;
use crate::source::{self, Fetcher};
use crate::written::{self, Newest};

/// What a run is given beside its arguments: on a machine, its root, the
/// HTTPS client, today and how long the fetcher may be silent; in a test,
/// what the test stands in for.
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
}

/// The program's run with `arguments`, its first the name it was started
/// under, on the machine whose root is `root`: its exit status.
pub fn run(arguments: impl IntoIterator<Item = OsString>, root: &Path) -> u8 {
    let context = Context {
        root: root.to_path_buf(),
        agent: fetch::agent(),
        today: Day::of(std::time::SystemTime::now()),
        idle: source::IDLE,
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
        [Some("fetch")] => fetched(&machine, &context.agent, input, output),
        [Some("slot-of"), Some(device)] => slot_of(&machine, device, output),
        [Some("floor"), Some("held")] => floor_held(&machine, context.today),
        [Some("trial")] => trial(&machine),
        [Some("floor"), Some("record")] => floor_record(&machine, context.today),
        [Some("floor"), Some("raise")] => floor_raise(&machine, context.today, output),
        _ => {
            say(
                Priority::Error,
                format_args!(
                    "asked {rest:?}: atomos-update is started as `free <slot>`, `newer`, \
                     `write <slot>`, `fetch`, `floor held`, `floor record`, `floor raise` or \
                     `trial` by its units, and as `slot-of <device>` by udev"
                ),
            );
            2
        }
    }
}

/// Says `text` to the journal at `priority`, on standard error, which
/// journald reads: the one place the program writes a line (§5d rule 27).
fn say(priority: Priority, text: impl std::fmt::Display) {
    eprintln!("{priority}atomos-update: {text}");
}

/// `free <slot>`: whether `slot` is the free slot -- the condition systemd
/// starts the writer's instance for it on, so that of the two instances the
/// timer's unit asks for, the free slot's alone runs.
fn free(machine: &Machine, slot: &str) -> u8 {
    let free = match machine.free_slot() {
        Ok(free) => free,
        Err(error) => {
            say(Priority::Error, atomos_journal::said(&error));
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

/// `newer`: whether a newer version is signed for the machine -- a minimum
/// version ahead of the clock said first, at the highest priority, as the
/// writer then holds a version to the one that runs alone.
fn newer(machine: &Machine, fetcher: &Fetcher, today: Day) -> u8 {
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
    match written::newest(machine, fetcher, today) {
        Ok(Newest::Newer {
            manifest, signer, ..
        }) => {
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
            say(Priority::Info, atomos_journal::said(&error));
            1
        }
        // Nothing wrong on the machine: the address unreachable for now, or
        // offering nothing signed for a month. Said, and the unit not
        // failed for it.
        Err(
            error @ (written::Error::Asked { .. }
            | written::Error::Refused(crate::judged::Refusal::Expired { .. })),
        ) => {
            say(Priority::Warning, atomos_journal::said(&error));
            1
        }
        Err(error) => {
            say(Priority::Error, atomos_journal::said(&error));
            255
        }
    }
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
        Ok(variable) => atomos_init::slot::counted_file(&variable),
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
                    atomos_journal::said(&error)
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
    match written::written(machine, fetcher, today, slot) {
        Ok(written) => {
            for untidy in &written.untidy {
                say(Priority::Warning, untidy);
            }
            say(
                Priority::Notice,
                format_args!(
                    "{}, signed by {}, is written into {} and {}: the machine starts it next, and \
                     keeps it once it starts with no unit failed",
                    written.version,
                    written.signer,
                    written.system.display(),
                    written.uki.display()
                ),
            );
            0
        }
        Err(error) => {
            say(Priority::Error, atomos_journal::said(&error));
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
        Ok((settings.url(&request.file()), copied))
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
            say(Priority::Error, atomos_journal::said(&error));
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
        Err(error) => say(Priority::Info, atomos_journal::said(&error)),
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
            say(Priority::Error, atomos_journal::said(&error));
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
                    atomos_journal::said(&unproven),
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
                        atomos_journal::said(unread)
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
                    say(Priority::Critical, atomos_journal::said(unread));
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
                say(Priority::Critical, atomos_journal::said(unread));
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
        crate::manifest::Purpose::Update => "an update an administrator signed",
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
            atomos_journal::said(self.0)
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
            atomos_journal::said(self.0)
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
            say(Priority::Warning, atomos_journal::said(&error));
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
                    atomos_journal::said(&error)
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
                atomos_journal::said(&error)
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
            say(Priority::Error, atomos_journal::said(&error));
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
                    atomos_journal::said(&unproven)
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
