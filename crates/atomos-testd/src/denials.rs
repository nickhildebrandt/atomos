// SPDX-License-Identifier: Apache-2.0

//! `nothing-denied` (docs/boot/testd.md, roadmap M4.97): `AppArmor`
//! refused nothing in this boot, and none of the kernel's records of it
//! was lost unseen -- asked by `hardening:apparmor/nothing_denied` on every
//! image, once more at the end of every run.
//!
//! **The kernel's records only.** The journal is read whole, as JSON, so
//! that an entry's transport and facility are journald's fields and never
//! its text. A record is the kernel's where journald read it from the
//! kernel's log with the facility the kernel keeps for itself -- `kernel`,
//! `SYSLOG_FACILITY=0`; a line a process writes to `/dev/kmsg` is given
//! another (`kernel/printk/printk.c`, `devkmsg_write`) -- or from the audit
//! socket, `audit`. A line any process says through syslog, the journal or
//! its output that only looks like a refusal is named as forged and counts
//! for nothing -- but the daemon's own, which says what it read. One record
//! read from both transports is one record, by its stamp, type and fields;
//! the records of one event share a stamp and stay each its own
//! ([`atomos_test_world::refusal`]). A line of the kernel's that says a
//! refusal and does not read as its record is one the claim could not read,
//! and fails it.
//!
//! **Every line stored before it is read.** The journal is read once
//! journald has stored every line it was given before -- the kernel's
//! among them, which it reads before it answers (`journalctl --sync`,
//! systemd 257: journald answers at a priority below every source of lines
//! it reads).
//!
//! **Nothing lost unseen.** A refusal the kernel recorded and no reader saw
//! is a refusal the claim would pass over, so the claim fails where any
//! could have been lost: no record of the boot at all -- the kernel makes
//! its first as its audit subsystem starts, so a journal without it was
//! not read; a serial of the boot's records missing between the first and
//! the highest (`kauditd` prints every record, numbered from one); the
//! audit status's count of records the kernel dropped (`AUDIT_GET`, `lost`);
//! its notices of loss; journald's of kernel lines it missed; a kernel that
//! may drop `kauditd`'s printing silently -- the printk rate limit, ten
//! lines in five seconds, which a test image's command line turns off
//! (`sysctl.kernel.printk_ratelimit=0`); and `AppArmor` told to record no
//! refusal (its audit mode `quiet` or `quiet_denied`). A refusal a profile
//! itself quiets -- a `deny` rule's -- is a decision of the profile's, and
//! recorded only where `AppArmor`'s audit mode is `noquiet` or `all`.
//!
//! **A breaker's own refusal.** A breaker that breaks a claim by making a
//! profile refuse declares the refusal it provokes; the breaking run
//! excuses exactly that refusal where it came while the breaker was broken
//! ([`excuse`]) -- and holds the breaker wrong where it never came. Every
//! other refusal fails this claim.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use atomos_syscall::net::netlink::audit;
use atomos_syscall_process::Errno;
use atomos_test_world::refusal::{self, Provoked, Record, Refusal};

use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "nothing-denied";

/// Where the kernel keeps the printk rate limit's interval: 0 where it
/// limits nothing.
const RATE_LIMIT: &str = "/proc/sys/kernel/printk_ratelimit";

/// Where `AppArmor` keeps its audit mode: what it records of its decisions
/// (`security/apparmor/lsm.c`, `audit_mode_names`).
const AUDIT_MODE: &str = "/sys/module/apparmor/parameters/audit";

/// The audit modes in which `AppArmor` records no refusal at all.
const QUIETING: [&str; 2] = ["quiet", "quiet_denied"];

/// How long the kernel is given to answer its audit status: it answers
/// from a thread of its own, at once.
const STATUS_PATIENCE: Duration = Duration::from_secs(10);

/// The fields an entry is read by.
const FIELDS: &str = "--output-fields=MESSAGE,_TRANSPORT,SYSLOG_FACILITY,SYSLOG_IDENTIFIER,\
                      _PID,_AUDIT_TYPE,_AUDIT_ID,_SOURCE_REALTIME_TIMESTAMP";

/// The refusals the breakers of this run declared and provoked: excused, as
/// no other refusal is.
static EXCUSED: Mutex<BTreeSet<Refusal>> = Mutex::new(BTreeSet::new());

/// Every record of the kernel's this daemon has read in this boot: judged
/// with what the journal holds when the claim is asked again, so that
/// journald deleting its oldest archive -- its pool full, a rotation asked
/// (the disk filled by `exhaustion:disk_fill`'s breaker) -- takes nothing
/// from what the claim has read, a refusal least of all.
static READ: Mutex<BTreeSet<Record>> = Mutex::new(BTreeSet::new());

/// `nothing-denied` asked with `fields`: none where there are any.
pub(crate) fn about(fields: &[&str]) -> Option<Answer> {
    fields.is_empty().then(|| {
        let mut read = READ.lock().unwrap_or_else(PoisonError::into_inner);
        judged(&Reading::of(&MACHINE), &excused(), &mut read)
    })
}

/// The refusals excused so far.
fn excused() -> BTreeSet<Refusal> {
    EXCUSED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Where the claim reads a machine: the program its journal is read by,
/// the files the kernel says the printk rate limit and `AppArmor`'s audit
/// mode in, and how its audit status is asked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Places<'a> {
    /// [`audit::status`].
    pub(crate) status: fn(Duration) -> Result<audit::Status, Errno>,
    /// `journalctl`.
    pub(crate) journalctl: &'a str,
    /// [`RATE_LIMIT`].
    pub(crate) rate_limit: &'a str,
    /// [`AUDIT_MODE`].
    pub(crate) audit_mode: &'a str,
}

/// The machine this runs on.
const MACHINE: Places<'static> = Places {
    status: audit::status,
    journalctl: crate::journal::JOURNALCTL,
    rate_limit: RATE_LIMIT,
    audit_mode: AUDIT_MODE,
};

/// What the claim reads of the machine.
#[derive(Debug, Clone)]
pub(crate) struct Reading {
    /// The journal of this boot, a JSON entry a line: or why it says
    /// nothing.
    pub(crate) journal: Result<String, String>,
    /// The kernel's audit status, or why it could not be read.
    pub(crate) status: Result<audit::Status, String>,
    /// The printk rate limit's interval, as the kernel says it, or why it
    /// could not be read.
    pub(crate) rate_limit: Result<String, String>,
    /// `AppArmor`'s audit mode, or why it could not be read.
    pub(crate) audit_mode: Result<String, String>,
    /// The daemon's own process, whose lines say what it read.
    pub(crate) own: String,
}

impl Reading {
    /// Read of the machine at `places`: its audit status first, so that a
    /// record still waiting for `kauditd` as the status was read is printed,
    /// and stored, by the time the journal is read.
    pub(crate) fn of(places: &Places<'_>) -> Self {
        let status = (places.status)(STATUS_PATIENCE).map_err(|errno| {
            format!(
                "the kernel's audit status could not be read (AUDIT_GET): {}",
                atomos_error::said(&std::io::Error::from(errno))
            )
        });
        Self {
            journal: journal(places.journalctl),
            status,
            rate_limit: kernel_s_word(places.rate_limit),
            audit_mode: kernel_s_word(places.audit_mode),
            own: std::process::id().to_string(),
        }
    }
}

/// The word the kernel keeps in the file at `path`, or why it could not be
/// read.
fn kernel_s_word(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map(|value| value.trim().to_owned())
        .map_err(|error| format!("{path} could not be read: {}", atomos_error::said(&error)))
}

/// This boot's journal, read whole by the `journalctl` at `journalctl` once
/// journald has stored every line it was given before.
fn journal(journalctl: &str) -> Result<String, String> {
    let unread = |unread: crate::answer::Answer| unread.detail().to_owned();
    crate::journal::synced(journalctl, crate::answer::PATIENCE).map_err(unread)?;
    crate::journal::printed_whole(
        &[
            journalctl,
            "--boot",
            "--quiet",
            "--all",
            "--output=json",
            FIELDS,
        ],
        crate::answer::PATIENCE,
    )
    .map_err(unread)
}

/// What the journal holds of the kernel's records.
#[derive(Debug, Default)]
struct Seen {
    /// The kernel's records, each once.
    records: BTreeSet<Record>,
    /// What says it is a record of the kernel's and does not read as one.
    unreadable: Vec<String>,
    /// The kernel's and journald's notices of what they lost.
    losses: Vec<String>,
    /// Lines that look like a refusal and are not the kernel's.
    forged: Vec<String>,
}

/// `printed`, a JSON entry a line, read, the lines of the process `own`
/// passed over: or why not, a line that is no JSON.
fn seen(printed: &str, own: &str) -> Result<Seen, String> {
    let mut seen = Seen::default();
    // A line that is no JSON is said by its number and the reader's place
    // in it, never by what it held, which may be anything a program logged
    // (C-SECRET-1).
    for (index, line) in printed
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
    {
        let entry: atomos_json::Value = atomos_json::from_str(line).map_err(|refused| {
            format!(
                "journalctl wrote a line that is no JSON, its line {}, column {}: {}",
                index + 1,
                refused.column(),
                refused.fault()
            )
        })?;
        let field = |name: &str| entry.get(name).map(crate::journal::message);
        let message = field("MESSAGE").unwrap_or_default();
        let transport = field("_TRANSPORT").unwrap_or_default();
        let facility = field("SYSLOG_FACILITY");
        let read = match (transport.as_str(), facility.as_deref()) {
            ("kernel", Some("0")) => {
                if refusal::lost(&message) {
                    seen.losses.push(format!("the kernel said: {message}"));
                }
                let record = Record::printed(&message);
                if record.is_none() && refusal::looks_like_a_refusal(&message) {
                    seen.unreadable.push(format!(
                        "a line of the kernel's says a refusal and is no record: {}",
                        crate::answer::shorten(&message)
                    ));
                }
                record
            }
            ("audit", _) => Some(Record::journalled(
                &field("_AUDIT_TYPE").unwrap_or_default(),
                &field("_AUDIT_ID").unwrap_or_default(),
                &field("_SOURCE_REALTIME_TIMESTAMP").unwrap_or_default(),
                &message,
            )),
            ("driver", _) if missed_kernel_lines(&message) => {
                seen.losses.push(format!("journald said: {message}"));
                None
            }
            _ => {
                let others = field("_PID").is_none_or(|pid| pid != own);
                if others && refusal::looks_like_a_refusal(&message) {
                    let who = field("SYSLOG_IDENTIFIER").unwrap_or_else(|| "-".to_owned());
                    let through = match facility {
                        Some(facility) => format!("{transport} with facility {facility}"),
                        None => transport.clone(),
                    };
                    seen.forged.push(format!(
                        "{who} through {through}: {}",
                        crate::answer::shorten(&message)
                    ));
                }
                None
            }
        };
        match read {
            Some(Ok(record)) => {
                seen.records.insert(record);
            }
            Some(Err(why)) => seen.unreadable.push(why.to_string()),
            None => {}
        }
    }
    Ok(seen)
}

/// Whether journald says it missed lines of the kernel's log: overwritten
/// before it read them (systemd 257, `journald-kmsg.c`, its one driver
/// message of the kind).
fn missed_kernel_lines(message: &str) -> bool {
    message.starts_with("Missed ") && message.ends_with(" kernel messages")
}

/// The answer, by what was read and what breakers excused: the records
/// read now, and those of `read`, every record read before in this boot,
/// which takes the new ones in.
pub(crate) fn judged(
    reading: &Reading,
    excused: &BTreeSet<Refusal>,
    read: &mut BTreeSet<Record>,
) -> Answer {
    let mut seen = match reading
        .journal
        .as_deref()
        .map_err(Clone::clone)
        .and_then(|printed| seen(printed, &reading.own))
    {
        Ok(seen) => seen,
        Err(why) => return Answer::Failed(why),
    };
    read.extend(seen.records.iter().cloned());
    seen.records.clone_from(read);
    let mut failures = Vec::new();
    let mut refusals: Vec<&Refusal> = Vec::new();
    let found: Vec<Refusal> = seen
        .records
        .iter()
        .filter_map(|record| match record.refusal() {
            Ok(refusal) => refusal,
            Err(why) => {
                failures.push(format!("a record of the kernel's is unreadable: {why}"));
                None
            }
        })
        .collect();
    let mut forgiven = 0;
    for refusal in &found {
        if excused.contains(refusal) {
            forgiven += 1;
        } else {
            refusals.push(refusal);
        }
    }
    if !refusals.is_empty() {
        failures.push(format!(
            "AppArmor refused {} time(s) in this boot:{}",
            refusals.len(),
            refusal::by_profile(refusals)
        ));
    }
    failures.extend(
        seen.unreadable
            .iter()
            .map(|why| format!("a record of the kernel's is unreadable: {why}")),
    );
    let serials: BTreeSet<u64> = seen
        .records
        .iter()
        .map(|record| record.stamp.serial)
        .collect();
    let kept = lost(reading, &seen, &serials, &mut failures);
    let forged = if seen.forged.is_empty() {
        String::new()
    } else {
        format!(
            "\nnot the kernel's, and counted for nothing:\n{}",
            seen.forged.join("\n")
        )
    };
    if failures.is_empty() {
        let highest = serials.last().copied().unwrap_or(0);
        Answer::Measured(format!(
            "no refusal among the kernel's {} audit record(s) of this boot, serials 1 to \
             {highest}{}; {kept}{forged}",
            seen.records.len(),
            if forgiven == 0 {
                String::new()
            } else {
                format!(", {forgiven} provoked by breakers as they declared")
            }
        ))
    } else {
        Answer::Failed(failures.join("\n") + &forged)
    }
}

/// Each way a record of this boot could have been lost unseen, pushed to
/// `failures` -- none read at all, a serial of `serials` missing, a notice
/// of loss `seen`, the audit status's count, the printk rate limit on,
/// `AppArmor` told to record no refusal -- and, where none could, the audit
/// status and `AppArmor`'s audit mode said.
fn lost(
    reading: &Reading,
    seen: &Seen,
    serials: &BTreeSet<u64>,
    failures: &mut Vec<String>,
) -> String {
    if serials.is_empty() {
        failures.push(
            "the journal holds no audit record of the kernel's of this boot, though the kernel \
             makes its first as its audit subsystem starts: it was not read"
                .to_owned(),
        );
    }
    let missing = refusal::missing(serials);
    if !missing.is_empty() {
        let runs: Vec<String> = missing
            .iter()
            .map(|run| {
                if run.start() == run.end() {
                    run.start().to_string()
                } else {
                    format!("{} to {}", run.start(), run.end())
                }
            })
            .collect();
        failures.push(format!(
            "the kernel's audit records {} of this boot are in no entry of the journal: lost \
             before journald stored them, or removed from the journal since",
            runs.join(", ")
        ));
    }
    failures.extend(seen.losses.iter().cloned());
    let mut kept = String::new();
    match &reading.status {
        Ok(status) if status.lost > 0 => failures.push(format!(
            "the kernel lost {} audit record(s) in this boot, as its audit status counts them \
             (backlog limit {}, rate limit {})",
            status.lost, status.backlog_limit, status.rate_limit
        )),
        Ok(status) => {
            kept = format!(
                "the kernel lost none (audit status: backlog {} of {}, rate limit {})",
                status.backlog, status.backlog_limit, status.rate_limit
            );
        }
        Err(why) => failures.push(why.clone()),
    }
    match reading.rate_limit.as_deref() {
        Ok("0") => {}
        Ok(interval) => failures.push(format!(
            "the printk rate limit is on (interval {interval} s): kauditd's printing of a \
             record drops it uncounted past ten in five seconds; a test image's command line \
             turns it off (sysctl.kernel.printk_ratelimit=0)"
        )),
        Err(why) => failures.push(why.clone()),
    }
    match reading.audit_mode.as_deref() {
        Ok(mode) if QUIETING.contains(&mode) => failures.push(format!(
            "AppArmor's audit mode is {mode}: it records no refusal, so none could be read"
        )),
        Ok(mode) => {
            kept = format!("{kept}; AppArmor's audit mode {mode}");
        }
        Err(why) => failures.push(why.clone()),
    }
    kept
}

/// The highest serial of the kernel's records in this boot's journal, read
/// by the `journalctl` at `journalctl`: what a breaker's window opens
/// after.
///
/// # Errors
///
/// The journal could not be read.
pub(crate) fn highest_serial(journalctl: &str) -> Result<u64, String> {
    let printed = journal(journalctl)?;
    Ok(highest_of(&seen(
        &printed,
        &std::process::id().to_string(),
    )?))
}

/// The highest serial `seen` holds, nought where it holds none.
fn highest_of(seen: &Seen) -> u64 {
    seen.records
        .iter()
        .map(|record| record.stamp.serial)
        .max()
        .unwrap_or(0)
}

/// The refusals `provoked` declares, made while the breaker was broken --
/// after the record `after`, the highest as it broke, up to now, which is
/// before it mends -- read by the `journalctl` at `journalctl`: excused
/// from now on -- or, where none came, why the breaker is wrong. The kernel
/// queues a refusal's record before the refused call returns and `kauditd`
/// prints it from there at once -- long before the breaker's claim is
/// answered -- and the journal is read once journald has stored every line
/// it was given ([`journal`]): a refusal the breaker provoked is in it.
///
/// # Errors
///
/// [`Unexcused::Never`]: none came; [`Unexcused::Unread`]: the journal
/// could not be read.
pub(crate) fn excuse(journalctl: &str, after: u64, provoked: &Provoked) -> Result<(), Unexcused> {
    let seen = journal(journalctl)
        .and_then(|printed| seen(&printed, &std::process::id().to_string()))
        .map_err(|why| Unexcused::Unread(format!("{}{why}", refusal::REFUSALS_UNREAD)))?;
    let came = provoked_after(&seen, after, provoked);
    if came.is_empty() {
        return Err(Unexcused::Never(format!(
            "{}{provoked}: it did not break as it says",
            refusal::NEVER_PROVOKED
        )));
    }
    EXCUSED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend(came);
    Ok(())
}

/// Why a breaker's declared refusal was not excused, each said whole,
/// beginning as the daemon's line says it ([`refusal::NEVER_PROVOKED`],
/// [`refusal::REFUSALS_UNREAD`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unexcused {
    /// It never came while the breaker was broken: the breaker did not
    /// break as it says, and is wrong.
    Never(String),
    /// The journal could not be read: what the breaker did is unknown,
    /// which is no verdict on it.
    Unread(String),
}

impl Unexcused {
    /// What it says.
    pub(crate) fn said(self) -> String {
        match self {
            Self::Never(why) | Self::Unread(why) => why,
        }
    }
}

/// The refusals in `seen` that `provoked` declares, with a serial above
/// `after`.
fn provoked_after(seen: &Seen, after: u64, provoked: &Provoked) -> Vec<Refusal> {
    seen.records
        .iter()
        .filter(|record| record.stamp.serial > after)
        .filter_map(|record| record.refusal().ok().flatten())
        .filter(|refusal| refusal.is(provoked))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use atomos_syscall::net::netlink::audit::Status;
    use atomos_test_world::refusal::{Provoked, Record, Refusal};

    use super::{
        Places, Reading, Unexcused, about, excuse, highest_of, highest_serial, judged, seen,
    };
    use crate::answer::Answer;

    /// A refusal of the kernel's, as Debian's 6.12 prints it.
    pub(crate) const DENIED: &str = "audit: type=1400 audit(1798123974.596:4): apparmor=\\\"DENIED\\\" \
                          operation=\\\"open\\\" class=\\\"file\\\" profile=\\\"/usr/sbin/unbound\\\" \
                          name=\\\"/etc/shadow\\\" pid=812 comm=\\\"unbound\\\" \
                          requested_mask=\\\"r\\\" denied_mask=\\\"r\\\" fsuid=104 ouid=0";

    /// The records of a boot that refused nothing: the kernel's first, and
    /// IMA's two.
    const QUIET: [&str; 3] = [
        "audit: type=2000 audit(1798123975.738:1): state=initialized audit_enabled=0 res=1",
        "audit: type=1807 audit(1798123974.596:2): action=measure func=KEXEC_KERNEL_CHECK res=1",
        "audit: type=1807 audit(1798123974.596:3): action=measure func=MODULE_CHECK res=1",
    ];

    /// An entry of `transport` with `facility`, saying `message` (escaped
    /// for JSON already).
    fn entry(transport: &str, facility: Option<&str>, message: &str) -> String {
        let facility = facility.map_or_else(String::new, |facility| {
            format!(",\"SYSLOG_FACILITY\":\"{facility}\"")
        });
        format!(
            "{{\"__CURSOR\":\"s=1\",\"_TRANSPORT\":\"{transport}\"{facility},\
             \"SYSLOG_IDENTIFIER\":\"x\",\"MESSAGE\":\"{message}\"}}"
        )
    }

    /// The kernel's own line.
    pub(crate) fn kernel(message: &str) -> String {
        entry("kernel", Some("0"), message)
    }

    pub(crate) fn quiet() -> Vec<String> {
        QUIET.iter().map(|line| kernel(line)).collect()
    }

    fn status(lost: u32) -> Status {
        Status {
            enabled: 0,
            failure: 1,
            pid: 0,
            rate_limit: 0,
            backlog_limit: 64,
            lost,
            backlog: 0,
        }
    }

    /// The daemon's own process in a test's reading.
    const OWN: &str = "77";

    fn reading(entries: &[String]) -> Reading {
        Reading {
            journal: Ok(entries.join("\n")),
            status: Ok(status(0)),
            rate_limit: Ok("0".to_owned()),
            audit_mode: Ok("normal".to_owned()),
            own: OWN.to_owned(),
        }
    }

    fn judged_alone(entries: &[String]) -> Answer {
        judged(&reading(entries), &BTreeSet::new(), &mut BTreeSet::new())
    }

    fn failed(answer: Answer) -> String {
        let Answer::Failed(why) = answer else {
            panic!("it held: {answer:?}");
        };
        why
    }

    /// Verifies: M4.97, STD-SEC-38. Technique: partition (no refusal, one
    /// refusal). Oracle: the kernel's record of a refusal, named by its
    /// profile, operation and path (roadmap M4.97).
    #[test]
    fn a_boot_without_a_refusal_holds_and_one_with_fails_naming_profile_operation_and_path() {
        let answer = judged_alone(&quiet());
        assert_eq!(
            answer,
            Answer::Measured(
                "no refusal among the kernel's 3 audit record(s) of this boot, serials 1 to 3; \
                 the kernel lost none (audit status: backlog 0 of 64, rate limit 0); AppArmor's \
                 audit mode normal"
                    .to_owned()
            )
        );
        let mut entries = quiet();
        entries.push(kernel(DENIED));
        assert_eq!(
            failed(judged_alone(&entries)),
            "AppArmor refused 1 time(s) in this boot:\nprofile /usr/sbin/unbound:\n  open \
             /etc/shadow (asked r, refused r) by unbound (812) at audit(1798123974.596:4)"
        );
        // Nothing at all of the kernel's: the journal was not read, as the
        // kernel makes a record as its audit subsystem starts.
        assert_eq!(
            failed(judged_alone(&[])),
            "the journal holds no audit record of the kernel's of this boot, though the kernel \
             makes its first as its audit subsystem starts: it was not read"
        );
    }

    /// Verifies: M4.97, STD-SEC-38 (no record of this boot lost unseen).
    /// Technique: scenario of the effect run of 2026-12-26 -- the claim
    /// asked, then journald deleting its oldest archive while a breaker
    /// filled the disk, then the claim asked again -- and fault injection
    /// (a refusal in the deleted archive; a record deleted before it was
    /// read). Oracle: what an ask read before is read: the records 1 to 3
    /// were judged and are judged again; a refusal read once fails every
    /// ask after; serial 4, never read, is lost unseen.
    #[test]
    fn what_was_read_in_this_boot_is_judged_again_after_journald_deletes_it() {
        let mut read = BTreeSet::new();
        let held = "no refusal among the kernel's 3 audit record(s) of this boot, serials 1 to \
                    3; the kernel lost none (audit status: backlog 0 of 64, rate limit 0); \
                    AppArmor's audit mode normal";
        let asked = |entries: &[String], read: &mut BTreeSet<Record>| {
            judged(&reading(entries), &BTreeSet::new(), read)
        };
        assert_eq!(
            asked(&quiet(), &mut read),
            Answer::Measured(held.to_owned())
        );
        assert_eq!(
            asked(&[], &mut read),
            Answer::Measured(held.to_owned()),
            "the archive that held them deleted: read before, judged again"
        );
        let mut refused = read.clone();
        assert!(failed(asked(&[kernel(DENIED)], &mut refused)).starts_with("AppArmor refused 1 "));
        assert!(
            failed(asked(&[], &mut refused)).starts_with("AppArmor refused 1 "),
            "a refusal read once fails every ask after it"
        );
        let fifth =
            "audit: type=1807 audit(1798123974.596:5): action=measure func=FILE_CHECK res=1";
        assert_eq!(
            failed(asked(&[kernel(fifth)], &mut read)),
            "the kernel's audit records 4 of this boot are in no entry of the journal: lost \
             before journald stored them, or removed from the journal since"
        );
    }

    /// Verifies: M4.97 (refusals grouped by profile, said once each).
    /// Technique: partition over transports (kernel only, audit only, both)
    /// and over the records of one event. Oracle: a record is its stamp,
    /// type and fields; one event's records share a stamp (`kernel/audit.c`).
    #[test]
    fn a_refusal_read_from_both_transports_is_one_refusal_and_refusals_are_grouped_by_profile() {
        let mut entries = quiet();
        entries.push(kernel(DENIED));
        entries.push(format!(
            "{{\"_TRANSPORT\":\"audit\",\"SYSLOG_FACILITY\":\"4\",\"_AUDIT_TYPE\":\"1400\",\
             \"_AUDIT_ID\":\"4\",\"_SOURCE_REALTIME_TIMESTAMP\":\"1798123974596000\",\
             \"MESSAGE\":\"AVC {}\"}}",
            DENIED.split_once("): ").expect("a body").1
        ));
        // The records of the same call, auditing on: of the same stamp, and
        // each its own.
        entries.push(kernel(
            "audit: type=1300 audit(1798123974.596:4): arch=c000003e syscall=257 success=no",
        ));
        entries.push(kernel(
            "audit: type=1327 audit(1798123974.596:4): proctitle=756E626F756E64",
        ));
        // Another profile's refusal, read from the audit transport alone.
        entries.push(
            "{\"_TRANSPORT\":\"audit\",\"_AUDIT_TYPE\":\"1400\",\"_AUDIT_ID\":\"5\",\
             \"_SOURCE_REALTIME_TIMESTAMP\":\"1798123975000000\",\"MESSAGE\":\"AVC \
             apparmor=\\\"DENIED\\\" operation=\\\"exec\\\" profile=\\\"a\\\" name=\\\"/bin/sh\\\"\"}"
                .to_owned(),
        );
        assert_eq!(
            failed(judged_alone(&entries)),
            "AppArmor refused 2 time(s) in this boot:\nprofile /usr/sbin/unbound:\n  open \
             /etc/shadow (asked r, refused r) by unbound (812) at audit(1798123974.596:4)\n\
             profile a:\n  exec /bin/sh at audit(1798123975.000:5)"
        );
    }

    /// A forged line named as the daemon names any line: its first sixty
    /// characters.
    const CUT: &str = "audit: type=1400 audit(1798123974.596:4): apparmor=\"DENIED\" …";

    /// Verifies: M4.97 (only the kernel's records count; a forged line is
    /// named). Technique: state partition over (transport, facility) x
    /// (a refusal's text, not). Oracle: journald sets `_TRANSPORT` and the
    /// kernel gives a line written to /dev/kmsg a facility other than 0.
    #[test]
    fn only_the_kernel_s_records_count_and_a_forged_line_is_named_for_nothing() {
        let mut entries = quiet();
        for (transport, facility) in [
            ("syslog", Some("4")),
            ("journal", None),
            ("stdout", Some("3")),
            ("kernel", Some("1")),
        ] {
            entries.push(entry(transport, facility, DENIED));
            entries.push(entry(transport, facility, "an ordinary line"));
        }
        let Answer::Measured(said) = judged_alone(&entries) else {
            panic!("a forged line failed the claim");
        };
        assert!(
            said.ends_with(
                "\nnot the kernel's, and counted for nothing:\n\
                 x through syslog with facility 4: {CUT}\n\
                 x through journal: {CUT}\n\
                 x through stdout with facility 3: {CUT}\n\
                 x through kernel with facility 1: {CUT}"
                    .replace("{CUT}", CUT)
                    .as_str()
            ),
            "{said}"
        );
        // The daemon's own line, which says what it read, is passed over.
        let mut own = quiet();
        own.push(format!(
            "{{\"_TRANSPORT\":\"stdout\",\"_PID\":\"{OWN}\",\"MESSAGE\":\"TESTD failed {DENIED}\"}}"
        ));
        assert!(judged_alone(&own).holds());
        // A forged line beside a refusal of the kernel's is named too.
        entries.push(kernel(DENIED));
        assert!(failed(judged_alone(&entries)).contains("counted for nothing"));
    }

    /// Verifies: M4.97 (none lost unseen). Technique: boundary (a serial
    /// missing at the start, between; the audit status's lost 0 and 1; the
    /// rate limit 0 and 5). Oracle: `kernel/audit.c` `audit_serial` and
    /// `audit_log_lost`; kernel/printk's rate limit.
    #[test]
    fn a_record_lost_or_that_could_be_lost_unseen_fails_the_claim_saying_how() {
        let mut entries = quiet();
        entries.remove(1);
        assert_eq!(
            failed(judged_alone(&entries)),
            "the kernel's audit records 2 of this boot are in no entry of the journal: lost \
             before journald stored them, or removed from the journal since"
        );
        let mut entries = quiet();
        entries.remove(0);
        entries.remove(0);
        assert!(failed(judged_alone(&entries)).starts_with("the kernel's audit records 1 to 2 "));
        let lost = Reading {
            status: Ok(status(1)),
            ..reading(&quiet())
        };
        assert_eq!(
            failed(judged(&lost, &BTreeSet::new(), &mut BTreeSet::new())),
            "the kernel lost 1 audit record(s) in this boot, as its audit status counts them \
             (backlog limit 64, rate limit 0)"
        );
        let unread = Reading {
            status: Err("the kernel's audit status could not be read".to_owned()),
            ..reading(&quiet())
        };
        assert_eq!(
            failed(judged(&unread, &BTreeSet::new(), &mut BTreeSet::new())),
            "the kernel's audit status could not be read"
        );
        let limited = Reading {
            rate_limit: Ok("5".to_owned()),
            ..reading(&quiet())
        };
        assert!(failed(judged(&limited, &BTreeSet::new(), &mut BTreeSet::new())).starts_with(
            "the printk rate limit is on (interval 5 s): kauditd's printing of a record drops it"
        ));
        let unknown = Reading {
            rate_limit: Err("/proc/sys/kernel/printk_ratelimit could not be read".to_owned()),
            ..reading(&quiet())
        };
        assert!(
            failed(judged(&unknown, &BTreeSet::new(), &mut BTreeSet::new()))
                .ends_with("could not be read")
        );
        // AppArmor told to record no refusal, or its mode unknown.
        for mode in ["quiet", "quiet_denied"] {
            let quieted = Reading {
                audit_mode: Ok(mode.to_owned()),
                ..reading(&quiet())
            };
            assert_eq!(
                failed(judged(&quieted, &BTreeSet::new(), &mut BTreeSet::new())),
                format!(
                    "AppArmor's audit mode is {mode}: it records no refusal, so none could be read"
                )
            );
        }
        let unknown = Reading {
            audit_mode: Err("/sys/module/apparmor/parameters/audit could not be read".to_owned()),
            ..reading(&quiet())
        };
        assert!(
            failed(judged(&unknown, &BTreeSet::new(), &mut BTreeSet::new()))
                .ends_with("could not be read")
        );
        // The kernel's notice of loss, and journald's of lines it missed.
        let mut entries = quiet();
        entries.push(kernel(
            "audit: audit_lost=1 audit_rate_limit=0 audit_backlog_limit=64",
        ));
        entries.push(entry("driver", Some("3"), "Missed 12 kernel messages"));
        entries.push(entry("driver", Some("3"), "Journal started"));
        assert_eq!(
            failed(judged_alone(&entries)),
            "the kernel said: audit: audit_lost=1 audit_rate_limit=0 audit_backlog_limit=64\n\
             journald said: Missed 12 kernel messages"
        );
    }

    /// Verifies: M4.97 (fail closed). Technique: partition over what cannot
    /// be read. Oracle: a reading that says nothing proves nothing.
    #[test]
    fn a_journal_unread_or_a_record_unreadable_fails_the_claim() {
        let unread = Reading {
            journal: Err("journalctl exited with 1".to_owned()),
            ..reading(&[])
        };
        assert_eq!(
            failed(judged(&unread, &BTreeSet::new(), &mut BTreeSet::new())),
            "journalctl exited with 1"
        );
        let unread = failed(judged_alone(&["not json".to_owned()]));
        assert!(
            unread.contains("no JSON, its line 1, column ") && !unread.contains("not json"),
            "{unread}"
        );
        let mut entries = quiet();
        entries.push(kernel("audit: type=1400 audit(1.000:4"));
        assert!(
            failed(judged_alone(&entries))
                .starts_with("a record of the kernel's is unreadable: its head is not")
        );
        let mut entries = quiet();
        entries.push(kernel(
            "audit: type=1400 audit(1798123974.596:4): operation=\\\"open\\\"",
        ));
        assert!(
            failed(judged_alone(&entries)).starts_with(
                "a record of the kernel's is unreadable: a record of type 1400 without"
            )
        );
        let mut entries = quiet();
        entries.push(
            "{\"_TRANSPORT\":\"audit\",\"_AUDIT_TYPE\":\"1400\",\"_AUDIT_ID\":\"x\",\
             \"MESSAGE\":\"AVC\"}"
                .to_owned(),
        );
        assert!(failed(judged_alone(&entries)).contains("unreadable"));
        // A line of the kernel's that says a refusal and is no record.
        let mut entries = quiet();
        entries.push(kernel("apparmor: apparmor=\\\"DENIED\\\" cut"));
        assert_eq!(
            failed(judged_alone(&entries)),
            "a record of the kernel's is unreadable: a line of the kernel's says a refusal and is \
             no record: apparmor: apparmor=\"DENIED\" cut"
        );
    }

    /// Verifies: M4.97 (a breaker's declared refusal is excused only while
    /// it was broken). Technique: state transition (declared and seen ->
    /// excused; another refusal -> counted). Oracle: roadmap M4.97.
    #[test]
    fn a_refusal_a_breaker_declared_is_excused_and_no_other() {
        let mut entries = quiet();
        entries.push(kernel(DENIED));
        let excused: BTreeSet<Refusal> = [refusal_of(DENIED)].into();
        let Answer::Measured(said) = judged(&reading(&entries), &excused, &mut BTreeSet::new())
        else {
            panic!("an excused refusal failed the claim");
        };
        assert!(
            said.starts_with(
                "no refusal among the kernel's 4 audit record(s) of this boot, serials 1 to 4, 1 \
                 provoked by breakers as they declared;"
            ),
            "{said}"
        );
        entries.push(kernel(&DENIED.replace(":4)", ":5)")));
        assert!(
            failed(judged(&reading(&entries), &excused, &mut BTreeSet::new()))
                .starts_with("AppArmor refused 1 ")
        );
    }

    /// A `journalctl` at a path of its own that prints `printed`: what the
    /// breaking run reads its refusals from.
    pub(crate) fn journalctl(printed: &[String]) -> (tempfile::TempDir, String) {
        let (directory, program) =
            crate::journal::tests::counting("journalctl", "cat \"$(dirname \"$0\")/printed\"");
        std::fs::write(directory.path().join("printed"), printed.join("\n") + "\n")
            .expect("written");
        (directory, program)
    }

    /// Verifies: M4.97 (a breaker's window, and a breaker that did not
    /// break). Technique: state transition over a breaking run (declared
    /// seen after the window opened -> excused; declared seen only before
    /// it -> wrong; declared never seen -> wrong). Oracle: roadmap M4.97.
    #[test]
    fn a_declared_refusal_is_excused_only_where_it_came_after_the_break_began() {
        let provoked = Provoked::of("/usr/sbin/unbound", "open", "/etc/shadow");
        let mut entries = quiet();
        entries.push(kernel(DENIED));
        let (_directory, read) = journalctl(&entries);
        // Opened after serial 3: the refusal, serial 4, came in it.
        assert_eq!(excuse(&read, 3, &provoked), Ok(()));
        assert!(super::excused().contains(&refusal_of(DENIED)));
        // Opened after serial 4: it came before, and is no break of this one.
        let before = excuse(&read, 4, &provoked).expect_err("it came before");
        assert_eq!(
            before,
            Unexcused::Never(
                "AppArmor never refused what the breaker declares: /usr/sbin/unbound refusing \
                 open /etc/shadow: it did not break as it says"
                    .to_owned()
            )
        );
        // Another profile's refusal is not the one declared.
        let other = Provoked::of("/usr/sbin/other", "open", "/etc/shadow");
        assert!(excuse(&read, 3, &other).is_err());
        assert_eq!(highest_serial(&read), Ok(4));
        assert_eq!(highest_of(&seen("", OWN).expect("read")), 0);
        assert!(highest_serial("/nonexistent/journalctl").is_err());
        // A journal that cannot be read is no verdict on the breaker.
        let unread = excuse("/nonexistent/journalctl", 3, &provoked).expect_err("unread");
        assert!(
            matches!(&unread, Unexcused::Unread(why) if why.starts_with(
                "the refusals of its window could not be read: "
            )),
            "{unread:?}"
        );
        assert!(
            unread
                .said()
                .starts_with(atomos_test_world::refusal::REFUSALS_UNREAD)
        );
    }

    /// Verifies: M4.97 (every line stored before it is read; fail closed).
    /// Technique: partition (journald stores, or refuses to). Oracle: a
    /// journal read whose `--sync` failed may miss the newest records.
    #[test]
    fn a_journal_journald_did_not_store_first_is_not_read() {
        let (directory, read) = crate::journal::tests::counting(
            "journalctl",
            "[ \"$1\" = --sync ] && { echo not root >&2; exit 1; }; cat \"$(dirname \"$0\")/printed\"",
        );
        std::fs::write(directory.path().join("printed"), "").expect("written");
        let why = super::journal(&read).expect_err("not stored");
        assert!(
            why.ends_with(
                " --sync exited with exit status: 1, so a line journald has not written yet \
                 would not be read: not root"
            ),
            "{why}"
        );
    }

    /// Verifies: M4.97 (what the claim reads of a machine). Technique:
    /// partition over the files read (there, and not). Oracle: the kernel
    /// says each in a word of its own file.
    #[test]
    fn a_machine_is_read_at_its_places() {
        let (directory, read) = journalctl(&quiet());
        let rate_limit = directory.path().join("printk_ratelimit");
        std::fs::write(&rate_limit, "0\n").expect("written");
        let rate_limit = rate_limit.to_str().expect("a path");
        let places = Places {
            status: |_| Err(atomos_syscall_process::Errno::PERM),
            journalctl: &read,
            rate_limit,
            audit_mode: "/nonexistent/audit",
        };
        let reading = Reading::of(&places);
        assert_eq!(reading.journal, Ok(quiet().join("\n") + "\n"));
        assert_eq!(reading.rate_limit, Ok("0".to_owned()));
        let why = reading.audit_mode.expect_err("no such file");
        assert!(
            why.starts_with("/nonexistent/audit could not be read: "),
            "{why}"
        );
        assert_eq!(reading.own, std::process::id().to_string());
        let why = reading.status.expect_err("refused");
        assert!(
            why.starts_with("the kernel's audit status could not be read (AUDIT_GET): "),
            "{why}"
        );
    }

    /// The refusal `line`, JSON-escaped as [`DENIED`] is, says.
    fn refusal_of(line: &str) -> Refusal {
        Record::printed(&line.replace("\\\"", "\""))
            .expect("a record")
            .expect("readable")
            .refusal()
            .expect("readable")
            .expect("a refusal")
    }

    /// Whether the refusal made at `seconds` with `serial` is excused.
    pub(crate) fn excused_at(seconds: u64, serial: u64) -> bool {
        super::excused()
            .iter()
            .any(|refusal| refusal.stamp.seconds == seconds && refusal.stamp.serial == serial)
    }

    /// Verifies: docs/boot/testd.md (`nothing-denied` takes no field).
    /// Technique: partition (no field, one). Oracle: a kind asked with
    /// fields it does not take is not this kind's question.
    #[test]
    fn it_answers_its_kind_with_no_fields_alone() {
        assert_eq!(about(&["x"]), None);
        assert!(about(&[]).is_some());
    }
}
