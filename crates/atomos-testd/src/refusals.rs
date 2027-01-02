// SPDX-License-Identifier: Apache-2.0

//! `nothing-refused` (docs/boot/testd.md; D-20261227-1526-6, roadmap
//! M4.97, M4.283): no enforcer refused anything in this boot -- `AppArmor`,
//! a unit's system-call filter, a Landlock domain, the service manager
//! starting a unit's program, a mediator of atomos's -- and none of the
//! kernel's records of it was lost unseen: asked by
//! `hardening:nothing_refused` on every image, once more at the end of every
//! run.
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
//! **The service manager's and the mediators' own entries.** systemd says a
//! program of a unit it could not start by the catalogue's message
//! [`SPAWN_FAILED`] with the error the start met (`ERRNO`); a start refused
//! -- `EPERM` or `EACCES`, the kernel's two answers of a refusal -- is a
//! refusal of the unit's walls. A mediator says each decision by its access
//! record (`atomos_access::record`, decision 0297 point 6): one whose
//! verdict refuses is a refusal, counted where a system unit wrote it, as
//! journald's own fields say.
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
//! (`sysctl.kernel.printk_ratelimit=0`); `AppArmor` told to record no
//! refusal (its audit mode `quiet` or `quiet_denied`); the kernel told to
//! record no refusing answer of a filter's (`actions_logged`); and systemd
//! laying its filters without the flag that has the kernel record them,
//! which a test image's command line hands it (`SYSTEMD_LOG_SECCOMP=1`). A
//! refusal a profile itself quiets -- a `deny` rule's -- is a decision of
//! the profile's, and recorded only where `AppArmor`'s audit mode is
//! `noquiet` or `all`.
//!
//! **Named by its unit.** A refusal whose record names no unit is placed in
//! the unit its process is in while it lives, by the one reader of a
//! process's control group (`atomos_peer::unit`, decision 0216); once it
//! has ended, in the one unit journald's own fields (`_PID`, `_COMM`,
//! `_EXE`, `_SYSTEMD_UNIT`, never a field a program writes) place the
//! entries of its process number running its program in, where they place
//! them in one. A record names a process by its number alone, not its
//! control group.
//!
//! **A breaker's own refusal.** A breaker that breaks a claim by making a
//! wall refuse declares the refusal it provokes; the breaking run excuses
//! exactly that refusal where it came while the breaker was broken
//! ([`excuse`]) -- and holds the breaker wrong where it never came. Every
//! other refusal fails this claim.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use atomos_access::record::Mediator;
use atomos_access::verdict::Grade;
use atomos_netlink::audit;
use atomos_syscall_process::Errno;
use atomos_test_world::refusal::{self, Enforcer, Provoked, Record, Refusal, Seen as Said};

use crate::answer::Answer;
use crate::claim::Claim;

/// The kind it answers.
pub(crate) const KIND: &str = "nothing-refused";

/// Where the kernel keeps the printk rate limit's interval: 0 where it
/// limits nothing.
const RATE_LIMIT: &str = "/proc/sys/kernel/printk_ratelimit";

/// Where `AppArmor` keeps its audit mode: what it records of its decisions
/// (`security/apparmor/lsm.c`, `audit_mode_names`).
const AUDIT_MODE: &str = "/sys/module/apparmor/parameters/audit";

/// The audit modes in which `AppArmor` records no refusal at all.
const QUIETING: [&str; 2] = ["quiet", "quiet_denied"];

/// Where the kernel keeps the answers of a filter's it records
/// (`kernel/seccomp.c`, `seccomp_actions_logged`).
const ACTIONS_LOGGED: &str = "/proc/sys/kernel/seccomp/actions_logged";

/// Where the service manager's environment is: whether it lays its filters
/// with the flag to record them.
const MANAGER_S_ENVIRONMENT: &str = "/proc/1/environ";

/// The variable that has systemd lay every filter with the kernel's flag
/// to record what it refuses (systemd 257, `seccomp_init_for_arch`).
pub(crate) const LOG_SECCOMP: &str = "SYSTEMD_LOG_SECCOMP=1";

/// Where the persons' service managers run: each in the `init.scope` of
/// its `user@<uid>.service` under its person's slice, alone there
/// (systemd 257, `user@.service`). A person's manager reads its
/// environment from the system manager's default one, never from PID 1's
/// own, so a test image's command line hands it [`LOG_SECCOMP`] apart
/// (`systemd.setenv=`), and the filters it lays on a person's units are
/// recorded too.
const PERSONS: &str = "/sys/fs/cgroup/user.slice";

/// Where the kernel shows each process.
const PROCESSES: &str = "/proc";

/// The first Landlock ABI whose kernel records a domain's refusals
/// (`AUDIT_LANDLOCK_ACCESS`, Linux 6.15).
const LANDLOCK_RECORDED: u32 = 7;

/// The mediators whose access records count (decision 0297 point 6), each
/// by its system unit and its user, as the one reader of the record
/// (`atomos_access::record::read`) holds a writer to them. None of
/// atomos's runs yet -- the first that lands names itself here -- so any
/// unit that writes the access record's message is named as forged.
const MEDIATORS: &[Mediator<'static>] = &[];

/// The catalogue's message systemd says a unit's program it could not
/// start by, `SD_MESSAGE_SPAWN_FAILED` (`src/systemd/sd-messages.h`; its
/// `EXECUTABLE` and `ERRNO`, `catalog/systemd.catalog.in`).
pub(crate) const SPAWN_FAILED: &str = "641257651c1b4ec9a8624d7a40a9e1e7";

/// The programs that write [`SPAWN_FAILED`], as journald's own `_EXE`
/// names them: the executor a unit's process is before its program
/// (measured on a test image, 2026-12-29), and the service manager itself.
/// Another writer's entry of the message is forged.
const STARTERS: [&str; 2] = [
    "/usr/lib/systemd/systemd-executor",
    "/usr/lib/systemd/systemd",
];

/// The errors of a start that its walls refused: `EPERM` and `EACCES`,
/// by their numbers and names.
const REFUSING_ERRORS: [(&str, &str); 2] = [("1", "EPERM"), ("13", "EACCES")];

/// How long the kernel is given to answer its audit status: it answers
/// from a thread of its own, at once.
const STATUS_PATIENCE: Duration = Duration::from_secs(10);

/// The fields an entry is read by.
const FIELDS: &str = "--output-fields=MESSAGE,_TRANSPORT,SYSLOG_FACILITY,SYSLOG_IDENTIFIER,\
                      _PID,_COMM,_EXE,_AUDIT_TYPE,_AUDIT_ID,_SOURCE_REALTIME_TIMESTAMP,MESSAGE_ID,ERRNO,\
                      EXECUTABLE,INVOCATION_ID,UNIT,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,_UID,\
                      ATOMOS_ACCESS_SUBJECT,ATOMOS_ACCESS_OBJECT,ATOMOS_ACCESS_VERB,\
                      ATOMOS_ACCESS_VERDICT,ATOMOS_ACCESS_SOURCE,ATOMOS_ACCESS_PRESENT";

/// The refusals the breakers of this run declared and provoked: excused, as
/// no other refusal is.
static EXCUSED: Mutex<BTreeSet<Refusal>> = Mutex::new(BTreeSet::new());

/// Every record of the kernel's, and every refusal of a program's own
/// entry, this daemon has read in this boot: judged with what the journal
/// holds when the claim is asked again, so that journald deleting its
/// oldest archive -- its pool full, a rotation asked (the disk filled by
/// `exhaustion:disk_fill`'s breaker) -- takes nothing from what the claim
/// has read, a refusal least of all.
static READ: Mutex<Kept> = Mutex::new(Kept::new());

/// What the claim has read in this boot.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    /// The kernel's records.
    records: BTreeSet<Record>,
    /// The refusals the service manager's and the mediators' entries said.
    entries: BTreeSet<Refusal>,
    /// The units journald placed each process in ([`Seen::units`]).
    units: Units,
    /// The refusals counted in the breaking round, each by the claim whose
    /// breaker held its unit broken ([`crate::windows`]).
    counted: BTreeSet<(String, Refusal)>,
    /// The kernel's records of them said on the transcript already.
    told: BTreeSet<refusal::Stamp>,
}

impl Kept {
    /// Nothing read.
    pub(crate) const fn new() -> Self {
        Self {
            records: BTreeSet::new(),
            entries: BTreeSet::new(),
            units: BTreeMap::new(),
            counted: BTreeSet::new(),
            told: BTreeSet::new(),
        }
    }
}

/// The units journald placed the entries of a process in, by its number
/// and by what it ran -- its command and its executable, each a key.
type Units = BTreeMap<(u32, String), BTreeSet<String>>;

/// The one unit `units` places the process of `refusal` in, running the
/// program the refusal names: none where it ran in none or in more than
/// one -- a number given again to another process.
fn journalled(units: &Units, refusal: &Refusal) -> Option<String> {
    let placed = units.get(&(refusal.pid?, refusal.program.clone()))?;
    let mut each = placed.iter();
    match (each.next(), each.next()) {
        (Some(unit), None) => Some(unit.clone()),
        _ => None,
    }
}

/// `nothing-refused` asked with `fields`: none where there are any. The
/// kernel's records it counted in the breaking round and has not said yet
/// are said by `tell`, where it is given -- the daemon's transcript --, so
/// that a serial line judged beside the journal passes over exactly those
/// ([`untold`]).
pub(crate) fn about(fields: &[&str], tell: Option<&dyn Fn(&str)>) -> Option<Answer> {
    fields.is_empty().then(|| {
        let mut read = READ.lock().unwrap_or_else(PoisonError::into_inner);
        let answer = judged(&Reading::of(&MACHINE), &excused(), &mut read);
        if let Some(tell) = tell {
            for line in untold(&mut read) {
                tell(&line);
            }
        }
        answer
    })
}

/// The lines of the kernel's records `read` counted in the breaking round
/// and said nowhere yet, one for each claim, filter's answer and call
/// ([`refusal::Excused`]), each record taken as said.
pub(crate) fn untold(read: &mut Kept) -> Vec<String> {
    let mut lines: BTreeMap<(String, String, String), Vec<refusal::Stamp>> = BTreeMap::new();
    for (claim, refusal) in &read.counted {
        let Said::Audit(stamp) = refusal.seen else {
            continue;
        };
        if read.told.insert(stamp) {
            lines
                .entry((claim.clone(), refusal.wall.clone(), refusal.object.clone()))
                .or_default()
                .push(stamp);
        }
    }
    lines
        .into_iter()
        .filter_map(|((id, wall, object), stamps)| {
            Some(
                refusal::Excused {
                    id,
                    provoked: Provoked::of("seccomp", &wall, &object)?,
                    stamps,
                }
                .to_string(),
            )
        })
        .collect()
}

/// The refusals excused so far.
pub(crate) fn excused() -> BTreeSet<Refusal> {
    EXCUSED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Where the claim reads a machine: the program its journal is read by,
/// the files the kernel says the printk rate limit, `AppArmor`'s audit mode
/// and the filter's answers it records in, the service manager's
/// environment, how its audit status is asked, and how a process is placed
/// in its unit.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Places<'a> {
    /// [`crate::audit_status::audit_status`].
    pub(crate) status: fn(Duration) -> Result<audit::Status, std::io::Error>,
    /// `journalctl`.
    pub(crate) journalctl: &'a str,
    /// [`RATE_LIMIT`].
    pub(crate) rate_limit: &'a str,
    /// [`AUDIT_MODE`].
    pub(crate) audit_mode: &'a str,
    /// [`ACTIONS_LOGGED`].
    pub(crate) actions_logged: &'a str,
    /// [`MANAGER_S_ENVIRONMENT`].
    pub(crate) manager: &'a str,
    /// [`PERSONS`].
    pub(crate) persons: &'a str,
    /// [`PROCESSES`].
    pub(crate) processes: &'a str,
    /// How the kernel's Landlock ABI is asked.
    pub(crate) landlock: fn() -> Result<u32, Errno>,
    /// [`MEDIATORS`].
    pub(crate) mediators: &'static [Mediator<'static>],
    /// [`placed`].
    pub(crate) placed: fn(&Refusal) -> Option<String>,
}

/// The machine this runs on.
const MACHINE: Places<'static> = Places {
    status: crate::audit_status::audit_status,
    journalctl: crate::journal::JOURNALCTL,
    rate_limit: RATE_LIMIT,
    audit_mode: AUDIT_MODE,
    actions_logged: ACTIONS_LOGGED,
    manager: MANAGER_S_ENVIRONMENT,
    persons: PERSONS,
    processes: PROCESSES,
    landlock: atomos_syscall::landlock::landlock_abi_version,
    mediators: MEDIATORS,
    placed,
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
    /// The filter's answers the kernel records, or why they could not be
    /// read.
    pub(crate) actions_logged: Result<String, String>,
    /// Whether the service manager lays its filters to be recorded, or why
    /// its environment could not be read.
    pub(crate) logs_seccomp: Result<bool, String>,
    /// The persons' service managers running, or why they could not be
    /// found.
    pub(crate) managers: Result<Vec<Manager>, String>,
    /// The kernel's Landlock ABI, or why it has none.
    pub(crate) landlock: Result<u32, Errno>,
    /// The mediators whose access records count.
    pub(crate) mediators: &'static [Mediator<'static>],
    /// The daemon's own process, whose lines say what it read.
    pub(crate) own: String,
    /// How a refusal's process is placed in its unit.
    pub(crate) placed: fn(&Refusal) -> Option<String>,
    /// The windows of the units breakers held broken in this boot
    /// ([`crate::windows`]).
    pub(crate) windows: Vec<std::sync::Arc<crate::windows::Window>>,
}

impl Reading {
    /// Read of the machine at `places`: its audit status first, so that a
    /// record still waiting for `kauditd` as the status was read is printed,
    /// and stored, by the time the journal is read.
    pub(crate) fn of(places: &Places<'_>) -> Self {
        let status = (places.status)(STATUS_PATIENCE).map_err(|error| {
            format!(
                "the kernel's audit status could not be read (AUDIT_GET): {}",
                atomos_error::said(&error)
            )
        });
        Self {
            journal: journal(places.journalctl),
            status,
            rate_limit: kernel_s_word(places.rate_limit),
            audit_mode: kernel_s_word(places.audit_mode),
            actions_logged: kernel_s_word(places.actions_logged),
            logs_seccomp: std::fs::read(places.manager)
                .map(|environment| logs_seccomp(&environment))
                .map_err(|error| unread(Path::new(places.manager), &error)),
            managers: managers(Path::new(places.persons), Path::new(places.processes)),
            landlock: (places.landlock)(),
            mediators: places.mediators,
            own: std::process::id().to_string(),
            placed: places.placed,
            windows: crate::windows::kept(),
        }
    }
}

/// A person's service manager, as the claim found it running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Manager {
    /// Its unit, `user@<uid>.service`.
    pub(crate) unit: String,
    /// Its process.
    pub(crate) pid: u32,
    /// Whether it lays its filters to be recorded, or why its environment
    /// could not be read.
    pub(crate) logs_seccomp: Result<bool, String>,
}

/// Whether `environment`, a process's as the kernel shows it, holds
/// [`LOG_SECCOMP`].
fn logs_seccomp(environment: &[u8]) -> bool {
    environment
        .split(|&byte| byte == 0)
        .any(|variable| variable == LOG_SECCOMP.as_bytes())
}

/// Why `path` could not be read.
fn unread(path: &Path, error: &std::io::Error) -> String {
    format!(
        "{} could not be read: {}",
        path.display(),
        atomos_error::said(error)
    )
}

/// The persons' service managers under `persons` ([`PERSONS`]), each with
/// whether its environment, under `processes`, holds [`LOG_SECCOMP`]: a
/// slice, a unit or a process that ended while it was read left out. Or
/// why a directory or a file that is there could not be read.
fn managers(persons: &Path, processes: &Path) -> Result<Vec<Manager>, String> {
    let mut managers = Vec::new();
    for slice in named_within(persons, |name| {
        name.strip_prefix("user-")
            .and_then(|uid| uid.strip_suffix(".slice"))
            .is_some()
    })? {
        for (unit, at) in named_within(&slice, |name| {
            name.strip_prefix("user@")
                .and_then(|uid| uid.strip_suffix(".service"))
                .is_some()
        })?
        .into_iter()
        .filter_map(|at| Some((at.file_name()?.to_str()?.to_owned(), at)))
        {
            let Some(listed) = there(&at.join("init.scope/cgroup.procs"))? else {
                continue;
            };
            for pid in String::from_utf8_lossy(&listed)
                .split_whitespace()
                .filter_map(|pid| pid.parse::<u32>().ok())
            {
                let logs = match there(&processes.join(pid.to_string()).join("environ")) {
                    Ok(None) => continue,
                    Ok(Some(environment)) => Ok(logs_seccomp(&environment)),
                    Err(why) => Err(why),
                };
                managers.push(Manager {
                    unit: unit.clone(),
                    pid,
                    logs_seccomp: logs,
                });
            }
        }
    }
    Ok(managers)
}

/// The entries of the directory `at` whose names `wanted` takes, in order:
/// none where it is not there.
fn named_within(at: &Path, wanted: fn(&str) -> bool) -> Result<Vec<std::path::PathBuf>, String> {
    let entries = match std::fs::read_dir(at) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(unread(at, &error)),
    };
    let mut named = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| unread(at, &error))?;
        if entry.file_name().to_str().is_some_and(wanted) {
            named.push(entry.path());
        }
    }
    named.sort();
    Ok(named)
}

/// The file at `path`: none where it is not there -- its process or its
/// unit ended.
fn there(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(unread(path, &error)),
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
    let unsaid = |unread: crate::answer::Answer| unread.detail().to_owned();
    crate::journal::synced(journalctl, crate::answer::PATIENCE).map_err(unsaid)?;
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
    .map_err(unsaid)
}

/// The unit the process of `refusal` is in, by the one reader of its
/// control group through its pidfd, where it lives still and still runs
/// the program the record names -- its command or its executable: none
/// where it has ended, or its number names another process now.
fn placed(refusal: &Refusal) -> Option<String> {
    let number = refusal.pid?;
    let named = atomos_syscall_process::process::Pid::from_raw(i32::try_from(number).ok()?)?;
    let pidfd =
        atomos_syscall::process::pidfd_open(named, atomos_syscall::process::PidfdFlags::empty())
            .ok()?;
    let placement = atomos_peer::unit::holder(&pidfd, Path::new("/proc")).ok()??;
    let command = std::fs::read_to_string(format!("/proc/{number}/comm")).ok();
    let executable = std::fs::read_link(format!("/proc/{number}/exe")).ok();
    let runs = command.is_some_and(|command| command.trim_end() == refusal.program)
        || executable.is_some_and(|executable| executable == Path::new(&refusal.program));
    (runs && !atomos_syscall::process::pidfd_ended(&pidfd).unwrap_or(true))
        .then_some(placement.unit)
}

/// What the journal holds of the kernel's records and of the refusals
/// programs said.
#[derive(Debug, Default)]
struct Seen {
    /// The kernel's records, each once.
    records: BTreeSet<Record>,
    /// The refusals the service manager's and the mediators' entries said.
    entries: BTreeSet<Refusal>,
    /// The units journald placed the processes of its entries in.
    units: Units,
    /// The time of the latest entry, in microseconds since the boot
    /// began: what a breaker's window opens after, for the refusals of
    /// entries.
    latest: u64,
    /// What says it is a record of the kernel's and does not read as one.
    unreadable: Vec<String>,
    /// The kernel's and journald's notices of what they lost.
    losses: Vec<String>,
    /// Lines that look like a refusal and are not the kernel's.
    forged: Vec<String>,
    /// A system unit's entries of the access record's message that are no
    /// record.
    misread: Vec<String>,
    /// The starts systemd said it could not make, each by its process,
    /// invocation, program and error.
    starts: BTreeSet<[String; 4]>,
}

/// An entry of the journal as JSON, its fields read by name.
struct Entry(atomos_json::Value);

impl Entry {
    /// The field `name`, its values joined.
    fn field(&self, name: &str) -> Option<String> {
        self.0.get(name).map(crate::journal::message)
    }

    /// The fields of `names` the entry has, each value of each apart: a
    /// field written twice is two.
    fn values(&self, names: &[&str]) -> Vec<(String, Vec<u8>)> {
        let mut values = Vec::new();
        for &name in names {
            match self.0.get(name) {
                Some(atomos_json::Value::Array(items))
                    if !items.iter().all(atomos_json::Value::is_number) =>
                {
                    for item in items {
                        values.push((name.to_owned(), crate::journal::message(item).into_bytes()));
                    }
                }
                Some(value) => {
                    values.push((name.to_owned(), crate::journal::message(value).into_bytes()));
                }
                None => {}
            }
        }
        values
    }
}

/// `printed`, a JSON entry a line, read, the lines of the process `own`
/// passed over: or why not, a line that is no JSON.
fn seen(printed: &str, own: &str, mediators: &[Mediator<'_>]) -> Result<Seen, String> {
    let mut seen = Seen::default();
    // A line that is no JSON is said by its number and the reader's place
    // in it, never by what it held, which may be anything a program logged
    // (C-SECRET-1).
    for (index, line) in printed
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
    {
        let entry = Entry(atomos_json::from_str(line).map_err(|refused| {
            format!(
                "journalctl wrote a line that is no JSON, its line {}, column {}: {}",
                index + 1,
                refused.column(),
                refused.fault()
            )
        })?);
        let microseconds = entry
            .field("__MONOTONIC_TIMESTAMP")
            .and_then(|time| time.parse::<u64>().ok())
            .unwrap_or(0);
        seen.latest = seen.latest.max(microseconds);
        place(&entry, &mut seen.units);
        let message = entry.field("MESSAGE").unwrap_or_default();
        let transport = entry.field("_TRANSPORT").unwrap_or_default();
        let facility = entry.field("SYSLOG_FACILITY");
        let identity = entry.field("MESSAGE_ID");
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
                &entry.field("_AUDIT_TYPE").unwrap_or_default(),
                &entry.field("_AUDIT_ID").unwrap_or_default(),
                &entry
                    .field("_SOURCE_REALTIME_TIMESTAMP")
                    .unwrap_or_default(),
                &message,
            )),
            ("driver", _) if refusal::journald_missed_kernel_lines(&message) => {
                seen.losses.push(format!("journald said: {message}"));
                None
            }
            _ if identity.as_deref() == Some(SPAWN_FAILED) => {
                not_started(&mut seen, &entry, &transport, &message, microseconds);
                None
            }
            _ if identity
                .as_deref()
                .is_some_and(atomos_journal::message::access::says_access_decided) =>
            {
                match mediated(&entry, microseconds, mediators) {
                    Ok(refused) => seen.entries.extend(refused),
                    Err(Mediated::Forged(why)) => seen.forged.push(why),
                    Err(Mediated::Unreadable(why)) => seen.misread.push(why),
                }
                None
            }
            _ => {
                let others = entry.field("_PID").is_none_or(|pid| pid != own);
                if others && refusal::looks_like_a_refusal(&message) {
                    let who = entry
                        .field("SYSLOG_IDENTIFIER")
                        .unwrap_or_else(|| "-".to_owned());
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

/// The unit journald placed the process of `entry` in, taken into `units`
/// by its number and each of its command and executable: journald's own
/// fields alone.
fn place(entry: &Entry, units: &mut Units) {
    let (Some(pid), Some(unit)) = (
        entry.field("_PID").and_then(|pid| pid.parse::<u32>().ok()),
        entry.field("_SYSTEMD_UNIT"),
    ) else {
        return;
    };
    for ran in [entry.field("_COMM"), entry.field("_EXE")]
        .into_iter()
        .flatten()
    {
        units.entry((pid, ran)).or_default().insert(unit.clone());
    }
}

/// The fields a start systemd could not make is told apart by: its
/// process, its invocation, its program and its error.
const START: [&str; 4] = ["_PID", "INVOCATION_ID", "EXECUTABLE", "ERRNO"];

/// What `entry`, of [`SPAWN_FAILED`], said through `transport` at
/// `microseconds`, does to `seen`: a refused start once by its process,
/// invocation, program and error -- systemd 257's executor says one start
/// it could not make twice, the executable it could not find, then the step
/// it failed at (measured on a test image, 2026-12-29); the manager's own
/// entries, of process 1, each a start of their own where they name no
/// invocation --, or, written by a program journald names and that is
/// neither of [`STARTERS`], a forged line. An entry whose program journald
/// could not read, its writer ended before journald looked, counts as the
/// refusal it says: the reader fails closed.
fn not_started(seen: &mut Seen, entry: &Entry, transport: &str, message: &str, microseconds: u64) {
    if let Some(writer) = entry
        .field("_EXE")
        .filter(|writer| !STARTERS.contains(&writer.as_str()))
    {
        seen.forged.push(format!(
            "{writer} through {transport}: {}",
            crate::answer::shorten(message)
        ));
        return;
    }
    let mut start = START.map(|name| entry.field(name).unwrap_or_default());
    if start[0] == "1" && start[1].is_empty() {
        start[1] = microseconds.to_string();
    }
    if seen.starts.insert(start) {
        seen.entries.extend(refused_start(entry, microseconds));
    }
}

/// The start systemd could not make that `entry` of [`SPAWN_FAILED`] of
/// `microseconds` says, where its walls refused it: its error `EPERM` or
/// `EACCES`. Named by its unit and its program.
fn refused_start(entry: &Entry, microseconds: u64) -> Option<Refusal> {
    let errno = entry.field("ERRNO")?;
    let (_, name) = REFUSING_ERRORS
        .iter()
        .find(|(number, _)| *number == errno)?;
    let program = entry
        .field("EXECUTABLE")
        .unwrap_or_else(|| refusal::NO_PROGRAM.to_owned());
    // Named by its unit: the program is what was refused.
    Some(Refusal {
        seen: Said::Journal(microseconds),
        enforcer: Enforcer::Systemd,
        wall: (*name).to_owned(),
        object: format!("starting {program}"),
        program: refusal::NO_PROGRAM.to_owned(),
        pid: None,
        unit: entry.field("UNIT").or_else(|| entry.field("_SYSTEMD_UNIT")),
        detail: String::new(),
    })
}

/// Why an entry of the access record's message counts for nothing.
enum Mediated {
    /// No system unit wrote it: a line that only looks like a record.
    Forged(String),
    /// A system unit wrote it, and it is no record.
    Unreadable(String),
}

/// The refusal `entry`, of the access record's message and of
/// `microseconds`, says, where it is a record a system unit wrote whose
/// verdict refuses: by the one reader of the record (`atomos_access::
/// record::read`), which counts it only where one of `mediators` -- by its
/// unit and its user -- wrote it.
fn mediated(
    entry: &Entry,
    microseconds: u64,
    mediators: &[Mediator<'_>],
) -> Result<Option<Refusal>, Mediated> {
    let mut names = vec!["_TRANSPORT", "_SYSTEMD_UNIT", "_SYSTEMD_USER_UNIT", "_UID"];
    names.extend(atomos_access::record::FIELDS);
    let values = entry.values(&names);
    let fields: Vec<(&str, &[u8])> = values
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect();
    let unit = entry.field("_SYSTEMD_UNIT").unwrap_or_default();
    let said = || {
        format!(
            "{} through {}: {}",
            entry
                .field("SYSLOG_IDENTIFIER")
                .unwrap_or_else(|| "-".to_owned()),
            entry.field("_TRANSPORT").unwrap_or_default(),
            crate::answer::shorten(&entry.field("MESSAGE").unwrap_or_default())
        )
    };
    let record = atomos_access::record::read(&fields, mediators).map_err(|why| match why {
        atomos_access::record::Error::Transport
        | atomos_access::record::Error::UserUnit
        | atomos_access::record::Error::Stranger
        | atomos_access::record::Error::Missing("_SYSTEMD_UNIT" | "_TRANSPORT" | "_UID") => {
            Mediated::Forged(said())
        }
        other => Mediated::Unreadable(format!(
            "an access record is unreadable: {other}: {}",
            said()
        )),
    })?;
    Ok((record.verdict == Grade::Refuse).then(|| Refusal {
        seen: Said::Journal(microseconds),
        enforcer: Enforcer::Mediator,
        wall: unit.clone(),
        object: format!("{} {}", record.verb, record.object),
        program: record.subject,
        pid: None,
        unit: Some(unit),
        detail: format!(" ({})", record.source.word()),
    }))
}

/// The refusals the programs bear by design, as their walls declare them
/// beside their units' (`atomos_program_manifest::Borne`): the one
/// declaration the serial line's judge reads too.
pub(crate) fn borne() -> Vec<refusal::Borne> {
    atomos_program_manifest::borne()
        .filter_map(|borne| {
            refusal::Borne::of(borne.program, borne.enforcer, borne.wall, borne.call)
        })
        .collect()
}

/// The answer, by what was read and what breakers excused -- and what
/// the programs bear by design ([`borne`]): the records
/// and refusals read now, and those of `read`, everything read before in
/// this boot, which takes the new ones in.
pub(crate) fn judged(reading: &Reading, excused: &BTreeSet<Refusal>, read: &mut Kept) -> Answer {
    let mut seen = match reading
        .journal
        .as_deref()
        .map_err(Clone::clone)
        .and_then(|printed| seen(printed, &reading.own, reading.mediators))
    {
        Ok(seen) => seen,
        Err(why) => return Answer::Failed(why),
    };
    read.records.extend(seen.records.iter().cloned());
    for (process, units) in &seen.units {
        read.units
            .entry(process.clone())
            .or_default()
            .extend(units.iter().cloned());
    }
    read.entries.extend(seen.entries.iter().cloned());
    seen.records.clone_from(&read.records);
    seen.entries.clone_from(&read.entries);
    let (mut found, unreadable) =
        refusal::refusals(&seen.records, &atomos_syscall::seccomp::name_of);
    found.extend(seen.entries.iter().cloned());
    let mut failures: Vec<String> = unreadable
        .iter()
        .map(|why| format!("a record of the kernel's is unreadable: {why}"))
        .collect();
    let Sorted {
        forgiven,
        borne: borne_by_design,
        refusals,
        counted,
    } = sorted(&found, excused, &reading.windows, read);
    if !refusals.is_empty() {
        failures.insert(
            0,
            format!(
                "refused {} time(s) in this boot:{}",
                refusals.len(),
                refusal::grouped(refusals, |refusal| (reading.placed)(refusal)
                    .or_else(|| journalled(&read.units, refusal)))
            ),
        );
    }
    failures.extend(
        seen.unreadable
            .iter()
            .map(|why| format!("a record of the kernel's is unreadable: {why}")),
    );
    failures.extend(seen.misread.iter().cloned());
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
            "\nnot the kernel's or a mediator's, and counted for nothing:\n{}",
            seen.forged.join("\n")
        )
    };
    if failures.is_empty() {
        let highest = serials.last().copied().unwrap_or(0);
        let by_design: Vec<refusal::ByDesign> = seen
            .records
            .iter()
            .filter(|record| record.kind == refusal::AUDIT_SECCOMP)
            .filter_map(|record| refusal::Filtered::read(&record.body).ok())
            .filter_map(|filtered| filtered.by_design())
            .collect();
        Answer::Measured(format!(
            "no refusal among the kernel's {} audit record(s) of this boot, serials 1 to \
             {highest}, and the journal's entries{}{}; {kept}{forged}{counted}",
            seen.records.len(),
            refusal::ByDesign::ALL
                .iter()
                .filter_map(|kind| {
                    let count = by_design.iter().filter(|each| *each == kind).count();
                    (count > 0).then(|| format!(", {count} of them {}", kind.said()))
                })
                .collect::<String>(),
            passed_over(forgiven, borne_by_design),
        ))
    } else {
        Answer::Failed(failures.join("\n") + &forged + &counted)
    }
}

/// The refusals found, sorted by what passes each over: the breakers'
/// provoked as they declared (`excused`), those the programs bear by design
/// ([`borne`]), and a unit's own while its breaker held it broken
/// ([`crate::windows::Window::owns`]), kept in `read` and said; what is
/// left fails the claim.
struct Sorted<'a> {
    forgiven: usize,
    borne: usize,
    refusals: Vec<&'a Refusal>,
    counted: String,
}

fn sorted<'a>(
    found: impl IntoIterator<Item = &'a Refusal>,
    excused: &BTreeSet<Refusal>,
    windows: &[std::sync::Arc<crate::windows::Window>],
    read: &mut Kept,
) -> Sorted<'a> {
    let bearing = borne();
    let mut sorted = Sorted {
        forgiven: 0,
        borne: 0,
        refusals: Vec::new(),
        counted: String::new(),
    };
    let mut counted: Vec<String> = Vec::new();
    for refusal in found {
        if excused.contains(refusal) {
            sorted.forgiven += 1;
        } else if bearing.iter().any(|borne| borne.bears(refusal)) {
            sorted.borne += 1;
        } else if let Some(window) = windows.iter().find(|window| window.owns(refusal)) {
            counted.push(window.said(refusal));
            read.counted.insert((window.claim.clone(), refusal.clone()));
        } else {
            sorted.refusals.push(refusal);
        }
    }
    if !counted.is_empty() {
        sorted.counted = format!(
            "\ncounted in the breaking round, each a unit's own while its breaker held it \
             broken:\n{}",
            counted.join("\n")
        );
    }
    sorted
}

/// What the claim passed over, said after what it read: the refusals
/// breakers provoked as they declared, `forgiven`, and those the programs
/// bear by design, `borne` ([`borne`]) -- nothing of either where none.
fn passed_over(forgiven: usize, borne: usize) -> String {
    [
        (forgiven, "provoked by breakers as they declared"),
        (borne, "borne by their programs as their walls declare"),
    ]
    .iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, what)| format!(", {count} {what}"))
    .collect::<Vec<_>>()
    .concat()
}

/// Each way a record of this boot could have been lost unseen, pushed to
/// `failures` -- none read at all, a serial of `serials` missing, a notice
/// of loss `seen`, the audit status's count, the printk rate limit on,
/// `AppArmor` told to record no refusal, a refusing answer of a filter's the
/// kernel does not record, systemd's filters laid unrecorded -- and, where
/// none could, the audit status, `AppArmor`'s audit mode and the filters'
/// recorded answers said.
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
    match reading.actions_logged.as_deref() {
        Ok(logged) => {
            let recorded: Vec<&str> = logged.split_whitespace().collect();
            let unrecorded: Vec<&str> = refusal::Answer::ALL
                .into_iter()
                .map(|(answer, _)| answer)
                .filter(|answer| answer.refuses() && !recorded.contains(&answer.word()))
                .map(refusal::Answer::word)
                .collect();
            if unrecorded.is_empty() {
                kept = format!("{kept}; the filters' answers recorded: {logged}");
            } else {
                failures.push(format!(
                    "the kernel records no filter's answer {} ({ACTIONS_LOGGED}: {logged}): a \
                     filter's refusal so answered could not be read",
                    unrecorded.join(", ")
                ));
            }
        }
        Err(why) => failures.push(why.clone()),
    }
    match &reading.logs_seccomp {
        Ok(true) => {}
        Ok(false) => failures.push(format!(
            "the service manager lays its units' filters unrecorded: {LOG_SECCOMP} is not in \
             its environment, which a test image's command line hands it, so a filter's error \
             could not be read"
        )),
        Err(why) => failures.push(why.clone()),
    }
    kept + &managers_and_landlock(reading, failures)
}

/// What the persons' service managers and the kernel's Landlock add to
/// [`lost`]: a manager laying its filters unrecorded, or whose environment
/// could not be read, pushed to `failures`; how many run, and whether the
/// kernel records a Landlock domain's refusals, said.
fn managers_and_landlock(reading: &Reading, failures: &mut Vec<String>) -> String {
    let mut kept = String::new();
    match &reading.managers {
        Ok(managers) => {
            for manager in managers {
                match &manager.logs_seccomp {
                    Ok(true) => {}
                    Ok(false) => failures.push(format!(
                        "the service manager of {} (process {}) lays its units' filters \
                         unrecorded: {LOG_SECCOMP} is not in its environment, which a test \
                         image's command line hands it (systemd.setenv=), so a filter's error \
                         of a person's unit could not be read",
                        manager.unit, manager.pid
                    )),
                    Err(why) => failures.push(why.clone()),
                }
            }
            kept = format!(
                "{kept}; the persons' service managers running: {}, each laying its filters \
                 recorded",
                managers.len()
            );
        }
        Err(why) => failures.push(why.clone()),
    }
    match reading.landlock {
        Ok(abi) if abi >= LANDLOCK_RECORDED => {
            kept = format!("{kept}; Landlock's refusals recorded (ABI {abi})");
        }
        Ok(abi) => {
            kept = format!(
                "{kept}; this kernel's Landlock (ABI {abi}) records no refusal -- its records \
                 begin with ABI {LANDLOCK_RECORDED}, Linux 6.15 --, so a Landlock domain's \
                 refusal goes unseen here"
            );
        }
        Err(errno) => {
            kept = format!(
                "{kept}; this kernel runs no Landlock ({}), so no domain refuses",
                atomos_error::said(&std::io::Error::from(errno))
            );
        }
    }
    kept
}

/// Where a breaker's window opens: after the kernel's record of the highest
/// serial and the latest entry of the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Mark {
    /// The highest serial of the kernel's records.
    pub(crate) serial: u64,
    /// The time of the latest entry, in microseconds since the boot began
    /// (`__MONOTONIC_TIMESTAMP`): a breaker that steps the wall clock back
    /// moves no window.
    pub(crate) microseconds: u64,
}

/// Where a breaker's window opens now: the journal of this boot read by
/// the `journalctl` at `journalctl`.
///
/// # Errors
///
/// The journal could not be read.
pub(crate) fn mark(journalctl: &str) -> Result<Mark, String> {
    let printed = journal(journalctl)?;
    Ok(mark_of(&seen(
        &printed,
        &std::process::id().to_string(),
        MEDIATORS,
    )?))
}

/// The mark `seen` sets: nought where it holds nothing.
fn mark_of(seen: &Seen) -> Mark {
    Mark {
        serial: seen
            .records
            .iter()
            .map(|record| record.stamp.serial)
            .max()
            .unwrap_or(0),
        microseconds: seen.latest,
    }
}

/// The refusals `provoked` declares, made while the breaker was broken --
/// after `after`, the mark as it broke, up to now, which is before it
/// mends -- read by the `journalctl` at `journalctl`: excused from now on
/// -- or, where none came, why the breaker is wrong. The kernel queues a
/// refusal's record before the refused call returns and `kauditd` prints
/// it from there at once, and a program says its own before it answers --
/// long before the breaker's claim is answered -- and the journal is read
/// once journald has stored every line it was given ([`journal`]): a
/// refusal the breaker provoked is in it.
///
/// # Errors
///
/// [`Unexcused::Never`]: none came; [`Unexcused::Unread`]: the journal
/// could not be read.
pub(crate) fn excuse(
    journalctl: &str,
    after: Mark,
    provoked: &Provoked,
) -> Result<Vec<Refusal>, Unexcused> {
    let seen = journal(journalctl)
        .and_then(|printed| seen(&printed, &std::process::id().to_string(), MEDIATORS))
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
        .extend(came.iter().cloned());
    Ok(came)
}

/// The line of the claim or breaker `id` that says the kernel's records of
/// `came`, the refusals `provoked` declares, it excused
/// ([`refusal::Excused`]): said on the daemon's transcript, so that a
/// serial line judged beside the journal passes over exactly those records
/// -- their stamps, made while it was asked or broken -- and no other.
/// None where none of them is a record of the kernel's.
pub(crate) fn excused_line(id: &str, provoked: &Provoked, came: &[Refusal]) -> Option<String> {
    let stamps: Vec<refusal::Stamp> = came
        .iter()
        .filter_map(|refusal| match refusal.seen {
            Said::Audit(stamp) => Some(stamp),
            Said::Journal(_) => None,
        })
        .collect();
    (!stamps.is_empty()).then(|| {
        refusal::Excused {
            id: id.to_owned(),
            provoked: provoked.clone(),
            stamps,
        }
        .to_string()
    })
}

/// The kind of a claim whose probe an enforcer refuses on purpose, said
/// before the claim inside it (docs/boot/testd.md).
pub(crate) const PROVOKING: &str = "provoking";

/// The answer of `claim`, of the kind [`PROVOKING`]: its fields the refusal
/// it declares and the claim inside it, which `about` asks -- another
/// `provoking` where its probe provokes more than one refusal, whose
/// records `about` says as this one's are --, the journal read by the
/// `journalctl` at `journalctl`, the records it excused said by `say` --
/// the daemon's transcript ([`crate::transcript::say`]).
pub(crate) fn provoking_claim(
    claim: &Claim,
    journalctl: &str,
    about: impl FnOnce(&Claim) -> Answer,
    say: impl FnOnce(&str),
) -> Answer {
    let [enforcer, wall, object, inner, rest @ ..] = &claim.fields[..] else {
        return Answer::Failed(
            "a provoking claim with no refusal or no claim inside it".to_owned(),
        );
    };
    let Some(provoked) = Provoked::of(enforcer, wall, object) else {
        return Answer::Failed(format!(
            "a provoking claim declares no enforcer's refusal: {enforcer} {wall} {object}"
        ));
    };
    let inside = Claim {
        kind: inner.clone(),
        fields: rest.to_vec(),
        ..claim.clone()
    };
    provoking(journalctl, (&claim.id, &provoked), || about(&inside), say)
}

/// The answer of a claim asked by `ask` whose probe provokes the refusal
/// `provoked` (`provoking`; the coordinator's ruling of 2026-12-29 on
/// denialsall's review): the journal read by the `journalctl` at
/// `journalctl` marked before it is asked, and where the claim holds, the
/// refusals it declares and made since excused -- or, where none came, the
/// claim failed, as its probe was not refused as it says. A claim that does
/// not hold excuses nothing: its refusals stand beside its failure. The
/// kernel's records it excused are said by `say`, the line of the claim
/// `id` ([`refusal::Excused`]) -- the daemon's transcript
/// ([`crate::transcript::say`]) --, so that a serial line judged beside the
/// journal passes over exactly them.
pub(crate) fn provoking(
    journalctl: &str,
    (id, provoked): (&str, &Provoked),
    ask: impl FnOnce() -> Answer,
    say: impl FnOnce(&str),
) -> Answer {
    let after = match mark(journalctl) {
        Ok(after) => after,
        Err(why) => return Answer::Failed(format!("{}{why}", refusal::REFUSALS_UNREAD)),
    };
    let answer = ask();
    if !answer.holds() {
        return answer;
    }
    match excuse(journalctl, after, provoked) {
        Ok(came) => {
            if let Some(line) = excused_line(id, provoked, &came) {
                say(&line);
            }
            answer
        }
        Err(Unexcused::Never(_)) => Answer::Failed(format!(
            "no enforcer refused what the claim declares its probe provokes: {provoked}: its \
             probe was not refused as it says"
        )),
        Err(Unexcused::Unread(why)) => Answer::Failed(why),
    }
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

/// The refusals in `seen` that `provoked` declares, said after `after`.
fn provoked_after(seen: &Seen, after: Mark, provoked: &Provoked) -> Vec<Refusal> {
    let (mut found, _) = refusal::refusals(&seen.records, &atomos_syscall::seccomp::name_of);
    found.extend(seen.entries.iter().cloned());
    found
        .into_iter()
        .filter(|refusal| match refusal.seen {
            Said::Audit(stamp) => stamp.serial > after.serial,
            Said::Journal(microseconds) => microseconds > after.microseconds,
        })
        .filter(|refusal| refusal.is(provoked))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use atomos_access::record::Mediator;
    use atomos_netlink::audit::Status;
    use atomos_test_world::refusal::{Provoked, Record, Refusal, Seen as Said};

    use super::{
        Kept, Mark, Places, Reading, Unexcused, about, excuse, judged, mark, mark_of, seen,
    };
    use crate::answer::Answer;

    /// A refusal of the kernel's, as Debian's 6.12 prints it.
    pub(crate) const DENIED: &str = "audit: type=1400 audit(1798123974.596:4): apparmor=\\\"DENIED\\\" \
                          operation=\\\"open\\\" class=\\\"file\\\" profile=\\\"/usr/sbin/unbound\\\" \
                          name=\\\"/etc/shadow\\\" pid=812 comm=\\\"unbound\\\" \
                          requested_mask=\\\"r\\\" denied_mask=\\\"r\\\" fsuid=104 ouid=0";

    /// A unit's filter's error to `uname`, as Debian's 6.12 prints it
    /// (`audit_log_task`, `audit_seccomp`), the process confined by no
    /// profile.
    pub(crate) const FILTERED: &str = "audit: type=1326 audit(1798123974.700:4): auid=4294967295 \
                          uid=0 gid=0 ses=4294967295 subj=unconfined pid=300 comm=\\\"uname\\\" \
                          exe=\\\"/usr/bin/uname\\\" sig=0 arch=c000003e syscall=63 compat=0 \
                          ip=0x7f0000000000 code=0x50000";

    /// The error systemd's `RestrictNamespaces=` answers `clone3` with by
    /// design, the process under a profile whose label holds a space.
    const FALLING_BACK: &str = "audit: type=1326 audit(1798123974.800:4): auid=4294967295 \
                          uid=0 gid=0 ses=4294967295 subj=/usr/sbin/x (enforce) pid=301 \
                          comm=\\\"x\\\" exe=\\\"/usr/sbin/x\\\" sig=0 arch=c000003e syscall=435 \
                          compat=0 ip=0x7f0000000000 code=0x50000";

    /// The records of a boot that refused nothing: the kernel's first, and
    /// IMA's two.
    const QUIET: [&str; 3] = [
        "audit: type=2000 audit(1798123975.738:1): state=initialized audit_enabled=0 res=1",
        "audit: type=1807 audit(1798123974.596:2): action=measure func=KEXEC_KERNEL_CHECK res=1",
        "audit: type=1807 audit(1798123974.596:3): action=measure func=MODULE_CHECK res=1",
    ];

    /// What the kernel records of a filter's answers unless told otherwise.
    const LOGGED: &str = "kill_process kill_thread trap errno user_notif trace log";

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

    /// systemd's entry that it could not start `executable` of `unit`, the
    /// start meeting the error `errno`, written at `microseconds`.
    pub(crate) fn spawn_failed(
        unit: &str,
        executable: &str,
        errno: &str,
        microseconds: u64,
    ) -> String {
        format!(
            "{{\"__MONOTONIC_TIMESTAMP\":\"{microseconds}\",\"_TRANSPORT\":\"journal\",\
             \"_EXE\":\"/usr/lib/systemd/systemd-executor\",\
             \"MESSAGE_ID\":\"{}\",\"UNIT\":\"{unit}\",\"EXECUTABLE\":\"{executable}\",\
             \"ERRNO\":\"{errno}\",\"MESSAGE\":\"{unit}: Failed at step EXEC spawning \
             {executable}\"}}",
            super::SPAWN_FAILED
        )
    }

    /// An access record of `verdict`, written by `unit` (a person's own
    /// where `person`) as `uid` at `microseconds`.
    fn access(unit: &str, person: bool, verdict: &str, microseconds: u64) -> String {
        let place = if person {
            format!("\"_SYSTEMD_USER_UNIT\":\"{unit}\"")
        } else {
            format!("\"_SYSTEMD_UNIT\":\"{unit}\"")
        };
        format!(
            "{{\"__MONOTONIC_TIMESTAMP\":\"{microseconds}\",\"_TRANSPORT\":\"journal\",{place},\
             \"_UID\":\"0\",\"SYSLOG_IDENTIFIER\":\"atomos-authority\",\"MESSAGE_ID\":\"{}\",\
             \"ATOMOS_ACCESS_SUBJECT\":\"uid 1000\",\
             \"ATOMOS_ACCESS_OBJECT\":\"org.freedesktop.login1.reboot\",\
             \"ATOMOS_ACCESS_VERB\":\"check\",\"ATOMOS_ACCESS_VERDICT\":\"{verdict}\",\
             \"ATOMOS_ACCESS_SOURCE\":\"default\",\"ATOMOS_ACCESS_PRESENT\":\"0\",\
             \"MESSAGE\":\"access: uid 1000 check org.freedesktop.login1.reboot: {verdict}\"}}",
            atomos_journal::message::id(&atomos_journal::message::access::ACCESS_DECISION)
        )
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

    /// A process placed in no unit: it has ended.
    fn unplaced(_: &Refusal) -> Option<String> {
        None
    }

    fn reading(entries: &[String]) -> Reading {
        Reading {
            journal: Ok(entries.join("\n")),
            status: Ok(status(0)),
            rate_limit: Ok("0".to_owned()),
            audit_mode: Ok("normal".to_owned()),
            actions_logged: Ok(LOGGED.to_owned()),
            logs_seccomp: Ok(true),
            managers: Ok(Vec::new()),
            landlock: Ok(7),
            mediators: AUTHORITY,
            own: OWN.to_owned(),
            placed: unplaced,
            windows: Vec::new(),
        }
    }

    /// The mediators of these tests: the authority's unit, as root.
    const AUTHORITY: &[Mediator<'static>] = &[Mediator {
        unit: "atomos-authority.service",
        uid: 0,
    }];

    /// Verifies: row d5f9030a48 (a refusal by a unit's process between its
    /// own break and its mend is counted in the round by name, and said
    /// once for the serial line; none other). Technique: scenario -- QA's
    /// keeper on 530af43f048: the hub met the backup's endpoint while its
    /// breaker held it as root, and its sshd-auth was refused `chroot` --,
    /// beside an administrators' OpenSSH whose filter refuses the call, and
    /// with no window. Oracle: the coordinator's ruling of 2027-01-01.
    #[test]
    fn a_unit_s_own_refusal_in_its_breaker_s_window_is_counted_there_and_said_once() {
        let record = "audit: type=1326 audit(1798763406.765:4): auid=4294967295 uid=0 gid=0 \
                      ses=4294967295 subj=unconfined pid=97711 comm=\\\"sshd-auth\\\" \
                      exe=\\\"/usr/lib/openssh/sshd-auth\\\" sig=0 arch=c000003e syscall=161 \
                      compat=0 ip=0x7f9741bfb557 code=0x50000";
        let mut entries = quiet();
        entries.push(kernel(record));
        let windowed = Reading {
            windows: vec![crate::windows::tests::window(&[]).into()],
            ..reading(&entries)
        };
        let mut read = Kept::new();
        let Answer::Measured(said) = judged(&windowed, &BTreeSet::new(), &mut read) else {
            panic!("a unit's own refusal in its window failed the claim");
        };
        assert!(
            said.contains(
                "counted in the breaking round, each a unit's own while its breaker held it \
                 broken:\nchroot by /usr/lib/openssh/sshd-auth (97711) in \
                 atomos-backup-endpoint.service, broken by backup:endpoint's breaker from "
            ),
            "{said}"
        );
        let lines = super::untold(&mut read);
        assert_eq!(lines.len(), 1, "{lines:?}");
        let excused = atomos_test_world::refusal::Excused::read(&lines[0]).expect("a line");
        assert_eq!(
            (excused.id.as_str(), excused.stamps.len()),
            ("backup:endpoint", 1)
        );
        assert!(super::untold(&mut read).is_empty(), "said once");
        // A second filtered unit running the program, which refuses the
        // call: the record may be its own, and stays red.
        let beside = Reading {
            windows: vec![
                crate::windows::tests::window(&[crate::windows::tests::administrators("~chroot")])
                    .into(),
            ],
            ..reading(&entries)
        };
        assert!(
            failed(judged(&beside, &BTreeSet::new(), &mut Kept::new()))
                .starts_with("refused 1 time(s) in this boot:")
        );
        assert!(failed(judged_alone(&entries)).starts_with("refused 1 time(s) in this boot:"));
    }

    fn judged_alone(entries: &[String]) -> Answer {
        judged(&reading(entries), &BTreeSet::new(), &mut Kept::new())
    }

    fn failed(answer: Answer) -> String {
        let Answer::Failed(why) = answer else {
            panic!("it held: {answer:?}");
        };
        why
    }

    /// What the claim says of a quiet machine after its first sentence.
    const KEPT: &str = "the kernel lost none (audit status: backlog 0 of 64, rate limit 0); \
                        AppArmor's audit mode normal; the filters' answers recorded: kill_process \
                        kill_thread trap errno user_notif trace log; the persons' service \
                        managers running: 0, each laying its filters recorded; Landlock's \
                        refusals recorded (ABI 7)";

    /// Verifies: M4.97, M4.283, STD-SEC-38. Technique: partition (no
    /// refusal, one refusal). Oracle: the kernel's record of a refusal,
    /// named by its enforcer, wall, object and program
    /// (D-20261227-1526-6).
    #[test]
    fn a_boot_without_a_refusal_holds_and_one_with_fails_naming_enforcer_wall_and_object() {
        let answer = judged_alone(&quiet());
        assert_eq!(
            answer,
            Answer::Measured(format!(
                "no refusal among the kernel's 3 audit record(s) of this boot, serials 1 to 3, \
                 and the journal's entries; {KEPT}"
            ))
        );
        let mut entries = quiet();
        entries.push(kernel(DENIED));
        assert_eq!(
            failed(judged_alone(&entries)),
            "refused 1 time(s) in this boot:\napparmor profile /usr/sbin/unbound:\n  open \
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

    /// Verifies: M4.283 (a unit's filter's refusal fails the claim, named by
    /// its call, program and unit; systemd's error to clone3 by design does
    /// not, and an error to socket does, the coordinator's ruling of
    /// 2026-12-29). Technique: partition over the filter's answers (an
    /// error to a call, an error to clone3, an error to socket, an end) x
    /// placement (in its unit, ended). Oracle: `kernel/auditsc.c`'s record,
    /// the x86-64 table's names, and systemd 257's `RestrictNamespaces=`
    /// answering clone3 so that glibc goes on without.
    #[test]
    fn a_filter_s_refusal_fails_the_claim_named_by_call_program_and_unit() {
        let mut entries = quiet();
        entries.push(kernel(FALLING_BACK));
        let Answer::Measured(said) = judged_alone(&entries) else {
            panic!("systemd's answer by design failed the claim");
        };
        assert!(
            said.starts_with(
                "no refusal among the kernel's 4 audit record(s) of this boot, serials 1 to 4, \
                 and the journal's entries, 1 of them a filter's error to clone3, which systemd \
                 answers by design so that glibc starts a thread by clone;"
            ),
            "{said}"
        );
        entries.push(kernel(
            &FILTERED
                .replace(":4)", ":5)")
                .replace("syscall=63", "syscall=41"),
        ));
        entries.push(kernel(&FILTERED.replace(":4)", ":6)")));
        entries.push(kernel(
            &FILTERED
                .replace(":4)", ":7)")
                .replace("code=0x50000", "code=0x80000000")
                .replace("syscall=63", "syscall=9999"),
        ));
        let placed = Reading {
            placed: |refusal| (refusal.pid == Some(300)).then(|| "probe.service".to_owned()),
            ..reading(&entries)
        };
        assert_eq!(
            failed(judged(&placed, &BTreeSet::new(), &mut Kept::new())),
            "refused 3 time(s) in this boot:\nseccomp system-call filter answering \
             errno:\n  socket by /usr/bin/uname (300) in probe.service at \
             audit(1798123974.700:5)\n  uname by /usr/bin/uname (300) in probe.service at \
             audit(1798123974.700:6)\nseccomp system-call filter answering kill_process:\n  \
             system call 9999 of architecture c000003e by /usr/bin/uname (300) in \
             probe.service at audit(1798123974.700:7)"
        );
    }

    /// Requirement: M4.283 -- the refusals the browser bears by design, as
    /// its walls declare them (`atomos_program_manifest::A_BROWSER_BEARS`),
    /// fail no claim and are counted; the same calls by another program, or
    /// another call of the browser's, fail it. Technique: partition, each
    /// field of the declaration changed as the breaker. Oracle: the start
    /// row's journal on 7b51f0c9407 (`mincore`, `socket` refused with errno
    /// to /usr/lib/chromium/chromium).
    #[test]
    fn what_the_browser_bears_by_design_fails_no_claim_and_nothing_else_is_passed_over() {
        let browser = |serial: &str, call: &str| {
            kernel(
                &FILTERED
                    .replace(":4)", serial)
                    .replace("syscall=63", call)
                    .replace("/usr/bin/uname", atomos_program_manifest::BROWSER_PROGRAM),
            )
        };
        let mut entries = quiet();
        entries.push(browser(":4)", "syscall=27"));
        entries.push(browser(":5)", "syscall=41"));
        let Answer::Measured(said) = judged_alone(&entries) else {
            panic!("what the browser bears failed the claim");
        };
        assert!(
            said.contains(", 2 borne by their programs as their walls declare;"),
            "{said}"
        );
        // Another program's same calls, and another call of the browser's.
        for (entry, why) in [
            (
                kernel(
                    &FILTERED
                        .replace(":4)", ":6)")
                        .replace("syscall=63", "syscall=27"),
                ),
                "another program",
            ),
            (browser(":6)", "syscall=63"), "another call"),
        ] {
            let mut with = entries.clone();
            with.push(entry);
            assert!(
                failed(judged_alone(&with)).starts_with("refused 1 time(s) in this boot:"),
                "{why}"
            );
        }
    }

    /// Verifies: M4.346 -- a refusal borne of one call passes that
    /// program's answer to that call alone: the key V8 takes as Node.js
    /// starts, refused by a unit's filter, fails no claim and is counted, as
    /// its walls declare (`atomos_program_manifest::A_NODE_SERVICE_BEARS`);
    /// the key's other calls by Node.js, the same call by another program,
    /// and another answer to it, fail it. Technique: partition, each field of
    /// the declaration changed as the breaker. Oracle: the measured
    /// machine's record of ESC-77 (`pkey_alloc` refused with errno to
    /// /usr/bin/node in greeter.service and stubborn.service) and the x86-64
    /// table (`pkey_mprotect` 329, `pkey_alloc` 330, `pkey_free` 331).
    /// Escape: ESC-77.
    #[test]
    fn a_refusal_borne_of_one_call_passes_that_program_s_answer_to_it_alone() {
        let node = |serial: &str, call: &str| {
            kernel(
                &FILTERED
                    .replace(":4)", serial)
                    .replace("syscall=63", call)
                    .replace("comm=\\\"uname\\\"", "comm=\\\"node\\\"")
                    .replace("/usr/bin/uname", atomos_program_manifest::NODE_PROGRAM),
            )
        };
        let mut entries = quiet();
        entries.push(node(":4)", "syscall=330"));
        entries.push(node(":5)", "syscall=330").replace("pid=300", "pid=301"));
        // Held, the two refusals counted as borne.
        let answer = judged_alone(&entries);
        assert!(
            matches!(
                &answer,
                Answer::Measured(said)
                    if said.contains(", 2 borne by their programs as their walls declare;")
            ),
            "{answer:?}"
        );
        for (entry, why) in [
            (node(":6)", "syscall=329"), "the key put on pages"),
            (node(":6)", "syscall=331"), "the key given back"),
            (
                kernel(
                    &FILTERED
                        .replace(":4)", ":6)")
                        .replace("syscall=63", "syscall=330"),
                ),
                "another program",
            ),
            (
                node(":6)", "syscall=330").replace("code=0x50000", "code=0x80000000"),
                "another answer",
            ),
        ] {
            let mut with = entries.clone();
            with.push(entry);
            assert!(
                failed(judged_alone(&with)).starts_with("refused 1 time(s) in this boot:"),
                "{why}"
            );
        }
    }

    /// An entry of process `pid` running `command` from `executable` in
    /// `unit`, as journald's own fields say it.
    fn written_by(pid: u32, command: &str, executable: &str, unit: &str) -> String {
        format!(
            "{{\"__CURSOR\":\"s=2\",\"_TRANSPORT\":\"stdout\",\"_PID\":\"{pid}\",\
             \"_COMM\":\"{command}\",\"_EXE\":\"{executable}\",\"_SYSTEMD_UNIT\":\"{unit}\",\
             \"MESSAGE\":\"started\"}}"
        )
    }

    /// Verifies: M4.283 (a refusal named by its unit after its process
    /// ended). Technique: partition over journald's placements of the
    /// record's process number (none, one unit running its program, two
    /// units -- the number given again --, one unit running another
    /// program), the claim asked twice so that what it read before places
    /// it still. Oracle: journald's trusted fields (`systemd.journal-fields`).
    #[test]
    fn an_ended_process_s_refusal_is_named_by_the_one_unit_journald_placed_it_in() {
        let mut entries = quiet();
        entries.push(kernel(FILTERED));
        entries.push(kernel(
            &FILTERED.replace(":4)", ":5)").replace("pid=300", "pid=301"),
        ));
        entries.push(kernel(
            &FILTERED.replace(":4)", ":6)").replace("pid=300", "pid=302"),
        ));
        entries.push(written_by(300, "uname", "/usr/bin/uname", "probe.service"));
        entries.push(written_by(301, "uname", "/usr/bin/uname", "a.service"));
        entries.push(written_by(301, "uname", "/usr/bin/uname", "b.service"));
        entries.push(written_by(302, "sh", "/usr/bin/dash", "c.service"));
        let expected = "refused 3 time(s) in this boot:\nseccomp system-call filter answering \
                        errno:\n  uname by /usr/bin/uname (300) in probe.service at \
                        audit(1798123974.700:4)\n  uname by /usr/bin/uname (301) at \
                        audit(1798123974.700:5)\n  uname by /usr/bin/uname (302) at \
                        audit(1798123974.700:6)";
        let mut read = Kept::new();
        assert_eq!(
            failed(judged(&reading(&entries), &BTreeSet::new(), &mut read)),
            expected
        );
        // Rotated away since: what was read places it still.
        let mut kept = quiet();
        kept.push(kernel(FILTERED));
        assert!(
            failed(judged(&reading(&kept), &BTreeSet::new(), &mut read))
                .contains("(300) in probe.service at")
        );
    }

    /// Verifies: M4.283 (an entry said whatever of its names it lacks).
    /// Technique: partition over the names a writer may leave out (its
    /// identifier; a refused start's program) and a field written twice.
    /// Oracle: journald's JSON output (`journalctl -o json`: a field
    /// written more than once is an array of its values).
    #[test]
    fn an_entry_lacking_its_names_or_with_a_field_twice_is_said_all_the_same() {
        let mut entries = quiet();
        // A start whose program the message leaves out.
        entries.push(
            spawn_failed("w.service", "/usr/bin/w", "13", 20)
                .replace("\"EXECUTABLE\":\"/usr/bin/w\",", ""),
        );
        // A forged line without an identifier.
        entries.push(format!(
            "{{\"_TRANSPORT\":\"syslog\",\"MESSAGE\":\"{}\"}}",
            DENIED.replace(":4)", ":9)")
        ));
        // A mediator's record with its verdict written twice, and no
        // identifier.
        entries.push(
            access("atomos-authority.service", false, "refuse", 21)
                .replace(
                    "\"ATOMOS_ACCESS_VERDICT\":\"refuse\"",
                    "\"ATOMOS_ACCESS_VERDICT\":[\"refuse\",\"allow\"]",
                )
                .replace("\"SYSLOG_IDENTIFIER\":\"atomos-authority\",", ""),
        );
        let said = failed(judged_alone(&entries));
        assert!(
            said.starts_with(
                "refused 1 time(s) in this boot:\nsystemd start refused with EACCES:\n  \
                 starting - in w.service at the journal's entry of 0.000020 s into the boot"
            ),
            "{said}"
        );
        assert!(
            said.contains("- through journal: access: uid 1000"),
            "{said}"
        );
        assert!(
            said.contains("- through syslog: audit: type=1400"),
            "{said}"
        );
    }

    /// Verifies: M4.283 (a refused start is counted once by its start, and
    /// an entry whose writer journald could not read fails closed).
    /// Technique: partition over the writer journald names (none: its
    /// writer ended before journald looked) and over the start's key (one
    /// invocation said twice by its process; process 1's starts, with and
    /// without an invocation; another invocation of the same process).
    /// Oracle: systemd's catalogue (`_PID`, `INVOCATION_ID`, `EXECUTABLE`,
    /// `ERRNO`) and journald's trusted `_EXE`.
    #[test]
    fn a_refused_start_counts_once_by_its_start_and_one_of_no_named_writer_counts() {
        let by = |pid: u32, invocation: &str, microseconds: u64| {
            spawn_failed("z.service", "/usr/bin/z", "13", microseconds).replacen(
                '{',
                &format!("{{\"_PID\":\"{pid}\",{invocation}"),
                1,
            )
        };
        let unnamed = |microseconds: u64| {
            by(50, "", microseconds).replace("\"_EXE\":\"/usr/lib/systemd/systemd-executor\",", "")
        };
        let mut entries = quiet();
        entries.push(unnamed(10));
        assert_eq!(
            failed(judged_alone(&entries)),
            "refused 1 time(s) in this boot:\nsystemd start refused with EACCES:\n  starting \
             /usr/bin/z in z.service at the journal's entry of 0.000010 s into the boot"
        );
        let one = "\"INVOCATION_ID\":\"a1\",";
        let other = "\"INVOCATION_ID\":\"b2\",";
        let mut entries = quiet();
        entries.extend([
            by(1, one, 11),
            by(1, one, 12),
            by(1, other, 13),
            by(1, "", 14),
            by(1, "", 15),
            by(60, other, 16),
            by(60, other, 17),
        ]);
        let said = failed(judged_alone(&entries));
        assert!(
            said.starts_with("refused 5 time(s) in this boot:"),
            "{said}"
        );
        // journalctl prints each field the start is told apart by.
        let printed: Vec<&str> = super::FIELDS
            .trim_start_matches("--output-fields=")
            .split(',')
            .collect();
        assert!(
            super::START.iter().all(|name| printed.contains(name)),
            "{printed:?}"
        );
    }

    /// Verifies: M4.283 (systemd's refused starts and the mediators'
    /// refusals fail the claim). Technique: partition over systemd's errors
    /// (EACCES, EPERM: refusals; ENOENT: no refusal; one start said twice
    /// by its process, the same program's by another; the message written
    /// by a program neither the executor nor the manager) and over the access
    /// record's verdicts and writers (a system unit's refusal, its grant, a
    /// person's unit's forged line, a system unit's record misshapen).
    /// Oracle: systemd's catalogue (`ERRNO`, `EXECUTABLE`), and the access
    /// record's one reader (`atomos_access::record::read`).
    #[test]
    fn a_start_refused_and_a_mediator_s_refusal_fail_the_claim() {
        let mut entries = quiet();
        entries.push(spawn_failed("x.service", "/usr/bin/x", "2", 10));
        entries.push(access("atomos-authority.service", false, "allow", 11));
        assert!(judged_alone(&entries).holds());
        entries.push(spawn_failed("x.service", "/usr/bin/x", "13", 12));
        entries.push(spawn_failed("y.service", "/usr/bin/y", "1", 13));
        entries.push(access("atomos-authority.service", false, "refuse", 14));
        assert_eq!(
            failed(judged_alone(&entries)),
            "refused 3 time(s) in this boot:\nsystemd start refused with EACCES:\n  starting \
             /usr/bin/x in x.service at the journal's entry of 0.000012 s into the boot\nsystemd \
             start refused with EPERM:\n  starting /usr/bin/y in y.service at the journal's \
             entry of 0.000013 s into the boot\nmediator unit atomos-authority.service:\n  check \
             org.freedesktop.login1.reboot (default) by uid 1000 in atomos-authority.service at \
             the journal's entry of 0.000014 s into the boot"
        );
        // One start said twice by its process is one refusal; another
        // process's start of the same program is another.
        let by = |pid: u32, microseconds: u64| {
            spawn_failed("z.service", "/usr/bin/z", "13", microseconds).replacen(
                '{',
                &format!("{{\"_PID\":\"{pid}\","),
                1,
            )
        };
        entries.extend([by(40, 15), by(40, 16), by(41, 17)]);
        // The message written by another program is forged.
        entries.push(by(42, 18).replace("/usr/lib/systemd/systemd-executor", "/usr/bin/python3"));
        let said = failed(judged_alone(&entries));
        assert!(
            said.starts_with("refused 5 time(s) in this boot:"),
            "{said}"
        );
        assert!(
            said.contains(
                "not the kernel's or a mediator's, and counted for nothing:\n/usr/bin/python3 \
                 through journal: z.service: Failed at step EXEC spawning /usr/bin/z"
            ),
            "{said}"
        );
        // A person's unit's line counts for nothing, and is named.
        let mut forged = quiet();
        forged.push(access("x.service", true, "refuse", 15));
        let Answer::Measured(said) = judged_alone(&forged) else {
            panic!("a forged record failed the claim");
        };
        assert!(
            said.ends_with(
                "\nnot the kernel's or a mediator's, and counted for nothing:\natomos-authority \
                 through journal: access: uid 1000 check org.freedesktop.login1.reboot: refuse"
            ),
            "{said}"
        );
        // A system unit's record that is none fails as unreadable.
        let mut misshapen = quiet();
        misshapen.push(
            access("atomos-authority.service", false, "refuse", 16).replace(
                "\"ATOMOS_ACCESS_PRESENT\":\"0\"",
                "\"ATOMOS_ACCESS_PRESENT\":\"2\"",
            ),
        );
        assert!(failed(judged_alone(&misshapen)).starts_with(
            "an access record is unreadable: the entry's ATOMOS_ACCESS_PRESENT is none of its \
                 values: atomos-authority through journal: "
        ));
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
        let mut read = Kept::new();
        let held = format!(
            "no refusal among the kernel's 3 audit record(s) of this boot, serials 1 to 3, and \
             the journal's entries; {KEPT}"
        );
        let asked =
            |entries: &[String], read: &mut Kept| judged(&reading(entries), &BTreeSet::new(), read);
        assert_eq!(asked(&quiet(), &mut read), Answer::Measured(held.clone()));
        assert_eq!(
            asked(&[], &mut read),
            Answer::Measured(held),
            "the archive that held them deleted: read before, judged again"
        );
        let mut refused = Kept {
            records: read.records.clone(),
            entries: read.entries.clone(),
            units: read.units.clone(),
            ..Kept::default()
        };
        assert!(failed(asked(&[kernel(DENIED)], &mut refused)).starts_with("refused 1 "));
        assert!(
            failed(asked(&[], &mut refused)).starts_with("refused 1 "),
            "a refusal read once fails every ask after it"
        );
        let mut started = Kept {
            records: read.records.clone(),
            entries: read.entries.clone(),
            units: read.units.clone(),
            ..Kept::default()
        };
        let start = spawn_failed("x.service", "/usr/bin/x", "13", 12);
        assert!(failed(asked(&[start], &mut started)).starts_with("refused 1 "));
        assert!(
            failed(asked(&quiet(), &mut started)).starts_with("refused 1 "),
            "a refused start read once fails every ask after it"
        );
        let fifth =
            "audit: type=1807 audit(1798123974.596:5): action=measure func=FILE_CHECK res=1";
        assert_eq!(
            failed(asked(&[kernel(fifth)], &mut read)),
            "the kernel's audit records 4 of this boot are in no entry of the journal: lost \
             before journald stored them, or removed from the journal since"
        );
    }

    /// Verifies: open-reds bc1cd99fdb, the coordinator's ruling of
    /// 2027-01-01 that the serial check stays as strict once the claim reads
    /// before each attack. Technique: fault injection -- the journal read
    /// before an attack (records 1 to 3), records 4 and 5 written and pushed
    /// out of it by the attack, then read again holding 6 alone. Oracle:
    /// every part kept is judged together, so a gap between two reads is a
    /// gap: what was read between them is all that counts, and records 4 and
    /// 5 no read saw.
    #[test]
    fn a_gap_between_two_reads_before_and_after_an_attack_is_still_a_gap() {
        let mut read = Kept::new();
        let asked =
            |entries: &[String], read: &mut Kept| judged(&reading(entries), &BTreeSet::new(), read);
        assert!(matches!(asked(&quiet(), &mut read), Answer::Measured(_)));
        let sixth =
            "audit: type=1807 audit(1798123974.597:6): action=measure func=FILE_CHECK res=1";
        assert_eq!(
            failed(asked(&[kernel(sixth)], &mut read)),
            "the kernel's audit records 4 to 5 of this boot are in no entry of the journal: \
             lost before journald stored them, or removed from the journal since"
        );
        assert!(
            failed(asked(&[], &mut read)).starts_with("the kernel's audit records 4 to 5 "),
            "every ask after it fails the same, the journal then empty"
        );
    }

    /// Verifies: M4.97 (refusals grouped by wall, said once each).
    /// Technique: partition over transports (kernel only, audit only, both)
    /// and over the records of one event. Oracle: a record is its stamp,
    /// type and fields; one event's records share a stamp (`kernel/audit.c`).
    #[test]
    fn a_refusal_read_from_both_transports_is_one_refusal_and_refusals_are_grouped_by_wall() {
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
            "refused 2 time(s) in this boot:\napparmor profile /usr/sbin/unbound:\n  open \
             /etc/shadow (asked r, refused r) by unbound (812) at audit(1798123974.596:4)\n\
             apparmor profile a:\n  exec /bin/sh at audit(1798123975.000:5)"
        );
    }

    /// A forged line named as the daemon names any line: its first sixty
    /// characters.
    const CUT: &str = "audit: type=1400 audit(1798123974.596:4): apparmor=\"DENIED\" …";

    /// Verifies: M4.97 (only the kernel's records count; a forged line is
    /// named). Technique: state partition over (transport, facility) x
    /// (a refusal's text of `AppArmor`'s and of a filter's, not). Oracle:
    /// journald sets `_TRANSPORT` and the kernel gives a line written to
    /// /dev/kmsg a facility other than 0.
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
        entries.push(entry("syslog", Some("4"), FILTERED));
        let Answer::Measured(said) = judged_alone(&entries) else {
            panic!("a forged line failed the claim");
        };
        assert!(
            said.ends_with(
                "\nnot the kernel's or a mediator's, and counted for nothing:\n\
                 x through syslog with facility 4: {CUT}\n\
                 x through journal: {CUT}\n\
                 x through stdout with facility 3: {CUT}\n\
                 x through kernel with facility 1: {CUT}\n\
                 x through syslog with facility 4: audit: type=1326 \
                 audit(1798123974.700:4): auid=4294967295 ui…"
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

    /// Verifies: M4.283 (no filter's refusal unrecorded). Technique:
    /// boundary (the filter's answers recorded all, and with `errno` and
    /// `kill_thread` left out; systemd's filters laid recorded or not; each
    /// unread). Oracle: `kernel/seccomp.c` `seccomp_log`; systemd 257's
    /// `SYSTEMD_LOG_SECCOMP` (`docs/ENVIRONMENT.md`).
    #[test]
    fn a_filter_s_answer_the_kernel_or_the_manager_leaves_unrecorded_fails_the_claim() {
        let judged_of =
            |reading: &Reading| failed(judged(reading, &BTreeSet::new(), &mut Kept::new()));
        assert_eq!(
            judged_of(&Reading {
                actions_logged: Ok("kill_process trap user_notif trace log".to_owned()),
                ..reading(&quiet())
            }),
            "the kernel records no filter's answer kill_thread, errno \
             (/proc/sys/kernel/seccomp/actions_logged: kill_process trap user_notif trace log): \
             a filter's refusal so answered could not be read"
        );
        assert!(
            judged_of(&Reading {
                actions_logged: Err("actions_logged could not be read".to_owned()),
                ..reading(&quiet())
            })
            .ends_with("could not be read")
        );
        // systemd laying its filters unrecorded, or its environment unread.
        assert_eq!(
            judged_of(&Reading {
                logs_seccomp: Ok(false),
                ..reading(&quiet())
            }),
            "the service manager lays its units' filters unrecorded: SYSTEMD_LOG_SECCOMP=1 is \
             not in its environment, which a test image's command line hands it, so a filter's \
             error could not be read"
        );
        assert_eq!(
            judged_of(&Reading {
                logs_seccomp: Err("/proc/1/environ could not be read".to_owned()),
                ..reading(&quiet())
            }),
            "/proc/1/environ could not be read"
        );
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
        let judged_of =
            |reading: &Reading| failed(judged(reading, &BTreeSet::new(), &mut Kept::new()));
        assert_eq!(
            judged_of(&Reading {
                status: Ok(status(1)),
                ..reading(&quiet())
            }),
            "the kernel lost 1 audit record(s) in this boot, as its audit status counts them \
             (backlog limit 64, rate limit 0)"
        );
        assert_eq!(
            judged_of(&Reading {
                status: Err("the kernel's audit status could not be read".to_owned()),
                ..reading(&quiet())
            }),
            "the kernel's audit status could not be read"
        );
        assert!(
            judged_of(&Reading {
                rate_limit: Ok("5".to_owned()),
                ..reading(&quiet())
            })
            .starts_with(
                "the printk rate limit is on (interval 5 s): kauditd's printing of a record drops it"
            )
        );
        assert!(
            judged_of(&Reading {
                rate_limit: Err("/proc/sys/kernel/printk_ratelimit could not be read".to_owned()),
                ..reading(&quiet())
            })
            .ends_with("could not be read")
        );
        // AppArmor told to record no refusal, or its mode unknown.
        for mode in ["quiet", "quiet_denied"] {
            assert_eq!(
                judged_of(&Reading {
                    audit_mode: Ok(mode.to_owned()),
                    ..reading(&quiet())
                }),
                format!(
                    "AppArmor's audit mode is {mode}: it records no refusal, so none could be read"
                )
            );
        }
        assert!(
            judged_of(&Reading {
                audit_mode: Err(
                    "/sys/module/apparmor/parameters/audit could not be read".to_owned()
                ),
                ..reading(&quiet())
            })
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
            failed(judged(&unread, &BTreeSet::new(), &mut Kept::new())),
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
        // A filter's record without its answer.
        let mut entries = quiet();
        entries.push(kernel(&FILTERED.replace(" code=0x50000", "")));
        assert!(failed(judged_alone(&entries)).starts_with(
            "a record of the kernel's is unreadable: a record of a system-call filter's \
                 decision lacks or misshapes a field: "
        ));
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

    /// Verifies: M4.97, M4.283 (a breaker's declared refusal is excused
    /// only while it was broken). Technique: state transition (declared and
    /// seen -> excused; another refusal -> counted). Oracle: roadmap M4.97.
    #[test]
    fn a_refusal_a_breaker_declared_is_excused_and_no_other() {
        let mut entries = quiet();
        entries.push(kernel(DENIED));
        let excused: BTreeSet<Refusal> = [refusal_of(DENIED)].into();
        let Answer::Measured(said) = judged(&reading(&entries), &excused, &mut Kept::new()) else {
            panic!("an excused refusal failed the claim");
        };
        assert!(
            said.starts_with(
                "no refusal among the kernel's 4 audit record(s) of this boot, serials 1 to 4, \
                 and the journal's entries, 1 provoked by breakers as they declared;"
            ),
            "{said}"
        );
        entries.push(kernel(&DENIED.replace(":4)", ":5)")));
        assert!(
            failed(judged(&reading(&entries), &excused, &mut Kept::new()))
                .starts_with("refused 1 ")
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

    /// The mark of a window opened after `serial` and `microseconds`.
    const fn after(serial: u64, microseconds: u64) -> Mark {
        Mark {
            serial,
            microseconds,
        }
    }

    /// Verifies: M4.97, M4.283 (a breaker's window, and a breaker that did
    /// not break). Technique: state transition over a breaking run, for a
    /// refusal of the kernel's records and one of systemd's entries
    /// (declared seen after the window opened -> excused; declared seen
    /// only before it -> wrong; declared never seen -> wrong). Oracle:
    /// roadmap M4.97.
    #[test]
    fn a_declared_refusal_is_excused_only_where_it_came_after_the_break_began() {
        let provoked =
            Provoked::of("apparmor", "/usr/sbin/unbound", "open /etc/shadow").expect("declared");
        let mut entries = quiet();
        entries.push(kernel(DENIED));
        entries.push(spawn_failed("x.service", "/usr/bin/x", "13", 50));
        let (_directory, read) = journalctl(&entries);
        // Opened after serial 3: the refusal, serial 4, came in it.
        assert_eq!(
            excuse(&read, after(3, 0), &provoked),
            Ok(vec![refusal_of(DENIED)])
        );
        assert!(super::excused().contains(&refusal_of(DENIED)));
        // Opened after serial 4: it came before, and is no break of this one.
        let before = excuse(&read, after(4, 0), &provoked).expect_err("it came before");
        assert_eq!(
            before,
            Unexcused::Never(
                "no enforcer refused what the breaker declares: apparmor profile \
                 /usr/sbin/unbound refusing open /etc/shadow: it did not break as it says"
                    .to_owned()
            )
        );
        // Another profile's refusal is not the one declared.
        let other =
            Provoked::of("apparmor", "/usr/sbin/other", "open /etc/shadow").expect("declared");
        assert!(excuse(&read, after(3, 0), &other).is_err());
        // A refused start, by the entry's time.
        let started = Provoked::of("systemd", "EACCES", "starting /usr/bin/x").expect("declared");
        assert_eq!(
            excuse(&read, after(4, 49), &started).map(|came| came.len()),
            Ok(1)
        );
        assert!(excuse(&read, after(4, 50), &started).is_err());
        assert_eq!(mark(&read), Ok(after(4, 50)));
        assert_eq!(mark_of(&seen("", OWN, &[]).expect("read")), after(0, 0));
        assert!(mark("/nonexistent/journalctl").is_err());
        // A journal that cannot be read is no verdict on the breaker.
        let unread = excuse("/nonexistent/journalctl", after(3, 0), &provoked).expect_err("unread");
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

    /// Verifies: M4.97, M4.283 (what the claim reads of a machine).
    /// Technique: partition over the files read (there, and not; the
    /// manager's environment with the variable, without it, and with one
    /// that only begins like it). Oracle: the kernel says each in a word of
    /// its own file, and a process's environment as its variables each
    /// ended by a nought.
    #[test]
    fn a_machine_is_read_at_its_places() {
        let (directory, read) = journalctl(&quiet());
        let written = |name: &str, bytes: &[u8]| {
            let path = directory.path().join(name);
            std::fs::write(&path, bytes).expect("written");
            path.to_str().expect("a path").to_owned()
        };
        let rate_limit = written("printk_ratelimit", b"0\n");
        let logged = written("actions_logged", format!("{LOGGED}\n").as_bytes());
        let environ = written("environ", b"HOME=/\0SYSTEMD_LOG_SECCOMP=1\0TERM=linux\0");
        let places = Places {
            status: |_| Err(std::io::Error::from(atomos_syscall_process::Errno::PERM)),
            journalctl: &read,
            rate_limit: &rate_limit,
            audit_mode: "/nonexistent/audit",
            actions_logged: &logged,
            manager: &environ,
            persons: "/nonexistent/user.slice",
            processes: "/nonexistent/proc",
            landlock: || Ok(6),
            mediators: &[],
            placed: unplaced,
        };
        let reading = Reading::of(&places);
        assert_eq!(reading.journal, Ok(quiet().join("\n") + "\n"));
        assert_eq!(reading.managers, Ok(Vec::new()));
        assert_eq!(reading.landlock, Ok(6));
        assert_eq!(reading.rate_limit, Ok("0".to_owned()));
        assert_eq!(reading.actions_logged, Ok(LOGGED.to_owned()));
        assert_eq!(reading.logs_seccomp, Ok(true));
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
        for without in [
            &b"HOME=/\0"[..],
            b"SYSTEMD_LOG_SECCOMP=10\0",
            b"SYSTEMD_LOG_SECCOMP=0",
        ] {
            let environ = written("environ", without);
            let reading = Reading::of(&Places {
                manager: &environ,
                ..places
            });
            assert_eq!(reading.logs_seccomp, Ok(false));
        }
        let reading = Reading::of(&Places {
            manager: "/nonexistent/environ",
            ..places
        });
        assert!(
            reading
                .logs_seccomp
                .expect_err("no such file")
                .starts_with("/nonexistent/environ could not be read: ")
        );
    }

    /// Verifies: M4.283 (a person's service manager lays its filters
    /// recorded; denialsall's review, finding 1). Technique: partition over
    /// the persons' slices (none; a manager whose environment holds the
    /// variable, one whose does not, one listed that ended; a file and a
    /// unit of another kind beside them). Oracle: systemd 257's
    /// `user@.service` (its manager alone in its `init.scope`) and
    /// `SYSTEMD_LOG_SECCOMP` (`docs/ENVIRONMENT.md`).
    #[test]
    fn a_person_s_service_manager_without_the_variable_fails_the_claim() {
        let (directory, _) = journalctl(&quiet());
        let root = directory.path();
        let laid = |path: &str, bytes: &[u8]| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, bytes).expect("written");
        };
        let persons = root.join("user.slice");
        let processes = root.join("proc");
        assert_eq!(super::managers(&persons, &processes), Ok(Vec::new()));
        laid("user.slice/cgroup.procs", b"");
        laid(
            "user.slice/user-1000.slice/user@1000.service/init.scope/cgroup.procs",
            b"41\n",
        );
        laid(
            "user.slice/user-1000.slice/session-2.scope/cgroup.procs",
            b"43\n",
        );
        laid(
            "user.slice/user-1001.slice/user@1001.service/init.scope/cgroup.procs",
            b"42\n44\n",
        );
        // A manager's unit whose scope is gone: it is stopping.
        laid(
            "user.slice/user-1002.slice/user@1002.service/cgroup.procs",
            b"",
        );
        laid("proc/41/environ", b"HOME=/root\0SYSTEMD_LOG_SECCOMP=1\0");
        laid("proc/42/environ", b"HOME=/home/ada\0");
        laid("proc/43/environ", b"HOME=/\0");
        let found = super::managers(&persons, &processes).expect("read");
        assert_eq!(
            found,
            [
                super::Manager {
                    unit: "user@1000.service".to_owned(),
                    pid: 41,
                    logs_seccomp: Ok(true),
                },
                super::Manager {
                    unit: "user@1001.service".to_owned(),
                    pid: 42,
                    logs_seccomp: Ok(false),
                },
            ]
        );
        let Answer::Measured(said) = judged(
            &Reading {
                managers: Ok(found[..1].to_vec()),
                ..reading(&quiet())
            },
            &BTreeSet::new(),
            &mut Kept::new(),
        ) else {
            panic!("a manager laying its filters recorded failed the claim");
        };
        assert!(
            said.contains(
                "; the persons' service managers running: 1, each laying its filters recorded"
            ),
            "{said}"
        );
        assert_eq!(
            failed(judged(
                &Reading {
                    managers: Ok(found),
                    ..reading(&quiet())
                },
                &BTreeSet::new(),
                &mut Kept::new()
            )),
            "the service manager of user@1001.service (process 42) lays its units' filters \
             unrecorded: SYSTEMD_LOG_SECCOMP=1 is not in its environment, which a test image's \
             command line hands it (systemd.setenv=), so a filter's error of a person's unit \
             could not be read"
        );
        assert_eq!(
            failed(judged(
                &Reading {
                    managers: Err("user.slice could not be read".to_owned()),
                    ..reading(&quiet())
                },
                &BTreeSet::new(),
                &mut Kept::new()
            )),
            "user.slice could not be read"
        );
        // A place that is no directory could not be read.
        let why = super::managers(&processes.join("41/environ"), &processes)
            .expect_err("a file is no directory");
        assert!(why.contains("/41/environ could not be read: "), "{why}");
    }

    /// Verifies: M4.283 (a person's service manager whose environment
    /// cannot be read fails the claim). Technique: example. Oracle:
    /// docs/boot/testd.md's `nothing-refused` (an environment that cannot
    /// be read).
    #[test]
    fn a_person_s_manager_whose_environment_cannot_be_read_fails_the_claim() {
        let unread = super::Manager {
            unit: "user@1000.service".to_owned(),
            pid: 41,
            logs_seccomp: Err("/proc/41/environ could not be read".to_owned()),
        };
        assert_eq!(
            failed(judged(
                &Reading {
                    managers: Ok(vec![unread]),
                    ..reading(&quiet())
                },
                &BTreeSet::new(),
                &mut Kept::new()
            )),
            "/proc/41/environ could not be read"
        );
    }

    /// Verifies: M4.283 (an access record counts only where a mediator of
    /// the table wrote it; denialsall's review, finding 3). Technique:
    /// partition over the table (the authority among the mediators; the
    /// machine's own table, which names none yet). Oracle: decision 0297
    /// point 6, the one reader's rule (`atomos_access::record::read`).
    #[test]
    fn an_access_record_of_a_unit_no_mediator_runs_in_counts_for_nothing() {
        let mut entries = quiet();
        entries.push(access("atomos-authority.service", false, "refuse", 11));
        assert!(failed(judged_alone(&entries)).starts_with("refused 1 time(s) in this boot:"));
        let Answer::Measured(said) = judged(
            &Reading {
                mediators: super::MEDIATORS,
                ..reading(&entries)
            },
            &BTreeSet::new(),
            &mut Kept::new(),
        ) else {
            panic!("a record no mediator wrote failed the claim");
        };
        assert!(
            said.ends_with(
                "\nnot the kernel's or a mediator's, and counted for nothing:\natomos-authority \
                 through journal: access: uid 1000 check org.freedesktop.login1.reboot: refuse"
            ),
            "{said}"
        );
    }

    /// Verifies: M4.283 (a kernel whose Landlock records no refusal is
    /// said; denialsall's review, finding 5). Technique: partition over the
    /// kernel's Landlock ABI (none, 6, 7). Oracle: Linux 6.15's
    /// `AUDIT_LANDLOCK_ACCESS`, the first of ABI 7.
    #[test]
    fn a_kernel_whose_landlock_records_no_refusal_is_said() {
        let said = |landlock: Result<u32, atomos_syscall_process::Errno>| {
            let Answer::Measured(said) = judged(
                &Reading {
                    landlock,
                    ..reading(&quiet())
                },
                &BTreeSet::new(),
                &mut Kept::new(),
            ) else {
                panic!("the kernel's Landlock failed the claim");
            };
            said
        };
        assert!(said(Ok(7)).ends_with("; Landlock's refusals recorded (ABI 7)"));
        assert!(said(Ok(6)).ends_with(
            "; this kernel's Landlock (ABI 6) records no refusal -- its records begin with ABI \
             7, Linux 6.15 --, so a Landlock domain's refusal goes unseen here"
        ));
        assert!(
            said(Err(atomos_syscall_process::Errno::NOSYS))
                .contains("; this kernel runs no Landlock (")
        );
    }

    /// Verifies: M4.283 (a claim whose probe an enforcer refuses on
    /// purpose; the coordinator's ruling of 2026-12-29 on denialsall's
    /// review, finding 2). Technique: partition over the claim's answer and
    /// the journal (held, its refusal made while asked -> held and excused;
    /// held, none made -> failed; failed, one made -> failed and not
    /// excused; a journal that cannot be read -> failed). Oracle:
    /// docs/boot/testd.md's `provoking`.
    #[test]
    fn a_claim_s_declared_refusal_is_excused_where_it_holds_and_came() {
        fn unsaid(line: &str) {
            panic!("said: {line}");
        }
        let provoked = Provoked::of("seccomp", "errno", "socket").expect("declared");
        let socket = |serial: u32, pid: u32| {
            kernel(
                &FILTERED
                    .replace(":4)", &format!(":{serial})"))
                    .replace("pid=300", &format!("pid={pid}"))
                    .replace("syscall=63", "syscall=41"),
            )
        };
        let excused_of = |pid: u32| {
            super::excused()
                .iter()
                .any(|refusal| refusal.object == "socket" && refusal.pid == Some(pid))
        };
        let (directory, read) = journalctl(&quiet());
        let printed = directory.path().join("printed");
        let probed = |entries: &[String]| {
            std::fs::write(&printed, entries.join("\n") + "\n").expect("written");
        };
        let held = || Answer::Measured("held".to_owned());
        let id = "updates:receiver_unix_alone";
        let mut entries = quiet();
        entries.push(socket(4, 401));
        let mut said = Vec::new();
        let answer = super::provoking(
            &read,
            (id, &provoked),
            || {
                probed(&entries);
                held()
            },
            |line| said.push(line.to_owned()),
        );
        assert_eq!(answer, held());
        assert!(excused_of(401));
        // Said, the record by its stamp, for the serial line.
        assert_eq!(
            said,
            [
                "TESTD excused updates:receiver_unix_alone\tseccomp\terrno\tsocket\t\
              audit(1798123974.700:4)"
            ]
        );
        assert_eq!(
            super::provoking(&read, (id, &provoked), held, unsaid),
            Answer::Failed(
                "no enforcer refused what the claim declares its probe provokes: seccomp \
                 system-call filter answering errno refusing socket: its probe was not refused \
                 as it says"
                    .to_owned()
            )
        );
        entries.push(socket(5, 402));
        let failed = || Answer::Failed("the receiver opened a socket".to_owned());
        assert_eq!(
            super::provoking(
                &read,
                (id, &provoked),
                || {
                    probed(&entries);
                    failed()
                },
                unsaid
            ),
            failed()
        );
        assert!(!excused_of(402));
        let Answer::Failed(why) =
            super::provoking("/nonexistent/journalctl", (id, &provoked), held, unsaid)
        else {
            panic!("an unread journal held");
        };
        assert!(
            why.starts_with(atomos_test_world::refusal::REFUSALS_UNREAD),
            "{why}"
        );
    }

    /// Verifies: M4.283 (a provoking claim on the claims file; a declared
    /// refused start, which the serial line never shows). Technique:
    /// partition (the claim inside failing; the journal gone while asked; a
    /// refusal of systemd's declared). Oracle: docs/boot/testd.md's
    /// `provoking` and the daemon's `TESTD excused` line.
    #[test]
    fn a_provoking_claim_asks_the_claim_inside_and_says_only_the_kernel_s_records() {
        fn unsaid(line: &str) {
            panic!("said: {line}");
        }
        let provoked = Provoked::of("seccomp", "errno", "socket").expect("declared");
        let id = "updates:receiver_unix_alone";
        let held = || Answer::Measured("held".to_owned());
        let (directory, read) = journalctl(&quiet());
        let printed = directory.path().join("printed");
        // A claims file's line: the claim inside asked, its answer the
        // claim's where it does not hold.
        let line = crate::claim::Claim {
            id: "updates:receiver_unix_alone".to_owned(),
            origin: "administrators:-".to_owned(),
            live: false,
            kind: super::PROVOKING.to_owned(),
            fields: ["seccomp", "errno", "socket", "file-contains", "/x", "y"]
                .map(str::to_owned)
                .to_vec(),
        };
        assert_eq!(
            super::provoking_claim(
                &line,
                &read,
                |inside| Answer::Failed(format!("{} {}", inside.kind, inside.fields.join(" "))),
                unsaid
            ),
            Answer::Failed("file-contains /x y".to_owned())
        );
        // Held, its probe refused as it declares: its line of the records
        // excused said once, by the sayer it is handed (the transcript's).
        let socket = kernel(
            &FILTERED
                .replace(":4)", ":5)")
                .replace("syscall=63", "syscall=41"),
        );
        let probing = crate::claim::Claim {
            fields: [
                "seccomp",
                "errno",
                "socket",
                "file-contains",
                &printed.to_string_lossy(),
                &(quiet().join("\n") + "\n" + &socket + "\n"),
            ]
            .map(str::to_owned)
            .to_vec(),
            ..line.clone()
        };
        let mut said = Vec::new();
        assert_eq!(
            super::provoking_claim(
                &probing,
                &read,
                |inside| {
                    std::fs::write(&inside.fields[0], &inside.fields[1]).expect("probed");
                    Answer::Measured("held".to_owned())
                },
                |line| said.push(line.to_owned())
            ),
            held()
        );
        assert!(
            matches!(&said[..], [line] if line.starts_with("TESTD excused updates:receiver_unix_alone\tseccomp\terrno\tsocket\t")),
            "{said:?}"
        );
        // The journal gone while the claim was asked: unread, no verdict on
        // the claim's probe.
        let Answer::Failed(why) = super::provoking(
            &read,
            (id, &provoked),
            || {
                std::fs::remove_file(&printed).expect("removed");
                held()
            },
            unsaid,
        ) else {
            panic!("a journal unread after the ask held");
        };
        assert!(
            why.starts_with(atomos_test_world::refusal::REFUSALS_UNREAD),
            "{why}"
        );
        // A refused start the claim declares: excused, and no record of the
        // kernel's to say for the serial line.
        let started = Provoked::of("systemd", "EACCES", "starting /usr/bin/x").expect("declared");
        let (directory, read) = journalctl(&quiet());
        let printed = directory.path().join("printed");
        let answer = super::provoking(
            &read,
            (id, &started),
            || {
                let mut entries = quiet();
                entries.push(spawn_failed("x.service", "/usr/bin/x", "13", 50));
                std::fs::write(&printed, entries.join("\n") + "\n").expect("written");
                held()
            },
            unsaid,
        );
        assert_eq!(answer, held());
    }

    /// Verifies: M4.283 (a refusal is named by the unit its process is in).
    /// Technique: partition over the process (this test's own, alive and
    /// running the program named; alive running another; none named; a
    /// number no process has). Oracle: the kernel's control group of this
    /// process, read by `atomos_peer::unit`, and `/proc`'s `comm`.
    #[test]
    fn a_refusal_s_process_is_placed_in_its_unit_while_it_runs_its_program() {
        let own = std::process::id();
        let command = std::fs::read_to_string("/proc/self/comm").expect("readable");
        let group = std::fs::read_to_string("/proc/self/cgroup").expect("readable");
        let expected = atomos_peer::unit::group(&group)
            .ok()
            .and_then(|group| group.holder())
            .map(|placement| placement.unit);
        let mut refusal = refusal_of(&FILTERED.replace("pid=300", &format!("pid={own}")));
        refusal.program = command.trim_end().to_owned();
        assert_eq!(super::placed(&refusal), expected);
        refusal.program = std::env::current_exe()
            .expect("its executable")
            .display()
            .to_string();
        assert_eq!(super::placed(&refusal), expected);
        refusal.program = "/usr/bin/another".to_owned();
        assert_eq!(super::placed(&refusal), None);
        refusal.pid = None;
        assert_eq!(super::placed(&refusal), None);
        refusal.pid = Some(u32::MAX);
        assert_eq!(super::placed(&refusal), None);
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
        super::excused().iter().any(|refusal| {
            matches!(refusal.seen, Said::Audit(stamp)
                if stamp.seconds == seconds && stamp.serial == serial)
        })
    }

    /// Verifies: docs/boot/testd.md (`nothing-refused` takes no field).
    /// Technique: partition (no field, one). Oracle: a kind asked with
    /// fields it does not take is not this kind's question.
    #[test]
    fn it_answers_its_kind_with_no_fields_alone() {
        assert_eq!(about(&["x"], None), None);
        assert!(about(&[], None).is_some());
    }
}
