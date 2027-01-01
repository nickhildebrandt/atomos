// SPDX-License-Identifier: Apache-2.0

//! The kernel's audit records, and among them `AppArmor`'s refusals: read by
//! one definition wherever a test reads them -- the test daemon in the
//! machine's journal, the harness on a machine's serial line, and a
//! breaker's own declared refusal ([`Provoked`]), which the build writes and
//! the daemon reads (roadmap M4.97).
//!
//! ## The record
//!
//! The kernel's audit subsystem stamps each record `audit(<seconds>.<millis>:
//! <serial>)` (`kernel/audit.c`, `audit_log_start`): the wall-clock time of
//! its making and a serial that counts every record of the boot from one,
//! records of one event sharing theirs. With no audit daemon registered --
//! an atomos machine runs none -- `kauditd` prints each record to the
//! kernel's log as `audit: type=<type> audit(...): <fields>`
//! (`kauditd_printk_skb`), which journald reads from `/dev/kmsg` as an
//! entry of the `kernel` transport, and the serial console shows. Where
//! journald also reads the audit socket, the same record is an entry of the
//! `audit` transport, its type, serial and time in fields of their own and
//! its message the type's name before the fields (systemd 257,
//! `journald-audit.c`). Both forms read to one [`Record`] -- its stamp,
//! type and fields -- so that a record seen twice is one record, and the
//! records of one event, which share a stamp, stay each its own.
//!
//! ## `AppArmor`'s fields
//!
//! `AppArmor` says every decision it audits in a record of type 1400,
//! `AUDIT_AVC` (`security/lsm_audit.c`, `common_lsm_audit`) -- some kernels in
//! the range from 1500, which is read alike -- its fields written by
//! `security/apparmor/audit.c` (`audit_pre`) and the callback of the class:
//! `apparmor="DENIED" operation="open" class="file" profile="..." name="..."
//! pid=... comm="..." requested_mask="r" denied_mask="r" fsuid=0 ouid=0`.
//! A value the kernel took from somewhere it does not trust -- a profile's
//! name, a path, a command -- is written by `audit_log_untrustedstring`:
//! quoted where it holds no quote, space, control character or byte above
//! `~`, and otherwise as its bytes in hexadecimal, unquoted. A value of the
//! kernel's own may hold a space, quoted (`info="Failed name lookup -
//! disconnected path"`). Every field is read back to the text it was
//! ([`Fields`]).
//!
//! A refusal is a record whose verdict, `apparmor=`, is `DENIED` -- or
//! `KILLED`, a refusal whose profile also ended the process ([`REFUSING`]).
//! `ALLOWED` is a profile in complain mode, `AUDIT`, `STATUS`, `HINT` and
//! `ERROR` are said and refused nothing; a record of type 1400 that does not
//! read as `AppArmor`'s is unreadable, and a reader that is to miss no
//! refusal counts it as one it could not read ([`Unreadable`]).
//!
//! A program that mediates by `AppArmor`'s profiles itself -- as a D-Bus bus
//! may, among its messages -- says its refusal to the kernel, which records
//! it as `USER_AVC`, 1107: the kernel's own fields of the sender first, and
//! the program's text, `AppArmor`'s fields, quoted in `msg='...'`, last
//! (`kernel/audit.c`, `audit_receive_msg`). The kernel records it even with
//! auditing off, and it reads as a refusal of the same fields. A `USER_AVC`
//! whose text names no `apparmor=` is another security module's, and no
//! refusal of `AppArmor`'s.

use std::fmt::{self, Write as _};

use crate::clock::decimal;

/// The type of the records `AppArmor` says its decisions in:
/// `AUDIT_AVC` (`include/uapi/linux/audit.h`).
pub const AUDIT_AVC: u32 = 1400;

/// The types some kernels say `AppArmor`'s records in instead, from
/// `AUDIT_APPARMOR_AUDIT`: read as [`AUDIT_AVC`]'s are.
pub const APPARMOR_TYPES: std::ops::RangeInclusive<u32> = 1500..=1599;

/// The type a program's own refusal is recorded in: `AUDIT_USER_AVC`
/// (`include/uapi/linux/audit.h`).
pub const USER_AVC: u32 = 1107;

/// The type of the record the kernel makes where a seccomp filter's
/// answer to a system call is to be logged -- a process ended by its filter,
/// or an answer the filter flagged to log: `AUDIT_SECCOMP`
/// (`include/uapi/linux/audit.h`, `kernel/seccomp.c`'s `seccomp_log`). Its
/// fields name the process and the call; no reader here reads them.
pub const AUDIT_SECCOMP: u32 = 1326;

/// `AppArmor`'s verdicts that refuse: `DENIED`, what was asked was refused;
/// `KILLED`, refused, and the process ended too.
pub const REFUSING: [&str; 2] = ["DENIED", "KILLED"];

/// Where a `USER_AVC` record's text from the program begins, after the
/// kernel's own fields: it runs to the record's end, closed by `'`.
const MESSAGE_OPENS: &str = " msg='";

/// What the kernel writes before a record it prints to its log.
const PRINTED: &str = "audit: ";

/// The record's own fields where the kernel's log says them: after
/// `type=<type> `.
const STAMP_OPENS: &str = "audit(";

/// The fields `AppArmor` writes by `audit_log_untrustedstring`, and so
/// in hexadecimal where they would not read back quoted.
const UNTRUSTED: &[&str] = &[
    "profile",
    "label",
    "namespace",
    "name",
    "comm",
    "target",
    "peer",
    "exe",
];

/// The fields every refusal shares, which [`Refusal::object`] passes over
/// when it names what was refused.
const COMMON: &[&str] = &[
    "apparmor",
    "operation",
    "class",
    "profile",
    "label",
    "namespace",
    "name",
    "pid",
    "comm",
    "requested_mask",
    "denied_mask",
    "fsuid",
    "ouid",
    "info",
    "error",
];

/// A record's identity: when the kernel made it, to the millisecond, and
/// its serial in this boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stamp {
    /// Seconds since the epoch, by the kernel's clock as it made the record.
    pub seconds: u64,
    /// Milliseconds past them.
    pub millis: u16,
    /// The record's serial in this boot, from one.
    pub serial: u64,
}

impl fmt::Display for Stamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "audit({}.{:03}:{})",
            self.seconds, self.millis, self.serial
        )
    }
}

/// One record of the kernel's audit subsystem: one of the records of the
/// event its stamp names, told from the others by its type and its fields
/// -- a refusal's `AUDIT_AVC`, and with auditing on the `SYSCALL`, `PATH`
/// and `PROCTITLE` records of the same call, share a stamp. Ordered by its
/// stamp first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Record {
    /// The event's identity.
    pub stamp: Stamp,
    /// Its type: what kind of record it is (`include/uapi/linux/audit.h`).
    pub kind: u32,
    /// Its fields, as the kernel wrote them.
    pub body: String,
}

/// Why a text that says it is a record of the kernel's, or a field of one,
/// does not read as one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// Not `type=<type> audit(<seconds>.<millis>:<serial>): `.
    #[error("its head is not type=<type> audit(<seconds>.<millis>:<serial>): {0}")]
    Head(String),
    /// A field that is no `<name>=<value>`.
    #[error("a field is no name=value: {0}")]
    Field(String),
    /// A quoted value whose quote is never closed.
    #[error("a quoted value is never closed: {0}")]
    Unclosed(String),
    /// An unquoted value of a field the kernel writes in hexadecimal that
    /// is no hexadecimal.
    #[error("{name}={value} is neither quoted nor hexadecimal")]
    Encoding {
        /// The field.
        name: String,
        /// What stands there.
        value: String,
    },
    /// A record of `AppArmor`'s type without `AppArmor`'s verdict, or a
    /// `USER_AVC` without the program's text.
    #[error("a record of type {kind} without AppArmor's verdict: {body}")]
    NoVerdict {
        /// Its type.
        kind: u32,
        /// Its fields.
        body: String,
    },
}

impl Record {
    /// A line of the kernel's log -- a journal entry's message, or a line of
    /// the serial console from the text the kernel printed onwards --
    /// read as the record `kauditd` printed: none where it is no audit
    /// record, an error where it says it is one and is not.
    #[must_use]
    pub fn printed(line: &str) -> Option<Result<Self, Unreadable>> {
        let rest = line.strip_prefix(PRINTED)?.strip_prefix("type=")?;
        Some(Self::headed(rest))
    }

    /// The records the kernel printed on `line`, a line of a console as it
    /// came: each read from its stamp, `[<seconds>.<micros>] audit: type=`,
    /// to the carriage return that ends it, wherever the stamp stands. The
    /// kernel prints a record in one piece, while what another writer drew
    /// before it may stand unended -- a status systemd drew, an escape
    /// sequence the record cut short, which takes the stamp's bracket for
    /// its own end. A stamp inside a line the console began with the
    /// kernel's time is that line's text, never a record: a record's own
    /// fields, or a line journald forwarded (`<name>[<pid>]: `).
    pub fn stamped(line: &str) -> impl Iterator<Item = Result<Self, Unreadable>> + '_ {
        let mut from = 0;
        std::iter::from_fn(move || {
            while let Some(at) = line.get(from..)?.find('[') {
                let opened = from + at;
                from = opened + 1;
                let begun = line.get(..opened)?.rfind('\r').map_or(0, |at| at + 1);
                let before = crate::console::without_escapes(line.get(begun..opened)?);
                if after_the_time(before.trim_start()).is_some() {
                    // The rest of that line is its text too.
                    let rest = line.get(opened..)?;
                    from = opened + rest.find('\r').unwrap_or(rest.len());
                    continue;
                }
                let Some(after) = line.get(opened..).and_then(after_the_time) else {
                    continue;
                };
                let ends = after.find('\r').unwrap_or(after.len());
                let Some(read) = after.get(..ends).and_then(Self::printed) else {
                    continue;
                };
                from = line.len() - after.len() + ends;
                return Some(read);
            }
            None
        })
    }

    /// The record after `type=`: `<type> audit(<seconds>.<millis>:<serial>):
    /// <fields>`.
    fn headed(rest: &str) -> Result<Self, Unreadable> {
        let head = || Unreadable::Head(rest.to_owned());
        let (kind, after) = rest.split_once(' ').ok_or_else(head)?;
        let kind = decimal(kind).ok_or_else(head)?;
        let after = after.strip_prefix(STAMP_OPENS).ok_or_else(head)?;
        let (stamp, body) = after.split_once("):").ok_or_else(head)?;
        let (time, serial) = stamp.split_once(':').ok_or_else(head)?;
        let (seconds, millis) = time.split_once('.').ok_or_else(head)?;
        if millis.len() != 3 {
            return Err(head());
        }
        let stamp = Stamp {
            seconds: decimal(seconds).ok_or_else(head)?,
            millis: decimal(millis).ok_or_else(head)?,
            serial: decimal(serial).ok_or_else(head)?,
        };
        Ok(Self {
            kind,
            stamp,
            body: body.trim().to_owned(),
        })
    }

    /// An entry of the journal's `audit` transport: its `_AUDIT_TYPE`,
    /// `_AUDIT_ID` -- the serial -- `_SOURCE_REALTIME_TIMESTAMP` -- the
    /// record's time in microseconds, which journald makes of its seconds and
    /// milliseconds -- and its `MESSAGE`, the type's name before the fields.
    ///
    /// # Errors
    ///
    /// [`Unreadable::Head`] where a number is no number, or the time is not
    /// one the kernel's stamp makes.
    pub fn journalled(
        kind: &str,
        serial: &str,
        microseconds: &str,
        message: &str,
    ) -> Result<Self, Unreadable> {
        let head = || Unreadable::Head(format!("{kind} {serial} {microseconds}"));
        let microseconds: u64 = decimal(microseconds).ok_or_else(head)?;
        if !microseconds.is_multiple_of(1000) {
            return Err(head());
        }
        let stamp = Stamp {
            seconds: microseconds / 1_000_000,
            millis: u16::try_from(microseconds % 1_000_000 / 1000).map_err(|_| head())?,
            serial: decimal(serial).ok_or_else(head)?,
        };
        Ok(Self {
            kind: decimal(kind).ok_or_else(head)?,
            stamp,
            body: message
                .split_once(' ')
                .map_or("", |(_, fields)| fields)
                .trim()
                .to_owned(),
        })
    }

    /// Whether the record is of the types `AppArmor` says its decisions in.
    #[must_use]
    pub fn of_apparmor_s_type(&self) -> bool {
        self.kind == AUDIT_AVC || APPARMOR_TYPES.contains(&self.kind)
    }

    /// The refusal the record is: none where it is of another type or
    /// `AppArmor` refused nothing in it.
    ///
    /// # Errors
    ///
    /// A record of `AppArmor`'s types that does not read as its record, or
    /// a `USER_AVC` whose text does not.
    pub fn refusal(&self) -> Result<Option<Refusal>, Unreadable> {
        let no_verdict = || Unreadable::NoVerdict {
            kind: self.kind,
            body: self.body.clone(),
        };
        let text = if self.kind == USER_AVC {
            let Some((_, message)) = self.body.split_once(MESSAGE_OPENS) else {
                return Err(no_verdict());
            };
            if !message.contains("apparmor=") {
                return Ok(None);
            }
            message
        } else if self.of_apparmor_s_type() {
            self.body.as_str()
        } else {
            return Ok(None);
        };
        // `AppArmor` writes its verdict first: one that refuses nothing is
        // no refusal, whatever follows -- a record printk cut at its line's
        // most, a thousand and some bytes, among it.
        if let Some(verdict) = leading_verdict(text)
            && !REFUSING.contains(&verdict)
        {
            return Ok(None);
        }
        let fields = if self.kind == USER_AVC {
            Fields::read(text.strip_suffix('\'').ok_or_else(no_verdict)?)?
        } else {
            Fields::read(text)?
        };
        let verdict = fields.first_named("apparmor").ok_or_else(no_verdict)?;
        if !REFUSING.contains(&verdict) {
            return Ok(None);
        }
        Ok(Some(Refusal {
            stamp: self.stamp,
            fields,
        }))
    }
}

/// A record's fields, in the order the kernel wrote them, each read back to
/// the text it was.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fields(pub Vec<(String, String)>);

impl Fields {
    /// The fields of `body`, a record's text after its stamp.
    ///
    /// # Errors
    ///
    /// A field that is no `name=value`, a quote never closed, or a field
    /// the kernel writes in hexadecimal that is neither quoted nor that.
    pub fn read(body: &str) -> Result<Self, Unreadable> {
        let mut fields = Vec::new();
        let mut rest = body.trim_start_matches(' ');
        while !rest.is_empty() {
            let (name, after) = rest
                .split_once('=')
                .filter(|(name, _)| !name.is_empty() && !name.contains(' '))
                .ok_or_else(|| Unreadable::Field(rest.to_owned()))?;
            let (value, after) = if let Some(quoted) = after.strip_prefix('"') {
                let (value, after) = quoted
                    .split_once('"')
                    .ok_or_else(|| Unreadable::Unclosed(rest.to_owned()))?;
                (value.to_owned(), after)
            } else {
                let (value, after) = after.split_once(' ').unwrap_or((after, ""));
                let value = if UNTRUSTED.contains(&name) {
                    unhexed(value).ok_or_else(|| Unreadable::Encoding {
                        name: name.to_owned(),
                        value: value.to_owned(),
                    })?
                } else {
                    value.to_owned()
                };
                (value, after)
            };
            fields.push((name.to_owned(), value));
            rest = after.trim_start_matches(' ');
        }
        Ok(Self(fields))
    }

    /// The value of the first field named `name`.
    #[must_use]
    pub fn first_named(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(named, _)| named == name)
            .map(|(_, value)| value.as_str())
    }
}

/// `AppArmor`'s refusal: a record whose verdict is `DENIED` or `KILLED`.
/// Ordered by its stamp first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Refusal {
    /// The record's identity.
    pub stamp: Stamp,
    /// Its fields.
    pub fields: Fields,
}

impl Refusal {
    /// The profile that refused -- or the label, where the process ran
    /// under a stack of profiles.
    #[must_use]
    pub fn profile(&self) -> &str {
        self.fields
            .first_named("profile")
            .or_else(|| self.fields.first_named("label"))
            .unwrap_or("-")
    }

    /// What was asked: `open`, `exec`, `capable`, `connect` and the rest
    /// of `AppArmor`'s operations.
    #[must_use]
    pub fn operation(&self) -> &str {
        self.fields.first_named("operation").unwrap_or("-")
    }

    /// The object's name -- a path, for a file -- where the record has one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.fields.first_named("name")
    }

    /// What was refused: the object's name, or else every field the
    /// record holds beyond those all refusals share -- a capability's
    /// name, a socket's family, a signal and its peer.
    #[must_use]
    pub fn object(&self) -> String {
        self.name().map_or_else(
            || {
                self.fields
                    .0
                    .iter()
                    .filter(|(name, _)| !COMMON.contains(&name.as_str()))
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            },
            str::to_owned,
        )
    }

    /// The refusal said in a line, without its profile, which a reader
    /// groups refusals by: the operation and what it was asked of, the
    /// masks asked and refused, the command and its process, the stamp.
    #[must_use]
    pub fn said(&self) -> String {
        let mut line = format!("{} {}", self.operation(), self.object());
        let masks = (
            self.fields.first_named("requested_mask"),
            self.fields.first_named("denied_mask"),
        );
        if let (Some(requested), Some(denied)) = masks {
            let _ = write!(line, " (asked {requested}, refused {denied})");
        }
        if let Some(command) = self.fields.first_named("comm") {
            let _ = write!(
                line,
                " by {command} ({})",
                self.fields.first_named("pid").unwrap_or("-")
            );
        }
        if let Some(info) = self.fields.first_named("info") {
            let _ = write!(line, ": {info}");
        }
        let _ = write!(line, " at {}", self.stamp);
        line
    }

    /// Whether it is the refusal `provoked` declares.
    #[must_use]
    pub fn is(&self, provoked: &Provoked) -> bool {
        self.profile() == provoked.profile
            && self.operation() == provoked.operation
            && self.name() == provoked.name.as_deref()
    }
}

/// The refusal a breaker provokes: the profile that refuses, the
/// operation, and the object's name where the record names one -- a path,
/// exactly. A breaker whose break is a refusal declares it, and the
/// breaking run excuses exactly that refusal while the breaker is broken,
/// and holds the breaker wrong where it never came (roadmap M4.97).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Provoked {
    /// The profile that refuses, as the record names it.
    pub profile: String,
    /// The operation it refuses.
    pub operation: String,
    /// The object's name, where the record names one: none for an
    /// operation on no named object, such as `capable`.
    pub name: Option<String>,
}

impl Provoked {
    /// What stands in the breakers file for no name.
    pub const NO_NAME: &'static str = "-";

    /// Its three fields as the breakers file holds them, the name `-` where
    /// there is none.
    #[must_use]
    pub fn fields(&self) -> [&str; 3] {
        [
            &self.profile,
            &self.operation,
            self.name.as_deref().unwrap_or(Self::NO_NAME),
        ]
    }

    /// Read from the breakers file's three fields.
    #[must_use]
    pub fn of(profile: &str, operation: &str, name: &str) -> Self {
        Self {
            profile: profile.to_owned(),
            operation: operation.to_owned(),
            name: (name != Self::NO_NAME).then(|| name.to_owned()),
        }
    }
}

impl fmt::Display for Provoked {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} refusing {} {}",
            self.profile,
            self.operation,
            self.name.as_deref().unwrap_or(Self::NO_NAME)
        )
    }
}

/// Whether `line` is the kernel's word that it lost records or lines:
/// `audit_log_lost`'s notice (`audit: audit_lost=<count> ...`),
/// `audit_log_start`'s of a full backlog (`audit: audit_backlog=...`), the
/// printk rate limit's of records `kauditd` did not print
/// (`kauditd_printk_skb: <count> callbacks suppressed`), or a console's of
/// lines it could not keep up with (`** <count> printk messages dropped **`,
/// `kernel/printk/printk.c`, `console_prepend_dropped`).
#[must_use]
pub fn lost(line: &str) -> bool {
    line.strip_prefix(PRINTED)
        .is_some_and(|rest| rest.starts_with("audit_lost=") || rest.starts_with("audit_backlog="))
        || line
            .strip_prefix("kauditd_printk_skb: ")
            .is_some_and(|rest| rest.ends_with(" callbacks suppressed"))
        || line
            .strip_prefix("** ")
            .is_some_and(|rest| rest.ends_with(" printk messages dropped **"))
}

/// Whether `message`, a driver message of journald's, says it missed lines
/// of the kernel's log: overwritten before it read them (systemd 257,
/// `journald-kmsg.c`, its one driver message of the kind).
#[must_use]
pub fn journald_missed_kernel_lines(message: &str) -> bool {
    message.starts_with("Missed ") && message.ends_with(" kernel messages")
}

/// Whether a line says what a record of a refusal says, `apparmor="DENIED"`
/// or `apparmor="KILLED"`: what a reader names where the line is not the
/// kernel's record, or does not read as one.
#[must_use]
pub fn looks_like_a_refusal(line: &str) -> bool {
    REFUSING
        .iter()
        .any(|verdict| line.contains(&format!("apparmor=\"{verdict}\"")))
}

/// `refusals` said a line each, under the profile that refused, profiles in
/// order: `profile <profile>:` and each refusal of it below, indented.
#[must_use]
pub fn by_profile<'a>(refusals: impl IntoIterator<Item = &'a Refusal>) -> String {
    let mut grouped: std::collections::BTreeMap<&str, Vec<String>> =
        std::collections::BTreeMap::new();
    for refusal in refusals {
        grouped
            .entry(refusal.profile())
            .or_default()
            .push(refusal.said());
    }
    let mut said = String::new();
    for (profile, lines) in grouped {
        let _ = write!(said, "\nprofile {profile}:");
        for line in lines {
            let _ = write!(said, "\n  {line}");
        }
    }
    said
}

/// How the test daemon begins its word that a breaker's declared refusal
/// never came while it was broken: the breaker did not break as it says,
/// and is held wrong -- by the daemon's own breaking run and by the command
/// line's, which reads it on the daemon's line (`mended <id>\t<why>`).
pub const NEVER_PROVOKED: &str = "AppArmor never refused what the breaker declares: ";

/// How the test daemon begins its word that the refusals of a breaker's
/// window could not be read: what the breaker did is unknown, which is no
/// verdict on it.
pub const REFUSALS_UNREAD: &str = "the refusals of its window could not be read: ";

/// What the kernel prints of itself first, at the level of its audit
/// records (`KERN_NOTICE`, `init/main.c`'s banner): a console that shows it
/// shows every audit record too.
const BANNER: &str = "Linux version ";

/// What a machine's console showed of the kernel's audit records over its
/// boots -- a serial line, which shows the kernel's lines as it prints them
/// and whatever else anything writes to the console -- read by
/// [`Console::read`].
///
/// A line is the kernel's where the console begins it with the kernel's
/// time, `[<seconds>.<micros>] `, as it was last begun -- after its last
/// carriage return, escape sequences gone ([`crate::console`]) -- or where
/// the kernel's time follows a status systemd drew there and did not end
/// (`[  *** ] A start job is running ...`), which the kernel's line then
/// continues. A line journald forwarded to the console is timed too, but
/// its text begins with its writer's name and process (`<name>[<pid>]: `):
/// never a record of the kernel's, whatever it says after.
///
/// A record is read at its stamp wherever it stands in a line
/// ([`Record::stamped`]): systemd's status and the kernel's records share
/// the console, and a record may begin where a status stands unended, its
/// escape sequence cut short.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Console {
    /// Whether the console showed any line of the kernel's.
    pub kernel: bool,
    /// Whether it showed the kernel's banner: the level of its audit records.
    pub banner: bool,
    /// The records it showed, each once.
    pub records: std::collections::BTreeSet<Record>,
    /// Why a line that says it is a record does not read as one.
    pub unreadable: Vec<Unreadable>,
    /// The kernel's words that it lost records or lines ([`lost`]).
    pub losses: Vec<String>,
}

impl Console {
    /// The console that said `said`.
    #[must_use]
    pub fn read(said: &str) -> Self {
        let mut console = Self::default();
        for line in said.lines() {
            for read in Record::stamped(line) {
                console.kernel = true;
                match read {
                    Ok(record) => {
                        console.records.insert(record);
                    }
                    Err(why) => console.unreadable.push(why),
                }
            }
            let Some(text) = kernel_s_text(line) else {
                continue;
            };
            console.kernel = true;
            console.banner |= text.starts_with(BANNER);
            if lost(&text) {
                console.losses.push(text);
            }
        }
        console
    }

    /// What fails a test whose machine's console this is, a line each:
    /// `AppArmor`'s refusals, under the profile that refused; each record
    /// that does not read; each word of loss; and where the console shows
    /// the kernel's notices -- its banner -- each serial of its records
    /// missing, none at all among them; where it shows the kernel's lines
    /// and not its notices, that its records could not be read. None, where
    /// nothing fails.
    #[must_use]
    pub fn failures(&self) -> Vec<String> {
        self.failures_provoked(None, &[])
    }

    /// [`Self::failures`], where the test provokes the refusals of the
    /// profile `provoked` names -- a profile made to refuse its own
    /// service: each of them excused, and none of them at all a failure,
    /// as the provocation did not happen -- and may provoke each refusal
    /// `excused` declares, which is excused where it came and wanted
    /// nowhere: the kernel's record of a start systemd refuses for want of
    /// its profile, which it does not make every time. Every other refusal
    /// fails as ever.
    #[must_use]
    pub fn failures_provoked(&self, provoked: Option<&str>, excused: &[Provoked]) -> Vec<String> {
        let mut refusals = Vec::new();
        let mut failures = Vec::new();
        let mut wanted = 0_usize;
        for record in &self.records {
            match record.refusal() {
                Ok(Some(refusal)) if excused.iter().any(|declared| refusal.is(declared)) => {}
                Ok(Some(refusal)) if Some(refusal.profile()) == provoked => wanted += 1,
                Ok(Some(refusal)) => refusals.push(refusal),
                Ok(None) => {}
                Err(why) => failures.push(format!("a record is unreadable: {why}")),
            }
        }
        if let Some(profile) = provoked
            && wanted == 0
        {
            failures.push(format!(
                "no refusal of the profile {profile}, which the test provokes, is on the console"
            ));
        }
        if !refusals.is_empty() {
            failures.insert(
                0,
                format!(
                    "AppArmor refused, on the serial line:{}",
                    by_profile(&refusals)
                ),
            );
        }
        failures.extend(
            self.unreadable
                .iter()
                .map(|why| format!("a record is unreadable: {why}")),
        );
        failures.extend(
            self.losses
                .iter()
                .map(|line| format!("the kernel said: {line}")),
        );
        let serials: std::collections::BTreeSet<u64> = self
            .records
            .iter()
            .map(|record| record.stamp.serial)
            .collect();
        if self.banner && !serials.contains(&1) {
            failures.push(
                "the console shows the kernel's notices and not its first audit record, which \
                 it makes as its audit subsystem starts: its records were not read"
                    .to_owned(),
            );
        }
        if self.banner {
            failures.extend(missing(&serials).iter().map(|run| {
                let runs = if run.start() == run.end() {
                    run.start().to_string()
                } else {
                    format!("{} to {}", run.start(), run.end())
                };
                format!("the kernel's audit records {runs} are not on the console: lost")
            }));
        }
        if self.kernel && !self.banner {
            failures.push(
                "the console shows the kernel's lines and not its notices, which its audit \
                 records are printed at (a loglevel below 6): no refusal on it could be read"
                    .to_owned(),
            );
        }
        failures
    }
}

/// The kernel's text in `line`, a line of a console: as the line was last
/// begun -- after its last carriage return, escape sequences gone -- the
/// text after the kernel's time where the line begins with it, or after the
/// first time that follows a status systemd drew and did not end. None for
/// a line that is not the kernel's.
#[must_use]
pub fn kernel_s_text(line: &str) -> Option<String> {
    let line = line.trim_end_matches('\r');
    let begun = line.rsplit('\r').next().unwrap_or(line);
    let plain = crate::console::without_escapes(begun);
    let plain = plain.trim_start();
    if let Some(text) = after_the_time(plain) {
        return Some(text.to_owned());
    }
    let after = plain.get(systemd_s_status(plain)?..)?;
    after
        .match_indices('[')
        .find_map(|(at, _)| after_the_time(after.get(at..)?))
        .map(str::to_owned)
}

/// The text after the kernel's time `[<seconds>.<micros>] ` that `text`
/// begins with.
fn after_the_time(text: &str) -> Option<&str> {
    let (time, rest) = text.strip_prefix('[')?.split_once(']')?;
    let (seconds, fraction) = time.trim_start().split_once('.')?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    let rest = rest.strip_prefix(' ')?;
    (digits(seconds) && digits(fraction)).then(|| rest.trim_start())
}

/// Where the status systemd draws at a line's start ends -- `[  OK  ]`,
/// `[FAILED]`, `[  *** ]` and the rest, six characters of capitals, stars
/// and spaces in brackets -- where `text` begins with one.
fn systemd_s_status(text: &str) -> Option<usize> {
    let inside = text.strip_prefix('[')?.get(..6)?;
    let drawn = inside
        .bytes()
        .all(|byte| byte.is_ascii_uppercase() || byte == b'*' || byte == b' ');
    (drawn && text.get(7..8) == Some("]")).then_some(8)
}

/// The runs of serials missing from `serials` between one and the highest
/// of them: the records the kernel made in this boot and no reader saw,
/// records of one event sharing a serial. Found in one pass over the
/// serials seen, however far apart they lie.
#[must_use]
pub fn missing(serials: &std::collections::BTreeSet<u64>) -> Vec<std::ops::RangeInclusive<u64>> {
    let mut runs = Vec::new();
    let mut next = 1_u64;
    for &serial in serials {
        if serial > next {
            runs.push(next..=serial - 1);
        }
        next = next.max(serial.saturating_add(1));
    }
    runs
}

/// The verdict a text of `AppArmor`'s fields begins with, `apparmor="<verdict>"`,
/// where it begins so.
fn leading_verdict(text: &str) -> Option<&str> {
    text.strip_prefix("apparmor=\"")?
        .split_once('"')
        .map(|(verdict, _)| verdict)
}

/// The text whose bytes `value` writes in hexadecimal, two digits a byte,
/// by the workspace's one codec.
fn unhexed(value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    let bytes = atomos_hexadecimal::decode_either_case::<Vec<u8>>(value).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{
        Fields, Provoked, Record, Stamp, Unreadable, by_profile, looks_like_a_refusal, lost,
        missing,
    };

    /// A refusal as Debian's 6.12 kernel prints it to its log.
    const DENIED: &str = "audit: type=1400 audit(1798123974.596:41): apparmor=\"DENIED\" \
                          operation=\"open\" class=\"file\" profile=\"/usr/sbin/unbound\" \
                          name=\"/etc/shadow\" pid=812 comm=\"unbound\" requested_mask=\"r\" \
                          denied_mask=\"r\" fsuid=104 ouid=0";

    fn printed(line: &str) -> Record {
        Record::printed(line)
            .expect("an audit record")
            .expect("readable")
    }

    /// The fields as the kernel writes them (`audit_log_untrustedstring`):
    /// a value of `UNTRUSTED` quoted where it holds no quote, space,
    /// control character or byte above `~`, else hexadecimal; any other
    /// quoted.
    fn written(fields: &[(String, String)]) -> String {
        fields
            .iter()
            .map(|(name, value)| {
                let plain = value
                    .bytes()
                    .all(|byte| byte != b'"' && (0x21..=0x7e).contains(&byte));
                if super::UNTRUSTED.contains(&name.as_str()) && !plain {
                    let hex = atomos_hexadecimal::encode_upper(value);
                    format!("{name}={hex}")
                } else {
                    format!("{name}=\"{value}\"")
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Verifies: M4.97 (one parser of the kernel's record). Technique:
    /// partition over record kinds. Oracle: `kernel/audit.c`'s stamp and
    /// `security/apparmor/audit.c`'s fields.
    #[test]
    fn a_refusal_reads_as_its_profile_operation_object_masks_and_command() {
        let record = printed(DENIED);
        assert_eq!(record.kind, 1400);
        assert_eq!(
            record.stamp,
            Stamp {
                seconds: 1_798_123_974,
                millis: 596,
                serial: 41
            }
        );
        let refusal = record.refusal().expect("readable").expect("a refusal");
        assert_eq!(refusal.profile(), "/usr/sbin/unbound");
        assert_eq!(refusal.operation(), "open");
        assert_eq!(refusal.name(), Some("/etc/shadow"));
        assert_eq!(
            refusal.said(),
            "open /etc/shadow (asked r, refused r) by unbound (812) at \
             audit(1798123974.596:41)"
        );
        // A refusal that also ended the process is a refusal too.
        let killed = printed(&DENIED.replace("DENIED", "KILLED"));
        assert!(killed.refusal().expect("readable").is_some());
    }

    /// Verifies: M4.97. Technique: partition over verdicts and types.
    /// Oracle: `AppArmor`'s verdict words (`security/apparmor/audit.c`
    /// `audit_mode_names`/`aa_audit_type`): only DENIED and KILLED refuse.
    #[test]
    fn what_refused_nothing_or_is_no_apparmor_record_is_no_refusal() {
        for verdict in ["ALLOWED", "AUDIT", "STATUS", "HINT", "ERROR"] {
            let record = printed(&DENIED.replace("DENIED", verdict));
            assert_eq!(record.refusal(), Ok(None), "{verdict}");
        }
        // IMA's measurement, of another type: no refusal, its fields unread.
        let measured = printed(
            "audit: type=1807 audit(1798123974.596:2): action=measure func=KEXEC_KERNEL_CHECK \
             res=1",
        );
        assert_eq!(measured.refusal(), Ok(None));
        // A record of AppArmor's type without its verdict: unreadable, so
        // that no reader passes it over.
        let other = printed("audit: type=1400 audit(1798123974.596:3): operation=\"open\"");
        assert!(matches!(
            other.refusal(),
            Err(Unreadable::NoVerdict { kind: 1400, .. })
        ));
        // A record printk cut at its line's most: its verdict, first, is
        // read all the same -- no refusal where it refuses nothing, and
        // unreadable where it refuses.
        let cut = "audit: type=1400 audit(1.000:5): apparmor=\"STATUS\" operation=\"profile_load\" \
                   name=\"/usr/lib/a-very-lo";
        assert_eq!(printed(cut).refusal(), Ok(None));
        assert!(matches!(
            printed(&cut.replace("STATUS", "DENIED")).refusal(),
            Err(Unreadable::Unclosed(_))
        ));
        // A verdict after other fields is read all the same.
        let later = "audit: type=1400 audit(1.000:6): operation=\"open\" apparmor=\"ALLOWED\"";
        assert_eq!(printed(later).refusal(), Ok(None));
        assert!(
            printed(&later.replace("ALLOWED", "DENIED"))
                .refusal()
                .expect("readable")
                .is_some()
        );
        // The range from 1500, read as 1400 is.
        let ranged = printed(&DENIED.replace("type=1400", "type=1503"));
        assert!(ranged.refusal().expect("readable").is_some());
        // A line of the log that is no audit record.
        assert_eq!(
            Record::printed("audit: initializing netlink subsys (disabled)"),
            None
        );
        assert_eq!(Record::printed("Linux version 6.12.0"), None);
    }

    /// Verifies: M4.97. Technique: boundary over a record's head (a
    /// truncated one, the millisecond's width). Oracle: `kernel/audit.c`,
    /// `audit(%llu.%03lu:%u): `.
    #[test]
    fn a_head_cut_short_or_misshapen_is_unreadable() {
        for line in [
            "audit: type=1400",
            "audit: type=x audit(1.000:1): apparmor=\"DENIED\"",
            "audit: type=1400 audit(1.000:1",
            "audit: type=1400 audit(1.00:1): apparmor=\"DENIED\"",
            "audit: type=1400 audit(1:1): apparmor=\"DENIED\"",
            "audit: type=1400 audit(1.000:): apparmor=\"DENIED\"",
            "audit: type=1400 audit(1.000:-1): apparmor=\"DENIED\"",
            "audit: type=1400 audit(.000:1): apparmor=\"DENIED\"",
            "audit: type=1400 (1.000:1): apparmor=\"DENIED\"",
        ] {
            assert!(
                matches!(Record::printed(line), Some(Err(Unreadable::Head(_)))),
                "{line}"
            );
        }
        // A record with no fields after its stamp is read, and has none.
        let bare = printed("audit: type=1400 audit(1.000:1):");
        assert_eq!(bare.body, "");
        assert!(matches!(bare.refusal(), Err(Unreadable::NoVerdict { .. })));
    }

    /// Verifies: M4.97. Technique: boundary over the value's encodings.
    /// Oracle: `kernel/audit.c` `audit_log_untrustedstring` (hexadecimal
    /// where `audit_string_contains_control`) and the quoted literals of
    /// `security/apparmor/audit.c`.
    #[test]
    fn a_value_reads_back_quoted_hexadecimal_or_plain_and_a_misshapen_one_is_unreadable() {
        // A path with a space, hexadecimal; info, quoted with spaces; a
        // number, plain; an empty quoted value.
        let fields = Fields::read(
            "apparmor=\"DENIED\" operation=\"open\" info=\"Failed name lookup - disconnected \
             path\" error=-13 profile=\"\" name=2F746D702F6120622F63 comm=6D79206170702E",
        )
        .expect("readable");
        assert_eq!(fields.first_named("name"), Some("/tmp/a b/c"));
        assert_eq!(fields.first_named("comm"), Some("my app."));
        assert_eq!(
            fields.first_named("info"),
            Some("Failed name lookup - disconnected path")
        );
        assert_eq!(fields.first_named("error"), Some("-13"));
        assert_eq!(fields.first_named("profile"), Some(""));
        assert_eq!(fields.first_named("missing"), None);
        for (body, unreadable) in [
            (
                "name=2F7",
                Unreadable::Encoding {
                    name: "name".to_owned(),
                    value: "2F7".to_owned(),
                },
            ),
            (
                "name=/etc",
                Unreadable::Encoding {
                    name: "name".to_owned(),
                    value: "/etc".to_owned(),
                },
            ),
            (
                "comm=",
                Unreadable::Encoding {
                    name: "comm".to_owned(),
                    value: String::new(),
                },
            ),
            (
                "name=\"/etc",
                Unreadable::Unclosed("name=\"/etc".to_owned()),
            ),
            ("apparmor", Unreadable::Field("apparmor".to_owned())),
            ("=x", Unreadable::Field("=x".to_owned())),
            ("a b=c", Unreadable::Field("a b=c".to_owned())),
        ] {
            assert_eq!(Fields::read(body), Err(unreadable), "{body}");
        }
        // The longest name a path may have, 4095 bytes, in hexadecimal.
        let long = format!("/{}", "a".repeat(4094));
        let hex = atomos_hexadecimal::encode_upper(format!("{long} "));
        let read = Fields::read(&format!("name={hex}")).expect("readable");
        assert_eq!(read.first_named("name"), Some(format!("{long} ").as_str()));
    }

    /// Verifies: M4.97. Technique: partition over objects. Oracle: the
    /// callbacks of security/apparmor (capability, network, signal) name
    /// their object in fields of their own.
    #[test]
    fn an_operation_on_no_path_is_named_by_its_own_fields() {
        let capable = printed(
            "audit: type=1400 audit(1.000:7): apparmor=\"DENIED\" operation=\"capable\" \
             class=\"cap\" profile=\"atomos-x\" pid=5 comm=\"x\" capability=12 \
             capname=\"net_admin\"",
        )
        .refusal()
        .expect("readable")
        .expect("a refusal");
        assert_eq!(capable.name(), None);
        assert_eq!(capable.object(), "capability=12 capname=net_admin");
        assert_eq!(
            capable.said(),
            "capable capability=12 capname=net_admin by x (5) at audit(1.000:7)"
        );
        // Under a stack of profiles the record names a label.
        let labelled = printed(
            "audit: type=1400 audit(1.000:8): apparmor=\"DENIED\" operation=\"open\" \
             label=\"a//&b\" name=\"/x\" info=\"no\"",
        )
        .refusal()
        .expect("readable")
        .expect("a refusal");
        assert_eq!(labelled.profile(), "a//&b");
        assert_eq!(labelled.said(), "open /x: no at audit(1.000:8)");
        let bare = printed("audit: type=1400 audit(1.000:9): apparmor=\"DENIED\"")
            .refusal()
            .expect("readable")
            .expect("a refusal");
        assert_eq!((bare.profile(), bare.operation()), ("-", "-"));
    }

    /// Verifies: M4.97 (one record, two transports). Technique: partition
    /// over the journal's transports. Oracle: systemd 257 journald-audit.c
    /// (`_AUDIT_TYPE`, `_AUDIT_ID`, `_SOURCE_REALTIME_TIMESTAMP` of the
    /// seconds and milliseconds, the type's name before the fields).
    #[test]
    fn a_record_of_the_audit_transport_is_the_same_record_as_its_printed_line() {
        let journalled = Record::journalled(
            "1400",
            "41",
            "1798123974596000",
            &format!("AVC {}", DENIED.split_once("): ").expect("a body").1),
        )
        .expect("readable");
        assert_eq!(journalled, printed(DENIED));
        for (kind, serial, time) in [
            ("x", "41", "1798123974596000"),
            ("1400", "", "1798123974596000"),
            ("1400", "41", "1798123974596001"),
            ("1400", "41", "-1"),
        ] {
            assert!(
                matches!(
                    Record::journalled(kind, serial, time, "AVC apparmor=\"DENIED\""),
                    Err(Unreadable::Head(_))
                ),
                "{kind} {serial} {time}"
            );
        }
        // A message of the type's name alone has no fields.
        let bare = Record::journalled("1400", "1", "1000", "AVC").expect("readable");
        assert_eq!(bare.body, "");
    }

    /// Verifies: M4.97 (a breaker's declared refusal). Technique: partition
    /// over the three fields. Oracle: a declared refusal is exactly its
    /// profile, operation and name.
    #[test]
    fn a_declared_refusal_is_its_profile_operation_and_name_exactly() {
        let refusal = printed(DENIED)
            .refusal()
            .expect("readable")
            .expect("a refusal");
        let provoked = Provoked::of("/usr/sbin/unbound", "open", "/etc/shadow");
        assert!(refusal.is(&provoked));
        assert_eq!(
            provoked.fields(),
            ["/usr/sbin/unbound", "open", "/etc/shadow"]
        );
        assert_eq!(
            provoked.to_string(),
            "/usr/sbin/unbound refusing open /etc/shadow"
        );
        for other in [
            Provoked::of("/usr/sbin/other", "open", "/etc/shadow"),
            Provoked::of("/usr/sbin/unbound", "exec", "/etc/shadow"),
            Provoked::of("/usr/sbin/unbound", "open", "/etc/shadow2"),
            Provoked::of("/usr/sbin/unbound", "open", "-"),
        ] {
            assert!(!refusal.is(&other), "{other}");
        }
        let nameless = Provoked::of("p", "capable", "-");
        assert_eq!(nameless.name, None);
        assert_eq!(nameless.fields(), ["p", "capable", "-"]);
        assert_eq!(nameless.to_string(), "p refusing capable -");
    }

    /// Verifies: M4.97 (none lost unseen). Technique: partition over the
    /// kernel's notices of loss. Oracle: `kernel/audit.c` `audit_log_lost`
    /// and `audit_log_start`, and `lib/ratelimit.c`'s notice.
    #[test]
    fn the_kernel_s_notices_of_lost_records_are_told_apart() {
        for line in [
            "audit: audit_lost=3 audit_rate_limit=0 audit_backlog_limit=64",
            "audit: audit_backlog=65 > audit_backlog_limit=64",
            "kauditd_printk_skb: 7 callbacks suppressed",
        ] {
            assert!(lost(line), "{line}");
        }
        for line in [
            "audit: type=1400 audit(1.000:1): apparmor=\"DENIED\"",
            "net_ratelimit: 7 callbacks suppressed",
            "kauditd_printk_skb: 7",
            "audit: initializing netlink subsys (disabled)",
        ] {
            assert!(!lost(line), "{line}");
        }
    }

    /// Verifies: M4.97 (none lost unseen). Technique: boundary (none, one,
    /// a gap at the start, in the middle). Oracle: `kernel/audit.c`
    /// `audit_serial`: one more for each record, from one.
    #[test]
    fn the_serials_no_reader_saw_are_those_missing_from_one_to_the_highest() {
        let set = |serials: &[u64]| serials.iter().copied().collect::<BTreeSet<u64>>();
        assert_eq!(missing(&set(&[])), Vec::new());
        assert_eq!(missing(&set(&[1, 2, 3])), Vec::new());
        assert_eq!(missing(&set(&[2, 3])), vec![1..=1]);
        assert_eq!(missing(&set(&[1, 4, 6])), vec![2..=3, 5..=5]);
        // A serial as high as the kernel's counter goes is one run, read in
        // one step: nothing is counted one by one.
        assert_eq!(missing(&set(&[1, u64::MAX])), vec![2..=u64::MAX - 1]);
    }

    /// Verifies: M4.97 (a program's refusal by `AppArmor`'s profiles counts
    /// as the kernel's does). Technique: partition over `USER_AVC` texts (a
    /// refusal of `AppArmor`'s, an allowance, another module's, none).
    /// Oracle: `kernel/audit.c` `audit_receive_msg` (` msg='%.*s'` last)
    /// and dbus's `AppArmor` mediation (`bus/apparmor.c`).
    #[test]
    fn a_program_s_refusal_by_apparmor_s_profile_is_a_refusal_too() {
        // The sender's label holds a space, as the kernel writes it.
        let head = "audit: type=1107 audit(1798123974.700:9): pid=1 uid=0 auid=4294967295 \
                    ses=4294967295 subj=dbus-broker (enforce) msg=";
        let denied = printed(&format!(
            "{head}'apparmor=\"DENIED\" operation=\"dbus_method_call\" bus=\"system\" \
             path=\"/org/freedesktop/hostname1\" interface=\"org.freedesktop.hostname1\" \
             member=\"SetHostname\" mask=\"send\" name=\"org.freedesktop.hostname1\" pid=812 \
             label=\"atomos-x\" peer_pid=90 peer_label=\"unconfined\" exe=\"/usr/bin/dbus-broker\" \
             sauid=102 hostname=? addr=? terminal=?'"
        ))
        .refusal()
        .expect("readable")
        .expect("a refusal");
        assert_eq!(denied.profile(), "atomos-x");
        assert_eq!(denied.operation(), "dbus_method_call");
        assert_eq!(denied.name(), Some("org.freedesktop.hostname1"));
        let allowed = printed(&format!(
            "{head}'apparmor=\"ALLOWED\" operation=\"dbus_method_call\" label=\"atomos-x\"'"
        ));
        assert_eq!(allowed.refusal(), Ok(None));
        // Another security module's, which says no verdict of AppArmor's.
        let selinux = printed(&format!(
            "{head}'avc:  denied  {{ send_msg }} for msgtype=method_call'"
        ));
        assert_eq!(selinux.refusal(), Ok(None));
        // A text that names AppArmor and does not read as its fields.
        let misshapen = printed(&format!("{head}'xapparmor=\"DENIED\" a b'"));
        assert!(matches!(misshapen.refusal(), Err(Unreadable::Field(_))));
        let unnamed = printed(&format!("{head}'xapparmor=\"DENIED\"'"));
        assert!(matches!(
            unnamed.refusal(),
            Err(Unreadable::NoVerdict { kind: 1107, .. })
        ));
        for body in ["pid=1 uid=0", "pid=1 msg='apparmor=\"DENIED\""] {
            let unclosed = printed(&format!("audit: type=1107 audit(1.000:9): {body}"));
            assert!(
                matches!(
                    unclosed.refusal(),
                    Err(Unreadable::NoVerdict { kind: 1107, .. })
                ),
                "{body}"
            );
        }
    }

    /// Verifies: M4.97 (failure grouped by profile; a line that only looks
    /// like a refusal named). Technique: partition (two profiles, one of
    /// them twice; the two refusing verdicts and others). Oracle: roadmap
    /// M4.97, `AppArmor`'s verdict words.
    #[test]
    fn refusals_are_said_under_their_profile_and_a_refusal_s_words_are_told() {
        let refusal = |line: &str| {
            printed(line)
                .refusal()
                .expect("readable")
                .expect("a refusal")
        };
        let refusals = [
            refusal(&DENIED.replace(":41)", ":43)")),
            refusal(
                "audit: type=1400 audit(1.000:42): apparmor=\"DENIED\" operation=\"exec\" \
                 profile=\"a\" name=\"/bin/sh\"",
            ),
            refusal(DENIED),
        ];
        assert_eq!(
            by_profile(&refusals),
            "\nprofile /usr/sbin/unbound:\n  open /etc/shadow (asked r, refused r) by unbound \
             (812) at audit(1798123974.596:43)\n  open /etc/shadow (asked r, refused r) by \
             unbound (812) at audit(1798123974.596:41)\nprofile a:\n  exec /bin/sh at \
             audit(1.000:42)"
        );
        assert_eq!(by_profile(&[]), "");
        assert!(looks_like_a_refusal(DENIED));
        assert!(looks_like_a_refusal("x apparmor=\"KILLED\""));
        assert!(!looks_like_a_refusal("x apparmor=\"ALLOWED\""));
        assert!(!looks_like_a_refusal("apparmor=DENIED"));
    }

    /// Verifies: M4.97 (a console's lines read as the kernel's only where
    /// the kernel began them). Technique: partition over lines (the
    /// kernel's, ended by a carriage return; begun again after a redraw;
    /// after a status systemd drew and did not end; a status alone; a
    /// process's journald forwarded; a program's; times misshapen; a path
    /// that holds a time). Oracle: `[%5lu.%06lu] ` before the kernel's
    /// text (`kernel/printk/printk.c`), systemd's six-wide status.
    #[test]
    fn a_console_line_is_the_kernel_s_only_where_its_time_begins_it() {
        use super::kernel_s_text;
        let text = |line: &str| kernel_s_text(line);
        assert_eq!(
            text("[    1.234567] audit: x\r").as_deref(),
            Some("audit: x")
        );
        assert_eq!(
            text("half a line\r\u{1b}[K[    1.5] audit: x").as_deref(),
            Some("audit: x")
        );
        assert_eq!(
            text("[\u{1b}[0;32m  OK  \u{1b}[0m] Started x.[    2.0] audit: y").as_deref(),
            Some("audit: y")
        );
        assert_eq!(text("[  OK  ] Started x."), None);
        assert_eq!(
            text("[ 1.0] x[90]: [2.0] audit: x").as_deref(),
            Some("x[90]: [2.0] audit: x")
        );
        assert_eq!(text("PROBE [1.0] audit: x"), None);
        for misshapen in [
            "[1.] a", "[.5] a", "[1.5]a", "[] a", "[ok] a", "[1.5 a", "[x.5] a",
        ] {
            assert_eq!(text(misshapen), None, "{misshapen}");
        }
        assert_eq!(text("[FAIL] [1.0] a"), None);
        let bracketed = "[ 3.0] audit: type=1400 audit(1.000:7): name=\"/tmp/[1.5]x\"";
        assert_eq!(text(bracketed).as_deref(), bracketed.get(7..));
    }

    /// Verifies: M4.97 (none lost unseen on a console). Technique: partition
    /// (every record shown; a gap; no first record under the banner; the
    /// kernel's lines without its notices; nothing of the kernel's).
    /// Oracle: the banner and the records share `KERN_NOTICE`.
    #[test]
    fn a_console_says_what_it_could_not_show() {
        use super::Console;
        let booted = "[ 0.0] Linux version 6.12\n[ 1.0] audit: type=2000 audit(1.000:1): x=1\n";
        let console = Console::read(booted);
        assert!(console.kernel && console.banner);
        assert_eq!(console.records.len(), 1);
        assert_eq!(console.failures(), Vec::<String>::new());
        assert_eq!(
            Console::read(&format!(
                "{booted}[ 2.0] audit: type=1300 audit(1.000:4): a=1\n"
            ))
            .failures(),
            vec!["the kernel's audit records 2 to 3 are not on the console: lost".to_owned()]
        );
        assert_eq!(
            Console::read("[ 0.0] Linux version 6.12\n")
                .failures()
                .len(),
            1
        );
        assert_eq!(Console::read("[ 1.0] a warning\n").failures().len(), 1);
        assert_eq!(
            Console::read("nothing of the kernel's\n"),
            Console::default()
        );
    }

    /// A boot's console as a machine of QA's showed it (lines 12 -- its
    /// banner, cut short --, 256, 427, 429 and 676 to 705 of the serial line
    /// of `atomos-qa-r8-qemu-20261229T154303`): the kernel's audit records 1
    /// to 27, nine of them after a piece of systemd's status -- three of
    /// those where the record cut the status's escape sequence short, two
    /// where it cut a character of it in two.
    const BOOTED: &[&str] = &[
        "[    0.000000] Linux version 6.12.122+deb13-cloud-amd64\r",
        "[    0.369371] audit: type=2000 audit(1798556311.584:1): state=initialized audit_ena\
         bled=0 res=1\r",
        "[    1.038337] audit: type=1807 audit(1798556311.612:2): action=measure func=KEXEC_K\
         ERNEL_CHECK res=1\r",
        "[    1.041621] audit: type=1807 audit(1798556311.612:3): action=measure func=MODULE_\
         CHECK res=1\r",
        "[\u{1b}[0;32m  OK  \u{1b}[0m] Finished \u{1b}[0[    3.647778] audit: type=1400 audit\
         (1798556314.220:4): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfi\
         ned\" name=\"Discord\" pid=507 comm=\"apparmor_parser\"\r",
        ";1;39msystemd-tmpfiles-setup.se\u{fffd}[    3.651554] audit: type=1400 audit(1798556\
         314.228:5): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" na\
         me=\"1password\" pid=506 comm=\"apparmor_parser\"\r",
        "\u{fffd}\u{fffd}\u{1b}[0mreate System Files and Directories.\r\r",
        "[    3.657132] audit: type=1400 audit(1798556314.232:6): apparmor=\"STATUS\" operati\
         on=\"profile_load\" profile=\"unconfined\" name=4D6F6E676F444220436F6D70617373 pid=5\
         10 comm=\"apparmor_parser\"\r",
        "         Starting \u{1b}[0;1;39mldconfig.service\u{1b}[0m - Rebuild Dynamic Linker C\
         ache..[    3.662474] audit: type=1400 audit(1798556314.236:7): apparmor=\"STATUS\" o\
         peration=\"profile_load\" profile=\"unconfined\" name=\"QtWebEngineProcess\" pid=511 \
         comm=\"apparmor_parser\"\r",
        ".\r\r",
        "[    3.667439] audit: type=1400 audit(1798556314.244:8): apparmor=\"STATUS\" operati\
         on=\"profile_load\" profile=\"unconfined\" name=\"balena-etcher\" pid=514 comm=\"app\
         armor_parser\"\r",
        "[    3.672319] audit: type=1400 audit(1798556314.248:9): apparmor=\"STATUS\" operati\
         on=\"profile_load\" profile=\"unconfined\" name=\"brave\" pid=515 comm=\"apparmor_pa\
         rser\"\r",
        "[    3.676565] audit: type=1400 audit(1798556314.252:10): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"buildah\" pid=516 comm=\"apparmor\
         _parser\"\r",
        "         Starting \u{1b}[0;1;39msystemd-journal-catalog-u\u{2026}ervice\u{1b}[0m - R\
         ebuild Journal Catalog...\r\r",
        "[    3.685036] audit: type=1400 audit(1798556314.256:11): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"busybox\" pid=518 comm=\"apparmor\
         _parser\"\r",
        "         Starting \u{1b}[0;1;39msystemd-machine-id-commit\u{2026}\u{1b}[0mave T[    \
         3.689686] audit: type=1400 audit(1798556314.264:12): apparmor=\"STATUS\" operation=\
         \"profile_load\" profile=\"unconfined\" name=\"cam\" pid=520 comm=\"apparmor_parser\
         \"\r",
        "ransient machine-id to Disk...\r[    3.694050] audit: type=1400 audit(1798556314.268\
         :13): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"c\
         h-checkns\" pid=521 comm=\"apparmor_parser\"\r",
        "[    3.698334] audit: type=1400 audit(1798556314.276:14): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"ch-run\" pid=522 comm=\"apparmor_\
         parser\"\r",
        "\r",
        "[    3.702776] audit: type=1400 audit(1798556314.280:15): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"chrome\" pid=523 comm=\"apparmor_\
         parser\"\r",
        "[    3.712794] audit: type=1400 audit(1798556314.284:16): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"chromium\" pid=524 comm=\"apparmo\
         r_parser\"\r",
        "[    3.719729] audit: type=1400 audit(1798556314.292:17): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"vscode\" pid=525 comm=\"apparmor_\
         parser\"\r",
        "[\u{1b}[0;32m  OK  \u{1b}[0m] Finished \u{1b}[0;1;39msystemd-machine-id-commit\
         \u{2026}\u{1b}[0m Save Tran[    3.730441] audit: type=1400 audit(1798556314.304:18): \
         apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"crun\" \
         pid=526 comm=\"apparmor_parser\"\r",
        "sient machine-id to Disk.\r\r",
        "[    3.735752] audit: type=1400 audit(1798556314.312:19): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"devhelp\" pid=528 comm=\"apparmor\
         _parser\"\r",
        "[    3.739464] audit: type=1400 audit(1798556314.312:20): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"element-desktop\" pid=529 comm=\"\
         apparmor_parser\"\r",
        "[    3.744749] audit: type=1400 audit(1798556314.316:21): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"epiphany\" pid=530 comm=\"apparmo\
         r_parser\"\r",
        "[    3.748027] audit: type=1400 audit(1798556314.316:22): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"evolution\" pid=531 comm=\"apparm\
         or_parser\"\r",
        "[    3.748029] audit: type=1400 audit(1798556314.320:23): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"firefox\" pid=532 comm=\"apparmor\
         _parser\"\r",
        "[\u{1b}[0;32m  OK  \u{1b}[[    3.749016] audit: type=1400 audit(1798556314.324:24): \
         apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"flatpak\
         \" pid=533 comm=\"apparmor_parser\"\r",
        "0m] Finished \u{1b}[0[    3.758883] audit: type=1400 audit(1798556314.328:25): appar\
         mor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"foliate\" pi\
         d=534 comm=\"apparmor_parser\"\r",
        ";1;39msystemd-journal-catalog-u\u{fffd}[    3.762801] audit: type=1400 audit(1798556\
         314.340:26): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" n\
         ame=\"Xorg\" pid=513 comm=\"apparmor_parser\"\r",
        "\u{fffd}\u{fffd}.service\u{1b}[0m - Rebuild Journal Catalog.\r\r",
        "[    3.768855] audit: type=1400 audit(1798556314.344:27): apparmor=\"STATUS\" operat\
         ion=\"profile_load\" profile=\"unconfined\" name=\"github-desktop\" pid=536 comm=\"a\
         pparmor_parser\"\r",
    ];

    /// Verifies: M4.97 (none lost unseen on a console). Technique: example
    /// (a real boot's console) and partition (records after a piece of
    /// systemd's status; one cut off in its middle; one really missing; a
    /// stamp inside a line journald forwarded). Oracle: the serials the
    /// kernel numbered, one to twenty-seven, each printed in one piece.
    #[test]
    fn a_record_is_read_at_its_stamp_wherever_it_stands_in_the_line() {
        use super::Console;
        let shown = |lines: &[String]| Console::read(&lines.join("\n"));
        let booted: Vec<String> = BOOTED.iter().map(|line| (*line).to_owned()).collect();
        let console = shown(&booted);
        assert_eq!(console.failures(), Vec::<String>::new());
        let serials: BTreeSet<u64> = console
            .records
            .iter()
            .map(|record| record.stamp.serial)
            .collect();
        assert_eq!(serials, (1..=27).collect());

        let cut: Vec<String> = booted
            .iter()
            .map(|line| match line.split_once(":25)") {
                Some((head, _)) => format!("{head}\r"),
                None => line.clone(),
            })
            .collect();
        let console = shown(&cut);
        assert!(
            matches!(console.unreadable.as_slice(), [Unreadable::Head(_)]),
            "{:?}",
            console.unreadable
        );
        assert!(
            console
                .failures()
                .contains(&"the kernel's audit records 25 are not on the console: lost".to_owned())
        );

        let without: Vec<String> = booted
            .iter()
            .filter(|line| !line.contains(":12)"))
            .cloned()
            .collect();
        assert_eq!(
            shown(&without).failures(),
            vec!["the kernel's audit records 12 are not on the console: lost".to_owned()]
        );

        let forwarded = [
            booted.clone(),
            vec![
                "[    4.000000] echo[700]: [    3.000000] audit: type=1400 \
                 audit(1798556314.400:28): apparmor=\"DENIED\"\r"
                    .to_owned(),
            ],
        ]
        .concat();
        assert_eq!(shown(&forwarded).records.len(), 27);
    }

    /// Verifies: M4.9 (a profile made to refuse its own service).
    /// Technique: partition (the provoked profile's refusal; another's
    /// beside it; none of the provoked's). Oracle: the record's `profile`.
    #[test]
    fn a_provoked_profile_s_refusals_are_excused_and_its_silence_fails() {
        use super::Console;
        let booted = "[ 0.0] Linux version 6.12\n[ 1.0] audit: type=2000 audit(1.000:1): x=1\n";
        let refusal = |serial: u32, profile: &str| {
            format!(
                "[ 2.0] audit: type=1400 audit(1.000:{serial}): apparmor=\"DENIED\" \
                 operation=\"open\" profile=\"{profile}\" name=\"/etc/x\" pid=7 comm=\"x\" \
                 requested_mask=\"r\" denied_mask=\"r\"\n"
            )
        };
        let provoked = Console::read(&format!("{booted}{}", refusal(2, "atomos-zfs-arc")));
        assert_eq!(
            provoked.failures_provoked(Some("atomos-zfs-arc"), &[]),
            Vec::<String>::new()
        );
        assert_eq!(provoked.failures().len(), 1);
        let beside = Console::read(&format!(
            "{booted}{}{}",
            refusal(2, "atomos-zfs-arc"),
            refusal(3, "unbound")
        ));
        let failures = beside.failures_provoked(Some("atomos-zfs-arc"), &[]);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures
                .iter()
                .all(|line| line.contains("profile unbound") && !line.contains("atomos-zfs-arc")),
            "{failures:?}"
        );
        // A refusal declared excused: where it came, and where it did not.
        let gone = super::Provoked::of("unconfined", "open", "/etc/x");
        let unconfined = Console::read(&format!("{booted}{}", refusal(2, "unconfined")));
        assert_eq!(
            unconfined.failures_provoked(None, std::slice::from_ref(&gone)),
            Vec::<String>::new()
        );
        assert_eq!(
            Console::read(booted).failures_provoked(None, std::slice::from_ref(&gone)),
            Vec::<String>::new()
        );
        assert_eq!(
            Console::read(booted).failures_provoked(Some("atomos-zfs-arc"), &[]),
            vec![
                "no refusal of the profile atomos-zfs-arc, which the test provokes, is on the \
                 console"
                    .to_owned()
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M4.97. Technique: property (round trip). Oracle: a
        /// record written from fields as the kernel writes them reads back
        /// to the same fields.
        #[test]
        fn fields_written_as_the_kernel_writes_them_read_back(
            fields in proptest::collection::vec(
                (
                    prop_oneof![
                        Just("profile".to_owned()),
                        Just("name".to_owned()),
                        Just("comm".to_owned()),
                        Just("operation".to_owned()),
                        "[a-z_]{1,12}",
                    ],
                    "[^\"\u{0}]{0,40}",
                ),
                0..8,
            ),
            seconds in 0_u64..4_000_000_000,
            millis in 0_u16..1000,
            serial in 1_u64..u64::from(u32::MAX),
        ) {
            // A value the kernel quotes never holds a quote; an untrusted
            // one holding one is written in hexadecimal.
            let fields: Vec<(String, String)> = fields
                .into_iter()
                .filter(|(name, value)| {
                    super::UNTRUSTED.contains(&name.as_str()) || !value.contains('"')
                })
                .collect();
            let line = format!(
                "audit: type=1400 audit({seconds}.{millis:03}:{serial}): {}",
                written(&fields)
            );
            let record = printed(&line);
            prop_assert_eq!(record.stamp, Stamp { seconds, millis, serial });
            prop_assert_eq!(Fields::read(&record.body), Ok(Fields(fields)));
        }

        /// Verifies: M4.97. Technique: fuzz-style property. Oracle: any
        /// text reads as a record, as no record, or as unreadable -- never
        /// a panic.
        #[test]
        fn any_text_reads_without_a_panic(line in "\\PC{0,200}") {
            if let Some(Ok(record)) = Record::printed(&format!("audit: type={line}")) {
                let _ = record.refusal();
            }
            let _ = Fields::read(&line);
            let _ = lost(&line);
            let _ = looks_like_a_refusal(&line);
            let _ = super::Console::read(&line).failures();
        }
    }
}
