// SPDX-License-Identifier: Apache-2.0

//! The refusals of every enforcer on an atomos machine -- `AppArmor`,
//! `SELinux`, a system-call filter, Landlock, the service manager and
//! atomos's mediators -- as one [`Refusal`] (D-20261227-1526-6; roadmap
//! M4.97, M4.283, M4.327), and the kernel's audit records most of them are
//! said in: read by one definition wherever a test reads them -- the test
//! daemon in the machine's journal, the harness on a machine's serial line,
//! and a breaker's own declared refusal ([`Provoked`]), which the build
//! writes and the daemon reads.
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
//!
//! ## `SELinux`'s fields
//!
//! `SELinux` says each decision it audits in a record of the same type,
//! 1400, its text `avc:  denied  { <permissions> } for  <fields>`
//! (`security/selinux/avc.c`): the verdict, `denied` or `granted` (an
//! `auditallow`'s), the permissions by name, then `common_lsm_audit`'s
//! fields of the process and the object and `SELinux`'s own last --
//! `scontext=`, `tcontext=`, `tclass=` and `permissive=`. A refusal is a
//! denial the kernel enforced, `permissive=0`, named by the refused
//! process's context, its wall; a denial of a permissive domain was let
//! through, and is no refusal, as `AppArmor`'s `ALLOWED` is not. A record
//! of type 1400 that begins `avc:` and does not read so is unreadable. A
//! program's own `SELinux` decision, a `USER_AVC` whose text begins `avc:`,
//! is not read here: the denial reader of the policy reads it
//! (10-selinuxdenials).
//!
//! ## A system-call filter's fields
//!
//! The kernel records a filter's decision as `AUDIT_SECCOMP`, 1326, where
//! the filter asks it to (`SECCOMP_FILTER_FLAG_LOG`, which systemd sets on
//! every filter it lays where `SYSTEMD_LOG_SECCOMP` is true in its
//! environment) and for every end it makes of a process or a thread,
//! whatever the filter asked (`/proc/sys/kernel/seccomp/actions_logged`):
//! the process (`audit_log_task`), the call, its architecture and the
//! filter's answer -- its action alone, never the error an `errno` answer
//! carries ([`Answer`], [`Filtered`]). A refusal is an end, a signal or an
//! error; but the one error systemd gives by design as the answer of a
//! kernel without what was asked, which every program takes as that and
//! goes on without: `ENOSYS` to `clone3`, so that glibc falls back to
//! `clone` ([`ByDesign`], [`Filtered::by_design`]). An error to `socket`,
//! which `RestrictAddressFamilies=` answers, is a refusal as every other
//! is (the coordinator's ruling of 2026-12-29 on denialsall's review,
//! finding 2): a unit refused a family it needs fails its boot, and a
//! claim that provokes one declares it.
//!
//! ## Landlock's fields
//!
//! From Linux 6.15 the kernel records each refusal of a Landlock domain as
//! `AUDIT_LANDLOCK_ACCESS`, 1423, its domain, the rights it lacked and the
//! object, and the domain once as `AUDIT_LANDLOCK_DOMAIN`, 1424, the program
//! that laid it, by default for the program that laid the domain. A record of 1423
//! is a refusal by its type alone: its fields name it, and a record that
//! does not read as fields is one no reader may pass over ([`refusals`]).
//! The image's kernel today, Debian's 6.12, records none.

use std::fmt::{self, Write as _};

use crate::clock::decimal;

mod selinux;

/// The type of the records `AppArmor` says its decisions in:
/// `AUDIT_AVC` (`include/uapi/linux/audit.h`).
pub const AUDIT_AVC: u32 = 1400;

/// The types some kernels say `AppArmor`'s records in instead, from
/// `AUDIT_APPARMOR_AUDIT`: read as [`AUDIT_AVC`]'s are.
pub const APPARMOR_TYPES: std::ops::RangeInclusive<u32> = 1500..=1599;

/// The type a program's own refusal is recorded in: `AUDIT_USER_AVC`
/// (`include/uapi/linux/audit.h`).
pub const USER_AVC: u32 = 1107;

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
/// in hexadecimal where they would not read back quoted -- with the path
/// and device the kernel's common data of a security module writes the
/// same way (`security/lsm_audit.c`), Landlock's among them.
const UNTRUSTED: &[&str] = &[
    "path",
    "dev",
    "profile",
    "label",
    "namespace",
    "name",
    "comm",
    "target",
    "peer",
    "exe",
];

/// The fields every refusal of `AppArmor`'s or `SELinux`'s shares, which
/// its [`Refusal::object`] passes over when it names what was refused.
const COMMON: &[&str] = &[
    "apparmor",
    "scontext",
    "permissive",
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

impl Stamp {
    /// The stamp `said` is, as [`fmt::Display`] writes it and the kernel
    /// prints it, `audit(<seconds>.<millis>:<serial>)`: none where it is
    /// no such stamp.
    #[must_use]
    pub fn read(said: &str) -> Option<Self> {
        let stamp = said.strip_prefix(STAMP_OPENS)?.strip_suffix(')')?;
        let (time, serial) = stamp.split_once(':')?;
        let (seconds, millis) = time.split_once('.')?;
        if millis.len() != 3 {
            return None;
        }
        Some(Self {
            seconds: decimal(seconds)?,
            millis: decimal(millis)?,
            serial: decimal(serial)?,
        })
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

atomos_error::error! {
    /// Why a text that says it is a record of the kernel's, or a field of one,
    /// does not read as one.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// A record of a system-call filter's decision without the fields the
        /// kernel writes in every one ([`Filtered::read`]).
        #[error("a record of a system-call filter's decision lacks or misshapes a field: {0}")]
        Filtered(String),
    }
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
    /// its own end, a line journald forwarded (`<name>[<pid>]: `) and had
    /// not ended, whose rest follows the record on the next line. A record's
    /// own fields are never read again: the reading goes on after its end.
    pub fn stamped(line: &str) -> impl Iterator<Item = Result<Self, Unreadable>> + '_ {
        let mut from = 0;
        std::iter::from_fn(move || {
            while let Some(at) = line.get(from..)?.find('[') {
                let opened = from + at;
                from = opened + 1;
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

    /// The refusal the record is: none where it is of a type that says no
    /// refusal, or its enforcer refused nothing in it. A refusal of
    /// Landlock's is named by its domain alone: [`refusals`] names the
    /// program its domain's record names too.
    ///
    /// # Errors
    ///
    /// A record of a type that says refusals which does not read as its
    /// enforcer writes it.
    pub fn refusal(&self) -> Result<Option<Refusal>, Unreadable> {
        self.refusal_among(&Domains::new(), UNNAMED)
    }

    /// [`Self::refusal`], a refusal of Landlock's named by the program
    /// `domains` holds for its domain, a system call as `named` names it.
    fn refusal_among(
        &self,
        domains: &Domains,
        named: Named<'_>,
    ) -> Result<Option<Refusal>, Unreadable> {
        match self.kind {
            AUDIT_SECCOMP => Ok(Filtered::read(&self.body)?.refusal(self.stamp, named)),
            AUDIT_LANDLOCK_ACCESS => Ok(Some(landlock_s(
                self.stamp,
                &Fields::read(&self.body)?,
                domains,
            ))),
            AUDIT_AVC => match self.body.strip_prefix(selinux::OPENS) {
                Some(decision) => self.selinux_s(decision),
                None => self.apparmor_s(),
            },
            _ => self.apparmor_s(),
        }
    }

    /// `AppArmor`'s refusal the record is: none where it is of another type
    /// or `AppArmor` refused nothing in it.
    fn apparmor_s(&self) -> Result<Option<Refusal>, Unreadable> {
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
        Ok(Some(apparmor_s(self.stamp, &fields)))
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
                let value = if UNTRUSTED.contains(&name) && !UNWRITTEN.contains(&value) {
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

/// Who refused: each of the walls a program meets on an atomos machine
/// that says what it refused (D-20261227-1526-6, roadmap M4.283).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Enforcer {
    /// A profile of `AppArmor`'s, in the kernel or in a program that
    /// mediates by its profiles.
    AppArmor,
    /// `SELinux`'s policy, in the kernel: a domain refused a permission.
    Selinux,
    /// A system-call filter, as systemd lays a unit's.
    Seccomp,
    /// A Landlock domain, as a program lays its own.
    Landlock,
    /// The service manager, refusing to start a unit's program within its
    /// walls.
    Systemd,
    /// A mediator of atomos's -- the authority, the bus broker, the portal,
    /// the permission service -- by its access record.
    Mediator,
}

impl Enforcer {
    /// Every enforcer.
    pub const ALL: [Self; 6] = [
        Self::AppArmor,
        Self::Selinux,
        Self::Seccomp,
        Self::Landlock,
        Self::Systemd,
        Self::Mediator,
    ];

    /// Its word, as a breakers file and a failure name it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::AppArmor => "apparmor",
            Self::Selinux => "selinux",
            Self::Seccomp => "seccomp",
            Self::Landlock => "landlock",
            Self::Systemd => "systemd",
            Self::Mediator => "mediator",
        }
    }

    /// What its wall is called where a failure names it.
    #[must_use]
    pub const fn wall(self) -> &'static str {
        match self {
            Self::AppArmor => "profile",
            Self::Selinux => "context",
            Self::Seccomp => "system-call filter answering",
            Self::Landlock => "domain",
            Self::Systemd => "start refused with",
            Self::Mediator => "unit",
        }
    }

    /// The enforcer whose word is `word`.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|enforcer| enforcer.word() == word)
    }
}

impl fmt::Display for Enforcer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Where a refusal was said: in an audit record of the kernel's, by its
/// stamp, or in an entry of the journal a program wrote, by the
/// microseconds of its writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Seen {
    /// The kernel's record.
    Audit(Stamp),
    /// The journal's entry, its `__MONOTONIC_TIMESTAMP`: the microseconds
    /// since the boot began, which no step of the wall clock moves.
    Journal(u64),
}

impl fmt::Display for Seen {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Audit(stamp) => stamp.fmt(formatter),
            Self::Journal(microseconds) => write!(
                formatter,
                "the journal's entry of {}.{:06} s into the boot",
                microseconds / 1_000_000,
                microseconds % 1_000_000
            ),
        }
    }
}

/// A refusal of any enforcer's: what program was refused what by which
/// wall, where it was said. Ordered by where it was said first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Refusal {
    /// Where it was said.
    pub seen: Seen,
    /// Who refused.
    pub enforcer: Enforcer,
    /// The wall that refused, as its enforcer names it: `AppArmor`'s
    /// profile; the refused process's context of `SELinux`'s; the filter's
    /// answer (`errno`, `kill-process`, `kill-thread`, `trap`); Landlock's
    /// domain and the rights it lacked; the error systemd's start met; the
    /// mediator's unit.
    pub wall: String,
    /// What was refused: an operation and its object, the permissions and
    /// their object, a system call, an access and its object, a program to
    /// start, a verb and its object.
    pub object: String,
    /// The program refused, as the record names it -- its command or its
    /// executable -- or `-` where it names none.
    pub program: String,
    /// Its process, where the record names one.
    pub pid: Option<u32>,
    /// Its unit, where the record itself names one (systemd's own and a
    /// mediator's entries); a reader of the machine places the others by
    /// their process.
    pub unit: Option<String>,
    /// What else the record says of it: the rights asked and refused, the
    /// enforcer's word on why.
    pub detail: String,
}

impl Refusal {
    /// The refusal said in a line, without its enforcer and wall, which a
    /// reader groups refusals by ([`grouped`]): what was refused, the
    /// record's further word, the program and its process, its unit --
    /// `unit`, where the record names none -- and where it was said.
    #[must_use]
    pub fn said(&self, unit: Option<&str>) -> String {
        let mut line = format!("{}{}", self.object, self.detail);
        if self.program != NO_PROGRAM {
            let _ = write!(line, " by {}", self.program);
            if let Some(pid) = self.pid {
                let _ = write!(line, " ({pid})");
            }
        }
        if let Some(unit) = self.unit.as_deref().or(unit) {
            let _ = write!(line, " in {unit}");
        }
        let _ = write!(line, " at {}", self.seen);
        line
    }

    /// Whether it is the refusal `provoked` declares.
    #[must_use]
    pub fn is(&self, provoked: &Provoked) -> bool {
        self.enforcer == provoked.enforcer
            && self.wall == provoked.wall
            && self.object == provoked.object
    }
}

/// What stands for a program a record names none of.
pub const NO_PROGRAM: &str = "-";

/// The refusal a breaker provokes: the enforcer, the wall that refuses and
/// what it refuses, each exactly as [`Refusal`] names them. A breaker whose
/// break is a refusal declares it, and the breaking run excuses exactly
/// that refusal while the breaker is broken, and holds the breaker wrong
/// where it never came (roadmap M4.97, M4.283).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Provoked {
    /// Who refuses.
    pub enforcer: Enforcer,
    /// The wall that refuses ([`Refusal::wall`]).
    pub wall: String,
    /// What it refuses ([`Refusal::object`]).
    pub object: String,
}

impl Provoked {
    /// Its three fields as the breakers file holds them.
    #[must_use]
    pub fn fields(&self) -> [&str; 3] {
        [self.enforcer.word(), &self.wall, &self.object]
    }

    /// Read from the breakers file's three fields: none where the first
    /// names no enforcer.
    #[must_use]
    pub fn of(enforcer: &str, wall: &str, object: &str) -> Option<Self> {
        Some(Self {
            enforcer: Enforcer::of(enforcer)?,
            wall: wall.to_owned(),
            object: object.to_owned(),
        })
    }
}

/// A refusal one program bears: its walls refuse it the call, and it goes
/// on without -- by design, declared beside the walls of its unit
/// (`atomos_program_manifest::Borne`), or because a test provokes it and
/// declares it to its machine's judge (`atomos_testkit`'s
/// `Machine::excusing`, [`Console::failures`]) -- and read here, the one
/// reader of refusals, for the test daemon's claim and the serial line's
/// judge alike. It names the program the record names, so another
/// program's same call stays a refusal; and the enforcer, its answer and
/// the call, so the same program's other call, or another answer to it,
/// does too. A record of a filter's carries no argument of the call: a call
/// borne for one argument -- a socket's family -- is borne for every other
/// as well, which the declaration says.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Borne {
    /// The program, as the record names it ([`Refusal::program`]): a
    /// filter's record by its executable, `AppArmor`'s by its command, the
    /// name a process gives itself, cut by the kernel to 15 bytes -- which
    /// the wall and the object, exactly, narrow to the one refusal meant.
    pub program: String,
    /// The enforcer, its wall and the call, as [`Refusal`] names them.
    pub refused: Provoked,
}

impl Borne {
    /// The declaration of `program`'s refusal by `enforcer`'s `wall` of
    /// `object`: none where `enforcer` names no enforcer.
    #[must_use]
    pub fn of(program: &str, enforcer: &str, wall: &str, object: &str) -> Option<Self> {
        Some(Self {
            program: program.to_owned(),
            refused: Provoked::of(enforcer, wall, object)?,
        })
    }

    /// Whether `refusal` is the one it declares: its program's, by its
    /// enforcer's wall, of its call.
    #[must_use]
    pub fn bears(&self, refusal: &Refusal) -> bool {
        refusal.program == self.program && refusal.is(&self.refused)
    }
}

impl fmt::Display for Borne {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}'s refusal by {}", self.program, self.refused)
    }
}

impl fmt::Display for Provoked {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {} {} refusing {}",
            self.enforcer,
            self.enforcer.wall(),
            self.wall,
            self.object
        )
    }
}

/// What a refusal in `fields` refused: the object's name -- a path, for a
/// file -- or else every field beyond those all refusals of `AppArmor`'s
/// and `SELinux`'s share ([`COMMON`]).
fn refused_object(fields: &Fields) -> String {
    fields.first_named("name").map_or_else(
        || {
            fields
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

/// `AppArmor`'s refusal in `fields`, a record's of `stamp`: named by its
/// profile -- or the label, where the process ran under a stack of
/// profiles -- the operation and the object's name, or else every field
/// beyond those all refusals share (a capability's name, a socket's
/// family, a signal and its peer); its command and process; the masks
/// asked and refused and `AppArmor`'s word on why.
fn apparmor_s(stamp: Stamp, fields: &Fields) -> Refusal {
    let operation = fields.first_named("operation").unwrap_or("-");
    let object = refused_object(fields);
    let mut detail = String::new();
    if let (Some(requested), Some(denied)) = (
        fields.first_named("requested_mask"),
        fields.first_named("denied_mask"),
    ) {
        let _ = write!(detail, " (asked {requested}, refused {denied})");
    }
    if let Some(info) = fields.first_named("info") {
        let _ = write!(detail, ": {info}");
    }
    let command = fields.first_named("comm");
    Refusal {
        seen: Seen::Audit(stamp),
        enforcer: Enforcer::AppArmor,
        wall: fields
            .first_named("profile")
            .or_else(|| fields.first_named("label"))
            .unwrap_or("-")
            .to_owned(),
        object: if object.is_empty() {
            operation.to_owned()
        } else {
            format!("{operation} {object}")
        },
        program: command.unwrap_or(NO_PROGRAM).to_owned(),
        pid: command
            .and(fields.first_named("pid"))
            .and_then(crate::clock::decimal),
        unit: None,
        detail,
    }
}

/// The type a system-call filter's decision is recorded in:
/// `AUDIT_SECCOMP` (`include/uapi/linux/audit.h`).
pub const AUDIT_SECCOMP: u32 = 1326;

/// The type a Landlock domain's refusal is recorded in:
/// `AUDIT_LANDLOCK_ACCESS` (`include/uapi/linux/audit.h`, from Linux 6.15).
pub const AUDIT_LANDLOCK_ACCESS: u32 = 1423;

/// The type a Landlock domain is described in, once, as it first refuses:
/// `AUDIT_LANDLOCK_DOMAIN` (`include/uapi/linux/audit.h`, from Linux 6.15).
pub const AUDIT_LANDLOCK_DOMAIN: u32 = 1424;

/// `clone3`'s number, the same in every architecture's table: from 424 on
/// every architecture numbers a new call alike (Linux 5.3,
/// `scripts/syscall.tbl`).
pub const CLONE3: u32 = 435;

/// An error a unit's filter answers by design, as a kernel without what was
/// asked would, and which a program takes as that and goes on without: no
/// refusal (systemd 257, `src/shared/seccomp-util.c`). The record does not
/// carry the error ([`Answer`]): the same call refused with `EPERM` by
/// another filter -- an allow list without it -- reads as this too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ByDesign {
    /// `ENOSYS` to `clone3`, which `RestrictNamespaces=` answers because a
    /// filter cannot read the flags `clone3` takes from memory, and on
    /// which glibc starts a thread by `clone` instead
    /// (`seccomp_restrict_namespaces`). Refused with any other error it
    /// would fail every thread its program starts.
    Clone3,
}

impl ByDesign {
    /// Each, in order.
    pub const ALL: [Self; 1] = [Self::Clone3];

    /// What the claim says of the records of it.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Clone3 => {
                "a filter's error to clone3, which systemd answers by design so that glibc \
                 starts a thread by clone"
            }
        }
    }
}

/// What a system-call filter answered, as the kernel records it: the
/// action of `SECCOMP_RET_ACTION_FULL` alone, never the error number an
/// `errno` answer carries (`kernel/seccomp.c`, `__seccomp_filter`, which
/// hands `seccomp_log` the action; `kernel/auditsc.c`, `audit_seccomp`,
/// `code=0x%x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Answer {
    /// `SECCOMP_RET_KILL_PROCESS`: the process ended.
    KillProcess,
    /// `SECCOMP_RET_KILL_THREAD`: the thread ended.
    KillThread,
    /// `SECCOMP_RET_TRAP`: the call refused by a signal.
    Trap,
    /// `SECCOMP_RET_ERRNO`: the call failed, unmade, with an error.
    Errno,
    /// `SECCOMP_RET_USER_NOTIF`: the call handed to the filter's listener.
    Notify,
    /// `SECCOMP_RET_TRACE`: the call handed to a tracer.
    Trace,
    /// `SECCOMP_RET_LOG`: the call made, and recorded.
    Log,
    /// `SECCOMP_RET_ALLOW`: the call made.
    Allow,
}

impl Answer {
    /// Every answer, with the action the kernel records it by
    /// (`include/uapi/linux/seccomp.h`).
    pub const ALL: [(Self, u32); 8] = [
        (Self::KillProcess, 0x8000_0000),
        (Self::KillThread, 0),
        (Self::Trap, 0x0003_0000),
        (Self::Errno, 0x0005_0000),
        (Self::Notify, 0x7fc0_0000),
        (Self::Trace, 0x7ff0_0000),
        (Self::Log, 0x7ffc_0000),
        (Self::Allow, 0x7fff_0000),
    ];

    /// The answer whose action is `code`.
    #[must_use]
    pub fn of(code: u32) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|&(_, action)| action == code)
            .map(|(answer, _)| answer)
    }

    /// Its word, as the kernel's `actions_logged` names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::KillProcess => "kill_process",
            Self::KillThread => "kill_thread",
            Self::Trap => "trap",
            Self::Errno => "errno",
            Self::Notify => "user_notif",
            Self::Trace => "trace",
            Self::Log => "log",
            Self::Allow => "allow",
        }
    }

    /// Whether it refuses the call: an end, a signal, or an error -- and
    /// not a call made, a call handed on to be decided, or a call made and
    /// recorded.
    #[must_use]
    pub const fn refuses(self) -> bool {
        matches!(
            self,
            Self::KillProcess | Self::KillThread | Self::Trap | Self::Errno
        )
    }
}

/// What a filter's record says: the process's fields as `audit_log_task`
/// writes them, the call, its architecture and the filter's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filtered {
    /// The process.
    pub pid: u32,
    /// Its command, `comm`.
    pub command: String,
    /// Its executable, `exe`; none where the process has no memory of its
    /// own, as the kernel writes `(null)`.
    pub executable: Option<String>,
    /// The call's architecture, `AUDIT_ARCH_*`.
    pub architecture: u32,
    /// The call's number in that architecture's table.
    pub call: u32,
    /// The filter's answer.
    pub answer: Answer,
}

impl Filtered {
    /// A record of [`AUDIT_SECCOMP`]'s fields, as the kernel writes them
    /// (`kernel/auditsc.c`, `audit_log_task` and `audit_seccomp`): `auid=
    /// uid= gid= ses=`, the process's security label ` subj=<label>` where
    /// a module gives one -- the module's own text, unquoted, which may
    /// hold a space (`AppArmor`'s `/usr/bin/x (enforce)`) -- then `pid=`,
    /// `comm=` and `exe=` (untrusted strings, or `(null)`), `sig= arch=
    /// syscall= compat= ip= code=`. Nothing after the label holds a space
    /// but between fields, so the fields after it are read from the last
    /// ` pid=` on.
    ///
    /// # Errors
    ///
    /// [`Unreadable`]: a field missing or misshapen.
    pub fn read(body: &str) -> Result<Self, Unreadable> {
        let misshapen = || Unreadable::Filtered(body.to_owned());
        let at = body.rfind(" pid=").ok_or_else(misshapen)?;
        let fields = Fields::read(body.get(at..).ok_or_else(misshapen)?)?;
        let named = |name: &str| fields.first_named(name).ok_or_else(misshapen);
        let hexadecimal = |name: &str| {
            named(name).and_then(|value| {
                u32::from_str_radix(value.strip_prefix("0x").unwrap_or(value), 16)
                    .map_err(|_| misshapen())
            })
        };
        let executable = named("exe")?;
        Ok(Self {
            pid: crate::clock::decimal(named("pid")?).ok_or_else(misshapen)?,
            command: named("comm")?.to_owned(),
            executable: (!UNWRITTEN.contains(&executable)).then(|| executable.to_owned()),
            architecture: hexadecimal("arch")?,
            call: crate::clock::decimal(named("syscall")?).ok_or_else(misshapen)?,
            answer: Answer::of(hexadecimal("code")?).ok_or_else(misshapen)?,
        })
    }

    /// The answer systemd gives by design that it is: an error to `clone3`
    /// ([`ByDesign`]). None for any other.
    #[must_use]
    pub fn by_design(&self) -> Option<ByDesign> {
        (matches!(self.answer, Answer::Errno) && self.call == CLONE3).then_some(ByDesign::Clone3)
    }

    /// The refusal it is, of `stamp`: none where the answer refuses nothing
    /// or is one systemd gives by design ([`Self::by_design`]). The call
    /// named as `named` names it by its architecture and number, else by
    /// both.
    #[must_use]
    pub fn refusal(&self, stamp: Stamp, named: Named<'_>) -> Option<Refusal> {
        (self.answer.refuses() && self.by_design().is_none()).then(|| Refusal {
            seen: Seen::Audit(stamp),
            enforcer: Enforcer::Seccomp,
            wall: self.answer.word().to_owned(),
            object: named(self.architecture, self.call).map_or_else(
                || {
                    format!(
                        "system call {} of architecture {:x}",
                        self.call, self.architecture
                    )
                },
                str::to_owned,
            ),
            program: self
                .executable
                .clone()
                .unwrap_or_else(|| self.command.clone()),
            pid: Some(self.pid),
            unit: None,
            detail: String::new(),
        })
    }
}

/// What the kernel writes, unquoted, in place of a path it cannot write: a
/// process's executable where it has none (`audit_log_d_path_exe`), and a
/// path it found no memory for or too long (`audit_log_d_path`).
const UNWRITTEN: [&str; 3] = ["(null)", "<no_memory>", "<too_long>"];

/// Landlock's refusal in `fields`, a record's of `stamp` of
/// [`AUDIT_LANDLOCK_ACCESS`]: the rights the domain lacked (`blockers=`),
/// what was asked of -- its path, else (none, or one the kernel could not
/// write, [`UNWRITTEN`]) the rest of its fields, as the kernel's common
/// data of a security module writes them (a device, a port) --, and its
/// domain (`domain=`) said beside; the program the
/// domain's own record names, where `domains` holds it -- the program that
/// laid the domain, which a child it started runs under too.
fn landlock_s(stamp: Stamp, fields: &Fields, domains: &Domains) -> Refusal {
    let domain = fields.first_named("domain").unwrap_or("-");
    let laid = domains.get(domain);
    Refusal {
        seen: Seen::Audit(stamp),
        enforcer: Enforcer::Landlock,
        wall: format!("lacking {}", fields.first_named("blockers").unwrap_or("-")),
        object: fields
            .first_named("path")
            .filter(|path| !UNWRITTEN.contains(path))
            .map_or_else(
                || {
                    fields
                        .0
                        .iter()
                        .filter(|(name, _)| !matches!(name.as_str(), "domain" | "blockers"))
                        .map(|(name, value)| format!("{name}={value}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                },
                str::to_owned,
            ),
        program: laid.map_or_else(|| NO_PROGRAM.to_owned(), |laid| laid.0.clone()),
        pid: laid.and_then(|laid| laid.1),
        unit: None,
        // The domain's number, which the kernel draws anew each boot:
        // said, never part of what a declaration names.
        detail: format!(" (domain {domain})"),
    }
}

/// The programs that laid Landlock's domains, by the domain's
/// identifier, as each domain's record of [`AUDIT_LANDLOCK_DOMAIN`] names
/// it: its executable (or command) and process.
type Domains = std::collections::BTreeMap<String, (String, Option<u32>)>;

/// The domains `records` describe.
fn domains<'a>(records: impl IntoIterator<Item = &'a Record>) -> Domains {
    records
        .into_iter()
        .filter(|record| record.kind == AUDIT_LANDLOCK_DOMAIN)
        .filter_map(|record| Fields::read(&record.body).ok())
        .filter_map(|fields| {
            let domain = fields.first_named("domain")?.to_owned();
            let program = fields
                .first_named("exe")
                .or_else(|| fields.first_named("comm"))?
                .to_owned();
            let pid = fields.first_named("pid").and_then(crate::clock::decimal);
            Some((domain, (program, pid)))
        })
        .collect()
}

/// How a reader names a system call by its architecture (`AUDIT_ARCH_*`)
/// and number: none where it knows no name.
pub type Named<'a> = &'a dyn Fn(u32, u32) -> Option<&'static str>;

/// A reader that knows no call's name.
pub const UNNAMED: Named<'static> = &|_, _| None;

/// The refusals `records` hold, of every enforcer the kernel records
/// (`AppArmor`, a system-call filter, Landlock), and why each record that
/// says a refusal and does not read as one could not be read: a record of
/// Landlock's named by the program its domain's record names, a system
/// call as `named` names it.
#[must_use]
pub fn refusals<'a>(
    records: impl IntoIterator<Item = &'a Record> + Clone,
    named: Named<'_>,
) -> (Vec<Refusal>, Vec<Unreadable>) {
    let domains = domains(records.clone());
    let mut refusals = Vec::new();
    let mut unreadable = Vec::new();
    for record in records {
        match record.refusal_among(&domains, named) {
            Ok(Some(refusal)) => refusals.push(refusal),
            Ok(None) => {}
            Err(why) => unreadable.push(why),
        }
    }
    (refusals, unreadable)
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

/// Whether a line says what a record of a refusal says: `AppArmor`'s
/// `apparmor="DENIED"` or `apparmor="KILLED"`, or a record as the kernel
/// prints it whose type says refusals and which reads as a refusal or not
/// at all -- what a reader names where the line is not the kernel's
/// record, or does not read as one.
#[must_use]
pub fn looks_like_a_refusal(line: &str) -> bool {
    REFUSING
        .iter()
        .any(|verdict| line.contains(&format!("apparmor=\"{verdict}\"")))
        || line
            .match_indices(PRINTED)
            .filter_map(|(at, _)| Record::printed(line.get(at..)?))
            .any(|record| !matches!(record.and_then(|record| record.refusal()), Ok(None)))
}

/// `refusals` said a line each, under the enforcer and the wall that
/// refused, walls in order: `<enforcer> <wall's kind> <wall>:` and each
/// refusal of it below, indented, its unit as the record names it or as
/// `placed` places its process.
#[must_use]
pub fn grouped<'a>(
    refusals: impl IntoIterator<Item = &'a Refusal>,
    placed: impl Fn(&Refusal) -> Option<String>,
) -> String {
    let mut grouped: std::collections::BTreeMap<(Enforcer, &str), Vec<String>> =
        std::collections::BTreeMap::new();
    for refusal in refusals {
        grouped
            .entry((refusal.enforcer, refusal.wall.as_str()))
            .or_default()
            .push(refusal.said(placed(refusal).as_deref()));
    }
    let mut said = String::new();
    for ((enforcer, wall), lines) in grouped {
        let _ = write!(said, "\n{enforcer} {} {wall}:", enforcer.wall());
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
pub const NEVER_PROVOKED: &str = "no enforcer refused what the breaker declares: ";

/// How the test daemon begins its word that the refusals of a breaker's
/// window could not be read: what the breaker did is unknown, which is no
/// verdict on it.
pub const REFUSALS_UNREAD: &str = "the refusals of its window could not be read: ";

/// What the test daemon's line of the records it passed over for a claim
/// begins with (docs/boot/testd.md, "What it says"): a claim that declares
/// the refusal its probe provokes (`provoking`) held, and these records of
/// the kernel's are that refusal, made while it was asked. The daemon's
/// reading of the journal excuses them in its own claim
/// (`hardening:nothing_refused`); it says the line in its transcript, as
/// every line of its own ([`crate::transcript`]), and a serial line judged
/// beside it passes over exactly these records, by their stamps, and over
/// no other ([`Console::excusing`]; the coordinator's ruling of 2026-12-29
/// on denialsall's review: no refusal is excused as a kind).
pub const EXCUSED: &str = "TESTD excused ";

/// The records of the kernel's the test daemon passed over for one claim:
/// its line, `TESTD excused <id><TAB><enforcer><TAB><wall><TAB><object>`,
/// each of the three escaped as a field of the claims file is
/// ([`crate::escape`]), then a tab and a stamp ([`Stamp`]) for each record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excused {
    /// The claim's id.
    pub id: String,
    /// The refusal it declares.
    pub provoked: Provoked,
    /// The records of it the daemon passed over.
    pub stamps: Vec<Stamp>,
}

impl Excused {
    /// The line `line` is, a line of the daemon's transcript: none where it
    /// is another line, or a field is missing, names no enforcer or is no
    /// stamp.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let mut fields = line.strip_prefix(EXCUSED)?.split('\t');
        let id = fields
            .next()
            .filter(|id| !id.is_empty() && !id.contains(' '))?;
        let [enforcer, wall, object] = [fields.next()?, fields.next()?, fields.next()?];
        let provoked = Provoked::of(
            &crate::unescape(enforcer),
            &crate::unescape(wall),
            &crate::unescape(object),
        )?;
        let stamps: Vec<Stamp> = fields.map(Stamp::read).collect::<Option<_>>()?;
        (!stamps.is_empty()).then(|| Self {
            id: id.to_owned(),
            provoked,
            stamps,
        })
    }

    /// Whether `refusal` is one of the records it passed over: the refusal
    /// it declares, a record of the kernel's of one of its stamps.
    #[must_use]
    pub fn passes_over(&self, refusal: &Refusal) -> bool {
        refusal.is(&self.provoked)
            && matches!(refusal.seen, Seen::Audit(stamp) if self.stamps.contains(&stamp))
    }
}

impl fmt::Display for Excused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{EXCUSED}{}", self.id)?;
        for field in self.provoked.fields() {
            write!(formatter, "\t{}", crate::escape(field))?;
        }
        for stamp in &self.stamps {
            write!(formatter, "\t{stamp}")?;
        }
        Ok(())
    }
}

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
/// never a line of the kernel's, whatever it says after.
///
/// A record is read at its stamp wherever it stands in a line
/// ([`Record::stamped`]): systemd's status, journald's forwarded lines and
/// the kernel's records share the console, and the kernel prints a record
/// where another writer's line stands unended -- a status, its escape
/// sequence cut short, or a forwarded line, the record between its text
/// and its end (measured on a desktop's boots: 4 of 18 records so). A
/// process may therefore write what reads as a record into a forwarded
/// line: it reads as a refusal, which fails the test and passes none, or
/// as a serial the kernel numbered, which hides a loss only where the
/// kernel really lost that very record. Where the test daemon runs,
/// `hardening:nothing_refused` reads the journal, which tells the kernel's
/// records from what a process wrote.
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
    /// The test daemon's lines of the records it passed over ([`Excused`]),
    /// read from its transcript ([`Self::excusing`]) and never from the
    /// console, where any writer may write any line.
    pub excused: Vec<Excused>,
    /// The refusals the programs bear by design, as their walls declare
    /// them ([`Self::bearing`]).
    pub borne: Vec<Borne>,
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

    /// The console, passing over the records the test daemon says in
    /// `transcript` -- its own lines, as its port carried them
    /// ([`crate::transcript`]) -- it passed over ([`Excused`]): read from
    /// its transcript alone, as the kernel prints into the daemon's lines
    /// on the console and any writer may write one there.
    #[must_use]
    pub fn excusing(mut self, transcript: &str) -> Self {
        self.excused
            .extend(transcript.lines().filter_map(Excused::read));
        self
    }

    /// The console, passing over the refusals `borne` declares: those the
    /// programs' walls give them by design ([`Borne`]).
    #[must_use]
    pub fn bearing(mut self, borne: impl IntoIterator<Item = Borne>) -> Self {
        self.borne.extend(borne);
        self
    }

    /// What fails a test whose machine's console this is, a line each:
    /// the refusals of every enforcer the kernel records -- but those the
    /// test declares it provokes, `excused`, each its program's alone
    /// ([`Borne`]), the records the test daemon said it passed over
    /// ([`Excused`]) and those the programs bear by design
    /// ([`Self::bearing`]) -- under the wall that refused, a system call as
    /// `named` names it; each refusal the test declares that never came,
    /// naming it, as the test did not provoke what it says; each record
    /// that does not read; each word of loss; and where the console shows
    /// the kernel's notices -- its banner -- each serial of its records
    /// missing, none at all among them; where it shows the kernel's lines
    /// and not its notices, that its records could not be read. None, where
    /// nothing fails.
    #[must_use]
    pub fn failures(&self, named: Named<'_>, excused: &[Borne]) -> Vec<String> {
        self.failures_provoking(named, None, excused)
    }

    /// [`Self::failures`], where the test provokes the refusals of the
    /// `AppArmor` profile `provoked` names -- a profile made to refuse its
    /// own service: each of them excused, and none of them at all a
    /// failure, as the provocation did not happen. Every other refusal
    /// fails as ever. A refusal `excused` declares is its declaration's and
    /// counts for the provoked profile no more: a test declares none of
    /// that profile's own.
    #[must_use]
    pub fn failures_provoking(
        &self,
        named: Named<'_>,
        provoked: Option<&str>,
        excused: &[Borne],
    ) -> Vec<String> {
        let (mut refusals, unreadable) = refusals(&self.records, named);
        let mut wanted = 0_usize;
        let mut came = vec![false; excused.len()];
        refusals.retain(|refusal| {
            let mut declared = false;
            for (borne, seen) in excused.iter().zip(came.iter_mut()) {
                if borne.bears(refusal) {
                    *seen = true;
                    declared = true;
                }
            }
            if declared {
                return false;
            }
            if self.excused.iter().any(|line| line.passes_over(refusal))
                || self.borne.iter().any(|borne| borne.bears(refusal))
            {
                return false;
            }
            if refusal.enforcer == Enforcer::AppArmor && Some(refusal.wall.as_str()) == provoked {
                wanted += 1;
                return false;
            }
            true
        });
        let mut failures: Vec<String> = unreadable
            .iter()
            .map(|why| format!("a record is unreadable: {why}"))
            .collect();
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
                    "refused, on the serial line:{}",
                    grouped(&refusals, |_| None)
                ),
            );
        }
        failures.extend(excused.iter().zip(&came).filter(|&(_, &seen)| !seen).map(
            |(declared, _)| format!("the test provokes {declared}, and no such refusal came"),
        ));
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
        Answer, Enforcer, Fields, Filtered, Provoked, Record, Seen, Stamp, UNNAMED, Unreadable,
        grouped, looks_like_a_refusal, lost, missing, refusals,
    };

    /// A refusal as Debian's 6.12 kernel prints it to its log.
    const DENIED: &str = "audit: type=1400 audit(1798123974.596:41): apparmor=\"DENIED\" \
                          operation=\"open\" class=\"file\" profile=\"/usr/sbin/unbound\" \
                          name=\"/etc/shadow\" pid=812 comm=\"unbound\" requested_mask=\"r\" \
                          denied_mask=\"r\" fsuid=104 ouid=0";

    /// A unit's filter's error to `uname` (63), as Debian's 6.12 prints it
    /// (`audit_log_task`, `audit_seccomp`).
    const FILTERED: &str = "audit: type=1326 audit(1798123974.700:44): auid=4294967295 uid=0 \
                            gid=0 ses=4294967295 subj=unconfined pid=300 comm=\"uname\" \
                            exe=\"/usr/bin/uname\" sig=0 arch=c000003e syscall=63 compat=0 \
                            ip=0x7f1a2b3c4d5e code=0x50000";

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
        assert_eq!(refusal.enforcer, Enforcer::AppArmor);
        assert_eq!(refusal.wall, "/usr/sbin/unbound");
        assert_eq!(refusal.object, "open /etc/shadow");
        assert_eq!(
            (
                refusal.program.as_str(),
                refusal.pid,
                refusal.unit.as_deref()
            ),
            ("unbound", Some(812), None)
        );
        assert_eq!(
            refusal.said(None),
            "open /etc/shadow (asked r, refused r) by unbound (812) at \
             audit(1798123974.596:41)"
        );
        assert_eq!(
            refusal.said(Some("unbound.service")),
            "open /etc/shadow (asked r, refused r) by unbound (812) in unbound.service at \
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
        assert_eq!(capable.object, "capable capability=12 capname=net_admin");
        assert_eq!(
            capable.said(None),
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
        assert_eq!(labelled.wall, "a//&b");
        assert_eq!(labelled.said(None), "open /x: no at audit(1.000:8)");
        let bare = printed("audit: type=1400 audit(1.000:9): apparmor=\"DENIED\"")
            .refusal()
            .expect("readable")
            .expect("a refusal");
        assert_eq!((bare.wall.as_str(), bare.object.as_str()), ("-", "-"));
        // A process named without its command is said without it.
        let uncommanded = printed(
            "audit: type=1400 audit(1.000:10): apparmor=\"DENIED\" operation=\"open\" \
             profile=\"p\" name=\"/x\" pid=5",
        )
        .refusal()
        .expect("readable")
        .expect("a refusal");
        assert_eq!(uncommanded.pid, None);
        assert_eq!(uncommanded.said(None), "open /x at audit(1.000:10)");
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

    /// Verifies: M4.97, M4.283 (a breaker's declared refusal). Technique:
    /// partition over the three fields and the enforcers' words. Oracle: a
    /// declared refusal is exactly its enforcer, wall and object.
    #[test]
    fn a_declared_refusal_is_its_enforcer_wall_and_object_exactly() {
        let refusal = printed(DENIED)
            .refusal()
            .expect("readable")
            .expect("a refusal");
        let provoked =
            Provoked::of("apparmor", "/usr/sbin/unbound", "open /etc/shadow").expect("declared");
        assert!(refusal.is(&provoked));
        assert_eq!(
            provoked.fields(),
            ["apparmor", "/usr/sbin/unbound", "open /etc/shadow"]
        );
        assert_eq!(
            provoked.to_string(),
            "apparmor profile /usr/sbin/unbound refusing open /etc/shadow"
        );
        for (enforcer, wall, object) in [
            ("seccomp", "/usr/sbin/unbound", "open /etc/shadow"),
            ("apparmor", "/usr/sbin/other", "open /etc/shadow"),
            ("apparmor", "/usr/sbin/unbound", "exec /etc/shadow"),
            ("apparmor", "/usr/sbin/unbound", "open /etc/shadow2"),
        ] {
            let other = Provoked::of(enforcer, wall, object).expect("declared");
            assert!(!refusal.is(&other), "{other}");
        }
        // An enforcer atomos has none of declares nothing.
        assert_eq!(Provoked::of("smack", "a", "b"), None);
        for enforcer in Enforcer::ALL {
            assert_eq!(Enforcer::of(enforcer.word()), Some(enforcer));
            assert_eq!(enforcer.to_string(), enforcer.word());
            assert_ne!(enforcer.wall(), "");
        }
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
        assert_eq!(denied.wall, "atomos-x");
        assert_eq!(denied.object, "dbus_method_call org.freedesktop.hostname1");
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

    /// Verifies: M4.97, M4.283 (failure grouped by enforcer and wall; a
    /// line that only looks like a refusal named). Technique: partition
    /// (two profiles, one of them twice; a filter's refusal placed in its
    /// unit; the two refusing verdicts and others; a filter's record of a
    /// refusal and of none). Oracle: roadmap M4.97, `AppArmor`'s verdict
    /// words, the filter's answers.
    #[test]
    fn refusals_are_said_under_their_wall_and_a_refusal_s_words_are_told() {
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
            refusal(FILTERED),
        ];
        assert_eq!(
            grouped(&refusals, |refusal| (refusal.enforcer == Enforcer::Seccomp)
                .then(|| "probe.service".to_owned())),
            "\napparmor profile /usr/sbin/unbound:\n  open /etc/shadow (asked r, refused r) by \
             unbound (812) at audit(1798123974.596:43)\n  open /etc/shadow (asked r, refused r) \
             by unbound (812) at audit(1798123974.596:41)\napparmor profile a:\n  exec /bin/sh \
             at audit(1.000:42)\nseccomp system-call filter answering errno:\n  system call 63 \
             of architecture c000003e by /usr/bin/uname (300) in probe.service at \
             audit(1798123974.700:44)"
        );
        assert_eq!(grouped(&[], |_| None), "");
        assert!(looks_like_a_refusal(DENIED));
        assert!(looks_like_a_refusal("x apparmor=\"KILLED\""));
        assert!(!looks_like_a_refusal("x apparmor=\"ALLOWED\""));
        assert!(!looks_like_a_refusal("apparmor=DENIED"));
        // A filter's refusal, wherever in the line, and its record cut.
        assert!(looks_like_a_refusal(&format!("forger: {FILTERED}")));
        assert!(looks_like_a_refusal(
            "audit: type=1326 audit(1.000:2): pid=1"
        ));
        assert!(!looks_like_a_refusal(
            &FILTERED.replace("syscall=63", "syscall=435")
        ));
        assert!(!looks_like_a_refusal(
            "audit: type=1807 audit(1.000:2): action=measure"
        ));
    }

    /// Verifies: M4.97 (a console's lines read as the kernel's only where
    /// the kernel began them). Technique: partition over lines (the
    /// kernel's, ended by a carriage return; begun again after a redraw;
    /// after a status systemd drew and did not end; a status alone; a
    /// process's journald forwarded; a program's; times misshapen; a path
    /// that holds a time; begun after a line not ended, the kernel's time
    /// and shapes near it). Oracle: `[%5lu.%06lu] ` before the kernel's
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
        assert_eq!(console.failures(UNNAMED, &[]), Vec::<String>::new());
        assert_eq!(
            Console::read(&format!(
                "{booted}[ 2.0] audit: type=1300 audit(1.000:4): a=1\n"
            ))
            .failures(UNNAMED, &[]),
            vec!["the kernel's audit records 2 to 3 are not on the console: lost".to_owned()]
        );
        assert_eq!(
            Console::read("[ 0.0] Linux version 6.12\n")
                .failures(UNNAMED, &[])
                .len(),
            1
        );
        assert_eq!(
            Console::read("[ 1.0] a warning\n")
                .failures(UNNAMED, &[])
                .len(),
            1
        );
        assert_eq!(
            Console::read("nothing of the kernel's\n"),
            Console::default()
        );
        // A record whose fields do not read fails as unreadable.
        let misshapen = Console::read(&format!(
            "{booted}[ 2.0] audit: type=1400 audit(1.000:2): apparmor=\"DENIED\" a b\n"
        ))
        .failures(UNNAMED, &[]);
        assert!(
            misshapen
                .iter()
                .any(|failure| failure.starts_with("a record is unreadable: ")),
            "{misshapen:?}"
        );
    }

    /// Verifies: M4.283 (a filter's record read). Technique: partition
    /// over the record's process fields (unconfined; a profile's label with
    /// a space and the text ` pid=` in it; a command in hexadecimal; no
    /// executable) and boundary over its fields (each missing, a number
    /// misshapen, an answer the kernel has none of). Oracle:
    /// `kernel/auditsc.c` `audit_log_task` (`subj=` the security module's
    /// own text, `exe=(null)` without memory) and `audit_seccomp`.
    #[test]
    fn a_filter_s_record_reads_as_its_process_call_and_answer() {
        let filtered = Filtered::read(&printed(FILTERED).body).expect("readable");
        assert_eq!(
            filtered,
            Filtered {
                pid: 300,
                command: "uname".to_owned(),
                executable: Some("/usr/bin/uname".to_owned()),
                architecture: 0xc000_003e,
                call: 63,
                answer: Answer::Errno,
            }
        );
        let labelled = FILTERED.replace("subj=unconfined", "subj=/usr/sbin/x pid=1 (enforce)");
        assert_eq!(
            Filtered::read(&printed(&labelled).body),
            Ok(filtered.clone())
        );
        let hexadecimal = FILTERED
            .replace("comm=\"uname\"", "comm=6D7920617070")
            .replace("exe=\"/usr/bin/uname\"", "exe=(null)");
        let read = Filtered::read(&printed(&hexadecimal).body).expect("readable");
        assert_eq!((read.command.as_str(), read.executable), ("my app", None));
        let named = printed(&hexadecimal)
            .refusal()
            .expect("readable")
            .expect("a refusal");
        assert_eq!(named.program, "my app");
        for field in [
            " pid=300",
            " comm=\"uname\"",
            " exe=\"/usr/bin/uname\"",
            " arch=c000003e",
            " syscall=63",
            " code=0x50000",
        ] {
            let without = FILTERED.replace(field, "");
            assert!(
                matches!(
                    Filtered::read(&printed(&without).body),
                    Err(Unreadable::Filtered(_))
                ),
                "{field}"
            );
        }
        for (field, misshapen) in [
            ("pid=300", "pid=x"),
            ("arch=c000003e", "arch=x"),
            ("syscall=63", "syscall=-1"),
            ("code=0x50000", "code=0x12345"),
            ("code=0x50000", "code=0xg"),
        ] {
            let line = FILTERED.replace(field, misshapen);
            assert!(
                matches!(printed(&line).refusal(), Err(Unreadable::Filtered(_))),
                "{misshapen}"
            );
        }
        // A command neither quoted nor hexadecimal is refused as such.
        assert!(matches!(
            printed(&FILTERED.replace("comm=\"uname\"", "comm=uname")).refusal(),
            Err(Unreadable::Encoding { .. })
        ));
    }

    /// Verifies: M4.283 (the words a refusal is said in). Technique:
    /// exhaustive over the filter's answers and systemd's errors by design;
    /// partition of a refusal said (a program with its process, without
    /// it, none) and of a domain's record (its executable, its command
    /// alone). Oracle: `kernel/seccomp.c`'s `actions_logged` names; the
    /// kernel's `audit_log_task` fields.
    #[test]
    fn a_refusal_is_said_in_the_kernel_s_words_and_its_by_design_errors_in_systemd_s() {
        use super::{ByDesign, Refusal, refusals};
        assert_eq!(
            Answer::ALL.map(|(answer, _)| answer.word()),
            [
                "kill_process",
                "kill_thread",
                "trap",
                "errno",
                "user_notif",
                "trace",
                "log",
                "allow"
            ]
        );
        for design in ByDesign::ALL {
            let call = match design {
                ByDesign::Clone3 => "clone3",
            };
            assert!(
                design.said().starts_with(&format!(
                    "a filter's error to {call}, which systemd answers"
                )),
                "{design:?}"
            );
        }
        let refusal = Refusal {
            seen: Seen::Journal(1),
            enforcer: Enforcer::Seccomp,
            wall: "errno".to_owned(),
            object: "uname".to_owned(),
            program: "/usr/bin/uname".to_owned(),
            pid: None,
            unit: None,
            detail: String::new(),
        };
        assert_eq!(
            refusal.said(Some("x.service")),
            "uname by /usr/bin/uname in x.service at the journal's entry of 0.000001 s into \
             the boot"
        );
        // A domain's record that names its command alone.
        let access = printed("audit: type=1423 audit(1.000:5): domain=1a blockers=fs.read_file");
        let domain = printed("audit: type=1424 audit(1.000:5): domain=1a pid=7 comm=\"helper\"");
        let (read, _) = refusals([&access, &domain], UNNAMED);
        assert_eq!(
            read.first().map(|refusal| refusal.program.as_str()),
            Some("helper")
        );
    }

    /// Verifies: M4.283 (which answers of a filter's refuse; an error to
    /// `socket` refuses, the coordinator's ruling of 2026-12-29).
    /// Technique: exhaustive over the actions the kernel records, x
    /// `clone3`, `socket` named and unnamed, and another call. Oracle:
    /// `include/uapi/linux/seccomp.h`'s actions and systemd 257's
    /// `RestrictNamespaces=` answering `clone3` by design.
    #[test]
    fn a_filter_s_end_signal_or_error_refuses_but_its_errors_by_design() {
        use super::{ByDesign, Named};
        let socket: Named<'_> =
            &|architecture, call| (architecture == 0xc000_003e && call == 41).then_some("socket");
        for (answer, code) in Answer::ALL {
            assert_eq!(Answer::of(code), Some(answer));
            let errno = answer == Answer::Errno;
            for (call, named, by_design) in [
                (63, socket, None),
                (super::CLONE3, UNNAMED, errno.then_some(ByDesign::Clone3)),
                (41, socket, None),
                (41, UNNAMED, None),
            ] {
                let line = FILTERED
                    .replace("code=0x50000", &format!("code=0x{code:x}"))
                    .replace("syscall=63", &format!("syscall={call}"));
                let record = printed(&line);
                let filtered = Filtered::read(&record.body).expect("readable");
                assert_eq!(filtered.by_design(), by_design, "{answer:?} {call}");
                let (refused, unread) = refusals([&record], named);
                assert_eq!(unread, Vec::<Unreadable>::new());
                let refusal = refused.into_iter().next();
                assert_eq!(
                    refusal.is_some(),
                    answer.refuses() && by_design.is_none(),
                    "{answer:?} {call}"
                );
                if let Some(refusal) = refusal {
                    assert_eq!(refusal.enforcer, Enforcer::Seccomp);
                    assert_eq!(refusal.wall, answer.word());
                    assert_eq!(refusal.seen, Seen::Audit(record.stamp));
                }
            }
        }
        assert_eq!(
            Answer::ALL
                .iter()
                .filter(|(answer, _)| answer.refuses())
                .map(|(answer, _)| answer.word())
                .collect::<Vec<_>>(),
            ["kill_process", "kill_thread", "trap", "errno"]
        );
        assert_eq!(Answer::of(0x1234), None);
        // Named by the reader's table where it has one.
        let (named, unreadable) = refusals([&printed(FILTERED)], &|architecture, call| {
            (architecture == 0xc000_003e && call == 63).then_some("uname")
        });
        assert_eq!(unreadable, Vec::<Unreadable>::new());
        assert_eq!(named[0].object, "uname");
        let (unnamed, _) = refusals([&printed(FILTERED)], UNNAMED);
        assert_eq!(unnamed[0].object, "system call 63 of architecture c000003e");
    }

    /// Verifies: M4.283 (Landlock's refusals read, by their type alone).
    /// Technique: partition (a refusal with its domain's record; without
    /// it; the domain's record alone; a refusal whose fields do not read).
    /// Oracle: `AUDIT_LANDLOCK_ACCESS` refuses by its type
    /// (`include/uapi/linux/audit.h`); the domain's record names the program
    /// that laid it.
    #[test]
    fn landlock_s_refusal_is_one_by_its_type_and_named_by_its_domain_s_program() {
        let access = printed(
            "audit: type=1423 audit(1.000:5): domain=1a6fdc66f blockers=fs.read_file \
             path=\"/etc/shadow\" dev=\"vda2\" ino=42",
        );
        let domain = printed(
            "audit: type=1424 audit(1.000:5): domain=1a6fdc66f status=allocated \
             mode=enforcing pid=286 uid=0 exe=\"/usr/libexec/helper\" comm=\"helper\"",
        );
        let (read, unreadable) = refusals([&access, &domain], UNNAMED);
        assert_eq!(unreadable, Vec::<Unreadable>::new());
        assert_eq!(read.len(), 1, "the domain's record refuses nothing");
        let refusal = &read[0];
        assert_eq!(refusal.enforcer, Enforcer::Landlock);
        assert_eq!(refusal.wall, "lacking fs.read_file");
        assert_eq!(refusal.object, "/etc/shadow");
        assert_eq!(refusal.detail, " (domain 1a6fdc66f)");
        assert_eq!(
            (refusal.program.as_str(), refusal.pid),
            ("/usr/libexec/helper", Some(286))
        );
        // Read alone, its program unknown.
        let alone = access.refusal().expect("readable").expect("a refusal");
        assert_eq!((alone.program.as_str(), alone.pid), ("-", None));
        assert_eq!(domain.refusal(), Ok(None));
        // Its fields not as the kernel writes them: a reader may not pass
        // it over.
        let misshapen = printed("audit: type=1423 audit(1.000:6): domain=1 a b");
        let (read, unreadable) = refusals([&misshapen], UNNAMED);
        assert_eq!(read, Vec::<super::Refusal>::new());
        assert_eq!(unreadable, [Unreadable::Field("a b".to_owned())]);
        // Its fields named otherwise than read: a refusal all the same.
        let other = printed("audit: type=1423 audit(1.000:7): x=1");
        let read = other.refusal().expect("readable").expect("a refusal");
        assert_eq!(
            (read.wall.as_str(), read.object.as_str()),
            ("lacking -", "x=1")
        );
        // A path the kernel could not write: said by the fields it did.
        let long = printed(
            "audit: type=1423 audit(1.000:8): domain=1 blockers=fs.read_file \
             path=<too_long> dev=\"vda2\" ino=42",
        );
        let read = long.refusal().expect("readable").expect("a refusal");
        assert_eq!(read.object, "path=<too_long> dev=vda2 ino=42");
        // A path the kernel wrote in hexadecimal, as it writes one with a
        // space: read back.
        let spaced = printed(
            "audit: type=1423 audit(1.000:9): domain=1 blockers=fs.read_file \
             path=2F746D702F612062 dev=\"vda2\" ino=42",
        );
        let read = spaced.refusal().expect("readable").expect("a refusal");
        assert_eq!(read.object, "/tmp/a b");
    }

    /// Verifies: M4.283 (where a refusal was said). Technique: partition
    /// (a record's stamp; an entry's microseconds, at a second's edge).
    /// Oracle: the record's stamp as the kernel prints it; the journal's
    /// realtime in microseconds.
    #[test]
    fn a_refusal_is_said_where_it_was_said() {
        let stamp = Stamp {
            seconds: 1,
            millis: 2,
            serial: 3,
        };
        assert_eq!(Seen::Audit(stamp).to_string(), "audit(1.002:3)");
        assert_eq!(
            Seen::Journal(1_000_000).to_string(),
            "the journal's entry of 1.000000 s into the boot"
        );
        assert_eq!(
            Seen::Journal(999_999).to_string(),
            "the journal's entry of 0.999999 s into the boot"
        );
        assert!(Seen::Audit(stamp) < Seen::Journal(0));
    }

    /// Verifies: M4.283 (a console's refusals but those its test declares,
    /// each its program's; a declared one that never came fails, naming
    /// it). Technique: partition (none declared; the refusal declared; the
    /// same call declared for another program; another call declared; two
    /// programs' same call, one declared; declared and not on the console;
    /// declared and passed over by the test daemon too). Oracle: a declared
    /// refusal is its program, enforcer, wall and object.
    #[test]
    fn a_console_passes_over_the_program_s_refusal_its_test_declares_and_wants_it() {
        use super::{Borne, Console};
        let booted = "[ 0.0] Linux version 6.12\n[ 1.0] audit: type=2000 audit(1.000:1): x=1\n";
        let uname = FILTERED.replace(":44)", ":2)");
        let said = format!("{booted}[ 2.0] {uname}\n");
        let console = Console::read(&said);
        let names: super::Named<'_> = &|_, call| (call == 63).then_some("uname");
        assert_eq!(console.failures(names, &[]).len(), 1);
        let declared = Borne::of("/usr/bin/uname", "seccomp", "errno", "uname").expect("declared");
        assert_eq!(
            console.failures(names, std::slice::from_ref(&declared)),
            Vec::<String>::new()
        );
        let never = |failures: &[String], declared: &Borne| {
            failures.contains(&format!(
                "the test provokes {declared}, and no such refusal came"
            ))
        };
        for other in [
            Borne::of("/usr/bin/hostname", "seccomp", "errno", "uname").expect("declared"),
            Borne::of("/usr/bin/uname", "seccomp", "errno", "uname2").expect("declared"),
        ] {
            let failures = console.failures(names, std::slice::from_ref(&other));
            assert_eq!(failures.len(), 2, "{failures:?}");
            assert!(
                failures[0].starts_with("refused, on the serial line:"),
                "{failures:?}"
            );
            assert!(never(&failures, &other), "{failures:?}");
        }
        // The same call of a second program stays a refusal, the declared
        // program's passed over.
        let hostname = uname.replace(":2)", ":3)").replace(
            "pid=300 comm=\"uname\" exe=\"/usr/bin/uname\"",
            "pid=301 comm=\"hostname\" exe=\"/usr/bin/hostname\"",
        );
        let both = Console::read(&format!("{said}[ 3.0] {hostname}\n"));
        let failures = both.failures(names, std::slice::from_ref(&declared));
        assert_eq!(
            failures,
            vec![
                "refused, on the serial line:\nseccomp system-call filter answering errno:\n  \
                 uname by /usr/bin/hostname (301) at audit(1798123974.700:3)"
                    .to_owned()
            ]
        );
        // Declared, and the console quiet: the test did not provoke it.
        assert_eq!(
            Console::read(booted).failures(names, std::slice::from_ref(&declared)),
            vec![
                "the test provokes /usr/bin/uname's refusal by seccomp system-call filter \
                 answering errno refusing uname, and no such refusal came"
                    .to_owned()
            ]
        );
        // Declared, and its record one the test daemon also passed over for
        // a claim of its own: it came all the same.
        let passed = Console::read(&said)
            .excusing("TESTD excused a:b\tseccomp\terrno\tuname\taudit(1798123974.700:2)\n");
        assert_eq!(
            passed.failures(names, std::slice::from_ref(&declared)),
            Vec::<String>::new()
        );
    }

    /// Verifies: M4.283 (a claim's declared refusal passed over by its
    /// records alone). Technique: round trip, and partition over the line
    /// (as its transcript holds it; after the journal's prefix or before
    /// another writer's line, as a console shows it; a field missing; no
    /// enforcer; no stamp; a stamp misshapen; no id; another line). Oracle:
    /// docs/boot/testd.md's `TESTD excused` line.
    #[test]
    fn a_daemon_s_line_of_what_it_passed_over_reads_as_it_is_written() {
        use super::{EXCUSED, Excused};
        let excused = Excused {
            id: "updates:receiver_unix_alone".to_owned(),
            provoked: Provoked::of("apparmor", "/usr/sbin/x", "open /tmp/a\tb").expect("declared"),
            stamps: vec![
                Stamp {
                    seconds: 1_798_574_444,
                    millis: 52,
                    serial: 6,
                },
                Stamp {
                    seconds: 1_798_574_444,
                    millis: 964,
                    serial: 7,
                },
            ],
        };
        let line = excused.to_string();
        assert_eq!(
            line,
            "TESTD excused updates:receiver_unix_alone\tapparmor\t/usr/sbin/x\topen /tmp/a\\tb\t\
             audit(1798574444.052:6)\taudit(1798574444.964:7)"
        );
        assert_eq!(Excused::read(&line), Some(excused));
        for misshapen in [
            format!("[  435.74] atomos-testd[1102]: {line}\r"),
            format!("{line}[    3.1] audit: type=1326 audit(1.000:8): x"),
            format!("{EXCUSED}a:b\tseccomp\terrno"),
            format!("{EXCUSED}a:b\tnobody\terrno\tsocket\taudit(1.000:6)"),
            format!("{EXCUSED}a:b\tseccomp\terrno\tsocket"),
            format!("{EXCUSED}a:b\tseccomp\terrno\tsocket\taudit(1.00:6)"),
            format!("{EXCUSED}a:b\tseccomp\terrno\tsocket\t(1.000:6)"),
            format!("{EXCUSED}\tseccomp\terrno\tsocket\taudit(1.000:6)"),
            "TESTD ok a:b [c:1]".to_owned(),
        ] {
            assert_eq!(Excused::read(&misshapen), None, "{misshapen}");
        }
        assert_eq!(Stamp::read("audit(1.000)"), None);
        assert_eq!(Stamp::read("audit(1:6)"), None);
    }

    /// Verifies: M4.283 (a console's refusals but those the daemon passed
    /// over, by their records). Technique: partition (the record named; one
    /// of another stamp; the stamp named for another refusal; the line on
    /// the console and not in the transcript). Oracle: the coordinator's
    /// ruling of 2026-12-29 -- no refusal is excused as a kind.
    #[test]
    fn a_console_passes_over_the_records_the_daemon_passed_over_and_no_other() {
        use super::{Console, Excused};
        let names: super::Named<'_> = &|_, call| (call == 63).then_some("uname");
        let said = |passed: &str| {
            format!(
                "[ 0.0] Linux version 6.12\n[ 1.0] audit: type=2000 audit(1.000:1): x=1\n\
                 [ 2.0] {}\n[ 2.1] {}\n{passed}\n",
                FILTERED.replace(":44)", ":2)"),
                FILTERED.replace(":44)", ":3)")
            )
        };
        let at = |serial| Stamp {
            seconds: 1_798_123_974,
            millis: 700,
            serial,
        };
        let line = |object: &str, serial| {
            Excused {
                id: "a:b".to_owned(),
                provoked: Provoked::of("seccomp", "errno", object).expect("declared"),
                stamps: vec![at(serial)],
            }
            .to_string()
        };
        let passed = Console::read(&said("")).excusing(&line("uname", 2));
        assert_eq!(passed.excused.len(), 1);
        let left = passed.failures(names, &[]);
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].contains("audit(1798123974.700:3)"), "{left:?}");
        assert!(!left[0].contains("audit(1798123974.700:2)"), "{left:?}");
        let other = Console::read(&said(""))
            .excusing(&line("socket", 2))
            .failures(names, &[]);
        assert!(other[0].contains("audit(1798123974.700:2)"), "{other:?}");
        let forged = Console::read(&said(&line("uname", 2)));
        assert_eq!(forged.excused, Vec::new());
        assert_eq!(
            forged.failures(names, &[]),
            Console::read(&said("")).failures(names, &[])
        );
    }

    /// Requirement: M4.283 -- a refusal a program bears by design, as its
    /// walls declare it, is passed over: its program's, by its enforcer's
    /// answer, of its call, and no other. Technique: partition over the
    /// fields a declaration names, each changed in turn as the breaker.
    /// Oracle: the signin row's serial line on 7b51f0c9407 (`mincore` and
    /// `socket` refused with errno to /usr/lib/chromium/chromium).
    #[test]
    fn a_refusal_a_program_bears_is_passed_over_and_no_other() {
        use super::{Borne, Console};
        let names: super::Named<'_> = &|_, call| match call {
            27 => Some("mincore"),
            41 => Some("socket"),
            63 => Some("uname"),
            _ => None,
        };
        let browser = "/usr/lib/chromium/chromium";
        let record = |serial: u32, call: u32, exe: &str, code: &str| {
            format!(
                "[ 2.{serial}] {}",
                FILTERED
                    .replace(":44)", &format!(":{serial})"))
                    .replace("syscall=63", &format!("syscall={call}"))
                    .replace("exe=\"/usr/bin/uname\"", &format!("exe=\"{exe}\""))
                    .replace("code=0x50000", code)
            )
        };
        let said = |lines: &[String]| {
            format!(
                "[ 0.0] Linux version 6.12\n[ 1.0] audit: type=2000 audit(1.000:1): x=1\n{}\n",
                lines.join("\n")
            )
        };
        let borne = [
            Borne::of(browser, "seccomp", "errno", "mincore").expect("declared"),
            Borne::of(browser, "seccomp", "errno", "socket").expect("declared"),
        ];
        assert_eq!(Borne::of(browser, "smack", "errno", "mincore"), None);
        // The browser's own errors to the calls it bears: nothing fails.
        let bearing = said(&[
            record(2, 27, browser, "code=0x50000"),
            record(3, 41, browser, "code=0x50000"),
        ]);
        assert_eq!(
            Console::read(&bearing)
                .bearing(borne.clone())
                .failures(names, &[]),
            Vec::<String>::new()
        );
        // Undeclared, the same records fail.
        assert_eq!(Console::read(&bearing).failures(names, &[]).len(), 1);
        // Each breaker: another program's same call, the browser's other
        // call, and another answer to a call it bears -- each stays a
        // refusal.
        for (line, why) in [
            (
                record(2, 27, "/usr/bin/uname", "code=0x50000"),
                "another program",
            ),
            (record(2, 63, browser, "code=0x50000"), "another call"),
            (record(2, 41, browser, "code=0x80000000"), "another answer"),
        ] {
            let left = Console::read(&said(&[line]))
                .bearing(borne.clone())
                .failures(names, &[]);
            assert_eq!(left.len(), 1, "{why}: {left:?}");
            assert!(
                left[0].contains("audit(1798123974.700:2)"),
                "{why}: {left:?}"
            );
        }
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
    /// systemd's status; one cut off in its middle; one really missing; one
    /// the kernel printed into a line journald forwarded and had not ended).
    /// Oracle: the serials the kernel numbered, one to twenty-seven, each
    /// printed in one piece.
    #[test]
    fn a_record_is_read_at_its_stamp_wherever_it_stands_in_the_line() {
        use super::Console;
        let shown = |lines: &[String]| Console::read(&lines.join("\n"));
        let booted: Vec<String> = BOOTED.iter().map(|line| (*line).to_owned()).collect();
        let console = shown(&booted);
        assert_eq!(console.failures(UNNAMED, &[]), Vec::<String>::new());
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
                .failures(UNNAMED, &[])
                .contains(&"the kernel's audit records 25 are not on the console: lost".to_owned())
        );

        let without: Vec<String> = booted
            .iter()
            .filter(|line| !line.contains(":12)"))
            .cloned()
            .collect();
        assert_eq!(
            shown(&without).failures(UNNAMED, &[]),
            vec!["the kernel's audit records 12 are not on the console: lost".to_owned()]
        );

        // As a desktop's boot showed records 4 to 6: the kernel's record
        // between a forwarded line's text and its end, which follows alone.
        let forwarded = [
            without.clone(),
            vec![
                "[    7.405296] systemd[1]: Finished x.service - X.[    8.081909] audit: \
                 type=1326 audit(1798610983.484:12): auid=4294967295 uid=0 gid=0 \
                 ses=4294967295 subj=unconfined pid=550 comm=\"NetworkManager\" \
                 exe=\"/usr/sbin/NetworkManager\" sig=0 arch=c000003e syscall=435 compat=0 \
                 ip=0x7fd3606f24e9 code=0x50000\r"
                    .to_owned(),
                "\r".to_owned(),
            ],
        ]
        .concat();
        let console = shown(&forwarded);
        assert_eq!(console.records.len(), 27);
        assert!(
            console
                .records
                .iter()
                .any(|record| record.stamp.serial == 12 && record.kind == 1326),
            "{console:?}"
        );
        // Its call `clone3`, answered by design: nothing lost, nothing refused.
        assert_eq!(console.failures(UNNAMED, &[]), Vec::<String>::new());
    }

    /// Verifies: M4.9 (a profile made to refuse its own service), M4.283 (a
    /// refusal the test declares beside it). Technique: partition (the
    /// provoked profile's refusal; another's beside it; none of the
    /// provoked's; a declared refusal beside the provoked profile's that
    /// came, and one that did not). Oracle: the record's `profile`, and a
    /// declared refusal is its program, enforcer, wall and object.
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
            provoked.failures_provoking(UNNAMED, Some("atomos-zfs-arc"), &[]),
            Vec::<String>::new()
        );
        assert_eq!(provoked.failures(UNNAMED, &[]).len(), 1);
        let beside = Console::read(&format!(
            "{booted}{}{}",
            refusal(2, "atomos-zfs-arc"),
            refusal(3, "unbound")
        ));
        let failures = beside.failures_provoking(UNNAMED, Some("atomos-zfs-arc"), &[]);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures
                .iter()
                .all(|line| line.contains("profile unbound") && !line.contains("atomos-zfs-arc")),
            "{failures:?}"
        );
        // A refusal the test declares beside the provoked profile: passed
        // over where it came, and a failure of its own where it did not.
        let declared =
            super::Borne::of("x", "apparmor", "unconfined", "open /etc/x").expect("declared");
        let unconfined = Console::read(&format!(
            "{booted}{}{}",
            refusal(2, "atomos-zfs-arc"),
            refusal(3, "unconfined")
        ));
        assert_eq!(
            unconfined.failures_provoking(
                UNNAMED,
                Some("atomos-zfs-arc"),
                std::slice::from_ref(&declared)
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            provoked.failures_provoking(
                UNNAMED,
                Some("atomos-zfs-arc"),
                std::slice::from_ref(&declared)
            ),
            vec![
                "the test provokes x's refusal by apparmor profile unconfined refusing open \
                 /etc/x, and no such refusal came"
                    .to_owned()
            ]
        );
        assert_eq!(
            Console::read(booted).failures_provoking(UNNAMED, Some("atomos-zfs-arc"), &[]),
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
            let _ = Filtered::read(&line);
            let _ = lost(&line);
            let _ = looks_like_a_refusal(&line);
            let _ = super::Console::read(&line).failures(UNNAMED, &[]);
        }
    }
}
