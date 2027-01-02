// SPDX-License-Identifier: Apache-2.0

//! Who may ask a service: one typed [`Rule`], given by each service as
//! data, and judged by one function over a [`crate::Caller`]
//! ([`crate::Caller::admitted`], decision 0216 as amended on 2026-12-23).
//! A service names the callers it admits as a list of rules; the first
//! rule that admits the caller is the verdict, its index in the list, and
//! a caller no rule admits is refused.
//!
//! **The kinds.** Each kind is one question with one answer, read from the
//! kernel's word on the connection and logind's and the control groups'
//! files, never from what the caller says:
//!
//! - [`Rule::AnyUser`] and [`Rule::User`] judge the user the kernel named
//!   at `connect(2)` (`SO_PEERCRED`), and nothing of its process: a
//!   connection whose process has ended since still speaks for its user.
//! - [`Rule::PersonUnit`] judges a process of a unit of the person's own
//!   service manager, the person logged in -- a hurdle within one user, not
//!   a boundary (the crate's documentation).
//! - [`Rule::Session`] judges a process of an open logind session of a
//!   kind -- its class and the PAM service that opened it -- as the
//!   session's leader alone or as any of its processes ([`Role`]).
//! - [`Rule::SystemUnit`], the one kind of a caller in a system unit
//!   (coretech-r96 N-E1), judges a process of a unit of the system's
//!   manager by its slice, its name and the account it runs as
//!   ([`SystemUnit`]): listed by that unit's own group, a system unit's
//!   group that delegates nothing being root's, so that no process moves
//!   itself into it and only root makes or changes a system unit. Run
//!   directly in its own user's session slice ([`unit::session_group`]) --
//!   one of its own, or the person's instance of a session service --, the
//!   user is the kernel's word and the slice is that user's alone: the same
//!   name in another person's slice, in a person's own service manager or
//!   in a session's scope lists none of its processes here. How a system
//!   service that sees no other user's `/proc` tells the login screen, a
//!   unit of its own, from every other process of its account. In the
//!   system's slice ([`unit::system_group`]) it runs as the account the
//!   rule names, whichever where it names any: how a system service tells
//!   another system service of an account of its own -- the person's
//!   credential store, to which the login daemon hands their store key --
//!   from every other process. In another slice of the system's manager
//!   ([`unit::slice_group`]: the slice nested by its name's dashes as
//!   systemd places it, `atomos-test.slice` in `atomos.slice`) it runs as
//!   the account the rule names, asked before anything of the process: how
//!   a service that runs as a person and sees no root process's `/proc` --
//!   the compositor -- tells the one unit that may observe it, the test
//!   agent's (the session road, D-20261227-1526-4), from every other
//!   process of root's or the person's. That slice is never
//!   `system.slice`, so that a unit has one spelling.
//! - [`Rule::ActiveLocalSession`] judges a process of the person in front
//!   of the machine: its session, as polkitd places a subject
//!   ([`placed_session`]), in the foreground of a seat and opened at the
//!   machine ([`crate::session::Record::in_front`]) -- polkit's
//!   `allow_active`, without the remote session polkit lets pass where it
//!   has a seat.
//! - [`Rule::ActiveLocalUser`] judges the user the kernel named: whether
//!   any session of theirs is in front of the machine, as
//!   [`Rule::ActiveLocalSession`] judges a session -- their text console's
//!   as well as their desktop's --, and nothing of its process: for a
//!   service to which who sits at the machine matters, and not the session
//!   the caller's process is placed in -- the sound server, granted
//!   realtime while its person sits at a text console with the desktop
//!   behind it (decision 0253, as the coordinator ruled on 2026-12-28).
//!
//! **The order.** The rules are ordered by what they admit: the list
//! `[a, b]` admits what `a` admits and what `b` admits. A rule appended to
//! a list takes no admission away, nor changes the verdict of a caller an
//! earlier rule admits; [`Rule::AnyUser`] admits every caller every other
//! rule admits; [`Role::Member`] admits every process [`Role::Leader`]
//! does, of the same kind; [`Rule::ActiveLocalUser`] every caller
//! [`Rule::ActiveLocalSession`] admits. That holds over every machine
//! whose files read; a file that does not read refuses, whatever a later
//! rule would say (it fails closed). A rule put before the others takes
//! no admission away either, but for a process that ended since it
//! connected: a rule that reads the process refuses one that cannot be
//! read, where a rule of the user alone after it would have admitted the
//! connection.
//!
//! **The person's-user bound.** A person's own service states its rules
//! with the person it serves ([`crate::PersonService`]): once a rule admits
//! a caller, one whose user -- the kernel's word at `connect(2)`, or the
//! bus's for a sender -- is not that person is refused
//! ([`Refusal::Unserved`], [`crate::PersonService::admitted`]), naming
//! the rule and the kind of user it is. It narrows every rule of the list
//! alike, and changes no verdict on the person's own callers: the order
//! above holds within it. A service of the machine's states no person, and
//! is judged by its rules alone.
//!
//! **The work a caller costs.** A caller whose person sits in front of no
//! seat costs [`Rule::ActiveLocalSession`] a handful of files -- the
//! person's sessions' scopes and logind's records of them --, however many
//! groups the person makes in their own manager; the person in front, at
//! most [`MOST_GROUPS`] groups of their slice. [`Rule::ActiveLocalUser`]
//! costs the handful alone, in front or not.
//!
//! **polkit, one kind still to come.** polkit's authorisation of an action
//! is polkitd's, over the system bus, with its agent's prompt (decision
//! 0244, Q-364), which this crate does not speak (decision 0216, point 3).
//! It is one kind of this rule all the same, `Polkit(action)`, whose
//! verdict judges nothing itself: it hands the action back to the service,
//! which asks polkitd through its own client. The kind is built with its
//! first service, the Network Manager's machine-wide changes (roadmap
//! M21.31), and not before.
//!
//! **What is not here.** A system unit's identity -- installed, not
//! transient, its fragment under `/usr` (rulebook R22.35) -- is the system
//! manager's to say, over its bus: no kind of this rule, but one function
//! beside 03-systemdclient's client (archreview-r18 R18-24).

use std::path::Path;

use crate::session::{self, Record};
use crate::unit::{self, Group};
use crate::{Refusal, Role, Roots, Rule, SessionKind, Stranger, SystemUnit, UserUnit};

/// The groups below a person's slice read at most to find a process's
/// session, slices and units together: far more than a desktop runs, and a
/// bound on the work a caller costs.
pub const MOST_GROUPS: usize = 4096;

/// Every unit a rule of `rules` names one whose slice and name each name
/// one component of a path ([`UserUnit`]).
///
/// # Errors
///
/// [`Refusal::Unnamable`] for the first that does not, before any file is
/// read.
pub(crate) fn named(rules: &[Rule<'_>]) -> Result<(), Refusal> {
    let unnamable = rules
        .iter()
        .flat_map(|rule| match rule {
            Rule::PersonUnit(unit) => vec![unit.slice, unit.name],
            Rule::SystemUnit(SystemUnit::Own(unit) | SystemUnit::System(unit, _)) => vec![*unit],
            Rule::SystemUnit(SystemUnit::Slice(slice, unit, _)) => vec![*slice, *unit],
            _ => Vec::new(),
        })
        .find(|word| !one_component(word))
        .or_else(|| {
            // A slice of the system's manager is one systemd takes below the
            // root, and never `system.slice`, whose units are
            // `SystemUnit::System`'s alone: one unit, one spelling.
            rules.iter().find_map(|rule| match rule {
                Rule::SystemUnit(SystemUnit::Slice(slice, _, _))
                    if *slice == "system.slice" || unit::slice_groups(slice).is_none() =>
                {
                    Some(*slice)
                }
                _ => None,
            })
        });
    match unnamable {
        Some(word) => Err(Refusal::Unnamable {
            unit: word.to_owned(),
        }),
        None => Ok(()),
    }
}

/// Whether `word` is one component of a path: neither empty, `.` nor
/// `..`, and with neither `/` nor NUL in it.
fn one_component(word: &str) -> bool {
    !matches!(word, "" | "." | "..") && !word.contains(['/', '\0'])
}

/// The verdict of `rules` on a caller of user `uid` whose process
/// `process` names -- asked only once a rule reads the process, and at most
/// once --, judged under `roots`: the index of the first rule that admits
/// it, and the process's number where it was read.
///
/// # Errors
///
/// What `process` answers where the process cannot be named; a file that
/// cannot be read or does not read ([`Refusal`]); [`Refusal::Unadmitted`]
/// for a caller no rule admits.
pub(crate) fn judge(
    uid: u32,
    mut process: impl FnMut() -> Result<u32, Refusal>,
    roots: &Roots,
    rules: &[Rule<'_>],
) -> Result<(usize, Option<u32>), Refusal> {
    named(rules)?;
    let mut pid = None;
    let mut why = Vec::new();
    for (index, rule) in rules.iter().enumerate() {
        let answer = match *rule {
            Rule::AnyUser => Answer::Admitted,
            Rule::User(user) if user == uid => Answer::Admitted,
            Rule::User(user) => Answer::Not(format!("not user {user}")),
            Rule::PersonUnit(unit) => {
                in_person_unit(uid, number(&mut pid, &mut process)?, roots, &unit)?
            }
            Rule::Session(kind, role) => {
                in_session(uid, number(&mut pid, &mut process)?, roots, kind, role)?
            }
            // The account it must run as, asked before anything of the
            // process.
            Rule::SystemUnit(
                SystemUnit::System(name, account) | SystemUnit::Slice(_, name, account),
            ) if !account.is(uid) => {
                Answer::Not(format!("{name} runs as {account}, not as user {uid}"))
            }
            Rule::SystemUnit(unit) => {
                in_system_unit(uid, number(&mut pid, &mut process)?, roots, &unit)?
            }
            Rule::ActiveLocalSession => in_front(uid, number(&mut pid, &mut process)?, roots)?,
            Rule::ActiveLocalUser => Answer::by(fronted(uid, roots)?, || unfronted(uid)),
        };
        match answer {
            Answer::Admitted => return Ok((index, pid)),
            Answer::Not(reason) => why.push(reason),
        }
    }
    Err(Refusal::Unadmitted {
        uid,
        pid,
        why: why.join("; "),
    })
}

/// The verdict of a person's own service's `rules` on a caller of user
/// `uid` ([`judge`]), held to the person it serves, `person`: a caller a
/// rule admits whose user is not the person is refused, by the rule that
/// admits it.
///
/// # Errors
///
/// As [`judge`]'s; [`Refusal::Unserved`] for a caller of another user than
/// `person` that a rule admits.
pub(crate) fn judge_served(
    person: u32,
    uid: u32,
    process: impl FnMut() -> Result<u32, Refusal>,
    roots: &Roots,
    rules: &[Rule<'_>],
) -> Result<(usize, Option<u32>), Refusal> {
    let (rule, pid) = judge(uid, process, roots, rules)?;
    if uid == person {
        Ok((rule, pid))
    } else {
        Err(Refusal::Unserved {
            rule,
            user: Stranger::of(uid),
        })
    }
}

/// A rule's answer on a caller: admitted, or why not.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// The rule admits it.
    Admitted,
    /// It does not, for the reason said.
    Not(String),
}

impl Answer {
    /// Admitted where `admitted`, else not, for `why`.
    fn by(admitted: bool, why: impl FnOnce() -> String) -> Self {
        if admitted {
            Self::Admitted
        } else {
            Self::Not(why())
        }
    }
}

/// The process's number: `pid` where it was read, else what `process`
/// answers, kept in `pid`.
fn number(
    pid: &mut Option<u32>,
    process: &mut impl FnMut() -> Result<u32, Refusal>,
) -> Result<u32, Refusal> {
    match *pid {
        Some(number) => Ok(number),
        None => Ok(*pid.insert(process()?)),
    }
}

/// Whether process `pid` of user `uid` is of an open session of `kind`,
/// in `role`.
fn in_session(
    uid: u32,
    pid: u32,
    roots: &Roots,
    kind: SessionKind<'_>,
    role: Role,
) -> Result<Answer, Refusal> {
    match crate::judged_session_process(uid, pid, roots, kind) {
        Ok(found) => Ok(Answer::by(role == Role::Member || found.leader, || {
            format!("not the leader of session {}", found.id)
        })),
        Err(Refusal::Sessionless { .. }) => Ok(Answer::Not(format!(
            "in no open session of class {} by {}",
            kind.class, kind.service
        ))),
        Err(refusal) => Err(refusal),
    }
}

/// Whether process `pid` of user `uid` is of the person in front of the
/// machine: its session ([`session_of`]) one of theirs in front
/// ([`Record::in_front`]).
fn in_front(uid: u32, pid: u32, roots: &Roots) -> Result<Answer, Refusal> {
    if !fronted(uid, roots)? {
        return Ok(Answer::Not(unfronted(uid)));
    }
    let Some(id) = session_of(uid, pid, roots)? else {
        return Ok(Answer::Not("in no session polkitd places it in".to_owned()));
    };
    Ok(
        match recorded(roots, &id)?.filter(|record| record.uid == uid) {
            Some(record) => Answer::by(record.in_front(), || {
                format!("its session {id} is not in front: {}", away(&record))
            }),
            None => Answer::Not(format!("its session {id} is no session of user {uid}'s")),
        },
    )
}

/// Why user `uid` is not in front of the machine.
fn unfronted(uid: u32) -> String {
    format!("no session of user {uid}'s is in front of a seat")
}

/// Why `record`'s session is not in front of the machine: its state, its
/// seat and where it was opened, as logind writes them.
fn away(record: &Record) -> String {
    let seat = record
        .seat
        .as_deref()
        .map_or_else(|| "on no seat".to_owned(), |seat| format!("on {seat}"));
    let opened = match record.remote {
        Some(false) => "opened at the machine",
        Some(true) => "opened from afar",
        None => "opened where logind does not say",
    };
    format!("{}, {seat}, {opened}", record.state.word())
}

/// Whether a session of user `uid` is in front of the machine, as the
/// files under `roots` say: one whose scope is in the person's slice, or
/// the person's display session -- every session [`session_of`] can name.
/// Read before the process is looked for, so that a person not in front
/// costs no more than these few files: their slice's own groups are
/// logind's and the system manager's to make, never the person's.
fn fronted(uid: u32, roots: &Roots) -> Result<bool, Refusal> {
    let slice = roots.groups.join(format!("user.slice/user-{uid}.slice"));
    let scopes = below(&slice, uid, MOST_GROUPS)?;
    let sessions = scopes
        .iter()
        .filter_map(|name| name.strip_prefix("session-")?.strip_suffix(".scope"))
        .map(str::to_owned)
        .chain(display_session(&roots.users, uid)?);
    for id in sessions {
        if recorded(roots, &id)?.is_some_and(|record| record.uid == uid && record.in_front()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The display session of person `uid`, as logind's record of them under
/// `users` names it (`sd_uid_get_display(3)`): none where the record names
/// none or is not there -- never was, or went between two reads, the
/// person signing out --, and the record's read failure said, never taken
/// for none: who is in front is told, or not told.
///
/// # Errors
///
/// [`Refusal::Unreadable`] for a record that is there and does not read.
fn display_session(users: &Path, uid: u32) -> Result<Option<String>, Refusal> {
    Ok(crate::present(crate::read(&users.join(uid.to_string())))?
        .as_deref()
        .and_then(crate::logind::display)
        .map(str::to_owned))
}

atomos_error::error! {
    /// Why [`placed_session`] places a process in no session it can name.
    #[derive(Debug)]
    pub enum Unplaced {
        /// A group of the person's manager that is no unit's: a slice, or the
        /// manager itself.
        #[error(transparent)]
        Unit(#[from] unit::Error),
        /// logind's record of the person, which names their display session,
        /// is there and does not read.
        #[error(transparent)]
        Record(Box<Refusal>),
    }
}

/// Whether process `pid` is in the group of `unit` of user `uid`'s own
/// manager, the person logged in.
fn in_person_unit(
    uid: u32,
    pid: u32,
    roots: &Roots,
    unit: &UserUnit<'_>,
) -> Result<Answer, Refusal> {
    // logind keeps a record of every person whose manager runs, and none of
    // anybody else.
    let state = match crate::present(crate::read(&roots.users.join(uid.to_string())))? {
        Some(record) => {
            crate::logind::read(&record).map_err(|source| Refusal::Unrecorded { uid, source })?
        }
        None => crate::logind::State::Offline,
    };
    if !state.logged_in() {
        return Ok(Answer::Not(format!(
            "user {uid} is not logged in: logind says {}",
            state.word()
        )));
    }
    // A unit that does not run has no group: none of its processes.
    let group = roots
        .groups
        .join(crate::group_of(uid, unit).trim_start_matches('/'));
    Ok(Answer::by(listed_in(&group, uid, unit.name, pid)?, || {
        format!("not in {}", unit.name)
    }))
}

/// Whether process `pid` of user `uid`, already of the account `unit` runs
/// as ([`Account::is`](crate::Account::is), asked by [`judge`] before the
/// process), is of the system unit `unit`: in that user's session slice, in
/// the system's or in another slice of the system's manager, as the unit's
/// own group lists its processes. A unit that does not run has no group,
/// and lists nobody.
fn in_system_unit(
    uid: u32,
    pid: u32,
    roots: &Roots,
    unit: &SystemUnit<'_>,
) -> Result<Answer, Refusal> {
    let name = unit.name();
    let group = roots.groups.join(unit.group(uid).trim_start_matches('/'));
    let listed = listed_in(&group, uid, name, pid)?;
    Ok(match unit {
        SystemUnit::System(..) => Answer::by(listed, || format!("not in the system's {name}")),
        SystemUnit::Slice(slice, ..) => Answer::by(listed, || format!("not in {name} of {slice}")),
        SystemUnit::Own(_) | SystemUnit::Person(_) => Answer::by(listed, || {
            format!("not in {name} of user {uid}'s session slice")
        }),
    })
}

/// Whether the group at `group` lists process `pid` among its own; a
/// group that is not there lists nobody.
fn listed_in(group: &Path, uid: u32, unit: &str, pid: u32) -> Result<bool, Refusal> {
    let listed = crate::present(crate::read(&group.join("cgroup.procs")))?.unwrap_or_default();
    let members = crate::members::read(&listed).map_err(|source| Refusal::Unlisted {
        uid,
        unit: unit.to_owned(),
        source,
    })?;
    Ok(members.contains(&pid))
}

/// logind's record of session `id`, under `roots`: none where it is not
/// there or does not read -- a session closed, or one that holds no
/// process that may ask.
fn recorded(roots: &Roots, id: &str) -> Result<Option<Record>, Refusal> {
    if !one_component(id) {
        return Ok(None);
    }
    Ok(crate::present(crate::read(&roots.sessions.join(id)))?
        .and_then(|text| session::read(&text).ok()))
}

/// The logind session process `pid` of user `uid` is of, as polkitd
/// places a subject (decision 0244, point 6) and as the files under `roots`
/// say: the session whose scope holds the process
/// (`sd_pid_get_session(3)`), or, for a process of a unit of the person's
/// own service manager, the person's display session
/// (`sd_uid_get_display(3)`). `None` for a process anywhere else -- of
/// another person, of the system, in a group of the manager that is no
/// unit's (a slice, or the manager's own) -- and for a person with no
/// display session.
///
/// The process is found where the control groups' file system lists it
/// (`cgroup.procs`, everyone's to read), below the person's slice
/// `user-<uid>.slice`: a service that judges it sees no other user's
/// `/proc` (`ProtectProc=invisible` kept).
///
/// # Errors
///
/// [`Refusal::Unreadable`] for a group that cannot be read,
/// [`Refusal::Unlisted`] for one whose processes do not read, and
/// [`Refusal::Overgrown`] for a person's slice of more than
/// [`MOST_GROUPS`] groups.
pub(crate) fn session_of(uid: u32, pid: u32, roots: &Roots) -> Result<Option<String>, Refusal> {
    let slice = format!("/user.slice/user-{uid}.slice");
    let Some(path) = found(&roots.groups, &slice, uid, pid)? else {
        return Ok(None);
    };
    let group = unit::at(&path).map_err(Refusal::Unplaced)?;
    match placed_session(&group, uid, &roots.users) {
        Ok(session) => Ok(session),
        // A group of the manager that is no unit's is no session's.
        Err(Unplaced::Unit(_)) => Ok(None),
        Err(Unplaced::Record(refusal)) => Err(*refusal),
    }
}

/// The logind session polkitd places a process of user `uid` in whose
/// control group is `group` (decision 0244, point 6): the session whose
/// scope `group` is (`sd_pid_get_session(3)`), or, for a unit of the
/// person's own service manager, the person's display session as logind's
/// record under `users` names it (`sd_uid_get_display(3)`) -- none where
/// it names none or cannot be read. `None` for a group anywhere else. The
/// one placement both the polkit agent (which reads a subject's group from
/// `/proc`, its person's own) and [`Rule::ActiveLocalSession`] (which
/// finds it in the control groups' file system) make.
///
/// # Errors
///
/// [`Unplaced::Unit`] for a group of the person's manager that is no
/// unit's: a slice, or the manager itself; [`Unplaced::Record`] for a
/// record of the person that is there and does not read.
pub fn placed_session(
    group: &Group<'_>,
    uid: u32,
    users: &Path,
) -> Result<Option<String>, Unplaced> {
    if let Some(id) = group.session(uid) {
        return Ok(Some(id.to_owned()));
    }
    if group.manager(uid)?.is_none() {
        return Ok(None);
    }
    display_session(users, uid).map_err(|refusal| Unplaced::Record(Box::new(refusal)))
}

/// The path, from the hierarchy's root, of the group at or below `top`
/// whose own processes list `pid`, its groups read under `groups`
/// depth first, in the order of their names; none where no group lists it.
fn found(groups: &Path, top: &str, uid: u32, pid: u32) -> Result<Option<String>, Refusal> {
    let mut waiting = vec![top.to_owned()];
    let mut read = 0_usize;
    while let Some(path) = waiting.pop() {
        // Every group read or waiting counts, so that no more than
        // MOST_GROUPS are ever kept.
        read += 1;
        let directory = groups.join(path.trim_start_matches('/'));
        let name = path.rsplit('/').next().unwrap_or_default();
        if listed_in(&directory, uid, name, pid)? {
            return Ok(Some(path));
        }
        let room = MOST_GROUPS.saturating_sub(read + waiting.len());
        let mut below = below(&directory, uid, room)?;
        // Popped in the order of their names.
        below.sort_unstable_by(|one, other| other.cmp(one));
        waiting.extend(below.into_iter().map(|name| format!("{path}/{name}")));
    }
    Ok(None)
}

/// The groups directly below the group at `directory`: its directories;
/// none where it is not there, or is being removed ([`crate::absent`]).
///
/// # Errors
///
/// [`Refusal::Unreadable`] for a directory that cannot be listed, and
/// [`Refusal::Overgrown`], for user `uid`, past `room` groups -- found
/// while it is listed, before any more is kept.
fn below(directory: &Path, uid: u32, room: usize) -> Result<Vec<String>, Refusal> {
    let unreadable = |source| Refusal::Unreadable {
        path: directory.to_owned(),
        source,
    };
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if crate::absent(&error) => return Ok(Vec::new()),
        Err(error) => return Err(unreadable(error)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unreadable)?;
        if entry.file_type().map_err(unreadable)?.is_dir() {
            if names.len() == room {
                return Err(Refusal::Overgrown { uid });
            }
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_error::said;
    use proptest::prelude::*;

    use super::{MOST_GROUPS, Role, Rule, fronted, judge, judge_served, session_of};
    use crate::tests::SCREEN;
    use crate::{Account, Refusal, Roots, SessionKind, Stranger, SystemUnit, UserUnit};

    /// The person the tests judge.
    const PERSON: u32 = 1000;

    /// The process the tests judge.
    const PID: u32 = 42;

    /// A unit of the person's manager's session's infrastructure.
    const INFRASTRUCTURE: UserUnit<'static> = UserUnit {
        slice: "session.slice",
        name: "atomos-asking.service",
    };

    /// An app's unit of the person's manager.
    const APP: UserUnit<'static> = UserUnit {
        slice: "app.slice",
        name: "app-org.atomos.Settings.service",
    };

    /// A system unit of an account of its own: the person's credential
    /// store's, which the login daemon hands their store key to.
    const STORE: &str = "atomos-credentials-store@1000.service";

    /// The test agent's unit, root's in its slice of the system's manager,
    /// as the compositor judges its observer by it.
    const AGENT: SystemUnit<'static> =
        SystemUnit::Slice("atomos-test.slice", "atomos-testd.service", Account::Root);

    /// The agent's own group below the groups' root, as systemd places
    /// it: `atomos-test.slice` in `atomos.slice`, by its name's dash.
    const AGENT_GROUP: &str = "atomos.slice/atomos-test.slice/atomos-testd.service";

    /// The desktop's sessions.
    const DESKTOP: SessionKind<'static> = SessionKind {
        class: "user",
        service: "atomos-desktop",
    };

    /// The text console's, as `login(1)` opens them.
    const CONSOLE: SessionKind<'static> = SessionKind {
        class: "user",
        service: "login",
    };

    /// The greeter's.
    const GREETER: SessionKind<'static> = SessionKind {
        class: "greeter",
        service: "atomos-greeter",
    };

    /// Empty roots under `at`.
    fn roots(at: &Path) -> Roots {
        let roots = Roots {
            groups: at.join("cgroup"),
            users: at.join("users"),
            sessions: at.join("sessions"),
        };
        for directory in [&roots.groups, &roots.users, &roots.sessions] {
            std::fs::create_dir_all(directory).expect("a directory");
        }
        roots
    }

    /// Lists `pids` as the processes of the group at `path`.
    fn group(roots: &Roots, path: &str, pids: &[u32]) {
        let directory = roots.groups.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(&directory).expect("a group");
        let listed: String = pids.iter().map(|pid| pid.to_string() + "\n").collect();
        std::fs::write(directory.join("cgroup.procs"), listed).expect("its processes");
    }

    /// Writes logind's record of `uid`: `state`, and `display` where given.
    fn person(roots: &Roots, uid: u32, state: &str, display: Option<&str>) {
        let display = display.map_or_default(|id| format!("DISPLAY={id}\n"));
        std::fs::write(
            roots.users.join(uid.to_string()),
            format!("NAME=ada\nSTATE={state}\n{display}"),
        )
        .expect("a record");
    }

    /// A session of the machine.
    #[derive(Debug, Clone)]
    struct Session {
        uid: u32,
        kind: SessionKind<'static>,
        state: &'static str,
        seat: bool,
        remote: bool,
        leader: u32,
    }

    /// Writes logind's record of `session`, as `id`, and its scope, holding
    /// `pids`.
    fn session(roots: &Roots, id: &str, session: &Session, pids: &[u32]) {
        let seat = if session.seat { "SEAT=seat0\n" } else { "" };
        std::fs::write(
            roots.sessions.join(id),
            format!(
                "UID={}\nACTIVE=1\nSTATE={}\nREMOTE={}\nCLASS={}\nSCOPE=session-{id}.scope\n\
                 {seat}SERVICE={}\nLEADER={}\n",
                session.uid,
                session.state,
                u8::from(session.remote),
                session.kind.class,
                session.kind.service,
                session.leader,
            ),
        )
        .expect("a record");
        group(
            roots,
            &format!("/user.slice/user-{}.slice/session-{id}.scope", session.uid),
            pids,
        );
    }

    /// The person's session in front of the machine.
    const IN_FRONT: Session = Session {
        uid: PERSON,
        kind: DESKTOP,
        state: "active",
        seat: true,
        remote: false,
        leader: 7,
    };

    /// Verifies: REQ-PERM-170. Technique: partition of logind's record of
    /// the person, which names their display session -- not there, there
    /// and unreadable (a directory in its place), naming a session in front,
    /// naming one behind -- the session's own scope left out, so that the
    /// record alone names it. Oracle: specification -- the coordinator,
    /// 2026-12-28: a record that does not read is said, never taken for
    /// none; one not there is none.
    /// Requirement: the compositor answers its observer by root in the
    /// test agent's system unit alone, by the one kind of a caller in a
    /// system unit (the session road, D-20261227-1526-4; coretech-r116
    /// N-E1; decision 0216's root-owned path). Technique: equivalence
    /// partitioning of the user and of where the process is listed, and
    /// error guessing of the names. Oracle: the unit's own group's
    /// `cgroup.procs`, at `<slice>/<unit>` with the slice nested by its
    /// name's dashes, as systemd places it (systemd.slice(5)).
    #[test]
    fn a_process_of_a_system_unit_is_judged_by_its_own_group_alone() {
        let at = tempfile::tempdir().expect("a directory");
        let judged = |uid: u32, roots: &Roots, unit: SystemUnit<'_>| {
            judge(uid, || Ok(PID), roots, &[Rule::SystemUnit(unit)])
                .map_err(|refusal| said(&refusal))
        };
        let listed = roots(&at.path().join("listed"));
        group(&listed, AGENT_GROUP, &[7, PID]);
        assert_eq!(judged(0, &listed, AGENT), Ok((0, Some(PID))));
        // Any user but root, refused before its process is asked, even
        // where the agent's group lists it.
        for uid in [PERSON, 990, 65_534, u32::MAX] {
            let asked = std::cell::Cell::new(false);
            let refused = judge(
                uid,
                || {
                    asked.set(true);
                    Ok(PID)
                },
                &listed,
                &[Rule::SystemUnit(AGENT)],
            );
            assert_eq!(
                refused.map_err(|refusal| said(&refusal)),
                Err(format!(
                    "a process of user {uid} is admitted by none of the rules: \
                     atomos-testd.service runs as root, not as user {uid}"
                ))
            );
            assert!(!asked.get(), "user {uid}'s process asked");
        }
        let outside = Err(format!(
            "process {PID} of user 0 is admitted by none of the rules: not in \
             atomos-testd.service of atomos-test.slice"
        ));
        // Another process of the unit's; the unit not running; the same
        // unit's name in another slice, another unit in the slice, and the
        // slice's name at the groups' root, where systemd never places a
        // slice whose name holds a dash, each listing the process.
        let other = roots(&at.path().join("other"));
        group(&other, AGENT_GROUP, &[7]);
        assert_eq!(judged(0, &other, AGENT), outside);
        let stopped = roots(&at.path().join("stopped"));
        assert_eq!(judged(0, &stopped, AGENT), outside);
        let elsewhere = roots(&at.path().join("elsewhere"));
        for place in [
            "system.slice/atomos-testd.service",
            "atomos.slice/atomos-test.slice/atomos-other.service",
            "atomos-test.slice/atomos-testd.service",
            "atomos.slice/atomos-testd.service",
        ] {
            group(&elsewhere, place, &[PID]);
        }
        assert_eq!(judged(0, &elsewhere, AGENT), outside);
        // A slice of no dash is the group at the root.
        let atomos = roots(&at.path().join("atomos"));
        group(&atomos, "atomos.slice/atomos-testd.service", &[PID]);
        let in_atomos = SystemUnit::Slice("atomos.slice", "atomos-testd.service", Account::Root);
        assert_eq!(judged(0, &atomos, in_atomos), Ok((0, Some(PID))));
        // Names that are no component, refused before anything is read --
        // and `system.slice`, whose units are `System`'s alone: one unit,
        // one spelling.
        for (slice, name) in [
            ("", "atomos-testd.service"),
            ("atomos-test.slice", ".."),
            ("a/b.slice", "atomos-testd.service"),
            ("atomos-test.slice", "a\0.service"),
            // No slice systemd takes: no `.slice`, the root slice, and an
            // empty part between dashes.
            ("atomos-test", "atomos-testd.service"),
            ("-.slice", "atomos-testd.service"),
            ("atomos--test.slice", "atomos-testd.service"),
            ("-atomos.slice", "atomos-testd.service"),
            ("system.slice", "atomos-testd.service"),
        ] {
            let refused = judge(
                0,
                || panic!("a process asked of {slice:?}/{name:?}"),
                &atomos,
                &[Rule::SystemUnit(SystemUnit::Slice(
                    slice,
                    name,
                    Account::Root,
                ))],
            );
            assert!(
                matches!(refused, Err(Refusal::Unnamable { .. })),
                "{slice:?}/{name:?}: {refused:?}"
            );
        }
        // A group's processes that do not read.
        let unread = roots(&at.path().join("unread"));
        std::fs::create_dir_all(unread.groups.join(AGENT_GROUP)).expect("a group");
        std::fs::write(
            unread.groups.join(AGENT_GROUP).join("cgroup.procs"),
            "forty-two\n",
        )
        .expect("its processes");
        assert_eq!(
            judged(0, &unread, AGENT),
            Err(
                "the processes of user 0's atomos-testd.service do not read: the line \
                 \"forty-two\" of the group's processes is no process ID"
                    .to_owned()
            )
        );
    }

    #[test]
    fn the_person_in_front_is_read_of_their_record_and_one_unreadable_is_said() {
        let at = tempfile::tempdir().expect("a directory");
        let missing = roots(&at.path().join("missing"));
        assert!(!fronted(PERSON, &missing).expect("told"));
        let unreadable = roots(&at.path().join("unreadable"));
        std::fs::create_dir(unreadable.users.join(PERSON.to_string()))
            .expect("a directory in its place");
        assert!(
            matches!(
                fronted(PERSON, &unreadable),
                Err(Refusal::Unreadable { ref path, .. }) if path.ends_with("1000")
            ),
            "{:?}",
            fronted(PERSON, &unreadable)
        );
        for (name, state, in_front) in [("front", "active", true), ("behind", "online", false)] {
            let roots = roots(&at.path().join(name));
            person(&roots, PERSON, "active", Some("c1"));
            session(&roots, "c1", &Session { state, ..IN_FRONT }, &[7]);
            std::fs::remove_dir_all(
                roots
                    .groups
                    .join(format!("user.slice/user-{PERSON}.slice/session-c1.scope")),
            )
            .expect("its scope left out");
            assert_eq!(fronted(PERSON, &roots).expect("told"), in_front, "{name}");
        }
    }

    /// The verdict of `rules` on process [`PID`] of `uid`.
    fn verdict(uid: u32, roots: &Roots, rules: &[Rule<'_>]) -> Result<usize, Refusal> {
        judge(uid, || Ok(PID), roots, rules).map(|(index, _)| index)
    }

    /// Verifies: REQ-PERM-170. Technique: decision-table. Oracle: specification.
    ///
    /// The person in front of the machine is admitted wherever polkitd
    /// places their process -- its own session's scope, or a unit of their
    /// manager while the display session is in front -- and nobody else
    /// (decision 0202 as amended 2026-12-23, decision 0244 point 6): the
    /// table runs over the process's place and the session's lines, judged
    /// by polkit's subject placement (`sd_pid_get_session`,
    /// `sd_uid_get_display`) and logind's record format (systemd 263).
    #[test]
    fn the_person_in_front_is_admitted_from_their_session_and_their_manager() {
        let at = tempfile::tempdir().expect("a directory");
        let manager = |unit: &UserUnit<'_>| crate::group_of(PERSON, unit);
        let cases: [(&str, Option<&str>, Session, bool); 10] = [
            // In the scope of the session in front.
            (
                "/user.slice/user-1000.slice/session-c1.scope",
                None,
                IN_FRONT,
                true,
            ),
            // An app of the manager, the display session in front.
            (&manager(&APP), Some("c1"), IN_FRONT, true),
            (&manager(&INFRASTRUCTURE), Some("c1"), IN_FRONT, true),
            // The same, no display session: nowhere.
            (&manager(&APP), None, IN_FRONT, false),
            // The manager's own scope, where systemd runs it: a unit's.
            (
                "/user.slice/user-1000.slice/user@1000.service/init.scope",
                Some("c1"),
                IN_FRONT,
                true,
            ),
            // The manager's group and a slice of it are no unit's, so no
            // session's.
            (
                "/user.slice/user-1000.slice/user@1000.service",
                Some("c1"),
                IN_FRONT,
                false,
            ),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice",
                Some("c1"),
                IN_FRONT,
                false,
            ),
            // The person's process outside their slice: a cron job.
            ("/system.slice/cron.service", Some("c1"), IN_FRONT, false),
            // Another person's session in front holds no process of theirs.
            (
                "/user.slice/user-1000.slice/session-c1.scope",
                None,
                Session {
                    uid: 1001,
                    ..IN_FRONT
                },
                false,
            ),
            // A session in front of another seat's person: SSH, remote.
            (
                "/user.slice/user-1000.slice/session-c1.scope",
                None,
                Session {
                    remote: true,
                    seat: false,
                    ..IN_FRONT
                },
                false,
            ),
        ];
        for (index, (place, display, front, admitted)) in cases.into_iter().enumerate() {
            let roots = roots(&at.path().join(index.to_string()));
            person(&roots, PERSON, "active", display);
            session(&roots, "c1", &front, &[front.leader]);
            group(&roots, place, &[PID]);
            assert_eq!(
                verdict(PERSON, &roots, &[Rule::ActiveLocalSession]).is_ok(),
                admitted,
                "{place} {display:?} {front:?}"
            );
        }
    }

    /// Verifies: REQ-PERM-170. Technique: partition. Oracle: specification.
    ///
    /// An SSH session of the person in front is refused, though the same
    /// person sits at the seat; a session not in the foreground likewise
    /// (decision 0202 as amended 2026-12-23): two sessions of one person,
    /// the process in each in turn, judged by logind's record of each.
    #[test]
    fn the_person_s_own_session_from_afar_is_refused_while_they_sit_in_front() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        person(&roots, PERSON, "active", Some("c1"));
        session(&roots, "c1", &IN_FRONT, &[7]);
        let ssh = Session {
            kind: SessionKind {
                class: "user",
                service: "sshd",
            },
            seat: false,
            remote: true,
            ..IN_FRONT
        };
        session(&roots, "4", &ssh, &[PID]);
        assert!(matches!(
            verdict(PERSON, &roots, &[Rule::ActiveLocalSession]),
            Err(Refusal::Unadmitted {
                uid: PERSON,
                pid: Some(PID),
                ..
            })
        ));
        // A second desktop session on the seat, switched away from.
        session(
            &roots,
            "4",
            &Session {
                state: "online",
                ..IN_FRONT
            },
            &[PID],
        );
        assert!(verdict(PERSON, &roots, &[Rule::ActiveLocalSession]).is_err());
        // The control: the same process in the session in front.
        session(&roots, "4", &IN_FRONT, &[PID]);
        assert_eq!(
            verdict(PERSON, &roots, &[Rule::ActiveLocalSession]).ok(),
            Some(0)
        );
    }

    /// Verifies: REQ-PERM-168, REQ-PERM-169. Technique: decision-table. Oracle: specification.
    ///
    /// The user of an active local session is admitted whatever their
    /// process -- here an app of their manager, placed in their display
    /// session, which is behind -- while a session of theirs, whichever, is
    /// in front of a seat: their text console's. Their console from afar,
    /// on a seat but opened from afar, or behind, another person's session
    /// in front, and nobody in front refuse (decision 0253, as the
    /// coordinator ruled on 2026-12-28). Over each case
    /// [`Rule::ActiveLocalSession`] refuses the same process, placed in the
    /// desktop behind: the two kinds differ exactly there.
    #[test]
    fn the_user_of_an_active_local_session_is_admitted_whatever_their_process() {
        let at = tempfile::tempdir().expect("a directory");
        let console = Session {
            kind: CONSOLE,
            leader: 8,
            ..IN_FRONT
        };
        let cases: [(Option<Session>, Option<Session>, bool); 6] = [
            // Their text console in front, the desktop behind.
            (Some(console.clone()), None, true),
            // Their login over SSH.
            (
                Some(Session {
                    seat: false,
                    remote: true,
                    ..console.clone()
                }),
                None,
                false,
            ),
            // On a seat, and opened from afar.
            (
                Some(Session {
                    remote: true,
                    ..console.clone()
                }),
                None,
                false,
            ),
            // Their console switched away from.
            (
                Some(Session {
                    state: "online",
                    ..console.clone()
                }),
                None,
                false,
            ),
            // Another person's console in front.
            (
                None,
                Some(Session {
                    uid: 1001,
                    ..console
                }),
                false,
            ),
            // Nobody in front.
            (None, None, false),
        ];
        let behind = Session {
            state: "online",
            ..IN_FRONT
        };
        for (index, (own, other, admitted)) in cases.into_iter().enumerate() {
            let roots = roots(&at.path().join(index.to_string()));
            person(&roots, PERSON, "active", Some("c1"));
            session(&roots, "c1", &behind, &[7]);
            for (id, held) in [("c2", &own), ("c3", &other)] {
                if let Some(held) = held {
                    session(&roots, id, held, &[held.leader]);
                }
            }
            group(&roots, &crate::group_of(PERSON, &APP), &[PID]);
            assert_eq!(
                verdict(PERSON, &roots, &[Rule::ActiveLocalUser]).is_ok(),
                admitted,
                "{own:?} {other:?}"
            );
            assert!(
                verdict(PERSON, &roots, &[Rule::ActiveLocalSession]).is_err(),
                "{own:?} {other:?}"
            );
        }
        // The process is never asked: one that ended is admitted for its
        // user, as a rule of the user alone admits it.
        let console_in_front = roots(&at.path().join("0"));
        let asked = std::cell::Cell::new(false);
        let ended = || {
            asked.set(true);
            Err(Refusal::Gone)
        };
        assert!(matches!(
            judge(PERSON, ended, &console_in_front, &[Rule::ActiveLocalUser]),
            Ok((0, None))
        ));
        assert!(!asked.get());
        assert!(!Rule::ActiveLocalUser.reads_the_process());
        // Nobody in front: said why.
        let nobody = roots(&at.path().join("5"));
        assert_eq!(
            judge(PERSON, || Ok(PID), &nobody, &[Rule::ActiveLocalUser])
                .map_err(|refusal| said(&refusal)),
            Err(
                "a process of user 1000 is admitted by none of the rules: no session of user \
                 1000's is in front of a seat"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-PERM-168, REQ-PERM-170. Technique: partition. Oracle: specification.
    ///
    /// A caller no rule admits is told why each rule does not, in their
    /// order: the user it is not, the unit it is not in, the session it is
    /// in none of or does not lead, and why its session is not in front.
    #[test]
    fn each_rule_says_why_it_does_not_admit() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        person(&roots, PERSON, "active", Some("c1"));
        session(&roots, "c1", &IN_FRONT, &[7]);
        let ssh_kind = SessionKind {
            class: "user",
            service: "sshd",
        };
        let ssh = Session {
            kind: ssh_kind,
            seat: false,
            remote: true,
            ..IN_FRONT
        };
        session(&roots, "4", &ssh, &[PID]);
        let rules = [
            Rule::User(0),
            Rule::PersonUnit(APP),
            Rule::Session(GREETER, Role::Member),
            Rule::Session(ssh_kind, Role::Leader),
            Rule::ActiveLocalSession,
        ];
        let said_of =
            |rules: &[Rule<'_>]| verdict(PERSON, &roots, rules).map_err(|refusal| said(&refusal));
        assert_eq!(
            said_of(&rules),
            Err(
                "process 42 of user 1000 is admitted by none of the rules: not user 0; not in \
                 app-org.atomos.Settings.service; in no open session of class greeter by \
                 atomos-greeter; not the leader of session 4; its session 4 is not in front: \
                 active, on no seat, opened from afar"
                    .to_owned()
            )
        );
        let front = [Rule::ActiveLocalSession];
        let why = |text: &str| {
            Err(format!(
                "process 42 of user 1000 is admitted by none of the rules: {text}"
            ))
        };
        // On the seat, switched away from.
        let away = Session {
            state: "online",
            ..IN_FRONT
        };
        session(&roots, "4", &away, &[PID]);
        assert_eq!(
            said_of(&front),
            why("its session 4 is not in front: online, on seat0, opened at the machine")
        );
        // A record that says neither remote nor local.
        let record = std::fs::read_to_string(roots.sessions.join("4")).expect("a record");
        std::fs::write(
            roots.sessions.join("4"),
            record.replace("REMOTE=0\n", "").replace("online", "active"),
        )
        .expect("a record");
        assert_eq!(
            said_of(&front),
            why(
                "its session 4 is not in front: active, on seat0, opened where logind does not say"
            )
        );
        // A process of the system's.
        group(&roots, "/user.slice/user-1000.slice/session-4.scope", &[]);
        group(&roots, "/system.slice/cron.service", &[PID]);
        assert_eq!(said_of(&front), why("in no session polkitd places it in"));
        // A unit of the manager, the display session another person's.
        group(&roots, "/system.slice/cron.service", &[]);
        group(&roots, &crate::group_of(PERSON, &APP), &[PID]);
        person(&roots, PERSON, "active", Some("c3"));
        session(
            &roots,
            "c3",
            &Session {
                uid: 1001,
                ..IN_FRONT
            },
            &[],
        );
        assert_eq!(
            said_of(&front),
            why("its session c3 is no session of user 1000's")
        );
        // Nobody of theirs in front.
        session(&roots, "c1", &away, &[7]);
        person(&roots, PERSON, "active", Some("c1"));
        assert_eq!(
            said_of(&front),
            why("no session of user 1000's is in front of a seat")
        );
        // A person not logged in.
        person(&roots, PERSON, "lingering", None);
        assert_eq!(
            said_of(&[Rule::PersonUnit(APP)]),
            why("user 1000 is not logged in: logind says lingering")
        );
    }

    /// Verifies: REQ-PERM-170. Technique: fault-injection. Oracle: specification.
    ///
    /// A display session that names no session's record -- a path, or a
    /// session closed -- admits nobody.
    #[test]
    fn a_display_session_that_names_no_record_s_file_admits_nobody() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        group(&roots, &crate::group_of(PERSON, &APP), &[PID]);
        for display in ["../sessions/c1", "c9"] {
            person(&roots, PERSON, "active", Some(display));
            session(&roots, "c1", &IN_FRONT, &[7]);
            assert_eq!(
                session_of(PERSON, PID, &roots).ok().flatten().as_deref(),
                Some(display)
            );
            assert!(
                verdict(PERSON, &roots, &[Rule::ActiveLocalSession]).is_err(),
                "{display}"
            );
        }
        // No record of the person at all: no display session.
        std::fs::remove_file(roots.users.join(PERSON.to_string())).expect("removed");
        assert_eq!(session_of(PERSON, PID, &roots).ok(), Some(None));
    }

    /// Verifies: REQ-PERM-168. Technique: partition. Oracle: specification.
    ///
    /// A session's leader is admitted in either role, a member of its scope
    /// only as a member.
    #[test]
    fn a_session_s_leader_and_its_members_are_admitted_by_their_role() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        session(
            &roots,
            "c1",
            &Session {
                leader: PID,
                ..IN_FRONT
            },
            &[PID, 8],
        );
        let leading = [
            Rule::Session(GREETER, Role::Member),
            Rule::Session(DESKTOP, Role::Leader),
        ];
        assert_eq!(verdict(PERSON, &roots, &leading).ok(), Some(1));
        // Process 8 is a member, not the leader.
        let member = judge(PERSON, || Ok(8), &roots, &leading);
        assert!(matches!(
            member,
            Err(Refusal::Unadmitted { pid: Some(8), .. })
        ));
        assert!(matches!(
            judge(
                PERSON,
                || Ok(8),
                &roots,
                &[Rule::Session(DESKTOP, Role::Member)]
            ),
            Ok((0, Some(8)))
        ));
    }

    /// Verifies: REQ-PERM-168. Technique: fault-injection. Oracle: specification.
    ///
    /// A file that cannot be read refuses, whatever a later rule would say
    /// (the module's "The order": it fails closed): logind's directory of
    /// sessions replaced by a file, the refusal naming the directory.
    #[test]
    fn a_session_rule_whose_records_cannot_be_read_refuses_before_a_later_rule() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        std::fs::remove_dir(&roots.sessions).expect("removed");
        std::fs::write(&roots.sessions, "").expect("a file in its place");
        let refused = verdict(
            PERSON,
            &roots,
            &[Rule::Session(DESKTOP, Role::Member), Rule::AnyUser],
        );
        assert!(
            matches!(&refused, Err(Refusal::Unreadable { path, .. }) if *path == roots.sessions),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-PERM-168, REQ-PERM-169. Technique: partition. Oracle: specification.
    ///
    /// The process is asked for once, and only where a rule reads it; a
    /// process that cannot be named refuses such a rule.
    #[test]
    fn the_process_is_asked_once_and_only_where_a_rule_reads_it() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        let asked = std::cell::Cell::new(0);
        let process = || {
            asked.set(asked.get() + 1);
            Ok(PID)
        };
        let rules = [
            Rule::ActiveLocalSession,
            Rule::PersonUnit(APP),
            Rule::User(0),
            Rule::AnyUser,
        ];
        assert!(matches!(
            judge(PERSON, process, &roots, &rules),
            Ok((3, Some(PID)))
        ));
        assert_eq!(asked.get(), 1);
        assert!(!Rule::AnyUser.reads_the_process() && !Rule::User(0).reads_the_process());
        assert!(Rule::ActiveLocalSession.reads_the_process());
        // A process that cannot be named refuses a rule that reads it.
        let gone = judge(
            PERSON,
            || Err(Refusal::Gone),
            &roots,
            &[Rule::ActiveLocalSession],
        );
        assert!(matches!(gone, Err(Refusal::Gone)));
        assert_eq!(
            said(&Refusal::Unadmitted {
                uid: 7,
                pid: None,
                why: String::new()
            }),
            "a process of user 7 is admitted by none of the rules"
        );
    }

    /// Verifies: REQ-PERM-168. Technique: syntax. Oracle: specification.
    ///
    /// A rule naming a unit that is no one component of a path refuses
    /// before the process is asked or any file read.
    #[test]
    fn a_rule_s_unit_that_is_no_component_is_refused_before_anything_is_read() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        let unnamed = UserUnit {
            slice: "app.slice",
            name: "a/b.service",
        };
        // Named after a rule that admits: still refused, before the process
        // is asked.
        let refused = judge(
            PERSON,
            || Err(Refusal::Gone),
            &roots,
            &[Rule::AnyUser, Rule::PersonUnit(unnamed)],
        );
        assert!(matches!(refused, Err(Refusal::Unnamable { unit }) if unit == "a/b.service"));
    }

    /// Verifies: REQ-PERM-172. Technique: boundary. Oracle: specification.
    ///
    /// A person's slice of [`MOST_GROUPS`] groups is read; one more is
    /// refused, found as the groups are listed.
    #[test]
    fn a_slice_of_the_most_groups_is_read_and_one_more_refuses() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        let slice = roots.groups.join("user.slice/user-1000.slice");
        for index in 1..MOST_GROUPS {
            std::fs::create_dir_all(slice.join(format!("g{index}"))).expect("a group");
        }
        // The slice and MOST_GROUPS - 1 groups below it.
        assert_eq!(session_of(PERSON, PID, &roots).ok(), Some(None));
        std::fs::create_dir_all(slice.join("g0")).expect("a group");
        let refusal = session_of(PERSON, PID, &roots).expect_err("refused");
        assert_eq!(
            said(&refusal),
            "user 1000's slice holds more than 4096 groups"
        );
    }

    /// Verifies: REQ-PERM-172. Technique: partition. Oracle: specification.
    ///
    /// A person in front of no seat is refused from their sessions' records
    /// alone, however many groups they made in their own manager; the
    /// person in front, the same slice, is refused for its groups.
    #[test]
    fn a_person_in_front_of_no_seat_is_refused_without_their_groups_read() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        person(&roots, PERSON, "active", Some("c1"));
        let away = Session {
            state: "online",
            ..IN_FRONT
        };
        session(&roots, "c1", &away, &[7]);
        let manager = roots
            .groups
            .join("user.slice/user-1000.slice/user@1000.service");
        for index in 0..MOST_GROUPS {
            std::fs::create_dir_all(manager.join(format!("g{index}"))).expect("a group");
        }
        assert!(matches!(
            verdict(PERSON, &roots, &[Rule::ActiveLocalSession]),
            Err(Refusal::Unadmitted { .. })
        ));
        session(&roots, "c1", &IN_FRONT, &[7]);
        assert!(matches!(
            verdict(PERSON, &roots, &[Rule::ActiveLocalSession]),
            Err(Refusal::Overgrown { uid: PERSON })
        ));
    }

    /// Verifies: REQ-PERM-168. Technique: fault-injection. Oracle: specification.
    ///
    /// A group whose processes do not read, a group that cannot be listed,
    /// and a slice that is no directory each refuse, naming what failed.
    #[test]
    fn a_group_that_does_not_read_refuses() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        // A group's processes that do not read.
        group(&roots, "/user.slice/user-1000.slice", &[]);
        std::fs::write(
            roots.groups.join("user.slice/user-1000.slice/cgroup.procs"),
            "forty-two\n",
        )
        .expect("written");
        assert!(matches!(
            session_of(PERSON, PID, &roots),
            Err(Refusal::Unlisted { uid: PERSON, .. })
        ));
        // A group's directory that cannot be listed: a file in its place.
        std::fs::write(
            roots.groups.join("user.slice/user-1000.slice/cgroup.procs"),
            "",
        )
        .expect("written");
        std::fs::write(
            roots
                .groups
                .join("user.slice/user-1000.slice/cgroup.procs2"),
            "",
        )
        .expect("a file beside, no group");
        assert_eq!(session_of(PERSON, PID, &roots).ok(), Some(None));
        // A group whose processes read and whose groups cannot be listed.
        let closed = roots.groups.join("user.slice/user-1000.slice/closed");
        group(&roots, "/user.slice/user-1000.slice/closed", &[]);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the group it just made to all but a search"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o100)).expect("a mode");
        let refused = session_of(PERSON, PID, &roots);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own group again"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).expect("a mode");
        assert!(
            matches!(&refused, Err(Refusal::Unreadable { path, .. }) if *path == closed),
            "{refused:?}"
        );
        std::fs::remove_dir_all(&roots.groups).expect("removed");
        std::fs::create_dir_all(roots.groups.join("user.slice")).expect("a group");
        std::fs::write(roots.groups.join("user.slice/user-1000.slice"), "").expect("a file");
        assert!(matches!(
            session_of(PERSON, PID, &roots),
            Err(Refusal::Unreadable { .. })
        ));
    }

    /// Each kind of rule, by its name, and a machine under `at` on which it
    /// admits process [`PID`] of user `uid`: the files written there.
    fn admitting(at: &Path, uid: u32) -> Vec<(&'static str, Rule<'static>, Roots)> {
        let kinds: [(&str, Rule<'static>); 8] = [
            ("any user", Rule::AnyUser),
            ("the user", Rule::User(uid)),
            ("a person's unit", Rule::PersonUnit(APP)),
            ("a session", Rule::Session(DESKTOP, Role::Member)),
            (
                "a session's unit",
                Rule::SystemUnit(SystemUnit::Own(SCREEN)),
            ),
            (
                "a system unit",
                Rule::SystemUnit(SystemUnit::System(STORE, Account::Any)),
            ),
            ("the person in front", Rule::ActiveLocalSession),
            ("the user in front", Rule::ActiveLocalUser),
        ];
        kinds
            .into_iter()
            .enumerate()
            .map(|(index, (kind, rule))| {
                let roots = roots(&at.join(format!("{uid}-{index}")));
                let front = Session {
                    uid,
                    leader: 7,
                    ..IN_FRONT
                };
                match rule {
                    Rule::PersonUnit(unit) => {
                        person(&roots, uid, "active", None);
                        group(&roots, &crate::group_of(uid, &unit), &[PID]);
                    }
                    Rule::Session(..) => session(&roots, "c1", &front, &[PID]),
                    Rule::SystemUnit(unit) => group(&roots, &unit.group(uid), &[PID]),
                    Rule::ActiveLocalSession | Rule::ActiveLocalUser => {
                        person(&roots, uid, "active", Some("c1"));
                        session(&roots, "c1", &front, &[7, PID]);
                    }
                    Rule::AnyUser | Rule::User(_) => {}
                }
                (kind, rule, roots)
            })
            .collect()
    }

    /// Verifies: REQ-PERM-290, R22.35. Technique: decision-table -- each
    /// kind of rule, each admitting the caller, over the caller's user and
    /// the person the service serves. Oracle: specification -- the
    /// person's-user bound (coretech-r46 B1): a person's own service admits
    /// its person by whichever rule admits them, and refuses another user,
    /// root or not, by the rule that admitted them; a service of the
    /// machine's admits both.
    #[test]
    fn a_person_s_own_service_admits_its_person_and_refuses_another_by_each_rule() {
        let at = tempfile::tempdir().expect("a directory");
        for uid in [PERSON, 1001, 0] {
            for (kind, rule, roots) in admitting(at.path(), uid) {
                // The rule second, after one that admits nobody here, so
                // that the refusal names it by its index.
                let rules = [Rule::User(4242), rule];
                let served = |person| judge_served(person, uid, || Ok(PID), &roots, &rules);
                assert!(
                    matches!(judge(uid, || Ok(PID), &roots, &rules), Ok((1, _))),
                    "{kind}: the machine's service admits user {uid}"
                );
                assert!(
                    matches!(served(uid), Ok((1, _))),
                    "{kind}: user {uid}'s own service admits them"
                );
                for served_to in [PERSON, 1001, 0].into_iter().filter(|other| *other != uid) {
                    let refused = served(served_to).expect_err("another user's");
                    assert!(
                        matches!(refused, Refusal::Unserved { rule: 1, user } if user == Stranger::of(uid)),
                        "{kind}: user {uid} at {served_to}'s service: {refused:?}"
                    );
                }
            }
        }
    }

    /// Verifies: REQ-PERM-290. Technique: partition -- a caller no rule admits,
    /// of the person and of another user. Oracle: specification -- the
    /// bound narrows what the rules admit, and judges nothing they refuse:
    /// such a caller is refused as no rule admitting it, with every rule's
    /// reason. The refusal of the bound says the rule and the kind of user,
    /// never the user's number.
    #[test]
    fn the_bound_says_the_rule_and_the_kind_of_user_and_leaves_a_refusal_of_the_rules() {
        let at = tempfile::tempdir().expect("a directory");
        let roots = roots(at.path());
        for uid in [PERSON, 1001] {
            assert_eq!(
                judge_served(PERSON, uid, || Ok(PID), &roots, &[Rule::User(0)])
                    .map_err(|refusal| said(&refusal)),
                Err(format!(
                    "a process of user {uid} is admitted by none of the rules: not user 0"
                ))
            );
        }
        assert_eq!(
            said(&Refusal::Unserved {
                rule: 2,
                user: Stranger::Root
            }),
            "the caller rule 2 admits runs as root, not as the person the service serves"
        );
        assert_eq!(
            said(&Refusal::Unserved {
                rule: 0,
                user: Stranger::Another
            }),
            "the caller rule 0 admits runs as another user, not as the person the service serves"
        );
        assert_eq!(Stranger::of(0), Stranger::Root);
        assert_eq!(Stranger::of(1), Stranger::Another);
        assert_eq!(Stranger::of(u32::MAX), Stranger::Another);
    }

    /// Where the process is put in a generated machine.
    fn places() -> impl Strategy<Value = &'static str> {
        prop_oneof![
            Just("/user.slice/user-1000.slice/session-c1.scope"),
            Just("/user.slice/user-1000.slice/session-c2.scope"),
            Just(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.atomos.Settings.service"
            ),
            Just(
                "/user.slice/user-1000.slice/user@1000.service/session.slice/atomos-asking.service"
            ),
            Just("/user.slice/user-1000.slice/user@1000.service/init.scope"),
            Just("/user.slice/user-1000.slice/user@1000.service"),
            Just("/user.slice/user-1000.slice/user@1000.service/app.slice"),
            Just("/user.slice/user-1001.slice/session-c3.scope"),
            // The login screen's unit in a session slice: the person's,
            // another's and root's.
            Just("/user.slice/user-1000.slice/user-1000-session.slice/atomos-greeter.service"),
            Just("/user.slice/user-1001.slice/user-1001-session.slice/atomos-greeter.service"),
            Just("/user.slice/user-0.slice/user-0-session.slice/atomos-greeter.service"),
            Just("/system.slice/cron.service"),
            Just("/nowhere"),
        ]
    }

    /// A generated session.
    fn sessions(uid: u32) -> impl Strategy<Value = Session> {
        (
            prop_oneof![Just(DESKTOP), Just(GREETER)],
            prop_oneof![
                Just("active"),
                Just("online"),
                Just("opening"),
                Just("closing")
            ],
            any::<bool>(),
            any::<bool>(),
            prop_oneof![Just(PID), Just(7)],
        )
            .prop_map(move |(kind, state, seat, remote, leader)| Session {
                uid,
                kind,
                state,
                seat,
                remote,
                leader,
            })
    }

    /// A generated rule.
    fn rules() -> impl Strategy<Value = Rule<'static>> {
        prop_oneof![
            Just(Rule::AnyUser),
            prop_oneof![Just(0_u32), Just(PERSON), Just(1001)].prop_map(Rule::User),
            prop_oneof![Just(APP), Just(INFRASTRUCTURE)].prop_map(Rule::PersonUnit),
            (
                prop_oneof![Just(DESKTOP), Just(GREETER)],
                prop_oneof![Just(Role::Leader), Just(Role::Member)]
            )
                .prop_map(|(kind, role)| Rule::Session(kind, role)),
            Just(Rule::SystemUnit(SystemUnit::Own(SCREEN))),
            Just(Rule::ActiveLocalSession),
            Just(Rule::ActiveLocalUser),
        ]
    }

    /// A rule `rule` admits no less than: itself, [`Rule::AnyUser`], a
    /// session's member for its leader, and the user of an active local
    /// session for the person in front -- the order the module states.
    fn wider(rule: Rule<'static>) -> Vec<Rule<'static>> {
        let mut wider = vec![rule, Rule::AnyUser];
        match rule {
            Rule::Session(kind, Role::Leader) => wider.push(Rule::Session(kind, Role::Member)),
            Rule::ActiveLocalSession => wider.push(Rule::ActiveLocalUser),
            _ => {}
        }
        wider
    }

    /// The processes a generated session's scope lists before the case
    /// puts [`PID`] somewhere: its leader, unless that is [`PID`].
    fn others(leader: u32) -> Vec<u32> {
        if leader == PID {
            Vec::new()
        } else {
            vec![leader]
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERM-168, REQ-PERM-169. Technique: property, metamorphic. Oracle: relation.
        ///
        /// The rules are monotone in their order (the module's "The
        /// order"): a rule appended to a list takes no admission away and
        /// changes no earlier verdict; one put first takes none away from
        /// a process that still runs; a wider rule admits every caller a
        /// narrower one does. Over generated machines -- the process's
        /// place, running or ended, two sessions of the person and one of
        /// another, the person's state and display session -- and
        /// generated rule lists, held to the order as the module states
        /// it, independent of how each kind is judged.
        #[test]
        fn the_verdict_is_monotone_in_the_rules_order(
            place in places(),
            first in sessions(PERSON),
            second in sessions(PERSON),
            other in sessions(1001),
            state in prop_oneof![Just("active"), Just("online"), Just("lingering")],
            display in prop_oneof![Just(None), Just(Some("c1")), Just(Some("c2"))],
            listed in proptest::collection::vec(rules(), 0..5),
            added in rules(),
            running in any::<bool>(),
        ) {
            let at = tempfile::tempdir().expect("a directory");
            let roots = roots(at.path());
            person(&roots, PERSON, state, display);
            // A process is in one group: the one the case puts it in.
            session(&roots, "c1", &first, &others(first.leader));
            session(&roots, "c2", &second, &others(second.leader));
            session(&roots, "c3", &other, &others(other.leader));
            group(&roots, place, &[PID]);
            // The process as the connection names it: running, or ended.
            let verdict = |rules: &[Rule<'_>]| {
                judge(PERSON, || if running { Ok(PID) } else { Err(Refusal::Gone) }, &roots, rules)
                    .map(|(index, _)| index)
            };
            let before = verdict(&listed).ok();
            let mut appended = listed.clone();
            appended.push(added);
            let after = verdict(&appended).ok();
            if let Some(index) = before {
                prop_assert_eq!(after, Some(index));
            }
            let mut prepended = vec![added];
            prepended.extend(listed.iter().copied());
            if before.is_some() && (running || !added.reads_the_process()) {
                prop_assert!(verdict(&prepended).is_ok());
            }
            for rule in listed.iter().copied() {
                if verdict(&[rule]).is_ok() {
                    for wide in wider(rule) {
                        prop_assert!(
                            verdict(&[wide]).is_ok(),
                            "{:?} admits, {:?} does not", rule, wide
                        );
                    }
                }
            }
        }

        /// Verifies: REQ-PERM-170. Technique: property. Oracle: specification.
        ///
        /// The person in front is admitted exactly where polkitd's
        /// placement finds a session of theirs in front, over generated
        /// machines, held to a model of polkit's subject placement (the
        /// process's scope, else the display session for a unit of the
        /// person's manager) and of `allow_active` with REMOTE=0.
        #[test]
        fn the_person_in_front_is_who_polkit_s_placement_says(
            place in places(),
            first in sessions(PERSON),
            second in sessions(PERSON),
            display in prop_oneof![Just(None), Just(Some("c1")), Just(Some("c2"))],
        ) {
            let at = tempfile::tempdir().expect("a directory");
            let roots = roots(at.path());
            person(&roots, PERSON, "active", display);
            session(&roots, "c1", &first, &others(first.leader));
            session(&roots, "c2", &second, &others(second.leader));
            group(&roots, place, &[PID]);
            let placed = if place.ends_with("session-c1.scope") && place.contains("user-1000.") {
                Some(&first)
            } else if place.ends_with("session-c2.scope") {
                Some(&second)
            } else if place.contains("/user@1000.service/") && !place.ends_with("/app.slice") {
                match display {
                    Some("c1") => Some(&first),
                    Some("c2") => Some(&second),
                    _ => None,
                }
            } else {
                None
            };
            let expected = placed.is_some_and(|session| {
                session.state == "active" && session.seat && !session.remote
            });
            prop_assert_eq!(
                verdict(PERSON, &roots, &[Rule::ActiveLocalSession]).is_ok(),
                expected
            );
        }

        /// Verifies: REQ-PERM-290, R22.35. Technique: property, model-based.
        /// Oracle: relation -- the person's-user bound (coretech-r46 B1)
        /// over generated machines, rule lists, callers' users and the
        /// person served: a person's own service's verdict is the
        /// machine's where the caller is the person; a refusal by the
        /// rule that admits it, of the kind of user it is, where it is
        /// another; and the rules' own refusal where none admits it.
        #[test]
        fn the_bound_refuses_exactly_the_callers_of_another_user_the_rules_admit(
            place in places(),
            first in sessions(PERSON),
            other in sessions(1001),
            state in prop_oneof![Just("active"), Just("online"), Just("lingering")],
            display in prop_oneof![Just(None), Just(Some("c1"))],
            listed in proptest::collection::vec(rules(), 0..5),
            uid in prop_oneof![Just(PERSON), Just(1001_u32), Just(0_u32)],
            served_to in prop_oneof![Just(PERSON), Just(1001_u32), Just(0_u32)],
        ) {
            let at = tempfile::tempdir().expect("a directory");
            let roots = roots(at.path());
            person(&roots, PERSON, state, display);
            session(&roots, "c1", &first, &others(first.leader));
            session(&roots, "c3", &other, &others(other.leader));
            group(&roots, place, &[PID]);
            let machine = judge(uid, || Ok(PID), &roots, &listed);
            let served = judge_served(served_to, uid, || Ok(PID), &roots, &listed);
            match (machine, served) {
                (Ok(admitted), Ok(served)) => {
                    prop_assert_eq!(uid, served_to);
                    prop_assert_eq!(admitted, served);
                }
                (Ok((index, _)), Err(Refusal::Unserved { rule, user })) => {
                    prop_assert_ne!(uid, served_to);
                    prop_assert_eq!(rule, index);
                    prop_assert_eq!(user, Stranger::of(uid));
                }
                (Err(machine), Err(served)) => {
                    prop_assert_eq!(said(&machine), said(&served));
                }
                (machine, served) => {
                    return Err(TestCaseError::fail(format!(
                        "the machine's {machine:?}, the person's {served:?}"
                    )));
                }
            }
        }
    }
}
