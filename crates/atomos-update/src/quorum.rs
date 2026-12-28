// SPDX-License-Identifier: Apache-2.0

//! A server of a site's cluster restarts into a version written only while
//! the other voters of the cluster's etcd keep the quorum without it
//! (roadmap M5.244; decision 0148, amended 2026-12-26). Two administrators
//! who publish to two servers at once do not know of each other, so the
//! machine itself decides: its own member of etcd asked, and the cluster's
//! one turn to take a voter away held ([`atomos_etcd::turn`]).
//!
//! - **The admission** (`atomos-update admission`) runs once the writer
//!   wrote a version on such a server, before the unit that starts the
//!   machine again: a version the administrator risked the quorum for
//!   restarts at once; otherwise it waits, bounded by one start of k3s
//!   ([`atomos_etcd::turn::WITHIN`]), saying what it waits for, until its
//!   restart is admitted, and else refuses -- the turn given back, the
//!   version left laid for the next push of it, a unit failed and nothing
//!   started again.
//!   The trial's start again into the version before, which the machine
//!   decides alone, is admitted the same way (decision 0148, amended
//!   2026-12-26): no restart of atomos's takes a second voter.
//! - **The renewal** (`atomos-update renew`) runs at every start once k3s
//!   did: where this server holds the turn -- it restarted on it -- the turn
//!   is put again under a lease of its own, so that it outlasts the trial
//!   and the rejoin however long the start took.
//! - **The rejoin** (`atomos-update rejoin`) runs at every start once the
//!   boot is marked good: its member back and the others keeping the
//!   quorum, it gives the turn back, so that the next member may go.
//!
//! Each says how it stands in a file of its unit's own runtime directory,
//! which the report says to the administrator ([`crate::report`]): the
//! admission's in [`ADMISSION`], the rejoin's in [`REJOIN`]. Each reaches
//! etcd as k3s's own client, whose certificate and key systemd reads for it
//! as its credentials ([`ETCD_FILES`]): no other file of k3s's. A file k3s
//! has not made yet is handed as the default of a credential its source
//! gave nothing for ([`atomos_secret::credential::NOT_GIVEN`]), judged
//! before any parser
//! reads it: each step says once, naming its unit and k3s's file, that it
//! asks no etcd -- a notice while k3s may still be making it, within one
//! start of k3s since the machine started ([`WITHIN`]), and an error past
//! that.

use std::io::Write as _;
use std::path::Path;

use atomos_etcd::Error as Refused;
use atomos_etcd::Keys;
use atomos_etcd::client::{Client, Files, K3S, Place};
use atomos_etcd::turn::{
    Admission as Admitting, Rejoin as Rejoining, Renewal, WITHIN, taken_at_once, waited,
};
use atomos_journal::message::update;
use atomos_journal::{Priority, say};
use atomos_monotonic::{Clock, Monotonic};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::machine::{Machine, RESTART, Restart};
use crate::program::Context;
use crate::report::{Admission, Rejoin};

/// Where the admission says how it stands, under the machine's root: its
/// unit's runtime directory (`atomos_config::schema::update::ADMISSION`).
pub const ADMISSION: &str = "run/atomos-update-admission/standing";

/// Where the rejoin says how it stands, under the machine's root: its
/// unit's runtime directory (`atomos_config::schema::update::REJOIN`).
pub const REJOIN: &str = "run/atomos-update-rejoin/standing";

/// The names k3s's client of etcd is handed under, among each unit's
/// credentials: the cluster's authority every member's certificate is
/// taken by, the client's certificate and its key
/// (`atomos_config::schema::update::ETCD_CREDENTIALS`), in the order of
/// [`K3S`]'s files. Where k3s has not made one, systemd hands its default
/// in its place, and the client is not made, naming k3s's file.
pub const ETCD_FILES: [&str; 3] = [
    "atomos.etcd-server-ca.crt",
    "atomos.etcd-client.crt",
    "atomos.etcd-client.key",
];

/// What to do where a restart is not admitted, said with its refusal.
pub const WHAT_TO_DO: &str = "the version stays written, and the machine starts it at the next \
                              push of it: run `atomos publish` again once the other voters are \
                              back -- or with `--risk-quorum`, which restarts it whatever \
                              the quorum, and may end it and every server's k3s with it";

/// What to do where the trial's start again into the version before is
/// not admitted, said with its refusal.
pub const TRIAL_WHAT_TO_DO: &str = "the version on trial keeps running, not marked good, and \
                                    the machine starts the version before at its next start: \
                                    start it again once the other voters are back";

/// Why no client of the member of etcd on this server was made.
#[derive(Debug, thiserror::Error)]
enum Unmade {
    /// The unit was handed no credentials.
    #[error("the unit was handed no credentials: k3s's client of etcd is not here")]
    Uncredentialed,
    /// Files of k3s's client it has not made yet, which the unit was
    /// handed its default in place of: the unit, as its credentials'
    /// directory is named (`/run/credentials/<unit>`), and k3s's files.
    #[error("{unit}: k3s has not made {} yet", .files.join(" and "))]
    NotMadeYet {
        /// The unit.
        unit: String,
        /// k3s's files, as [`K3S`] names them.
        files: Vec<&'static str>,
    },
    /// Its files make no client.
    #[error(transparent)]
    Client(#[from] atomos_etcd::Error),
}

/// The client of the member of etcd on this server, made of the files
/// systemd handed the unit.
///
/// # Errors
///
/// Where the unit was handed no credentials, or they make no client --
/// k3s has not made its client of etcd, or it is not this machine's.
fn client(context: &Context) -> Result<Client, Unmade> {
    let credentials = context
        .credentials
        .as_deref()
        .ok_or(Unmade::Uncredentialed)?;
    let [authority, certificate, key] = ETCD_FILES.map(|name| in_credentials(credentials, name));
    let made = Client::at(Place {
        files: Files {
            authority: &authority,
            certificate: &certificate,
            key: &key,
        },
        ..K3S
    });
    match made {
        Err(Refused::NotMadeYet(handed)) => Err(Unmade::NotMadeYet {
            unit: credentials
                .file_name()
                .map_or_else(String::new, |unit| unit.to_string_lossy().into_owned()),
            files: [authority, certificate, key]
                .into_iter()
                .zip([K3S.files.authority, K3S.files.certificate, K3S.files.key])
                .filter(|(path, _)| handed.contains(path))
                .map(|(_, file)| file)
                .collect(),
        }),
        made => Ok(made?),
    }
}

/// Why no client was made, as a step says it: whole, and the priority it
/// is said at where that is not the step's own.
#[derive(Debug, Default)]
struct Said {
    why: String,
    at: Option<Priority>,
}

impl Said {
    /// What the steps are told.
    fn unhad(&self) -> Unhad<'_> {
        Unhad {
            why: &self.why,
            at: self.at,
        }
    }
}

/// Why a step has no client of etcd: what it says, and the priority it
/// says it at where that is not the step's own.
#[derive(Debug, Clone, Copy)]
struct Unhad<'a> {
    why: &'a str,
    at: Option<Priority>,
}

/// What a step is told of `etcd` on the machine `context` reads the
/// clocks of: a file k3s has not made yet said as a notice while k3s may
/// still be making it, and as an error once it is past one start of k3s
/// ([`past_one_start_of_k3s`]); any other cause at the step's own.
fn said_of<K>(etcd: &Result<K, Unmade>, context: &Context) -> Said {
    match etcd {
        Ok(_) => Said::default(),
        Err(unmade) => Said {
            why: atomos_error::said(unmade),
            at: matches!(unmade, Unmade::NotMadeYet { .. }).then(|| {
                if past_one_start_of_k3s(context) {
                    Priority::Error
                } else {
                    Priority::Notice
                }
            }),
        },
    }
}

/// Whether the machine started longer ago than one start of k3s
/// ([`WITHIN`], the bound each step waits for k3s by), as
/// `CLOCK_BOOTTIME` says it: k3s starts with the machine, and makes its
/// client of etcd as it starts -- a member that joins, as it rejoins --
/// so a file it has not made by then is a fault. A clock that does not
/// read counts as past it.
fn past_one_start_of_k3s(context: &Context) -> bool {
    match (context.clocks)() {
        Ok(clocks) => std::time::Duration::from_millis(clocks.boottime) > WITHIN,
        Err(_) => true,
    }
}

/// The client `etcd` as the steps ask it, where one was made.
fn keys<K: Keys>(etcd: &Result<K, Unmade>) -> Option<&dyn Keys> {
    etcd.as_ref().ok().map(|etcd| etcd as &dyn Keys)
}

/// The credential `name` among `credentials`, by its path.
fn in_credentials(credentials: &Path, name: &str) -> String {
    credentials.join(name).to_string_lossy().into_owned()
}

/// `value` written to `at`, under the machine's root, as it stands now:
/// the file replaced whole, so that the report reads one or the other.
fn stands(machine: &Machine, at: &str, value: &str) {
    let path = machine.path(at);
    if let Err(error) = replace(
        &path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(format!("{value}\n").as_bytes()),
    ) {
        say(
            Priority::Warning,
            &update::QUORUM_STANDING_NOT_WRITTEN,
            format_args!(
                "{} could not be written: {}",
                path.display(),
                atomos_error::said(&error)
            ),
        );
    }
}

/// `atomos-update admission`: the restart into a version written admitted
/// or refused, as the module says -- 0 where it is admitted, and the unit
/// that starts the machine again started on its success; 1 where it is
/// not, said at the highest priority with what to do, the turn given back.
#[must_use]
pub fn admission(machine: &Machine, context: &Context) -> u8 {
    let etcd = client(context);
    let said = said_of(&etcd, context);
    admitted_by(machine, keys(&etcd).ok_or(said.unhad()), &Monotonic)
}

/// [`admission`], asking `etcd` -- or refused for why it is not had -- on
/// `clock`.
fn admitted_by(machine: &Machine, etcd: Result<&dyn Keys, Unhad<'_>>, clock: &dyn Clock) -> u8 {
    let said = |admission: &Admission| stands(machine, ADMISSION, &admission.value());
    let reasons = match machine.restarts() {
        Ok(reasons) => reasons,
        Err(error) => {
            let why = format!(
                "the reasons to start the machine again were not read: {}",
                atomos_error::said(&error)
            );
            said(&Admission::Held(why.clone()));
            say(
                Priority::Error,
                &update::RESTART_NOT_ADMITTED,
                format_args!("{why} -- {WHAT_TO_DO}"),
            );
            return 1;
        }
    };
    let risked = reasons.contains(&Restart::Risked);
    // The trial's start again alone: what is to be done is the trial's.
    let what_to_do =
        if !reasons.is_empty() && reasons.iter().all(|reason| *reason == Restart::Trial) {
            TRIAL_WHAT_TO_DO
        } else {
            WHAT_TO_DO
        };
    if risked {
        // The turn taken where it is free, without waiting: another
        // server's admission waits for this one while it is away.
        let turn = match etcd.map(taken_at_once) {
            Ok(Ok(true)) => "the cluster's turn taken",
            Ok(Ok(false)) => "the cluster's turn not free, or not this server's to take",
            Ok(Err(_)) | Err(_) => "the cluster's turn not asked for",
        };
        let why = format!(
            "an administrator risked the cluster's quorum: started again without waiting for \
             it, {turn}"
        );
        said(&Admission::Admitted(why.clone()));
        say(Priority::Warning, &update::QUORUM_RISKED, why);
        return 0;
    }
    said(&Admission::Admitting(
        "the cluster's etcd is asked".to_owned(),
    ));
    let etcd = match etcd {
        Ok(etcd) => etcd,
        Err(unhad) => {
            let why = format!("no client of the cluster's etcd: {}", unhad.why);
            said(&Admission::Held(why.clone()));
            say(
                unhad.at.unwrap_or(Priority::Error),
                &update::RESTART_NOT_ADMITTED,
                format_args!("{why} -- {what_to_do}"),
            );
            return 1;
        }
    };
    let mut admitting = Admitting::default();
    let admitted = waited(
        &mut admitting,
        etcd,
        clock,
        (WITHIN, &mut |waiting: &str| {
            said(&Admission::Admitting(waiting.to_owned()));
            say(
                Priority::Notice,
                &update::RESTART_WAITS,
                format_args!("the restart waits: {waiting}"),
            );
        }),
    );
    match admitted {
        Ok(admitted) => {
            said(&Admission::Admitted(admitted.said().to_owned()));
            say(
                Priority::Notice,
                &update::RESTART_ADMITTED,
                format_args!("the restart is admitted: {}", admitted.said()),
            );
            0
        }
        Err(why) => {
            if let Err(error) = admitting.given_back(etcd) {
                say(
                    Priority::Warning,
                    &update::TURN_NOT_GIVEN_BACK,
                    format_args!(
                        "the cluster's turn was not given back, and lapses with its lease: \
                         {error}"
                    ),
                );
            }
            let why = format!("the restart was not admitted: {why}");
            said(&Admission::Held(why.clone()));
            say(
                Priority::Error,
                &update::RESTART_NOT_ADMITTED,
                format_args!("{why} -- {what_to_do}"),
            );
            1
        }
    }
}

/// `atomos-update renew`: once this server started again and its etcd
/// answers, the cluster's turn it holds put again under a lease of its
/// own -- 0 whatever it came to, said: a renewal missed leaves the lease the
/// admission took, and a server that never restarted on the turn holds
/// none to renew.
#[must_use]
pub fn renewal(context: &Context) -> u8 {
    let etcd = client(context);
    let said = said_of(&etcd, context);
    renewed_by(keys(&etcd).ok_or(said.unhad()), &Monotonic);
    0
}

/// [`renewal`], asking `etcd` -- or said for why it is not had -- on
/// `clock`.
fn renewed_by(etcd: Result<&dyn Keys, Unhad<'_>>, clock: &dyn Clock) {
    let etcd = match etcd {
        Ok(etcd) => etcd,
        Err(unhad) => {
            say(
                unhad.at.unwrap_or(Priority::Warning),
                &update::TURN_NOT_RENEWED,
                format_args!(
                    "the cluster's turn was not renewed: no client of its etcd: {}",
                    unhad.why
                ),
            );
            return;
        }
    };
    let renewed = waited(
        &mut Renewal::default(),
        etcd,
        clock,
        (WITHIN, &mut |waiting: &str| {
            say(
                Priority::Info,
                &update::TURN_RENEWAL_WAITS,
                format_args!("the cluster's turn: waits, {waiting}"),
            );
        }),
    );
    match renewed {
        Ok(renewed) => say(Priority::Notice, &update::TURN_RENEWED, renewed.said()),
        Err(why) => say(
            Priority::Warning,
            &update::TURN_NOT_RENEWED,
            format_args!("the cluster's turn was not renewed: {why}"),
        ),
    }
}

/// `atomos-update rejoin`: once this server started again and k3s did,
/// its member back and the others keeping the quorum, the cluster's turn
/// given back -- 0 either way, said: a cluster that is not whole within the
/// bound is no fault of this machine's, and a cluster that starts from cold
/// is not whole until its other servers start too.
#[must_use]
pub fn rejoin(machine: &Machine, context: &Context) -> u8 {
    let etcd = client(context);
    let said = said_of(&etcd, context);
    rejoined_by(machine, keys(&etcd).ok_or(said.unhad()), &Monotonic);
    0
}

/// [`rejoin`], asking `etcd` -- or said short for why it is not had -- on
/// `clock`.
fn rejoined_by(machine: &Machine, etcd: Result<&dyn Keys, Unhad<'_>>, clock: &dyn Clock) {
    let said = |rejoin: &Rejoin| stands(machine, REJOIN, &rejoin.value());
    said(&Rejoin::Rejoining("the cluster's etcd is asked".to_owned()));
    let etcd = match etcd {
        Ok(etcd) => etcd,
        Err(unhad) => {
            let why = format!("no client of the cluster's etcd: {}", unhad.why);
            said(&Rejoin::Short(why.clone()));
            say(
                unhad.at.unwrap_or(Priority::Warning),
                &update::REJOIN_SHORT,
                why,
            );
            return;
        }
    };
    let rejoined = waited(
        &mut Rejoining::default(),
        etcd,
        clock,
        (WITHIN, &mut |waiting: &str| {
            said(&Rejoin::Rejoining(waiting.to_owned()));
            say(
                Priority::Info,
                &update::REJOIN_WAITS,
                format_args!("back in the cluster: waits, {waiting}"),
            );
        }),
    );
    match rejoined {
        Ok(()) => {
            said(&Rejoin::Whole);
            say(
                Priority::Notice,
                &update::REJOINED,
                "back in the cluster, its quorum whole: the cluster's turn given back",
            );
        }
        Err(why) => {
            let why = format!("the cluster's quorum was not whole: {why}");
            said(&Rejoin::Short(why.clone()));
            say(Priority::Warning, &update::REJOIN_SHORT, why);
        }
    }
}

/// How the admission stands for the report, on a machine of `cluster`:
/// none on a machine of no cluster, unasked where its unit said nothing in
/// this boot or said it before a writer left its reason -- a version pushed
/// again after a restart held.
///
/// # Errors
///
/// [`crate::machine::Error::Read`] where its file, or a reason's, is there
/// and does not read.
pub fn admission_standing(
    machine: &Machine,
    cluster: Option<&str>,
) -> Result<Admission, crate::machine::Error> {
    if cluster.is_none() {
        return Ok(Admission::None);
    }
    // What a writer left after the admission said how it stood is not yet
    // asked: a version pushed again after a restart held.
    let asked = modified(machine, ADMISSION)?;
    let left = [Restart::Written, Restart::Risked, Restart::Trial]
        .iter()
        .map(|reason| modified(machine, &format!("{RESTART}/{}", reason.file())))
        .collect::<Result<Vec<_>, _>>()?;
    if left.into_iter().flatten().any(|left| Some(left) > asked) {
        return Ok(Admission::Unasked);
    }
    standing(machine, ADMISSION)?.map_or(Ok(Admission::Unasked), |value| {
        Admission::read(&value).ok_or_else(|| unread(machine, ADMISSION))
    })
}

/// When the file at `at` was written last: none where it is not there.
fn modified(
    machine: &Machine,
    at: &str,
) -> Result<Option<std::time::SystemTime>, crate::machine::Error> {
    let path = machine.path(at);
    match std::fs::metadata(&path).and_then(|metadata| metadata.modified()) {
        Ok(modified) => Ok(Some(modified)),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(crate::machine::Error::Read { path, source }),
    }
}

/// How the rejoin stands for the report, as [`admission_standing`].
///
/// # Errors
///
/// [`crate::machine::Error::Read`] where its file is there and does not
/// read.
pub fn rejoin_standing(
    machine: &Machine,
    cluster: Option<&str>,
) -> Result<Rejoin, crate::machine::Error> {
    if cluster.is_none() {
        return Ok(Rejoin::None);
    }
    standing(machine, REJOIN)?.map_or(Ok(Rejoin::Unasked), |value| {
        Rejoin::read(&value).ok_or_else(|| unread(machine, REJOIN))
    })
}

/// The most of a standing file read: a word and what it said, on one
/// line ([`crate::report::LONGEST_SAID`]).
const LONGEST_STANDING: u64 = 2048;

/// What the file at `at` says, its line's end taken away: none where it
/// is not there. Read as the report reads it, as root, from a directory
/// another account writes: a regular file alone, never through a link,
/// and bounded.
fn standing(machine: &Machine, at: &str) -> Result<Option<String>, crate::machine::Error> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let path = machine.path(at);
    let flags = atomos_syscall::fs::OFlags::NOFOLLOW | atomos_syscall::fs::OFlags::NONBLOCK;
    let read = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(&path)
        .and_then(|file| {
            if !file.metadata()?.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
            let mut text = String::new();
            file.take(LONGEST_STANDING).read_to_string(&mut text)?;
            Ok(text)
        });
    match read {
        Ok(text) => Ok(Some(text.strip_suffix('\n').unwrap_or(&text).to_owned())),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(crate::machine::Error::Read { path, source }),
    }
}

/// The error of a standing file at `at` that does not read.
fn unread(machine: &Machine, at: &str) -> crate::machine::Error {
    crate::machine::Error::Read {
        path: machine.path(at),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "it says no standing the updater writes",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::time::Duration;

    use atomos_etcd::answers::{Member, Members, Transacted};
    use atomos_etcd::turn::WITHIN;
    use atomos_etcd::{Etcd, Expected, Keys, Then};
    use atomos_monotonic::{Clock as _, Moved};

    use super::{
        ADMISSION, ETCD_FILES, REJOIN, TRIAL_WHAT_TO_DO, Unhad, WHAT_TO_DO, admission,
        admission_standing, admitted_by, client, keys, rejoin, rejoin_standing, rejoined_by,
        renewal, renewed_by, said_of,
    };
    use crate::machine::{Machine, RESTART, Restart};
    use crate::program::Context;
    use crate::report::{Admission, Rejoin};

    /// A member of etcd of three voters, this server 0x1, reaching
    /// `reached`; the turn free, and given back -- or held by another,
    /// `held`, and every transaction refused -- every transaction asked
    /// kept; and where `unanswering`, a transaction compared on a value
    /// held -- one that gives the turn back, or puts it again -- not
    /// answered.
    struct Member3 {
        reached: BTreeSet<u64>,
        held: Option<&'static [u8]>,
        unanswering: bool,
        asked: RefCell<Vec<(Expected, Then)>>,
    }

    fn member(reached: &[u64]) -> Member3 {
        Member3 {
            reached: reached.iter().copied().collect(),
            held: None,
            unanswering: false,
            asked: RefCell::new(Vec::new()),
        }
    }

    impl Etcd for Member3 {
        fn members(&self) -> Result<Option<Members>, atomos_etcd::Error> {
            Ok(Some(Members {
                answering: 1,
                members: (1..=3).map(|id| Member { id, learner: false }).collect(),
            }))
        }

        fn reached(&self) -> Result<BTreeSet<u64>, atomos_etcd::Error> {
            Ok(self.reached.clone())
        }
    }

    impl Keys for Member3 {
        fn granted(&self, _: u64) -> Result<i64, atomos_etcd::Error> {
            Ok(9)
        }

        fn compared(
            &self,
            _: &str,
            expected: &Expected,
            then: &Then,
        ) -> Result<Transacted, atomos_etcd::Error> {
            self.asked
                .borrow_mut()
                .push((expected.clone(), then.clone()));
            if self.unanswering && matches!(expected, Expected::Holding(_)) {
                return Err(atomos_etcd::Error::Unreached(
                    "the member did not answer".to_owned(),
                ));
            }
            Ok(Transacted {
                succeeded: self.held.is_none(),
                value: self.held.map(<[u8]>::to_vec),
            })
        }
    }

    /// A [`Context`]'s wait for the clock where no step may wait for it: the
    /// quorum's steps hold their verdict to the cluster's answers alone, and
    /// a wait asked fails the test.
    /// What a step is told where no client was had: `why`, at the step's
    /// own priority.
    fn unhad(why: &str) -> Unhad<'_> {
        Unhad { why, at: None }
    }

    fn never_waited(within: Duration) -> (atomos_journal::Priority, String) {
        panic!("the clock waited for, {within:?}, where no step of the quorum needs it")
    }

    /// A machine in a test's directory, with the units' runtime
    /// directories, the reasons `reasons` left in it.
    fn machine(reasons: &[Restart]) -> (tempfile::TempDir, Machine) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for at in [RESTART, ADMISSION, REJOIN] {
            let path = machine.path(at);
            let directory = if at == RESTART {
                path.as_path()
            } else {
                path.parent().expect("its directory")
            };
            std::fs::create_dir_all(directory).expect("made");
        }
        for reason in reasons {
            machine.restart_for(*reason, "left").expect("a reason left");
        }
        (directory, machine)
    }

    #[test]
    fn a_restart_the_quorum_allows_is_admitted_and_said() {
        // Requirement: roadmap M5.244 -- a member restarts only while the
        // other voters keep the quorum without it, holding the turn.
        // Technique: the admission over a stand-in member that reaches both
        // others. Oracle: the exit, which starts the unit that restarts,
        // what it said in its file, and the turn taken.
        let (_directory, machine) = machine(&[Restart::Written]);
        let etcd = member(&[2, 3]);
        assert_eq!(admitted_by(&machine, Ok(&etcd), &Moved::new()), 0);
        assert_eq!(
            admission_standing(&machine, Some("lab")).expect("read"),
            Admission::Admitted(
                "the cluster's turn taken, and the other voters keep the quorum without this one"
                    .to_owned()
            )
        );
        assert_eq!(etcd.asked.borrow().len(), 1);
    }

    #[test]
    fn a_restart_the_quorum_does_not_allow_is_held_the_turn_given_back_and_what_to_do_said() {
        // Requirement: roadmap M5.244 -- it waits one start of k3s, then
        // refuses with the counts and what to do, the turn given back.
        // Technique: a member gone for good, on a clock the pauses move.
        // Oracle: the exit, which starts nothing, the bound, what it said,
        // and the transaction that gave the turn back.
        let (_directory, machine) = machine(&[Restart::Written]);
        let etcd = member(&[3]);
        let clock = Moved::new();
        let started = clock.now();
        assert_eq!(admitted_by(&machine, Ok(&etcd), &clock), 1);
        assert_eq!(clock.now() - started, WITHIN);
        let Admission::Held(why) = admission_standing(&machine, Some("lab")).expect("read") else {
            panic!("held");
        };
        assert_eq!(
            why,
            "the restart was not admitted: not within 240 s: 1 of the 2 other voters reached, of \
             3 voters, whose quorum is 2; member 2: no raft stream of this member's reaches it"
        );
        assert_eq!(
            etcd.asked.borrow().last(),
            Some(&(Expected::Holding(b"1".to_vec()), Then::Delete))
        );
        assert!(WHAT_TO_DO.contains("--risk-quorum"));
        // The turn not given back, the member not answering: held all the
        // same, and the turn left to lapse with its lease.
        let unanswering = Member3 {
            unanswering: true,
            ..member(&[3])
        };
        assert_eq!(admitted_by(&machine, Ok(&unanswering), &Moved::new()), 1);
        assert!(matches!(
            admission_standing(&machine, Some("lab")).expect("read"),
            Admission::Held(why) if why.starts_with("the restart was not admitted: not within 240 s")
        ));
        assert_eq!(
            unanswering.asked.borrow().last(),
            Some(&(Expected::Holding(b"1".to_vec()), Then::Delete))
        );
    }

    #[test]
    fn a_restart_the_administrator_risked_is_admitted_without_waiting() {
        // Technique: equivalence partitioning over the reasons left, and
        // over the turn: free, another's, and no client to ask with.
        // Oracle: roadmap M5.244 -- the named option restarts it whatever
        // the quorum, at once; the turn taken where it is free, so that
        // another server's admission waits for this one.
        let (_directory, machine) = machine(&[Restart::Risked]);
        let free = member(&[]);
        let held = Member3 {
            held: Some(b"2"),
            ..member(&[])
        };
        for (etcd, turn) in [
            (Ok(&free as &dyn Keys), "the cluster's turn taken"),
            (
                Ok(&held as &dyn Keys),
                "the cluster's turn not free, or not this server's to take",
            ),
            (
                Err(unhad("k3s has not made it")),
                "the cluster's turn not asked for",
            ),
        ] {
            assert_eq!(admitted_by(&machine, etcd, &Moved::new()), 0);
            assert_eq!(
                admission_standing(&machine, Some("lab")).expect("read"),
                Admission::Admitted(format!(
                    "an administrator risked the cluster's quorum: started again without \
                     waiting for it, {turn}"
                ))
            );
        }
        // One try each, never a wait: the free turn put, the other's left.
        assert_eq!(free.asked.borrow().len(), 1);
        assert_eq!(held.asked.borrow().len(), 1);
    }

    #[test]
    fn an_admission_without_its_reasons_or_a_client_refuses_and_says_why() {
        // Technique: fault injection -- the reasons' directory gone, and no
        // client of etcd. Oracle: the exit, and what it said.
        let (directory, machine) = machine(&[Restart::Written]);
        assert_eq!(
            admitted_by(&machine, Err(unhad("k3s has not made it")), &Moved::new()),
            1
        );
        assert_eq!(
            admission_standing(&machine, Some("lab")).expect("read"),
            Admission::Held("no client of the cluster's etcd: k3s has not made it".to_owned())
        );
        std::fs::remove_dir_all(machine.path(RESTART)).expect("taken away");
        assert_eq!(
            admitted_by(&machine, Err(unhad("unasked")), &Moved::new()),
            1
        );
        let Admission::Held(why) = admission_standing(&machine, Some("lab")).expect("read") else {
            panic!("held");
        };
        assert!(
            why.starts_with("the reasons to start the machine again were not read"),
            "{why}"
        );
        drop(directory);
    }

    #[test]
    fn a_version_pushed_again_after_a_restart_held_is_unasked_until_its_admission_asks_again() {
        // Requirement: roadmap M5.244 -- `atomos publish` refuses a restart
        // held, and a version pushed again is taken at its next ask; what
        // the admission said before is no word on the push after it.
        // Technique: state transition over the reason's and the standing's
        // times. Oracle: the report's words.
        let (_directory, machine) = machine(&[Restart::Written]);
        assert_eq!(
            admitted_by(&machine, Err(unhad("k3s has not made it")), &Moved::new()),
            1
        );
        assert!(matches!(
            admission_standing(&machine, Some("lab")).expect("read"),
            Admission::Held(_)
        ));
        // Its writer leaves its reason again, after the admission said.
        let reason = machine.path(RESTART).join(Restart::Written.file());
        let left = std::fs::metadata(&reason)
            .and_then(|metadata| metadata.modified())
            .expect("its time");
        std::fs::File::options()
            .write(true)
            .open(machine.path(ADMISSION))
            .and_then(|standing| standing.set_modified(left - Duration::from_secs(1)))
            .expect("said before");
        assert_eq!(
            admission_standing(&machine, Some("lab")).expect("read"),
            Admission::Unasked
        );
        assert_eq!(
            admitted_by(&machine, Ok(&member(&[2, 3])), &Moved::new()),
            0
        );
        assert!(matches!(
            admission_standing(&machine, Some("lab")).expect("read"),
            Admission::Admitted(_)
        ));
        // A reason whose time does not read: the reasons' directory a file.
        std::fs::remove_dir_all(machine.path(RESTART)).expect("taken away");
        std::fs::write(machine.path(RESTART), "").expect("a file in its place");
        assert!(admission_standing(&machine, Some("lab")).is_err());
    }

    #[test]
    fn a_member_started_again_says_its_quorum_whole_or_short() {
        // Requirement: roadmap M5.244 -- once back, the turn is given back
        // where the quorum is whole; `atomos publish` reads which. Oracle:
        // what it said, and the transaction.
        let (_directory, machine) = machine(&[]);
        assert_eq!(
            rejoin_standing(&machine, Some("lab")).expect("read"),
            Rejoin::Unasked
        );
        let etcd = member(&[2, 3]);
        rejoined_by(&machine, Ok(&etcd), &Moved::new());
        assert_eq!(
            rejoin_standing(&machine, Some("lab")).expect("read"),
            Rejoin::Whole
        );
        assert_eq!(
            *etcd.asked.borrow(),
            [(Expected::Holding(b"1".to_vec()), Then::Delete)]
        );
        rejoined_by(&machine, Ok(&member(&[])), &Moved::new());
        assert!(matches!(
            rejoin_standing(&machine, Some("lab")).expect("read"),
            Rejoin::Short(why) if why.starts_with("the cluster's quorum was not whole: not within 240 s")
        ));
        rejoined_by(&machine, Err(unhad("k3s has not made it")), &Moved::new());
        assert_eq!(
            rejoin_standing(&machine, Some("lab")).expect("read"),
            Rejoin::Short("no client of the cluster's etcd: k3s has not made it".to_owned())
        );
    }

    #[test]
    fn a_machine_of_no_cluster_says_none_and_a_file_that_does_not_read_is_refused() {
        // Oracle: the report's words -- none for a machine of no cluster;
        // and a standing file of another's words refused, never read as
        // one.
        let (_directory, machine) = machine(&[]);
        assert_eq!(
            admission_standing(&machine, None).expect("read"),
            Admission::None
        );
        assert_eq!(rejoin_standing(&machine, None).expect("read"), Rejoin::None);
        assert_eq!(
            admission_standing(&machine, Some("lab")).expect("read"),
            Admission::Unasked
        );
        for at in [ADMISSION, REJOIN] {
            std::fs::write(machine.path(at), "whole again\n").expect("written");
        }
        assert!(admission_standing(&machine, Some("lab")).is_err());
        assert!(rejoin_standing(&machine, Some("lab")).is_err());
        // A file not read for another cause than its absence: a directory
        // in its place, and a link -- to a file that reads, never followed.
        for at in [ADMISSION, REJOIN] {
            std::fs::remove_file(machine.path(at)).expect("taken away");
            std::fs::create_dir(machine.path(at)).expect("a directory");
        }
        assert!(admission_standing(&machine, Some("lab")).is_err());
        assert!(rejoin_standing(&machine, Some("lab")).is_err());
        let elsewhere = machine.path("run/elsewhere");
        std::fs::write(&elsewhere, "whole\n").expect("written");
        for at in [ADMISSION, REJOIN] {
            std::fs::remove_dir(machine.path(at)).expect("taken away");
            std::os::unix::fs::symlink(&elsewhere, machine.path(at)).expect("a link");
        }
        assert!(admission_standing(&machine, Some("lab")).is_err());
        assert!(rejoin_standing(&machine, Some("lab")).is_err());
    }

    #[test]
    fn the_client_is_made_of_the_credentials_systemd_handed_or_refused() {
        // Technique: error guessing -- no credentials, and credentials that
        // hold no files. Oracle: the refusals' words, naming what is not
        // there.
        let (directory, machine) = machine(&[]);
        let context = |credentials| Context {
            root: machine.path(""),
            today: atomos_vault::administrator::Day::at(0),
            idle: Duration::from_secs(1),
            credentials,
            clocks: crate::braked::Clocks::read,
            peak: crate::program::own_peak,
            wait_for_the_clock: never_waited,
            tpm: atomos_cryptography::tpm::Device::Emulator { port: 1 },
            trigger: None,
        };
        assert_eq!(
            client(&context(None)).expect_err("none").to_string(),
            "the unit was handed no credentials: k3s's client of etcd is not here"
        );
        let why = client(&context(Some(directory.path().to_path_buf())))
            .expect_err("empty")
            .to_string();
        assert!(
            why.starts_with(&format!(
                "{} could not be read",
                directory.path().join(ETCD_FILES[0]).display()
            )),
            "{why}"
        );
    }

    /// The clocks of a machine started `since` milliseconds ago.
    fn started_ago(since: u64) -> crate::braked::Clocks {
        crate::braked::Clocks {
            wall: 0,
            boottime: since,
            synchronised: true,
        }
    }

    /// One start of k3s, in milliseconds.
    fn one_start() -> u64 {
        u64::try_from(WITHIN.as_millis()).expect("a bound in reach")
    }

    #[test]
    fn a_file_k3s_has_not_made_yet_is_said_once_naming_the_unit_and_k3s_s_file() {
        // Requirement: roadmap M5.244 -- a unit that asks the cluster's
        // etcd, handed the default in place of a file k3s has not made
        // yet, says which file, by k3s's path, and its unit; no fault while
        // k3s may still be making it, a fault past one start of k3s.
        // Technique: partition -- one file not made yet, all three, a
        // directory that holds them made -- and boundary value analysis
        // of the machine's age about one start of k3s. Oracle: the
        // refusal's words, and the priority each step says it at.
        let directory = tempfile::tempdir().expect("a directory");
        let credentials = directory.path().join("atomos-update-renewal.service");
        std::fs::create_dir(&credentials).expect("made");
        let handed = |files: [&str; 3]| {
            for (name, content) in ETCD_FILES.iter().zip(files) {
                std::fs::write(credentials.join(name), content).expect("written");
            }
        };
        let (_root, machine) = machine(&[]);
        let context = |clocks: fn() -> Result<
            crate::braked::Clocks,
            atomos_syscall_process::Errno,
        >| Context {
            root: machine.path(""),
            today: atomos_vault::administrator::Day::at(0),
            idle: Duration::from_secs(1),
            credentials: Some(credentials.clone()),
            clocks,
            peak: crate::program::own_peak,
            wait_for_the_clock: never_waited,
            tpm: atomos_cryptography::tpm::Device::Emulator { port: 1 },
            trigger: None,
        };
        let not_made = atomos_secret::credential::NOT_GIVEN;
        handed(["no authority", "no certificate", not_made]);
        // One millisecond short of one start of k3s since the machine
        // started, and one past it.
        let early = context(|| Ok(started_ago(one_start() - 1)));
        let unmade = client(&early);
        assert_eq!(
            unmade.as_ref().expect_err("not made").to_string(),
            "atomos-update-renewal.service: k3s has not made \
             /var/lib/rancher/k3s/server/tls/etcd/client.key yet"
        );
        let said = said_of(&unmade, &early);
        assert_eq!(said.at, Some(atomos_journal::Priority::Notice));
        assert_eq!(said.unhad().why, unmade.expect_err("not made").to_string());
        let late = context(|| Ok(started_ago(one_start() + 1)));
        assert_eq!(
            said_of(&client(&late), &late).at,
            Some(atomos_journal::Priority::Error)
        );
        handed([not_made, not_made, not_made]);
        assert_eq!(
            client(&early).expect_err("none made").to_string(),
            "atomos-update-renewal.service: k3s has not made \
             /var/lib/rancher/k3s/server/tls/etcd/server-ca.crt and \
             /var/lib/rancher/k3s/server/tls/etcd/client.crt and \
             /var/lib/rancher/k3s/server/tls/etcd/client.key yet"
        );
        // Made, and no client of them: said at the step's own priority.
        handed(["no authority", "no certificate", "no key"]);
        let refused = client(&late);
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.to_string().starts_with("etcd's client certificate")),
            "{refused:?}"
        );
        assert_eq!(said_of(&refused, &late).at, None);
        // A step told so says it as its refusal, its standing written.
        handed(["no authority", "no certificate", not_made]);
        rejoined_by(
            &machine,
            Err(said_of(&client(&early), &early).unhad()),
            &Moved::new(),
        );
        assert_eq!(
            rejoin_standing(&machine, Some("lab")).expect("read"),
            Rejoin::Short(
                "no client of the cluster's etcd: atomos-update-renewal.service: k3s has not \
                 made /var/lib/rancher/k3s/server/tls/etcd/client.key yet"
                    .to_owned()
            )
        );
    }

    #[test]
    fn the_units_steps_without_their_credentials_hold_the_restart_and_say_the_quorum_short() {
        // Technique: fault injection -- the units' steps as the program
        // runs them, handed no credentials; then the admission's standing
        // not writable. Oracle: the exits -- the restart held, the rejoin
        // never a fault of the machine's -- and what each said.
        let (_directory, machine) = machine(&[Restart::Written]);
        let context = Context {
            root: machine.path(""),
            today: atomos_vault::administrator::Day::at(0),
            idle: Duration::from_secs(1),
            credentials: None,
            clocks: crate::braked::Clocks::read,
            peak: crate::program::own_peak,
            wait_for_the_clock: never_waited,
            tpm: atomos_cryptography::tpm::Device::Emulator { port: 1 },
            trigger: None,
        };
        let unhanded = "no client of the cluster's etcd: the unit was handed no credentials: \
                        k3s's client of etcd is not here";
        assert_eq!(admission(&machine, &context), 1);
        assert_eq!(
            admission_standing(&machine, Some("lab")).expect("read"),
            Admission::Held(unhanded.to_owned())
        );
        assert_eq!(rejoin(&machine, &context), 0);
        assert_eq!(
            rejoin_standing(&machine, Some("lab")).expect("read"),
            Rejoin::Short(unhanded.to_owned())
        );
        // Its standing's directory gone: held all the same, nothing written.
        let standing = machine.path(ADMISSION);
        std::fs::remove_dir_all(standing.parent().expect("its directory")).expect("taken away");
        assert_eq!(admission(&machine, &context), 1);
        assert!(!standing.exists());
    }

    #[test]
    fn a_trial_s_start_again_into_the_version_before_is_admitted_as_any_restart() {
        // Requirement: decision 0148, amended 2026-12-26 -- the start again
        // a trial decides on the machine alone takes no second voter either.
        // Technique: equivalence partitioning over the quorum -- kept, short
        // -- with the trial's reason alone. Oracle: the exit, which starts
        // the restart or holds it, what it said, and the turn taken and
        // given back.
        let (_directory, machine) = machine(&[Restart::Trial]);
        let kept = member(&[2, 3]);
        assert_eq!(admitted_by(&machine, Ok(&kept), &Moved::new()), 0);
        assert!(matches!(
            admission_standing(&machine, Some("lab")).expect("read"),
            Admission::Admitted(_)
        ));
        let short = member(&[3]);
        assert_eq!(admitted_by(&machine, Ok(&short), &Moved::new()), 1);
        assert_eq!(
            short.asked.borrow().last(),
            Some(&(Expected::Holding(b"1".to_vec()), Then::Delete))
        );
        assert!(TRIAL_WHAT_TO_DO.starts_with("the version on trial keeps running"));
        assert_ne!(TRIAL_WHAT_TO_DO, WHAT_TO_DO);
    }

    #[test]
    fn a_server_back_puts_the_turn_it_holds_again_and_a_renewal_missed_is_said() {
        // Requirement: decision 0148, amended 2026-12-26 -- the turn a
        // server restarted on is put again under a lease of its own once its
        // etcd answers. Technique: equivalence partitioning over the turn --
        // this server's, another's -- and no client. Oracle: the
        // transaction asked, compared on this server's own value; and the
        // exit, 0 whatever came of it.
        let held = member(&[]);
        renewed_by(Ok(&held), &Moved::new());
        assert_eq!(
            *held.asked.borrow(),
            [(
                Expected::Holding(b"1".to_vec()),
                Then::Put {
                    value: b"1".to_vec(),
                    lease: 9
                }
            )]
        );
        let another = Member3 {
            held: Some(b"2"),
            ..member(&[])
        };
        renewed_by(Ok(&another), &Moved::new());
        assert_eq!(another.asked.borrow().len(), 1);
        renewed_by(Err(unhad("k3s has not made it")), &Moved::new());
        // Its etcd never answers the transaction: not within the bound.
        let unanswering = Member3 {
            unanswering: true,
            ..member(&[])
        };
        renewed_by(Ok(&unanswering), &Moved::new());
        let (_directory, machine) = machine(&[]);
        let context = Context {
            root: machine.path(""),
            today: atomos_vault::administrator::Day::at(0),
            idle: Duration::from_secs(1),
            credentials: None,
            clocks: crate::braked::Clocks::read,
            peak: crate::program::own_peak,
            wait_for_the_clock: never_waited,
            tpm: atomos_cryptography::tpm::Device::Emulator { port: 1 },
            trigger: None,
        };
        assert_eq!(renewal(&context), 0);
    }

    #[test]
    fn the_steps_ask_the_client_made_and_none_where_none_was() {
        // Technique: equivalence partitioning over the client -- made, or
        // not. Oracle: the steps ask the one made, and no client where none
        // was.
        let made = Ok(member(&[2, 3]));
        let asked = keys(&made).expect("the client made");
        assert_eq!(asked.reached().expect("asked"), BTreeSet::from([2, 3]));
        let unmade: Result<Member3, super::Unmade> = Err(super::Unmade::Uncredentialed);
        assert!(keys(&unmade).is_none());
    }
}
