// SPDX-License-Identifier: Apache-2.0

//! The velocity brake, as a machine executes it (decision 0097): a publish
//! judged by what it does to the machine's trust, before a byte of it is
//! written.
//!
//! The machine is where an update takes effect, and the one party here the
//! actor's own command line computes nothing for. A version's manifest
//! declares what it carries that decides whom the machine trusts and how it
//! brakes ([`crate::manifest::Declared`]); held to what the running image
//! carries, a publish makes these acts, each of its signer's ([`acts`]):
//!
//! | Act | Class | Consent |
//! | --- | --- | --- |
//! | the version published | publications | four eyes where several administrators are trusted, counted where one is |
//! | an administrator added | administrator grants | the recovery key where one administrator is trusted -- four eyes begin there -- four eyes where several are |
//! | another's key replaced, or its days extended | administrator grants, and a replaced key an administrator removal too | four eyes |
//! | one's own key replaced, or its days extended (Q-389) | administrator grants | counted |
//! | another administrator removed, or their days cut | administrator removals | four eyes |
//! | one's own key removed, or its days cut | administrator removals | a response: at once, never blocked |
//! | the recovery key replaced, added or removed | administrator grants or removals | the recovery key where one administrator is trusted, four eyes where several are |
//! | a limit of the brake raised | weakenings | four eyes; a limit lowered takes effect at once |
//! | an entry that keeps a workload's data -- a database cluster, a database, a key-value store, a bucket, a volume -- the running image keeps and the publish does not | deletions | counted: the version without it withdraws the object that holds its data (roadmap M5.87) |
//!
//! Each act is weighed by how many objects it touches, and counted from the
//! ledger on the ESP ([`crate::ledger`]) -- the signer's and every
//! signer's together -- against the lower of the limits the running image
//! carries and those the publish declares, as of the least of the three
//! clocks ([`atomos_brake::clock`]):
//!
//! - **passed**: the acts are recorded as done, and the version written; at
//!   half a limit or more, said as a warning;
//! - **exceeded**: past a limit, or counted against an epoch begun a day
//!   ago or less: the version is written all the same, as its signer holds
//!   `full` and no count blocks a holder of `full` (D-20261224-1452,
//!   decision 0418): the acts are counted, recorded as exceeded and said at
//!   the highest priority, and every administrator who reads the machine
//!   is told;
//! - **blocked**: wanting a consent: recorded as blocked, nothing written,
//!   the machine keeps the version it runs and says how to release it --
//!   and stays so, pass after pass, until an approval names the publish and
//!   every act this machine finds in it;
//! - **approved**: an approval handed over with the version --
//!   `approval.<SHA-256>` of the manifest, asked of the administrator's
//!   `atomos publish` that pushes it (decision 0098) -- that gives each act
//!   the consent it wants
//!   ([`atomos_brake::approval::Approvers::consent`]) lets the publish pass,
//!   recorded as planned -- signed before any block -- or released.
//!
//! **A publish follows the one this machine took last, or is refused
//! uncounted** ([`crate::published`], the coordinator's R10-1): before any
//! act is counted, under the ESP's lock, a manifest that follows another
//! publication than the newest one the ledger records as done -- another
//! administrator's taken since its publisher read the machine -- is
//! refused, naming that publication, and nothing of it is recorded; the
//! one taken last, pushed again, is judged as before.
//!
//! **The ledger is never taken for one with nothing in it.** Before a
//! publish is judged, an epoch is begun ([`atomos_brake::ledger::Cause`])
//! where the TPM's clock went back, and where the ledger's anchor in the
//! TPM (`atomos_cryptography::tpm_policy::nv::NvIndex::LedgerAnchor`) shows
//! it cut, put back, taken away or emptied -- a ledger that holds less than
//! its counter counted is behind its anchor: for a day every act counted is
//! taken as past its limit, and the epoch is said at the highest priority.
//! A machine whose TPM holds no anchor has the ledger's content alone,
//! signed by a seed that lies on the ESP beside it ([`crate::ledger`]):
//! whoever writes the ESP there can take the ledger away unseen.
//!
//! **Every publication wants four eyes where several administrators are
//! trusted** (the coordinator, 2026-12-16). An administrator's key signs
//! whole images, and an image is its own executor: one built from changed
//! sources -- an updater with no brake -- would, once written, make the
//! brake whatever it is. So no version passes here on one administrator's
//! signature where a second is trusted: a co-signer names it. A lone
//! administrator publishes alone; the risk analysis says so where the
//! project's scale makes that severe (`sole-owner-at-organisation-scale`),
//! and against them the executors that do not run on the image the actor
//! signs hold (the Management Server's push hook, attested builds --
//! decision 0097's follow-ups).

use std::fmt::Write as _;

use atomos_brake::approval::{self, Approvers, Refusal};
use atomos_brake::class::{Class, Executor};
use atomos_brake::clock::{Reading, went_back};
use atomos_brake::decision::{
    Act, Authority, Consent, Decided, Judgement, Stage, counted, judged, record, wanted,
};
use atomos_brake::ledger::{Cause, Ledger, Outcome, RECOVERY, Record, signers_said};
use atomos_brake::limits::{Limits, Scope, Window};
use atomos_ledger::anchor::{self, Anchor as _};
use atomos_vault::administrator::{Administrator, Day};

use crate::esp::Esp;
use crate::machine::{self, Machine, Sensing};
use crate::manifest::Declared;
use crate::published::{Published, Superseded, followed};
use crate::source::{Request, Source, bounded};

/// A publish, as the brake is asked of it.
#[derive(Debug, Clone, Copy)]
pub struct Publish<'a> {
    /// The SHA-256 of its manifest as it was handed over: what an approval
    /// names.
    pub statement: [u8; 32],
    /// Who signed it: one of the administrators the running image trusts,
    /// the project's owners, admitted with `full` (decision 0096), whose
    /// signature the update's verifier held the manifest to before the
    /// brake is asked -- so no count blocks them (D-20261224-1452).
    pub signer: &'a str,
    /// The version it publishes.
    pub version: &'a str,
    /// The publication its manifest follows ([`crate::published`]).
    pub follows: Option<[u8; 32]>,
    /// What its version carries.
    pub declared: &'a Declared,
}

/// The two clocks the program reads itself, in milliseconds: the wall
/// clock, since the epoch, and `CLOCK_BOOTTIME`, since the boot. It also
/// reads whether the kernel says the wall clock is set. The boot's
/// identifier and the TPM's clock are what the brake's clock unit read
/// before the pass ([`Machine::reading`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clocks {
    /// The wall clock.
    pub wall: i64,
    /// `CLOCK_BOOTTIME`.
    pub boottime: u64,
    /// Whether the kernel says the wall clock is set ([`set`]): what says
    /// the day it gives is today, which the writer judges a manifest's and
    /// an administrator's key's days by, the minimum tells a version ahead
    /// of it by, and the velocity brake counts a window across boots by.
    pub synchronised: bool,
}

impl Clocks {
    /// The clocks, now: the kernel asked whether the clock is set before
    /// the wall clock is read, so that a reading that says it is set gives
    /// the wall clock as it was set -- never the day before the time
    /// service's first step, taken an instant before the kernel's word.
    ///
    /// # Errors
    ///
    /// Where the kernel would not say `CLOCK_BOOTTIME`.
    pub fn read() -> Result<Self, atomos_syscall_process::Errno> {
        let synchronised = set(atomos_syscall::time::clock_adjtime(
            &atomos_syscall::time::Timex::READ,
        )
        .map(|(_, read)| read.synchronised()));
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| {
                i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
            });
        let boottime = boottime()?;
        Ok(Self {
            wall,
            boottime,
            synchronised,
        })
    }
}

/// `CLOCK_BOOTTIME` alone, in milliseconds since the boot: what a unit
/// reads that asks the clock nothing else -- `clock_gettime`, which every
/// unit's system call filter lets through, and no `clock_adjtime`, which
/// only a unit granted the clock's read is let ([`Clocks::read`] asks it).
///
/// # Errors
///
/// Where the kernel would not say `CLOCK_BOOTTIME`.
pub fn boottime() -> Result<u64, atomos_syscall_process::Errno> {
    let boottime = atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::Boottime)?;
    Ok(u64::try_from(boottime.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1_000)
        .saturating_add(u64::try_from(boottime.tv_nsec / 1_000_000).unwrap_or(0)))
}

/// Whether the kernel's answer, `asked`, says the clock is set (decision
/// 0207): not marked unsynchronised, a second of error at most
/// ([`atomos_syscall::time::synchronised`]). The time service's steerer
/// marks it so, or chrony where the machine serves time, and each only from
/// a source that proved who it is. It is the one rule `atomos-time wait`
/// waits by in the units before this program. Where the kernel would not
/// say, that is said and the clock taken as not set. A unit of the
/// updater's is granted the reading (`ClockAccess::Read`), and a claim
/// asks it in the writer's sandbox.
#[must_use]
pub fn set(asked: Result<bool, atomos_syscall_process::Errno>) -> bool {
    match asked {
        Ok(synchronised) => synchronised,
        Err(error) => {
            atomos_journal::say(
                atomos_journal::Priority::Warning,
                &atomos_journal::message::update::CLOCK_STATE_UNREAD,
                format_args!(
                    "the kernel would not say whether the clock is set, and it is taken as not \
                     set: {}",
                    atomos_error::said(&error)
                ),
            );
            false
        }
    }
}

/// What the machine trusts now, and what it is.
#[derive(Debug, Clone, Copy)]
pub struct Trusting<'a> {
    /// What the running image carries.
    pub running: &'a Declared,
    /// The project's name.
    pub project: &'a str,
    /// The machine's name.
    pub machine: &'a str,
    /// Today, by the clock its keeper set.
    pub today: Day,
    /// The clocks, now.
    pub now: Clocks,
}

/// What the brake decided of a publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// It may be written.
    Passed(Passed),
    /// It may not, until an approval names it.
    Blocked(Blocked),
    /// It may not, ever: it follows another publication than the one this
    /// machine took last ([`crate::published`]). Nothing is recorded of it.
    Superseded {
        /// Which publication it follows, and which the machine took last.
        superseded: Superseded,
        /// What is known of the ledger and the clocks.
        kept: Kept,
    },
}

/// What is known of the ledger and the clocks at a pass, said whatever was
/// decided.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept {
    /// Why the ledger was begun anew, where it did not read.
    pub unread: Option<String>,
    /// The epochs this pass began, each a day of every act held.
    pub epochs: Vec<Cause>,
    /// Why the boot's identifier and the TPM's clock are not known, where
    /// they are not.
    pub unsensed: Option<String>,
    /// Why the ledger's anchor in the TPM is not known, where it is not.
    pub unanchored: Option<String>,
}

/// A publish that may be written.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Passed {
    /// Its acts, judged -- none where it was decided before.
    pub judgements: Vec<Judgement>,
    /// Who approved it, where an approval let it pass.
    pub approvers: Option<Approvers>,
    /// Whether that approval came after the statement was blocked: its
    /// acts recorded as released, else as planned.
    pub released: bool,
    /// What is known of the ledger and the clocks.
    pub kept: Kept,
}

impl Passed {
    /// The word the ledger records its acts with where an approval let it
    /// pass: `released` or `planned` ([`Outcome::word`]).
    #[must_use]
    pub fn approved_as(&self) -> &'static str {
        if self.released { "released" } else { "planned" }
    }
}

/// A publish that may not be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    /// The SHA-256 of its manifest: what releases it.
    pub statement: [u8; 32],
    /// Its acts, judged now.
    pub judgements: Vec<Judgement>,
    /// What an approval has to give it.
    pub wants: Consent,
    /// Whether it was blocked at an earlier pass: then it stays blocked
    /// whatever its count is now, as waiting is no release.
    pub before: bool,
    /// Why the approval handed over with it does not release it, where one
    /// was.
    pub unapproved: Option<String>,
    /// What is known of the ledger and the clocks.
    pub kept: Kept,
}

/// Why the brake could not judge, or refused a publish before judging it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The publish is signed by a key the machine's table of standing
    /// holds locked -- an administrator's key the register suspended or
    /// removed (decision 0379 item 9; brakeadmins' rule 4: a suspended key
    /// signs nothing): refused, never blocked, as no approval releases it.
    #[error(
        "the version is signed by {fingerprint}, which the admission register holds locked by \
         the act {act}: a suspended, removed or locked key signs nothing, and nothing is written \
         (decision 0379 item 9)"
    )]
    SignerLocked {
        /// The signer's fingerprint.
        fingerprint: String,
        /// The act that locked it, in hexadecimal.
        act: String,
    },
    /// The machine's table of standing does not read: whether the signer
    /// stands is not known, and nothing is written.
    #[error("whether the signer stands is not known, and nothing is written")]
    Standing(#[from] atomos_register::answer::Unheld),
    /// The ESP could not be locked for the pass.
    #[error("the ESP, locked for the brake's pass")]
    Locked(#[from] crate::esp::Error),
    /// The ledger could not be read or kept.
    #[error("the brake's ledger on the ESP")]
    Ledger(#[from] crate::ledger::Error),
    /// A decision the ledger cannot write as it reads: nothing is kept.
    #[error("the brake's decision")]
    Recorded(#[from] atomos_brake::ledger::Error),
}

/// How `name`'s entry changed from `running` to `declared`.
enum Changed {
    /// Not there before.
    Added,
    /// Gone.
    Removed,
    /// Another key.
    Rekeyed,
    /// Its days extended.
    Extended,
    /// Its days cut.
    Cut,
}

/// What each administrator's entry did from `running` to `declared`, in the
/// order declared then the removed.
fn changes<'a>(
    running: &'a [Administrator],
    declared: &'a [Administrator],
) -> Vec<(&'a str, Changed)> {
    let mut changed: Vec<(&str, Changed)> = Vec::new();
    for entry in declared {
        let Some(trusted) = running.iter().find(|trusted| trusted.name == entry.name) else {
            changed.push((&entry.name, Changed::Added));
            continue;
        };
        if trusted.key != entry.key {
            changed.push((&entry.name, Changed::Rekeyed));
        } else if entry.expires > trusted.expires {
            changed.push((&entry.name, Changed::Extended));
        } else if entry.expires < trusted.expires {
            changed.push((&entry.name, Changed::Cut));
        }
    }
    for trusted in running {
        if !declared.iter().any(|entry| entry.name == trusted.name) {
            changed.push((&trusted.name, Changed::Removed));
        }
    }
    changed
}

/// One class's act in the making: its objects, and the most consent one of
/// them wants.
struct Making {
    /// The objects.
    objects: Vec<String>,
    /// The most consent one wants.
    consent: Consent,
}

impl Making {
    /// Nothing yet.
    fn new() -> Self {
        Self {
            objects: Vec::new(),
            consent: Consent::Response,
        }
    }

    /// `object`, wanting `consent`: each object is added once, as each
    /// administrator's entry changes in one way at most.
    fn add(&mut self, object: &str, consent: Consent) {
        self.objects.push(object.to_owned());
        self.consent = self.consent.max(consent);
    }

    /// The act of `class` by `actor`, where it has an object: an owner's,
    /// as only the project's owners sign a version ([`Publish::signer`]).
    fn act(self, class: Class, actor: &str) -> Option<Act> {
        (!self.objects.is_empty()).then(|| Act {
            class,
            actor: actor.to_owned(),
            authority: Authority::Full,
            weight: u64::try_from(self.objects.len()).unwrap_or(u64::MAX),
            objects: self.objects,
            consent: self.consent,
        })
    }
}

/// The acts of `publish` against what the machine runs, `running`: the
/// version published; what it does to the administrators and the recovery
/// key, each wanting the consent the table above says; the limits it
/// raises; and the entries that keep its workloads' data it no longer
/// keeps, each a deletion, `<kind>:<name>`.
#[must_use]
pub fn acts(running: &Declared, publish: &Publish<'_>) -> Vec<Act> {
    let signer = publish.signer;
    let several = running.administrators.len() >= 2;
    let adding = if several {
        Consent::FourEyes
    } else {
        Consent::Recovery
    };
    let (mut grants, mut removals) = (Making::new(), Making::new());
    for (name, changed) in changes(&running.administrators, &publish.declared.administrators) {
        let own = name == signer;
        let removing = if own {
            Consent::Response
        } else {
            Consent::FourEyes
        };
        match changed {
            Changed::Added => grants.add(name, adding),
            Changed::Rekeyed | Changed::Extended if own => grants.add(name, Consent::Counted),
            Changed::Rekeyed => {
                grants.add(name, Consent::FourEyes);
                removals.add(name, removing);
            }
            Changed::Extended => grants.add(name, Consent::FourEyes),
            Changed::Removed | Changed::Cut => removals.add(name, removing),
        }
    }
    let recovery = (&running.recovery, &publish.declared.recovery);
    if recovery.0 != recovery.1 {
        if recovery.1.is_some() {
            grants.add(RECOVERY, adding);
        } else {
            removals.add(RECOVERY, adding);
        }
    }
    let mut weakenings = Making::new();
    for (class, scope) in running.limits.raised(&publish.declared.limits) {
        weakenings.add(
            &format!("{}:{}", class.word(), scope.word()),
            Consent::FourEyes,
        );
    }
    let mut deletions = Making::new();
    for entry in running.entries.removed_by(&publish.declared.entries) {
        deletions.add(
            &format!("{}:{}", entry.kind.word(), entry.name),
            Consent::Counted,
        );
    }
    let mut publications = Making::new();
    publications.add(
        publish.version,
        if several {
            Consent::FourEyes
        } else {
            Consent::Counted
        },
    );
    [
        (Class::Publications, publications),
        (Class::AdministratorGrants, grants),
        (Class::AdministratorRemovals, removals),
        (Class::Weakenings, weakenings),
        (Class::Deletions, deletions),
    ]
    .into_iter()
    .filter_map(|(class, making)| making.act(class, signer))
    .collect()
}

/// `publish`, judged on `machine` -- which trusts what `trusting` says --
/// an approval asked of `source` where something blocks it.
///
/// # Errors
///
/// [`Error`]: the ledger unread or unkept.
pub fn braked(
    machine: &Machine,
    source: &dyn Source,
    publish: Publish<'_>,
    trusting: Trusting<'_>,
) -> Result<Verdict, Error> {
    signer_stands(machine, &trusting.running.administrators, publish.signer)?;
    let esp = Esp::at(&machine.path(machine::ESP));
    let _alone = esp.locked()?;
    let sensing = machine.reading(trusting.now);
    let anchor = machine.held();
    let now = sensing.now;
    let (mut ledger, unread, held) = crate::ledger::written(&machine.path(machine::ESP), now)?;
    let mut keeping = Keeping {
        held,
        anchor: anchor.as_ref().ok().copied(),
    };
    let kept = Kept {
        unread: unread.map(|error| atomos_error::said(&error)),
        epochs: epochs(&mut ledger, &sensing, keeping.anchor)?,
        unsensed: sensing.unsensed.clone(),
        unanchored: anchor.as_ref().err().map(|error| atomos_error::said(error)),
    };
    // Taken only where it follows the publication this machine took last,
    // read under the lock a pass that takes one holds (the coordinator's
    // R10-1): of two begun from one read, the second finds the first's.
    if let Err(superseded) = followed(
        (trusting.machine, publish.version),
        (&publish.statement, publish.follows.as_ref()),
        Published::last(&ledger).as_ref(),
    ) {
        keeping.keep(&ledger)?;
        return Ok(Verdict::Superseded { superseded, kept });
    }
    let acts = acts(trusting.running, &publish);
    let decided: Vec<Option<Outcome>> = acts
        .iter()
        .map(|act| ledger.decided(&publish.statement, act.class).cloned())
        .collect();
    if decided
        .iter()
        .all(|outcome| outcome.as_ref().is_some_and(Outcome::done))
    {
        keeping.keep(&ledger)?;
        return Ok(Verdict::Passed(Passed {
            kept,
            ..Passed::default()
        }));
    }
    let limits = trusting.running.limits.lower(&publish.declared.limits);
    let judgements: Vec<Judgement> = acts
        .iter()
        .map(|act| judged(&ledger, &limits, &now, act.clone()))
        .collect();
    let before = decided
        .iter()
        .any(|outcome| outcome.as_ref().is_some_and(Outcome::blocked));
    let wants = wanted(&judgements);
    let blocking = before
        || judgements
            .iter()
            .any(|judgement| judgement.stage == Stage::Blocked);
    let statement = (publish.statement, judgements.as_slice());
    if !blocking {
        record(&mut ledger, statement, &Decided::Done, now)?;
        keeping.keep(&ledger)?;
        return Ok(Verdict::Passed(Passed {
            judgements,
            approvers: None,
            released: false,
            kept,
        }));
    }
    let granted = ledger.granted(publish.signer, &now);
    let unapproved = match offered(source, (&publish, &acts, wants), trusting, &granted) {
        Offered::Approved(approvers) => {
            let by = approvers.recorded();
            let decided = if before {
                Decided::Released(by)
            } else {
                Decided::Planned(by)
            };
            record(&mut ledger, statement, &decided, now)?;
            keeping.keep(&ledger)?;
            return Ok(Verdict::Passed(Passed {
                judgements,
                approvers: Some(approvers),
                released: before,
                kept,
            }));
        }
        Offered::Unapproved(why) => Some(why),
        Offered::Nothing => None,
    };
    if !before {
        record(&mut ledger, statement, &Decided::Blocked, now)?;
    }
    keeping.keep(&ledger)?;
    Ok(Verdict::Blocked(Blocked {
        statement: publish.statement,
        judgements,
        wants,
        before,
        unapproved,
        kept,
    }))
}

/// The epochs `ledger` begins as of `sensing`, each appended and said: the
/// TPM's clock gone back since its last entry, and the ledger behind its
/// anchor in the TPM, `anchor`, as [`anchor::behind`] says -- unknown where
/// the TPM did not answer.
///
/// # Errors
///
/// As [`Ledger::append`].
fn epochs(
    ledger: &mut Ledger,
    sensing: &Sensing,
    anchor: Option<anchor::Reading>,
) -> Result<Vec<Cause>, atomos_brake::ledger::Error> {
    let now = sensing.now;
    let mut begun = Vec::new();
    if ledger
        .last_reading()
        .is_some_and(|last| went_back(last, &now, sensing.safe))
    {
        begun.push(Cause::Clock);
    }
    if anchor.is_some_and(|count| anchor::behind(ledger.anchor(), count)) {
        begun.push(Cause::Anchor);
    }
    for cause in &begun {
        ledger.append(now, Record::Broken(*cause))?;
    }
    Ok(begun)
}

/// Where and how a pass keeps its ledger: in its log, `held`, anchored as
/// `anchor` says.
struct Keeping {
    /// The log, held by this pass.
    held: crate::ledger::Held,
    /// What the TPM holds of the anchor, where it answered.
    anchor: Option<anchor::Reading>,
}

impl Keeping {
    /// What `ledger` appended kept in its log, as one checkpoint anchored
    /// as [`anchor::kept`] says -- one count above the counter's count in
    /// the TPM, what the unit raises it to before the next pass, or at
    /// [`anchor::BEGUN`] where the TPM holds none, which the unit begins;
    /// the last anchor where the TPM did not answer -- and begun anew over
    /// a log behind its counter, whose epoch the pass began. Nothing where
    /// the pass appended nothing.
    fn keep(&mut self, ledger: &Ledger) -> Result<(), Error> {
        self.held.keep(ledger, self.anchor)?;
        Ok(())
    }
}

/// What a ledger counts, for a person: its alerts first -- an epoch begun a
/// day ago or less, each publish still blocked, each count at half its
/// limit or more ([`atomos_brake::decision::alerts`]) -- then each class a
/// machine counts with its limits and the counts in both windows -- the
/// project's and each actor's -- then every act done past a limit, every
/// plan and release, and every confirmation of acts past a limit, who gave
/// it and why, from `ledger` against `limits` as of `now`. A machine's
/// ledger and the record a project keeps of what it published are said
/// alike, each thing once: an act past a limit is history in both, and the
/// reminder until it is confirmed is the project's record's alone
/// ([`atomos_brake::decision::unconfirmed`]), where a confirmation is
/// written.
#[must_use]
pub fn overview(ledger: &Ledger, limits: &Limits, now: &Reading) -> String {
    let mut text = String::new();
    for alert in atomos_brake::decision::alerts(ledger, limits, now) {
        let _ = writeln!(text, "ALERT: {alert}");
    }
    let mut decided: Vec<(&[u8; 32], Class)> = Vec::new();
    let mut history = String::new();
    for entry in ledger.entries().iter().rev() {
        let Some(acted) = entry.acted() else { continue };
        if decided.contains(&(&acted.statement, acted.class)) {
            continue;
        }
        decided.push((&acted.statement, acted.class));
        let what = format!(
            "{} {} by {}, {}{}",
            atomos_hexadecimal::encode(acted.statement),
            acted.class,
            acted.actor,
            acted.weight,
            if acted.objects.is_empty() {
                String::new()
            } else {
                format!(" ({})", acted.objects.join(", "))
            }
        );
        match &acted.outcome {
            Outcome::Planned { by } => {
                let _ = writeln!(history, "\nPlanned: {what}, by {}", signers_said(by));
            }
            Outcome::Released { by } => {
                let _ = writeln!(history, "\nReleased: {what}, by {}", signers_said(by));
            }
            Outcome::Exceeded => {
                let _ = writeln!(history, "\nExceeded: {what}");
            }
            Outcome::Blocked(_) | Outcome::Executed | Outcome::Responded => {}
        }
    }
    for entry in ledger.entries() {
        if let Record::Confirmed(confirmed) = &entry.record {
            let _ = writeln!(
                history,
                "\nConfirmed past a limit: {}, by {}: {}",
                atomos_hexadecimal::encode(confirmed.statement),
                confirmed.by,
                confirmed.because
            );
        }
    }
    for class in Class::ALL
        .into_iter()
        .filter(|class| class.counted_by().contains(&Executor::Machine))
    {
        let [actor, project] = Scope::ALL.map(|scope| limits.of(class, scope));
        let _ = writeln!(
            text,
            "\n{class}: at most {} an hour and {} a day by one administrator, {} and {} by all",
            actor.hour, actor.day, project.hour, project.day
        );
        let [hour, day] = Window::ALL.map(|window| counted(ledger, class, None, window, now));
        let _ = writeln!(
            text,
            "  all: {hour} in the last hour, {day} in the last day"
        );
        let mut actors: Vec<&str> = ledger
            .entries()
            .iter()
            .filter_map(|entry| match &entry.record {
                Record::Act(acted) if acted.class == class => Some(acted.actor.as_str()),
                _ => None,
            })
            .collect();
        actors.sort_unstable();
        actors.dedup();
        for name in actors {
            let [hour, day] =
                Window::ALL.map(|window| counted(ledger, class, Some(name), window, now));
            let _ = writeln!(
                text,
                "  {name}: {hour} in the last hour, {day} in the last day"
            );
        }
    }
    text.push_str(&history);
    text
}

/// What the source of a version offers to approve its publish.
enum Offered {
    /// An approval that holds, signed by these.
    Approved(Approvers),
    /// One that does not, and why.
    Unapproved(String),
    /// None: none is there -- nothing handed over -- or asking for it
    /// failed: the manifest was just handed over, and the next pass asks
    /// again.
    Nothing,
}

/// Whether `signer`, the administrator of `running` who signed the
/// publish, signs at all: not where the machine's table of standing holds
/// its key locked (decision 0379 item 9) -- every key signs where the
/// machine holds no table. Only the signer's own key is asked: no act of
/// atomos needs a second administrator's approval (D-20261227-1912).
///
/// # Errors
///
/// [`Error::SignerLocked`] where the signer's key is locked;
/// [`Error::Standing`] where the table does not read.
fn signer_stands(machine: &Machine, running: &[Administrator], signer: &str) -> Result<(), Error> {
    let Some(table) = crate::standing::held(machine)? else {
        return Ok(());
    };
    let holders = running
        .iter()
        .filter(|administrator| administrator.name == signer);
    for administrator in holders {
        if let Some(locked) = crate::standing::locked(&table, &administrator.key) {
            return Err(Error::SignerLocked {
                fingerprint: administrator.key.fingerprint(),
                act: atomos_hexadecimal::encode(locked.act),
            });
        }
    }
    Ok(())
}

/// What the source of a version offers to approve `publish`, which makes `acts`
/// wanting `wants`, held to what the machine trusts and to the
/// administrators the signer `granted` in the last day.
fn offered(
    source: &dyn Source,
    (publish, acts, wants): (&Publish<'_>, &[Act], Consent),
    trusting: Trusting<'_>,
    granted: &[String],
) -> Offered {
    let request = Request::Approval {
        statement: publish.statement,
    };
    // Nothing handed over is no approval: what an administrator's push
    // answers where it holds none (`atomos_update::push::Files::approval`).
    let bytes = match bounded(source, &request, approval::LARGEST) {
        Ok(bytes) if !bytes.is_empty() => bytes,
        _ => return Offered::Nothing,
    };
    let refused = |refusal: &Refusal| {
        Offered::Unapproved(format!(
            "{}: {}",
            request.file(),
            atomos_error::said(refusal)
        ))
    };
    let signed = match approval::read(&bytes) {
        Ok(signed) => signed,
        Err(error) => {
            return Offered::Unapproved(format!(
                "{}: {}",
                request.file(),
                atomos_error::said(&error)
            ));
        }
    };
    let Some(statement) = signed.covering(&publish.statement) else {
        return refused(&Refusal::Elsewhere);
    };
    if statement.actor != publish.signer {
        return refused(&Refusal::Actor {
            named: statement.actor.clone(),
            signer: publish.signer.to_owned(),
        });
    }
    if let Err(refusal) = statement.covers(acts) {
        return refused(&refusal);
    }
    let running = trusting.running;
    let approvers = match signed.approvers(
        trusting.project,
        &running.administrators,
        running.recovery.as_ref(),
        trusting.today,
    ) {
        Ok(approvers) => approvers,
        Err(refusal) => return refused(&refusal),
    };
    match approvers.consent(wants, publish.signer, running.administrators.len(), granted) {
        Ok(()) => Offered::Approved(approvers),
        Err(refusal) => {
            let mut why = format!("{}: {}", request.file(), atomos_error::said(&refusal));
            for passed_over in &approvers.passed_over {
                let _ = write!(why, "; {passed_over}");
            }
            Offered::Unapproved(why)
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_brake::class::Class;
    use atomos_brake::clock::{Boot, Reading};
    use atomos_brake::ledger::{Acted, Outcome, Record};
    use atomos_cryptography::tls::revocation::Moment;
    use atomos_ledger::anchor::{self, BEGUN};
    use atomos_revocation::standing::{Locked, Table};
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::Keeping;
    use crate::machine::Machine;

    /// Verifies: REQ-UPDATE-282. Technique: decision-table. Oracle:
    /// specification (0379 item 9 as amended on 2026-12-31; brakeadmins'
    /// rule 4: a suspended key signs nothing; D-20261227-1912: no act
    /// needs a second administrator's approval).
    ///
    /// With no table every administrator signs; a table that locks
    /// another's key leaves the signer's publish to be judged; one that
    /// locks the signer's refuses it, naming the act; one that does not
    /// read refuses it, as whether the signer stands is not known.
    #[test]
    fn a_locked_key_signs_nothing_and_a_publish_it_signed_is_refused() {
        let root = tempfile::tempdir().expect("a root");
        let machine = Machine::under(root.path());
        let administrator = |name: &str| Administrator {
            name: name.to_owned(),
            key: PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
            created: "2026-01-01".parse().expect("a day"),
            expires: "2027-12-25".parse().expect("a day"),
        };
        let running = [administrator("ada"), administrator("ben")];
        super::signer_stands(&machine, &running, "ada").expect("no table");
        let digest = atomos_cryptography::digest::standard(
            atomos_cryptography::digest::Standard::OpenSshFingerprint,
            &running[1].key.blob(),
        );
        let locked = Locked {
            digest,
            act: [0xac; 32],
        };
        let table = Table::new(Moment(1), &[], &[locked]).expect("a table");
        let path = root
            .path()
            .join(atomos_revocation::standing::PATH.trim_start_matches('/'));
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(&path, table.write()).expect("written");
        super::signer_stands(&machine, &running, "ada").expect("ada signs");
        assert!(matches!(
            super::signer_stands(&machine, &running, "ben"),
            Err(super::Error::SignerLocked { act, .. }) if act == "ac".repeat(32)
        ));
        std::fs::write(&path, b"atomos-revocation-project\n").expect("broken");
        assert!(matches!(
            super::signer_stands(&machine, &running, "ada"),
            Err(super::Error::Standing(_))
        ));
    }

    /// Requirement: decisions 0078 and 0098 -- the clock counts as set
    /// where the kernel says so by the time service's rule, and as not set
    /// where it says otherwise or would not say. Technique: equivalence
    /// partitioning over the kernel's answers, boundaries of the error.
    /// Oracle: the time service's own rule.
    #[test]
    fn the_clock_is_set_by_the_kernel_s_word_alone() {
        assert!(super::set(Ok(true)));
        assert!(!super::set(Ok(false)));
        assert!(!super::set(Err(atomos_syscall_process::Errno::PERM)));
        // As a machine reads it: whatever the kernel says here, the clocks
        // read.
        let read = super::Clocks::read().expect("the clocks read");
        assert!(read.wall > 0 && read.boottime > 0);
    }

    fn at(since: u64) -> Reading {
        Reading {
            wall: 1_734_300_000_000 + i64::try_from(since).expect("small"),
            synchronised: true,
            boot: Some(Boot { id: [7; 16], since }),
            tpm: Some(since),
        }
    }

    /// The publication of `version`, executed, in `statement`.
    fn published(version: &str, statement: u8) -> Record {
        Record::Act(Acted {
            class: Class::Publications,
            actor: "nick".to_owned(),
            weight: 1,
            objects: vec![version.to_owned()],
            statement: [statement; 32],
            outcome: Outcome::Executed,
        })
    }

    /// Verifies: REQ-UPDATE-101, REQ-UPDATE-107. Technique: state transition
    /// over the counter's readings. Oracle: `atomos_ledger::anchor`'s
    /// protocol.
    ///
    /// Decision 0307 -- a pass's entries are kept as one checkpoint, anchored
    /// one count above the counter in the TPM, at the begin where it holds
    /// none, the last anchor kept where it did not answer; a log behind its
    /// counter only begun anew; nothing kept where nothing was appended.
    #[test]
    fn a_pass_s_entries_are_kept_as_one_checkpoint_anchored_as_the_protocol_says() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = directory.path();
        let kept = |anchor, version: &str, statement| {
            let (mut ledger, unread, held) = crate::ledger::written(esp, at(0)).expect("read");
            assert!(unread.is_none());
            ledger
                .append(at(1), published(version, statement))
                .expect("appended");
            let mut keeping = Keeping { held, anchor };
            keeping.keep(&ledger).expect("kept");
            crate::ledger::read(esp).expect("read").expect("a ledger")
        };
        // No counter in the TPM: the ledger asks for it to be begun.
        let begun = kept(Some(anchor::Reading::Undefined), "20261201t0000z", 1);
        assert_eq!((begun.length(), begun.anchor()), (1, Some(BEGUN)));
        // Begun at 4: one count above.
        let counted = kept(Some(anchor::Reading::Begun(4)), "20261202t0000z", 2);
        assert_eq!((counted.length(), counted.anchor()), (2, Some(5)));
        // The TPM unanswered: the last anchor kept.
        let unanswered = kept(None, "20261203t0000z", 3);
        assert_eq!((unanswered.length(), unanswered.anchor()), (3, Some(5)));
        // The counter counted past the log -- a copy put back: the pass
        // begins it anew, its epoch first, anchored above the counter.
        let behind = kept(Some(anchor::Reading::Counted(9)), "20261204t0000z", 4);
        assert_eq!((behind.length(), behind.anchor()), (4, Some(10)));
        // Nothing appended: nothing kept, the head as it was.
        let (ledger, _, held) = crate::ledger::written(esp, at(0)).expect("read");
        let before =
            std::fs::read(esp.join(crate::ledger::LOG).join("checkpoint")).expect("a head");
        Keeping {
            held,
            anchor: Some(anchor::Reading::Counted(10)),
        }
        .keep(&ledger)
        .expect("kept");
        assert_eq!(
            std::fs::read(esp.join(crate::ledger::LOG).join("checkpoint")).expect("a head"),
            before
        );
    }
}
