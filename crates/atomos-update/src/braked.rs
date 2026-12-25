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
//! | another's key replaced, or its days extended | administrator grants, and a replaced key an administrator removal too | four eyes where several are trusted |
//! | one's own key replaced, or its days extended (Q-389) | administrator grants | counted |
//! | another administrator removed, or their days cut | administrator removals | four eyes where several are trusted |
//! | one's own key removed, or its days cut | administrator removals | a response: at once, never blocked |
//! | the recovery key replaced, added or removed | administrator grants or removals | the recovery key where one administrator is trusted, four eyes where several are |
//! | a limit of the brake raised | weakenings | four eyes where several are trusted; a limit lowered takes effect at once |
//!
//! The consents are the closed list's ([`atomos_brake::critical`]). Each
//! act is weighed by how many objects it touches, and counted from the
//! ledger on the ESP ([`crate::esp::LEDGER`]) -- the signer's and every
//! signer's together -- against the lower of the limits the running image
//! carries and those the publish declares, as of the least of the three
//! clocks ([`atomos_brake::clock`]). Every signer a machine trusts is an
//! owner, who holds `full` (decision 0096), and **no count blocks them**
//! (the owner, 2026-12-24 14:52):
//!
//! - **passed**: the acts are recorded as done, and the version written; at
//!   half a limit or more, said as a warning;
//! - **exceeded**: past a limit, or while an epoch leaves the count
//!   unknown: recorded as exceeded, the version written, said at the
//!   highest priority with what, how many and since when, and open -- in
//!   the ledger, the journal and the metrics -- until a second
//!   administrator acknowledges it with an approval naming the publish,
//!   which this machine asks of every later push;
//! - **blocked**: wanting a consent: recorded as blocked, nothing written,
//!   the machine keeps the version it runs and says how to release it --
//!   and stays so, pass after pass, until an approval names the publish and
//!   every act this machine finds in it;
//! - **approved**: an approval handed over with the version --
//!   `approval.<SHA-256>` of the manifest, asked of the administrator's
//!   `atomos publish` that pushes it (decision 0098) -- that gives each act
//!   the consent it wants
//!   ([`atomos_brake::approval::Approvers::consent`]) lets the publish pass,
//!   recorded as planned -- signed before any block or alert -- or
//!   released.
//!
//! **The ledger is never taken for one with nothing in it.** Before a
//! publish is judged, an epoch is begun ([`atomos_brake::ledger::Cause`])
//! where the TPM's clock went back, where the ledger's anchor in the TPM
//! ([`atomos_image::floor::LEDGER_ANCHOR`]) shows it cut or put back, or
//! where the version that runs came by an update the ledger does not hold
//! -- the ledger taken away or emptied: for a day no count is known, every
//! act counted is taken as past its limit, and it is said at the highest
//! priority.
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
use atomos_brake::critical::Critical;
use atomos_brake::decision::{
    Act, Authority, Consent, Decided, Judgement, Stage, counted, judged, record, wanted,
};
use atomos_brake::ledger::{Acted, Cause, Ledger, Outcome, RECOVERY, Record, signers_said};
use atomos_brake::limits::{Limits, Scope, Window};
use atomos_ledger::anchor::{self, Anchor as _};
use atomos_vault::administrator::{Administrator, Day};

use crate::esp::Esp;
use crate::machine::{self, Machine, Sensing};
use crate::manifest::Declared;
use crate::source::{Request, Source, bounded};

/// A publish, as the brake is asked of it.
#[derive(Debug, Clone, Copy)]
pub struct Publish<'a> {
    /// The SHA-256 of its manifest as it was handed over: what an approval
    /// names.
    pub statement: [u8; 32],
    /// Who signed it.
    pub signer: &'a str,
    /// The version it publishes.
    pub version: &'a str,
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
    /// The clocks, now.
    ///
    /// # Errors
    ///
    /// Where the kernel would not say `CLOCK_BOOTTIME`.
    pub fn read() -> Result<Self, atomos_syscall_process::Errno> {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| {
                i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
            });
        let boottime =
            atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::Boottime)?;
        let boottime = u64::try_from(boottime.tv_sec)
            .unwrap_or(0)
            .saturating_mul(1_000)
            .saturating_add(u64::try_from(boottime.tv_nsec / 1_000_000).unwrap_or(0));
        Ok(Self {
            wall,
            boottime,
            synchronised: set(atomos_syscall::time::clock_adjtime(
                &atomos_syscall::time::Timex::READ,
            )
            .map(|(_, read)| read.synchronised())),
        })
    }
}

/// Whether the kernel's answer, `asked`, says the clock is set (decision
/// 0207): not marked unsynchronised, a second of error at most
/// ([`atomos_syscall::time::synchronised`]). The time service's steerer
/// marks it so, or chrony where the machine serves time, and each only from
/// a source that proved who it is. The time service's interface, which
/// `atomos-time wait` asks in the units before this program, says the clock
/// is synchronised only where the kernel says this too (decision 0207,
/// D-20261224-1329-4). Where the kernel would not
/// say, that is said and the clock taken as not set. A unit of the
/// updater's is granted the reading (`ClockAccess::Read`), and a claim
/// asks it in the writer's sandbox.
#[must_use]
pub fn set(asked: Result<bool, atomos_syscall_process::Errno>) -> bool {
    match asked {
        Ok(synchronised) => synchronised,
        Err(error) => {
            crate::program::say(
                atomos_journal::Priority::Warning,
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

/// The version that runs, where an update wrote it: the ledger holds its
/// publish.
#[derive(Debug, Clone, Copy)]
pub struct Ran<'a> {
    /// The version.
    pub version: &'a str,
    /// Who signed its manifest.
    pub signer: &'a str,
}

/// What the machine trusts now, and what it is.
#[derive(Debug, Clone, Copy)]
pub struct Trusting<'a> {
    /// What the running image carries.
    pub running: &'a Declared,
    /// The project's name.
    pub project: &'a str,
    /// Today, by the clock its keeper set.
    pub today: Day,
    /// The clocks, now.
    pub now: Clocks,
    /// The version that runs, where an update wrote it -- none where an
    /// installation laid it.
    pub ran: Option<Ran<'a>>,
}

/// What the brake decided of a publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// It may be written.
    Passed(Passed),
    /// It may not, until an approval names it.
    Blocked(Blocked),
}

/// What is known of the ledger and the clocks at a pass, said whatever was
/// decided.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept {
    /// Why the ledger was begun anew, where it did not read.
    pub unread: Option<String>,
    /// The epochs this pass began, each a day of every act counted taken as
    /// past its limit.
    pub epochs: Vec<Cause>,
    /// Why the boot's identifier and the TPM's clock are not known, where
    /// they are not.
    pub unsensed: Option<String>,
    /// Why the ledger's anchor in the TPM is not known, where it is not.
    pub unanchored: Option<String>,
    /// The statements executed past a limit that an approval handed over at
    /// this pass acknowledged, each with who signed it.
    pub acknowledged: Vec<Acknowledgement>,
    /// Those an approval handed over did not acknowledge, each with why --
    /// said, so that an acknowledgement the project's record holds and the
    /// machine refused is never silent (the security review, finding 5).
    pub unacknowledged: Vec<([u8; 32], String)>,
}

/// A statement executed past a limit, and who acknowledged it: its SHA-256
/// and the signers' names, [`RECOVERY`] for the recovery key.
pub type Acknowledgement = ([u8; 32], Vec<String>);

/// A publish that may be written.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Passed {
    /// The SHA-256 of its manifest: what acknowledges it, where it passed
    /// past a limit.
    pub statement: [u8; 32],
    /// Its acts, judged -- none where it was decided before.
    pub judgements: Vec<Judgement>,
    /// Who approved it, where an approval let it pass.
    pub approvers: Option<Approvers>,
    /// Why the approval handed over with it does not plan it, where one was
    /// and it passed past a limit all the same.
    pub unapproved: Option<String>,
    /// What is known of the ledger and the clocks.
    pub kept: Kept,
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

/// Why the brake could not judge.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The ledger could not be read or kept.
    #[error("the brake's ledger on the ESP")]
    Ledger(#[from] crate::esp::Error),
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

    /// The act of `class` by `actor`, where it has an object.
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
/// key; and the limits it raises -- each wanting the consent the closed
/// list gives it for as many administrators as `running` trusts
/// ([`Critical::consent`]), one's own key revoked or cut a response. Every
/// act is its signer's, an owner the machine trusts, of full rights
/// (decision 0096).
#[must_use]
pub fn acts(running: &Declared, publish: &Publish<'_>) -> Vec<Act> {
    let signer = publish.signer;
    let trusted = running.administrators.len();
    let changing = Critical::AdministratorChanged.consent(trusted);
    let (mut grants, mut removals) = (Making::new(), Making::new());
    for (name, changed) in changes(&running.administrators, &publish.declared.administrators) {
        let own = name == signer;
        let removing = if own { Consent::Response } else { changing };
        match changed {
            Changed::Added => grants.add(name, Critical::AdministratorAdded.consent(trusted)),
            Changed::Rekeyed | Changed::Extended if own => grants.add(name, Consent::Counted),
            Changed::Rekeyed => {
                grants.add(name, changing);
                removals.add(name, removing);
            }
            Changed::Extended => grants.add(name, changing),
            Changed::Removed | Changed::Cut => removals.add(name, removing),
        }
    }
    let recovery = (&running.recovery, &publish.declared.recovery);
    if recovery.0 != recovery.1 {
        let consent = Critical::RecoveryKeyChanged.consent(trusted);
        if recovery.1.is_some() {
            grants.add(RECOVERY, consent);
        } else {
            removals.add(RECOVERY, consent);
        }
    }
    let mut weakenings = Making::new();
    for (class, scope) in running.limits.raised(&publish.declared.limits) {
        weakenings.add(
            &format!("{}:{}", class.word(), scope.word()),
            Critical::LimitRaised.consent(trusted),
        );
    }
    let mut publications = Making::new();
    publications.add(publish.version, Critical::Publication.consent(trusted));
    [
        (Class::Publications, publications),
        (Class::AdministratorGrants, grants),
        (Class::AdministratorRemovals, removals),
        (Class::Weakenings, weakenings),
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
    let esp = Esp::at(&machine.path(machine::ESP));
    let _alone = esp.locked()?;
    let sensing = machine.reading(trusting.now);
    let anchor = machine.held();
    let now = sensing.now;
    let (mut ledger, unread) = esp.ledger(now)?;
    let keeping = Keeping {
        esp: &esp,
        length: ledger.length(),
        anchor: anchor.as_ref().ok().copied(),
        now,
        ran: trusting.ran,
    };
    let mut kept = Kept {
        unread: unread.map(|error| atomos_error::said(&error)),
        epochs: epochs(&mut ledger, &sensing, keeping.anchor, trusting.ran)?,
        unsensed: sensing.unsensed.clone(),
        unanchored: anchor.as_ref().err().map(|error| atomos_error::said(error)),
        ..Kept::default()
    };
    acknowledged(&mut ledger, source, (trusting, now), &mut kept)?;
    let acts = acts(trusting.running, &publish);
    let decided: Vec<Option<Outcome>> = acts
        .iter()
        .map(|act| ledger.decided(&publish.statement, act.class).cloned())
        .collect();
    if decided
        .iter()
        .all(|outcome| outcome.as_ref().is_some_and(Outcome::done))
    {
        keeping.keep(&mut ledger)?;
        return Ok(Verdict::Passed(Passed {
            statement: publish.statement,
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
    let staged = |stage| judgements.iter().any(|judgement| judgement.stage == stage);
    let blocking = before || staged(Stage::Blocked);
    let statement = (publish.statement, judgements.as_slice());
    // Blocked for a consent, or past a limit by an owner: an approval
    // handed over releases the one, giving its consent, and plans the
    // other, acknowledging it as a second person does -- signed before the
    // alert, it raises none.
    let exceeded = staged(Stage::Exceeded);
    let offer = if blocking || exceeded {
        let granted = ledger.granted(publish.signer, &now);
        let given = |approvers: &Approvers| {
            if blocking {
                let trusted = trusting.running.administrators.len();
                approvers.consent(wants, publish.signer, trusted, &granted)?;
            }
            if exceeded {
                approvers.acknowledge(publish.signer, &granted)?;
            }
            Ok(())
        };
        let asked = (publish.statement, publish.signer, acts.as_slice());
        offered(source, asked, trusting, &given)
    } else {
        Offered::Nothing
    };
    let (approvers, unapproved) = match offer {
        Offered::Approved(approvers) => (Some(approvers), None),
        Offered::Unapproved(why) => (None, Some(why)),
        Offered::Nothing => (None, None),
    };
    if approvers.is_some() || !blocking {
        let decided = match &approvers {
            Some(approvers) if before => Decided::Released(approvers.recorded()),
            Some(approvers) => Decided::Planned(approvers.recorded()),
            // Done; past a limit by an owner, whom no count blocks, written
            // and open until a second administrator acknowledges it.
            None => Decided::Done,
        };
        record(&mut ledger, statement, &decided, now)?;
        keeping.keep(&mut ledger)?;
        return Ok(Verdict::Passed(Passed {
            statement: publish.statement,
            judgements,
            approvers,
            unapproved,
            kept,
        }));
    }
    if !before {
        record(&mut ledger, statement, &Decided::Blocked, now)?;
    }
    keeping.keep(&mut ledger)?;
    Ok(Verdict::Blocked(Blocked {
        statement: publish.statement,
        judgements,
        wants,
        before,
        unapproved,
        kept,
    }))
}

/// The statements of `ledger` executed past a limit and not acknowledged,
/// each acknowledged where `source` hands over an approval naming it and
/// its actor, signed by a second person
/// -- an administrator who is not its actor and whom the actor did not add
/// in the last day, or the recovery key ([`Approvers::acknowledge`]) --
/// held to what the machine trusts: appended as of `now`. An approval
/// `atomos approve` wrote is handed over by the next push, of whatever
/// version; the one that publishes a statement is asked here first, and
/// again below, where it passes. Each acknowledged is said with who signed
/// it, and each approval that does not hold with why, into `kept`; none
/// leaves the alert open, unsaid.
///
/// # Errors
///
/// As [`Ledger::append`]: a signer the ledger cannot name.
fn acknowledged(
    ledger: &mut Ledger,
    source: &dyn Source,
    (trusting, now): (Trusting<'_>, Reading),
    kept: &mut Kept,
) -> Result<(), atomos_brake::ledger::Error> {
    let mut open: Vec<([u8; 32], String)> = Vec::new();
    for acted in ledger.unacknowledged() {
        if !open.iter().any(|(at, _)| *at == acted.statement) {
            open.push((acted.statement, acted.actor.clone()));
        }
    }
    for (statement, actor) in open {
        let granted = ledger.granted(&actor, &now);
        let given = |approvers: &Approvers| approvers.acknowledge(&actor, &granted);
        // Its digest and its actor alone: the digest pins what was executed,
        // and an acknowledgement releases nothing, so acts the project's
        // record holds otherwise than this ledger -- a machine that missed a
        // version -- never leave an alert nobody can close (the security
        // review's second pass, finding 2).
        let asked = (statement, actor.as_str(), &[][..]);
        match offered(source, asked, trusting, &given) {
            Offered::Approved(approvers) => {
                let by = approvers.recorded();
                ledger.append(
                    now,
                    Record::Acknowledged {
                        statement,
                        by: by.clone(),
                    },
                )?;
                kept.acknowledged.push((statement, by));
            }
            Offered::Unapproved(why) => kept.unacknowledged.push((statement, why)),
            Offered::Nothing => {}
        }
    }
    Ok(())
}

/// The epochs `ledger` begins as of `sensing`, each appended and said: the
/// TPM's clock gone back since its last entry; the ledger behind its
/// anchor in the TPM, `anchor`, as [`anchor::behind`] says -- unknown where
/// the TPM did not answer -- and the publish of the version that runs,
/// where an update wrote it, not held -- the ledger taken away or emptied
/// on a machine without a TPM -- which is then carried into it, so that the
/// next pass does not begin another.
///
/// # Errors
///
/// As [`Ledger::append`]: a version that runs or a signer the ledger
/// cannot name.
fn epochs(
    ledger: &mut Ledger,
    sensing: &Sensing,
    anchor: Option<anchor::Reading>,
    ran: Option<Ran<'_>>,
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
    let lost = ran.filter(|ran| !ledger.holds(Class::Publications, ran.version));
    if lost.is_some() {
        begun.push(Cause::Lost);
    }
    for cause in &begun {
        ledger.append(now, Record::Broken(*cause))?;
    }
    if let Some(ran) = lost {
        ledger.append(
            now,
            Record::Carried(Acted {
                class: Class::Publications,
                actor: ran.signer.to_owned(),
                weight: 1,
                objects: vec![ran.version.to_owned()],
                statement: [0; 32],
                outcome: Outcome::Executed,
            }),
        )?;
    }
    Ok(begun)
}

/// Where and how a pass keeps its ledger: on `esp`, where it changed
/// since it had `length` entries, anchored as `anchor` says, compacted as
/// of `now`, the publish of the version that `ran` carried.
struct Keeping<'a> {
    /// The ESP.
    esp: &'a Esp,
    /// How many entries the ledger had when it was read.
    length: u64,
    /// What the TPM holds of the anchor, where it answered.
    anchor: Option<anchor::Reading>,
    /// Now.
    now: Reading,
    /// The version that runs, where an update wrote it.
    ran: Option<Ran<'a>>,
}

impl Keeping<'_> {
    /// `ledger` kept on the ESP where it changed: compacted, and anchored as
    /// [`anchor::recorded`] says -- one count above the counter's count in
    /// the TPM, what the unit raises it to before the next pass, or at
    /// [`anchor::BEGUN`] where the TPM holds none, which the unit begins;
    /// nothing where the TPM did not answer.
    fn keep(&self, ledger: &mut Ledger) -> Result<(), Error> {
        if ledger.length() == self.length {
            return Ok(());
        }
        ledger.compacted(&self.now, |acted| {
            self.ran.is_some_and(|ran| {
                acted.class == Class::Publications
                    && acted.objects.iter().any(|object| object == ran.version)
            })
        })?;
        if let Some(count) = anchor::recorded(self.anchor) {
            ledger.append(self.now, Record::Anchored { count })?;
        }
        self.esp.keep_ledger(ledger)?;
        Ok(())
    }
}

/// What a ledger counts, for a person: its alerts first -- an epoch begun a
/// day ago or less, each publish still blocked, each act past a limit not
/// acknowledged, each count at half its limit or more
/// ([`atomos_brake::decision::alerts`]) -- then each class a machine counts
/// with its limits and the counts in both windows -- the project's and
/// each actor's -- then every plan, release and act past a limit, from
/// `ledger` against `limits` as of `now`. A machine's ledger and the record
/// a project keeps of what it published are said alike, each thing once.
#[must_use]
pub fn overview(ledger: &Ledger, limits: &Limits, now: &Reading) -> String {
    let mut text = String::new();
    for alert in atomos_brake::decision::alerts(ledger, limits, now) {
        let _ = writeln!(text, "ALERT: {alert}");
    }
    let mut decided: Vec<(&[u8; 32], Class)> = Vec::new();
    let mut approved = String::new();
    for entry in ledger.entries().iter().rev() {
        let Some(acted) = entry.acted() else { continue };
        if decided.contains(&(&acted.statement, acted.class)) {
            continue;
        }
        decided.push((&acted.statement, acted.class));
        let what = format!(
            "{} {} by {}, {}{}",
            hex::encode(acted.statement),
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
                let _ = writeln!(approved, "\nPlanned: {what}, by {}", signers_said(by));
            }
            Outcome::Released { by } => {
                let _ = writeln!(approved, "\nReleased: {what}, by {}", signers_said(by));
            }
            Outcome::Exceeded => {
                let acknowledged = ledger.acknowledged(&acted.statement);
                let _ = match acknowledged {
                    Some(by) => writeln!(
                        approved,
                        "\nPast its limit: {what}, acknowledged by {}",
                        signers_said(by)
                    ),
                    None => writeln!(
                        approved,
                        "\nPast its limit: {what}, open until a second administrator \
                         acknowledges it"
                    ),
                };
            }
            Outcome::Blocked(_) | Outcome::Executed | Outcome::Responded => {}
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
    text.push_str(&approved);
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

/// What the source of a version offers to approve the statement
/// `statement`, signed by `actor`, which makes `acts`: an approval naming
/// them, held to what the machine trusts and to what `given` asks of its
/// signers -- a consent, an acknowledgement, or both.
fn offered(
    source: &dyn Source,
    (statement, actor, acts): ([u8; 32], &str, &[Act]),
    trusting: Trusting<'_>,
    given: &dyn Fn(&Approvers) -> Result<(), Refusal>,
) -> Offered {
    let request = Request::Approval { statement };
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
    let Some(named) = signed.covering(&statement) else {
        return refused(&Refusal::Elsewhere);
    };
    if named.actor != actor {
        return refused(&Refusal::Actor {
            named: named.actor.clone(),
            signer: actor.to_owned(),
        });
    }
    if let Err(refusal) = named.covers(acts) {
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
    match given(&approvers) {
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
    use atomos_brake::ledger::{Acted, KEPT, Ledger, Outcome, Record};
    use atomos_ledger::anchor::{self, BEGUN};

    use super::{Keeping, Ran};
    use crate::esp::Esp;

    const DAY: u64 = 86_400_000;

    /// Decisions 0078 and 0098 -- the clock counts as set
    /// where the kernel says so by the time service's rule, and as not set
    /// where it says otherwise or would not say. The cases: the kernel's
    /// answers, and its error; decided by the time service's own rule.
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

    /// Requirement: the owner, 2026-12-24 14:52; REQ-UPDATE-112 -- what a
    /// ledger counts shows each publish an owner made past a limit, open
    /// until acknowledged, and by whom once it is. Technique: equivalence
    /// partitioning, an open and an acknowledged one. Oracle: the rule.
    #[test]
    fn the_overview_says_each_publish_past_a_limit_open_or_acknowledged_by_whom() {
        let mut ledger = Ledger::default();
        for (statement, version) in [(1, "20261201T0000Z"), (2, "20261202T0000Z")] {
            let acted = Acted {
                class: Class::Publications,
                actor: "nick".to_owned(),
                weight: 1,
                objects: vec![version.to_owned()],
                statement: [statement; 32],
                outcome: Outcome::Exceeded,
            };
            ledger.append(at(0), Record::Act(acted)).expect("appended");
        }
        ledger
            .append(
                at(1),
                Record::Acknowledged {
                    statement: [1; 32],
                    by: vec!["anna".to_owned(), atomos_brake::ledger::RECOVERY.to_owned()],
                },
            )
            .expect("appended");
        let text = super::overview(&ledger, &atomos_brake::limits::Limits::default(), &at(2));
        assert!(
            text.contains(&format!(
                "Past its limit: {} publications by nick, 1 (20261201T0000Z), acknowledged by \
                 anna and the recovery key",
                "01".repeat(32)
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "Past its limit: {} publications by nick, 1 (20261202T0000Z), open until a \
                 second administrator acknowledges it",
                "02".repeat(32)
            )),
            "{text}"
        );
        assert!(
            text.starts_with(&format!(
                "ALERT: 1 publications by nick executed past its limit, open until a second \
                 administrator acknowledges it -- `atomos approve {}`",
                "02".repeat(32)
            )),
            "{text}"
        );
    }

    /// Verifies: REQ-UPDATE-103, REQ-UPDATE-101. Technique: boundary, scenario.
    /// Oracle: specification.
    #[test]
    fn a_full_ledger_is_kept_compacted_carrying_the_running_version_s_publish_and_anchored() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let mut ledger = Ledger::default();
        ledger
            .append(at(0), published("20261201T0000Z", 1))
            .expect("appended");
        ledger
            .append(at(1), published("20261202T0000Z", 2))
            .expect("appended");
        for n in 0..u64::try_from(KEPT).expect("small") {
            ledger
                .append(at(2 + n), published("20261203T0000Z", 3))
                .expect("appended");
        }
        let now = at(2 * DAY);
        let read = ledger.length();
        ledger
            .append(now, published("20261204T0000Z", 4))
            .expect("appended");
        let keeping = |anchor| Keeping {
            esp: &esp,
            length: read,
            anchor,
            now,
            ran: Some(Ran {
                version: "20261202T0000Z",
                signer: "nick",
            }),
        };
        // Compacted: the publish of the version that runs carried forward,
        // the one before it gone; and anchored one count above the TPM's.
        let mut kept = ledger.clone();
        keeping(Some(anchor::Reading::Counted(4)))
            .keep(&mut kept)
            .expect("kept");
        let carried: Vec<&Acted> = kept
            .entries()
            .iter()
            .filter_map(|entry| match &entry.record {
                Record::Carried(acted) => Some(acted),
                _ => None,
            })
            .collect();
        assert_eq!(
            carried
                .iter()
                .map(|acted| acted.objects[0].as_str())
                .collect::<Vec<_>>(),
            ["20261202T0000Z"]
        );
        assert!(kept.entries().len() <= KEPT + 2, "{}", kept.entries().len());
        assert_eq!(kept.anchor(), Some(5));
        let read_back = esp.read_ledger().expect("read").expect("a ledger");
        assert_eq!(read_back, kept);
        // No counter in the TPM: the ledger asks for it to be begun; the
        // TPM unanswered: nothing anchored.
        let mut begun = ledger.clone();
        keeping(Some(anchor::Reading::Undefined))
            .keep(&mut begun)
            .expect("kept");
        assert_eq!(begun.anchor(), Some(BEGUN));
        let mut unanchored = ledger.clone();
        keeping(None).keep(&mut unanchored).expect("kept");
        assert_eq!(unanchored.anchor(), None);
        // Nothing new since it was read: left as it is.
        let mut unchanged = ledger.clone();
        Keeping {
            length: ledger.length(),
            ..keeping(Some(anchor::Reading::Counted(4)))
        }
        .keep(&mut unchanged)
        .expect("kept");
        assert_eq!(unchanged, ledger);
    }
}
