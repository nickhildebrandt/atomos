// SPDX-License-Identifier: Apache-2.0

//! `atomos publish` where the project has no Management Plane (decision 0098): a
//! machine's new version built here, or a finished build of it, signed
//! with an administrator's key and pushed to the machine itself, hop by
//! hop along its chain of generations, each hop marked good before the next.
//!
//! The machine is checked twice to be the one meant: its report is read
//! first, and says the project and the machine the version is for --
//! nothing is pushed to a machine that says otherwise -- and its writer
//! refuses a manifest signed for another machine's name. The report is
//! read again after each hop, until the machine runs the version, as its
//! signed image on the root `atomos-init` verified says, and marked good,
//! within [`Patience`]: only then is the next hop pushed. On a server of a
//! site's cluster the machine itself admits its restart, only while the
//! other voters of the cluster's etcd keep the quorum without it (roadmap
//! M5.244): the report says how that stands, and a restart it held is said
//! with its counts and what to do, nothing pushed after it; once it runs
//! the version, marked good, the command waits until the machine is back
//! in its cluster with the quorum whole before it goes on -- to the next
//! hop, or to the next server an administrator publishes to.
//! `--risk-quorum` tells the machine to restart without asking. A machine
//! that wrote the hop and has not restarted into it as the patience ends
//! -- held by a person in front of it or an inhibitor (M9.63) -- ends the
//! run there, said "written, and restarted into", which is no failure:
//! the publication is run again after the restart, as one cut off is. A
//! run that is cut off is run again, and goes on where the machine is: a
//! hop the machine settled on is not pushed again, one it is still trying
//! or has written and not yet restarted into is waited for, and one it
//! wrote in part it cleared, and is pushed whole.
//!
//! Each publication follows the one the machine took last, as its report
//! says it ([`atomos_update::published`], the coordinator's R10-1): one
//! this project's record of what was published does not hold -- another
//! administrator's, taken since the project was read -- is said with who
//! published what and when, and nothing is built or pushed, unless
//! `--following` names it, acknowledging it is replaced (decision 0097,
//! amended 2026-12-31); each manifest signed names the publication it
//! follows -- the one read, or the hop pushed before it -- and the
//! machine's writer refuses it where another was taken meanwhile, so that
//! two publications begun from one read never both win. A machine that
//! holds none is checked by neither side: a gap, open until roadmap
//! M4.322.
//!
//! The versions pushed are kept beside the machine's keys ([`store`]):
//! each generation's barrier for as long as there are machines behind it,
//! and the newest -- and the machine's report as it said it settled, before
//! anything is pushed and after each hop, taken away before each push: what
//! it runs in the field ([`field`]), the version a rehearsal of the next
//! update starts it at.
//!
//! Each hop is a publication the machine counts against its velocity brake
//! (decision 0097): counted here first as the machine will count it, said,
//! and recorded in the project's record ([`crate::brake`]). One that wants
//! more than its count -- four eyes, as every publication does where
//! several administrators are trusted, or the recovery key -- or that
//! `--planned` asks to hold, is held back in the store until `atomos
//! approve` names its acts, and nothing is pushed; run again once the
//! approval is complete, the publication pushes the manifest approved, its
//! statement unchanged, and hands the machine's writer the approval where
//! it asks for it.

pub(crate) mod field;
mod following;
pub(crate) mod kept;
pub(crate) mod link;
mod receiver;
pub(crate) mod stick;
pub(crate) mod store;

use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Error};
use atomos_monotonic::{Clock, Monotonic};
use atomos_output::Output;
use atomos_terminal_text::Foreign;
use atomos_update::manifest::VALID_DAYS;
use atomos_update::push::{OnQuorum, Verdict};
use atomos_update::report::{Admission, Boot, Pending, Rejoin, Report};
use atomos_vault::administrator::rights::Right;
use atomos_vault::administrator::{Administrator, Day, PrivateKey};

use self::following::{following, read_since, took_last, written_under};
use self::link::Link;
use self::store::{Hop, Store};
use crate::{install, reading, vault};

/// The refusal of what names no machine of a project, with or without an
/// image built already: a version is published to one.
const NO_MACHINE_OF_A_PROJECT: &str =
    "a version is published to a machine of a project: name the machine's file";

/// How long a hop is waited for, and how often the machine is asked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Patience {
    /// The longest the machine is given to run a version it was pushed,
    /// marked good: a start, the trial window, and a start
    /// again where it falls back.
    pub(crate) settling: Duration,
    /// How long between two questions.
    pub(crate) every: Duration,
    /// The longest a server of a cluster is given, once it runs a version
    /// marked good, to be back in its cluster with the quorum whole.
    pub(crate) rejoining: Duration,
}

impl Patience {
    /// What a machine is given: an hour -- its trial window is a quarter of
    /// one -- asked every quarter of a minute; and a quarter of an hour to
    /// be back in its cluster: k3s's start, which `boot-complete.target`
    /// does not wait for, and the machine's own look of four minutes once
    /// it started (`atomos_etcd::turn::WITHIN`).
    pub(crate) const MACHINE: Self = Self {
        settling: Duration::from_secs(3600),
        every: Duration::from_secs(15),
        rejoining: Duration::from_mins(15),
    };
}

/// `atomos publish`, as the command line asks it.
///
/// # Errors
///
/// As [`published`].
#[expect(
    clippy::disallowed_methods,
    reason = "atomos publish builds the image it publishes: its reading takes the build's grant (R139-7)"
)]
pub(crate) fn command(
    arguments: &crate::command_line::arguments::PublishArguments,
    yes: bool,
    output: &Output,
) -> Result<(), Error> {
    let following = following(arguments.following.as_deref())?;
    // Whoever builds an image runs the commands its variables name: the
    // grant is taken before the project is read (R139-7). An image given
    // is built already: its project is read with the values its record
    // names, and runs none.
    let places = match arguments.image.as_deref() {
        Some(uki) => {
            install::finished::places_of_the_image(arguments.config.as_deref(), uki, |_| {
                anyhow::anyhow!(NO_MACHINE_OF_A_PROJECT)
            })?
        }
        None => reading::places_with(
            arguments.config.as_deref(),
            crate::build::granted(crate::build::Building::Publish),
        )?,
    };
    let [place] = places.as_slice() else {
        anyhow::bail!(
            "a version is published to one machine, and this names {}: name the machine",
            places.len()
        );
    };
    let reading::Place::Machine { project, name, .. } = place else {
        anyhow::bail!(NO_MACHINE_OF_A_PROJECT);
    };
    // Its settings, held to it as every command that builds holds them,
    // before anybody is asked for a key or anything is written.
    let machine = crate::assignment::alone(place, arguments.settings.as_ref())?;
    let asking = vault::Asking::new(yes, &arguments.unlocking);
    let key = vault::administrator_key(&asking)?;
    let keys = arguments.keys.clone().unwrap_or_else(|| place.keys());
    let administrator = signer(project, &key)?;
    let pin = pinned(project, name, output)?;
    let link = receiver::Receiver {
        at: (&arguments.at, arguments.port),
        machine: name,
        administrator: &administrator,
        key: &key,
        pin: &pin,
    };
    let into = install::written_beside(arguments.cache.as_ref())?.join(name);
    let building = crate::program::Where {
        output: Some(&into),
        programs: crate::shipped::Directory::of(&arguments.programs),
        cache: arguments.cache.as_ref(),
        keys: arguments.keys.as_ref(),
        ..crate::program::Where::default()
    };
    let asked = Asked {
        place,
        image: arguments.image.as_deref().map_or(
            Image::Built {
                machine,
                building: &building,
                asking: &asking,
            },
            Image::Finished,
        ),
        keys: &keys,
        key: &key,
        patience: Patience::MACHINE,
        clock: &Monotonic,
        planned: arguments.planned,
        on_quorum: on_quorum(arguments.risk_quorum),
        following,
    };
    published(&asked, &link, output).map(|_| ())
}

/// The administrator's word on the cluster's quorum that `--risk-quorum`
/// says, `risked`.
const fn on_quorum(risked: bool) -> OnQuorum {
    if risked {
        OnQuorum::Risked
    } else {
        OnQuorum::Kept
    }
}

/// The version a publication pushes.
pub(crate) enum Image<'a> {
    /// A finished build, at its UKI.
    Finished(&'a Path),
    /// Built here first, as `atomos install` builds one, by the command's
    /// one asker.
    Built {
        /// The machine, with the settings file given for it.
        machine: crate::assignment::Assigned<'a>,
        /// Where and from what.
        building: &'a crate::program::Where<'a>,
        /// The command's asker: the key's passphrase asked once.
        asking: &'a vault::Asking,
    },
}

/// What a publication is asked.
pub(crate) struct Asked<'a> {
    /// The machine.
    pub(crate) place: &'a reading::Place,
    /// The version pushed.
    pub(crate) image: Image<'a>,
    /// The machine's keys: the versions kept.
    pub(crate) keys: &'a Path,
    /// The administrator's key, which signs.
    pub(crate) key: &'a PrivateKey,
    /// How long each hop is waited for.
    pub(crate) patience: Patience,
    /// The clock each hop's patience is counted on: in `atomos publish`,
    /// the machine's own, [`Monotonic`].
    pub(crate) clock: &'a dyn Clock,
    /// Whether each hop's manifest is held back until `atomos approve`
    /// approves it (decision 0097).
    pub(crate) planned: bool,
    /// The administrator's word on the cluster's quorum, which a server of
    /// a cluster asks once it wrote a version (roadmap M5.244).
    pub(crate) on_quorum: OnQuorum,
    /// The publication the machine took last that the project's record
    /// does not hold, acknowledged as replaced (`--following`).
    pub(crate) following: Option<[u8; 32]>,
}

/// That the machine `config` describes, `name`, is one a version is pushed
/// to (decision 0098): a single machine, a network reaches its receiver,
/// and its receiver runs, given the key its project made by its vault,
/// which opens at boot however it opens (decision 0258).
///
/// # Errors
///
/// Any does not hold, saying how the machine is updated instead.
fn pushable(config: &atomos_config::schema::Config, name: &str) -> Result<(), Error> {
    anyhow::ensure!(
        config.device_of().is_none(),
        "{name} is a class, whose machines would answer with one key between them: it runs no \
         receiver, and nothing is pushed to it -- its machines take their versions by their \
         installation medium"
    );
    anyhow::ensure!(
        config.pushed().is_some(),
        "{name} takes its versions by an installation medium alone -- no network reaches its \
         receiver (updates.reachable_from) -- and nothing is pushed to it"
    );
    anyhow::ensure!(
        config.receives_pushes(),
        "{name} has no vault to give its receiver the key its project made for it, so it runs \
         no receiver, and nothing is pushed to it: update it by its installation medium"
    );
    Ok(())
}

/// The key the machine `name` of the project at `project` is taken by, and
/// by no other (decision 0098): the public half of the key its project made
/// for its receiver, beside the project's keys -- for a machine a version
/// is pushed to ([`pushable`]). Each refusal of another machine's file of
/// the project that told it nothing is said on `output` as it is read.
///
/// # Errors
///
/// The machine is none a version is pushed to, or the file is not there or
/// holds no P-384 public key.
fn pinned(
    project: &reading::Resolution,
    name: &str,
    output: &Output,
) -> Result<atomos_cryptography::tls::Pin, Error> {
    use atomos_config::schema::vault::receiver_public_file;
    pushable(&project.alone(name, output)?.machine.config, name)?;
    let file = crate::material::beside(project.file()).join(receiver_public_file(name));
    let read = std::fs::read_to_string(&file).with_context(|| {
        format!(
            "reading {}, the public half of the key {} made for {name}'s receiver, which it is \
             taken by alone: `atomos build` of {name} makes it",
            file.display(),
            project.display()
        )
    })?;
    atomos_cryptography::tls::Pin::read(&read).with_context(|| {
        format!(
            "{} is not the one public key the build writes: `atomos key rotate receiver --of \
             {name}` makes the key anew",
            file.display()
        )
    })
}

/// The name of the owner whose key `key` is, of `project`: admitted with
/// `full` (decision 0096), on a day it signs on.
///
/// # Errors
///
/// A project that does not read, or a key [`crate::admin::authorised`]
/// refuses.
fn signer(project: &reading::Resolution, key: &PrivateKey) -> Result<String, Error> {
    let public = key
        .public()
        .context("the public half of the administrator's key")?;
    let admitted = project.project().admitted(project.display());
    let administrator =
        crate::admin::authorised(&public, &admitted, (Right::Full, Day::today()), || {
            format!(
                "a machine takes a version only as one of the owners of {} signed it: \
                 publishing a version is `full`'s (decision 0096), which `atomos admin add \
                 --right full` grants",
                project.display()
            )
        })?;
    Ok(administrator.name.clone())
}

/// `atomos publish`: the machine `asked.place` names reached over `link`,
/// held to its report, and pushed the version of `asked.image` along its
/// chain, each hop waited for. Answers the version it runs.
///
/// # Errors
///
/// A machine that says it is another, a build its record does not hold, a
/// key the project does not admit, a store another command holds past
/// [`store::LOCK_WAIT`], a hop the machine refuses or does not settle on in
/// time, or a version that cannot be kept. What the prune after the last
/// hop cannot take away is a warning ([`store::unpruned`]), never an error.
pub(crate) fn published(
    asked: &Asked<'_>,
    link: &dyn Link,
    output: &Output,
) -> Result<String, Error> {
    let reading::Place::Machine { project, name, .. } = asked.place else {
        anyhow::bail!(NO_MACHINE_OF_A_PROJECT);
    };
    let project_name = project.project().name.value.clone();
    let administrator = signer(project, asked.key)?;
    pushable(&project.alone(name, output)?.machine.config, name)?;
    // The admission register before every push (decision 0379 item 15):
    // nothing to a machine it holds as locked, to be wiped or revoked.
    crate::register::pushable(project.file(), name, output)?;
    let waiting = Waiting {
        link,
        patience: asked.patience,
        clock: asked.clock,
        output,
    };
    // Held to the project's db certificate, which its machines enrol and
    // which is to be there: a UKI their firmware would not start is never
    // signed for them.
    let certificate = install::finished::db_certificate(asked.place);
    anyhow::ensure!(
        certificate.is_file(),
        "{} is not there, and a version is held to the db certificate its machine enrols: a \
         UKI its firmware does not start is never signed for it -- the project's db key is in \
         its keys, above its machines' own, where `atomos init` made it, and `atomos key \
         create secure-boot-db` makes it for a project that has none",
        certificate.display()
    );
    // One publication to the machine at a time, from what it runs to the
    // prune: its store locked for all of it.
    let store = Store::at(asked.keys.join(store::DIRECTORY), store::LOCK_WAIT)?;
    // The machine first: the one meant, settled on what it runs, and back
    // in its cluster, where it is a server of one -- a run cut off while
    // it started is run again.
    let mut report = settled_first(&waiting, &store, (&project_name, name), asked.on_quorum)?;
    // The publication it took last read here before anything is built:
    // what the first hop follows.
    read_since(
        project.file(),
        name,
        (report.published.as_ref(), asked.following.as_ref()),
        output,
    )?;
    let uki = match &asked.image {
        Image::Finished(uki) => uki.to_path_buf(),
        Image::Built {
            machine,
            building,
            asking,
        } => install::image(
            *machine,
            building,
            (asking, crate::build::Building::Publish),
            output,
        )?,
    };
    let uki = install::finished::verified(asked.place, &uki, output)?;
    let target = store.keep(&uki)?;
    // A run cut off after its last hop, run again: done once that settled
    // -- where the machine runs the system kept under the version, and
    // not another image of the same inputs' moment.
    if report.version == target.version {
        store.runs_kept(name, &target.version, &report.root_hash)?;
        output.note(&format!(
            "{name} runs {} already, marked good: nothing is pushed",
            target.version
        ));
        return Ok(target.version);
    }
    let (kept, passed) = store.kept()?;
    for unread in &passed {
        let warning = store::passed_over(unread.as_ref());
        output.finding(warning.entry, &warning.text);
    }
    let hops = store::chain(&kept, &report.version, &target.version)?;
    // Each hop newer than what runs, and each the next once the one
    // before settled (`store::chain`).
    let signers = crate::admin::signers(project.display(), project.project());
    let publishing = Publishing {
        project: project.file(),
        whose: (&project_name, name),
        signers: &signers,
        administrator: &administrator,
        key: asked.key,
        planned: asked.planned,
        on_quorum: asked.on_quorum,
        carrier: Carrier::Push,
    };
    let mut follows = report.published.as_ref().map(|last| last.statement);
    for hop in &hops {
        let statement = pushed_once(&store, &publishing, (hop, follows), (&report, link), output)?;
        let settled = waiting.settled(&hop.version)?;
        held_to(&settled.report, (&project_name, name))?;
        store.reported(&settled.report)?;
        // The next hop follows what the machine says it took, which is
        // this one's: not one that came between.
        follows = Some(took_last(&settled.report, name, (hop, statement, follows))?);
        if let Some(pending) = settled.written {
            output.note(&written(name, &pending));
            return Ok(hop.version.clone());
        }
        report = settled.report;
        // Risked, the quorum is not waited for either.
        if asked.on_quorum == OnQuorum::Kept {
            report = waiting.rejoined(report, true)?;
        }
    }
    output.note(&format!("{name} runs {}, marked good", target.version));
    pruned(&store, name, &target.version, output);
    Ok(target.version)
}

/// `store` of the machine `name` pruned behind `version` ([`Store::pruned`]):
/// what it cannot take away is a warning, never an error.
fn pruned(store: &Store, name: &str, version: &str, output: &Output) {
    for unpruned in store.pruned(version) {
        let warning = store::unpruned(name, version, unpruned.as_ref());
        output.finding(warning.entry, &warning.text);
    }
}

/// The machine's report before anything is pushed: of the machine
/// `machine` of `project` -- the one meant -- settled on what it runs, and,
/// where its quorum is `Kept`, back in its cluster, where it is a server of
/// one -- a run cut off while it started is run again -- and kept in
/// `store` as what it runs in the field ([`field`]).
///
/// # Errors
///
/// It says it is another machine, does not settle or rejoin in time, or
/// its report cannot be kept.
fn settled_first(
    waiting: &Waiting<'_>,
    store: &Store,
    (project, machine): (&str, &str),
    on_quorum: OnQuorum,
) -> Result<Report, Error> {
    let mut report = link::reported(waiting.link)?;
    held_to(&report, (project, machine))?;
    // What holds the machine back from its updates, as its report says it:
    // where nothing ships its journal, this is where it is read.
    for said in held_back_said(machine, &report) {
        waiting.output.alert(&said);
    }
    let running = report.version.clone();
    if !report.settled_on(&running) {
        waiting.output.note(&format!(
            "{machine} runs {running}, not yet marked good: waited for"
        ));
        report = waiting.settled(&running)?.report;
    }
    if on_quorum == OnQuorum::Kept {
        report = waiting.rejoined(report, false)?;
    }
    store.reported(&report)?;
    Ok(report)
}

/// `hop` pushed ([`pushed`]) -- or, written by a run before and not yet
/// restarted into as `report` says, waited for and never pushed again
/// (M9.63) -- and the statement the next hop follows: of the manifest
/// pushed, or of the publication the machine took as it wrote the hop
/// before ([`written_under`]).
///
/// # Errors
///
/// What [`pushed`] or [`written_under`] refuses.
fn pushed_once(
    store: &Store,
    publishing: &Publishing<'_>,
    (hop, follows): (&Hop, Option<[u8; 32]>),
    (report, link): (&Report, &dyn Link),
    output: &Output,
) -> Result<[u8; 32], Error> {
    let machine = publishing.whose.1;
    if report
        .pending
        .as_ref()
        .is_some_and(|pending| pending.version == hop.version)
    {
        output.note(&written_before(machine, &hop.version));
        return written_under(report, machine, &hop.version);
    }
    pushed(store, publishing, (hop, follows), link, output)
}

/// That `report` is of the machine `machine` of `project`: nothing is
/// pushed to a machine that says it is another.
fn held_to(report: &Report, (project, machine): (&str, &str)) -> Result<(), Error> {
    anyhow::ensure!(
        report.project == project && report.machine == machine,
        "the machine reached says it is {} of {}, and this publishes {machine} of {project}: \
         nothing is pushed -- name the machine's address with --at",
        report.machine,
        report.project
    );
    Ok(())
}

/// How a signed version reaches its machine: the two ways (decision 0098).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Carrier {
    /// Pushed by `atomos publish`.
    Push,
    /// Laid on the machine's installer stick by `atomos installer write`
    /// (Q-471).
    Stick,
}

impl Carrier {
    /// What carries a version approved, once the approval is complete.
    const fn once_approved(self) -> &'static str {
        match self {
            Self::Push => "`atomos publish` pushes it",
            Self::Stick => "`atomos installer write` lays it on the stick",
        }
    }

    /// The days a manifest signed before must have left to be carried
    /// again: a push is taken at once, a stick may lie in a drawer
    /// ([`stick::DAYS_LEFT`]).
    const fn days_left(self) -> i64 {
        match self {
            Self::Push => 0,
            Self::Stick => stick::DAYS_LEFT,
        }
    }

    /// What is not done before.
    const fn nothing(self) -> &'static str {
        match self {
            Self::Push => "nothing is pushed before",
            Self::Stick => "nothing is written before",
        }
    }
}

/// Who publishes what to whom, and how.
struct Publishing<'a> {
    /// The project's file.
    project: &'a Path,
    /// The project and the machine, by name.
    whose: (&'a str, &'a str),
    /// The owners by every key the project's file names for them
    /// ([`crate::admin::signers`]): what the publications the store keeps
    /// are held to before a line of them is read (REQ-SIGN-219).
    signers: &'a [Administrator],
    /// The administrator who signs, by name.
    administrator: &'a str,
    /// Their key.
    key: &'a PrivateKey,
    /// Whether each hop is held back until approved.
    planned: bool,
    /// The word on the cluster's quorum each hop's writer is handed.
    on_quorum: OnQuorum,
    /// How the version reaches the machine.
    carrier: Carrier,
}

/// Whether each version published here is marked security-critical, its
/// deadline derived from it (M9.63, D-20261229-2152-4): ordinary, so that
/// no version's restart is enforced. Nobody marks a version by hand: the
/// class is computed from facts the version's signature covers -- which
/// known flaws it closes, in what, and whether they are exploited -- and
/// until that producer lands (05-updateclass) nothing computes it, and no
/// update is enforced.
const CLASS: atomos_update::deadline::Class = atomos_update::deadline::Class::Ordinary;

/// `hop` of the machine signed following `follows` -- or the manifest
/// signed for it before, approved since -- and pushed over `link`, the
/// approval held for it handed over where the writer asks: the statement
/// of its manifest, which the next hop follows, once its writer wrote it.
///
/// # Errors
///
/// A hop held back until approved, a manifest that cannot be signed or
/// kept, or a hop the machine refused or could not write.
fn pushed(
    store: &Store,
    publishing: &Publishing<'_>,
    (hop, follows): (&Hop, Option<[u8; 32]>),
    link: &dyn Link,
    output: &Output,
) -> Result<[u8; 32], Error> {
    let machine = publishing.whose.1;
    let (signed, _) = signed_for(store, publishing, (hop, follows), output)?;
    let statement = atomos_cryptography::digest::content(&signed);
    // What the machine runs is not known again until it settled on the
    // hop: a run cut off, or a hop that falls back, leaves no report older
    // than the push.
    store.unreported()?;
    let files = link::Kept {
        store,
        version: &hop.version,
        signed,
        on_quorum: publishing.on_quorum,
        machine,
        output,
    };
    output.note(&format!("Push {} to {machine}", hop.version));
    if let Some(warning) = version_past_release_days(machine, &hop.version, Day::today()) {
        output.finding(warning.entry, &warning.text);
    }
    let (warning, ended) = concluded(machine, &hop.version, link.push(&files)?);
    if let Some(warning) = warning {
        output.finding(warning.entry, &warning.text);
    }
    ended.map(|()| statement)
}

/// The warning of `version`, pushed to `machine`, whose inputs' newest
/// moment -- the version itself -- is past the days a release is signed for
/// on `today`: the machine says from its first start of it that it runs an
/// expired release ([`atomos_update::held_back::past_release_days`]).
fn version_past_release_days(
    machine: &str,
    version: &str,
    today: Day,
) -> Option<atomos_config::warnings::Warning> {
    let moment = atomos_update::floor::day_of(version)?;
    let last = atomos_update::held_back::past_release_days(moment, today)?;
    Some(atomos_config::warnings::Warning::new(
        &atomos_config::warnings::INPUTS_PAST_RELEASE_DAYS,
        format!(
            "{version}, pushed to {machine}, is built from inputs of {moment}, and taken until \
             {last}, before today, {today}: the machine says from its first start of it that it \
             runs an expired release -- lock newer inputs (`atomos lock update`) and publish the \
             version built from them"
        ),
    ))
}

/// What `machine`'s `report` says holds it back from its updates, a
/// sentence each (`atomos_update::held_back`).
fn held_back_said(machine: &str, report: &atomos_update::report::Report) -> Vec<String> {
    report
        .held
        .iter()
        .map(|held| {
            format!(
                "{machine} is held back from its updates: {}",
                Foreign::new(held.as_bytes()).quoted()
            )
        })
        .collect()
}

/// What `machine`'s `verdict` on the push of `pushed` comes to: the
/// warning of the version that runs below its floor where the machine says
/// it -- whatever the verdict, as the machine says it beside every one --
/// and how the push ended.
fn concluded(
    machine: &str,
    pushed: &str,
    verdict: Verdict,
) -> (Option<atomos_config::warnings::Warning>, Result<(), Error>) {
    let warning = verdict.held().map(|held| {
        atomos_config::warnings::Warning::new(
            &atomos_config::warnings::RUNNING_BELOW_FLOOR,
            format!(
                "{machine}, pushed {pushed}, says: {}",
                Foreign::new(held.as_bytes()).quoted()
            ),
        )
    });
    let ended = match verdict {
        Verdict::Written { version, .. } if version == pushed => Ok(()),
        Verdict::Written { version, .. } => Err(anyhow::anyhow!(
            "{machine} says it wrote {version}, and {pushed} was pushed"
        )),
        // The writer's words, as every text of another is shown (§6b).
        Verdict::Refused { said, .. } => Err(anyhow::anyhow!(
            "{machine} refused {pushed}: {}",
            Foreign::new(said.as_bytes()).quoted()
        )),
        Verdict::Failed { said, .. } => Err(anyhow::anyhow!(
            "{machine} could not write {pushed}: {}",
            Foreign::new(said.as_bytes()).quoted()
        )),
    };
    (warning, ended)
}

/// The manifest `hop` is pushed under, following `follows`: the one signed
/// for it before and in place as the store's [`store::MANIFEST`] --
/// approved since, or pushed and cut off -- where it is still taken today
/// and follows `follows` or is that publication itself, taken before a cut
/// ([`atomos_update::published::followed`]), so that its statement, and
/// any approval naming it, stays; otherwise one signed now, counted as
/// the machine will count it against the one published before, said and
/// recorded ([`crate::brake::counted`]), and put in place -- or held back
/// as [`store::PLANNED`] until approved, and nothing pushed. Answers its
/// bytes, and the last day a machine takes it on.
///
/// # Errors
///
/// A hop held back, now or before; a manifest that cannot be signed, read
/// or kept; or a project's record of the brake that does not read.
fn signed_for(
    store: &Store,
    publishing: &Publishing<'_>,
    (hop, follows): (&Hop, Option<[u8; 32]>),
    output: &Output,
) -> Result<(Vec<u8>, Day), Error> {
    let (project_name, machine) = publishing.whose;
    let directory = store.root();
    let today = Day::today();
    // What the store keeps is held to the owners first; one no owner signed
    // -- signed by an owner removed since -- is said, and neither pushed
    // again nor counted against.
    let read_kept = |file: &str| match kept::manifest_in(directory, file, publishing.signers) {
        Err(error) if kept::unvouched(&error) => {
            output.alert(&format!(
                "{}: it is neither pushed again nor counted against",
                atomos_error::said(error.as_ref())
            ));
            Ok(None)
        }
        kept => kept,
    };
    // Signed for this hop before, not past its day -- for a stick, with
    // the days left a stick is carried for -- and following what the
    // machine took last, or taken by it before a cut: pushed or carried
    // as it is. A stick, written where no machine is asked what it took,
    // carries the one kept whatever it follows.
    let carried_until = today.days_later(publishing.carrier.days_left());
    let this_hop = |publication: &kept::Publication| {
        let manifest = &publication.manifest;
        let statement = atomos_cryptography::digest::content(&publication.bytes);
        (manifest.project.as_str(), manifest.machine.as_str()) == (project_name, machine)
            && manifest.version == hop.version
            && manifest.requires == hop.requires
            && (publishing.carrier == Carrier::Stick
                || manifest.follows == follows
                || Some(statement) == follows)
            && manifest.expires >= carried_until
    };
    let before = read_kept(store::MANIFEST)?;
    if let Some(published) = before.as_ref().filter(|before| this_hop(before)) {
        return Ok((published.bytes.clone(), published.manifest.expires));
    }
    let waiting = || {
        format!(
            "{} of {machine} is held back until an approval names its acts: `atomos approve \
             --machine {machine}` shows them and signs, and {} once the approval is complete -- \
             {}",
            hop.version,
            publishing.carrier.once_approved(),
            publishing.carrier.nothing()
        )
    };
    anyhow::ensure!(
        !read_kept(store::PLANNED)?.is_some_and(|planned| this_hop(&planned)),
        "{}",
        waiting()
    );
    let deadline = atomos_update::deadline::of(jiff::Timestamp::now(), CLASS);
    let manifest = store.described(
        publishing.whose,
        (hop, follows),
        (today.days_later(VALID_DAYS), deadline),
    )?;
    let signed = manifest
        .signed(publishing.key)
        .context("signing the version's manifest")?;
    // Recorded before it is pushed: a publication that fails after is
    // counted once too often, never once too few.
    let counted = crate::brake::counted(
        (publishing.project, machine),
        (
            before.as_ref().map(|before| &before.manifest.declared),
            &manifest,
            signed.as_bytes(),
        ),
        (publishing.administrator, publishing.planned),
    )?;
    for said in &counted.said {
        said.onto(output);
    }
    store::put(directory, &signed, counted.held_back)?;
    anyhow::ensure!(!counted.held_back, "{}", waiting());
    Ok((signed.into_bytes(), manifest.expires))
}

/// How a machine is waited for.
struct Waiting<'a> {
    /// Where it is asked.
    link: &'a dyn Link,
    /// How long, and how often.
    patience: Patience,
    /// What the patience is counted on, and what pauses.
    clock: &'a dyn Clock,
    /// Where what happens is said.
    output: &'a Output,
}

/// Where a hop is once it is waited for.
struct Settled {
    /// The machine's last report.
    report: Report,
    /// The hop written and restarted into later than the patience reaches:
    /// none where the machine runs it.
    written: Option<Pending>,
}

/// What a run says of a hop to `version` that a run before wrote to the
/// machine `name`, and which it has not yet restarted into: waited for,
/// never pushed again.
fn written_before(name: &str, version: &str) -> String {
    format!("{name} has {version} written already, and restarts into it: not pushed again")
}

/// Why a publication stops at a hop the machine `name` wrote whose
/// restart nothing waits for: its unit that waits for the moment does not
/// run -- refused its start, killed, failed and not yet started again --
/// said by name with its last `words` on the machine (the coordinator's
/// choice A of 2027-01-01). Never a hop waiting for its person: nothing
/// would start the machine again into it.
fn unwaited(name: &str, version: &str, words: &str) -> String {
    format!(
        "{name}: {version} is written, and nothing waits for its restart: \
         {} does not run -- its last words on the machine:\n{}",
        atomos_config::schema::update::RESTARTER,
        Foreign::new(words.as_bytes()).escaped()
    )
}

/// What a publication says of a hop the machine wrote and restarts into
/// later: by when, where it has a deadline, and that it goes on once run
/// again after.
fn written(name: &str, pending: &Pending) -> String {
    let when = pending.deadline.map_or_else(
        || "as its person or an inhibitor allows".to_owned(),
        |deadline| format!("by its deadline {} at the latest", deadline.at),
    );
    format!(
        "{name}: {} written, and restarted into {when} -- run atomos publish again after it to \
         go on",
        pending.version
    )
}

impl Waiting<'_> {
    /// The machine's report once it runs `version`, marked good, asked
    /// within its patience -- or, at its end, once it says it wrote it and
    /// restarts into it later: as a person in front of it or an inhibitor
    /// allows (M9.63), where the unit that waits for that moment runs; one
    /// that says nothing waits for it fails the publication, by name
    /// ([`unwaited`]). A machine that cannot be reached meanwhile is
    /// starting again, and answers with the same receiver's key once it is
    /// back; one that runs another version, marked good, after it was away,
    /// fell back.
    ///
    /// # Errors
    ///
    /// It fell back, did not settle in time, or wrote the version and
    /// nothing waits for its restart.
    fn settled(&self, version: &str) -> Result<Settled, Error> {
        let deadline = self.clock.now() + self.patience.settling;
        let mut away = false;
        loop {
            let (last, written) = match link::reported(self.link) {
                Ok(report) if report.settled_on(version) => {
                    return Ok(Settled {
                        report,
                        written: None,
                    });
                }
                Ok(report) => {
                    // A restart held, or one still being admitted, is never
                    // a fall back: the machine did not start again yet,
                    // however often it was not reached meanwhile.
                    if let Admission::Held(why) = &report.admission {
                        anyhow::bail!(
                            "{} did not start again into {version}: {why} -- {}",
                            report.machine,
                            atomos_update::quorum::WHAT_TO_DO
                        );
                    }
                    let admitting = matches!(report.admission, Admission::Admitting(_));
                    if report.version == version {
                        away = true;
                    } else if away && report.boot == Boot::Good && !admitting {
                        anyhow::bail!(
                            "{} fell back to {}: {version} did not complete a start -- its \
                             journal says why",
                            report.machine,
                            report.version
                        );
                    }
                    let admitting = match &report.admission {
                        Admission::Admitting(why) => format!("; it admits its restart: {why}"),
                        _ => String::new(),
                    };
                    // A wait not marked yet right after the writer wrote:
                    // its unit is started by the writer's success, and is
                    // waited for until the patience's end.
                    let unwaited_yet = report
                        .pending
                        .as_ref()
                        .filter(|pending| {
                            pending.version == version && pending.unwaited().is_some()
                        })
                        .map_or_else(String::new, |_| {
                            format!("; {version} written, and nothing waits for its restart yet")
                        });
                    let last = format!(
                        "it runs {}, {}{admitting}{unwaited_yet}",
                        report.version,
                        match report.boot {
                            Boot::Good => "marked good",
                            Boot::OnTrial => "on trial",
                        }
                    );
                    let written = report
                        .pending
                        .clone()
                        .filter(|pending| pending.version == version)
                        .map(|pending| (report, pending));
                    (last, written)
                }
                Err(error) => {
                    away = true;
                    (
                        format!("it was not reached: {}", atomos_error::said(error.as_ref())),
                        None,
                    )
                }
            };
            let out_of_patience = self.clock.now() + self.patience.every > deadline;
            // At the patience's end, a restart a person or an inhibitor
            // holds.
            if let Some((report, pending)) = written.filter(|_| out_of_patience) {
                if let Some(words) = pending.unwaited() {
                    anyhow::bail!(unwaited(&report.machine, version, words));
                }
                return Ok(Settled {
                    report,
                    written: Some(pending),
                });
            }
            anyhow::ensure!(
                !out_of_patience,
                "the machine did not run {version}, marked good, within {} minutes; \
                 last, {last}",
                self.patience.settling.as_secs() / 60
            );
            self.output.note(&format!("Waiting for {version}: {last}"));
            self.clock.pause(self.patience.every);
        }
    }

    /// `report`, once the machine that said it -- a server of a cluster,
    /// running the version marked good -- is back in its cluster with the
    /// quorum whole, asked within its patience: the moment the next hop, or
    /// the next server, may restart (roadmap M5.244). A machine of no
    /// cluster says none, and is not waited for. Before anything is pushed,
    /// `restarted` false, a look still running is waited for -- a run cut
    /// off while the machine started -- and any other word is said alone:
    /// the machine's own admission decides its restart, and a look that
    /// ended short stays so until the machine starts again.
    ///
    /// # Errors
    ///
    /// Once it `restarted`: it says the quorum was not whole within its own
    /// bound, or it did not say it whole within the patience -- how many
    /// of how many voters answered, as it said it last.
    fn rejoined(&self, mut report: Report, restarted: bool) -> Result<Report, Error> {
        let deadline = self.clock.now() + self.patience.rejoining;
        loop {
            let last = match &report.rejoin {
                Rejoin::Unasked if restarted => "k3s starts".to_owned(),
                Rejoin::None | Rejoin::Whole | Rejoin::Unasked => return Ok(report),
                Rejoin::Short(why) if restarted => anyhow::bail!(
                    "{} runs {}, and its cluster's quorum is not whole: {why} -- no other server \
                     of its cluster is to be published to until it is",
                    report.machine,
                    report.version
                ),
                Rejoin::Short(why) => {
                    self.output.note(&format!(
                        "{} found its cluster's quorum short when it started: {why} -- its \
                         restart waits for the quorum itself",
                        report.machine
                    ));
                    return Ok(report);
                }
                Rejoin::Rejoining(why) => why.clone(),
            };
            if self.clock.now() + self.patience.every > deadline {
                anyhow::ensure!(
                    !restarted,
                    "{} runs {}, and was not back in its cluster with the quorum whole within {} \
                     minutes; last, {last} -- no other server of its cluster is to be published \
                     to until it is",
                    report.machine,
                    report.version,
                    self.patience.rejoining.as_secs() / 60
                );
                self.output.note(&format!(
                    "{} is still looking at its cluster: {last} -- its restart waits for the \
                     quorum itself",
                    report.machine
                ));
                return Ok(report);
            }
            self.output.note(&format!(
                "Waiting for {} to be back in its cluster: {last}",
                report.machine
            ));
            self.clock.pause(self.patience.every);
            report = match link::reported(self.link) {
                Ok(again) => again,
                // Not reached for a moment: asked again, as it stood.
                Err(_) => report,
            };
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
