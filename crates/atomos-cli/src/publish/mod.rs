// SPDX-License-Identifier: Apache-2.0

//! `atomos publish` without a Management Server (decision 0098): a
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
//! `--risk-quorum` tells the machine to restart without asking. A
//! run that is cut off
//! is run again, and goes on where the machine is: a hop the machine
//! settled on is not pushed again, one it is still trying is waited for,
//! and one it wrote in part it cleared, and is pushed whole.
//!
//! The versions pushed are kept beside the machine's keys ([`store`]):
//! each generation's barrier for as long as there are machines behind it,
//! and the newest.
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

pub(crate) mod kept;
pub(crate) mod link;
mod receiver;
pub(crate) mod store;

use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Error};
use atomos_monotonic::{Clock, Monotonic};
use atomos_output::Output;
use atomos_update::manifest::VALID_DAYS;
use atomos_update::push::{OnQuorum, Verdict};
use atomos_update::report::{Admission, Boot, Rejoin, Report};
use atomos_vault::administrator::rights::Right;
use atomos_vault::administrator::{Administrator, Day, PrivateKey};

use self::link::Link;
use self::store::{Hop, Store};
use crate::{install, reading, vault};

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
pub(crate) fn command(
    arguments: &crate::command_line::arguments::PublishArguments,
    yes: bool,
    output: &Output,
) -> Result<(), Error> {
    let places = reading::places(arguments.config.as_deref())?;
    let [place] = places.as_slice() else {
        anyhow::bail!(
            "a version is published to one machine, and this names {}: name the machine",
            places.len()
        );
    };
    let reading::Place::Machine { project, name, .. } = place else {
        anyhow::bail!("a version is published to a machine of a project: name the machine's file");
    };
    // Its settings, held to it as every command that builds holds them,
    // before anybody is asked for a key or anything is written.
    let machine = crate::assignment::alone(place, arguments.settings.as_ref())?;
    let asking = vault::Asking::new(yes);
    let key = vault::administrator_key(&asking)?;
    let keys = arguments.keys.clone().unwrap_or_else(|| place.keys());
    let administrator = signer(project, &key)?;
    let pin = pinned(project, name)?;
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
                yes,
            },
            Image::Finished,
        ),
        keys: &keys,
        key: &key,
        patience: Patience::MACHINE,
        clock: &Monotonic,
        planned: arguments.planned,
        on_quorum: on_quorum(arguments.risk_quorum),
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
    /// Built here first, as `atomos install` builds one, asking without a
    /// person where `yes` says so.
    Built {
        /// The machine, with the settings file given for it.
        machine: crate::assignment::Assigned<'a>,
        /// Where and from what.
        building: &'a crate::program::Where<'a>,
        /// Whether nobody is asked.
        yes: bool,
    },
}

/// What a publication is asked.
pub(crate) struct Asked<'a> {
    /// The machine.
    pub(crate) place: &'a reading::Place,
    /// The version pushed.
    pub(crate) image: Image<'a>,
    /// The machine's keys: the db certificate, and the versions kept.
    pub(crate) keys: &'a Path,
    /// The administrator's key, which signs.
    pub(crate) key: &'a PrivateKey,
    /// How long each hop is waited for.
    pub(crate) patience: Patience,
    /// The clock each hop's patience and the wait for the store's lock are
    /// counted on: in `atomos publish`, the machine's own, [`Monotonic`].
    pub(crate) clock: &'a dyn Clock,
    /// Whether each hop's manifest is held back until `atomos approve`
    /// approves it (decision 0097).
    pub(crate) planned: bool,
    /// The administrator's word on the cluster's quorum, which a server of
    /// a cluster asks once it wrote a version (roadmap M5.244).
    pub(crate) on_quorum: OnQuorum,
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
        "{name} is a class, whose devices would answer with one key between them: it runs no \
         receiver, and nothing is pushed to it -- its devices take their versions by their \
         installer stick"
    );
    anyhow::ensure!(
        config.pushed().is_some(),
        "{name} takes its versions by an installer stick alone -- no network reaches its \
         receiver (updates.reachable_from) -- and nothing is pushed to it"
    );
    anyhow::ensure!(
        config.receives_pushes(),
        "{name} has no vault to give its receiver the key its project made for it, so it runs \
         no receiver, and nothing is pushed to it: update it by its installer stick"
    );
    Ok(())
}

/// The key the machine `name` of the project at `project` is taken by, and
/// by no other (decision 0098): the public half of the key its project made
/// for its receiver, beside the project's keys -- for a machine a version
/// is pushed to ([`pushable`]).
///
/// # Errors
///
/// The machine is none a version is pushed to, or the file is not there or
/// holds no P-384 public key.
fn pinned(
    project: &reading::Resolution,
    name: &str,
) -> Result<atomos_cryptography::tls::Pin, Error> {
    use atomos_config::schema::vault::receiver_public_file;
    pushable(&project.machine(name)?.config, name)?;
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
        anyhow::bail!("a version is published to a machine of a project: name the machine's file");
    };
    let project_name = project.project().name.value.clone();
    let administrator = signer(project, asked.key)?;
    pushable(&project.machine(name)?.config, name)?;
    // The admission register before every push (decision 0379 item 15):
    // nothing to a machine it locked, wiped or revoked.
    crate::register::pushable(project.file(), name, output)?;
    let waiting = Waiting {
        link,
        patience: asked.patience,
        clock: asked.clock,
        output,
    };
    // Held to the db certificate the machines enrol, which is to be there:
    // a UKI their firmware would not start is never signed for them.
    let certificate = asked.keys.join(crate::material::SECURE_BOOT_CERTIFICATE);
    anyhow::ensure!(
        certificate.is_file(),
        "{} is not there, and a version is held to the db certificate its machine enrols: a \
         UKI its firmware does not start is never signed for it -- name the machine's keys with \
         --keys, where the build signed them",
        certificate.display()
    );
    // One publication to the machine at a time, from what it runs to the
    // prune: its store locked for all of it.
    let store = Store::at(
        asked.keys.join(store::DIRECTORY),
        store::LOCK_WAIT,
        asked.clock,
    )?;
    // The machine first: the one meant, settled on what it runs, and back
    // in its cluster, where it is a server of one -- a run cut off while
    // it started is run again.
    let mut report = link::reported(link)?;
    held_to(&report, (&project_name, name))?;
    let running = report.version.clone();
    if !report.settled_on(&running) {
        output.note(&format!(
            "{name} runs {running}, not yet marked good: waited for"
        ));
        report = waiting.settled(&running)?;
    }
    if asked.on_quorum == OnQuorum::Kept {
        report = waiting.rejoined(report, false)?;
    }
    let uki = match &asked.image {
        Image::Finished(uki) => uki.to_path_buf(),
        Image::Built {
            machine,
            building,
            yes,
        } => install::image(*machine, building, *yes, output)?,
    };
    let keys = asked.keys.to_path_buf();
    let uki = install::finished::verified(asked.place, &uki, Some(&keys), output)?;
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
    };
    for hop in &hops {
        pushed(&store, &publishing, hop, link, output)?;
        let settled = waiting.settled(&hop.version)?;
        held_to(&settled, (&project_name, name))?;
        // Risked, the quorum is not waited for either.
        if asked.on_quorum == OnQuorum::Kept {
            waiting.rejoined(settled, true)?;
        }
    }
    output.note(&format!("{name} runs {}, marked good", target.version));
    for unpruned in store.pruned(&target.version) {
        let warning = store::unpruned(name, &target.version, unpruned.as_ref());
        output.finding(warning.entry, &warning.text);
    }
    Ok(target.version)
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
}

/// `hop` of the machine signed -- or the manifest signed for it before,
/// approved since -- and pushed over `link`, the approval held for it
/// handed over where the writer asks: what its writer wrote, or why it did
/// not.
///
/// # Errors
///
/// A hop held back until approved, a manifest that cannot be signed or
/// kept, or a hop the machine refused or could not write.
fn pushed(
    store: &Store,
    publishing: &Publishing<'_>,
    hop: &Hop,
    link: &dyn Link,
    output: &Output,
) -> Result<(), Error> {
    let machine = publishing.whose.1;
    let signed = signed_for(store, publishing, hop, output)?;
    let files = link::Kept {
        store,
        version: &hop.version,
        signed,
        on_quorum: publishing.on_quorum,
        machine,
        output,
    };
    output.note(&format!("Push {} to {machine}", hop.version));
    match link.push(&files)? {
        Verdict::Written { version } if version == hop.version => Ok(()),
        Verdict::Written { version } => anyhow::bail!(
            "{machine} says it wrote {version}, and {} was pushed",
            hop.version
        ),
        Verdict::Refused { said } => {
            anyhow::bail!("{machine} refused {}: {said}", hop.version)
        }
        Verdict::Failed { said } => {
            anyhow::bail!("{machine} could not write {}: {said}", hop.version)
        }
    }
}

/// The manifest `hop` is pushed under: the one signed for it before and in
/// place as the store's [`store::MANIFEST`] -- approved since, or pushed
/// and cut off -- where it is still taken today, so that its statement,
/// and any approval naming it, stays; otherwise one signed now, counted as
/// the machine will count it against the one published before, said and
/// recorded ([`crate::brake::counted`]), and put in place -- or held back
/// as [`store::PLANNED`] until approved, and nothing pushed.
///
/// # Errors
///
/// A hop held back, now or before; a manifest that cannot be signed, read
/// or kept; or a project's record of the brake that does not read.
fn signed_for(
    store: &Store,
    publishing: &Publishing<'_>,
    hop: &Hop,
    output: &Output,
) -> Result<Vec<u8>, Error> {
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
    // Signed for this hop before, and not past its day: pushed as it is.
    let this_hop = |publication: &kept::Publication| {
        let manifest = &publication.manifest;
        (manifest.project.as_str(), manifest.machine.as_str()) == (project_name, machine)
            && manifest.version == hop.version
            && manifest.requires == hop.requires
            && manifest.expires >= today
    };
    let before = read_kept(store::MANIFEST)?;
    if let Some(published) = before.as_ref().filter(|before| this_hop(before)) {
        return Ok(published.bytes.clone());
    }
    let waiting = || {
        format!(
            "{} of {machine} is held back until an approval names its acts: `atomos approve \
             --machine {machine}` shows them and signs, and `atomos publish` pushes it once the \
             approval is complete -- nothing is pushed before",
            hop.version
        )
    };
    anyhow::ensure!(
        !read_kept(store::PLANNED)?.is_some_and(|planned| this_hop(&planned)),
        "{}",
        waiting()
    );
    let manifest = store.described(publishing.whose, hop, today.days_later(VALID_DAYS))?;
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
    Ok(signed.into_bytes())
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

impl Waiting<'_> {
    /// The machine's report once it runs `version`, marked
    /// good, asked within its patience. A machine that cannot be reached
    /// meanwhile is starting again, and answers with the same receiver's
    /// key once it is back; one that runs another version, marked good, after
    /// it was away, fell back.
    ///
    /// # Errors
    ///
    /// It fell back, or did not settle in time.
    fn settled(&self, version: &str) -> Result<Report, Error> {
        let deadline = self.clock.now() + self.patience.settling;
        let mut away = false;
        loop {
            let last = match link::reported(self.link) {
                Ok(report) if report.settled_on(version) => return Ok(report),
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
                    format!(
                        "it runs {}, {}{admitting}",
                        report.version,
                        match report.boot {
                            Boot::Good => "marked good",
                            Boot::OnTrial => "on trial",
                        }
                    )
                }
                Err(error) => {
                    away = true;
                    format!("it was not reached: {}", atomos_error::said(error.as_ref()))
                }
            };
            anyhow::ensure!(
                self.clock.now() + self.patience.every <= deadline,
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
mod tests {
    // `atomos publish` against a machine of the test's own behind the link:
    // one that judges each manifest as a machine's writer does
    // ([`atomos_update::judged::judged`]), holds each file to it, and says its
    // report as a machine says it -- away while it starts again, on trial,
    // then marked good, or fallen back.

    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::Read as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use anyhow::Error;
    use atomos_monotonic::Moved;
    use atomos_output::Output;
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    use atomos_update::manifest::Part;
    use atomos_update::push::{Files, OnQuorum, Verdict};
    use atomos_update::report::{Admission, Boot, Rejoin, Report};
    use atomos_vault::administrator::rights::Right;
    use atomos_vault::administrator::{Administrator, Day, PrivateKey, Refusal};

    use super::link::Link;
    use super::store::Store;
    use super::{Asked, Image, Patience, published};
    use crate::reading;

    /// What the machine of the test's own is, and does next.
    #[derive(Debug, Clone)]
    struct State {
        /// The project and the name it says it is.
        said: (String, String),
        /// The machine its writer holds a manifest to.
        named: String,
        /// The version it runs.
        version: String,
        /// The root hash of the system it runs, and of the one before.
        root_hash: [u8; 32],
        before_root: [u8; 32],
        /// What each manifest pushed declared.
        declared: Vec<atomos_update::manifest::Declared>,
        /// Whether that version is on trial.
        boot: Boot,
        /// Whether it stays on trial, never marked good nor fallen back.
        stuck: bool,
        /// The version it falls back to, where the one on trial does not start.
        before: Option<String>,
        /// Whether the version on trial fails to start.
        fails: bool,
        /// How many questions it does not answer: it is starting again.
        away: u32,
        /// How many questions after a push it answers with the version
        /// before, marked good, before it goes away to start again.
        lingers: u32,
        /// Whether it answers none at all.
        unreachable: bool,
        /// Each version pushed and written, with what it required.
        written: Vec<(String, Option<String>)>,
        /// For each push, the approval of the velocity brake handed over
        /// for its manifest where its writer asked, as the writer asks.
        approvals: Vec<Option<Vec<u8>>>,
        /// The store the publication keeps the versions in, where the
        /// test asks whether its lock is held while each version is pushed;
        /// and for each push, whether it was.
        store: Option<PathBuf>,
        held: Vec<bool>,
        /// A server of a cluster: what it says of its admission while it
        /// lingers after each push, one each question; and of its rejoin
        /// once it runs a version pushed marked good, one each question,
        /// the last said again.
        admitting: Vec<Admission>,
        rejoining: Vec<Rejoin>,
        /// How many questions right after each push it does not answer,
        /// for a moment not reached, before it lingers; and how many yet.
        missing: u32,
        missed: u32,
        /// How many questions it does not answer once its rejoin is at
        /// the last it says, for a moment not reached.
        lost: u32,
        /// What it is to say of them yet.
        admissions: VecDeque<Admission>,
        rejoins: VecDeque<Rejoin>,
        /// For each push, the administrator's word on the quorum handed
        /// over, and whether it was back in its cluster with the quorum
        /// whole from the push before.
        on_quorum: Vec<OnQuorum>,
        back: Vec<bool>,
    }

    /// A machine of the test's own.
    struct Machine {
        administrators: Vec<Administrator>,
        state: RefCell<State>,
    }

    impl Machine {
        /// `gw` of `office`, running `version`, marked good.
        fn running(administrators: Vec<Administrator>, version: &str) -> Self {
            Self {
                administrators,
                state: RefCell::new(State {
                    said: ("office".to_owned(), "gw".to_owned()),
                    named: "gw".to_owned(),
                    version: version.to_owned(),
                    root_hash: [3; 32],
                    before_root: [3; 32],
                    declared: Vec::new(),
                    boot: Boot::Good,
                    stuck: false,
                    before: None,
                    fails: false,
                    away: 0,
                    lingers: 0,
                    unreachable: false,
                    written: Vec::new(),
                    approvals: Vec::new(),
                    store: None,
                    held: Vec::new(),
                    admitting: Vec::new(),
                    rejoining: Vec::new(),
                    missing: 0,
                    missed: 0,
                    lost: 0,
                    admissions: VecDeque::new(),
                    rejoins: VecDeque::new(),
                    on_quorum: Vec::new(),
                    back: Vec::new(),
                }),
            }
        }

        fn written(&self) -> Vec<(String, Option<String>)> {
            self.state.borrow().written.clone()
        }
    }

    impl Link for Machine {
        fn report(&self) -> Result<Vec<u8>, Error> {
            let mut state = self.state.borrow_mut();
            anyhow::ensure!(!state.unreachable, "no route to the machine");
            if state.missed > 0 {
                state.missed -= 1;
                anyhow::bail!("no route to the machine for a moment");
            }
            if let Some(before) = state.before.clone().filter(|_| state.lingers > 0) {
                state.lingers -= 1;
                return Ok(Report {
                    project: state.said.0.clone(),
                    machine: state.said.1.clone(),
                    version: before,
                    root_hash: state.before_root,
                    boot: Boot::Good,
                    minimum: None,
                    admission: state.admissions.pop_front().unwrap_or(Admission::None),
                    rejoin: Rejoin::None,
                }
                .text()
                .into_bytes());
            }
            if state.away > 0 {
                state.away -= 1;
                anyhow::bail!("the machine is starting again");
            }
            // Its rejoin, once it runs what was pushed marked good: each in
            // turn, the last said again.
            let rejoin = if state.boot == Boot::Good {
                if state.rejoins.len() > 1 {
                    state.rejoins.pop_front()
                } else if state.lost > 0 && !state.rejoins.is_empty() {
                    state.lost -= 1;
                    anyhow::bail!("no route to the machine for a moment");
                } else {
                    state.rejoins.front().cloned()
                }
            } else {
                None
            };
            let said = Report {
                project: state.said.0.clone(),
                machine: state.said.1.clone(),
                version: state.version.clone(),
                root_hash: state.root_hash,
                boot: state.boot,
                minimum: None,
                admission: Admission::None,
                rejoin: rejoin.unwrap_or(Rejoin::None),
            }
            .text();
            // Said on trial once; then it starts with no unit failed, or falls
            // back to the version before.
            if state.boot == Boot::OnTrial && !state.stuck {
                if state.fails {
                    state.version = state.before.clone().unwrap_or_default();
                    state.root_hash = state.before_root;
                    state.away = 1;
                }
                state.boot = Boot::Good;
            }
            Ok(said.into_bytes())
        }

        fn push(&self, files: &dyn Files) -> Result<Verdict, Error> {
            let mut state = self.state.borrow_mut();
            if let Some(store) = state.store.clone() {
                let held = Store::at(store, Duration::ZERO, &Moved::new()).is_err();
                state.held.push(held);
            }
            let statement = atomos_cryptography::digest::content(files.manifest());
            state.approvals.push(files.approval(&statement));
            state.on_quorum.push(files.on_quorum());
            let back = state
                .rejoins
                .iter()
                .all(|rejoin| matches!(rejoin, Rejoin::None | Rejoin::Whole));
            state.back.push(back);
            // As the machine's writer opens it: its signatures checked over
            // its lines' raw bytes first, and only then its lines read.
            let today = Day::today();
            let verifier = atomos_update::verifier::Ed25519 {
                administrators: &self.administrators,
            };
            let signed = match atomos_update::written::verified_then_read(
                files.manifest(),
                &verifier,
                today,
                atomos_update::manifest::read,
            ) {
                Ok(signed) => signed,
                Err(atomos_update::written::Error::Refused(refused)) => {
                    return Ok(Verdict::Refused {
                        said: atomos_error::said(&refused),
                    });
                }
                Err(error) => return Err(error.into()),
            };
            let manifest = signed.manifest();
            let settings = atomos_update::settings::Settings {
                project: state.said.0.clone(),
                machine: state.named.clone(),
                cluster: None,
            };
            // A machine that carries what it is pushed: the hardware it has
            // is what the version needs at its minimum, its disk on NVMe
            // among them where it asks for one.
            let carries = hardware_at(&manifest.requirements.minimum);
            let judged = atomos_update::judged::judged(
                &signed,
                (
                    &settings,
                    atomos_update::judged::Running {
                        version: &state.version,
                        root_hash: &[0; 32],
                        floor: None,
                        hardware: Some(&carries),
                    },
                ),
                today,
            );
            if let Err(refused) = judged {
                return Ok(Verdict::Refused {
                    said: atomos_error::said(&refused),
                });
            }
            assert_eq!(
                files.version(),
                manifest.version,
                "the files of the version signed"
            );
            for (part, held) in
                Part::ALL
                    .into_iter()
                    .zip([&manifest.system, &manifest.verity, &manifest.uki])
            {
                let mut bytes = Vec::new();
                files.part(part, 0)?.read_to_end(&mut bytes)?;
                if atomos_cryptography::digest::content(&bytes) != held.sha256 {
                    return Ok(Verdict::Failed {
                        said: format!("{part:?} is not its manifest's"),
                    });
                }
            }
            state
                .written
                .push((manifest.version.clone(), manifest.requires.clone()));
            state.before = Some(state.version.clone());
            state.version = manifest.version.clone();
            state.before_root = state.root_hash;
            state.root_hash = manifest.root_hash;
            state.declared.push(manifest.declared.clone());
            state.boot = Boot::OnTrial;
            state.away = 2;
            state.admissions = state.admitting.clone().into();
            state.missed = state.missing;
            state.lingers += u32::try_from(state.admitting.len()).unwrap_or(u32::MAX);
            state.rejoins = state.rejoining.clone().into();
            Ok(Verdict::Written {
                version: manifest.version.clone(),
            })
        }
    }

    /// A machine that carries what a version needs at its `minimum`: its
    /// hardware as it was read, its disk on `NVMe` among them where it asks
    /// for one.
    fn hardware_at(
        minimum: &atomos_hardware::requirements::Level,
    ) -> atomos_hardware::inventory::Inventory {
        let disk = |name: &str, bytes: u64, class: &str| {
            atomos_hardware::disk::Disk::from_line(&format!(
                "{name} {bytes} [{name}] {class} 512/512 write-back not-reported:none \
                 not-reported:none no-raid"
            ))
            .expect("a plain disk's line")
        };
        atomos_hardware::inventory::Inventory {
            memory: minimum.memory.max(minimum.boot),
            cores: minimum.cores,
            secure_boot: atomos_hardware::sysfs::SecureBoot::Absent,
            disks: minimum
                .disks
                .iter()
                .map(|&bytes| disk("vda", bytes, "hdd"))
                .chain((minimum.nvme > 0).then(|| disk("nvme0n1", minimum.nvme, "nvme")))
                .collect(),
            ports: (0..minimum.ports)
                .map(|port| format!("eth{port}"))
                .collect(),
            ..atomos_hardware::inventory::Inventory::having(&minimum.capabilities)
        }
    }

    /// `record`'s entry in the project's administrators' list, holding
    /// `right` on every machine, admitted by nick, whose key `nick` is.
    fn entry(record: &Administrator, nick: &PrivateKey, right: &str) -> String {
        let appointment = atomos_vault::administrator::Appointment {
            mail: format!("{}@example.org", record.name),
            external: false,
            rights: atomos_vault::administrator::rights::Grants::new(vec![
                atomos_vault::administrator::rights::Grant {
                    right: atomos_vault::administrator::rights::Right::read(right)
                        .expect("a right"),
                    scope: atomos_vault::administrator::rights::Scope::Project,
                },
            ])
            .expect("granted"),
        };
        let signature: String = record
            .admitted_by(nick, &appointment)
            .expect("signed")
            .to_string()
            .lines()
            .fold(String::new(), |text, line| text + "        " + line + "\n");
        format!(
            "  - name: {}\n    mail: {}\n    key: {}\n    created: {}\n    expires: {}\n    \
             rights:\n      - right: {right}\n    admitted:\n      by: nick\n      signature: \
             |\n{signature}",
            record.name, appointment.mail, record.key, record.created, record.expires
        )
    }

    /// The machine `gw`'s file: a vault that opens at boot, so that its
    /// receiver answers with the key its project made -- and, as nothing it
    /// reaches sets its clock, its brake's evidence kept without end,
    /// acknowledged.
    const MACHINE: &str = "networks:\n  - network: lan\n    role: provider\nusers:\n  - name: \
                           nick\n    service: false\nvault:\n  unlock: passphrase\nacknowledge:\n  \
                           - warning: brake-evidence-without-end\n    digest: \
                           8cba5e62be9cf7ffafa0d68c741ea7d27b81920d97481edfc60e811d5a66d8ad\n    \
                           because: the test's machine reaches no time server\n";

    /// A test's directory, with the project of `gw`, which runs its plane,
    /// its one administrator `nick` of `key`, and the db key under `keys`.
    struct Project {
        _directory: tempfile::TempDir,
        at: PathBuf,
        key: PrivateKey,
        administrators: Vec<Administrator>,
    }

    impl Project {
        fn new() -> Self {
            let today = Day::today();
            Self::with_days(today, today.days_later(300))
        }

        /// [`Project::new`], nick's key good from `created` to `expires`.
        fn with_days(created: Day, expires: Day) -> Self {
            let directory = tempfile::Builder::new()
                .prefix("atomos-publish-")
                .tempdir()
                .expect("a directory");
            let at = directory.path().to_path_buf();
            let key = PrivateKey::generate().expect("a key");
            let record = Administrator {
                name: "nick".to_owned(),
                key: key.public().expect("public"),
                created,
                expires,
            };
            Self::admitting(&at, &record, &key);
            std::fs::write(at.join("gw.atomos.yaml"), MACHINE).expect("a machine");
            atomos_config::recommended::write(&at).expect("its choices written");
            let keys = at.join("keys");
            std::fs::create_dir_all(&keys).expect("made");
            crate::testing::enrolling::tests::a_db_key(&keys);
            Self {
                _directory: directory,
                at,
                key,
                administrators: vec![record],
            }
        }

        /// The project's file at `at`, admitting `record` alone, whose key
        /// `key` is.
        fn admitting(at: &Path, record: &Administrator, key: &PrivateKey) {
            std::fs::write(
                at.join("atomos.project.yaml"),
                format!(
                    "name: office\norganisation: Example office\ntitle: The office's \
                     machines\nlanguage: en\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
                     Europe/Berlin\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
                     vlan: 10\n    internet: none\nmachines:\n  - name: gw\n    instances: \
                     one\nplane: gw\nproprietary: true\nretention:\n  security_evidence: 90d\nadministrators:\n{}",
                    entry(record, key, "full")
                ),
            )
            .expect("a project");
        }

        /// The project's file changed as `change` says, what it holds
        /// beside kept: nick's key renewed, another administrator admitted
        /// beside nick, or the brake's limits changed.
        fn changed(&mut self, change: Change) {
            let file = self.at.join("atomos.project.yaml");
            let text = std::fs::read_to_string(&file).expect("the project");
            let [nick] = <[Administrator; 1]>::try_from(self.administrators.clone())
                .expect("one administrator");
            let written = entry(&nick, &self.key, "full");
            assert!(text.contains(&written), "{text}");
            let text = match change {
                Change::Renewed => {
                    let renewed = Administrator {
                        expires: Day::today().days_later(350),
                        ..nick
                    };
                    let again = entry(&renewed, &self.key, "full");
                    self.administrators = vec![renewed];
                    text.replace(&written, &again)
                }
                Change::Admitted => {
                    let ada = Administrator {
                        name: "ada".to_owned(),
                        key: PrivateKey::generate()
                            .expect("a key")
                            .public()
                            .expect("public"),
                        ..nick
                    };
                    let admitted = entry(&ada, &self.key, "full");
                    self.administrators.push(ada);
                    text.replace(&written, &format!("{written}{admitted}"))
                }
                Change::Braked => {
                    format!("{text}brake:\n  administrator_grants: [2/h, 4/d]\n")
                }
            };
            std::fs::write(&file, text).expect("changed");
        }

        /// What the project declares of `gw` now, as its build writes the
        /// lines into its record.
        fn declared(&self) -> String {
            let project = reading::resolution(&self.file()).expect("the project reads");
            let config = &project.machine("gw").expect("assembled").config;
            config.declaration().expect("published").lines()
        }

        fn place(&self) -> reading::Place {
            let [place] = <[reading::Place; 1]>::try_from(
                reading::places(Some(&self.at.join("gw.atomos.yaml"))).expect("read"),
            )
            .expect("one machine");
            place
        }

        fn keys(&self) -> PathBuf {
            self.at.join("keys")
        }

        /// Where the versions published to `gw` are kept, and the brake's
        /// manifests and approvals beside them.
        fn store(&self) -> PathBuf {
            self.keys().join("published")
        }

        /// The project's file, beside which the brake's record is kept.
        fn file(&self) -> PathBuf {
            self.at.join("atomos.project.yaml")
        }

        /// A finished build of `gw` of `version`, its root carrying
        /// `base-files` at `release`:
        /// a system of its own, `seed` its bytes, its verity partition, and a
        /// UKI whose command line names the two and whose `.osrel` says its
        /// version and the digest of what the project declares, it and its
        /// boot loader signed by the db key.
        fn built(&self, version: &str, release: &str, seed: u8) -> PathBuf {
            use crate::testing::enrolling::tests::{an_image, an_image_released};
            let system: Vec<u8> = (0..4 * 4096u32)
                .map(|n| u8::try_from(n % 251).unwrap_or_default() ^ seed)
                .collect();
            let written = atomos_image::verity::write(&system, [7; 32]).expect("held");
            let keys = self.keys();
            let db = atomos_engine::secure_boot::Signer::new(
                &std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("the key"),
                &std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("its certificate"),
            )
            .expect("a signer");
            let project = reading::resolution(&self.file()).expect("the project reads");
            let config = &project.machine("gw").expect("assembled").config;
            let declared = config.declaration().expect("published");
            let declaration = declared.release_line();
            let uki = db
                .sign(an_image_released(
                    &format!(
                        "ID=atomos\n{}={version}\n{declaration}\n",
                        atomos_init::slot::VERSION
                    ),
                    &written.verity.cmdline(),
                ))
                .expect("signed");
            let loader = db.sign(an_image()).expect("signed");
            let into = self.at.join("builds").join(version);
            std::fs::create_dir_all(&into).expect("made");
            let image = crate::install::finished::tests::a_build(
                &into,
                ("gw", "gw"),
                (&uki, [&system, &written.partition, &loader]),
                (version, release),
            );
            // Its record declares what the build digested into the image,
            // as a build of a machine that takes updates writes it.
            let record = image.with_extension("manifest.json");
            let mut recorded: atomos_json::Value =
                atomos_json::from_str(&std::fs::read_to_string(&record).expect("a record"))
                    .expect("json");
            recorded["declaration"] = declared.lines().into();
            std::fs::write(&record, recorded.to_string()).expect("written");
            image
        }

        /// `atomos publish` of the build at `image` to `machine`, waited for
        /// with the product's patience on a clock of the test's own.
        fn published(&self, image: &Path, machine: &Machine) -> Result<String, Error> {
            self.publishing(image, machine, false, &Moved::new())
        }

        /// [`Project::published`], held back as a plan where `planned`, the
        /// machine waited for on `clock`. The patience is the product's,
        /// [`Patience::MACHINE`], and the clock moves by its pauses alone:
        /// a machine settles within it or not by the questions it is asked,
        /// never by how loaded the machine the test runs on is.
        fn publishing(
            &self,
            image: &Path,
            machine: &Machine,
            planned: bool,
            clock: &Moved,
        ) -> Result<String, Error> {
            self.asking(
                (image, machine),
                planned,
                (Patience::MACHINE, clock),
                OnQuorum::Kept,
            )
        }

        /// [`Project::publishing`] with all of its patience on `clock`, and
        /// the administrator's word on a cluster's quorum.
        fn asking(
            &self,
            (image, machine): (&Path, &Machine),
            planned: bool,
            (patience, clock): (Patience, &Moved),
            on_quorum: OnQuorum,
        ) -> Result<String, Error> {
            let place = self.place();
            let keys = self.keys();
            published(
                &Asked {
                    place: &place,
                    image: Image::Finished(image),
                    keys: &keys,
                    key: &self.key,
                    patience,
                    clock,
                    planned,
                    on_quorum,
                },
                machine,
                &Output::new(false),
            )
        }
    }

    /// The tests' register's checkpoint key, made from the seed [`vaulted`]
    /// keeps.
    fn checkpoint_key() -> atomos_ledger::key::Composite {
        atomos_ledger::key::Composite::new(
            &atomos_register::checkpoint::origin("office"),
            &atomos_secret::Key::new(Box::new([7; 32])),
        )
        .expect("a checkpoint key")
    }

    /// gw's endorsement key, as the register knows it.
    const GW: &[u8] = b"gw's endorsement key";

    /// gw's standing decided by each of `kinds` in turn, each act with an
    /// id of its own from `first` on, offered to `kept` at `now`.
    fn decided(
        project: &Project,
        kept: &mut atomos_register::kept::Kept<atomos_ledger::key::Composite>,
        kinds: &[atomos_register::act::Kind],
        first: u8,
    ) {
        use atomos_register::act::{Act, ActId, Body};
        use atomos_register::identity::{Id, Subject};
        let about = Id::of("office", Subject::Device, GW);
        for (at, kind) in (first..).zip(kinds) {
            let act = Act {
                project: "office".to_owned(),
                kind: kind.clone(),
                id: ActId([at; 32]),
                subject: Subject::Device,
                about,
                body: Body::Bare,
            };
            kept.offer(
                act.signed(&project.key).expect("signed"),
                1_000,
                &atomos_brake::limits::Limits::default(),
            )
            .expect("logged");
        }
    }

    /// The register beside `project`'s file, its one administrator the
    /// project's key, gw admitted and its standing decided by each of
    /// `kinds` in turn, at `now`.
    fn registered(project: &Project, kinds: &[atomos_register::act::Kind]) {
        use atomos_register::act::{Act, ActId, Admission, Body, Kind, Person, Role};
        use atomos_register::identity::{Id, Subject};
        let root = crate::register::directory(&project.file());
        let signer = checkpoint_key();
        let verifier = atomos_ledger::key::Verifier::of(&signer)
            .expect("its verifier")
            .write();
        let mut kept =
            atomos_register::kept::Kept::open(&root, signer, "office").expect("the register");
        std::fs::write(
            root.join(crate::register::VERIFIER),
            format!("{verifier}\n"),
        )
        .expect("the verifier");
        let public = project.key.public().expect("public");
        let limits = atomos_brake::limits::Limits::default();
        let about = Id::of("office", Subject::Device, GW);
        let acts = [
            Act {
                project: "office".to_owned(),
                kind: Kind::Grant,
                id: ActId([1; 32]),
                subject: Subject::Administrator,
                about: kept.register().key_id(&public),
                body: Body::Grant {
                    person: Person([1; 16]),
                    key: public,
                    expires: atomos_vault::administrator::Day::at(1_000_000_000),
                    rights: atomos_vault::administrator::rights::Grants::full(),
                },
            },
            Act {
                project: "office".to_owned(),
                kind: Kind::Admit,
                id: ActId([2; 32]),
                subject: Subject::Device,
                about,
                body: Body::Admission(Admission {
                    identity: GW.to_vec(),
                    name: Some("gw".to_owned()),
                    site: Some("berlin".to_owned()),
                    class: None,
                    owner: None,
                    role: Role::Endpoint,
                    keys: Vec::new(),
                }),
            },
        ];
        for act in acts {
            kept.offer(act.signed(&project.key).expect("signed"), 1_000, &limits)
                .expect("logged");
        }
        decided(project, &mut kept, kinds, 3);
    }

    #[test]
    fn nothing_is_pushed_to_a_machine_the_register_locked_wiped_or_revoked() {
        use atomos_register::act::Kind;
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let image = project.built("20240101t0000z", "13.1", 1);
        for (kinds, standing, ending) in [
            (&[Kind::Lock][..], "locked", "atomos device unlock gw"),
            (
                &[Kind::Lock, Kind::Wipe][..],
                "wiped",
                "never unlocked: `atomos device revoke gw`, and then `atomos device lift gw`",
            ),
            (&[Kind::Revoke][..], "revoked", "atomos device lift gw"),
        ] {
            let root = crate::register::directory(&project.file());
            if root.exists() {
                std::fs::remove_dir_all(&root).expect("taken away");
            }
            registered(&project, kinds);
            let said = atomos_error::said(
                project
                    .published(&image, &machine)
                    .expect_err("refused")
                    .as_ref(),
            );
            assert!(
                said.contains(&format!("says gw is {standing}")) && said.contains(ending),
                "{said}"
            );
            assert!(machine.written().is_empty(), "{:?}", machine.written());
        }
        // Lifted, it is pushed to as any machine the register admits.
        let root = crate::register::directory(&project.file());
        std::fs::remove_dir_all(&root).expect("taken away");
        registered(&project, &[Kind::Revoke, Kind::Lift]);
        assert_eq!(
            project.published(&image, &machine).expect("published"),
            "20240101t0000z"
        );
        // A machine the register names not at all is pushed to as before:
        // its admission is not yet the register's.
        std::fs::remove_dir_all(&root).expect("taken away");
        registered(&project, &[Kind::Lock]);
        crate::register::pushable(
            &project.file(),
            "laptop",
            &atomos_output::Output::new(false),
        )
        .expect("not named");
    }

    #[test]
    fn a_register_that_does_not_read_holds_every_push_back() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let image = project.built("20240101t0000z", "13.1", 1);
        registered(&project, &[]);
        let root = crate::register::directory(&project.file());
        std::fs::write(
            root.join(crate::register::VERIFIER),
            "another+00000000+AAAA\n",
        )
        .expect("written over");
        let said = atomos_error::said(
            project
                .published(&image, &machine)
                .expect_err("refused")
                .as_ref(),
        );
        assert!(said.contains("is no verifier key"), "{said}");
        assert!(machine.written().is_empty(), "{:?}", machine.written());
    }

    /// The project's vault beside `project`'s file -- none where `vault`
    /// is false -- keeping the seed [`registered`] signs with as `entry`
    /// where one is named: what a push reads, the names in the clear.
    fn vaulted(project: &Project, vault: bool, entry: Option<&str>) {
        let path = crate::vault::beside(&project.file());
        if path.exists() {
            std::fs::remove_file(&path).expect("taken away");
        }
        if !vault {
            return;
        }
        let mut made =
            atomos_vault::project::Vault::create(&[project.key.public().expect("public")])
                .expect("a vault");
        if let Some(entry) = entry {
            made.put_generated(entry, &atomos_secret::Buffer::from(&[7; 32][..]))
                .expect("put");
        }
        // Laid down through the vault's one writer, its guard (REQ-VAULT-287).
        let mut guard = crate::vault::Guard::taken(&project.file()).expect("taken");
        guard.write_anew(&made).expect("written");
    }

    /// What a push and the project ledger read of a register: none, gw
    /// locked, the register lost by what, or refused saying what.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Reading {
        None,
        Locked,
        Lost(crate::register::Missing),
        Refused(&'static str),
    }

    /// The register's directory of `project` laid as `directory` says:
    /// taken away, then -- but where it is absent -- a register that locked
    /// gw, its log or its verifier taken from it where the row says so.
    fn holding(project: &Project, directory: Holding) {
        let root = crate::register::directory(&project.file());
        if root.exists() {
            std::fs::remove_dir_all(&root).expect("taken away");
        }
        if directory != Holding::Absent {
            registered(project, &[atomos_register::act::Kind::Lock]);
        }
        match directory {
            Holding::VerifierOnly => {
                std::fs::remove_file(root.join("checkpoint")).expect("gone");
            }
            Holding::LogOnly => {
                std::fs::remove_file(root.join(crate::register::VERIFIER)).expect("gone");
            }
            Holding::Absent | Holding::Whole => {}
        }
    }

    /// The register's directory as a row of the table leaves it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Holding {
        Absent,
        Whole,
        VerifierOnly,
        LogOnly,
    }

    /// Verifies: D-20261225-0413-3, 0379. Technique: decision-table.
    /// Oracle: specification.
    ///
    /// Every pair of what the vault keeps -- no vault, a vault without the
    /// seed, the seed of a register being begun, the seed -- and what the
    /// register's directory holds -- nothing, all, a verifier and no log, a
    /// log and no verifier -- read by a push and by the project ledger's
    /// judging: none only where no register was begun or nothing was
    /// logged yet -- the push saying plainly where no register was begun
    /// that the project keeps none yet -- the register lost wherever the
    /// vault keeps the seed and a part is not there, and nothing made by
    /// reading.
    #[test]
    fn a_register_is_read_as_none_only_where_the_vault_proves_none_begun() {
        use crate::register::{BEGUN, Missing, SEED};
        let project = Project::new();
        let root = crate::register::directory(&project.file());
        let unbegun = |directory| match directory {
            Holding::Absent => Reading::None,
            Holding::Whole => Reading::Locked,
            Holding::VerifierOnly => Reading::Refused("holds no log"),
            Holding::LogOnly => Reading::Refused("the register's verifier"),
        };
        let all = [
            Holding::Absent,
            Holding::Whole,
            Holding::VerifierOnly,
            Holding::LogOnly,
        ];
        let mut rows = Vec::new();
        for directory in all {
            rows.push(((false, None), directory, unbegun(directory)));
            rows.push(((true, None), directory, unbegun(directory)));
        }
        for (directory, begun, kept) in [
            (
                Holding::Absent,
                Reading::None,
                Reading::Lost(Missing::Directory),
            ),
            (Holding::Whole, Reading::Locked, Reading::Locked),
            (
                Holding::VerifierOnly,
                Reading::None,
                Reading::Lost(Missing::Log),
            ),
            (
                Holding::LogOnly,
                Reading::None,
                Reading::Lost(Missing::Verifier),
            ),
        ] {
            rows.push(((true, Some(BEGUN)), directory, begun));
            rows.push(((true, Some(SEED)), directory, kept));
        }
        assert_eq!(rows.len(), 16);
        for ((vault, entry), directory, expected) in rows {
            let row = format!("{vault} {entry:?} {directory:?}");
            vaulted(&project, vault, entry);
            holding(&project, directory);
            let (output, kept) = atomos_output::Output::kept(false);
            let pushed = crate::register::pushable(&project.file(), "gw", &output);
            let held = crate::register::held(&project.file());
            assert_eq!(root.exists(), directory != Holding::Absent, "{row}");
            // No seed and no directory: the push says plainly that the
            // project keeps no register yet, and nothing else does.
            assert_eq!(
                kept.status().contains(crate::register::NO_REGISTER_YET),
                entry.is_none() && directory == Holding::Absent,
                "{row}: {}",
                kept.status()
            );
            match expected {
                Reading::None => {
                    pushed.expect(&row);
                    assert_eq!(held.expect(&row).checkpoint.size, 0, "{row}");
                }
                Reading::Locked => {
                    let said = atomos_error::said(pushed.expect_err(&row).as_ref());
                    assert!(said.contains("says gw is locked"), "{row}: {said}");
                    let held = held.expect(&row);
                    let (_, gw) = held
                        .register
                        .named("gw", &[atomos_register::identity::Subject::Device])
                        .expect("named");
                    assert_eq!(gw.standing, atomos_register::standing::Standing::Locked);
                }
                Reading::Lost(missing) => {
                    for refused in [pushed.expect_err(&row), held.expect_err(&row)] {
                        let lost = refused
                            .downcast_ref::<crate::register::Lost>()
                            .expect("lost");
                        assert_eq!(lost.missing, missing, "{row}");
                        assert_eq!(lost.directory, root, "{row}");
                        assert_eq!(lost.project, "office", "{row}");
                    }
                }
                Reading::Refused(said) => {
                    for refused in [pushed.expect_err(&row), held.expect_err(&row)] {
                        assert!(refused.downcast_ref::<crate::register::Lost>().is_none());
                        let text = atomos_error::said(refused.as_ref());
                        assert!(text.contains(said), "{row}: {text}");
                    }
                }
            }
        }
    }

    /// Verifies: D-20261225-0413-3, 0379. Technique: state-transition.
    /// Oracle: specification.
    ///
    /// A machine locked, wiped or revoked; the register taken away: every
    /// push refused -- to that machine and to any other -- saying the
    /// register lost, the directory, the seed and the way back, and nothing
    /// made; put back: the machine stands as the register left it, still
    /// refused; its standing ended by acts appended to the register put
    /// back: pushed.
    #[test]
    fn a_register_taken_away_holds_every_push_back_and_put_back_holds_its_machine_as_it_left_it() {
        use atomos_register::act::Kind;
        let project = Project::new();
        let image = project.built("20240101t0000z", "13.1", 1);
        vaulted(&project, true, Some(crate::register::SEED));
        let root = crate::register::directory(&project.file());
        let aside = project.at.join("register-aside");
        for (kinds, standing, ended) in [
            (&[Kind::Lock][..], "locked", &[Kind::Unlock][..]),
            (
                &[Kind::Lock, Kind::Wipe][..],
                "wiped",
                &[Kind::Revoke, Kind::Lift][..],
            ),
            (&[Kind::Revoke][..], "revoked", &[Kind::Lift][..]),
        ] {
            let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
            if root.exists() {
                std::fs::remove_dir_all(&root).expect("taken away");
            }
            registered(&project, kinds);
            moved(Name::path(&root), Name::path(&aside), Existing::Refused).expect("taken away");
            let refused = project.published(&image, &machine).expect_err("refused");
            let lost = refused
                .downcast_ref::<crate::register::Lost>()
                .expect("lost");
            assert_eq!(lost.missing, crate::register::Missing::Directory);
            let said = atomos_error::said(refused.as_ref());
            for part in [
                format!(
                    "the admission register of office is lost: {} is not there, and the \
                     project's vault {} keeps register_checkpoint, so a register was begun",
                    root.display(),
                    crate::vault::beside(&project.file()).display()
                ),
                "nothing is pushed to any machine and no act of the register is logged, and a \
                 machine it locked, wiped or revoked stays so"
                    .to_owned(),
                format!(
                    "Put {} back whole, its verifier and its log, from the newest copy the \
                     project keeps -- its version control, or another copy of its directory: an \
                     older copy undoes the acts logged after it",
                    root.display()
                ),
            ] {
                assert!(said.contains(&part), "{said}");
            }
            assert!(machine.written().is_empty(), "{:?}", machine.written());
            assert!(!root.exists());
            crate::register::pushable(
                &project.file(),
                "laptop",
                &atomos_output::Output::new(false),
            )
            .expect_err("lost to every one");

            moved(Name::path(&aside), Name::path(&root), Existing::Refused).expect("put back");
            let said = atomos_error::said(
                project
                    .published(&image, &machine)
                    .expect_err("refused")
                    .as_ref(),
            );
            assert!(said.contains(&format!("says gw is {standing}")), "{said}");
            assert!(machine.written().is_empty(), "{:?}", machine.written());

            // Its standing ended in the register put back, as its writer
            // reopens it -- never begun anew: pushed.
            let mut kept = atomos_register::kept::Kept::reopen(&root, checkpoint_key(), "office")
                .expect("reopened");
            assert_eq!(kept.read().entries.len(), 2 + kinds.len());
            let first = u8::try_from(3 + kinds.len()).expect("a few acts");
            decided(&project, &mut kept, ended, first);
            drop(kept);
            assert_eq!(
                crate::register::held(&project.file())
                    .expect("it reads")
                    .entries
                    .len(),
                2 + kinds.len() + ended.len()
            );
            assert_eq!(
                project.published(&image, &machine).expect("published"),
                "20240101t0000z"
            );
        }
    }

    #[test]
    fn a_version_is_pushed_and_waited_for_until_the_machine_runs_it_and_it_is_marked_good() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        // Asked once more before it starts again: still the version before.
        machine.state.borrow_mut().lingers = 1;
        let image = project.built("20240101t0000z", "13.1", 1);
        assert_eq!(
            project.published(&image, &machine).expect("published"),
            "20240101t0000z"
        );
        assert_eq!(machine.written(), [("20240101t0000z".to_owned(), None)]);
        let state = machine.state.borrow().clone();
        assert_eq!(
            (state.version.as_str(), state.boot),
            ("20240101t0000z", Boot::Good)
        );
        // Kept beside the machine's keys, whole, and nothing staged left.
        let store = Store::at(
            project.keys().join("published"),
            super::store::LOCK_WAIT,
            &Moved::new(),
        )
        .expect("the store");
        assert_eq!(
            store
                .kept()
                .expect("listed")
                .0
                .iter()
                .map(|kept| (kept.version.clone(), kept.generation.to_string()))
                .collect::<Vec<_>>(),
            [("20240101t0000z".to_owned(), "13".to_owned())]
        );
        let mut names: Vec<String> = std::fs::read_dir(project.keys().join("published"))
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        // Beside it, the manifest pushed: what the next publication's
        // velocity brake counts against, and an approval names.
        // Beside them, the lock a publication holds the store by.
        assert_eq!(names, ["20240101t0000z", "lock", "manifest"]);
        drop(store);
        // Published again -- a run cut off after its last hop, run again --:
        // done, and nothing pushed.
        assert_eq!(
            project.published(&image, &machine).expect("published"),
            "20240101t0000z"
        );
        assert_eq!(machine.written().len(), 1);
        // A machine that runs another system under the version -- installed
        // from the configuration before it changed, built from the same
        // lock --: refused, said, never "runs it already".
        let ran = std::mem::replace(&mut machine.state.borrow_mut().root_hash, [3; 32]);
        let twin = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("a twin")
        );
        assert!(
            twin.ends_with(&format!(
                "gw runs 20240101t0000z, another system than {}: two images of the same inputs' \
                 moment are told apart by nothing a machine orders by, so gw refuses it -- lock \
                 the inputs again (`atomos lock update`) once the archive moved on, for a version \
                 of its own; a configuration changed alone gets one once it is a locked input \
                 (roadmap M9.78)",
                project
                    .store()
                    .join("20240101t0000z/20240101t0000z.efi")
                    .display()
            )),
            "{twin}"
        );
        machine.state.borrow_mut().root_hash = ran;
        assert_eq!(machine.written().len(), 1);
        // An older version than the machine runs: refused here, nothing pushed.
        let older = project.built("20230601t0000z", "13.1", 2);
        let refused = format!(
            "{:#}",
            project.published(&older, &machine).expect_err("older")
        );
        assert!(
            refused.contains("which is not older than 20230601t0000z"),
            "{refused}"
        );
        assert_eq!(machine.written().len(), 1);
    }

    /// What a project changes between a barrier's build and the next
    /// version's: each a line of the declaration the build digests.
    #[derive(Debug, Clone, Copy)]
    enum Change {
        /// nick's key renewed: a later expiry.
        Renewed,
        /// Another administrator admitted beside nick.
        Admitted,
        /// The velocity brake's limits changed.
        Braked,
    }

    #[test]
    fn a_barrier_built_before_the_declaration_changed_declares_its_own_and_strands_no_machine() {
        // The coordinator's ruling of 2026-12-24 (decision 2, b): a key
        // renewed, an administrator admitted, a limit changed -- each
        // between the barrier's build and the next generation's -- and the
        // barrier stays publishable, each hop declaring its own image's.
        for change in [Change::Renewed, Change::Admitted, Change::Braked] {
            let mut project = Project::new();
            let administrators = project.administrators.clone();
            let first = Machine::running(administrators.clone(), "20230101t0000z");
            let barrier = project.built("20240101t0000z", "13.1", 1);
            project.published(&barrier, &first).expect("published");
            let before = project.declared();
            project.changed(change);
            let after = project.declared();
            assert_ne!(before, after, "{change:?}");
            let image = project.built("20250101t0000z", "14.1", 2);
            // A machine behind the barrier is pushed it as it was built,
            // then the version of today: each declaring what its own image
            // carries.
            let behind = Machine::running(administrators, "20230601t0000z");
            let published = project
                .published(&image, &behind)
                .map_err(|error| atomos_error::said(error.as_ref()));
            let declared = || -> Vec<String> {
                behind
                    .state
                    .borrow()
                    .declared
                    .iter()
                    .map(|declared| declared.declaration().lines())
                    .collect()
            };
            let barrier = ("20240101t0000z".to_owned(), None);
            let target = (
                "20250101t0000z".to_owned(),
                Some("20240101t0000z".to_owned()),
            );
            if let Change::Admitted = change {
                // An administrator admitted is a grant the velocity brake
                // holds for an approval (decision 0097): the barrier is
                // pushed as it was built, and the next generation's hop,
                // declaring the new list, is signed and held back -- by
                // the brake, never by a declaration that does not match.
                let why = published.expect_err("held back");
                assert!(
                    why.ends_with(
                        "20250101t0000z of gw is held back until an approval names its acts: \
                         `atomos approve --machine gw` shows them and signs, and `atomos \
                         publish` pushes it once the approval is complete -- nothing is pushed \
                         before"
                    ),
                    "{why}"
                );
                assert_eq!(behind.written(), [barrier]);
                assert_eq!(declared(), [before]);
                let held = super::kept::manifest_in(
                    &project.store(),
                    super::store::PLANNED,
                    &project.administrators,
                )
                .expect("read")
                .expect("held back");
                assert_eq!(held.manifest.declared.declaration().lines(), after);
            } else {
                published.unwrap_or_else(|why| panic!("{change:?}: {why}"));
                assert_eq!(behind.written(), [barrier, target], "{change:?}");
                assert_eq!(declared(), [before, after], "{change:?}");
            }
        }
    }

    #[test]
    fn a_machine_a_generation_behind_and_more_is_pushed_each_barrier_and_each_marked_good_first() {
        let project = Project::new();
        let first = Machine::running(project.administrators.clone(), "20230101t0000z");
        // Published to the first machine as each generation comes: its
        // barriers kept, and what is between them taken away.
        for (version, release, seed) in [
            ("20240101t0000z", "13.1", 1),
            ("20240201t0000z", "13.1", 2),
            ("20250101t0000z", "14.1", 3),
            ("20250201t0000z", "14.1", 4),
        ] {
            let image = project.built(version, release, seed);
            project.published(&image, &first).expect("published");
        }
        assert_eq!(
            first.written(),
            [
                ("20240101t0000z".to_owned(), None),
                ("20240201t0000z".to_owned(), None),
                (
                    "20250101t0000z".to_owned(),
                    Some("20240101t0000z".to_owned())
                ),
                (
                    "20250201t0000z".to_owned(),
                    Some("20240101t0000z".to_owned())
                ),
            ]
        );
        // A machine installed long before, of the first generation, is pushed
        // the newest of a third: each barrier in turn, signed again, each
        // waited for -- and a hop out of turn is one the machine itself
        // refuses.
        let behind = Machine::running(project.administrators.clone(), "20230601t0000z");
        behind.state.borrow_mut().store = Some(project.keys().join("published"));
        let image = project.built("20260101t0000z", "15.1", 5);
        let clock = Moved::new();
        project
            .publishing(&image, &behind, false, &clock)
            .expect("published");
        // Each hop waited for until proven: asked while the machine starts
        // again twice and once on trial, a pause after each -- three pauses
        // a hop, and no other time passed.
        assert_eq!(clock.passed(), 9 * Patience::MACHINE.every);
        // The store locked through every hop: no other command keeps,
        // pushes or prunes beside it.
        assert_eq!(behind.state.borrow().held, [true; 3]);
        assert_eq!(
            behind.written(),
            [
                ("20240101t0000z".to_owned(), None),
                (
                    "20250101t0000z".to_owned(),
                    Some("20240101t0000z".to_owned())
                ),
                (
                    "20260101t0000z".to_owned(),
                    Some("20250101t0000z".to_owned())
                ),
            ]
        );
        let store = Store::at(
            project.keys().join("published"),
            super::store::LOCK_WAIT,
            &Moved::new(),
        )
        .expect("the store");
        assert_eq!(
            store
                .kept()
                .expect("listed")
                .0
                .iter()
                .map(|kept| kept.version.as_str())
                .collect::<Vec<_>>(),
            ["20240101t0000z", "20250101t0000z", "20260101t0000z"]
        );
    }

    /// Words a server of a cluster says in its report while its restart
    /// waits for the cluster's turn, and how many voters it found: opaque
    /// to `atomos publish`, which says them on as the machine said them --
    /// stand-ins, not `atomos-update admission`'s or `rejoin`'s own wording
    /// (which `atomos_etcd::turn` and `atomos_etcd::quorum` test).
    const TURN: &str = "its turn is taken: member 2a holds it";
    const ANSWERED: &str = "2 of 3 voters answered, no learner and no other server";

    #[test]
    fn a_server_of_a_cluster_restarts_once_it_admits_it_and_each_hop_waits_until_it_is_back_whole()
    {
        let project = Project::new();
        let behind = Machine::running(project.administrators.clone(), "20230601t0000z");
        {
            let mut state = behind.state.borrow_mut();
            state.admitting = vec![
                Admission::Unasked,
                Admission::Admitting(TURN.to_owned()),
                Admission::Admitted(ANSWERED.to_owned()),
            ];
            state.rejoining = vec![
                Rejoin::Unasked,
                Rejoin::Rejoining("1 of 3 voters answered".to_owned()),
                Rejoin::Whole,
            ];
            // Not reached for a moment while it looks at its cluster: asked
            // again, as it stood.
            state.lost = 1;
        }
        // The barriers between, kept as a publication to another keeps them.
        let first = Machine::running(project.administrators.clone(), "20230101t0000z");
        for (version, release, seed) in
            [("20240101t0000z", "13.1", 1), ("20250101t0000z", "14.1", 3)]
        {
            let image = project.built(version, release, seed);
            project.published(&image, &first).expect("published");
        }
        let image = project.built("20260101t0000z", "15.1", 5);
        project.published(&image, &behind).expect("published");
        let state = behind.state.borrow();
        assert_eq!(state.written.len(), 3, "{:?}", state.written);
        // Each hop pushed once the one before was back in its cluster with
        // the quorum whole, and the administrator's word handed to each.
        assert_eq!(state.back, [true; 3]);
        assert_eq!(state.on_quorum, [OnQuorum::Kept; 3]);
        assert_eq!(state.rejoins, [Rejoin::Whole]);
        assert_eq!(state.lost, 0, "the moment not reached was met");
    }

    #[test]
    fn the_risk_quorum_option_hands_over_the_word_that_risks_it() {
        // Requirement: roadmap M5.244 -- the named option alone risks it.
        // Oracle: the word handed over, which the machine's writer reads.
        assert_eq!(super::on_quorum(true), OnQuorum::Risked);
        assert_eq!(super::on_quorum(false), OnQuorum::Kept);
    }

    #[test]
    fn a_restart_the_server_held_is_said_with_its_counts_and_nothing_after_it_is_pushed() {
        let project = Project::new();
        let held = Machine::running(project.administrators.clone(), "20230101t0000z");
        {
            // Not reached for a moment while it admits its restart: no fall
            // back, as it never started again.
            let mut state = held.state.borrow_mut();
            state.admitting = vec![
                Admission::Admitting(TURN.to_owned()),
                Admission::Held(ANSWERED.to_owned()),
            ];
            state.missing = 1;
        }
        let image = project.built("20240101t0000z", "13.1", 1);
        let said = format!("{:#}", project.published(&image, &held).expect_err("held"));
        assert_eq!(
            said,
            format!(
                "gw did not start again into 20240101t0000z: {ANSWERED} -- {}",
                atomos_update::quorum::WHAT_TO_DO
            )
        );
        assert_eq!(held.written(), [("20240101t0000z".to_owned(), None)]);
    }

    #[test]
    fn a_server_back_short_of_the_quorum_or_not_back_in_time_is_said_and_a_risk_is_handed_over() {
        let project = Project::new();
        let image = project.built("20240101t0000z", "13.1", 1);
        let short = Machine::running(project.administrators.clone(), "20230101t0000z");
        short.state.borrow_mut().rejoining = vec![Rejoin::Short(ANSWERED.to_owned())];
        let said = format!(
            "{:#}",
            project.published(&image, &short).expect_err("short")
        );
        assert_eq!(
            said,
            format!(
                "gw runs 20240101t0000z, and its cluster's quorum is not whole: {ANSWERED} -- no \
                 other server of its cluster is to be published to until it is"
            )
        );
        // Not back within its patience.
        let slow = Machine::running(project.administrators.clone(), "20230101t0000z");
        slow.state.borrow_mut().rejoining = vec![Rejoin::Rejoining(ANSWERED.to_owned())];
        let patience = Patience::MACHINE;
        let said = format!(
            "{:#}",
            project
                .asking(
                    (&image, &slow),
                    false,
                    (patience, &Moved::new()),
                    OnQuorum::Kept
                )
                .expect_err("not back")
        );
        assert_eq!(
            said,
            format!(
                "gw runs 20240101t0000z, and was not back in its cluster with the quorum whole \
                 within 15 minutes; last, {ANSWERED} -- no other server of its cluster is to be \
                 published to until it is"
            )
        );
        // The restart risked as the administrator said: handed over, and
        // the quorum not waited for, however it stands.
        let risked = Machine::running(project.administrators.clone(), "20230101t0000z");
        risked.state.borrow_mut().rejoining = vec![Rejoin::Short(ANSWERED.to_owned())];
        project
            .asking(
                (&image, &risked),
                false,
                (patience, &Moved::new()),
                OnQuorum::Risked,
            )
            .expect("published");
        assert_eq!(risked.state.borrow().on_quorum, [OnQuorum::Risked]);
    }

    #[test]
    fn a_publication_run_again_waits_until_the_server_it_reached_is_back_in_its_cluster() {
        let project = Project::new();
        let image = project.built("20240101t0000z", "13.1", 1);
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        project.published(&image, &machine).expect("published");
        // Cut off while it was away: run again, it pushes nothing, and
        // ends once the machine says it is back with the quorum whole.
        machine.state.borrow_mut().rejoins = VecDeque::from([
            Rejoin::Rejoining("k3s starts".to_owned()),
            Rejoin::Rejoining(ANSWERED.to_owned()),
            Rejoin::Whole,
        ]);
        project.published(&image, &machine).expect("published");
        assert_eq!(machine.state.borrow().rejoins, [Rejoin::Whole]);
        assert_eq!(machine.written().len(), 1);
        // A look that ended short when it started, or one not asked yet,
        // holds nothing back before a push: the machine's own admission
        // decides its restart. Nor does one still running past the
        // patience.
        let newer = project.built("20250101t0000z", "14.1", 3);
        for before in [
            Rejoin::Short(ANSWERED.to_owned()),
            Rejoin::Unasked,
            Rejoin::Rejoining(ANSWERED.to_owned()),
        ] {
            let short = Machine::running(project.administrators.clone(), "20240101t0000z");
            short.state.borrow_mut().rejoins = VecDeque::from([before]);
            let patience = Patience::MACHINE;
            project
                .asking(
                    (&newer, &short),
                    false,
                    (patience, &Moved::new()),
                    OnQuorum::Kept,
                )
                .expect("published");
            assert_eq!(short.written().len(), 1);
        }
    }

    #[test]
    fn what_the_prune_cannot_take_away_never_fails_a_publication_whose_push_succeeded() {
        use std::os::unix::fs::PermissionsExt as _;
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        // What an earlier prune left aside, and cannot remove: a directory
        // in it nothing may be removed from.
        let left = project.keys().join("published/20230601t0000z.gone");
        let locked = left.join("locked");
        std::fs::create_dir_all(&locked).expect("made");
        std::fs::write(locked.join("held"), "").expect("written");
        let set = |mode| {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(mode)).expect("set");
        };
        set(0o500);
        let image = project.built("20240101t0000z", "13.1", 1);
        let published = project.published(&image, &machine);
        set(0o700);
        // Pushed and marked good, and so published: what is left stays, read as
        // no version, and is tried again by the next publication.
        assert_eq!(published.expect("published"), "20240101t0000z");
        assert_eq!(machine.written(), [("20240101t0000z".to_owned(), None)]);
        assert!(locked.join("held").exists());
        let image = project.built("20240201t0000z", "13.1", 2);
        project.published(&image, &machine).expect("published");
        assert!(!left.exists());
    }

    /// Verifies: REQ-UPDATE-240. Technique: scenario. Oracle: specification.
    #[test]
    fn a_kept_version_whose_generation_does_not_read_is_passed_over_by_a_publication() {
        let project = Project::new();
        let first = Machine::running(project.administrators.clone(), "20230101t0000z");
        let image = project.built("20240101t0000z", "13.1", 1);
        project.published(&image, &first).expect("published");
        // Its record kept without the base-files its generation is read from.
        let kept = project.store().join("20240101t0000z/record.json");
        let mut recorded: atomos_json::Value =
            atomos_json::from_str(&std::fs::read_to_string(&kept).expect("kept")).expect("json");
        recorded["packages"] = atomos_json::Value::Array(Vec::new());
        std::fs::write(&kept, recorded.to_string()).expect("written");
        // The next publication says it and goes on past it: the version is
        // pushed nothing from, and stays where it is.
        let second = Machine::running(project.administrators.clone(), "20230101t0000z");
        let image = project.built("20240201t0000z", "13.1", 2);
        assert_eq!(
            project.published(&image, &second).expect("published"),
            "20240201t0000z"
        );
        assert_eq!(second.written(), [("20240201t0000z".to_owned(), None)]);
        assert!(kept.exists());
    }

    /// Verifies: REQ-SIGN-219. Technique: fault-injection. Oracle: specification.
    /// A publication the store keeps that no owner signed -- an owner removed
    /// since, or a stranger -- is read no further, neither pushed again nor
    /// counted against: the version is signed anew by the owner who publishes,
    /// and the machine takes it.
    #[test]
    fn a_kept_publication_no_owner_signed_is_neither_pushed_again_nor_counted_against() {
        let project = Project::new();
        let first = Machine::running(project.administrators.clone(), "20230101t0000z");
        let image = project.built("20240101t0000z", "13.1", 1);
        project.published(&image, &first).expect("published");
        // The kept manifest, signed again by a key no owner holds.
        let store = project.store();
        let kept =
            super::kept::manifest_in(&store, super::store::MANIFEST, &project.administrators)
                .expect("read")
                .expect("kept");
        let stranger = PrivateKey::generate().expect("a key");
        let theirs = kept.manifest.signed(&stranger).expect("signed");
        std::fs::write(store.join(super::store::MANIFEST), &theirs).expect("written");
        // Published again to a machine still before it: signed anew by
        // nick, which the machine takes -- the stranger's it would refuse.
        let second = Machine::running(project.administrators.clone(), "20230101t0000z");
        assert_eq!(
            project.published(&image, &second).expect("published"),
            "20240101t0000z"
        );
        assert_eq!(second.written(), [("20240101t0000z".to_owned(), None)]);
        let again =
            super::kept::manifest_in(&store, super::store::MANIFEST, &project.administrators)
                .expect("read")
                .expect("kept");
        assert_eq!(again.signer, "nick");
        assert_eq!(
            (again.manifest.version.as_str(), again.manifest.root_hash),
            ("20240101t0000z", kept.manifest.root_hash)
        );
    }

    #[test]
    fn a_machine_that_says_it_is_another_is_pushed_nothing_and_one_that_is_refuses() {
        let project = Project::new();
        let image = project.built("20240101t0000z", "13.1", 1);
        // The first check: its report names another machine.
        let other = Machine::running(project.administrators.clone(), "20230101t0000z");
        other.state.borrow_mut().said.1 = "nas".to_owned();
        let refused = format!(
            "{:#}",
            project.published(&image, &other).expect_err("another")
        );
        assert!(
            refused.contains("says it is nas of office, and this publishes gw of office"),
            "{refused}"
        );
        assert_eq!(other.written(), []);
        // The second: a machine that says gw and is set up as another refuses
        // the manifest signed for gw itself.
        let misnamed = Machine::running(project.administrators.clone(), "20230101t0000z");
        misnamed.state.borrow_mut().named = "nas".to_owned();
        let refused = format!(
            "{:#}",
            project.published(&image, &misnamed).expect_err("refused")
        );
        assert!(refused.contains("gw refused 20240101t0000z: "), "{refused}");
        assert_eq!(misnamed.written(), []);
        // And a key the project does not admit signs nothing.
        let stranger = Project {
            key: PrivateKey::generate().expect("a key"),
            ..Project::new()
        };
        let image = stranger.built("20240101t0000z", "13.1", 1);
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let refused = stranger
            .published(&image, &machine)
            .expect_err("not admitted");
        assert!(
            matches!(
                refused.downcast_ref::<Refusal>(),
                Some(Refusal::NotAdmitted { .. })
            ),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        // Nor does one the project admits to a right short of `full`:
        // publishing a version is an owner's (decision 0096).
        let carl = PrivateKey::generate().expect("a key");
        let record = Administrator {
            name: "carl".to_owned(),
            key: carl.public().expect("public"),
            ..project.administrators[0].clone()
        };
        // Appended to the file's end, so the project's file ends in its
        // `administrators`: [`Project::with_days`] writes the metadata
        // above them, where the helper would paste it after them.
        let file = project.at.join("atomos.project.yaml");
        let listed = std::fs::read_to_string(&file).expect("the project");
        std::fs::write(&file, listed + &entry(&record, &project.key, "rollout"))
            .expect("carl appointed");
        let rollout = Project {
            _directory: tempfile::tempdir().expect("a directory"),
            at: project.at.clone(),
            key: carl,
            administrators: project.administrators.clone(),
        };
        let refused = rollout
            .published(&image, &machine)
            .expect_err("not an owner");
        assert!(
            matches!(
                refused.downcast_ref::<Refusal>(),
                Some(Refusal::LacksRight { name, right: Right::Full }) if name == "carl"
            ),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        assert_eq!(machine.written(), []);
    }

    #[test]
    fn a_publication_cut_off_goes_on_where_the_machine_is() {
        let project = Project::new();
        for (version, release, seed) in
            [("20240101t0000z", "13.1", 1), ("20250101t0000z", "14.1", 3)]
        {
            let image = project.built(version, release, seed);
            let keeper = Machine::running(project.administrators.clone(), "20231201t0000z");
            project.published(&image, &keeper).expect("published");
        }
        // Cut off while the first hop starts: the machine is not reached again
        // within the patience, which ends at its hour, to the pause.
        let machine = Machine::running(project.administrators.clone(), "20230601t0000z");
        let image = project.built("20260101t0000z", "15.1", 5);
        let clock = Moved::new();
        let cut = {
            let place = project.place();
            let keys = project.keys();
            let away = Away {
                machine: &machine,
                after: 1,
            };
            published(
                &Asked {
                    place: &place,
                    image: Image::Finished(&image),
                    keys: &keys,
                    key: &project.key,
                    patience: Patience::MACHINE,
                    clock: &clock,
                    planned: false,
                    on_quorum: OnQuorum::Kept,
                },
                &away,
                &Output::new(false),
            )
            .expect_err("cut off")
        };
        assert_eq!(
            atomos_error::said(cut.as_ref()),
            "the machine did not run 20240101t0000z, marked good, within 60 minutes; \
             last, it was not reached: no route to the machine"
        );
        assert_eq!(clock.passed(), Patience::MACHINE.settling);
        assert_eq!(machine.written(), [("20240101t0000z".to_owned(), None)]);
        // Run again: the machine is still trying the first hop, which is waited
        // for and not pushed again, then the rest.
        machine.state.borrow_mut().away = 0;
        project.published(&image, &machine).expect("published");
        assert_eq!(
            machine.written(),
            [
                ("20240101t0000z".to_owned(), None),
                (
                    "20250101t0000z".to_owned(),
                    Some("20240101t0000z".to_owned())
                ),
                (
                    "20260101t0000z".to_owned(),
                    Some("20250101t0000z".to_owned())
                ),
            ]
        );
    }

    #[test]
    fn a_version_that_does_not_start_is_said_fallen_back_and_nothing_after_it_pushed() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        machine.state.borrow_mut().fails = true;
        let image = project.built("20240101t0000z", "13.1", 1);
        let fell = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("fell back")
        );
        assert!(
            fell.contains(
                "gw fell back to 20230101t0000z: 20240101t0000z did not complete a start"
            ),
            "{fell}"
        );
        // And a machine that is not settled on what it runs, and never does,
        // is waited for, and said.
        let trying = Machine::running(project.administrators.clone(), "20230101t0000z");
        {
            let mut state = trying.state.borrow_mut();
            state.boot = Boot::OnTrial;
            state.stuck = true;
        }
        let clock = Moved::new();
        let unsettled = project
            .publishing(&image, &trying, false, &clock)
            .expect_err("unsettled");
        assert_eq!(
            atomos_error::said(unsettled.as_ref()),
            "the machine did not run 20230101t0000z, marked good, within 60 minutes; \
             last, it runs 20230101t0000z, on trial"
        );
        // Its patience ended at its hour, and not a pause before.
        assert_eq!(clock.passed(), Patience::MACHINE.settling);
        assert_eq!(trying.written(), []);
    }

    #[test]
    fn a_hop_s_patience_ends_at_its_bound_to_the_pause_and_a_machine_settled_on_it_is_taken() {
        let project = Project::new();
        let image = project.built("20240101t0000z", "15.1", 1);
        let every = Patience::MACHINE.every;
        // The hop pushed to a machine of 20230101t0000z that answers, after
        // the push, `lingers` times with the version before, twice not at
        // all as it starts again, once on trial, then marked good
        // -- asked within `settling`: what it said, and how long it
        // was waited for.
        let waited = |lingers: u32, settling: Duration| {
            let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
            machine.state.borrow_mut().lingers = lingers;
            let place = project.place();
            let keys = project.keys();
            let clock = Moved::new();
            let answered = published(
                &Asked {
                    place: &place,
                    image: Image::Finished(&image),
                    keys: &keys,
                    key: &project.key,
                    patience: Patience {
                        settling,
                        every,
                        rejoining: Patience::MACHINE.rejoining,
                    },
                    clock: &clock,
                    planned: false,
                    on_quorum: OnQuorum::Kept,
                },
                &machine,
                &Output::new(false),
            )
            .map_err(|error| atomos_error::said(error.as_ref()));
            (answered, clock.passed())
        };
        let unsettled = |said: &str| {
            said.starts_with("the machine did not run 20240101t0000z, marked good")
                && said.ends_with("last, it runs 20240101t0000z, on trial")
        };
        // The least the clock tells, a step either side of a bound.
        let step = Duration::from_nanos(1);
        // Settled on the fourth question, three pauses in: taken where the
        // bound falls on that question, a step past it, and a pause past it,
        // and waited for no longer than it took.
        for settling in [3 * every, 3 * every + step, 4 * every] {
            assert_eq!(
                waited(0, settling),
                (Ok("20240101t0000z".to_owned()), 3 * every),
                "{settling:?}"
            );
        }
        // A bound a step short of that question: ended after the third,
        // with what the machine said last.
        let short = (3 * every)
            .checked_sub(step)
            .expect("a pause is longer than a step");
        let (short, passed) = waited(0, short);
        assert!(unsettled(&short.clone().expect_err("ended")), "{short:?}");
        assert_eq!(passed, 2 * every);
        // A machine that settles on the question after the bound: ended at
        // the bound, never asked past it.
        let (late, passed) = waited(1, 3 * every);
        assert!(unsettled(&late.clone().expect_err("ended")), "{late:?}");
        assert_eq!(passed, 3 * every);
    }

    #[test]
    fn a_version_is_held_to_its_record_and_its_db_certificate_before_anything_is_pushed() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let image = project.built("20240101t0000z", "13.1", 1);
        let certificate = project.keys().join("secure-boot-db.crt");
        let held = std::fs::read(&certificate).expect("the certificate");
        std::fs::remove_file(&certificate).expect("taken away");
        let refused = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("refused")
        );
        assert!(
            refused.contains("is held to the db certificate its machine enrols"),
            "{refused}"
        );
        std::fs::write(&certificate, held).expect("put back");
        std::fs::write(image.with_extension("root.raw"), b"another system").expect("changed");
        let refused = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("refused")
        );
        assert!(refused.contains("is not the file"), "{refused}");
        assert_eq!(machine.written(), []);
        // The machine's own writer: a hop its writer cannot take whole is said.
        let image = project.built("20240201t0000z", "13.1", 2);
        let failing = Answering(Verdict::Failed {
            said: "the slot is gone".to_owned(),
        });
        let place = project.place();
        let keys = project.keys();
        let failed = published(
            &Asked {
                place: &place,
                image: Image::Finished(&image),
                keys: &keys,
                key: &project.key,
                patience: Patience::MACHINE,
                clock: &Moved::new(),
                planned: false,
                on_quorum: OnQuorum::Kept,
            },
            &failing,
            &Output::new(false),
        )
        .expect_err("failed");
        let said = atomos_error::said(failed.as_ref());
        assert!(
            said.contains("gw could not write 20240201t0000z: the slot is gone"),
            "{said}"
        );
        // A writer that says it wrote another version than it was pushed.
        let other = Answering(Verdict::Written {
            version: "20991231t0000z".to_owned(),
        });
        let failed = published(
            &Asked {
                place: &place,
                image: Image::Finished(&image),
                keys: &keys,
                key: &project.key,
                patience: Patience::MACHINE,
                clock: &Moved::new(),
                planned: false,
                on_quorum: OnQuorum::Kept,
            },
            &other,
            &Output::new(false),
        )
        .expect_err("another");
        let said = atomos_error::said(failed.as_ref());
        assert!(
            said.contains("gw says it wrote 20991231t0000z, and 20240201t0000z was pushed"),
            "{said}"
        );
    }

    #[test]
    fn a_key_past_its_days_signs_nothing_and_nothing_is_pushed() {
        let today = Day::today();
        let project = Project::with_days(today.days_later(-30), today.days_later(-1));
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let image = project.built("20240101t0000z", "13.1", 1);
        let refused = project
            .published(&image, &machine)
            .expect_err("past its days");
        assert!(
            matches!(
                refused.downcast_ref::<Refusal>(),
                Some(Refusal::Expired { name, .. }) if name == "nick"
            ),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        assert_eq!(machine.written(), []);
    }

    #[test]
    fn a_machine_of_no_project_is_published_nothing() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        // An image built already, named as a test boots one.
        let place = reading::Place::File(project.at.join("gw.img"));
        let keys = project.keys();
        let image = project.built("20240101t0000z", "13.1", 1);
        let refused = published(
            &Asked {
                place: &place,
                image: Image::Finished(&image),
                keys: &keys,
                key: &project.key,
                patience: Patience::MACHINE,
                clock: &Moved::new(),
                planned: false,
                on_quorum: OnQuorum::Kept,
            },
            &machine,
            &Output::new(false),
        )
        .expect_err("no project");
        let said = atomos_error::said(refused.as_ref());
        assert_eq!(
            said,
            "a version is published to a machine of a project: name the machine's file"
        );
        assert_eq!(machine.written(), []);
    }

    #[test]
    fn a_machine_by_stick_or_without_a_vault_is_pushed_nothing() {
        // Decision 0098: a machine that takes its versions by stick alone
        // has nothing to push to; one without a vault has no key to answer
        // with, and runs no receiver.
        for (written, said) in [
            (
                "networks:\n  - network: lan\n    role: provider\nusers:\n  - name: nick\n    service: false\n\
                 vault:\n  unlock: passphrase\nupdates:\n  reachable_from: []\nacknowledge:\n  - \
                 warning: updates-by-stick-alone\n    because: nobody reaches this machine\n",
                "gw takes its versions by an installer stick alone -- no network reaches its \
                 receiver (updates.reachable_from) -- and nothing is pushed to it",
            ),
            (
                "networks:\n  - network: lan\nusers:\n  - name: nick\n    service: false\nupdates:\n  \
                 reachable_from: [lan]\n",
                "gw has no vault to give its receiver the key its project made for it, so it runs \
                 no receiver, and nothing is pushed to it: update it by its installer stick",
            ),
        ] {
            let project = Project::new();
            std::fs::write(project.at.join("gw.atomos.yaml"), written).expect("the machine");
            atomos_config::recommended::write(&project.at).expect("its choices written");
            let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
            let image = project.built("20240101t0000z", "13.1", 1);
            let refused = project.published(&image, &machine).expect_err("refused");
            assert_eq!(atomos_error::said(refused.as_ref()), said);
            let read = crate::reading::resolution(&project.at.join("atomos.project.yaml"))
                .expect("the project reads");
            let unaccepted = super::pinned(&read, "gw").map(|_| ()).expect_err("none");
            assert_eq!(atomos_error::said(unaccepted.as_ref()), said);
            assert_eq!(machine.written(), []);
        }
        // A class: its devices would share the key, and none is pushed to.
        let project = Project::new();
        let file = project.at.join("atomos.project.yaml");
        let text = std::fs::read_to_string(&file).expect("the project");
        // A class provides nothing here, and runs no plane: the project is
        // an image project.
        std::fs::write(
            &file,
            text.replace("instances: one", "instances: many")
                .replace("plane: gw\n", ""),
        )
        .expect("a class");
        std::fs::write(
            project.at.join("gw.atomos.yaml"),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("the class");
        atomos_config::recommended::write(&project.at).expect("its choices written");
        let read = crate::reading::resolution(&file).expect("the project reads");
        let refused = super::pinned(&read, "gw").map(|_| ()).expect_err("none");
        assert!(
            atomos_error::said(refused.as_ref())
                .starts_with("gw is a class, whose devices would answer with one key between them"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    #[test]
    fn a_machine_is_taken_by_the_key_its_project_made_and_by_no_other() {
        let project = Project::new();
        let file = project.at.join("atomos.project.yaml");
        let keys = crate::material::beside(&file);
        let public = keys.join("receiver-gw.pem");
        let read = crate::reading::resolution(&file).expect("the project reads");
        // Not made yet: said, with what makes it.
        let unmade = super::pinned(&read, "gw").map(|_| ()).expect_err("unmade");
        assert!(
            atomos_error::said(unmade.as_ref()).starts_with(&format!(
                "reading {}, the public half of the key {} made for gw's receiver, which it is \
                 taken by alone: `atomos build` of gw makes it",
                public.display(),
                file.display()
            )),
            "{}",
            atomos_error::said(unmade.as_ref())
        );
        std::fs::create_dir_all(&keys).expect("the project's keys");
        let (_, made) = atomos_cryptography::tls::Identity::generated().expect("a key");
        std::fs::write(&public, &made).expect("written");
        assert_eq!(
            super::pinned(&read, "gw").expect("taken"),
            atomos_cryptography::tls::Pin::read(&made).expect("a pin")
        );
        std::fs::write(&public, "ssh-ed25519 AAAAkey gw\n").expect("written");
        let other = super::pinned(&read, "gw")
            .map(|_| ())
            .expect_err("another kind");
        assert!(
            atomos_error::said(other.as_ref()).starts_with(&format!(
                "{} is not the one public key the build writes: `atomos key rotate receiver \
                 --of gw` makes the key anew",
                public.display()
            )),
            "{}",
            atomos_error::said(other.as_ref())
        );
    }

    #[test]
    fn a_version_built_here_is_built_once_the_machine_is_settled_and_a_failed_build_pushes_nothing()
    {
        // Built as `atomos install` builds one: here, from settings that
        // bind a network the image does not declare, so the build stops at
        // the binding and says why.
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let place = project.place();
        let keys = project.keys();
        let settings = project.at.join("gw.settings.yaml");
        std::fs::write(
            &settings,
            "hostname: gw\nnetworks:\n  - network: lan\n    socket: pci-0000:00:10.0\n    \
             tagged: false\n  - network: nowhere\n    socket: pci-0000:00:11.0\n    tagged: \
             false\n",
        )
        .expect("written");
        let assigned = crate::assignment::alone(&place, Some(&settings)).expect("it names gw");
        let into = project.at.join("built");
        // The programs its modules run -- the keyring of a vault that opens
        // at boot among them -- read before anything else: one stand-in for
        // each, as the build stops first -- a static program for x86-64
        // with nothing in it, as the one writer of a test's ELF files makes
        // one.
        let program = project.at.join("a-program");
        let header = atomos_testkit::elf::Builder::new()
            .file_type(2)
            .statically_linked()
            .bytes();
        std::fs::write(&program, header).expect("written");
        let every = atomos_testkit::programs::laid(
            &project.at.join("programs"),
            atomos_programs::beside()
                .into_iter()
                .map(|each| (each.name, program.as_path())),
        );
        let building = crate::program::Where {
            output: Some(&into),
            keys: Some(&keys),
            programs: crate::shipped::Directory::named(&every),
            ..crate::program::Where::default()
        };
        let refused = published(
            &Asked {
                place: &place,
                image: Image::Built {
                    machine: assigned,
                    building: &building,
                    yes: true,
                },
                keys: &keys,
                key: &project.key,
                patience: Patience::MACHINE,
                clock: &Moved::new(),
                planned: false,
                on_quorum: OnQuorum::Kept,
            },
            &machine,
            &Output::new(false),
        )
        .expect_err("no settings");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("the settings bind nowhere, and this image declares no network"),
            "{said}"
        );
        assert_eq!(machine.written(), []);
    }

    /// [`Machine`], reached `after` times and then no more.
    struct Away<'a> {
        machine: &'a Machine,
        after: u32,
    }

    impl Link for Away<'_> {
        fn report(&self) -> Result<Vec<u8>, Error> {
            let reached = self.machine.state.borrow().written.len();
            anyhow::ensure!(
                u32::try_from(reached).unwrap_or(u32::MAX) < self.after,
                "no route to the machine"
            );
            self.machine.report()
        }

        fn push(&self, files: &dyn Files) -> Result<Verdict, Error> {
            self.machine.push(files)
        }
    }

    /// A machine settled on an old version, whose writer answers each push
    /// with the verdict it holds.
    struct Answering(Verdict);

    impl Link for Answering {
        fn report(&self) -> Result<Vec<u8>, Error> {
            Ok(Report {
                project: "office".to_owned(),
                machine: "gw".to_owned(),
                version: "20230101t0000z".to_owned(),
                root_hash: [3; 32],
                boot: Boot::Good,
                minimum: None,
                admission: Admission::None,
                rejoin: Rejoin::None,
            }
            .text()
            .into_bytes())
        }

        fn push(&self, _: &dyn Files) -> Result<Verdict, Error> {
            Ok(self.0.clone())
        }
    }

    /// An approval held back by `atomos approve` made complete, as it puts
    /// it in place: the manifest published kept beside as the one before,
    /// the one held back put in its place, and `approval` beside it, named
    /// by its statement. Answers the statement.
    fn approved_in(store: &Path, approval: &[u8]) -> [u8; 32] {
        let planned = std::fs::read(store.join(super::store::PLANNED)).expect("held back");
        let statement = atomos_cryptography::digest::content(&planned);
        super::store::kept_before(store).expect("kept before");
        // Over the manifest published, as `atomos approve` puts it.
        moved(
            Name::path(&store.join(super::store::PLANNED)),
            Name::path(&store.join(super::store::MANIFEST)),
            Existing::Replaced,
        )
        .expect("put in place");
        std::fs::write(
            store.join(atomos_update::source::Request::Approval { statement }.file()),
            approval,
        )
        .expect("written");
        statement
    }

    #[test]
    fn a_publication_wanting_more_than_its_count_is_held_back_and_pushed_unchanged_once_approved() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        // What was published before declared anna alone: this version
        // grants nick -- the recovery key's, going from one to two -- and
        // removes anna, so it is held back and nothing pushed.
        let anna = Administrator {
            name: "anna".to_owned(),
            ..project.administrators[0].clone()
        };
        let store = project.store();
        std::fs::create_dir_all(&store).expect("made");
        let held = atomos_update::manifest::Held {
            bytes: 1,
            sha256: [1; 32],
        };
        let before = atomos_update::manifest::Manifest {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: "20230101t0000z".to_owned(),
            requires: None,
            root_hash: [3; 32],
            system: held,
            verity: held,
            uki: held,
            requirements: atomos_hardware::requirements::Requirements::default(),
            expires: Day::today().days_later(30),
            declared: atomos_update::manifest::Declared::administrators(vec![anna]),
        }
        .signed(&project.key)
        .expect("signed");
        std::fs::write(store.join(super::store::MANIFEST), &before).expect("written");
        let image = project.built("20240101t0000z", "13.1", 1);
        let waiting = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("held back")
        );
        assert!(
            waiting.contains("20240101t0000z of gw is held back until an approval names its acts"),
            "{waiting}"
        );
        assert_eq!(machine.written(), []);
        assert!(store.join(super::store::PLANNED).is_file());
        assert_eq!(
            std::fs::read_to_string(store.join(super::store::MANIFEST)).expect("published"),
            before,
            "the manifest published before stays until the approval is complete"
        );
        // Run again before it is approved: held back still, nothing signed
        // anew and nothing pushed.
        let planned = std::fs::read(store.join(super::store::PLANNED)).expect("held back");
        let again = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("held back")
        );
        assert!(again.contains("is held back until an approval"), "{again}");
        assert_eq!(
            std::fs::read(store.join(super::store::PLANNED)).expect("held back"),
            planned
        );
        assert_eq!(machine.written(), []);
        // Approved: pushed under the manifest approved, its statement
        // unchanged, and the approval handed over as the writer asks.
        let statement = approved_in(&store, b"atomos-brake-approval\n");
        assert_eq!(
            project.published(&image, &machine).expect("pushed"),
            "20240101t0000z"
        );
        assert_eq!(machine.written(), [("20240101t0000z".to_owned(), None)]);
        assert_eq!(
            machine.state.borrow().approvals,
            [Some(b"atomos-brake-approval\n".to_vec())]
        );
        assert_eq!(
            atomos_cryptography::digest::content(
                &std::fs::read(store.join(super::store::MANIFEST)).expect("published")
            ),
            statement
        );
        assert_eq!(
            std::fs::read_to_string(store.join(super::store::BEFORE)).expect("kept before"),
            before
        );
    }

    #[test]
    fn a_planned_publication_is_held_back_and_a_record_that_does_not_read_pushes_nothing() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        let image = project.built("20240101t0000z", "13.1", 1);
        // Planned: held back though a lone administrator's publication is
        // counted alone, recorded as planned.
        let waiting = format!(
            "{:#}",
            project
                .publishing(&image, &machine, true, &Moved::new())
                .expect_err("planned")
        );
        assert!(
            waiting.contains("is held back until an approval"),
            "{waiting}"
        );
        assert!(project.store().join(super::store::PLANNED).is_file());
        assert_eq!(machine.written(), []);
        // A record of the brake that does not read: refused before anything
        // is signed or pushed -- a publication is recorded before it is.
        std::fs::remove_file(project.store().join(super::store::PLANNED)).expect("taken away");
        let records = crate::brake::records(&project.file());
        std::fs::create_dir_all(&records).expect("made");
        std::fs::write(records.join("gw.record"), "not a record\n").expect("spoilt");
        let refused = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("unrecorded")
        );
        assert!(refused.contains("gw.record"), "{refused}");
        assert!(!project.store().join(super::store::MANIFEST).exists());
        assert_eq!(machine.written(), []);
    }

    #[test]
    fn a_publication_its_count_blocks_is_pushed_and_recorded_as_blocked_and_no_approval_handed() {
        use atomos_brake::class::Class;
        use atomos_brake::ledger::{Acted, Block, Outcome, Record};
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
        // Five publications by nick in the last hour, the most a lone
        // administrator's hour holds: the sixth passes its limit.
        let file = project.file();
        let mut ledger = crate::brake::record(&file, "gw").expect("none yet");
        for n in 0..5u8 {
            ledger
                .append(
                    crate::brake::now(),
                    Record::Act(Acted {
                        class: Class::Publications,
                        actor: "nick".to_owned(),
                        weight: 1,
                        objects: vec![format!("2026120{n}t0000z")],
                        statement: [n; 32],
                        outcome: Outcome::Executed,
                    }),
                )
                .expect("appended");
        }
        crate::brake::keep(&file, "gw", &ledger).expect("kept");
        let image = project.built("20240101t0000z", "13.1", 1);
        // Pushed all the same, so that the machine blocks it and says so --
        // this one of the test's own does not brake -- with no approval to
        // hand over; recorded as blocked, which every run alerts of first.
        project.published(&image, &machine).expect("pushed");
        assert_eq!(machine.written().len(), 1);
        assert_eq!(machine.state.borrow().approvals, [None]);
        let recorded = crate::brake::record(&file, "gw").expect("recorded");
        assert_eq!(
            recorded
                .entries()
                .last()
                .and_then(|entry| entry.acted())
                .map(|acted| (acted.class, acted.outcome.clone())),
            Some((Class::Publications, Outcome::Blocked(Block::Count)))
        );
        let alerts = crate::brake::alerts(&file, &crate::brake::now());
        assert!(
            alerts[0].starts_with("gw: 1 publications by nick blocked until approved"),
            "{alerts:?}"
        );
    }
}
