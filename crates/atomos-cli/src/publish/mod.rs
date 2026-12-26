// SPDX-License-Identifier: Apache-2.0

//! `atomos publish` without a Management Server (decision 0098): a
//! machine's new version built here, or a finished build of it, signed
//! with an administrator's key and pushed to the machine itself, hop by
//! hop along its chain of generations, each hop proven before the next.
//!
//! The machine is checked twice to be the one meant: its report is read
//! first, and says the project and the machine the version is for --
//! nothing is pushed to a machine that says otherwise -- and its writer
//! refuses a manifest signed for another machine's name. The report is
//! read again after each hop, until the machine runs the version, proven
//! by the root hash `atomos-init` verified and marked good, within
//! [`Patience`]: only then is the next hop pushed. A machine that wrote
//! the hop and restarts into it later than the patience reaches -- in a
//! maintenance window, or as a desktop's person allows (M9.63) -- ends the
//! run there, said "written, restarts at", which is no failure: the
//! publication is run again after the restart, as one cut off is. A run
//! that is cut off is run again, and goes on where the machine is: a hop
//! the machine settled on is not pushed again, one it is still trying or
//! has written and not yet restarted into is waited for, and one it wrote
//! in part it cleared, and is pushed whole.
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

pub(crate) mod link;
mod receiver;
pub(crate) mod store;

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Error};
use atomos_output::Output;
use atomos_update::manifest::VALID_DAYS;
use atomos_update::push::Verdict;
use atomos_update::report::{Boot, Pending, Report};
use atomos_update::restart::Restarts;
use atomos_vault::administrator::{Day, PrivateKey};

use self::link::Link;
use self::store::{Hop, Store};
use crate::{install, reading, vault};

/// How long a hop is waited for, and how often the machine is asked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Patience {
    /// The longest the machine is given to run a version it was pushed,
    /// proven and marked good: a start, the trial window, and a start
    /// again where it falls back.
    pub(crate) settling: Duration,
    /// How long between two questions.
    pub(crate) every: Duration,
}

impl Patience {
    /// What a machine is given: an hour -- its trial window is a quarter of
    /// one -- asked every quarter of a minute.
    pub(crate) const MACHINE: Self = Self {
        settling: Duration::from_secs(3600),
        every: Duration::from_secs(15),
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
        programs: crate::program::given(&arguments.programs)?,
        manual: arguments.manual.as_ref(),
        desktop: arguments.desktop.as_ref(),
        cache: arguments.cache.as_ref(),
        keys: arguments.keys.as_ref(),
        settings: arguments.settings.as_ref(),
        ..crate::program::Where::default()
    };
    let asked = Asked {
        place,
        image: arguments.image.as_deref().map_or(
            Image::Built {
                building: &building,
                yes,
            },
            Image::Finished,
        ),
        keys: &keys,
        key: &key,
        patience: Patience::MACHINE,
        planned: arguments.planned,
    };
    published(&asked, &link, output).map(|_| ())
}

/// The version a publication pushes.
pub(crate) enum Image<'a> {
    /// A finished build, at its UKI.
    Finished(&'a Path),
    /// Built here first, as `atomos install` builds one, asking without a
    /// person where `yes` says so.
    Built {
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
    /// Whether each hop's manifest is held back until `atomos approve`
    /// approves it (decision 0097).
    pub(crate) planned: bool,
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
fn pinned(project: &Path, name: &str) -> Result<atomos_cryptography::tls::Pin, Error> {
    use atomos_config::schema::vault::{receiver_entry, receiver_public_file};
    let (config, _) = reading::assembled(project, name)?;
    pushable(&config, name)?;
    let file = crate::material::beside(project).join(receiver_public_file(name));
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
            "{} is not the one public key the build writes: `atomos vault rotate {}` makes the \
             key anew",
            file.display(),
            receiver_entry(name)
        )
    })
}

/// The name of the owner whose key `key` is, among those the project at
/// `project` admits with `full` (decision 0096), on a day it signs on.
///
/// # Errors
///
/// A key no owner of the project holds, or one past its days.
fn signer(project: &Path, key: &PrivateKey) -> Result<String, Error> {
    let public = key
        .public()
        .context("the public half of the administrator's key")?;
    let owners = crate::admin::owners(project)?;
    let administrator = owners
        .iter()
        .find(|administrator| administrator.key == public)
        .with_context(|| {
            format!(
                "the administrator key is no owner's {} admits, and a machine takes a version \
                 only as one of the project's owners signed it: publishing a version is \
                 `full`'s (decision 0096), which `atomos admin add --right full` grants",
                project.display()
            )
        })?;
    administrator
        .signs_on(Day::of(std::time::SystemTime::now()))
        .with_context(|| format!("{}'s key", administrator.name))?;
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
    let read = crate::admin::read(project)?;
    let project_name = read.name.value.clone();
    let administrator = signer(project, asked.key)?;
    let (config, _) = reading::assembled(project, name)?;
    pushable(&config, name)?;
    let waiting = Waiting {
        link,
        patience: asked.patience,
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
    let store = Store::at(asked.keys.join(store::DIRECTORY), store::LOCK_WAIT)?;
    // The machine first: the one meant, and settled on what it runs.
    let mut report = link::reported(link)?;
    held_to(&report, (&project_name, name))?;
    let running = report.version.clone();
    if !report.settled_on(&running) {
        output.note(&format!(
            "{name} runs {running}, not yet proven and marked good: waited for"
        ));
        report = waiting.settled(&running)?.report;
    }
    let uki = match &asked.image {
        Image::Finished(uki) => uki.to_path_buf(),
        Image::Built { building, yes } => install::image(asked.place, building, *yes, output)?,
    };
    let keys = asked.keys.to_path_buf();
    let uki = install::finished::verified(asked.place, &uki, Some(&keys), output)?;
    let target = store.keep(&uki)?;
    // A run cut off after its last hop, run again: done once that settled.
    if report.version == target.version {
        output.note(&format!(
            "{name} runs {} already, proven and marked good: nothing is pushed",
            target.version
        ));
        return Ok(target.version);
    }
    let hops = store::chain(&store.kept()?, &report.version, &target.version)?;
    // Each hop newer than what runs, and each the next once the one
    // before settled (`store::chain`).
    let deadlines = config
        .published
        .as_ref()
        .map(deadlines_of)
        .context("the machine's project admits no administrator who signs a version")?;
    let publishing = Publishing {
        project,
        whose: (&project_name, name),
        administrator: &administrator,
        key: asked.key,
        planned: asked.planned,
        deadlines,
    };
    for hop in &hops {
        // Written by a run before, and not yet restarted into: waited for,
        // never pushed again.
        if report
            .pending
            .as_ref()
            .map(|pending| pending.version.as_str())
            == Some(&hop.version)
        {
            output.note(&format!(
                "{name} has {} written already, and restarts into it: not pushed again",
                hop.version
            ));
        } else {
            pushed(&store, &publishing, hop, link, output)?;
        }
        let settled = waiting.settled(&hop.version)?;
        report = settled.report;
        held_to(&report, (&project_name, name))?;
        if let Some(pending) = settled.written {
            output.note(&written(name, &pending));
            return Ok(hop.version.clone());
        }
    }
    output.note(&format!(
        "{name} runs {}, proven and marked good",
        target.version
    ));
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
    /// The administrator who signs, by name.
    administrator: &'a str,
    /// Their key.
    key: &'a PrivateKey,
    /// Whether each hop is held back until approved.
    planned: bool,
    /// The project's deadlines, which each hop's manifest is signed with.
    deadlines: atomos_update::deadline::Deadlines,
}

/// What each version published here fixes, as the deadline is derived
/// from it (M9.63): ordinary, until the image's dossier (M17.28) hands
/// [`atomos_update::deadline::of`] whether a version fixes a finding the
/// one urgency predicate holds (findingsmodel's `urgent()`) -- no second
/// reading of a feed here (debianexit item 4).
const URGENCY: atomos_update::deadline::Urgency = atomos_update::deadline::Urgency::Ordinary;

/// The deadlines `config`'s project writes, in seconds.
fn deadlines_of(
    published: &atomos_config::schema::update::Published,
) -> atomos_update::deadline::Deadlines {
    atomos_update::deadline::Deadlines {
        ordinary: published.deadlines.restart_within.seconds(),
        exploited: published.deadlines.restart_within_exploited.seconds(),
    }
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
    let today = Day::of(std::time::SystemTime::now());
    let held = |file: &str| -> Result<Option<Vec<u8>>, Error> {
        Ok(crate::brake::manifest_in(directory, file)?
            .filter(|(_, signed)| {
                let manifest = &signed.manifest;
                (manifest.project.as_str(), manifest.machine.as_str()) == (project_name, machine)
                    && manifest.version == hop.version
                    && manifest.requires == hop.requires
                    && manifest.expires >= today
            })
            .map(|(bytes, _)| bytes))
    };
    if let Some(bytes) = held(store::MANIFEST)? {
        return Ok(bytes);
    }
    let waiting = || {
        format!(
            "{} of {machine} is held back until an approval names its acts: `atomos approve \
             --machine {machine}` shows them and signs, and `atomos publish` pushes it once the \
             approval is complete -- nothing is pushed before",
            hop.version
        )
    };
    anyhow::ensure!(held(store::PLANNED)?.is_none(), "{}", waiting());
    let deadline =
        atomos_update::deadline::of(jiff::Timestamp::now(), publishing.deadlines, URGENCY);
    let manifest = store.described(
        publishing.whose,
        hop,
        (today.days_later(VALID_DAYS), deadline),
    )?;
    let signed = manifest
        .signed(publishing.key)
        .context("signing the version's manifest")?;
    let before = crate::brake::manifest_in(directory, store::MANIFEST)?;
    // Recorded before it is pushed: a publication that fails after is
    // counted once too often, never once too few.
    let counted = crate::brake::counted(
        (publishing.project, machine),
        (
            before.as_ref().map(|(_, before)| &before.manifest.declared),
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

/// What a publication says of a hop the machine wrote and restarts into
/// later: when, and that it goes on once run again after.
fn written(name: &str, pending: &Pending) -> String {
    let when = match pending.restarts {
        Restarts::At(at) => format!("restarts at {at} in its maintenance window"),
        Restarts::Session => "restarts as its person allows".to_owned(),
    };
    format!(
        "{name}: {} written, {when}, by its deadline {} at the latest -- run atomos publish \
         again after it to go on",
        pending.version, pending.deadline.at
    )
}

impl Waiting<'_> {
    /// The machine's report once it runs `version`, proven and marked
    /// good, asked within its patience -- or once it says it wrote it and
    /// restarts into it later than the patience reaches: at once where its
    /// window opens after it, at its end where a desktop's person decides.
    /// A machine that cannot be reached meanwhile is starting again, and
    /// answers with the same receiver's key once it is back; one that runs
    /// another version, marked good, after it was away, fell back.
    ///
    /// # Errors
    ///
    /// It fell back, or did not settle in time.
    fn settled(&self, version: &str) -> Result<Settled, Error> {
        let deadline = Instant::now() + self.patience.settling;
        let mut away = false;
        loop {
            let reported = link::reported(self.link);
            let (last, written) = match reported {
                Ok(report) if report.settled_on(version) => {
                    return Ok(Settled {
                        report,
                        written: None,
                    });
                }
                Ok(report) => {
                    if report.version == version {
                        away = true;
                    } else if away && report.boot == Boot::Good && report.proven {
                        anyhow::bail!(
                            "{} fell back to {}: {version} did not complete a start -- its \
                             journal says why",
                            report.machine,
                            report.version
                        );
                    }
                    let last = format!(
                        "it runs {}, {} and {}",
                        report.version,
                        if report.proven {
                            "proven"
                        } else {
                            "not proven"
                        },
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
            let out_of_patience = Instant::now() + self.patience.every > deadline;
            if let Some((report, pending)) = written {
                let beyond = match pending.restarts {
                    Restarts::At(at) => {
                        let left = deadline.saturating_duration_since(Instant::now());
                        jiff::SignedDuration::try_from(left)
                            .ok()
                            .and_then(|left| jiff::Timestamp::now().checked_add(left).ok())
                            .is_none_or(|end| at > end)
                    }
                    Restarts::Session => out_of_patience,
                };
                if beyond {
                    return Ok(Settled {
                        report,
                        written: Some(pending),
                    });
                }
            }
            anyhow::ensure!(
                !out_of_patience,
                "the machine did not run {version}, proven and marked good, within {} minutes; \
                 last, {last}",
                self.patience.settling.as_secs() / 60
            );
            self.output.note(&format!("Waiting for {version}: {last}"));
            #[expect(
                clippy::disallowed_methods,
                reason = "the interval between two questions to a machine across the network, which \
                          restarts into the new version and says nothing when it has: it is asked \
                          again"
            )]
            std::thread::sleep(self.patience.every);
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
    use std::io::Read as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use anyhow::Error;
    use atomos_output::Output;
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    use atomos_testkit::timeout::Timeout;
    use atomos_update::manifest::Part;
    use atomos_update::push::{Files, Verdict};
    use atomos_update::report::{Boot, Pending, Report};
    use atomos_update::restart::Restarts;
    use atomos_vault::administrator::{Administrator, Day, PrivateKey};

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
        /// The version it runs, and whether it is proven.
        version: String,
        proven: bool,
        /// Whether that version is on trial.
        boot: Boot,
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
        /// When it restarts into a version it writes: at once where none.
        restarts: Option<Restarts>,
        /// The version it wrote and has not restarted into.
        pending: Option<String>,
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
    }

    /// A machine of the test's own.
    struct Machine {
        administrators: Vec<Administrator>,
        state: RefCell<State>,
    }

    impl Machine {
        /// `gw` of `office`, running `version`, proven and marked good.
        fn running(administrators: Vec<Administrator>, version: &str) -> Self {
            Self {
                administrators,
                state: RefCell::new(State {
                    said: ("office".to_owned(), "gw".to_owned()),
                    named: "gw".to_owned(),
                    version: version.to_owned(),
                    proven: true,
                    boot: Boot::Good,
                    before: None,
                    fails: false,
                    away: 0,
                    lingers: 0,
                    unreachable: false,
                    restarts: None,
                    pending: None,
                    written: Vec::new(),
                    approvals: Vec::new(),
                    store: None,
                    held: Vec::new(),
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
            if let Some(before) = state.before.clone().filter(|_| state.lingers > 0) {
                state.lingers -= 1;
                return Ok(Report {
                    project: state.said.0.clone(),
                    machine: state.said.1.clone(),
                    version: before,
                    proven: true,
                    root_hash: [3; 32],
                    boot: Boot::Good,
                    minimum: None,
                    pending: None,
                }
                .text()
                .into_bytes());
            }
            if state.away > 0 {
                state.away -= 1;
                anyhow::bail!("the machine is starting again");
            }
            let said = Report {
                project: state.said.0.clone(),
                machine: state.said.1.clone(),
                version: state.version.clone(),
                proven: state.proven,
                root_hash: [3; 32],
                boot: state.boot,
                minimum: None,
                pending: state.pending.clone().map(|version| Pending {
                    version,
                    deadline: atomos_update::deadline::Deadline {
                        at: jiff::Timestamp::constant(1_798_761_600, 0),
                        urgency: atomos_update::deadline::Urgency::Ordinary,
                    },
                    restarts: state.restarts.unwrap_or(Restarts::Session),
                }),
            }
            .text();
            // Said on trial once; then it starts with no unit failed, or falls
            // back to the version before.
            if state.boot == Boot::OnTrial {
                if state.fails {
                    state.version = state.before.clone().unwrap_or_default();
                    state.away = 1;
                }
                state.boot = Boot::Good;
            }
            Ok(said.into_bytes())
        }

        fn push(&self, files: &dyn Files) -> Result<Verdict, Error> {
            let mut state = self.state.borrow_mut();
            if let Some(store) = state.store.clone() {
                let held = Store::at(store, Duration::ZERO).is_err();
                state.held.push(held);
            }
            let statement = atomos_cryptography::digest::sha256(files.manifest());
            state.approvals.push(files.approval(&statement));
            let signed = atomos_update::manifest::read(files.manifest())?;
            let settings = atomos_update::settings::Settings {
                project: state.said.0.clone(),
                machine: state.named.clone(),
                restart: None,
                timezone: None,
            };
            let judged = atomos_update::judged::judged(
                &signed,
                &atomos_update::verifier::Ed25519 {
                    administrators: &self.administrators,
                },
                (
                    &settings,
                    atomos_update::judged::Running {
                        version: Some(&state.version),
                        root_hash: &[0; 32],
                        floor: None,
                        // A machine that carries what it is pushed: the
                        // hardware it has as its version proves it.
                        hardware: None,
                        proven: Some(&signed.manifest.requirements.minimum),
                    },
                ),
                Day::of(std::time::SystemTime::now()),
            );
            if let Err(refused) = judged {
                return Ok(Verdict::Refused {
                    said: atomos_error::said(&refused),
                });
            }
            let manifest = &signed.manifest;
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
                files.part(part)?.read_to_end(&mut bytes)?;
                if atomos_cryptography::digest::sha256(&bytes) != held.sha256 {
                    return Ok(Verdict::Failed {
                        said: format!("{part:?} is not its manifest's"),
                    });
                }
            }
            state
                .written
                .push((manifest.version.clone(), manifest.requires.clone()));
            if state.restarts.is_some() {
                state.pending = Some(manifest.version.clone());
                return Ok(Verdict::Written {
                    version: manifest.version.clone(),
                });
            }
            state.before = Some(state.version.clone());
            state.version = manifest.version.clone();
            state.boot = Boot::OnTrial;
            state.away = 2;
            Ok(Verdict::Written {
                version: manifest.version.clone(),
            })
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
    /// receiver answers with the key its project made.
    const MACHINE: &str = "networks:\n  - network: lan\n    role: provider\nusers:\n  - name: \
                           nick\n    service: false\nvault:\n  unlock: passphrase\n";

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
            let today = Day::of(std::time::SystemTime::now());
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
            std::fs::write(
                at.join("atomos.project.yaml"),
                format!(
                    "name: office\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
                     Europe/Berlin\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
                     vlan: 10\n    internet: none\nmachines:\n  - name: gw\n    instances: \
                     one\nplane: gw\nproprietary: true\nretention:\n  security_evidence: \
                     90d\nupdates:\n  restart_within: 7d\n  restart_within_exploited: \
                     2d\nadministrators:\n{}",
                    entry(&record, &key, "full")
                ),
            )
            .expect("a project");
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

        /// A finished build of `gw` of `version`, its root laid from `release`:
        /// a system of its own, `seed` its bytes, its verity partition, and a
        /// UKI whose command line names the two, it and its boot loader signed
        /// by the db key.
        fn built(&self, version: &str, release: &str, seed: u8) -> PathBuf {
            use crate::testing::enrolling::tests::{an_image, an_image_saying};
            let system: Vec<u8> = (0..4 * 4096u32)
                .map(|n| u8::try_from(n % 251).unwrap_or_default() ^ seed)
                .collect();
            let written = atomos_image::verity::write(&system, [7; 32], [9; 16]).expect("held");
            let keys = self.keys();
            let db = atomos_engine::secure_boot::Signer::new(
                &std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("the key"),
                &std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("its certificate"),
            )
            .expect("a signer");
            let uki = db
                .sign(an_image_saying(&written.verity.cmdline()))
                .expect("signed");
            let loader = db.sign(an_image()).expect("signed");
            let into = self.at.join("builds").join(version);
            std::fs::create_dir_all(&into).expect("made");
            let built = crate::install::finished::tests::a_build(
                &into,
                ("gw", "gw"),
                (&uki, [&system, &written.partition, &loader]),
                (version, release),
            );
            // The manifest the build signs beside its UKI, which declares
            // what the version carries.
            let held = |bytes: &[u8]| atomos_update::manifest::Held {
                bytes: u64::try_from(bytes.len()).unwrap_or_default(),
                sha256: atomos_cryptography::digest::sha256(bytes),
            };
            let proof = atomos_update::proof::of_a_build(
                ("office", "gw"),
                version,
                [0; 32],
                (
                    [held(&system), held(&written.partition), held(&uki)],
                    atomos_hardware::requirements::Requirements::default(),
                ),
                &atomos_update::manifest::Declared::administrators(self.administrators.clone()),
                Day::of(std::time::SystemTime::now()),
            )
            .signed(&self.key)
            .expect("signed");
            std::fs::write(built.with_extension(crate::placing::PROOF), proof).expect("written");
            built
        }

        /// `atomos publish` of the build at `image` to `machine`, which is
        /// waited for until it settles within [`Timeout::Answer`].
        fn published(&self, image: &Path, machine: &Machine) -> Result<String, Error> {
            self.publishing(image, machine, false, Timeout::Answer.duration())
        }

        /// [`Project::published`], held back as a plan where `planned`, the
        /// machine waited for to settle within `settling`. The patience is
        /// the product's, on the clock by design: a publication that is to
        /// settle is given a category, which a loaded machine's run queue
        /// does not outlast (§5d rule 35); one that is never to settle a
        /// short patience, which load only ends sooner.
        fn publishing(
            &self,
            image: &Path,
            machine: &Machine,
            planned: bool,
            settling: Duration,
        ) -> Result<String, Error> {
            let place = self.place();
            let keys = self.keys();
            published(
                &Asked {
                    place: &place,
                    image: Image::Finished(image),
                    keys: &keys,
                    key: &self.key,
                    patience: Patience {
                        settling,
                        every: Duration::from_millis(1),
                    },
                    planned,
                },
                machine,
                &Output::new(false),
            )
        }
    }

    #[test]
    fn a_version_is_pushed_and_waited_for_until_the_machine_runs_it_proven_and_good() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
        // Asked once more before it starts again: still the version before.
        machine.state.borrow_mut().lingers = 1;
        let image = project.built("20240101T0000Z", "trixie", 1);
        assert_eq!(
            project.published(&image, &machine).expect("published"),
            "20240101T0000Z"
        );
        assert_eq!(machine.written(), [("20240101T0000Z".to_owned(), None)]);
        let state = machine.state.borrow().clone();
        assert_eq!(
            (state.version.as_str(), state.boot),
            ("20240101T0000Z", Boot::Good)
        );
        // Kept beside the machine's keys, whole, and nothing staged left.
        let store = Store::at(project.keys().join("published"), super::store::LOCK_WAIT)
            .expect("the store");
        assert_eq!(
            store
                .kept()
                .expect("listed")
                .iter()
                .map(|kept| (kept.version.as_str(), kept.release.as_str()))
                .collect::<Vec<_>>(),
            [("20240101T0000Z", "trixie")]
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
        assert_eq!(names, ["20240101T0000Z", "lock", "manifest"]);
        drop(store);
        // Published again -- a run cut off after its last hop, run again --:
        // done, and nothing pushed.
        assert_eq!(
            project.published(&image, &machine).expect("published"),
            "20240101T0000Z"
        );
        assert_eq!(machine.written().len(), 1);
        // An older version than the machine runs: refused here, nothing pushed.
        let older = project.built("20230601T0000Z", "trixie", 2);
        let refused = format!(
            "{:#}",
            project.published(&older, &machine).expect_err("older")
        );
        assert!(
            refused.contains("which is not older than 20230601T0000Z"),
            "{refused}"
        );
        assert_eq!(machine.written().len(), 1);
    }

    #[test]
    fn a_machine_a_generation_behind_and_more_is_pushed_each_barrier_and_each_proven_first() {
        let project = Project::new();
        let first = Machine::running(project.administrators.clone(), "20230101T0000Z");
        // Published to the first machine as each generation comes: its
        // barriers kept, and what is between them taken away.
        for (version, release, seed) in [
            ("20240101T0000Z", "trixie", 1),
            ("20240201T0000Z", "trixie", 2),
            ("20250101T0000Z", "forky", 3),
            ("20250201T0000Z", "forky", 4),
        ] {
            let image = project.built(version, release, seed);
            project.published(&image, &first).expect("published");
        }
        assert_eq!(
            first.written(),
            [
                ("20240101T0000Z".to_owned(), None),
                ("20240201T0000Z".to_owned(), None),
                (
                    "20250101T0000Z".to_owned(),
                    Some("20240101T0000Z".to_owned())
                ),
                (
                    "20250201T0000Z".to_owned(),
                    Some("20240101T0000Z".to_owned())
                ),
            ]
        );
        // A machine installed long before, of the first generation, is pushed
        // the newest of a third: each barrier in turn, signed again, each
        // waited for -- and a hop out of turn is one the machine itself
        // refuses.
        let behind = Machine::running(project.administrators.clone(), "20230601T0000Z");
        behind.state.borrow_mut().store = Some(project.keys().join("published"));
        let image = project.built("20260101T0000Z", "duke", 5);
        project.published(&image, &behind).expect("published");
        // The store locked through every hop: no other command keeps,
        // pushes or prunes beside it.
        assert_eq!(behind.state.borrow().held, [true; 3]);
        assert_eq!(
            behind.written(),
            [
                ("20240101T0000Z".to_owned(), None),
                (
                    "20250101T0000Z".to_owned(),
                    Some("20240101T0000Z".to_owned())
                ),
                (
                    "20260101T0000Z".to_owned(),
                    Some("20250101T0000Z".to_owned())
                ),
            ]
        );
        let store = Store::at(project.keys().join("published"), super::store::LOCK_WAIT)
            .expect("the store");
        assert_eq!(
            store
                .kept()
                .expect("listed")
                .iter()
                .map(|kept| kept.version.as_str())
                .collect::<Vec<_>>(),
            ["20240101T0000Z", "20250101T0000Z", "20260101T0000Z"]
        );
    }

    #[test]
    fn what_the_prune_cannot_take_away_never_fails_a_publication_whose_push_succeeded() {
        use std::os::unix::fs::PermissionsExt as _;
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
        // What an earlier prune left aside, and cannot remove: a directory
        // in it nothing may be removed from.
        let left = project.keys().join("published/20230601T0000Z.gone");
        let locked = left.join("locked");
        std::fs::create_dir_all(&locked).expect("made");
        std::fs::write(locked.join("held"), "").expect("written");
        let set = |mode| {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(mode)).expect("set");
        };
        set(0o500);
        let image = project.built("20240101T0000Z", "trixie", 1);
        let published = project.published(&image, &machine);
        set(0o700);
        // Pushed and proven, and so published: what is left stays, read as
        // no version, and is tried again by the next publication.
        assert_eq!(published.expect("published"), "20240101T0000Z");
        assert_eq!(machine.written(), [("20240101T0000Z".to_owned(), None)]);
        assert!(locked.join("held").exists());
        let image = project.built("20240201T0000Z", "trixie", 2);
        project.published(&image, &machine).expect("published");
        assert!(!left.exists());
    }

    #[test]
    fn a_machine_that_says_it_is_another_is_pushed_nothing_and_one_that_is_refuses() {
        let project = Project::new();
        let image = project.built("20240101T0000Z", "trixie", 1);
        // The first check: its report names another machine.
        let other = Machine::running(project.administrators.clone(), "20230101T0000Z");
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
        let misnamed = Machine::running(project.administrators.clone(), "20230101T0000Z");
        misnamed.state.borrow_mut().named = "nas".to_owned();
        let refused = format!(
            "{:#}",
            project.published(&image, &misnamed).expect_err("refused")
        );
        assert!(refused.contains("gw refused 20240101T0000Z: "), "{refused}");
        assert_eq!(misnamed.written(), []);
        // And a key the project does not admit signs nothing.
        let stranger = Project {
            key: PrivateKey::generate().expect("a key"),
            ..Project::new()
        };
        let image = stranger.built("20240101T0000Z", "trixie", 1);
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
        let refused = format!(
            "{:#}",
            stranger
                .published(&image, &machine)
                .expect_err("not admitted")
        );
        assert!(refused.contains("is no owner's"), "{refused}");
        // Nor does one the project admits to a right short of `full`:
        // publishing a version is an owner's (decision 0096).
        let carl = PrivateKey::generate().expect("a key");
        let record = Administrator {
            name: "carl".to_owned(),
            key: carl.public().expect("public"),
            ..project.administrators[0].clone()
        };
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
        let refused = format!(
            "{:#}",
            rollout
                .published(&image, &machine)
                .expect_err("not an owner")
        );
        assert!(
            refused.contains("is no owner's") && refused.contains("decision 0096"),
            "{refused}"
        );
        assert_eq!(machine.written(), []);
    }

    #[test]
    fn a_publication_cut_off_goes_on_where_the_machine_is() {
        let project = Project::new();
        for (version, release, seed) in [
            ("20240101T0000Z", "trixie", 1),
            ("20250101T0000Z", "forky", 3),
        ] {
            let image = project.built(version, release, seed);
            let keeper = Machine::running(project.administrators.clone(), "20231201T0000Z");
            project.published(&image, &keeper).expect("published");
        }
        // Cut off while the first hop starts: the machine is not reached again
        // within the patience.
        let machine = Machine::running(project.administrators.clone(), "20230601T0000Z");
        let image = project.built("20260101T0000Z", "duke", 5);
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
                    patience: Patience {
                        settling: Duration::from_millis(50),
                        every: Duration::from_millis(1),
                    },
                    planned: false,
                },
                &away,
                &Output::new(false),
            )
            .expect_err("cut off")
        };
        let cut = format!("{cut:#}");
        assert!(
            cut.contains("did not run 20240101T0000Z, proven and marked good")
                && cut.contains("not reached"),
            "{cut}"
        );
        assert_eq!(machine.written(), [("20240101T0000Z".to_owned(), None)]);
        // Run again: the machine is still trying the first hop, which is waited
        // for and not pushed again, then the rest.
        machine.state.borrow_mut().away = 0;
        project.published(&image, &machine).expect("published");
        assert_eq!(
            machine.written(),
            [
                ("20240101T0000Z".to_owned(), None),
                (
                    "20250101T0000Z".to_owned(),
                    Some("20240101T0000Z".to_owned())
                ),
                (
                    "20260101T0000Z".to_owned(),
                    Some("20250101T0000Z".to_owned())
                ),
            ]
        );
    }

    #[test]
    fn a_hop_restarted_into_after_the_patience_ends_the_run_written_and_the_next_run_goes_on() {
        // Requirement: M9.63, the brief's conflict -- publish waits per hop
        // until the machine runs the version, and a machine whose window
        // opens later is said "written, restarts at" and the run ends with
        // no failure; run again, it goes on where the machine is, the hop
        // written never pushed again (decision 0098's resumable chain).
        // Technique: state transitions over the machine -- written with its
        // window a day away; still waiting; restarted into the hop -- and a
        // desktop's, whose person decides, at the end of a short patience.
        // Oracle: the brief's Do 4.
        let project = Project::new();
        for (version, release, seed) in [
            ("20240101T0000Z", "trixie", 1),
            ("20250101T0000Z", "forky", 3),
        ] {
            let image = project.built(version, release, seed);
            let keeper = Machine::running(project.administrators.clone(), "20231201T0000Z");
            project.published(&image, &keeper).expect("published");
        }
        let machine = Machine::running(project.administrators.clone(), "20230601T0000Z");
        // A day ahead.
        let window = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() + 86_400)
            .expect("in range");
        machine.state.borrow_mut().restarts = Some(Restarts::At(window));
        let image = project.built("20260101T0000Z", "duke", 5);
        // Ended at the first hop, written: not waited for the hour.
        assert_eq!(
            project.published(&image, &machine).expect("written"),
            "20240101T0000Z"
        );
        assert_eq!(machine.written(), [("20240101T0000Z".to_owned(), None)]);
        // Run again before the window: the hop is not pushed again.
        assert_eq!(
            project.published(&image, &machine).expect("written"),
            "20240101T0000Z"
        );
        assert_eq!(machine.written().len(), 1);
        // Restarted into it in the window: the run goes on, hop by hop.
        {
            let mut state = machine.state.borrow_mut();
            state.version = state.pending.take().expect("written");
            state.restarts = None;
        }
        assert_eq!(
            project.published(&image, &machine).expect("published"),
            "20260101T0000Z"
        );
        assert_eq!(machine.written().len(), 3);
        // A desktop's machine, whose person decides: written, said so at the
        // end of the patience.
        let desktop = Machine::running(project.administrators.clone(), "20250101T0000Z");
        desktop.state.borrow_mut().restarts = Some(Restarts::Session);
        assert_eq!(
            project
                .publishing(&image, &desktop, false, Duration::from_millis(50))
                .expect("written"),
            "20260101T0000Z"
        );
        // A window that opens within the patience is waited for, and a
        // machine that does not restart then did not run it.
        let soon = Machine::running(project.administrators.clone(), "20250101T0000Z");
        soon.state.borrow_mut().restarts = Some(Restarts::At(jiff::Timestamp::now()));
        let unrun = format!(
            "{:#}",
            project
                .publishing(&image, &soon, false, Duration::from_millis(50))
                .expect_err("not run")
        );
        assert!(
            unrun.contains("did not run 20260101T0000Z, proven and marked good"),
            "{unrun}"
        );
        // What is said of a written hop: when, and the deadline.
        let said = super::written(
            "gw",
            &Pending {
                version: "20260101T0000Z".to_owned(),
                deadline: atomos_update::deadline::Deadline {
                    at: jiff::Timestamp::constant(1_798_761_600, 0),
                    urgency: atomos_update::deadline::Urgency::Ordinary,
                },
                restarts: Restarts::At(jiff::Timestamp::constant(1_798_682_400, 0)),
            },
        );
        assert_eq!(
            said,
            "gw: 20260101T0000Z written, restarts at 2026-12-31T02:00:00Z in its maintenance \
             window, by its deadline 2027-01-01T00:00:00Z at the latest -- run atomos publish \
             again after it to go on"
        );
    }

    #[test]
    fn a_version_that_does_not_start_is_said_fallen_back_and_nothing_after_it_pushed() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
        machine.state.borrow_mut().fails = true;
        let image = project.built("20240101T0000Z", "trixie", 1);
        let fell = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("fell back")
        );
        assert!(
            fell.contains(
                "gw fell back to 20230101T0000Z: 20240101T0000Z did not complete a start"
            ),
            "{fell}"
        );
        // And a machine that is not settled on what it runs, and never does,
        // is waited for, and said.
        let trying = Machine::running(project.administrators.clone(), "20230101T0000Z");
        {
            let mut state = trying.state.borrow_mut();
            state.proven = false;
        }
        let unsettled = format!(
            "{:#}",
            project
                .publishing(&image, &trying, false, Duration::from_millis(50))
                .expect_err("unsettled")
        );
        assert!(
            unsettled.contains("did not run 20230101T0000Z, proven and marked good")
                && unsettled.contains("not proven and marked good"),
            "{unsettled}"
        );
        assert_eq!(trying.written(), []);
    }

    #[test]
    fn a_version_is_held_to_its_record_and_its_db_certificate_before_anything_is_pushed() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
        let image = project.built("20240101T0000Z", "trixie", 1);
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
        let image = project.built("20240201T0000Z", "trixie", 2);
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
                planned: false,
            },
            &failing,
            &Output::new(false),
        )
        .expect_err("failed");
        let said = atomos_error::said(failed.as_ref());
        assert!(
            said.contains("gw could not write 20240201T0000Z: the slot is gone"),
            "{said}"
        );
        // A writer that says it wrote another version than it was pushed.
        let other = Answering(Verdict::Written {
            version: "20991231T0000Z".to_owned(),
        });
        let failed = published(
            &Asked {
                place: &place,
                image: Image::Finished(&image),
                keys: &keys,
                key: &project.key,
                patience: Patience::MACHINE,
                planned: false,
            },
            &other,
            &Output::new(false),
        )
        .expect_err("another");
        let said = atomos_error::said(failed.as_ref());
        assert!(
            said.contains("gw says it wrote 20991231T0000Z, and 20240201T0000Z was pushed"),
            "{said}"
        );
    }

    #[test]
    fn a_key_past_its_days_signs_nothing_and_nothing_is_pushed() {
        let today = Day::of(std::time::SystemTime::now());
        let project = Project::with_days(today.days_later(-30), today.days_later(-1));
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
        let image = project.built("20240101T0000Z", "trixie", 1);
        let refused = project
            .published(&image, &machine)
            .expect_err("past its days");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.starts_with("nick's key"), "{said}");
        assert_eq!(machine.written(), []);
    }

    #[test]
    fn a_machine_of_no_project_is_published_nothing() {
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
        // An image built already, named as a test boots one.
        let place = reading::Place::File(project.at.join("gw.img"));
        let keys = project.keys();
        let image = project.built("20240101T0000Z", "trixie", 1);
        let refused = published(
            &Asked {
                place: &place,
                image: Image::Finished(&image),
                keys: &keys,
                key: &project.key,
                patience: Patience::MACHINE,
                planned: false,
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
            let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
            let image = project.built("20240101T0000Z", "trixie", 1);
            let refused = project.published(&image, &machine).expect_err("refused");
            assert_eq!(atomos_error::said(refused.as_ref()), said);
            let unaccepted = super::pinned(&project.at.join("atomos.project.yaml"), "gw")
                .map(|_| ())
                .expect_err("none");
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
        let refused = super::pinned(&file, "gw").map(|_| ()).expect_err("none");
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
        // Not made yet: said, with what makes it.
        let unmade = super::pinned(&file, "gw").map(|_| ()).expect_err("unmade");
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
            super::pinned(&file, "gw").expect("taken"),
            atomos_cryptography::tls::Pin::read(&made).expect("a pin")
        );
        std::fs::write(&public, "ssh-ed25519 AAAAkey gw\n").expect("written");
        let other = super::pinned(&file, "gw")
            .map(|_| ())
            .expect_err("another kind");
        assert!(
            atomos_error::said(other.as_ref()).starts_with(&format!(
                "{} is not the one public key the build writes: `atomos vault rotate \
                 receiver_gw` makes the key anew",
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
        // are not there, so the build stops at once and says why.
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
        let place = project.place();
        let keys = project.keys();
        let settings = project.at.join("nowhere.settings.yaml");
        let into = project.at.join("built");
        // The programs its modules run -- the keyring of a vault that opens
        // at boot among them -- read before anything else: one stand-in for
        // each, as the build stops first -- a static program for x86-64
        // with nothing in it, its header alone.
        let program = project.at.join("a-program");
        let mut header = vec![0u8; 64];
        header[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
        header[0x10] = 2;
        header[0x12] = 62;
        header[0x36] = 56;
        std::fs::write(&program, header).expect("written");
        let every = crate::program::every_program_at(&program);
        let building = crate::program::Where {
            output: Some(&into),
            settings: Some(&settings),
            keys: Some(&keys),
            programs: crate::program::Given(&every),
            ..crate::program::Where::default()
        };
        let refused = published(
            &Asked {
                place: &place,
                image: Image::Built {
                    building: &building,
                    yes: true,
                },
                keys: &keys,
                key: &project.key,
                patience: Patience::MACHINE,
                planned: false,
            },
            &machine,
            &Output::new(false),
        )
        .expect_err("no settings");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("nowhere.settings.yaml"), "{said}");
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
                version: "20230101T0000Z".to_owned(),
                proven: true,
                root_hash: [3; 32],
                boot: Boot::Good,
                minimum: None,
                pending: None,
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
        let statement = atomos_cryptography::digest::sha256(&planned);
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
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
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
            version: "20230101T0000Z".to_owned(),
            requires: None,
            root_hash: [3; 32],
            system: held,
            verity: held,
            uki: held,
            requirements: atomos_hardware::requirements::Requirements::default(),
            expires: Day::of(std::time::SystemTime::now()).days_later(30),
            declared: atomos_update::manifest::Declared::administrators(vec![anna]),
            purpose: atomos_update::manifest::Purpose::Update(atomos_update::deadline::Deadline {
                at: jiff::Timestamp::constant(1_798_761_600, 0),
                urgency: atomos_update::deadline::Urgency::Ordinary,
            }),
        }
        .signed(&project.key)
        .expect("signed");
        std::fs::write(store.join(super::store::MANIFEST), &before).expect("written");
        let image = project.built("20240101T0000Z", "trixie", 1);
        let waiting = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("held back")
        );
        assert!(
            waiting.contains("20240101T0000Z of gw is held back until an approval names its acts"),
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
            "20240101T0000Z"
        );
        assert_eq!(machine.written(), [("20240101T0000Z".to_owned(), None)]);
        assert_eq!(
            machine.state.borrow().approvals,
            [Some(b"atomos-brake-approval\n".to_vec())]
        );
        assert_eq!(
            atomos_cryptography::digest::sha256(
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
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
        let image = project.built("20240101T0000Z", "trixie", 1);
        // Planned: held back though a lone administrator's publication is
        // counted alone, recorded as planned.
        let waiting = format!(
            "{:#}",
            project
                .publishing(&image, &machine, true, Timeout::Answer.duration())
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
        std::fs::write(records.join("gw.ledger"), "not a ledger\n").expect("spoilt");
        let refused = format!(
            "{:#}",
            project.published(&image, &machine).expect_err("unrecorded")
        );
        assert!(refused.contains("gw.ledger"), "{refused}");
        assert!(!project.store().join(super::store::MANIFEST).exists());
        assert_eq!(machine.written(), []);
    }

    /// Requirement: the owner, 2026-12-24 14:52; REQ-UPDATE-113 -- a
    /// publication past its count is pushed, as no count blocks an owner,
    /// recorded past its limit and alerted until acknowledged. Technique:
    /// boundary value analysis, the sixth of a lone administrator's hour of
    /// five. Oracle: the owner's rule.
    #[test]
    fn a_publication_past_its_count_is_pushed_and_recorded_open_and_no_approval_handed() {
        use atomos_brake::class::Class;
        use atomos_brake::ledger::{Acted, Outcome, Record};
        let project = Project::new();
        let machine = Machine::running(project.administrators.clone(), "20230101T0000Z");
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
                        objects: vec![format!("2026120{n}T0000Z")],
                        statement: [n; 32],
                        outcome: Outcome::Executed,
                    }),
                )
                .expect("appended");
        }
        crate::brake::keep(&file, "gw", &ledger).expect("kept");
        let image = project.built("20240101T0000Z", "trixie", 1);
        // Pushed, as the machine takes it past its limit and alerts --
        // this one of the test's own does not brake -- with no approval to
        // hand over; recorded past its limit, which every run alerts of
        // first until it is acknowledged.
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
            Some((Class::Publications, Outcome::Exceeded))
        );
        let alerts = crate::brake::alerts(&file, &crate::brake::now());
        assert!(
            alerts[0].starts_with(
                "gw: 1 publications by nick executed past its limit, open until a second \
                 administrator acknowledges it"
            ),
            "{alerts:?}"
        );
    }
}
