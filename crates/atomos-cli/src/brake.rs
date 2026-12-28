// SPDX-License-Identifier: Apache-2.0

//! What the velocity brake counts, as the project sees it from here
//! (decision 0097): the record of what was published, `atomos brake show`,
//! and the alerts every run says first.
//!
//! Each machine counts on its own, by its own clocks, in a ledger nobody
//! but its writer writes: that count decides. Without a management server
//! nothing reports it back, so the project keeps a record of its own,
//! beside its file, in `atomos.project.brake/` -- one record a machine,
//! `<machine>.record`: the entries a machine's ledger holds, a line each as
//! its log holds them as leaves ([`Ledger::text`]), which `atomos publish`
//! and `atomos approve` append to. A record is no log of the one log
//! engine: it is advice, and a log's word is its evidence's (decision
//! 0307). Each publication is counted against it as the machine will count it
//! --
//! against the version published before, with the lower of the two limits
//! -- and recorded as the machine will decide it: done, or done past a
//! limit, as no count blocks an owner (the owner, 2026-12-24 14:52), open
//! until a second administrator acknowledges it with `atomos approve`.
//! What alerts or is blocked there is said before anything else by every
//! `atomos` run in the project's directory.
//!
//! The record is advice. It measures by this computer's wall clock, as its
//! administrator keeps it, and a machine that missed versions, or whose
//! administrators published from elsewhere, counts what it does not hold;
//! a record edited by hand reads as broken, and is said. Its rows are in
//! the repository beside the project's file, so that every administrator
//! sees what the others published.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_brake::clock::Reading;
use atomos_brake::decision::{Act, Consent, Decided, Judgement, Stage, judged};
use atomos_brake::ledger::Ledger;
use atomos_brake::limits::Limits;
use atomos_output::Output;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_update::braked::Publish;
use atomos_update::manifest::{Declared, Manifest, Signed};

use crate::command_line::arguments::Brakes;
use crate::publish::store::{self, BEFORE, MANIFEST, PLANNED};
use crate::reading;

/// `atomos brake <verb>`.
///
/// # Errors
///
/// As [`shown`].
pub(crate) fn command(what: &Brakes) -> Result<(), Error> {
    let Brakes::Show { config } = what;
    let project = reading::found(config.as_deref())?;
    atomos_output::answer(&shown(&project, &now())?);
    Ok(())
}

/// Where the versions of `machine` of the project whose file is `project`
/// are kept -- what `atomos publish` pushes, holds back and hands an
/// approval with -- in its keys directory, `keys` where it is not the
/// project's.
pub(crate) fn store_of(project: &Path, machine: &str, keys: Option<&Path>) -> PathBuf {
    keys.map_or_else(
        || crate::material::beside(project).join(machine),
        Path::to_path_buf,
    )
    .join(store::DIRECTORY)
}

/// Where the project whose file is `project` keeps its record: a record a
/// machine, in a directory beside its file.
pub(crate) fn records(project: &Path) -> PathBuf {
    crate::program::beside(project, "brake")
}

/// Where the record of `machine` is.
fn record_at(project: &Path, machine: &str) -> PathBuf {
    records(project).join(format!("{machine}{RECORD}"))
}

/// What a machine's record is named with, after the machine's name.
pub(crate) const RECORD: &str = ".record";

/// Now, as the record measures it: this computer's wall clock, taken as
/// set -- the one clock this computer's record has, and advice, never a
/// machine's count.
pub(crate) fn now() -> Reading {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        });
    Reading {
        wall,
        synchronised: true,
        boot: None,
        tpm: None,
    }
}

/// The record of `machine` of the project whose file is `project`: empty
/// where there is none yet.
///
/// # Errors
///
/// One that cannot be read, or does not read as a record.
pub(crate) fn record(project: &Path, machine: &str) -> Result<Ledger, Error> {
    let at = record_at(project, machine);
    match std::fs::read(&at) {
        Ok(bytes) => Ledger::read(&bytes).with_context(|| {
            format!(
                "{} does not read: the record of what was published for {machine} was changed \
                 by hand -- take it back from the repository",
                at.display()
            )
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Ledger::default()),
        Err(error) => Err(error).with_context(|| format!("reading {}", at.display())),
    }
}

/// `ledger` kept as the record of `machine`, replaced whole and durable
/// ([`replace`]), readable by all as the repository's files are.
///
/// # Errors
///
/// What the file system said.
pub(crate) fn keep(project: &Path, machine: &str, ledger: &Ledger) -> Result<(), Error> {
    let at = record_at(project, machine);
    let directory = records(project);
    std::fs::create_dir_all(&directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    replace(
        &at,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(ledger.text().as_bytes()),
    )
    .with_context(|| format!("writing {}", at.display()))
}

/// The manifest `file` of the machine directory `directory`, its bytes and
/// what they say: none where it is not there.
///
/// # Errors
///
/// One that cannot be read, or does not read as a manifest.
pub(crate) fn manifest_in(
    directory: &Path,
    file: &str,
) -> Result<Option<(Vec<u8>, Signed)>, Error> {
    let at = directory.join(file);
    match std::fs::read(&at) {
        Ok(bytes) => {
            let read = atomos_update::manifest::read(&bytes)
                .with_context(|| format!("{} does not read", at.display()))?;
            Ok(Some((bytes, read)))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", at.display())),
    }
}

/// The acts publishing `manifest`, whose bytes' SHA-256 is `statement`,
/// signed by `signer`, makes on a machine that runs what `before` declares
/// -- what it carries itself where nothing was published before -- as the
/// machine counts them (`atomos_update::braked::acts`).
pub(crate) fn acts(
    before: Option<&Declared>,
    manifest: &Manifest,
    (statement, signer): ([u8; 32], &str),
) -> Vec<Act> {
    atomos_update::braked::acts(
        before.unwrap_or(&manifest.declared),
        &Publish {
            statement,
            signer,
            version: &manifest.version,
            declared: &manifest.declared,
        },
    )
}

/// The limits a machine running what `before` declares judges `manifest`
/// by: the lower of the two -- a limit lowered takes effect at once, a
/// raised one only once the version raising it runs.
pub(crate) fn limits(before: Option<&Declared>, manifest: &Manifest) -> Limits {
    before.map_or_else(
        || manifest.declared.limits.clone(),
        |before| before.limits.lower(&manifest.declared.limits),
    )
}

/// What a publication does: its statement and signer, the acts it makes,
/// and each judged.
pub(crate) struct Forecast {
    /// The SHA-256 of its manifest.
    pub(crate) statement: [u8; 32],
    /// Who signed it.
    pub(crate) signer: String,
    /// Its acts.
    pub(crate) acts: Vec<Act>,
    /// Each judged against the record: none where it is open.
    pub(crate) judgements: Vec<Judgement>,
    /// Whether the record holds it executed past a limit and not
    /// acknowledged: an approval of it acknowledges it, signed by a second
    /// person ([`atomos_brake::approval::Approvers::acknowledge`]).
    pub(crate) open: bool,
}

impl Forecast {
    /// The acts the machine executes past a limit: alerted until a second
    /// administrator acknowledges them.
    pub(crate) fn exceeded(&self) -> impl Iterator<Item = &Judgement> {
        self.judgements
            .iter()
            .filter(|judgement| judgement.stage == Stage::Exceeded)
    }

    /// The consent an approval has to give it, as the machine asks it
    /// ([`atomos_brake::decision::wanted`]).
    pub(crate) fn wants(&self) -> Consent {
        atomos_brake::decision::wanted(&self.judgements)
    }

    /// Its acts appended to `ledger` as `decided`, as the machine records
    /// them ([`atomos_brake::decision::record`]).
    ///
    /// # Errors
    ///
    /// An act the ledger cannot write as it reads.
    pub(crate) fn recorded(
        &self,
        ledger: &mut Ledger,
        at: Reading,
        decided: &Decided,
    ) -> Result<(), Error> {
        atomos_brake::decision::record(ledger, (self.statement, &self.judgements), decided, at)
            .context("recording the publication in the project's record of the brake")
    }
}

/// `manifest`, whose bytes are `bytes`, signed by `signer`, judged against
/// `ledger` as of `now` -- the record of a machine that runs what `before`
/// declares.
pub(crate) fn forecast(
    ledger: &Ledger,
    (before, manifest, bytes): (Option<&Declared>, &Manifest, &[u8]),
    signer: &str,
    now: &Reading,
) -> Forecast {
    let statement = atomos_cryptography::digest::content(bytes);
    let acts = acts(before, manifest, (statement, signer));
    let limits = limits(before, manifest);
    let judgements = acts
        .iter()
        .map(|act| judged(ledger, &limits, now, act.clone()))
        .collect();
    Forecast {
        statement,
        signer: signer.to_owned(),
        acts,
        judgements,
        open: false,
    }
}

/// The statement `statement` as `ledger`, the record of a machine, holds
/// it executed past a limit and open: its acts as recorded
/// ([`atomos_brake::decision::stated`]), its actor, and each act past a
/// limit judged again under `limits` as it was made, said as of `now`
/// ([`atomos_brake::decision::rejudged`]) -- what the person who
/// acknowledges it is shown.
pub(crate) fn open(
    ledger: &Ledger,
    statement: [u8; 32],
    (limits, now): (&Limits, &Reading),
) -> Forecast {
    let acts = atomos_brake::decision::stated(ledger, &statement);
    Forecast {
        statement,
        signer: acts
            .first()
            .map_or_else(String::new, |act| act.actor.clone()),
        acts,
        judgements: atomos_brake::decision::rejudged(ledger, limits, &statement, now),
        open: true,
    }
}

/// What a command says of the brake: a note, or an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Said {
    /// Worth knowing.
    Note(String),
    /// To be acted on.
    Alert(String),
}

impl Said {
    /// It said onto `output`.
    pub(crate) fn onto(&self, output: &Output) {
        match self {
            Self::Note(text) => output.note(text),
            Self::Alert(text) => output.alert(text),
        }
    }
}

/// What `atomos publish` says of a publication, and whether it holds it
/// back.
#[derive(Debug)]
pub(crate) struct Counted {
    /// Each act's count, and the block or the approval it meets.
    pub(crate) said: Vec<Said>,
    /// Whether its manifest is held back until approved.
    pub(crate) held_back: bool,
}

/// `atomos publish`'s count of a publication to `machine`: `manifest`,
/// whose bytes are `bytes`, signed by `signer` over `before`, judged
/// against the project's record. Held back where `planned` asks it, or
/// where an act wants more than its count -- four eyes, as every
/// publication does where several administrators are trusted, or the
/// recovery key: a publication every machine would block until approved is
/// approved before any counts it, and a routine second pair of eyes never
/// alerts. Otherwise recorded as the machine will decide it: done, and an
/// alert where it passes a limit -- no count blocks its signer, an owner --
/// open until a second administrator acknowledges it.
///
/// # Errors
///
/// A record that does not read, or cannot be written.
pub(crate) fn counted(
    (project, machine): (&Path, &str),
    (before, manifest, bytes): (Option<&Declared>, &Manifest, &[u8]),
    (signer, planned): (&str, bool),
) -> Result<Counted, Error> {
    let mut ledger = record(project, machine)?;
    let now = now();
    let forecast = forecast(&ledger, (before, manifest, bytes), signer, &now);
    let statement = hex::encode(forecast.statement);
    let mut said: Vec<Said> = forecast
        .judgements
        .iter()
        .map(|judgement| Said::Note(format!("{machine} counts {judgement}")))
        .collect();
    let consented = forecast
        .acts
        .iter()
        .any(|act| act.consent > Consent::Counted);
    if planned || consented {
        let why = if planned {
            String::new()
        } else {
            format!(", as it wants {}", forecast.wants().said())
        };
        said.push(Said::Note(format!(
            "the publication is held back{why}: `atomos approve --machine {machine}` shows its \
             acts, and `atomos publish` pushes it once its approval is complete -- no machine \
             counts it before"
        )));
        return Ok(Counted {
            said,
            held_back: true,
        });
    }
    for judgement in forecast.exceeded() {
        said.push(Said::Alert(format!(
            "{machine} takes this publication, {statement}, past a limit -- {judgement}: no \
             count blocks an owner, and every administrator is alerted until a second \
             acknowledges it with `atomos approve {statement}`"
        )));
    }
    forecast.recorded(&mut ledger, now, &Decided::Done)?;
    keep(project, machine, &ledger)?;
    Ok(Counted {
        said,
        held_back: false,
    })
}

/// The limits the project's file at `project` sets, as its machines'
/// images carry them: atomos's defaults where it sets none.
///
/// # Errors
///
/// A file that does not read.
pub(crate) fn project_limits(project: &Path) -> Result<Limits, Error> {
    let read = crate::admin::read(project)?;
    Ok(atomos_config::schema::brake::limits(
        &project.display().to_string(),
        read.brake.as_ref(),
    )?)
}

/// Every machine the record holds, by name, in order.
fn recorded_machines(project: &Path) -> Vec<String> {
    let Ok(listed) = std::fs::read_dir(records(project)) else {
        return Vec::new();
    };
    let mut machines: Vec<String> = listed
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter_map(|name| name.strip_suffix(RECORD).map(str::to_owned))
        .collect();
    machines.sort();
    machines
}

/// What the record of the project whose file is `project` alerts of as of
/// `now`, a sentence each, the machine's name first: what is blocked, a
/// count at half its limit or more, and a record that does not read.
pub(crate) fn alerts(project: &Path, now: &Reading) -> Vec<String> {
    let limits = project_limits(project).unwrap_or_default();
    let mut said = Vec::new();
    for machine in recorded_machines(project) {
        match record(project, &machine) {
            Ok(ledger) => said.extend(
                atomos_brake::decision::alerts(&ledger, &limits, now)
                    .into_iter()
                    .map(|alert| format!("{machine}: {alert} -- `atomos brake show`")),
            ),
            Err(error) => said.push(format!("{machine}: {}", atomos_error::said(error.as_ref()))),
        }
    }
    said
}

/// The alerts of the project in the working directory, said first: before
/// anything a command says (decision 0097). Nothing where there is no
/// project here.
pub(crate) fn alerts_first(output: &Output) {
    let project = Path::new(atomos_config::project::FILE);
    if project.is_file() {
        for alert in alerts(project, &now()) {
            output.alert(&alert);
        }
    }
}

/// `atomos brake show`: each machine's record of the project whose file is
/// `project`, as of `now` -- and what the versions kept of each of its
/// machines hold back, publish and hold approvals of.
///
/// # Errors
///
/// A project file that does not read.
pub(crate) fn shown(project: &Path, now: &Reading) -> Result<String, Error> {
    use std::fmt::Write as _;
    let limits = project_limits(project)?;
    let mut text = format!(
        "The velocity brake, as {} records what was published from here (decision 0097): \
         advice -- each machine's own count decides.\n",
        records(project).display()
    );
    let machines = recorded_machines(project);
    if machines.is_empty() {
        text.push_str("\nNothing recorded: nothing was published from here.\n");
    }
    for machine in &machines {
        let _ = writeln!(text, "\n== {machine}");
        match record(project, machine) {
            Ok(ledger) => {
                text.push_str(&atomos_update::braked::overview(&ledger, &limits, now));
            }
            Err(error) => {
                let _ = writeln!(text, "ALERT: {}", atomos_error::said(error.as_ref()));
            }
        }
    }
    let mut held = Vec::new();
    for entry in &crate::admin::read(project)?.machines {
        let machine = entry.name.value.to_string();
        let directory = store_of(project, &machine, None);
        for (file, what) in [
            (PLANNED, "held back, until approved"),
            (MANIFEST, "published"),
            (BEFORE, "published before"),
        ] {
            if let Ok(Some((bytes, read))) = manifest_in(&directory, file) {
                let statement = atomos_cryptography::digest::content(&bytes);
                let approval =
                    directory.join(atomos_update::source::Request::Approval { statement }.file());
                held.push(format!(
                    "{machine}: {} {what}, {}{}",
                    read.manifest.version,
                    hex::encode(statement),
                    if approval.is_file() {
                        ", an approval beside it"
                    } else {
                        ""
                    }
                ));
            }
        }
    }
    text.push_str("\n== What the versions kept hold\n");
    if held.is_empty() {
        text.push_str("Nothing published.\n");
    }
    for line in held {
        let _ = writeln!(text, "{line}");
    }
    Ok(text)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use atomos_brake::class::Class;
    use atomos_brake::clock::Reading;
    use atomos_brake::decision::Decided;
    use atomos_brake::ledger::Outcome;
    use atomos_brake::limits::{Limit, Limits, Scope};
    use atomos_update::manifest::{Declared, Held, Manifest};
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::{Said, alerts, counted, forecast, keep, manifest_in, record, records, shown};

    /// An administrator `name` of a key of their own.
    pub(crate) fn administrator(name: &str) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        }
    }

    /// A manifest of `version` of `gw` of `office`, declaring
    /// `administrators`.
    pub(crate) fn manifest(version: &str, administrators: &[Administrator]) -> Manifest {
        let held = Held {
            bytes: 1,
            sha256: [1; 32],
        };
        Manifest {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: version.to_owned(),
            requires: None,
            root_hash: [2; 32],
            system: held,
            verity: held,
            uki: held,
            requirements: atomos_hardware::requirements::Requirements::default(),
            expires: "2027-01-01".parse().expect("a day"),
            declared: Declared::administrators(administrators.to_vec()),
        }
    }

    /// A moment `minutes` after the tests' first.
    fn at(minutes: i64) -> Reading {
        Reading {
            wall: 1_766_000_000_000 + minutes * 60_000,
            synchronised: true,
            boot: None,
            tpm: None,
        }
    }

    /// A project `office` of one machine, `gw`, in `at`: its file.
    fn project(at: &Path) -> std::path::PathBuf {
        let file = at.join("atomos.project.yaml");
        std::fs::write(
            &file,
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\n",
        )
        .expect("a project");
        file
    }

    /// Requirement: decision 0097 as amended 2026-12-25 and the brief's
    /// "`publish` prints the destructive change until M9.16" -- an entry the
    /// running version keeps and the publication does not is counted as a
    /// deletion, named by its kind and its name, as the machine will count
    /// it; an entry kept is not. Technique: state transition, two entries
    /// kept, one taken out. Oracle: the decision's amendment.
    #[test]
    fn an_entry_taken_out_is_counted_as_a_deletion_naming_it() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        let ada = administrator("ada");
        let keeping = |version: &str, entries: &str| {
            let mut manifest = manifest(version, std::slice::from_ref(&ada));
            manifest.declared.entries = atomos_brake::kept::Kept::read(entries).expect("entries");
            manifest
        };
        let before = keeping("20261201t0000z", "bucket shop-media\nvolume search-index\n");
        let after = keeping("20261202t0000z", "bucket shop-media\n");
        let said = counted(
            (&file, "gw"),
            (Some(&before.declared), &after, b"after"),
            ("ada", false),
        )
        .expect("said");
        assert!(
            said.said.iter().any(|said| matches!(said, Said::Note(note)
                if note.starts_with("gw counts 1 deletions by ada (volume:search-index)"))),
            "{said:?}"
        );
        assert!(
            !said
                .said
                .iter()
                .any(|said| matches!(said, Said::Note(note) | Said::Alert(note) if note.contains("shop-media"))),
            "{said:?}"
        );
    }

    #[test]
    fn a_publication_wanting_more_than_its_count_is_held_back_and_nothing_recorded() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        let (ada, bert) = (administrator("ada"), administrator("bert"));
        let before = manifest("20261201t0000z", std::slice::from_ref(&ada));
        // A version that adds an administrator to a project of one: it
        // wants the recovery key, whatever the count, and is held back --
        // nothing recorded until it is approved.
        let after = manifest("20261202t0000z", &[ada.clone(), bert.clone()]);
        let held = counted(
            (&file, "gw"),
            (Some(&before.declared), &after, b"after"),
            ("ada", false),
        )
        .expect("said");
        assert!(held.held_back);
        assert!(
            matches!(&held.said[0], Said::Note(note) if note.starts_with("gw counts 1 publications by ada (20261202t0000z)")),
            "{held:?}"
        );
        assert!(
            matches!(&held.said[1], Said::Note(note) if note.starts_with("gw counts 1 administrator grants by ada (bert), needing the recovery key")),
            "{held:?}"
        );
        assert!(
            matches!(held.said.last(), Some(Said::Note(note)) if note.contains("is held back, as it wants the recovery key: `atomos approve --machine gw`")),
            "{held:?}"
        );
        assert_eq!(record(&file, "gw").expect("read").entries(), []);
        // Where two are trusted, every publication wants four eyes (H2):
        // held back too.
        let two = manifest("20261203t0000z", &[ada.clone(), bert.clone()]);
        let held = counted(
            (&file, "gw"),
            (Some(&after.declared), &two, b"two"),
            ("ada", false),
        )
        .expect("said");
        assert!(held.held_back);
        assert!(
            matches!(&held.said[0], Said::Note(note) if note.starts_with("gw counts 1 publications by ada (20261203t0000z), needing four eyes")),
            "{held:?}"
        );
        assert!(
            matches!(held.said.last(), Some(Said::Note(note)) if note.contains("is held back, as it wants four eyes")),
            "{held:?}"
        );
        // Held back as asked: said, and nothing recorded either.
        let held = counted(
            (&file, "gw"),
            (Some(&before.declared), &before, b"again"),
            ("ada", true),
        )
        .expect("said");
        assert!(held.held_back);
        assert!(
            matches!(held.said.last(), Some(Said::Note(note)) if note.contains("is held back: ")),
            "{held:?}"
        );
        assert_eq!(record(&file, "gw").expect("read").entries(), []);
    }

    /// Requirement: the owner, 2026-12-24 14:52 -- no count blocks an
    /// owner: past a limit a publication is pushed, said as an alert and
    /// recorded past its limit, open until a second administrator
    /// acknowledges it. Technique: state transition over two publications
    /// under a limit of one. Oracle: the owner's rule.
    #[test]
    fn a_publication_past_its_count_is_pushed_alerted_and_recorded_open_until_acknowledged() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        let ada = administrator("ada");
        let before = manifest("20261201t0000z", std::slice::from_ref(&ada));
        // One publication an hour: the second published all the same, as
        // the machine takes it past its limit, alerted and recorded so.
        let mut lowered = manifest("20261204t0000z", std::slice::from_ref(&ada));
        lowered.declared.limits =
            Limits::default().with(Class::Publications, Scope::Actor, Limit { hour: 1, day: 1 });
        let first = counted(
            (&file, "gw"),
            (Some(&before.declared), &lowered, b"first"),
            ("ada", false),
        )
        .expect("recorded");
        assert!(!first.held_back);
        assert!(
            first.said.iter().all(|said| matches!(said, Said::Note(_))),
            "{first:?}"
        );
        let exceeded = counted(
            (&file, "gw"),
            (Some(&before.declared), &lowered, b"second"),
            ("ada", false),
        )
        .expect("recorded");
        assert!(!exceeded.held_back);
        let second = hex::encode(atomos_cryptography::digest::content(b"second"));
        assert!(
            matches!(exceeded.said.last(), Some(Said::Alert(alert)) if alert.starts_with(&format!(
                "gw takes this publication, {second}, past a limit -- 1 publications by ada \
                 (20261204t0000z): the actor's 2 in the last hour of a limit of 1"
            )) && alert.ends_with(&format!("`atomos approve {second}`"))),
            "{exceeded:?}"
        );
        let ledger = record(&file, "gw").expect("read");
        assert_eq!(
            ledger
                .entries()
                .iter()
                .filter_map(|entry| entry.acted().map(|acted| acted.outcome.clone()))
                .collect::<Vec<_>>(),
            [Outcome::Executed, Outcome::Exceeded]
        );
        assert_eq!(
            alerts(&file, &super::now()),
            [format!(
                "gw: 1 publications by ada executed past its limit, open until a second \
                 administrator acknowledges it -- `atomos approve {second}` -- `atomos brake \
                 show`"
            )]
        );
        // A publication alone passes and is recorded as done.
        let said =
            counted((&file, "nas"), (None, &before, b"first"), ("ada", false)).expect("recorded");
        assert!(!said.held_back);
        assert!(
            said.said.iter().all(|said| matches!(said, Said::Note(_))),
            "{said:?}"
        );
        let nas = record(&file, "nas").expect("read");
        assert_eq!(nas.entries().len(), 1);
        assert_eq!(
            nas.entries()[0].acted().map(|acted| &acted.outcome),
            Some(&Outcome::Executed)
        );
        // Shown: both machines, the one past its limit alerting.
        let text = shown(&file, &super::now()).expect("shown");
        assert!(
            text.contains("== gw\nALERT: 1 publications by ada executed past its limit"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "Past its limit: {second} publications by ada, 1 (20261204t0000z), open until a \
                 second administrator acknowledges it"
            )),
            "{text}"
        );
        assert!(text.contains("== nas\n"), "{text}");
    }

    #[test]
    fn a_record_changed_by_hand_is_an_alert_and_refused_where_it_is_written_to() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        assert_eq!(alerts(&file, &at(0)), Vec::<String>::new());
        assert!(
            shown(&file, &at(0))
                .expect("shown")
                .contains("Nothing recorded")
        );
        let mut ledger = atomos_brake::ledger::Ledger::default();
        let ada = administrator("ada");
        let after = manifest("20261202t0000z", std::slice::from_ref(&ada));
        // Two publications: the first's entry is what the second's names.
        for bytes in [&b"x"[..], b"y"] {
            forecast(&ledger, (None, &after, bytes), "ada", &at(0))
                .recorded(&mut ledger, at(0), &Decided::Done)
                .expect("recorded");
        }
        keep(&file, "gw", &ledger).expect("kept");
        let at_gw = records(&file).join("gw.record");
        let text = std::fs::read_to_string(&at_gw).expect("read");
        std::fs::write(&at_gw, text.replacen("ada", "eve", 1)).expect("changed");
        let said = alerts(&file, &at(1));
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("gw: "), "{said:?}");
        assert!(said[0].contains("changed by hand"), "{said:?}");
        assert!(shown(&file, &at(1)).expect("shown").contains("ALERT: "));
        let refused = format!("{:#}", record(&file, "gw").expect_err("unread"));
        assert!(
            refused.contains("take it back from the repository"),
            "{refused}"
        );
        // A record that cannot be read at all.
        std::fs::remove_file(&at_gw).expect("removed");
        std::fs::create_dir(&at_gw).expect("a directory in its place");
        assert!(format!("{:#}", record(&file, "gw").expect_err("unread")).contains("reading"));
    }

    #[test]
    fn what_the_versions_kept_hold_back_publish_and_hold_approvals_of_is_shown() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        assert!(
            shown(&file, &at(0))
                .expect("shown")
                .contains("== What the versions kept hold\nNothing published.\n")
        );
        let key = PrivateKey::generate().expect("a key");
        let ada = administrator("ada");
        let gw = super::store_of(&file, "gw", None);
        assert_eq!(
            gw,
            temporary
                .path()
                .join("atomos.project.keys/gw")
                .join(super::store::DIRECTORY)
        );
        std::fs::create_dir_all(&gw).expect("made");
        let signed = manifest("20261202t0000z", std::slice::from_ref(&ada))
            .signed(&key)
            .expect("signed");
        std::fs::write(gw.join(super::PLANNED), &signed).expect("written");
        let statement = atomos_cryptography::digest::content(signed.as_bytes());
        std::fs::write(
            gw.join(atomos_update::source::Request::Approval { statement }.file()),
            "an approval",
        )
        .expect("written");
        std::fs::write(gw.join(super::MANIFEST), "no manifest").expect("written");
        let text = shown(&file, &at(0)).expect("shown");
        assert!(
            text.contains(&format!(
                "gw: 20261202t0000z held back, until approved, {}, an approval beside it\n",
                hex::encode(statement)
            )),
            "{text}"
        );
        // One that does not read is passed over; one of another key's
        // directory is not this project's to show.
        assert!(!text.contains("gw: 20261202t0000z published"), "{text}");
        let elsewhere = temporary.path().join("elsewhere");
        assert_eq!(
            super::store_of(&file, "gw", Some(&elsewhere)),
            elsewhere.join(super::store::DIRECTORY)
        );
        // A project file that does not read shows nothing.
        std::fs::write(&file, "machines: [").expect("written");
        assert!(shown(&file, &at(0)).is_err());
    }

    #[test]
    fn a_record_that_cannot_be_kept_or_a_manifest_that_cannot_be_read_is_said() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-brake-")
            .tempdir()
            .expect("a directory");
        let file = project(temporary.path());
        let ledger = atomos_brake::ledger::Ledger::default();
        // Where the records go, a file: no directory made.
        std::fs::write(records(&file), "a file").expect("written");
        let refused = format!("{:#}", keep(&file, "gw", &ledger).expect_err("unkept"));
        assert!(refused.starts_with("creating "), "{refused}");
        // Where the record goes, a directory that holds something, which
        // no file is renamed over: nothing written.
        std::fs::remove_file(records(&file)).expect("removed");
        std::fs::create_dir_all(records(&file).join("gw.record/inside")).expect("in its place");
        let refused = format!("{:#}", keep(&file, "gw", &ledger).expect_err("unkept"));
        assert!(refused.starts_with("writing "), "{refused}");
        // A manifest that is none, and one that is no file.
        let gw = temporary.path().join("published/gw");
        std::fs::create_dir_all(gw.join(super::MANIFEST)).expect("a directory in its place");
        let refused = format!(
            "{:#}",
            manifest_in(&gw, super::MANIFEST).expect_err("unread")
        );
        assert!(refused.starts_with("reading "), "{refused}");
        std::fs::write(gw.join(super::BEFORE), "no manifest").expect("written");
        let refused = format!("{:#}", manifest_in(&gw, super::BEFORE).expect_err("unread"));
        assert!(refused.contains("does not read"), "{refused}");
        assert!(manifest_in(&gw, super::PLANNED).expect("read").is_none());
    }

    #[test]
    fn an_administrator_s_own_key_taken_away_is_recorded_as_a_response() {
        let ada = administrator("ada");
        let anna = administrator("anna");
        let before = Declared::administrators(vec![ada.clone(), anna.clone()]);
        let after = manifest("20261202t0000z", std::slice::from_ref(&anna));
        let mut ledger = atomos_brake::ledger::Ledger::default();
        forecast(&ledger, (Some(&before), &after, b"x"), "ada", &at(0))
            .recorded(&mut ledger, at(0), &Decided::Done)
            .expect("recorded");
        let outcomes: Vec<(atomos_brake::class::Class, Outcome)> = ledger
            .entries()
            .iter()
            .filter_map(|entry| entry.acted())
            .map(|acted| (acted.class, acted.outcome.clone()))
            .collect();
        assert!(
            outcomes.contains(&(
                atomos_brake::class::Class::AdministratorRemovals,
                Outcome::Responded
            )),
            "{outcomes:?}"
        );
    }
}
