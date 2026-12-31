// SPDX-License-Identifier: Apache-2.0

//! The tests of `atomos publish`: against a machine of the test's own behind
//! the link, one that judges each manifest as a machine's writer does
//! ([`atomos_update::judged::judged`]), holds each file to it, and says its
//! report as a machine says it -- away while it starts again, on trial,
//! then marked good, or fallen back.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Error;
use atomos_brake::class::Class;
use atomos_brake::ledger::Outcome;
use atomos_monotonic::Moved;
use atomos_output::Output;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_update::manifest::Part;
use atomos_update::published::Published;
use atomos_update::push::{Files, OnQuorum, Verdict};
use atomos_update::report::{Admission, Boot, Pending, Rejoin, Report, Waited};
use atomos_vault::administrator::rights::Right;
use atomos_vault::administrator::{Administrator, Day, PrivateKey, Refusal};

use super::link::Link;
use super::store::Store;
use super::{Asked, Image, Patience, published};
use crate::reading;

/// How a test's machine restarts into a version it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Restarting {
    /// At once.
    AtOnce,
    /// Later than the patience reaches: a person or an inhibitor holds it.
    Held,
}

/// What the machine of the test's own is, and does next.
#[derive(Debug, Clone)]
pub(super) struct State {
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
    /// How it restarts into a version it writes.
    restarting: Restarting,
    /// The version it wrote and has not restarted into, with the deadline
    /// its manifest signed.
    pending: Option<(String, Option<atomos_update::deadline::Deadline>)>,
    /// Where nothing waits for the restart into the version it wrote, the
    /// last words its report says of the wait.
    unwaited: Option<String>,
    /// Each version pushed and written, with what it required.
    written: Vec<(String, Option<String>)>,
    /// For each push, the approval of the velocity brake handed over
    /// for its manifest where its writer asked, as the writer asks.
    approvals: Vec<Option<Vec<u8>>>,
    /// The store the publication keeps the versions in, where the
    /// test asks whether its lock is held while each version is pushed;
    /// and for each push, whether it was, and whether the store kept a
    /// report of the machine then.
    store: Option<PathBuf>,
    held: Vec<bool>,
    reported: Vec<bool>,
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
    /// The publication it took last, as its ledger records it once its
    /// writer passed it; and whether its writer holds what a manifest
    /// follows to it -- left out only to show the publisher's own check
    /// passes what the machine's stops.
    pub(super) published: Option<Published>,
    pub(super) follows: Check,
}

/// Whether the test's own writer makes a check, or it is left out -- to
/// show what the machine's check alone stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Check {
    Made,
    LeftOut,
}

/// What the writer of the machine whose state is `state` says of the
/// publication of `manifest`, signed by `signer`, whose statement is
/// `statement`, as it holds it under the ESP's lock before anything is
/// counted or written: refused where it follows another than the one the
/// machine took last -- where the check is made -- and nothing otherwise,
/// the machine having taken it.
fn superseded(
    state: &mut State,
    (manifest, signer): (&atomos_update::manifest::Manifest, &str),
    statement: [u8; 32],
) -> Option<Verdict> {
    let followed = atomos_update::published::followed(
        (&state.named, &manifest.version),
        (&statement, manifest.follows.as_ref()),
        state.published.as_ref(),
    );
    if let Err(superseded) = followed
        && state.follows == Check::Made
    {
        return Some(Verdict::Refused {
            said: atomos_error::said(&superseded),
        });
    }
    state.published = Some(Published {
        statement,
        by: signer.to_owned(),
        version: manifest.version.clone(),
        at: TAKEN_AT,
    });
    None
}

/// When the machine of the test's own takes a publication, by its wall
/// clock: 2026-12-31 01:02 UTC.
pub(super) const TAKEN_AT: i64 = 1_798_678_920_000;

/// A machine of the test's own.
pub(super) struct Machine {
    administrators: Vec<Administrator>,
    pub(super) state: RefCell<State>,
}

impl Machine {
    /// `gw` of `office`, running `version`, marked good.
    pub(super) fn running(administrators: Vec<Administrator>, version: &str) -> Self {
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
                restarting: Restarting::AtOnce,
                pending: None,
                unwaited: None,
                written: Vec::new(),
                approvals: Vec::new(),
                store: None,
                held: Vec::new(),
                reported: Vec::new(),
                admitting: Vec::new(),
                rejoining: Vec::new(),
                missing: 0,
                missed: 0,
                lost: 0,
                admissions: VecDeque::new(),
                rejoins: VecDeque::new(),
                on_quorum: Vec::new(),
                back: Vec::new(),
                published: None,
                follows: Check::Made,
            }),
        }
    }

    /// Each version pushed and written, with what it required: what the
    /// tests here and in `following`'s hold a run to.
    pub(super) fn written(&self) -> Vec<(String, Option<String>)> {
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
                published: state.published.clone(),
                pending: None,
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
            published: state.published.clone(),
            pending: state.pending.clone().map(|(version, deadline)| Pending {
                version,
                deadline,
                waited: state.unwaited.clone().map_or(Waited::For, Waited::Not),
            }),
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
            let reported = store.join(super::store::REPORT).exists();
            let held = Store::at(store, Duration::ZERO).is_err();
            state.held.push(held);
            state.reported.push(reported);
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
            restart: None,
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
        if let Some(refused) = superseded(&mut state, (manifest, &signed.signer().name), statement)
        {
            return Ok(refused);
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
        state.written_into(manifest);
        Ok(Verdict::Written {
            version: manifest.version.clone(),
        })
    }
}

impl State {
    /// The machine once its writer wrote `manifest`'s version: restarting
    /// into it later, said written and not yet run, where a person or an
    /// inhibitor holds its restart; otherwise started into it, on trial.
    fn written_into(&mut self, manifest: &atomos_update::manifest::Manifest) {
        if self.restarting == Restarting::Held {
            self.pending = Some((manifest.version.clone(), manifest.deadline));
            return;
        }
        self.before = Some(self.version.clone());
        self.version = manifest.version.clone();
        self.before_root = self.root_hash;
        self.root_hash = manifest.root_hash;
        self.declared.push(manifest.declared.clone());
        self.boot = Boot::OnTrial;
        self.away = 2;
        self.admissions = self.admitting.clone().into();
        self.missed = self.missing;
        self.lingers += u32::try_from(self.admitting.len()).unwrap_or(u32::MAX);
        self.rejoins = self.rejoining.clone().into();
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
    // Its capabilities as the machine's own lines say them, read by the
    // one reader of those lines -- a known fact is made by the hardware
    // crate's readers alone --; what else the lines say is set below.
    let capabilities: Vec<&str> = minimum
        .capabilities
        .iter()
        .map(|capability| capability.word())
        .collect();
    let capabilities = if capabilities.is_empty() {
        "none".to_owned()
    } else {
        capabilities.join(",")
    };
    let secure_boot = if minimum
        .capabilities
        .contains(&atomos_hardware::capability::Capability::SecureBoot)
    {
        "secure-boot on"
    } else {
        "secure-boot absent"
    };
    let read = atomos_hardware::inventory::read(
        &atomos_hardware::inventory::Inventory::default()
            .lines()
            .replacen(
                "capabilities none\n",
                &format!("capabilities {capabilities}\n"),
                1,
            )
            .replacen("secure-boot absent", secure_boot, 1),
    )
    .expect("the machine's lines");
    assert_eq!(read.had(), minimum.capabilities, "the capabilities written");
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
        // Its capabilities say whether it has a graphics card drawn on;
        // which card is no part of what it is judged by.
        ..read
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
                right: atomos_vault::administrator::rights::Right::read(right).expect("a right"),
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
pub(crate) struct Project {
    _directory: tempfile::TempDir,
    pub(super) at: PathBuf,
    pub(crate) key: PrivateKey,
    pub(crate) administrators: Vec<Administrator>,
}

impl Project {
    /// A project of one machine, `gw`, nick's key good from today
    /// for 300 days: what each test begins with, here and in
    /// `following`'s tests.
    pub(crate) fn new() -> Self {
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
        let keys = at.join("atomos.project.keys");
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
                     one\nplane: gw\nretention:\n  security_evidence: 90d\nadministrators:\n{}",
                    entry(record, key, "full")
                ),
            )
            .expect("a project");
    }

    /// The project's file changed as `change` says, what it holds
    /// beside kept: nick's key renewed, another administrator admitted
    /// beside nick, or the brake's limits changed.
    pub(super) fn changed(&mut self, change: Change) {
        let file = self.at.join("atomos.project.yaml");
        let text = std::fs::read_to_string(&file).expect("the project");
        let [nick] =
            <[Administrator; 1]>::try_from(self.administrators.clone()).expect("one administrator");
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
        let config = &project.machine("gw").expect("assembled").machine.config;
        config.declaration().expect("published").lines()
    }

    /// The machine `gw` as the command line names it, by its file: what
    /// a publication is asked for, here and in `following`'s tests.
    pub(crate) fn place(&self) -> reading::Place {
        let [place] = <[reading::Place; 1]>::try_from(
            reading::places(Some(&self.at.join("gw.atomos.yaml"))).expect("read"),
        )
        .expect("one machine");
        place
    }

    /// The machine's keys, where its store of versions published is kept:
    /// what a publication is handed, here and in `following`'s tests.
    pub(super) fn keys(&self) -> PathBuf {
        self.at.join("keys")
    }

    /// The project's keys, above its machines' own: its db key's one
    /// place.
    fn project_keys(&self) -> PathBuf {
        self.at.join("atomos.project.keys")
    }

    /// Where the versions published to `gw` are kept, and the brake's
    /// manifests and approvals beside them.
    pub(super) fn store(&self) -> PathBuf {
        self.keys().join("published")
    }

    /// The project's file, beside which the brake's record is kept.
    pub(crate) fn file(&self) -> PathBuf {
        self.at.join("atomos.project.yaml")
    }

    /// A finished build of `gw` of `version`, its root carrying
    /// `base-files` at `release`:
    /// a system of its own, `seed` its bytes, its verity partition, and a
    /// UKI whose command line names the two and whose `.osrel` says its
    /// version and the digest of what the project declares, it and its
    /// boot loader signed by the db key.
    pub(crate) fn built(&self, version: &str, release: &str, seed: u8) -> PathBuf {
        use crate::testing::enrolling::tests::{an_image, an_image_released};
        let system: Vec<u8> = (0..4 * 4096u32)
            .map(|n| u8::try_from(n % 251).unwrap_or_default() ^ seed)
            .collect();
        let written = atomos_image::verity::write(&system, [7; 32]).expect("held");
        let keys = self.project_keys();
        let db = atomos_build_signer::secure_boot::DbKey::new(
            &std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("the key"),
            &std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("its certificate"),
        )
        .expect("a signer");
        let project = reading::resolution(&self.file()).expect("the project reads");
        let config = &project.machine("gw").expect("assembled").machine.config;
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
    pub(super) fn published(&self, image: &Path, machine: &Machine) -> Result<String, Error> {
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
                following: None,
            },
            machine,
            &Output::new(false),
        )
    }
}

/// The tests' register's checkpoint key, made from the seed [`vault_as`]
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
pub(super) fn registered(project: &Project, kinds: &[atomos_register::act::Kind]) {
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
                seeded: atomos_vault::administrator::seed::Seed::generate()
                    .expect("a seed")
                    .identity()
                    .and_then(|identity| identity.public())
                    .expect("its keys"),
                expires: atomos_vault::administrator::Day::at(1_000_000_000),
                rights: atomos_vault::administrator::rights::Grants::full().into(),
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
                checkpoint: None,
                device: None,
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
fn nothing_is_pushed_to_a_machine_the_register_locked_ordered_wiped_or_revoked() {
    use atomos_register::act::Kind;
    let project = Project::new();
    vault_as(&project, Vaulting::Seeded);
    let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
    let image = project.built("20240101t0000z", "13.1", 1);
    for (kinds, standing, ending) in [
        (&[Kind::Lock][..], "locked", "atomos device unlock gw"),
        (
            &[Kind::Lock, Kind::Wipe][..],
            "to be wiped",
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
        ("laptop", &project.key),
        &atomos_output::Output::new(false),
    )
    .expect("not named");
}

#[test]
fn a_register_that_does_not_read_holds_every_push_back() {
    let project = Project::new();
    let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
    let image = project.built("20240101t0000z", "13.1", 1);
    vault_as(&project, Vaulting::Seeded);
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
    assert!(
        said.ends_with(
            "is not the verifier of the checkpoint key the vault's register_checkpoint makes: the \
             register is read with the key it was written with"
        ),
        "{said}"
    );
    assert!(machine.written().is_empty(), "{:?}", machine.written());
}

/// What the project's vault holds, as a row of a table lays it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Vaulting {
    /// No vault.
    Absent,
    /// A vault that keeps no seed.
    Unseeded,
    /// The seed of a register being begun alone.
    Beginning,
    /// The seed, and the highest checkpoint held beside it.
    Seeded,
    /// [`Vaulting::Seeded`], a line of its file changed by hand: its seal
    /// broken, its names as they were.
    Broken,
    /// [`Vaulting::Seeded`], the register's entries' names taken out of its
    /// file by hand: its seal broken, its names keeping no seed.
    EditedOut,
}

/// The project's vault beside `project`'s file laid as `vaulting` says --
/// anchored to the project's file, encrypted to its key, keeping the seed
/// [`registered`] signs with and, beside the seed, the empty register's
/// checkpoint, which every register of that key extends -- through its one
/// writer, the guard (REQ-VAULT-287), and then changed by hand where the
/// row says so.
pub(super) fn vault_as(project: &Project, vaulting: Vaulting) {
    use crate::register::{BEGUN, HELD, SEED};
    let path = crate::vault::beside(&project.file());
    if path.exists() {
        std::fs::remove_file(&path).expect("taken away");
    }
    // A vault laid anew by hand, held to no copy of the one taken away.
    crate::vault::written::forgotten(&path);
    if vaulting == Vaulting::Absent {
        return;
    }
    let mut made = atomos_vault::project::Vault::create(&[project.key.public().expect("public")])
        .expect("a vault");
    made.anchored(&crate::vault::anchor_now(&project.file()).expect("an anchor"))
        .expect("anchored");
    let seed = atomos_secret::Buffer::from(&[7; 32][..]);
    match vaulting {
        Vaulting::Beginning => made.put_generated(BEGUN, &seed).expect("put"),
        Vaulting::Seeded | Vaulting::Broken | Vaulting::EditedOut => {
            made.put_generated(SEED, &seed).expect("put");
            let scratch = tempfile::tempdir().expect("a directory");
            let empty =
                atomos_register::kept::Kept::open(scratch.path(), checkpoint_key(), "office")
                    .expect("an empty register");
            made.put_generated(HELD, &atomos_secret::Buffer::from(empty.note().as_bytes()))
                .expect("put");
        }
        Vaulting::Absent | Vaulting::Unseeded => {}
    }
    let mut guard = crate::vault::Guard::taken(&project.file()).expect("taken");
    guard.write_anew(&made).expect("written");
    drop(guard);
    let text = std::fs::read_to_string(&path).expect("the vault");
    let edited: String = text
        .lines()
        .filter_map(|line| match vaulting {
            Vaulting::EditedOut if line.starts_with(SEED) => None,
            // One letter of the seed's sealed value changed for another:
            // the line still reads, and the seal over the lines no longer
            // holds.
            Vaulting::Broken if line.starts_with(&format!("{SEED}\t")) => {
                let fields: Vec<&str> = line.split('\t').collect();
                let value: String = fields[1]
                    .chars()
                    .enumerate()
                    .map(|(at, letter)| match (at, letter) {
                        (4, 'A') => 'B',
                        (4, _) => 'A',
                        (_, letter) => letter,
                    })
                    .collect();
                Some(format!(
                    "{}\t{value}\t{}\n",
                    fields[0],
                    fields[2..].join("\t")
                ))
            }
            _ => Some(format!("{line}\n")),
        })
        .collect();
    assert_eq!(
        edited == text,
        !matches!(vaulting, Vaulting::Broken | Vaulting::EditedOut)
    );
    std::fs::write(&path, &edited).expect("edited");
    if matches!(vaulting, Vaulting::Broken | Vaulting::EditedOut) {
        assert!(matches!(
            atomos_vault::project::Vault::open(&edited, &project.key),
            Err(atomos_vault::Error::Unsealed)
        ));
    }
}

/// What a push and the project ledger read of a register: none, none
/// because whether one was begun cannot be told, gw locked, the register
/// lost by what, or refused saying what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    None,
    Untold,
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

/// What reading the register says where the vault, as `vaulting` lays
/// it, keeps no seed for a directory there.
fn unseeded(vaulting: Vaulting, signs: bool) -> &'static str {
    match (vaulting, signs) {
        (Vaulting::Absent, _) => "holds a register, and there is no project's vault",
        (Vaulting::Unseeded, true) => {
            "keeps no register_checkpoint for: it was begun with another vault"
        }
        _ => {
            "keep no register_checkpoint for it: it was begun with another vault, or the name \
             was taken out of this one, which breaks its seal"
        }
    }
}

/// What a command reads of the register beside `vaulting`, the vault, and
/// `directory`, the register's directory -- one that signs, `signs`, from
/// the vault its key opens, one that reads from the names it keeps in the
/// clear: the rule of the coordinator's cut of 2026-12-29.
fn expected(vaulting: Vaulting, directory: Holding, signs: bool) -> Reading {
    let lost = |missing| Reading::Lost(missing);
    let seeded = match directory {
        Holding::Absent => lost(crate::register::Missing::Directory),
        Holding::Whole => Reading::Locked,
        Holding::VerifierOnly => lost(crate::register::Missing::Log),
        Holding::LogOnly => lost(crate::register::Missing::Verifier),
    };
    let none = if directory == Holding::Absent {
        Reading::None
    } else {
        Reading::Refused(unseeded(vaulting, signs))
    };
    let untold = if directory == Holding::Absent {
        Reading::Untold
    } else {
        Reading::Refused(unseeded(vaulting, signs))
    };
    match (vaulting, signs) {
        (Vaulting::Absent, _) | (Vaulting::Unseeded, true) => none,
        (Vaulting::Unseeded | Vaulting::EditedOut, false) => untold,
        // The seed of one being begun named alone: a first write cut short,
        // or the other name taken out, which the opened vault tells.
        (Vaulting::Beginning, false) => Reading::Untold,
        (Vaulting::Beginning, true) => match directory {
            Holding::Whole => Reading::Locked,
            Holding::Absent | Holding::VerifierOnly | Holding::LogOnly => Reading::None,
        },
        (Vaulting::Seeded, _) | (Vaulting::Broken, false) => seeded,
        (Vaulting::Broken | Vaulting::EditedOut, true) => Reading::Refused(
            "the project's vault is refused, and nothing of the admission register or the \
             project ledger is read from it",
        ),
    }
}

/// Verifies: D-20261225-0413-3, 0379; the coordinator's cut of 2026-12-29
/// (brief registerbegunsealed). Technique: decision-table. Oracle:
/// specification.
///
/// Every row of what the vault holds -- no vault, a vault without the seed,
/// the seed of a register being begun, the seed, the seed with the seal
/// broken, the seed's names taken out by hand -- what the register's
/// directory holds -- nothing, all, a verifier and no log, a log and no
/// verifier -- and the kind of command: one that signs, a push, reading
/// from the vault its key opens, and one that reads, the project ledger's
/// list, from the names in the clear. None only where the opened vault
/// proves none begun or nothing logged yet -- the push saying plainly where
/// none was begun that the project keeps none yet --; untold, never none,
/// where a reader without the key cannot tell; the register lost wherever
/// the vault keeps the seed and a part is not there; a directory the vault
/// keeps no seed for refused; and a vault whose seal is broken refused to
/// every command that signs -- the names taken out and the register deleted
/// among them, never "keeps no register yet". Nothing is made by reading.
#[test]
fn a_register_is_read_as_none_only_where_the_opened_vault_proves_none_begun() {
    use crate::vault::begun::Sight;
    let project = Project::new();
    let root = crate::register::directory(&project.file());
    let mut rows = 0;
    for vaulting in [
        Vaulting::Absent,
        Vaulting::Unseeded,
        Vaulting::Beginning,
        Vaulting::Seeded,
        Vaulting::Broken,
        Vaulting::EditedOut,
    ] {
        for directory in [
            Holding::Absent,
            Holding::Whole,
            Holding::VerifierOnly,
            Holding::LogOnly,
        ] {
            vault_as(&project, vaulting);
            holding(&project, directory);
            let vault = std::fs::read(crate::vault::beside(&project.file())).ok();
            let (output, kept) = atomos_output::Output::kept(false);
            let pushed = crate::register::pushable(&project.file(), ("gw", &project.key), &output);
            let held = crate::register::held(
                &project.file(),
                Sight::Unopened,
                &atomos_output::Output::kept(false).0,
            );
            assert_eq!(root.exists(), directory != Holding::Absent);
            assert_eq!(
                std::fs::read(crate::vault::beside(&project.file())).ok(),
                vault,
                "nothing is written by reading"
            );
            for (signs, read) in [(true, pushed.map(|()| None)), (false, held.map(Some))] {
                let row = format!("{vaulting:?} {directory:?} signs {signs}");
                rows += 1;
                match expected(vaulting, directory, signs) {
                    Reading::None => {
                        if let Some(held) = read.expect(&row) {
                            assert_eq!(held.read.checkpoint.size, 0, "{row}");
                            assert!(!held.told.untold(), "{row}");
                        }
                    }
                    Reading::Untold => {
                        let held = read.expect(&row).expect("read");
                        assert!(held.told.untold(), "{row}");
                        assert_eq!(held.read.checkpoint.size, 0, "{row}");
                    }
                    Reading::Locked => {
                        let refused = read.map(|held| {
                            let held = held.expect("read");
                            let (_, gw) = held
                                .read
                                .register
                                .named("gw", &[atomos_register::identity::Subject::Device])
                                .expect("named");
                            assert_eq!(gw.standing, atomos_register::standing::Standing::Locked);
                        });
                        if signs {
                            let said = atomos_error::said(refused.expect_err(&row).as_ref());
                            assert!(said.contains("says gw is locked"), "{row}: {said}");
                        } else {
                            refused.expect(&row);
                        }
                    }
                    Reading::Lost(missing) => {
                        let refused = read.expect_err(&row);
                        let lost = refused
                            .downcast_ref::<crate::register::Lost>()
                            .expect("lost");
                        assert_eq!(lost.missing, missing, "{row}");
                        assert_eq!(lost.directory, root, "{row}");
                        assert_eq!(lost.project, "office", "{row}");
                    }
                    Reading::Refused(said) => {
                        let refused = read.expect_err(&row);
                        assert!(refused.downcast_ref::<crate::register::Lost>().is_none());
                        let text = atomos_error::said(refused.as_ref());
                        assert!(text.contains(said), "{row}: {text}");
                    }
                }
            }
            // Only where the opened vault proves none begun and no
            // directory is there: the push says plainly that the project
            // keeps no register yet.
            assert_eq!(
                kept.status().contains(crate::register::NO_REGISTER_YET),
                matches!(vaulting, Vaulting::Absent | Vaulting::Unseeded)
                    && directory == Holding::Absent,
                "{vaulting:?} {directory:?}: {}",
                kept.status()
            );
        }
    }
    assert_eq!(rows, 48);
}

/// Verifies: the coordinator's cut of 2026-12-29 (brief
/// registerbegunsealed, its breaker). Technique: example. Oracle:
/// specification.
///
/// The register's seed's names taken out of the vault by hand and the
/// register deleted: `atomos publish` refuses, through its real push path,
/// saying the vault refused, and nothing is pushed -- never a project that
/// keeps no register yet.
#[test]
fn names_edited_out_of_the_vault_and_the_register_deleted_push_nothing() {
    use atomos_register::act::Kind;
    let project = Project::new();
    let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
    let image = project.built("20240101t0000z", "13.1", 1);
    vault_as(&project, Vaulting::Seeded);
    registered(&project, &[Kind::Lock]);
    vault_as(&project, Vaulting::EditedOut);
    std::fs::remove_dir_all(crate::register::directory(&project.file())).expect("deleted");
    let said = atomos_error::said(
        project
            .published(&image, &machine)
            .expect_err("refused")
            .as_ref(),
    );
    assert!(
        said.starts_with(
            "the project's vault is refused, and nothing of the admission register or the \
             project ledger is read from it"
        ),
        "{said}"
    );
    assert!(!said.contains(crate::register::NO_REGISTER_YET), "{said}");
    assert!(machine.written().is_empty(), "{:?}", machine.written());
}

/// Verifies: D-20261225-0413-3, 0379. Technique: state-transition.
/// Oracle: specification.
///
/// A machine locked, to be wiped or revoked; the register taken away: every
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
    vault_as(&project, Vaulting::Seeded);
    let root = crate::register::directory(&project.file());
    let aside = project.at.join("register-aside");
    for (kinds, standing, ended) in [
        (&[Kind::Lock][..], "locked", &[Kind::Unlock][..]),
        (
            &[Kind::Lock, Kind::Wipe][..],
            "to be wiped",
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
             machine it holds as locked, to be wiped or revoked stays so"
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
            ("laptop", &project.key),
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
            crate::register::held(
                &project.file(),
                crate::vault::begun::Sight::Unopened,
                &atomos_output::Output::kept(false).0,
            )
            .expect("it reads")
            .read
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
    let store =
        Store::at(project.keys().join("published"), super::store::LOCK_WAIT).expect("the store");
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
    // Beside them, the lock a publication holds the store by, and the
    // machine's report as it said it settled on the version.
    assert_eq!(names, ["20240101t0000z", "lock", "manifest", "report"]);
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

/// Verifies: REQ-UPDATE-264, REQ-UPDATE-265, REQ-UPDATE-267,
/// REQ-UPDATE-278. Technique: state-transition -- published, published
/// again, a version that falls back, the same published once more.
/// Oracle: specification -- decision 0098: the manifest each publication
/// signed names the root hash the machine is pushed, the store keeps each
/// barrier and the newest whole, and no report is kept while a version
/// is pushed.
#[test]
fn what_a_machine_runs_in_the_field_follows_each_publication_it_settled_on_and_no_other() {
    use super::field::{self, Field, Unasked};
    let project = Project::new();
    let field = || field::of("office", "gw", &project.keys()).expect("asked");
    let machine = Machine::running(project.administrators.clone(), "20230101t0000z");
    machine.state.borrow_mut().store = Some(project.store());
    assert_eq!(field(), Field::NotAsked(Unasked::Unpublished));
    // Each version kept as published: its root hash the one the
    // manifest signed for it named, which the machine was pushed.
    let kept = |version: &str| {
        let Field::Kept(former) = field() else {
            panic!("{version} is not what the field says: {:?}", field());
        };
        assert_eq!(former.version, version);
        assert_eq!(former.root_hash, machine.state.borrow().root_hash);
        assert_eq!(
            former.uki,
            project.store().join(version).join(format!("{version}.efi"))
        );
        former
    };
    let first = project.built("20240101t0000z", "13.1", 1);
    project.published(&first, &machine).expect("published");
    let barrier = kept("20240101t0000z");
    // Kept as the finished build it is, under the version's name.
    let mut files: Vec<String> = std::fs::read_dir(project.store().join("20240101t0000z"))
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    files.sort();
    assert_eq!(
        files,
        [
            "efi",
            "loader.efi",
            "manifest.json",
            "root-verity.raw",
            "root.raw"
        ]
        .map(|ending| format!("20240101t0000z.{ending}"))
    );
    let second = project.built("20240201t0000z", "13.1", 2);
    project.published(&second, &machine).expect("published");
    let newest = kept("20240201t0000z");
    assert_ne!(newest.root_hash, barrier.root_hash);
    // The first, its release's barrier, is kept whole as it was
    // published, its UKI naming the root hash the machine ran it by.
    let image = std::fs::read(&barrier.uki).expect("the barrier kept");
    assert_eq!(
        atomos_update::release::root_hash(&image),
        Some(barrier.root_hash)
    );
    // A version that does not start: the machine falls back, and what
    // it runs is not known here until a publication reads it settled.
    machine.state.borrow_mut().fails = true;
    let third = project.built("20240301t0000z", "13.1", 3);
    project.published(&third, &machine).expect_err("fell back");
    assert_eq!(field(), Field::NotAsked(Unasked::Unsettled));
    machine.state.borrow_mut().fails = false;
    project.published(&third, &machine).expect("published");
    kept("20240301t0000z");
    // Every push found the report taken away first, though each
    // publication kept one before it pushed.
    let pushes = machine.state.borrow().reported.clone();
    assert_eq!(pushes, [false; 4], "{pushes:?}");
}

/// What a project changes between a barrier's build and the next
/// version's: each a line of the declaration the build digests.
#[derive(Debug, Clone, Copy)]
pub(super) enum Change {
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
    let store =
        Store::at(project.keys().join("published"), super::store::LOCK_WAIT).expect("the store");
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
fn a_server_of_a_cluster_restarts_once_it_admits_it_and_each_hop_waits_until_it_is_back_whole() {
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
    for (version, release, seed) in [("20240101t0000z", "13.1", 1), ("20250101t0000z", "14.1", 3)] {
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
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test sets the mode of the directory it just made"
        )]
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
    let kept = project
        .store()
        .join("20240101t0000z/20240101t0000z.manifest.json");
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
    let kept = super::kept::manifest_in(&store, super::store::MANIFEST, &project.administrators)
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
    let again = super::kept::manifest_in(&store, super::store::MANIFEST, &project.administrators)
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
    assert!(
        refused.contains("gw refused 20240101t0000z: \""),
        "{refused}"
    );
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
    for (version, release, seed) in [("20240101t0000z", "13.1", 1), ("20250101t0000z", "14.1", 3)] {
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
                following: None,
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
fn a_hop_restarted_into_after_the_patience_ends_the_run_written_and_the_next_run_goes_on() {
    // Requirement: M9.63 -- publish waits per hop until the machine runs
    // the version, and a machine whose person or an inhibitor holds the
    // restart is said "written" at the end of its patience and the run
    // ends with no failure; run again, it goes on where the machine is,
    // the hop written never pushed again (decision 0098's resumable
    // chain); and D-20261229-2152-4 with the coordinator's decision of
    // 2026-12-29 23:12 -- until 05-updateclass computes the class, every
    // manifest signs no deadline, so that no restart is enforced.
    // Technique: state transitions over the machine -- written and held;
    // still held; restarted into the hop. Oracle: the brief of
    // updatedeadlines (Do 4).
    let project = Project::new();
    for (version, release, seed) in [("20240101t0000z", "13.1", 1), ("20250101t0000z", "14.1", 3)] {
        let image = project.built(version, release, seed);
        let keeper = Machine::running(project.administrators.clone(), "20231201t0000z");
        project.published(&image, &keeper).expect("published");
    }
    let machine = Machine::running(project.administrators.clone(), "20230601t0000z");
    machine.state.borrow_mut().restarting = Restarting::Held;
    let image = project.built("20260101t0000z", "15.1", 5);
    // Ended at the first hop, written, once the patience is waited out.
    let clock = Moved::new();
    assert_eq!(
        project
            .publishing(&image, &machine, false, &clock)
            .expect("written"),
        "20240101t0000z"
    );
    assert_eq!(
        clock.passed(),
        Patience::MACHINE.settling,
        "the patience waited out"
    );
    assert_eq!(machine.written(), [("20240101t0000z".to_owned(), None)]);
    assert_eq!(
        machine.state.borrow().pending,
        Some(("20240101t0000z".to_owned(), None)),
        "no deadline signed"
    );
    // Run again while it is held: the hop is not pushed again.
    assert_eq!(
        project.published(&image, &machine).expect("written"),
        "20240101t0000z"
    );
    assert_eq!(machine.written().len(), 1);
    // Restarted into it: the run goes on, hop by hop.
    {
        let mut state = machine.state.borrow_mut();
        state.version = state.pending.take().expect("written").0;
        state.restarting = Restarting::AtOnce;
    }
    assert_eq!(
        project.published(&image, &machine).expect("published"),
        "20260101t0000z"
    );
    assert_eq!(machine.written().len(), 3);
    // What is said of a written hop: by when, where it has a deadline.
    let pending = |deadline| Pending {
        version: "20260101t0000z".to_owned(),
        deadline,
        waited: Waited::For,
    };
    assert_eq!(
        super::written("gw", &pending(None)),
        "gw: 20260101t0000z written, and restarted into as its person or an inhibitor allows -- \
         run atomos publish again after it to go on"
    );
    assert_eq!(
        super::written(
            "gw",
            &pending(Some(atomos_update::deadline::Deadline {
                at: jiff::Timestamp::constant(1_798_761_600, 0),
            }))
        ),
        "gw: 20260101t0000z written, and restarted into by its deadline 2027-01-01T00:00:00Z \
         at the latest -- run atomos publish again after it to go on"
    );
}

#[test]
fn a_hop_written_whose_restart_nothing_waits_for_fails_the_run_by_the_wait_s_name() {
    // Requirement: the coordinator's choice A of 2027-01-01 -- a version
    // written whose restart's wait does not run (its start refused for want
    // of its profile, 231/APPARMOR; killed; failed and not yet started
    // again) is never a hop that waits for its person: the publication
    // fails, naming the machine and the unit, with the wait's last words.
    // Technique: state transitions -- not waited for until the patience's
    // end; not waited for at first and then waited for. Oracle: the
    // report's three states.
    let project = Project::new();
    let image = project.built("20240101t0000z", "13.1", 1);
    let words = "atomos-update-restart.service: Main process exited, code=exited, \
                 status=231/APPARMOR\natomos-update-restart.service: Failed with result \
                 'exit-code'.\u{1b}[2J";
    let machine = Machine::running(project.administrators.clone(), "20230601t0000z");
    {
        let mut state = machine.state.borrow_mut();
        state.restarting = Restarting::Held;
        state.unwaited = Some(words.to_owned());
    }
    let clock = Moved::new();
    let unwaited = project
        .publishing(&image, &machine, false, &clock)
        .expect_err("nothing waits");
    assert_eq!(
        atomos_error::said(unwaited.as_ref()),
        "gw: 20240101t0000z is written, and nothing waits for its restart: \
         atomos-update-restart.service does not run -- its last words on the machine:\n\
         atomos-update-restart.service: Main process exited, code=exited, \
         status=231/APPARMOR\natomos-update-restart.service: Failed with result \
         'exit-code'.\\x1b[2J"
    );
    assert_eq!(
        clock.passed(),
        Patience::MACHINE.settling,
        "its patience waited out"
    );
    assert_eq!(machine.written().len(), 1);
    // Run again once a wait runs: the hop written, waited for.
    machine.state.borrow_mut().unwaited = None;
    assert_eq!(
        project.published(&image, &machine).expect("written"),
        "20240101t0000z"
    );
    assert_eq!(machine.written().len(), 1, "not pushed again");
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
        fell.contains("gw fell back to 20230101t0000z: 20240101t0000z did not complete a start"),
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
                following: None,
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
    let certificate = project.project_keys().join("secure-boot-db.crt");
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
            following: None,
        },
        &failing,
        &Output::new(false),
    )
    .expect_err("failed");
    let said = atomos_error::said(failed.as_ref());
    assert!(
        said.contains("gw could not write 20240201t0000z: \"the slot is gone\""),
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
            following: None,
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
            following: None,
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
        let unaccepted = super::pinned(&read, "gw", &Output::new(false))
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
    let read = crate::reading::resolution(&file).expect("the project reads");
    let refused = super::pinned(&read, "gw", &Output::new(false))
        .map(|_| ())
        .expect_err("none");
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
    let unmade = super::pinned(&read, "gw", &Output::new(false))
        .map(|_| ())
        .expect_err("unmade");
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
        super::pinned(&read, "gw", &Output::new(false)).expect("taken"),
        atomos_cryptography::tls::Pin::read(&made).expect("a pin")
    );
    std::fs::write(&public, "ssh-ed25519 AAAAkey gw\n").expect("written");
    let other = super::pinned(&read, "gw", &Output::new(false))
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
fn a_version_built_here_is_built_once_the_machine_is_settled_and_a_failed_build_pushes_nothing() {
    // Built as `atomos install` builds one: here, for a machine whose
    // vault opens at boot and with no project's vault to make its own
    // from, so the build stops before its first step -- before the
    // settings, which bind a network the image does not declare, are
    // bound -- and says why (REQ-VAULT-241).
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
    // The machine's PCR policy keys, which a build looks for before it
    // binds anything (REQ-BUILD-801): stand-ins, as it stops before it
    // reads one.
    for file in crate::material::PCR_POLICY_KEYS {
        crate::material::keep_file(&keys, file, "a stand-in", 0o600).expect("laid");
    }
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
    let asking =
        crate::vault::Asking::new(true, &crate::command_line::arguments::Unlocking::default());
    let refused = published(
        &Asked {
            place: &place,
            image: Image::Built {
                machine: assigned,
                building: &building,
                asking: &asking,
            },
            keys: &keys,
            key: &project.key,
            patience: Patience::MACHINE,
            clock: &Moved::new(),
            planned: false,
            on_quorum: OnQuorum::Kept,
            following: None,
        },
        &machine,
        &Output::new(false),
    )
    .expect_err("no vault");
    let said = atomos_error::said(refused.as_ref());
    assert!(said.contains("there is no vault to make it from"), "{said}");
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
            published: None,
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
pub(super) fn approved_in(store: &Path, approval: &[u8]) -> [u8; 32] {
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
        follows: None,
        root_hash: [3; 32],
        system: held,
        verity: held,
        uki: held,
        requirements: atomos_hardware::requirements::Requirements::default(),
        expires: Day::today().days_later(30),
        deadline: None,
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
fn a_publication_past_its_count_is_pushed_and_recorded_as_exceeded_and_no_approval_handed() {
    use atomos_brake::ledger::{Acted, Record};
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
    // Pushed, with no approval to hand over: its signer holds `full`, whom
    // no count blocks (decision 0418), so the machine writes it -- this one
    // of the test's own does not brake -- and it is recorded as exceeded,
    // which every run reminds of first until an owner confirms it.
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
    let alerts = crate::brake::told(&file, &crate::brake::now()).alerts;
    assert!(
        alerts[0].starts_with("gw: 1 publications by nick done past a limit of the velocity brake"),
        "{alerts:?}"
    );
}
