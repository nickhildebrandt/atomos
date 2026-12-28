// SPDX-License-Identifier: Apache-2.0

//! The record of a build (§13).
//!
//! The same configuration a week later is a different image — packages come
//! from outside, on somebody else's schedule, and an update of Debian is a
//! new input. It has to be **explainable**: which Debian release it was
//! laid from, what state the archive was in, which steps ran and which came
//! from the cache, and every package it carries. That is this record, written
//! beside the image by whoever writes the image.
//!
//! It is the build's **lock list** as well (Q-328): the archive's state with
//! every release file and index it is made of, every package by version and SHA-256, the variables as they were
//! filled and every step by its key. `atomos build --from-record` reads it
//! back and builds from exactly those inputs ([`crate::recorded`]). It is
//! plain JSON, which carries no version (§13a).

use atomos_concordance::Kind;
use atomos_debian::relation::{Operator, Relation};
use atomos_debian::status;
use atomos_modulekit::migration::Component;
use atomos_modulekit::migration::vector::{Unreadable, Vector};
use atomos_modulekit::packages::Built;
use atomos_modulekit::rootfs::{Content, LastComponent, Rootfs, resolve_entries};
use serde::{Deserialize, Serialize};

use crate::miss::Outcome;
use crate::upstream::{Asked, ReleaseFile};

/// The record of one build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Manifest {
    /// The atomos that built it, by its version.
    pub atomos: &'static str,
    /// The commit that atomos was built from, as it says it to `--version`;
    /// none where it did not know it (decision 0068).
    pub commit: Option<String>,
    /// The compiler that atomos was built with, where its tooling stated it
    /// (Q-328).
    pub toolchain: Option<Toolchain>,
    /// The configuration's `name`.
    pub configuration: String,
    /// The build's moment, RFC 3339 in UTC: when its system was packed.
    pub built: String,
    /// The version: the moment of the build's inputs, to the minute, as the
    /// image's `os-release`, its UKI's `.osrel` and its UKI's name carry it
    /// (Q-325 and decision 0078, amended 2026-12-23): `20261209t0130z`.
    pub version: String,
    /// What the image declares of whom its machine trusts and how it brakes
    /// -- the administrators, the recovery key and the brake's limits, as
    /// `atomos_brake::declaration::Declaration::lines` writes them -- whose
    /// digest the build stamped into its `os-release`; empty for a machine
    /// that takes no updates. What `atomos publish` declares in the
    /// manifest of this version, whatever the project declares by then,
    /// held to that digest (the coordinator's ruling of 2026-12-24).
    pub declaration: String,
    /// The UKI, the file a machine starts; the system it starts is in a slot
    /// beside it, held to its `root_hash` (decision 0061).
    pub image: Image,
    /// Every file the build wrote, one per format (Q-085).
    pub outputs: Vec<Output>,
    /// The container images of atomos's own services the build packed
    /// (roadmap M15.27): each by its digests and the program it was packed
    /// from, their layout the file `outputs` names `containers` -- the lock
    /// list's container digests (Q-328), which a build from the record is
    /// held to ([`crate::recorded`]). None for a build that packed none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers: Option<Containers>,
    /// The Debian release its root was laid from, by its codename:
    /// [`atomos_config::debian::RELEASE`], trixie, the release whose number
    /// the image's `/etc/debian_version` says (the file `base-files` writes;
    /// `os-release` says atomos, M24.56).
    pub release: String,
    /// The archive its packages came from, when a step installed any.
    pub archive: Option<Archive>,
    /// Every variable the build filled to read the configuration, of every
    /// file of the project, and where each one came from: an input like a
    /// package version (§13, §15.7).
    pub variables: Vec<Variable>,
    /// Every step of the plan, in order.
    pub steps: Vec<Step>,
    /// The bytes of the files the tree held when it was packed: the memory
    /// the build held it in, which a run that builds several machines at
    /// once counts for this one the next time (roadmap M15.79). Like
    /// `durations`, how the build ran and nothing of what went into the
    /// image; none for a record laid down without a build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_bytes: Option<u64>,
    /// The epochs the steps were kept under, each with what it is made of
    /// (§13): the code that runs a step, [`STEP_RUNNER`], first, then the
    /// epoch of each module of the plan, in the order its first step
    /// runs -- what the next build compares its own with, to say which
    /// part of an epoch moved where a step ran because one did
    /// ([`crate::miss`]).
    pub epochs: Vec<Epoch>,
    /// How long each step of the build took, the command's own -- reading
    /// the configuration, opening the cache -- and the plan's and the
    /// packing's alike, in its route's order: the times its
    /// lines said, laid in by the command that writes the record, up to
    /// the record itself (roadmap M15.49's phases, kept with every image).
    /// The one place a time on the clock is kept: a step of the plan's
    /// entry names its key, which joins it with its row in `steps`
    /// (REQ-BUILD-17). Like `built`, nothing of what went into the image:
    /// two builds of one configuration differ in it (§13).
    pub durations: Vec<Timing>,
    /// Every package installed in it.
    pub packages: Vec<Package>,
    /// Every file and link a package laid in systemd's and udev's
    /// directories ([`SYSTEMD_AND_UDEV`]), with the package whose list
    /// names it, as the packages were installed -- what the package tooling
    /// laid there among it, which [`Self::tooling`] says the finished image
    /// does without, as [`Self::packages`] names every package installed:
    /// the parts of systemd and udev an image is built with, so that a
    /// change of them is seen before a release carries it
    /// (D-20261228-0305-2; archreview-r107 R107-5).
    pub systemd_and_udev: Vec<Packaged>,
    /// The package tooling the finished image does without, and what of it
    /// stayed and why (Q-402, decision 0064).
    pub tooling: Tooling,
    /// What atomos laid into the image itself, beside every package: its
    /// programs, the objects a step compiled from atomos's own source, and
    /// the trees of the atomos Manual and the atomos Desktop -- each file by
    /// its place and the SHA-256 of the bytes the image holds there, in name
    /// order (roadmap M4.102).
    pub laid: Vec<Laid>,
    /// What the image took of the base line (roadmap M24.21): each recipe
    /// whose outputs a step's needs resolve to, laid above the base by the
    /// build ([`crate::taken`]), by its name and version, with each file
    /// and link it laid and the output that declared each -- so that a
    /// claim can ask where a file came from. None where no step's need
    /// resolves to one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub taken: Vec<Taken>,
    /// The project's own fonts the image carries (D-20261227-1526-29), in
    /// the order its configuration names them: each by its place and the
    /// SHA-256 of the bytes the image holds there, with the licence and the
    /// embedding right the project names and the faces the file holds.
    /// Empty where it carries none: the key is always written, as every
    /// other of the record's is.
    pub fonts: Vec<Font>,
    /// Every account and group the image defines, by name: what atomos
    /// Identity holds its persons' and groups' names to, so that none is
    /// one an image uses (decision 0388).
    pub accounts: Accounts,
    /// What the configuration copied into the image (`files`), each copy in
    /// its order by its place and the SHA-256 of every file of it the image
    /// holds, with the documents its supplier attached to it (roadmap
    /// M4.105).
    pub copied: Vec<Copied>,
    /// What the build downloaded and laid into the image as it is, in the
    /// plan's order: each by its place, the SHA-256 it was pinned to and
    /// the finished tree holds there, the release and the package URL its
    /// module names, and -- for a Go program -- the modules its own build
    /// information names (decision 0047; roadmap M4.82, M15.69).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub downloaded: Vec<Downloaded>,
    /// The documents the build wrote beside the image -- its bill of
    /// materials -- each by the SHA-256 of its bytes: a document is read as
    /// atomos's only where the record of the build that wrote it names it
    /// here (roadmap M4.105). Filled once those documents are made from the
    /// rest of the record ([`Manifest::writing`]).
    pub documents: Vec<Written>,
    /// What a person had to be told about this build — the same warnings the
    /// build said, each by its identifier (§6a, decision 0042).
    pub warnings: Vec<Warning>,
    /// What the image needs of a machine's hardware, at its minimum and its
    /// recommended level, as its configuration and its UKI derive it
    /// (`atomos_config::requirements`): what `atomos publish` signs into
    /// the manifest of the version, and what `atomos install` holds the
    /// machine to before it writes.
    pub requirements: atomos_hardware::requirements::Requirements,
    /// Each shortfall below the recommended level the configuration
    /// acknowledges, with its reason -- what `atomos doctor`, which reads
    /// the record and no configuration, holds a machine to as the installer
    /// does (decisions 0099, 0154).
    pub hardware_warnings: atomos_config::requirements::Acknowledged,
    /// What the image answers on, one port of a service on one network at
    /// a time: every opening of the configuration's one list
    /// (`atomos_config::openings`), in its order -- which the bill of
    /// materials describes as the image's services (roadmap M4.113).
    pub services: Vec<Service>,
    /// What the configuration says that the hardware's rules apply by
    /// (`atomos_config::requirements::configuration`): what `atomos doctor`,
    /// which reads the record and no configuration, judges a machine by as
    /// the installer does (decision 0099 as amended 2026-12-24).
    pub hardware_configuration: atomos_hardware::fitness::Configuration,
    /// The generations of each entry of the project's vault the workloads
    /// of the machine's cluster are given, as the image was built with
    /// them, in the entries' order: what a rotation's next phase waits to
    /// find in the record of the version each member was published last --
    /// never a clock (decision 0060 as amended 2026-12-30). Empty for a
    /// machine of no cluster, and where its workloads name no entry the
    /// vault holds.
    pub vault_entries: Vec<atomos_config::workload::projection::VaultEntry>,
    /// What the configuration and atomos claim beside each other, and every
    /// conflict between what the person adds and what atomos holds the
    /// build said, the files of atomos's a copy took over among them
    /// (decision 0276, Consequences; roadmap M3.169): for `doctor`, the
    /// publication's plan and the fleet. Each conflict's acknowledgement is
    /// its finding's in `warnings`, by its identifier and subject, bound to
    /// the digest of its facts.
    pub conflicts: atomos_config::conflicts::Recorded,
}

/// One port a service of the image answers on, on one network: an opening
/// of the configuration's, as the bill of materials describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Service {
    /// The service, by its name (`atomos_config::openings::Of::service`):
    /// `ssh`, `resolver`, or an operator's service by its entry's.
    pub name: String,
    /// Whether atomos runs it, rather than a program an entry of the
    /// configuration's `services` names.
    pub runs_from_atomos: bool,
    /// The network it is reached from, which is also its interface.
    pub network: String,
    /// `tcp` or `udp`.
    pub protocol: &'static str,
    /// The port.
    pub port: u16,
    /// The machine's address on that network, where the configuration
    /// writes it: none where the network's DHCP or a dialled session hands
    /// it out, which no build knows.
    pub address: Option<String>,
    /// Whether whoever uses it proves who it is first; none where atomos
    /// does not know (an operator's service).
    pub authenticated: Option<bool>,
    /// Whether using it crosses a boundary of trust: every use but that of
    /// the one other machine of the project it is opened for -- a client
    /// of any network, the internet's, a guest's or a tunnel's, is outside
    /// the machine's trust.
    pub trust_boundary: bool,
    /// The one other machine of the project it is opened for, and what
    /// flows between them; none where any client of the network may ask.
    pub peer: Option<Peer>,
}

/// The one other machine of the project a service is opened for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Peer {
    /// Its address.
    pub address: String,
    /// Which way what flows goes, seen from the service, as CycloneDX
    /// says it.
    pub flow: atomos_cyclonedx_form::Flow,
    /// What flows, by its name: `backups`, `address-leases`,
    /// `control-plane`, `pod-network`.
    pub data: &'static str,
}

/// What the machine `config` describes answers on, as the record keeps it:
/// each opening ([`atomos_config::openings::openings`]) with what it is
/// for, how its callers are known and where it is reached.
fn services(config: &atomos_config::schema::Config) -> Vec<Service> {
    atomos_config::openings::openings(config)
        .iter()
        .map(|opening| {
            let of = opening.of();
            Service {
                name: of.service(),
                runs_from_atomos: of.runs_from_atomos(),
                network: opening.network().to_owned(),
                protocol: opening.protocol().word(),
                port: opening.port(),
                address: config
                    .networks
                    .iter()
                    .find(|network| network.name.value == opening.network())
                    .and_then(atomos_config::schema::networks::Network::own_address),
                authenticated: of.authenticated(),
                trust_boundary: of.peer().is_none(),
                peer: of.exchange(opening.protocol()).map(|exchange| Peer {
                    address: exchange.peer.to_owned(),
                    flow: flow(exchange.direction),
                    data: exchange.data,
                }),
            }
        })
        .collect()
}

/// The configuration's `direction` as CycloneDX says it: the one place
/// the two meet.
const fn flow(direction: atomos_config::openings::Direction) -> atomos_cyclonedx_form::Flow {
    use atomos_config::openings::Direction;
    use atomos_cyclonedx_form::Flow;
    match direction {
        Direction::Outbound => Flow::Outbound,
        Direction::BiDirectional => Flow::BiDirectional,
    }
}

/// The names of the accounts and groups an image defines: as its own
/// databases list them, each in the order of its lines, and the users of the
/// moment its services run as, which no database lists (REQ-BUILD-716).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Accounts {
    /// Every account `/etc/passwd` defines.
    pub passwd: Vec<String>,
    /// Every group `/etc/group` defines.
    pub group: Vec<String>,
    /// Every user of the moment a service unit runs as (`DynamicUser=yes`):
    /// its `User=`, or the unit's name without instance and type -- `runner`
    /// for `runner@.service` -- which systemd names the user by, in name
    /// order; none where the image defines an account of that name, which
    /// systemd takes as it is (systemd.exec(5)).
    pub dynamic: Vec<String>,
}

impl Accounts {
    /// The accounts and groups of the finished tree, read by the one reader
    /// of their databases (decision 0290): a line that is no entry names
    /// none.
    #[must_use]
    pub fn of(image: &Rootfs) -> Self {
        let names = |database: atomos_accounts::Database| {
            let text = image
                .read(database.path())
                .map_or_default(String::from_utf8_lossy);
            database
                .identities(&text)
                .map(|identity| identity.name.to_owned())
                .collect()
        };
        let dynamic: std::collections::BTreeSet<String> = crate::units::services(image)
            .iter()
            .filter(|unit| unit.of_the_moment())
            .map(crate::units::Loaded::named)
            .collect();
        Self {
            passwd: names(atomos_accounts::Database::Passwd),
            group: names(atomos_accounts::Database::Group),
            dynamic: dynamic.into_iter().collect(),
        }
    }
}

/// A warning the build raised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Warning {
    /// Its identifier in the catalogue: its page is `docs/warnings/<id>.md`.
    pub id: &'static str,
    /// What it said.
    pub text: String,
    /// Which of its entry's subjects it is about, where it has one
    /// (decision 0154).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// The configuration's reason, where it acknowledged it (Q-225).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<String>,
    /// The digest of the facts it was raised for, which its acknowledgement
    /// is bound to (`atomos_config::warnings::Warning::digest`; CD-F4 (a)):
    /// written where it has facts, a held finding of the configuration's or
    /// the tree's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Said without holding the build, though its entry is one a build is
    /// held by (`atomos_config::warnings::Warning::said_alone`):
    /// `unbuilt-tpm-staging` where a passphrase or the hypervisor opens the
    /// vault (the coordinator's ruling of 2026-12-28). Written only then.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub said_alone: bool,
}

impl Warning {
    /// The finding `said`, as the record keeps it.
    #[must_use]
    pub fn of(said: &atomos_config::warnings::Said) -> Self {
        Self {
            id: said.warning.id(),
            text: said.warning.text.clone(),
            subject: said.warning.subject.clone(),
            acknowledged: said.because.clone(),
            digest: said.warning.digest(),
            said_alone: said.warning.said_alone,
        }
    }
}

/// The file a machine boots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Image {
    /// How large it is.
    pub bytes: u64,
    /// Its SHA-256, which is what says that this record is about that file.
    pub sha256: String,
    /// The root hash of the system it starts, as its command line carries
    /// it: what the system image in a slot is held to (decision 0061).
    pub root_hash: String,
}

/// One file a build wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Output {
    /// What it is: `uki`, the file `<name>.efi`; `root` and `root-verity`
    /// for the system for a slot and its verity partition, the files
    /// `<name>.root.raw` and `<name>.root-verity.raw` (decision 0061);
    /// and `loader`, `<name>.loader.efi`.
    pub format: &'static str,
    /// How large it is.
    pub bytes: u64,
    /// Its SHA-256: what `sha256sum` says of the file.
    pub sha256: String,
}

/// The container images of atomos's own services a build packed into one
/// image layout (roadmap M15.27; decision 0371 points 1 and 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Containers {
    /// The release's base layer every image is packed on, by its digest
    /// (roadmap M15.132).
    pub base: String,
    /// Each image, in the layout's order.
    pub images: Vec<Container>,
}

/// One container image a build packed, by what names it and what it was
/// packed from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Container {
    /// Its reference name in the layout's index.
    pub name: String,
    /// Its manifest's digest, `sha256:` and the hash: what names the image.
    pub manifest: String,
    /// Its configuration's digest.
    pub configuration: String,
    /// Its layers' digests, the base first.
    pub layers: Vec<String>,
    /// The program it was packed from: its one file by its place in the
    /// image and the SHA-256 of its bytes, and the crates it is built from.
    pub program: Laid,
    /// Its bill of materials (decision 0046), by the SHA-256 of the bytes
    /// [`crate::sbom::container`] makes of it: filled once made from the
    /// rest of the record ([`Manifest::writing`]).
    pub bill: String,
}

impl Containers {
    /// The images `packed` holds, each program with the crates `lists`
    /// names it built from.
    #[must_use]
    pub fn of(packed: &crate::containers::Packed, lists: &crate::sbom::crates::Lists) -> Self {
        let images = (packed.archive.images.iter())
            .zip(packed.images.iter().zip(&packed.programs))
            .map(|(image, (declared, sha256))| Container {
                name: image.name.clone(),
                manifest: image.manifest.to_string(),
                configuration: image.configuration.to_string(),
                layers: image.layers.iter().map(ToString::to_string).collect(),
                program: Laid {
                    name: declared.program.name.to_owned(),
                    kind: Kind::Program,
                    part: None,
                    files: vec![LaidFile {
                        path: declared.program.path.trim_start_matches('/').to_owned(),
                        sha256: sha256.clone(),
                    }],
                    crates: lists.get(declared.program.name).cloned(),
                    version: None,
                },
                bill: String::new(),
            })
            .collect();
        Self {
            base: packed.base.to_string(),
            images,
        }
    }
}

/// What a build knew about the archive (Q-079).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Archive {
    /// What was asked, in words.
    pub source: String,
    /// Whether this build got an answer: of the archive, or of
    /// snapshot.debian.org for a build from a record.
    pub answered: bool,
    /// The state it was in, as hexadecimal; absent when none is known.
    pub state: Option<String>,
    /// When a state that was not this build's answer was the answer.
    pub as_of: Option<String>,
    /// The moment the build stamped for now, in seconds since the epoch: the
    /// date of the release's own suite's release file, trixie's `InRelease`,
    /// every program's `SOURCE_DATE_EPOCH` (Q-277); absent when no state is
    /// known.
    pub epoch: Option<u64>,
    /// Each release file the state is made of, as it was verified: its
    /// address, its date, each index it names by hash and size, and -- for
    /// a build from a record -- where it was taken from (Q-328). As the lock
    /// list names them, where the build installs the state it names. Empty
    /// when no state is known.
    #[serde(default)]
    pub releases: Vec<ReleaseFile>,
}

/// The atomos that builds, as it says itself: what a record names it by,
/// and what a build from a record holds it to (decision 0068, Q-328).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Builder {
    /// The commit it was built from, as it says it to `--version`, where it
    /// knows it.
    pub commit: Option<String>,
    /// The compiler it was built with, where it was stated.
    pub toolchain: Option<Toolchain>,
}

/// The compiler an atomos was built with, as `rustc -vV` says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    /// The stable Rust release, `1.101.0`.
    pub release: String,
    /// The compiler's own commit in the Rust project's repository.
    pub commit: String,
}

impl std::fmt::Display for Toolchain {
    /// `rustc <release> (<commit>)`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "rustc {} ({})", self.release, self.commit)
    }
}

/// One variable, as it was filled ([`crate::variables::written`]): every
/// key always there, `null` where it names nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variable {
    /// The file that declares it, as the project names it: its path from
    /// the project's directory -- `atomos.project.yaml`, a machine's
    /// `<name>.atomos.yaml` -- or, for a file that is no project's, its
    /// name.
    pub file: String,
    /// Its name.
    pub name: String,
    /// Where its value came from: a literal, a path, or the command with its
    /// arguments.
    pub from: String,
    /// The value it had, exactly, in JSON's kind of it
    /// ([`crate::variables::recorded`]), for a literal and a command's: what
    /// a build from the record takes for a variable a command fills. `null`
    /// for a file's, which the record names by its digest alone: a file is
    /// the project's source, and what it holds -- a key, as like as not --
    /// travels with no image.
    pub value: atomos_json::Value,
    /// The SHA-256 of the file a file's variable read, as hexadecimal: what
    /// a build from the record holds the file to, read again. `null` for a
    /// literal and a command's.
    #[serde(deserialize_with = "Option::deserialize")]
    pub sha256: Option<String>,
}

/// What the record names the epoch of the code that runs a step by: the
/// constant the engine's build script writes it as.
pub const STEP_RUNNER: &str = "STEPS";

/// An epoch the steps of a build were kept under, as the record keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Epoch {
    /// Whose: [`STEP_RUNNER`], or a module by its name.
    pub of: String,
    /// The epoch, as a key holds it: a SHA-256, in hexadecimal.
    #[serde(with = "sha256")]
    pub epoch: [u8; 32],
    /// What it is made of (`atomos_epoch::Derived::parts`), in their order.
    pub parts: Vec<EpochPart>,
}

impl Epoch {
    /// The epoch of `of`, `epoch`, made of `parts`.
    #[must_use]
    pub fn of<'a>(
        of: &str,
        epoch: &[u8; 32],
        parts: impl IntoIterator<Item = &'a (&'a str, [u8; 32])>,
    ) -> Self {
        Self {
            of: of.to_owned(),
            epoch: *epoch,
            parts: parts
                .into_iter()
                .map(|(part, digest)| EpochPart {
                    part: (*part).to_owned(),
                    digest: *digest,
                })
                .collect(),
        }
    }
}

/// One part of an [`Epoch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochPart {
    /// Its name: `code`, `crate atomos-init`.
    pub part: String,
    /// Its SHA-256, in hexadecimal.
    #[serde(with = "sha256")]
    pub digest: [u8; 32],
}

/// One step of the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    /// The module that did it, by its name.
    pub module: &'static str,
    /// What it did, in the module's words.
    pub summary: String,
    /// Its key, whole: what the cache keeps its result under.
    pub key: String,
    /// Its result from the cache, or why it ran: written down as whether
    /// its result came from the cache, `from_cache`, and where it ran, the
    /// reason the build said it ran, `ran_because` -- the run's own, or the
    /// one the record of the build before explains ([`Manifest::explained_by`],
    /// Q-312), before the record is written.
    #[serde(flatten)]
    pub outcome: Outcome,
    /// What it cost where it ran ([`crate::accounting`]): what its programs
    /// spent of the processor and held of the memory -- how the build ran,
    /// as `built` says when, and nothing of what went into it. None where
    /// it came from the cache; its time is in `durations`, by its key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost: Option<crate::accounting::Cost>,
    /// Every recipe of the build facility it asked for where it ran, and
    /// every environment a recipe builds in, in the order it asked: what
    /// each makes, its key, and whether its result was served from the
    /// store or built, and why ([`crate::facility::Asked`]).
    /// Left out where it asked for none, as a step from the cache never does.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recipes: Vec<crate::facility::Asked>,
}

/// A step's [`Outcome`] as the record writes it, among the step's fields:
/// whether its result came from the cache, `from_cache`, and where it ran,
/// why, `ran_because` -- left out where it came from the cache. Read back by
/// the record's one reader ([`crate::recorded`]).
impl Serialize for Outcome {
    fn serialize<S: serde::Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = to.serialize_map(None)?;
        match self {
            Self::FromTheCache => map.serialize_entry("from_cache", &true)?,
            Self::Ran(miss) => {
                map.serialize_entry("from_cache", &false)?;
                map.serialize_entry("ran_because", miss)?;
            }
        }
        map.end()
    }
}

/// A SHA-256 as the record writes it: in hexadecimal, as every digest of
/// it is; read back only where it is one.
pub(crate) mod sha256 {
    /// `digest` in hexadecimal.
    pub(crate) fn serialize<S: serde::Serializer>(
        digest: &[u8; 32],
        to: S,
    ) -> Result<S::Ok, S::Error> {
        to.serialize_str(&atomos_hexadecimal::encode(digest))
    }

    /// A SHA-256 written in hexadecimal; refused where it is none.
    pub(crate) fn deserialize<'de, D: serde::Deserializer<'de>>(
        from: D,
    ) -> Result<[u8; 32], D::Error> {
        let written = <String as serde::Deserialize>::deserialize(from)?;
        crate::recorded::unhex(&written).ok_or_else(|| {
            <D::Error as serde::de::Error>::custom(format!("`{written}` is no SHA-256"))
        })
    }
}

/// How long one step of a build took, as the build said it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Timing {
    /// The step, as its line named it: the plan's steps by their summaries.
    pub step: String,
    /// A step of the plan's key, whole, as its row in `steps` carries it:
    /// what joins the two, never their names (REQ-BUILD-17).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The phase of the build's work it is, as its timeline names it:
    /// `check`, `fetch`, `plan`, `step`, `assemble`, `pack`, `boot`,
    /// `output`, `cache`, `keys`, `record`, or `other`.
    pub phase: &'static str,
    /// The module that did it, for a step of the plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<&'static str>,
    /// How it ended: `ran`, or `cached` where its result came from the
    /// cache -- the timeline's words.
    pub outcome: &'static str,
    /// How long it took, in microseconds, as the timeline counts them.
    pub microseconds: u64,
    /// What it spent besides, for a stage of the engine's, which its
    /// watchdog measures ([`crate::spent`]): none for the command's own
    /// steps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spent: Option<Spent>,
}

/// What a stage of the engine's spent besides its time on the clock, in
/// microseconds: what tells a stage that computed from one a full host
/// stretched (decision 0051, amended 2026-12-27). A figure the kernel did
/// not say is left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Spent {
    /// On a processor in user mode: the build's own code.
    pub user_microseconds: u64,
    /// On a processor in system mode: the kernel, working for the build.
    pub system_microseconds: u64,
    /// On a processor, the programs the build ran meanwhile -- a
    /// sandbox's, a step's maintainer scripts --, reaped or still running.
    pub programs_microseconds: u64,
    /// Its threads' waits for a processor, added over them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queued_microseconds: Option<u64>,
    /// For a stage held to its own thread's processor time: that thread's
    /// time on a processor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_microseconds: Option<u64>,
    /// And that thread's wait for one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_queued_microseconds: Option<u64>,
    /// How long at least one task of the build's control group waited for
    /// the processors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stalled_on_processors_microseconds: Option<u64>,
    /// For the disks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stalled_on_disks_microseconds: Option<u64>,
    /// For memory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stalled_on_memory_microseconds: Option<u64>,
}

impl From<&crate::spent::Spent> for Spent {
    fn from(spent: &crate::spent::Spent) -> Self {
        // A stage of more than half a million years is no stage.
        let micro =
            |length: std::time::Duration| u64::try_from(length.as_micros()).unwrap_or(u64::MAX);
        let [processors, disks, memory] = spent.stalled.map(|stalled| stalled.map(micro));
        Self {
            user_microseconds: micro(spent.user),
            system_microseconds: micro(spent.system),
            programs_microseconds: micro(spent.programs),
            queued_microseconds: spent.queued.map(micro),
            thread_microseconds: spent.own.map(|own| micro(own.ran)),
            thread_queued_microseconds: spent.own.map(|own| micro(own.waited)),
            stalled_on_processors_microseconds: processors,
            stalled_on_disks_microseconds: disks,
            stalled_on_memory_microseconds: memory,
        }
    }
}

/// One installed package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Package {
    /// Its name.
    pub name: String,
    /// The version installed.
    pub version: String,
    /// The architecture it was built for.
    pub architecture: String,
    /// The SHA-256 of its `.deb`, as the archive's signed index names it --
    /// or, for a package atomos built, of the file dpkg installed; absent
    /// for a package neither names (Q-084).
    pub sha256: Option<String>,
    /// Where that `.deb` is below the root of Debian's archives -- the same
    /// whichever mirror served it.
    pub path: Option<String>,
    /// For a package atomos built, which no archive has, the source it was
    /// built from, in place of [`Package::path`]: an address its module pins
    /// by its digest. Left out of the record for every other package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_from: Option<String>,
    /// The source package it was built from, by the name and version dpkg
    /// keeps (its `Source` field, or the package itself where it names
    /// none): what Debian's security tracker files a vulnerability against.
    /// Absent for a package dpkg did not install.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    /// The source packages whose code it carries beyond its own, each at
    /// the version it was built with (`Built-Using`): a signed kernel's
    /// `linux`, a static program's libraries. A vulnerability of one is a
    /// vulnerability of this package too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub built_using: Vec<Source>,
    /// The source packages linked statically into it, each at the version
    /// it was linked with (`Static-Built-Using`, Debian Policy 7.8): a Go
    /// or Rust program's standard library and crates, which dh-golang and
    /// dh-cargo record there. A vulnerability of one is this package's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_built_using: Vec<Source>,
}

/// A source package, at one version: what a binary package was built from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Source {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
}

/// One thing atomos laid into an image itself, rather than a package
/// installing it (roadmap M4.102).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Laid {
    /// Its name: a program's, as its crate and its file are named; an
    /// object's, as the kernel names the program in it; a tree's,
    /// `atomos-manual` or `atomos-desktop`.
    pub name: String,
    /// What it is.
    pub kind: Kind,
    /// The part of the image it is in, where that is not the system:
    /// `initramfs`, where its first file lies.
    pub part: Option<&'static str>,
    /// Its files, in path order: a program's and an object's one, a
    /// tree's every one -- and `atomos-init`'s two on a machine with a
    /// screen, its first in the initramfs and its copy in the system's root
    /// (decision 0269).
    pub files: Vec<LaidFile>,
    /// What a program is built from: the crates the list handed with it
    /// names, as the release that built it wrote it beside it
    /// ([`crate::sbom::crates`]). None for a program handed with no list,
    /// whose crates are not known -- and for an object or a tree, which
    /// link none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crates: Option<Vec<Crate>>,
    /// The version of the release it is laid from, where it is laid from
    /// one: the firmware's ([`Kind::Firmware`]). None for what atomos built
    /// itself, which is of the atomos that built the image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// A recipe of the base line the image took ([`Manifest::taken`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Taken {
    /// The recipe, by its name.
    pub recipe: String,
    /// Its version.
    pub version: String,
    /// Each file laid, in path order.
    pub files: Vec<TakenFile>,
    /// Each link laid, in path order: a link has no bytes of its own.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<TakenLink>,
}

/// A file of a recipe the image took: its place, the SHA-256 of the bytes
/// the image holds there, and the runtime output of the recipe that
/// declared it -- itself, or the directory installed whole it is below.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TakenFile {
    /// Its place, from the image's root.
    pub path: String,
    /// The SHA-256 of its bytes, in hexadecimal.
    pub sha256: String,
    /// The output that declared it, by its path.
    pub output: String,
}

/// A link of a recipe the image took: its place, its target, and the
/// output that declared it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TakenLink {
    /// Its place, from the image's root.
    pub path: String,
    /// What it points to.
    pub target: String,
    /// The output that declared it, by its path.
    pub output: String,
}

/// A crate a program atomos laid is built from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Crate {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The SHA-256 of its archive, as the lock the program was built with
    /// pins it.
    pub sha256: String,
    /// Whether the program carries its code.
    pub scope: Scope,
}

/// Whether a program carries a crate's code, in CycloneDX's words of a
/// component's scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// It does: the crate is linked into it.
    Required,
    /// It does not: the crate is a procedural macro, or what only one
    /// brings in, which runs where the program is built.
    Excluded,
}

impl Scope {
    /// Every scope.
    pub const ALL: [Self; 2] = [Self::Required, Self::Excluded];

    /// The word the record and the list write it with, and the list is read
    /// by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Excluded => "excluded",
        }
    }
}

/// A copy the configuration made into the image (`files`), as the finished
/// tree holds it, with the documents its supplier attached to it (decision
/// 0281, R3; roadmap M4.105).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Copied {
    /// Where it was copied to: the copy's `to`.
    pub to: String,
    /// Whether it copied a tree rather than one file.
    pub tree: bool,
    /// Its files, in path order, each by its place and the SHA-256 of the
    /// bytes the image holds there: one for a file, each one of a tree.
    pub files: Vec<LaidFile>,
    /// Its links, in path order, each by its place and its target: a copy
    /// of a link, or each link of a tree. A link has no bytes of its own,
    /// and a document names none of it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LaidLink>,
    /// The documents its supplier attached to it, in the order the
    /// configuration names them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub documents: Vec<Attached>,
}

/// A file the build downloaded from its publisher and laid into the image
/// as it is, or a file of a downloaded archive it laid
/// (`atomos_modulekit::download`), as the finished tree holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Downloaded {
    /// The name it is pinned under in the lock list: the archive's, for a
    /// file of one.
    pub name: String,
    /// Its place in the image.
    pub path: String,
    /// Its name in the archive it is a file of, as the archive spells it,
    /// where it is one: none for a download laid whole.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// The SHA-256 of the bytes the image holds there, which are the bytes
    /// it was pinned to -- a file of an archive's own, as its module pins
    /// it.
    pub sha256: String,
    /// The address it was fetched from, as its pin names it.
    pub url: String,
    /// The address as its module wrote it, the month's placeholder
    /// unexpanded.
    pub template: String,
    /// Its version: the release its module names, or the month its address
    /// names; none where neither says one.
    pub version: Option<String>,
    /// Its package URL: its publisher's at its version, or a generic
    /// package of its name, version, SHA-256 and address where its
    /// publisher has none -- for a file of an archive, the archive's, the
    /// file its subpath.
    pub purl: String,
    /// Whether it is a program -- an ELF file -- or data.
    pub program: bool,
    /// What it carries that no reader of the build opens, as its module
    /// says it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carried: Option<String>,
    /// What its own build information says it is built from, for a Go
    /// program: none for any other file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub go: Option<GoProgram>,
}

/// What a Go program's build information names it built from, as the go
/// command embedded it (`atomos_elf::go_build`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoProgram {
    /// The Go that built it, as it names itself: `go1.26.12`.
    pub go: String,
    /// The program's main module, where it was built in one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main: Option<GoModule>,
    /// Every other module it links, in the order it names them.
    pub modules: Vec<GoModule>,
}

/// A Go module a program links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoModule {
    /// Its path, as the program requires it.
    pub path: String,
    /// The version required.
    pub version: String,
    /// What replaces it, where `go.mod` says something does: another
    /// module, or a directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<GoReplacement>,
}

/// What replaces a Go module a program requires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoReplacement {
    /// The module's path, or the directory's.
    pub path: String,
    /// The module's version: none for a directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl GoModule {
    /// The module whose code the program holds: the replacement's path and
    /// version where one replaces it -- a directory's path and none -- and
    /// else its own.
    #[must_use]
    pub fn linked(&self) -> (&str, Option<&str>) {
        match &self.replaced_by {
            Some(replacement) => (replacement.path.as_str(), replacement.version.as_deref()),
            None => (self.path.as_str(), Some(self.version.as_str())),
        }
    }
}

/// A security document attached to a copy (decision 0281, R3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attached {
    /// Where it is, as the configuration names it.
    pub from: String,
    /// The SHA-256 of its bytes: what the bill of materials refers to it
    /// by.
    pub sha256: String,
    /// What it is to the copy, as CycloneDX names the type of a reference to
    /// it: `bom`, `exploitability-statement` or `static-analysis-report`.
    pub kind: &'static str,
}

/// A document a build wrote, by what it is and the SHA-256 of its bytes:
/// what a reader of it holds it to before it reads it as atomos's
/// (roadmap M4.105).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Written {
    /// What it is: `bill-of-materials`.
    pub document: &'static str,
    /// The SHA-256 of its bytes.
    pub sha256: String,
}

/// What [`Written::document`] says of the image's bill of materials.
pub const BILL_OF_MATERIALS: &str = "bill-of-materials";

/// The SHA-256 of each bill of materials the record `text` names as its
/// build wrote it -- the image's ([`Manifest::documents`]) and each
/// container image's ([`Container::bill`]) -- as the record writes it: what
/// a bill is read as atomos's by, and only by (roadmap M4.105). A record
/// that names none names none.
///
/// # Errors
///
/// [`atomos_json::Error`], for a text that is no record of a build.
pub fn bills_written(text: &[u8]) -> Result<Vec<String>, atomos_json::Error> {
    /// As much of a record as names its documents.
    #[derive(Deserialize)]
    struct Record {
        #[serde(default)]
        documents: Vec<Document>,
        #[serde(default)]
        containers: Option<Images>,
    }
    /// A document it names.
    #[derive(Deserialize)]
    struct Document {
        document: String,
        sha256: String,
    }
    /// The container images it names.
    #[derive(Deserialize)]
    struct Images {
        images: Vec<Image>,
    }
    /// A container image, by its bill.
    #[derive(Deserialize)]
    struct Image {
        bill: String,
    }
    let record = atomos_json::from_slice::<Record>(text)?;
    let images = (record.containers.into_iter()).flat_map(|containers| containers.images);
    Ok((record.documents.into_iter())
        .filter(|written| written.document == BILL_OF_MATERIALS)
        .map(|written| written.sha256)
        .chain(images.map(|image| image.bill))
        .collect())
}

/// One file atomos laid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LaidFile {
    /// Where it is, from the root of its part.
    pub path: String,
    /// The SHA-256 of its bytes, as `sha256sum` says it.
    pub sha256: String,
}

/// One link a copy laid, as the image holds it (roadmap M4.105).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LaidLink {
    /// Where it is.
    pub path: String,
    /// What it points at, exactly as it is stored: never resolved here.
    pub target: String,
}

/// A font of the project's the image carries, read from the finished tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Font {
    /// Where it is in the image.
    pub path: String,
    /// Its file, as the configuration names it.
    pub file: String,
    /// The SHA-256 of its bytes, as `sha256sum` says it.
    pub sha256: String,
    /// The licence the project has it under, an SPDX licence expression.
    pub licence: String,
    /// Its embedding right's usage permission, as the project names it and
    /// every face states it: `installable`, `editable`, `preview_and_print`
    /// or `restricted`.
    pub embedding: &'static str,
    /// Each face the file holds, in its order.
    pub faces: Vec<FontFace>,
}

/// A face of a project's font.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FontFace {
    /// Its family.
    pub family: String,
    /// Its style.
    pub style: String,
    /// Whether a document may embed it only whole, never a subset.
    pub whole_only: bool,
    /// Whether a document may embed only its bitmaps.
    pub bitmaps_only: bool,
}

/// A font the configuration names that the finished tree does not hold as
/// the build laid it.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// Nothing, or no file, is at its place.
    #[error("the project's font {path} is not in the finished image, where the build laid it")]
    Missing {
        /// Its place.
        path: String,
    },
    /// What is there is not what its entry names.
    #[error("the project's font {path}, as the finished image holds it")]
    Unchecked {
        /// Its place.
        path: String,
        /// Why.
        #[source]
        why: atomos_config::schema::fonts::Unchecked,
    },
}

/// The project's own fonts `config` names, as the finished tree `image`
/// holds them: a desktop's or a kiosk's, each read again by the one reader
/// of fonts, for its faces -- what the image carries, never what was
/// handed to the build.
///
/// # Errors
///
/// [`Unlaid`] for a font that is not at its place in the tree, or whose
/// bytes there are not the font its entry names.
pub fn fonts(config: &atomos_config::schema::Config, image: &Rootfs) -> Result<Vec<Font>, Unlaid> {
    atomos_config::schema::fonts::carried(config)
        .flat_map(|(_, fonts)| fonts)
        .map(|font| {
            let path = font.path();
            let bytes = image
                .read(&path)
                .ok_or_else(|| Unlaid::Missing { path: path.clone() })?;
            let faces = font.checked(bytes).map_err(|why| Unlaid::Unchecked {
                path: path.clone(),
                why,
            })?;
            Ok(Font {
                sha256: digest(bytes),
                file: font.file.value.clone(),
                licence: font.licence.value.0.to_string(),
                embedding: font.embedding.value.0.word(),
                faces: faces
                    .into_iter()
                    .map(|face| FontFace {
                        family: face.family,
                        style: face.style,
                        whole_only: face.embedding.whole_only,
                        bitmaps_only: face.embedding.bitmaps_only,
                    })
                    .collect(),
                path,
            })
        })
        .collect()
}

/// The package tooling a finished image does without (Q-402, decision
/// 0064): what was taken out, and what of it stayed because the image needs
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Tooling {
    /// The packages taken out, by name. `packages` still names each: it is
    /// what dpkg installed, and the lock list a build from this record lays.
    pub removed: Vec<String>,
    /// The packages of the tooling that stayed, each with what kept it.
    pub kept: Vec<Kept>,
}

/// A package of the tooling that stayed in the image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Kept {
    /// Its name.
    pub package: String,
    /// What kept it: a package of the image's hard dependency on it, or a
    /// step that asked for it by name -- "git depends on perl".
    pub because: String,
}

/// What `dpkg` says is installed: each package's version, by its name and the
/// architecture it was built for.
pub type Versions = std::collections::BTreeMap<(String, String), String>;

impl Manifest {
    /// The record with the documents made from it named in it
    /// ([`Self::documents`]): its bill of materials, by the SHA-256 of the
    /// bytes [`crate::sbom::cyclonedx`] makes of it. Nothing of
    /// [`Self::documents`] goes into the bill, so that whoever writes the
    /// bill of this record writes the bytes it names.
    #[must_use]
    pub fn writing(mut self) -> Self {
        let bill = crate::sbom::cyclonedx(&self);
        self.documents = vec![Written {
            document: BILL_OF_MATERIALS,
            sha256: digest(bill.as_bytes()),
        }];
        // Each container image's bill, of which nothing of a bill goes in,
        // as whoever writes the bill of this record makes it.
        let bills: Vec<String> = (self.containers.iter())
            .flat_map(|containers| &containers.images)
            .map(|image| digest(crate::sbom::container(&self, image).as_bytes()))
            .collect();
        if let Some(containers) = &mut self.containers {
            for (image, bill) in containers.images.iter_mut().zip(bills) {
                image.bill = bill;
            }
        }
        self
    }

    /// The record of a build of the machine `config` describes, as far as
    /// its image says it: whose build it is, its moment `moment` and
    /// `version`, the UKI `uki` and the system its command line holds to
    /// `verity`, every file `outputs` names -- and what the image needs of a
    /// machine's hardware and how a machine below its recommended level is
    /// told so (decision 0099), and what it answers on (roadmap M4.113),
    /// derived here from the configuration and the UKI and nowhere else.
    /// How it was made -- the release, the archive,
    /// the variables, the steps, the packages and the warnings -- is the
    /// build's to add, and how long each step took the command's, which
    /// times them; each is empty here.
    ///
    /// The one way a record is begun: `atomos build`'s, and that of every
    /// test that lays a finished build down without building one, so that
    /// a field the build adds reaches each of them (stage 3 at 0dd5b3f5
    /// found a record written by hand that said nothing of what its image
    /// needs, which the installer refused).
    #[must_use]
    pub fn of(
        config: &atomos_config::schema::Config,
        (moment, version): (std::time::SystemTime, &str),
        (uki, verity): (&[u8], &atomos_image::verity::Verity),
        outputs: Vec<Output>,
    ) -> Self {
        let image = Image {
            bytes: uki.len() as u64,
            // Hashed already when the UKI is one of the files.
            sha256: outputs
                .iter()
                .find(|file| file.format == "uki")
                .map_or_else(|| digest(uki), |file| file.sha256.clone()),
            root_hash: verity.root_hash(),
        };
        Self {
            atomos: env!("CARGO_PKG_VERSION"),
            commit: None,
            toolchain: None,
            configuration: config.name.value.to_string(),
            built: crate::moment::recorded(moment),
            version: version.to_owned(),
            declaration: config
                .declaration()
                .map_or_else(String::new, |declared| declared.lines()),
            image,
            outputs,
            containers: None,
            release: String::new(),
            archive: None,
            variables: Vec::new(),
            steps: Vec::new(),
            tree_bytes: None,
            epochs: Vec::new(),
            durations: Vec::new(),
            packages: Vec::new(),
            systemd_and_udev: Vec::new(),
            tooling: Tooling::default(),
            laid: Vec::new(),
            taken: Vec::new(),
            fonts: Vec::new(),
            accounts: Accounts::default(),
            copied: Vec::new(),
            downloaded: Vec::new(),
            documents: Vec::new(),
            warnings: Vec::new(),
            requirements: needed(config, uki),
            hardware_warnings: atomos_config::requirements::acknowledged(config),
            services: services(config),
            hardware_configuration: atomos_config::requirements::configuration(config),
            vault_entries: config
                .cluster
                .as_ref()
                .map_or_else(Vec::new, atomos_config::project::Cluster::vault_entries),
            conflicts: atomos_config::conflicts::Recorded::default(),
        }
    }

    /// Each step that ran given the reason the build says it ran, in its
    /// place ([`crate::miss::explain`]): what the run knew, explained by
    /// the record of the build before, `earlier`, where there is one, and
    /// by the state of the archive this build stood on. Done once, before
    /// the record is written, so that what the build says and what its
    /// record keeps are one.
    pub fn explained_by(&mut self, earlier: Option<&crate::recorded::Recorded>) {
        let archive = (self.archive.as_ref()).and_then(|archive| archive.state.clone());
        crate::miss::explain(&mut self.steps, &self.epochs, archive.as_deref(), earlier);
    }

    /// The record as JSON, the way it is written down.
    #[must_use]
    pub fn json(&self) -> String {
        // Every field is a string, a number, a boolean or a list of them:
        // nothing here can fail to serialise.
        let mut text = atomos_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }
}

impl Archive {
    /// What a manifest says about what was asked, if anything was.
    #[must_use]
    pub fn of(asked: &Asked) -> Option<Self> {
        match asked {
            Asked::Nothing => None,
            Asked::Answered {
                source,
                state,
                releases,
            }
            | Asked::Recorded {
                source,
                state,
                releases,
            } => Some(Self {
                source: source.clone(),
                answered: true,
                state: Some(atomos_hexadecimal::encode(state)),
                as_of: None,
                epoch: asked.epoch(),
                releases: releases.clone(),
            }),
            Asked::Remembered {
                source,
                state,
                releases,
                since,
                ..
            } => Some(Self {
                source: source.clone(),
                answered: false,
                state: Some(atomos_hexadecimal::encode(state)),
                as_of: Some(crate::moment::recorded(*since)),
                epoch: asked.epoch(),
                releases: releases.clone(),
            }),
            Asked::Unknown { source, .. } => Some(Self {
                source: source.clone(),
                answered: false,
                state: None,
                as_of: None,
                epoch: None,
                releases: Vec::new(),
            }),
        }
    }
}

/// What the machine `config` describes needs of its hardware, its UKI
/// `uki` (decision 0099): from the configuration, the UKI and the fixed
/// share of every boot disk -- what a build records, and an update's
/// manifest carries for the writer to hold the machine to.
pub(crate) fn needed(
    config: &atomos_config::schema::Config,
    uki: &[u8],
) -> atomos_hardware::requirements::Requirements {
    atomos_config::requirements::derived(
        config,
        &atomos_config::requirements::Image {
            uki: uki.len() as u64,
            fixed: atomos_image::disk::BOOT_DISK,
        },
    )
}

/// The version the record `record` names (Q-325), as the name of its UKI
/// carries it: what `atomos install` and `atomos test` name the system they
/// write into slot A with. Nothing where the text is no record, or names no
/// version ([`atomos_init::esp::is_version`]).
#[must_use]
pub fn version(record: &str) -> Option<String> {
    let record: atomos_json::Value = atomos_json::from_str(record).ok()?;
    let version = record["version"].as_str()?;
    atomos_image::disk::version_of(&atomos_image::disk::version_name(version)).map(str::to_owned)
}

/// What the image of the record `record` declares of whom its machine trusts
/// and how it brakes, as its build recorded it ([`Manifest::declaration`]).
/// Nothing where the text is no record, or declares nothing.
#[must_use]
pub fn declaration(record: &str) -> Option<String> {
    let record: atomos_json::Value = atomos_json::from_str(record).ok()?;
    record["declaration"]
        .as_str()
        .filter(|declaration| !declaration.is_empty())
        .map(str::to_owned)
}

/// The configuration the record `record` names its image by
/// ([`Manifest::configuration`]): the `IMAGE_ID` the image says of itself.
/// Nothing where the text is no record, or names none.
#[must_use]
pub fn named(record: &str) -> Option<String> {
    let record: atomos_json::Value = atomos_json::from_str(record).ok()?;
    record["configuration"]
        .as_str()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// The generation vector of the build the record `record` is of: the
/// generation of each of `components` that its packages carry, each read by
/// the component's carrier ([`Vector::carried`], roadmap M16.2) -- what
/// `atomos publish` chains a machine's versions by (decision 0098) and the
/// migrations' planner plans from. Nothing where the text is no record, or
/// names no packages.
///
/// # Errors
///
/// The inner [`Unreadable`], where a carrier is installed at a version no
/// generation can be read from.
pub fn generations<'a>(
    record: &str,
    components: impl IntoIterator<Item = &'a Component>,
) -> Option<Result<Vector, Unreadable>> {
    let record: atomos_json::Value = atomos_json::from_str(record).ok()?;
    let packages: std::collections::BTreeMap<&str, &str> = record["packages"]
        .as_array()?
        .iter()
        .filter_map(|package| Some((package["name"].as_str()?, package["version"].as_str()?)))
        .collect();
    Some(Vector::carried(components, |name| {
        packages.get(name).copied()
    }))
}

/// The packages the image of the record `record` keeps, by name: every one
/// installed but those the removal of its package tooling took out
/// ([`Tooling::removed`]), which [`Manifest::packages`] still names.
/// Nothing where the text is no record, or names no packages.
#[must_use]
pub fn kept(record: &str) -> Option<std::collections::BTreeSet<String>> {
    let record: atomos_json::Value = atomos_json::from_str(record).ok()?;
    let removed: Vec<&str> = record["tooling"]["removed"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(atomos_json::Value::as_str)
        .collect();
    let packages = record["packages"].as_array()?;
    Some(
        packages
            .iter()
            .filter_map(|package| package["name"].as_str())
            .filter(|name| !removed.contains(name))
            .map(str::to_owned)
            .collect(),
    )
}

/// What the image of the record `record` needs of a machine's hardware.
/// Nothing where the text is no record, or carries no requirements.
#[must_use]
pub fn requirements(record: &str) -> Option<atomos_hardware::requirements::Requirements> {
    let record: atomos_json::Value = atomos_json::from_str(record).ok()?;
    atomos_json::from_value(record.get("requirements")?.clone()).ok()
}

/// The reasons the record `record` says the configuration acknowledged its
/// hardware's findings with ([`Manifest::hardware_warnings`]). Nothing where
/// the text is no record, or carries none.
#[must_use]
pub fn acknowledged(record: &str) -> Option<atomos_config::requirements::Acknowledged> {
    let record: atomos_json::Value = atomos_json::from_str(record).ok()?;
    atomos_json::from_value(record.get("hardware_warnings")?.clone()).ok()
}

/// What the record `record` says the configuration says that the hardware's
/// rules apply by ([`Manifest::hardware_configuration`]). Nothing where the
/// text is no record, or carries none.
#[must_use]
pub fn configuration(record: &str) -> Option<atomos_hardware::fitness::Configuration> {
    let record: atomos_json::Value = atomos_json::from_str(record).ok()?;
    atomos_json::from_value(record.get("hardware_configuration")?.clone()).ok()
}

/// The generations of each entry of the project's vault the image of the
/// record `record` was built with ([`Manifest::vault_entries`]). Nothing
/// where the text is no record, or says none.
#[must_use]
pub fn vault_entries(record: &str) -> Option<Vec<atomos_config::workload::projection::VaultEntry>> {
    let record: atomos_json::Value = atomos_json::from_str(record).ok()?;
    atomos_json::from_value(record.get("vault_entries")?.clone()).ok()
}

/// Every package `dpkg` says is installed, by name, with its checksum as the
/// archive's verified index names it -- or, for a package atomos built,
/// which no index names, as the step that installed it noted it beside the
/// tree ([`crate::run::Report::built`]): the SHA-256 of its file and the
/// source it was built from. Nothing in the image is taken for such a note,
/// so nothing a step ran can name a package by one. With each, the source
/// packages it was built from and carries, as dpkg's database names them.
///
/// Read from the image rather than from what was asked for: what was asked for
/// is a list of names, and what is installed is those and everything they
/// depend on, at the versions the archive had that day. An image with no
/// `dpkg` database has no packages to record.
///
/// # Errors
///
/// [`status::Error`], for a database that does not read.
pub fn installed(
    image: &Rootfs,
    catalogue: &crate::index::Catalogue,
    built: &[Built],
) -> Result<Vec<Package>, status::Error> {
    let mut packages: Vec<Package> = statuses(image)?
        .into_iter()
        .map(|installed| {
            let Installed {
                name,
                architecture,
                version,
                source,
                built_using,
                static_built_using,
            } = installed;
            let (sha256, path, built_from) =
                if let Some(entry) = catalogue.entry(&name, &version, &architecture) {
                    (Some(entry.sha256.clone()), Some(entry.path.clone()), None)
                } else {
                    let ours = built.iter().find(|built| {
                        (&built.name, &built.version, &built.architecture)
                            == (&name, &version, &architecture)
                    });
                    (
                        ours.map(|built| built.sha256.clone()),
                        None,
                        ours.map(|built| built.source.clone()),
                    )
                };
            Package {
                name,
                version,
                architecture,
                sha256,
                path,
                built_from,
                source: Some(source),
                built_using,
                static_built_using,
            }
        })
        .collect();
    packages.sort();
    Ok(packages)
}

/// The directories of systemd's and udev's files -- their programs,
/// units, generators, rules and settings -- as their packages lay them
/// below `/usr` and in `/etc`, whose files and links the record names with
/// the package each came from ([`Manifest::systemd_and_udev`]).
pub const SYSTEMD_AND_UDEV: [&str; 4] = [
    "/etc/systemd",
    "/etc/udev",
    "/usr/lib/systemd",
    "/usr/lib/udev",
];

/// Where dpkg keeps the list of the files each package it installed
/// ships, as the image keys it: `<package>.list`, or
/// `<package>:<architecture>.list` for a package of several architectures.
const LISTS: &str = "var/lib/dpkg/info/";

/// A file or a link a package laid: its path in the root's one spelling
/// ([`atomos_objects::NormalPath`]), and the package whose list names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Packaged {
    /// Its path.
    pub path: String,
    /// The package, by its name.
    pub package: String,
}

impl Packaged {
    /// Whether `image` holds a file or a link at its path, read through the
    /// image's links to its last component.
    #[must_use]
    pub fn laid_in(&self, image: &Rootfs) -> bool {
        let entries = image.entries();
        resolve_entries(entries, &self.path, LastComponent::Keep).is_ok_and(|reached| {
            entries
                .get(&reached.key)
                .is_some_and(|entry| !matches!(entry.content, Content::Directory))
        })
    }
}

/// Every file and link a package dpkg installed in `image` laid in
/// systemd's and udev's directories ([`SYSTEMD_AND_UDEV`]), with the
/// package, by the lists dpkg keeps: each path a list names in the root's
/// one spelling -- `/lib/systemd/x` is `/usr/lib/systemd/x` -- where the
/// image holds a file or a link, not what dpkg's filters left out, which
/// it lists all the same; in the order of paths, then packages. Nothing
/// for an image with no dpkg database.
#[must_use]
pub fn systemd_and_udev(image: &Rootfs) -> Vec<Packaged> {
    let mut packaged = std::collections::BTreeSet::new();
    let lists = (image.entries().range(LISTS.to_owned()..))
        .map_while(|(key, entry)| Some((key.strip_prefix(LISTS)?, entry)));
    for (name, entry) in lists {
        // A list of dpkg's own directory, none below it.
        let stem = name
            .strip_suffix(".list")
            .filter(|stem| !stem.contains('/'));
        let (Some(stem), Content::File(list)) = (stem, &entry.content) else {
            continue;
        };
        let package = stem.split_once(':').map_or(stem, |(package, _)| package);
        for line in String::from_utf8_lossy(list).lines() {
            let Ok(path) = atomos_objects::NormalPath::read(line) else {
                continue;
            };
            let within = SYSTEMD_AND_UDEV.iter().any(|directory| {
                path.text()
                    .strip_prefix(directory)
                    .is_some_and(|rest| rest.starts_with('/'))
            });
            let each = Packaged {
                path: path.text().to_owned(),
                package: package.to_owned(),
            };
            if within && each.laid_in(image) {
                packaged.insert(each);
            }
        }
    }
    packaged.into_iter().collect()
}

/// Every package `dpkg` keeps the files of in `image`, and its version:
/// not what was removed and left its configuration behind. Nothing for an
/// image with no `dpkg` database.
///
/// # Errors
///
/// [`status::Error`], for a database that does not read.
pub fn versions(image: &Rootfs) -> Result<Versions, status::Error> {
    Ok(statuses(image)?
        .into_iter()
        .map(|installed| ((installed.name, installed.architecture), installed.version))
        .collect())
}

/// One package as dpkg's database says it is installed.
struct Installed {
    name: String,
    architecture: String,
    version: String,
    source: Source,
    built_using: Vec<Source>,
    static_built_using: Vec<Source>,
}

/// Every package dpkg's database in `image` keeps the files of -- in any
/// state but `not-installed` and `config-files` ([`status::State`]) -- with
/// a name, an architecture and a version, which dpkg writes for each.
fn statuses(image: &Rootfs) -> Result<Vec<Installed>, status::Error> {
    let Some(status) = image.read(status::PATH) else {
        return Ok(Vec::new());
    };
    let status = String::from_utf8_lossy(status);
    let mut installed = Vec::new();
    for package in status::read(&status)? {
        let (Some(version), Some(architecture)) = (package.version(), package.architecture())
        else {
            continue;
        };
        if !package.status.state.files_on_disk() {
            continue;
        }
        installed.push(Installed {
            source: source(package.source()?, package.name, version),
            built_using: built_using(&package.relations("Built-Using")?),
            static_built_using: built_using(&package.relations("Static-Built-Using")?),
            architecture: architecture.to_owned(),
            name: package.name.to_owned(),
            version: version.to_owned(),
        });
    }
    Ok(installed)
}

/// The source package of a binary package `name` at `version`, as its
/// `Source` field, read by atomos-debian, names it -- `openssl`, or `gcc-14
/// (14.2.0-19)` where its version is not the package's -- and where there
/// is none, the package itself (Debian Policy 5.6.1).
pub(crate) fn source(
    named: Option<atomos_debian::source::Source<'_>>,
    name: &str,
    version: &str,
) -> Source {
    let (name, version) = atomos_debian::source::Source::or_own(named, name, version);
    Source {
        name: name.to_owned(),
        version: version.to_owned(),
    }
}

/// The source packages a `Built-Using` or `Static-Built-Using` field names,
/// each at the one version it was built with: `linux (= 6.12.57-1), gcc-14
/// (= 14.2.0-19)` (Debian Policy 7.8), the relationships as atomos-debian
/// reads them (decision 0273). An alternative with no `(= version)` names
/// no version, and nothing it could be matched at: it is passed over.
pub(crate) fn built_using(relations: &[Relation]) -> Vec<Source> {
    relations
        .iter()
        .flat_map(|relation| &relation.alternatives)
        .filter_map(|alternative| {
            let constraint = alternative.constraint.as_ref()?;
            (constraint.operator == Operator::Equal).then(|| Source {
                name: alternative.name.clone(),
                version: constraint.version.clone(),
            })
        })
        .collect()
}

/// The SHA-256 of these bytes, as lower-case hexadecimal: how the manifest,
/// and every sum the build writes down or compares, spells a digest.
pub(crate) fn digest(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// The SHA-256 of all `read` holds, spelled as [`Output::sha256`] is, read a
/// piece at a time ([`atomos_cryptography::digest::Hashing::update_from`]): a
/// system image is gigabytes.
///
/// # Errors
///
/// What reading it said.
pub fn digest_of(read: &mut dyn std::io::Read) -> Result<String, std::io::Error> {
    let mut hasher = atomos_cryptography::digest::Hashing::content();
    hasher.update_from(read)?;
    Ok(atomos_hexadecimal::encode(hasher.finish()))
}

/// What a finished build is held to before it is installed from (`atomos
/// install --image`, `atomos installer write`): whose build its record is,
/// every file it names, and the findings it keeps.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Finished {
    /// The configuration's `name`.
    pub configuration: String,
    /// Every file the build wrote, each by its format and SHA-256.
    pub outputs: Vec<Named>,
    /// Every finding the record keeps ([`Manifest::warnings`]).
    pub warnings: Vec<Finding>,
}

/// A finding a record keeps, as [`Warning`] writes it: by its identifier in
/// the catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Finding {
    /// Its identifier in the catalogue.
    pub id: String,
}

/// A file a record names, as [`Output`] writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Named {
    /// What it is, as [`Output::format`] names it.
    pub format: String,
    /// How large it is.
    pub bytes: u64,
    /// Its SHA-256.
    pub sha256: String,
}

/// Why a record could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("it is not the record of a build: {why}")]
pub struct Unread {
    /// What the reader said.
    pub why: String,
}

impl Finished {
    /// The record `text`, read for whose build it is and the files it names.
    ///
    /// # Errors
    ///
    /// [`Unread`] for text that is no record.
    pub fn read(text: &str) -> Result<Self, Unread> {
        atomos_json::from_str(text).map_err(|error| Unread {
            why: atomos_error::said(&error),
        })
    }

    /// The SHA-256s the record names for files of the formats `wanted`
    /// takes.
    #[must_use]
    pub fn sha256s(&self, wanted: impl Fn(&str) -> bool) -> Vec<&str> {
        self.outputs
            .iter()
            .filter(|output| wanted(&output.format))
            .map(|output| output.sha256.as_str())
            .collect()
    }

    /// Whether the record keeps a finding of `entry`: whether its build said
    /// it.
    #[must_use]
    pub fn keeps(&self, entry: &atomos_catalogue::Entry) -> bool {
        self.warnings.iter().any(|finding| finding.id == entry.id)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Finished, digest, digest_of, generations};

    /// The record of a build of `gw`, a machine alone in its project, begun
    /// as a build begins it ([`super::Manifest::of`]) from a UKI and a
    /// system of a few bytes and naming no file: what a test of a reader of
    /// records fills with what it reads, never a record written by hand.
    pub(crate) fn a_record() -> super::Manifest {
        let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        let held =
            atomos_image::verity::write(&[7; atomos_image::verity::BLOCK], [1; 32]).expect("held");
        let version = "20261209t0130z";
        let moment = crate::moment::of_version(version).expect("a version");
        super::Manifest::of(
            &config,
            (moment, version),
            (b"MZ, the UKI", &held.verity),
            Vec::new(),
        )
    }

    /// Verifies: REQ-ENGINE-12. Technique: state-transition -- no build
    /// here before, then the same plan with its first step another. Oracle:
    /// specification (Q-312, the manual's "Why steps ran": no record beside
    /// the image; then the step changed, and each after it built on it).
    #[test]
    fn a_record_s_steps_are_explained_in_place_by_the_record_before() {
        use crate::miss::{Miss, Outcome};
        let record = |keys: [&str; 2]| super::Manifest {
            steps: Vec::from(keys.map(|key| super::Step {
                module: "files",
                summary: format!("step {key}"),
                key: key.to_owned(),
                cost: Some(crate::accounting::Cost::default()),
                outcome: Outcome::Ran(Miss::Absent),
                recipes: Vec::new(),
            })),
            ..a_record()
        };
        let reasons = |record: &super::Manifest| -> Vec<Outcome> {
            (record.steps.iter())
                .map(|step| step.outcome.clone())
                .collect()
        };
        let mut first = record(["1", "2"]);
        first.explained_by(None);
        assert_eq!(
            reasons(&first),
            [
                Outcome::Ran(Miss::FirstBuild),
                Outcome::Ran(Miss::FirstBuild)
            ]
        );
        let earlier = crate::recorded::Recorded::earlier(&first.json()).expect("read");
        let mut second = record(["3", "2"]);
        second.explained_by(Some(&earlier));
        assert_eq!(
            reasons(&second),
            [
                Outcome::Ran(Miss::StepChanged),
                Outcome::Ran(Miss::BuiltOnChanged {
                    step: "step 3".to_owned()
                })
            ]
        );
    }

    /// Verifies: REQ-ENGINE-12, REQ-ENGINE-13. Technique: partition -- a
    /// step from the cache, one that ran for a reason of a kind alone, one
    /// for a reason that names a step, and one that asked for recipes, one
    /// served and one built. Oracle: specification (docs/build/manifest.md:
    /// `from_cache` beside `ran_because`, left out where it came from the
    /// cache; `recipes` left out where it asked for none).
    #[test]
    fn a_step_is_recorded_with_why_it_ran_and_what_each_recipe_it_asked_for_was() {
        use crate::facility::{Asked, Found};
        use crate::miss::{Miss, Outcome};
        use crate::store::Unserved;
        let step = |outcome: Outcome, recipes: Vec<Asked>| super::Step {
            module: "files",
            summary: "Write files".to_owned(),
            key: "1".to_owned(),
            cost: (!outcome.from_the_cache()).then(crate::accounting::Cost::default),
            outcome,
            recipes,
        };
        let asked = |found| Asked {
            what: "OpenZFS 2.4.5, its userland".to_owned(),
            digest: [0xab; 32],
            found,
        };
        let record = super::Manifest {
            steps: vec![
                step(Outcome::FromTheCache, Vec::new()),
                step(Outcome::Ran(Miss::StepChanged), Vec::new()),
                step(
                    Outcome::Ran(Miss::BuiltOnChanged {
                        step: "Write files".to_owned(),
                    }),
                    vec![asked(Found::Served), asked(Found::Built(Unserved::Absent))],
                ),
            ],
            ..a_record()
        };
        let written: atomos_json::Value = atomos_json::from_str(&record.json()).expect("JSON");
        let key = "ab".repeat(32);
        assert_eq!(
            written["steps"],
            atomos_json::json!([
                {"module": "files", "summary": "Write files", "key": "1", "from_cache": true},
                {"module": "files", "summary": "Write files", "key": "1", "from_cache": false,
                 "ran_because": "step_changed", "cost": {}},
                {"module": "files", "summary": "Write files", "key": "1", "from_cache": false,
                 "ran_because": {"built_on_changed": {"step": "Write files"}}, "cost": {},
                 "recipes": [
                     {"what": "OpenZFS 2.4.5, its userland", "key": key, "made": "served"},
                     {"what": "OpenZFS 2.4.5, its userland", "key": key,
                      "made": {"built": "absent"}},
                 ]},
            ])
        );
    }

    /// Verifies: REQ-SEC-236. Technique: partition -- as a build begins
    /// its record, a service of atomos's at a written address, an
    /// operator's on a way out whose address is handed out, and the
    /// backup's endpoint opened for one other machine of the project, both
    /// ways of the project's backups (the machine pulled, the hub). Oracle:
    /// the configuration's one list of openings, each written down by hand
    /// from the file: the networks it names, the address it writes, the
    /// backup's port and its peer (Q-454).
    #[test]
    fn what_the_image_answers_on_is_recorded_from_its_openings() {
        use super::{Peer, Service};
        let gateway = atomos_config::recommended::on(
            "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n  \
             - name: lab\n    range: 192.168.30.0/24\n    internet: none\n",
            "networks:\n  - network: home\n  - network: lab\n    address: 192.168.30.5\n\
             users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lab]\n  \
             users:\n    - user: nick\n      keys: [generate]\nservices:\n  - name: releases\n    \
             package: nginx\n    command: [/usr/sbin/nginx, -g, \"daemon off;\"]\n    \
             speaks: [tcp/80]\n    reachable_from: [home]\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let service =
            |name: &str, atomos: bool, network: &str, port, address: Option<&str>| Service {
                name: name.to_owned(),
                runs_from_atomos: atomos,
                network: network.to_owned(),
                protocol: "tcp",
                port,
                address: address.map(str::to_owned),
                authenticated: atomos.then_some(true),
                trust_boundary: true,
                peer: None,
            };
        // As a build begins its record.
        let held =
            atomos_image::verity::write(&[7; atomos_image::verity::BLOCK], [1; 32]).expect("held");
        let version = "20261209t0130z";
        let moment = crate::moment::of_version(version).expect("a version");
        let begun = super::Manifest::of(
            &gateway,
            (moment, version),
            (b"MZ, the UKI", &held.verity),
            Vec::new(),
        );
        assert_eq!(
            begun.services,
            [
                service("releases", false, "home", 80, None),
                service("ssh", true, "lab", 22, Some("192.168.30.5")),
            ]
        );
        assert_eq!(
            begun.services.len(),
            atomos_config::openings::openings(&gateway).len(),
            "one entry for every opening"
        );
        // The backups: of the machine pulled, for its hub; of the hub, for
        // the machine that fetches its own back.
        let file = |address: &str, holds: &str| {
            format!(
                "networks:\n  - network: lan\n    address: {address}\nvault:\n  unlock: \
                 passphrase\npools:\n  - name: data\n    disks: 1\n    \
                 encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n{holds}"
            )
        };
        let (keeper, files) = (
            file("192.168.10.2", "    holds: [backups]\n"),
            file("192.168.10.20", ""),
        );
        let site = atomos_config::recommended::by_name(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
             - name: lan\n    range: 192.168.10.0/24\n    internet: none\nmachines:\n  - name: \
             keeper\n    instances: one\n  - name: files\n    instances: one\n",
            &[("keeper", &keeper), ("files", &files)],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for (machine, address, peer) in [
            ("files", "192.168.10.20", "192.168.10.2"),
            ("keeper", "192.168.10.2", "192.168.10.20"),
        ] {
            let config = site
                .iter()
                .find(|config| config.name.value == machine)
                .expect("assembled");
            assert_eq!(
                super::services(config),
                [Service {
                    name: "backup".to_owned(),
                    runs_from_atomos: true,
                    network: "lan".to_owned(),
                    protocol: "tcp",
                    port: atomos_config::schema::backup::PORT,
                    address: Some(address.to_owned()),
                    authenticated: Some(true),
                    trust_boundary: false,
                    peer: Some(Peer {
                        address: peer.to_owned(),
                        flow: atomos_cyclonedx_form::Flow::Outbound,
                        data: "backups",
                    }),
                }],
                "{machine}"
            );
        }
    }

    /// Verifies: REQ-SEC-236. Technique: partition, by each direction the
    /// configuration says. Oracle: specification (CycloneDX's
    /// `dataFlowDirection` words for the same ways).
    #[test]
    fn a_direction_the_configuration_says_is_the_flow_cyclonedx_says() {
        use atomos_config::openings::Direction;
        use atomos_cyclonedx_form::Flow;
        assert_eq!(
            [Direction::Outbound, Direction::BiDirectional].map(super::flow),
            [Flow::Outbound, Flow::BiDirectional]
        );
    }

    /// A tree as dpkg leaves it: the lists of `systemd`, of `udev` of an
    /// architecture, a list that is no file, one below dpkg's directory and
    /// a file of another kind, beside what they name -- below each of the
    /// four directories, below none, below one named like one, a line that
    /// is no path of the tree, through the root's link `/lib`, a path the
    /// filters left out, a directory, a link, a path two lists name.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_tree_dpkg_lists() -> atomos_modulekit::rootfs::Rootfs {
        use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};

        let list = |paths: &[&str]| Entry::file(paths.join("\n") + "\n", 0o644);
        let file = || Entry::file("x", 0o644);
        let link = |target: &str| Entry {
            content: Content::Symlink(target.to_owned()),
            mode: 0o777,
            owner: Owner::ROOT,
            xattrs: std::collections::BTreeMap::new(),
        };
        // Each directory a path of them is below, as a laid root has it.
        let directories = [
            "etc",
            "etc/systemd",
            "etc/udev",
            "usr",
            "usr/bin",
            "usr/lib",
            "usr/lib/systemd",
            "usr/lib/systemd/system-generators",
            "usr/lib/systemdx",
            "usr/lib/udev",
            "usr/lib/udev/rules.d",
            "var",
            "var/lib",
            "var/lib/dpkg",
            "var/lib/dpkg/info",
            "var/lib/dpkg/info/below",
        ]
        .map(|directory| (directory.to_owned(), Entry::directory(0o755)));
        Rootfs::seeded(
            directories
                .into_iter()
                .chain([
                    ("lib".to_owned(), link("usr/lib")),
                    (
                        "var/lib/dpkg/info/systemd.list".to_owned(),
                        list(&[
                            "/.",
                            "lib/systemd/relative",
                            "/lib/systemd/systemd",
                            "/usr/lib/systemd/system",
                            "/usr/lib/systemd/system/getty@.service",
                            "/usr/lib/systemd/system-generators/systemd-fstab-generator",
                            "/usr/share/man/man1/systemd.1.gz",
                            "/usr/bin/systemctl",
                            "/usr/lib/systemdx/y",
                            "/etc/systemd/system.conf",
                        ]),
                    ),
                    (
                        "var/lib/dpkg/info/udev:amd64.list".to_owned(),
                        list(&[
                            "/usr/lib/udev/rules.d/60-block.rules",
                            "/etc/udev/udev.conf",
                            "/etc/systemd/system.conf",
                        ]),
                    ),
                    (
                        "var/lib/dpkg/info/odd.list/inside".to_owned(),
                        list(&["/etc/udev/udev.conf"]),
                    ),
                    (
                        "var/lib/dpkg/info/below/elsewhere.list".to_owned(),
                        list(&["/etc/udev/udev.conf"]),
                    ),
                    (
                        "var/lib/dpkg/info/zzz.md5sums".to_owned(),
                        list(&["/etc/udev/udev.conf"]),
                    ),
                    ("usr/lib/systemd/systemd".to_owned(), file()),
                    ("usr/lib/systemd/system".to_owned(), Entry::directory(0o755)),
                    (
                        "usr/lib/systemd/system-generators/systemd-fstab-generator".to_owned(),
                        link("../systemd-fstab"),
                    ),
                    ("usr/lib/systemdx/y".to_owned(), file()),
                    ("usr/bin/systemctl".to_owned(), file()),
                    ("usr/lib/udev/rules.d/60-block.rules".to_owned(), file()),
                    ("etc/udev/udev.conf".to_owned(), file()),
                    ("etc/systemd/system.conf".to_owned(), file()),
                ])
                .collect(),
        )
        .expect("a tree")
    }

    /// Verifies: REQ-BUILD-808. Technique: partition. Oracle: reference.
    /// Of dpkg's lists (`dpkg-query(1)`, `--listfiles`) read against the
    /// tree, the record names in each class -- a path a package lists below
    /// each of the four directories, one below none, one named like one, a
    /// line that is no path of the tree, one under a link of the root
    /// (`/lib`), one the filters left out, a directory, a link, a path two
    /// packages list, a package of an architecture, a list that is no
    /// file -- what it should.
    #[test]
    fn the_record_names_each_file_and_link_a_package_laid_in_systemd_s_and_udev_s_directories() {
        use atomos_modulekit::rootfs::Rootfs;

        let image = a_tree_dpkg_lists();
        let packaged = |path: &str, package: &str| super::Packaged {
            path: path.to_owned(),
            package: package.to_owned(),
        };
        let wanted = [
            packaged("/etc/systemd/system.conf", "systemd"),
            packaged("/etc/systemd/system.conf", "udev"),
            packaged("/etc/udev/udev.conf", "udev"),
            packaged(
                "/usr/lib/systemd/system-generators/systemd-fstab-generator",
                "systemd",
            ),
            // Read through the root's link, in its one spelling.
            packaged("/usr/lib/systemd/systemd", "systemd"),
            packaged("/usr/lib/udev/rules.d/60-block.rules", "udev"),
        ];
        // `getty@.service`, which the list names and the filters left out,
        // is none of them, nor is the directory the list names.
        let laid = super::systemd_and_udev(&image);
        assert_eq!(laid, wanted);
        assert_eq!(super::systemd_and_udev(&Rootfs::new()), []);
        let record = super::Manifest {
            systemd_and_udev: laid,
            ..a_record()
        };
        let written: atomos_json::Value = atomos_json::from_str(&record.json()).expect("JSON");
        assert_eq!(
            written["systemd_and_udev"][0],
            atomos_json::json!({"path": "/etc/systemd/system.conf", "package": "systemd"})
        );
    }

    /// Verifies: REQ-BUILD-716. Technique: partition. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn the_record_names_every_account_and_group_the_image_defines_in_the_order_of_its_lines() {
        use atomos_modulekit::rootfs::{Entry, Rootfs};

        // A line that is no entry -- a `compat` line, one cut short -- names
        // no account here as it names none to the C library.
        let passwd = "root:x:0:0:root:/root:/bin/bash\n+::::::\n\
                      messagebus:x:100:101::/nonexistent:/usr/sbin/nologin\n\
                      cut:x:7\nDebian-exim:x:101:102::/var/spool/exim4:/usr/sbin/nologin\n";
        let group = "root:x:0:\naudio:x:29:\nmessagebus:x:101:\n";
        // Users of the moment: by the unit's name, a template's without its
        // `@`, by its `User=`, one a drop-in makes so; a unit that runs as an
        // account of the image, one whose drop-in takes the user of the
        // moment back, and one that asks for a user of the moment by a name
        // the image defines -- its `User=` or its own --, which systemd runs
        // as that account (systemd.exec(5)), are none.
        let unit = |lines: &str| Entry::file(format!("[Service]\n{lines}"), 0o644);
        let image = Rootfs::seeded(
            [
                ("etc/passwd".to_owned(), Entry::file(passwd, 0o644)),
                ("etc/group".to_owned(), Entry::file(group, 0o644)),
                (
                    "usr/lib/systemd/system/atomos-printd.service".to_owned(),
                    unit("DynamicUser=yes\n"),
                ),
                (
                    "usr/lib/systemd/system/forecasts.service".to_owned(),
                    unit("DynamicUser=yes\nUser=atomos-forecasts\n"),
                ),
                (
                    "usr/lib/systemd/system/later.service".to_owned(),
                    unit("ExecStart=/usr/bin/later\n"),
                ),
                (
                    "usr/lib/systemd/system/runner@.service".to_owned(),
                    unit("DynamicUser=yes\n"),
                ),
                (
                    "etc/systemd/system/later.service.d/moment.conf".to_owned(),
                    unit("DynamicUser=yes\n"),
                ),
                (
                    "usr/lib/systemd/system/messagebus.service".to_owned(),
                    unit("User=messagebus\n"),
                ),
                (
                    "usr/lib/systemd/system/person.service".to_owned(),
                    unit("DynamicUser=yes\nUser=messagebus\n"),
                ),
                (
                    "usr/lib/systemd/system/Debian-exim.service".to_owned(),
                    unit("DynamicUser=yes\n"),
                ),
                (
                    "usr/lib/systemd/system/settled.service".to_owned(),
                    unit("DynamicUser=yes\n"),
                ),
                (
                    "etc/systemd/system/settled.service.d/own.conf".to_owned(),
                    unit("DynamicUser=no\nUser=messagebus\n"),
                ),
            ]
            .into(),
        )
        .expect("a tree");
        let accounts = super::Accounts::of(&image);
        assert_eq!(accounts.passwd, ["root", "messagebus", "Debian-exim"]);
        assert_eq!(accounts.group, ["root", "audio", "messagebus"]);
        assert_eq!(
            accounts.dynamic,
            ["atomos-forecasts", "atomos-printd", "later", "runner"]
        );
        // An image without the databases defines none.
        assert_eq!(
            super::Accounts::of(&Rootfs::new()),
            super::Accounts::default()
        );
        let record = super::Manifest {
            accounts,
            ..a_record()
        };
        let written: atomos_json::Value = atomos_json::from_str(&record.json()).expect("JSON");
        assert_eq!(
            written["accounts"],
            atomos_json::json!({
                "passwd": ["root", "messagebus", "Debian-exim"],
                "group": ["root", "audio", "messagebus"],
                "dynamic": ["atomos-forecasts", "atomos-printd", "later", "runner"],
            })
        );
    }

    #[test]
    fn each_step_s_time_is_written_in_order_its_module_only_where_one_did_it() {
        let record = super::Manifest {
            durations: vec![
                super::Timing {
                    step: "Read package indexes".to_owned(),
                    key: None,
                    phase: "fetch",
                    module: None,
                    outcome: "ran",
                    microseconds: 3_816_199,
                    spent: None,
                },
                super::Timing {
                    step: "Install packages: vim".to_owned(),
                    key: Some("5f1d".to_owned()),
                    phase: "step",
                    module: Some("packages"),
                    outcome: "cached",
                    microseconds: 412,
                    spent: None,
                },
                super::Timing {
                    step: "Remove package tooling".to_owned(),
                    key: None,
                    phase: "assemble",
                    module: None,
                    outcome: "ran",
                    microseconds: 30_000_000,
                    spent: Some(super::Spent::from(&crate::spent::Spent {
                        wall: std::time::Duration::from_secs(30),
                        user: std::time::Duration::from_millis(380),
                        system: std::time::Duration::from_millis(20),
                        queued: Some(std::time::Duration::from_millis(28_700)),
                        own: Some(atomos_syscall_process::accounting::Scheduled {
                            ran: std::time::Duration::from_millis(300),
                            waited: std::time::Duration::from_millis(27_500),
                            turns: 900,
                        }),
                        programs: std::time::Duration::from_millis(1_250),
                        stalled: [
                            Some(std::time::Duration::from_secs(18)),
                            None,
                            Some(std::time::Duration::ZERO),
                        ],
                    })),
                },
            ],
            ..a_record()
        };
        let written: atomos_json::Value = atomos_json::from_str(&record.json()).expect("JSON");
        assert_eq!(
            written["durations"],
            atomos_json::json!([
                {"step": "Read package indexes", "phase": "fetch", "outcome": "ran",
                 "microseconds": 3_816_199},
                {"step": "Install packages: vim", "key": "5f1d", "phase": "step",
                 "module": "packages", "outcome": "cached", "microseconds": 412},
                {"step": "Remove package tooling", "phase": "assemble", "outcome": "ran",
                 "microseconds": 30_000_000,
                 "spent": {"user_microseconds": 380_000, "system_microseconds": 20_000,
                           "programs_microseconds": 1_250_000,
                           "queued_microseconds": 28_700_000,
                           "thread_microseconds": 300_000,
                           "thread_queued_microseconds": 27_500_000,
                           "stalled_on_processors_microseconds": 18_000_000,
                           "stalled_on_memory_microseconds": 0}},
            ])
        );
        // Begun with none: the command that times the build lays them in.
        assert_eq!(a_record().durations, Vec::new());
    }

    #[test]

    fn a_digest_is_sha256_as_hexadecimal_and_a_build_is_dated_and_versioned_in_utc() {
        // FIPS 180-2's first example (FIPS 180-4 prints none).
        assert_eq!(
            digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let moment = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_796_779_859);
        assert_eq!(crate::moment::recorded(moment), "2026-12-09T01:30:59Z");
        // Q-325: the version is the same moment to the minute.
        assert_eq!(crate::moment::versioned(moment), "20261209t0130z");
        assert_eq!(
            super::version(r#"{"version": "20261209t0130z"}"#).as_deref(),
            Some("20261209t0130z")
        );
        for unversioned in [
            "{}",
            "not JSON",
            r#"{"version": "a b"}"#,
            r#"{"version": 1}"#,
        ] {
            assert_eq!(super::version(unversioned), None, "{unversioned}");
        }
        // The packages the image keeps: what dpkg installed but what the
        // removal of the tooling took out, a record without tooling keeping
        // all it names.
        let kept =
            |record: &str| super::kept(record).map(|kept| kept.into_iter().collect::<Vec<_>>());
        assert_eq!(
            kept(
                r#"{"packages": [{"name": "dpkg"}, {"name": "libzstd1"}, {"version": "1"}],
                    "tooling": {"removed": ["dpkg", 7]}}"#
            ),
            Some(vec!["libzstd1".to_owned()])
        );
        assert_eq!(
            kept(r#"{"packages": [{"name": "dpkg"}]}"#),
            Some(vec!["dpkg".to_owned()])
        );
        for unpackaged in ["{}", "not JSON", r#"{"packages": "dpkg"}"#] {
            assert_eq!(kept(unpackaged), None, "{unpackaged}");
        }
        // The image's name, which its own os-release says as `IMAGE_ID`.
        assert_eq!(
            super::named(r#"{"configuration": "gw01"}"#).as_deref(),
            Some("gw01")
        );
        for unnamed in [
            "{}",
            "not JSON",
            r#"{"configuration": ""}"#,
            r#"{"configuration": 1}"#,
        ] {
            assert_eq!(super::named(unnamed), None, "{unnamed}");
        }
        // What the image needs, and how a machine below it is told so: read
        // back as written, nothing from a record without them.
        let acknowledged = atomos_config::requirements::Acknowledged {
            reasons: [("below-recommended-memory".to_owned(), "a lab".to_owned())].into(),
        };
        let requirements = atomos_hardware::requirements::Requirements::default();
        let configuration = atomos_hardware::fitness::Configuration {
            microcode: true,
            desktop: true,
            uses: atomos_hardware::fitness::Uses::ALL,
            sockets: Vec::new(),
        };
        let record = atomos_json::json!({
            "requirements": requirements,
            "hardware_warnings": acknowledged,
            "hardware_configuration": configuration,
        })
        .to_string();
        assert_eq!(super::requirements(&record), Some(requirements));
        assert_eq!(super::acknowledged(&record), Some(acknowledged));
        assert_eq!(super::configuration(&record), Some(configuration));
        for without in [
            "{}",
            "not JSON",
            r#"{"requirements": 1, "hardware_warnings": 1, "hardware_configuration": 1}"#,
        ] {
            assert_eq!(super::requirements(without), None, "{without}");
            assert_eq!(super::acknowledged(without), None, "{without}");
            assert_eq!(super::configuration(without), None, "{without}");
        }
    }

    #[test]
    fn a_record_is_begun_with_what_its_image_needs_of_a_machine_and_read_back() {
        // Decision 0099: the requirements and their acknowledgements are derived where
        // the record is begun, from the configuration and the UKI, so that
        // no record of a finished build is without them.
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "acknowledge:\n  - warning: below-recommended-memory\n    because: a lab bench machine\n",
        )
        .expect("parses");
        let uki = vec![0x4d; 3 << 20];
        let system = vec![7; 2 * atomos_image::verity::BLOCK];
        let held = atomos_image::verity::write(&system, [1; 32]).expect("held");
        let moment = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_796_779_859);
        let root = super::Output {
            format: "root",
            bytes: system.len() as u64,
            sha256: digest(&system),
        };
        let begun = super::Manifest::of(
            &config,
            (moment, "20261209t0130z"),
            (&uki, &held.verity),
            vec![root.clone()],
        );
        let needs = atomos_config::requirements::derived(
            &config,
            &atomos_config::requirements::Image {
                uki: 3 << 20,
                fixed: atomos_image::disk::BOOT_DISK,
            },
        );
        assert_eq!(begun.requirements, needs);
        assert_eq!(
            begun.hardware_warnings,
            atomos_config::requirements::acknowledged(&config)
        );
        assert!(
            begun.hardware_warnings.reasons["below-recommended-memory"]
                .starts_with("a lab bench machine"),
            "{:?}",
            begun.hardware_warnings
        );
        assert_eq!(
            begun.image,
            super::Image {
                bytes: 3 << 20,
                sha256: digest(&uki),
                root_hash: held.verity.root_hash(),
            }
        );
        assert_eq!(
            (begun.configuration.as_str(), begun.version.as_str()),
            ("gw", "20261209t0130z")
        );
        assert_eq!(begun.built, "2026-12-09T01:30:59Z");
        assert_eq!(begun.atomos, env!("CARGO_PKG_VERSION"));
        assert_eq!(begun.outputs, std::slice::from_ref(&root));
        // How it was made is the build's to add.
        assert_eq!(begun.commit, None);
        assert_eq!((begun.release.as_str(), &begun.archive), ("", &None));
        assert_eq!((&begun.variables, &begun.steps), (&Vec::new(), &Vec::new()));
        assert_eq!(begun.packages, Vec::new());
        assert_eq!(begun.warnings, Vec::new());
        assert_eq!(begun.tooling, super::Tooling::default());
        // Written down, it is read back as every reader reads it.
        let written = begun.json();
        assert!(written.ends_with("}\n"), "{written}");
        assert_eq!(super::requirements(&written), Some(needs));
        assert_eq!(super::acknowledged(&written), Some(begun.hardware_warnings));
        assert_eq!(super::version(&written).as_deref(), Some("20261209t0130z"));
        // A machine that takes no updates declares nothing.
        assert_eq!(begun.declaration, "");
        assert_eq!(super::declaration(&written), None);
        assert_eq!(super::named(&written), Some(begun.configuration.clone()));
        let finished = Finished::read(&written).expect("a record");
        assert_eq!(finished.sha256s(|format| format == "root"), [root.sha256]);

        // A UKI that is one of the files is named by the hash taken of it
        // there, not hashed again.
        let named = super::Output {
            format: "uki",
            bytes: 3 << 20,
            sha256: "ab".repeat(32),
        };
        let again = super::Manifest::of(&config, (moment, "v"), (&uki, &held.verity), vec![named]);
        assert_eq!(again.image.sha256, "ab".repeat(32));
    }

    #[test]
    fn a_record_carries_what_its_image_declares_whose_digest_the_build_stamped() {
        // The coordinator's ruling of 2026-12-24: each version keeps its own
        // declaration's lines, which `atomos publish` declares for it.
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        config.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            brake: atomos_brake::limits::Limits::default(),
            entries: atomos_brake::kept::Kept::default(),
        });
        let lines = config.declaration().expect("published").lines();
        assert!(lines.starts_with("brake "), "{lines}");
        let system = vec![7; 2 * atomos_image::verity::BLOCK];
        let held = atomos_image::verity::write(&system, [1; 32]).expect("held");
        let begun = super::Manifest::of(
            &config,
            (std::time::UNIX_EPOCH, "20261209t0130z"),
            (b"MZ", &held.verity),
            Vec::new(),
        );
        assert_eq!(begun.declaration, lines);
        assert_eq!(super::declaration(&begun.json()), Some(lines));
        assert_eq!(super::declaration("no record"), None);
    }

    /// Verifies: REQ-INSTALL-176. Technique: partition. Oracle: specification.
    ///
    /// What a finished build is held to carries the findings its build said,
    /// by their identifiers, each as the record keeps it ([`super::Warning::of`]):
    /// a record that keeps none, one that keeps a finding, asked for it and
    /// for another entry.
    #[test]
    fn a_finished_build_is_read_for_the_findings_its_record_keeps() {
        let sockets = &atomos_config::warnings::UNBUILT_NETWORK_SOCKETS;
        let begun = a_record();
        let finished = Finished::read(&begun.json()).expect("a record");
        assert!(!finished.keeps(sockets), "nothing said");
        let said = atomos_config::warnings::Said {
            warning: atomos_config::warnings::Warning::new(sockets, "networks is not built yet"),
            because: None,
            lapsed: None,
        };
        let kept = super::Warning::of(&said);
        assert_eq!(
            (
                kept.id,
                kept.text.as_str(),
                &kept.subject,
                &kept.acknowledged
            ),
            (sockets.id, "networks is not built yet", &None, &None)
        );
        assert!(!kept.said_alone);
        let said = super::Manifest {
            warnings: vec![kept],
            ..begun
        };
        let finished = Finished::read(&said.json()).expect("a record");
        assert!(finished.keeps(sockets), "{:?}", finished.warnings);
        assert!(
            !finished.keeps(&atomos_config::warnings::UNBUILT_TPM_STAGING),
            "another entry's"
        );
    }

    #[test]
    fn a_finished_build_is_read_for_its_files_and_hashed_a_stretch_at_a_time() {
        let record = Finished::read(
            "{\"configuration\": \"gw\", \"outputs\": [{\"format\": \"uki\", \"bytes\": 3, \
             \"sha256\": \"aa\"}, {\"format\": \"root\", \"bytes\": 4, \"sha256\": \"bb\"}], \
             \"warnings\": [], \"packages\": []}",
        )
        .expect("a record");
        assert_eq!(record.configuration, "gw");
        assert_eq!(record.sha256s(|format| format == "root"), ["bb"]);
        assert_eq!(record.sha256s(|format| format != "root"), ["aa"]);
        let unread = Finished::read("{}").expect_err("no record");
        assert!(
            unread
                .to_string()
                .starts_with("it is not the record of a build: missing field"),
            "{}",
            atomos_error::said(&unread)
        );
        let large: Vec<u8> = (0..atomos_cryptography::digest::PIECE * 3)
            .map(|at| at.to_le_bytes()[1])
            .collect();
        assert_eq!(
            digest_of(&mut large.as_slice()).expect("read"),
            digest(&large)
        );
    }

    /// A package of `name` at `version`, as the record of a build names it.
    fn installed(name: &str, version: &str) -> super::Package {
        super::Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: None,
            path: None,
            built_from: None,
            source: None,
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }
    }

    /// Verifies: REQ-MIGRATIONS-55. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_s_generations_are_its_carried_components_at_their_packages_versions() {
        use atomos_modulekit::migration::Component;
        use atomos_modulekit::migration::names::{Generation, Name};
        use atomos_modulekit::migration::rules::Compatibility;
        use atomos_modulekit::migration::vector::{Carrier, Granularity, Vector};
        let release =
            Component::new(Name::new("release"), Compatibility::OWN).carried_by(Carrier::Package {
                name: "base-files",
                granularity: Granularity::Major,
            });
        let pools =
            Component::new(Name::new("pools"), Compatibility::OWN).carried_by(Carrier::Package {
                name: "atomos-openzfs",
                granularity: Granularity::Minor,
            });
        let components = [release, pools];
        // Partition: a record carrying both, one carrying one, one
        // carrying a carrier at a version that says no generation, and a
        // text that is no record.
        let mut record = a_record();
        record.packages = vec![
            installed("atomos-openzfs", "1:2.4.5-1"),
            installed("base-files", "13.8"),
            installed("bash", "5.2.37-2"),
        ];
        assert_eq!(
            generations(&record.json(), &components),
            Some(Ok(Vector::new()
                .with(Name::new("pools"), Generation::of(&[2, 4]))
                .with(Name::new("release"), Generation::of(&[13]))))
        );
        record.packages = vec![installed("base-files", "14.1")];
        assert_eq!(
            generations(&record.json(), &components),
            Some(Ok(
                Vector::new().with(Name::new("release"), Generation::of(&[14]))
            ))
        );
        record.packages = vec![installed("base-files", "unstable")];
        assert!(matches!(
            generations(&record.json(), &components),
            Some(Err(unreadable)) if unreadable.version == "unstable"
        ));
        assert_eq!(generations("not a record", &components), None);
    }

    /// Verifies: REQ-CLUSTER-140. Technique: round trip, partition. Oracle:
    /// the record's own writer --
    /// what a record keeps of the generations of the vault's entries its
    /// image was built with is read back as written; a machine of no
    /// cluster keeps none; a text that is no record, or keeps none, says
    /// nothing.
    #[test]
    fn the_vault_s_generations_an_image_was_built_with_are_read_back_as_written() {
        let mut record = a_record();
        assert_eq!(record.vault_entries, []);
        assert_eq!(super::vault_entries(&record.json()), Some(Vec::new()));
        record.vault_entries = vec![atomos_config::workload::projection::VaultEntry {
            entry: "shop-key".to_owned(),
            active: 2,
            kept: vec![1, 2],
        }];
        assert_eq!(
            super::vault_entries(&record.json()),
            Some(record.vault_entries.clone())
        );
        for without in ["{}", "not JSON", r#"{"vault_entries": 1}"#] {
            assert_eq!(super::vault_entries(without), None, "{without}");
        }
    }
}
