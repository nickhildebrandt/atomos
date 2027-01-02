// SPDX-License-Identifier: Apache-2.0

//! `telemetry` -- the machine's journal shipped to the project's telemetry
//! receiver (roadmap M7.5), by `atomos-node ship-journal`, a program of
//! atomos's own (`atomos_node::program`) -- and, on every machine, the
//! machine's status, judged by the same program (decision 0302, roadmap
//! M17.45).
//!
//! What the build writes on every machine:
//!
//! - **The libraries the program is linked against**: Debian's OpenSSL,
//!   the two decompressors of what journald compressed, and the zlib whose
//!   gzip a receiver outside the project's domain is sent.
//! - **The status agent's unit and socket**: `atomos-node serve-status`,
//!   a user of the moment, local sockets alone, no capability and no
//!   network, which judges the machine by the runtime catalogue's checks
//!   once a minute and as soon as the time service's record is written,
//!   and answers `de.ts13.atomos.Status` on
//!   [`atomos_node::status::SOCKET`] -- systemd's socket, every user's to
//!   connect to, from `sockets.target` on; the agent judges each caller by
//!   the user the kernel names. Watched by systemd: it says it is alive
//!   once each half of the watchdog's time, never more often, and a hang
//!   or a failure is a restart.
//!
//! What the build writes for it, where the machine ships its journal
//! ([`Config::ships_its_journal`]):
//!
//! - **Its settings**, `/etc/atomos/telemetry`, written by the program's own
//!   writer ([`atomos_node::settings::Settings::written`]): the receiver,
//!   the file of the one authority the receiver is taken by (decision
//!   0122, item 7) -- the project's root, which the `trust` module puts
//!   there, for a receiver under the project's domain, and the receiver's
//!   own authority as the project names it, written here
//!   ([`atomos_config::schema::telemetry::AUTHORITY`]), for one outside
//!   it -- the coding its requests are sent in, Zstandard to the project's
//!   own stores, where the release of each decodes it and the build refuses
//!   otherwise, and gzip, which every receiver of OTLP's takes, to one
//!   outside the domain (roadmap M7.72), the directory journald keeps
//!   the journal in -- on the pool where the machine keeps it there, in
//!   memory otherwise -- and, on a machine that learns networks, the units
//!   whose every line stays on it: the programs that manage its networks
//!   in another's words, from the one list of them
//!   ([`atomos_config::withheld::of`]; decision 0160), the kernel's
//!   lines below a warning, martian lines and crash records
//!   ([`atomos_config::withheld::kernel`]), and the words beginning each
//!   line of the firewall's in the kernel's log
//!   ([`atomos_config::withheld::firewall`]) -- in the journal's settings
//!   alone. Names only, never a secret.
//! - **Its unit**, through the unit module and so under the baseline every
//!   unit carries: an account of its own, in the journal's group to read
//!   journald's files and the directory alone read-only, the internet to
//!   reach the receiver, a state directory for its cursor -- which shares
//!   the journal's fate, kept on the pool where the journal is
//!   (`atomos_config::state::CURSOR`, decision 0094) -- and the
//!   machine's certificate and key as the credential the keyring gives it
//!   as it starts (decision 0033) -- read into the unit's own credential
//!   directory, in memory. It tells systemd it is ready and that it is
//!   alive, and is started again after it failed or hung. Its memory is
//!   held to what one round holds at its largest
//!   ([`atomos_node::program::MEMORY`]), which the journal's reader bounds
//!   whatever the files it reads say.
//! - **The keyring's table** for it: the unit's credential is the machine's
//!   own entry of the project's vault (`telemetry_<machine>`), and nothing
//!   else is given it.
//! - **Its account**, beside the libraries every machine has: not Debian's
//!   `ca-certificates` -- no authority of the machine's store is one the
//!   shipper takes the receiver by.
//!
//! - **The metrics' unit**, where the machine runs a program of atomos's own
//!   that reports its metrics ([`atomos_config::schema::telemetry::providers`]):
//!   the same program's `ship-metrics`, as the same account, the internet,
//!   a state directory of its own for the readings the receiver has not
//!   taken -- kept on the pool where the journal is (`atomos_config::state::BUFFER`)
//!   -- and the same credential.
//! - **Each provider's socket and service**, from its one declaration
//!   ([`atomos_config::schema::telemetry::Provider`]), which the settings
//!   name it by too: the socket in `/run/systemd/report/`, where systemd's
//!   own providers listen, the metrics' account's alone to connect to, and
//!   an instance of the service a connection, which answers
//!   `io.systemd.Metrics` over it -- its own account, no network, of `/run`
//!   what it reads alone.
//!
//! Where the project names a security receiver (`telemetry.security`,
//! roadmap M7.55), the same again for it: its settings,
//! `/etc/atomos/telemetry-security`, its authority outside the domain, and
//! a unit of its own, `atomos-node-security.service`, which runs
//! `atomos-node ship-security` -- the same program, account, certificate
//! and state directory, its cursor a file of its own beside the journal's
//! -- so that a receiver that is away holds back nothing the other takes.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, beside the keyring, and the build puts it into the
//! image with the vault it needs -- where the machine ships its journal, and
//! where it observes a network kept apart (`atomos-node observe-isolation`,
//! whose settings and unit are the networks module's), as this module runs
//! it for either.

use std::fmt::Write as _;

use atomos_config::layers::Layer;
use atomos_config::project::Trust;
use atomos_config::schema::journal::GROUP;
use atomos_config::schema::telemetry::{
    AUTHORITY, Account as Owner, METRICS_UNIT, Provider, SECURITY_AUTHORITY, SECURITY_UNIT,
    STATUS_UNIT, UNIT, entry, provider, providers,
};
use atomos_config::schema::vault::GIVE;
use atomos_config::schema::{Config, at};
use atomos_config::state::{BUFFER, CURSOR};
use atomos_config::withheld::NetworkProgram;
use atomos_http::coding::Coding;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_node::program::MEMORY;
use atomos_node::selection::{Selection, Withheld};
use atomos_node::settings::{
    CREDENTIAL, FILE, KERNEL_LEARNT, PERSISTENT, SECURITY_FILE, Settings, VOLATILE,
};
use atomos_program_manifest::{
    ClockAccess, Directories, Enforcement, Kind, Limits, Network, ProgramManifest, Recovery,
    Restart, Root, Shown, User,
};
use atomos_vault::CREDENTIAL_TABLES;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Accepting, Address, Answers, Framing, Listening, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("telemetry");

/// The libraries the program is linked against (decision 0039): Debian's
/// OpenSSL, its Zstandard and XZ, which journald compresses a field with,
/// and its zlib, whose gzip a receiver outside the project's domain is
/// sent (Zstandard the project's own stores; roadmap M7.72). Every image
/// carries the program, so every image carries them.
pub const LINKS: &[&str] = &["libssl3t64", "libzstd1", "liblzma5", "zlib1g"];

/// A store of the project's own that the shipper sends to (decision 0122;
/// roadmap M7.6 sets them up): the release the project runs, and the
/// content codings its OTLP path decodes in that release, read in its
/// source.
#[derive(Debug, Clone, Copy)]
struct Store {
    /// Its name.
    name: &'static str,
    /// The release the project runs it at.
    release: &'static str,
    /// The codings its OTLP path decodes there.
    decodes: &'static [Coding],
}

/// The project's own stores, as the newest records name their releases:
/// `VictoriaMetrics` at v1.158.0 or later (decision 0278, section 4,
/// which no longer takes Debian's 1.112.0 that decision 0122 named --
/// D-20261223-0206), the maker's finished image (decision 0371;
/// D-20261226-2106), and `VictoriaLogs` at v1.40.0, the one release a
/// record names (decision 0371). Each decodes `zstd`, `gzip`, `deflate`,
/// `snappy` and identity by its `Content-Encoding`
/// (`lib/protoparser/protoparserutil/compress_reader.go`,
/// `GetUncompressedReader`, through `app/vminsert/opentelemetry` and
/// `app/vlinsert/opentelemetry`, read 2026-12-27); of those, the ones
/// `atomos_http::coding` names. Debian's 1.112.0 decoded gzip alone.
const STORES: [Store; 2] = [
    Store {
        name: "VictoriaMetrics",
        release: "v1.158.0",
        decodes: &[Coding::Zstd, Coding::Gzip, Coding::Identity],
    },
    Store {
        name: "VictoriaLogs",
        release: "v1.40.0",
        decodes: &[Coding::Zstd, Coding::Gzip, Coding::Identity],
    },
];

/// The coding the shipper sends the project's own stores, `stores`:
/// Zstandard (roadmap M7.72), where the release of each decodes it.
///
/// # Errors
///
/// [`Error::Unsupported`] naming each store whose release does not decode
/// it: the build refuses rather than ship what its store cannot read.
fn own_coding(stores: &[Store]) -> Result<Coding, Error> {
    let coding = Coding::Zstd;
    let undecoded: Vec<String> = stores
        .iter()
        .filter(|store| !store.decodes.contains(&coding))
        .map(|store| format!("{} {}", store.name, store.release))
        .collect();
    if undecoded.is_empty() {
        return Ok(coding);
    }
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "the journal and the metrics are sent the project's own stores in {}, which {} \
             does not decode: a release of the store that decodes it is to be pinned first",
            coding.word(),
            undecoded.join(" and ")
        ),
    })
}

/// How long the shipper may go without a sign of life before systemd takes
/// it for hung: it says one at every round and every half of this while it
/// works, and the longest round sends one request, which its client gives
/// up after a minute (`atomos_http_agent::policy::NODE`); at rest it says
/// so once and is watched again as it wakes (REQ-OBSERVE-392).
const WATCHDOG: &str = "3min";

/// How the shipper is started again after it failed or hung: soon, and
/// never given up -- the journal waits on the machine meanwhile.
const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// How long the status agent may go without a sign of life before systemd
/// takes it for hung: it says one at every round, at least every half of
/// this, and a round reads local files alone.
const STATUS_WATCHDOG: &str = "2min";

/// The input of the libraries' step that makes the shipper's account
/// too, where the machine ships its journal.
const ACCOUNT: &str = "account";

/// The input naming a step's part, where it is not the shipper's: the
/// status agent's ([`STATUS_PART`]).
const PART: &str = "part";

/// The status agent's part.
const STATUS_PART: &str = "status";

/// The input naming the receiver.
const TO: &str = "to";

/// The input naming the journal's directory.
const JOURNAL: &str = "journal";

/// The input naming the vault's entry the keyring gives the unit.
const ENTRY: &str = "entry";

/// The input holding the authority a receiver outside the project's domain
/// is certified by, where the project names one.
const RECEIVER_AUTHORITY: &str = "authority";

/// The input naming the providers of metrics by their interfaces, a space
/// between each.
const SOURCES: &str = "sources";

/// The input naming the units whose every line stays on the machine, a
/// space between each ([`atomos_config::withheld::of`]).
const WITHHELD: &str = "withheld";

/// The input naming the same programs by the names they say their lines
/// under, a space between each.
const WITHHELD_IDENTIFIERS: &str = "withheld_identifiers";

/// The input saying whether the kernel's lines below a warning, its
/// martian lines and its crash records stay on the machine:
/// [`KERNEL_LEARNT`] where they do, empty where they go by the rest of the
/// selection ([`atomos_config::withheld::kernel`]).
const WITHHELD_KERNEL: &str = "withheld_kernel";

/// The input naming the words the firewall's lines in the kernel's log
/// begin with whose lines stay on the machine, a space between each
/// ([`atomos_config::withheld::firewall`]).
const WITHHELD_FIREWALL: &str = "withheld_firewall";

/// `step` told what of `config`'s journal stays on its machine: the
/// programs withheld by their units and their names, whether the kernel's
/// lines are, and the words of the firewall's ([`atomos_config::withheld`]).
fn withholding(step: Step, config: &Config) -> Step {
    let withheld = atomos_config::withheld::of(config);
    let named = |name: fn(&NetworkProgram) -> &'static str| {
        withheld.iter().map(name).collect::<Vec<_>>().join(" ")
    };
    step.with(WITHHELD, named(|program| program.unit))
        .with(WITHHELD_IDENTIFIERS, named(|program| program.identifier))
        .with(
            WITHHELD_KERNEL,
            if atomos_config::withheld::kernel(config) {
                KERNEL_LEARNT
            } else {
                ""
            },
        )
        .with(
            WITHHELD_FIREWALL,
            atomos_config::withheld::firewall(config).join(" "),
        )
}

/// What stays on the machine as a step names it ([`withholding`]), each
/// of its inputs read by `input`.
fn withheld<'s>(input: &dyn Fn(&str) -> Result<&'s String, Error>) -> Result<Withheld, Error> {
    let words = |name: &str| {
        input(name).map(|said| {
            said.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
    };
    let withheld = Withheld::of(words(WITHHELD)?, words(WITHHELD_IDENTIFIERS)?);
    let withheld = match input(WITHHELD_KERNEL)?.as_str() {
        "" => withheld,
        KERNEL_LEARNT => withheld.and_the_kernel(),
        said => {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step saying {said:?} of the kernel's lines, which the planner does not \
                     produce"
                ),
            });
        }
    };
    Ok(withheld.and_the_firewall(words(WITHHELD_FIREWALL)?))
}

/// The input naming the security receiver, where the project names one.
const SECURITY_TO: &str = "security-to";

/// The input holding the authority the security receiver is certified by
/// outside the project's domain.
const SECURITY_RECEIVER_AUTHORITY: &str = "security-authority";

/// What each shipper is: its selection, its unit, its settings' file, the
/// file of its receiver's authority outside the domain, and what its unit
/// says it does.
const SHIPPERS: [(Selection, &str, &str, &str, &str); 2] = [
    (
        Selection::Journal,
        UNIT,
        FILE,
        AUTHORITY,
        "Ship the machine's journal to the project's telemetry receiver",
    ),
    (
        Selection::Security,
        SECURITY_UNIT,
        SECURITY_FILE,
        SECURITY_AUTHORITY,
        "Ship the machine's security events to the project's security receiver",
    ),
];

/// The files the shipper of `selection` reads of its own, as [`SHIPPERS`]
/// names them: its settings' file, and the file of its receiver's
/// authority outside the domain.
fn own_files(selection: Selection) -> (&'static str, &'static str) {
    match selection {
        Selection::Journal => (FILE, AUTHORITY),
        Selection::Security => (SECURITY_FILE, SECURITY_AUTHORITY),
    }
}

/// The program's part of the keyring's table.
fn table() -> String {
    format!("{CREDENTIAL_TABLES}/telemetry")
}

/// The unit of the shipper of `selection`, its name `name` and its
/// description `said`, reading the journal in `journal`: the account that
/// owns its cursor, in the journal's group, the directory read-only, the
/// internet, and the credential the keyring gives it -- once journald moved
/// what it kept in memory to the pool, once a name can be asked -- and the
/// vault that gives the credential as its credential says (Q-499); never
/// after the network (`network-online.target`), which `multi-user.target`,
/// waiting for it, would wait for too. Without a way out the receiver takes
/// no batch, and the shipper asks it again after its backoff, five minutes
/// at most (`atomos_node::shipping`), the entries waiting in the journal
/// meanwhile.
fn unit(journal: &str, (selection, name, said): (Selection, &str, &str)) -> Service {
    let mut service =
        Service::declared(manifest(journal, (selection, name, said))).in_layer(Layer::Agent);
    service.after = vec![
        "systemd-journal-flush.service".to_owned(),
        "nss-lookup.target".to_owned(),
    ];
    service.at_boot(
        Stage::MultiUser,
        "the journal is shipped as it is written, which nothing asks for",
    )
}

/// atomos-node's shipper of `selection` -- the journal, or the security
/// events --, as the build knows it (decision 0323): its unit named `name`
/// and described `said`, reading the journal in `journal`.
fn manifest(journal: &str, (selection, name, said): (Selection, &str, &str)) -> ProgramManifest {
    ProgramManifest {
        own: Some(&atomos_programs::NODE),
        start: vec![selection.command().to_owned()],
        kind: Kind::Notify,
        watchdog: Some(WATCHDOG.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        user: User::Fixed(CURSOR.user.to_owned()),
        groups: vec![GROUP.to_owned()],
        // The journal's directory, and its own files ([`own_files`]): its
        // settings, which it cannot start without, and the file of its
        // receiver's authority outside the domain, there only where the
        // project names one -- systemd's `-` passes it over where it is not.
        readable: {
            let (settings, authority) = own_files(selection);
            vec![
                journal.to_owned(),
                settings.to_owned(),
                format!("-{authority}"),
            ]
        },
        directories: Directories {
            state: vec![CURSOR.directory().to_owned()],
            ..Directories::default()
        },
        credentials: vec![(CREDENTIAL.to_owned(), GIVE.to_owned())],
        network: Network::Internet,
        // What one round holds at its largest, which the reader bounds
        // whatever the journal's files say (`atomos_node::program::MEMORY`).
        limits: Limits {
            memory: Some(format!("{}M", MEMORY >> 20)),
            ..Limits::default()
        },
        // The security events' shipper is a unit that came after the rule
        // that a new unit brings its own profile (D-20261230-0038-3): it
        // runs under its own, enforced, compiled from this manifest and its
        // trace (the coordinator, 2026-12-29 19:0x: no debt row for it).
        // The journal's shipper keeps its row of the debt until M4.9.
        apparmor: match selection {
            Selection::Journal => Enforcement::Laid,
            Selection::Security => Enforcement::Enforced,
        },
        ..ProgramManifest::new(name.trim_end_matches(".service"), said)
    }
}

/// The unit that ships the machine's metrics: the journal shipper's
/// account, the internet -- and the providers' sockets, which it connects
/// to as the account each socket is given to --, its state directory for
/// the readings the receiver has not taken, and the same credential --
/// once a name can be asked, and the vault as its credential says. It reads
/// the power supplies, which the baseline lets every unit read. Never after
/// the network, as the journal's shipper ([`unit`]): the readings the
/// receiver has not taken wait in its state directory until a way out is
/// there. In the agent's layer beside the journal's shipper (decision
/// 0152): the machine's readings are to go out while the workload is
/// flooded, not die with it.
fn metrics_unit() -> Service {
    let mut service = Service::declared(metrics_manifest()).in_layer(Layer::Agent);
    service.after = vec!["nss-lookup.target".to_owned()];
    service.at_boot(
        Stage::MultiUser,
        "the metrics are read and shipped as time passes, which nothing asks for",
    )
}

/// atomos-node's shipper of the metrics, as the build knows it (decision
/// 0323).
fn metrics_manifest() -> ProgramManifest {
    ProgramManifest {
        own: Some(&atomos_programs::NODE),
        start: vec!["ship-metrics".to_owned()],
        kind: Kind::Notify,
        watchdog: Some(WATCHDOG.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        user: User::Fixed(BUFFER.user.to_owned()),
        directories: Directories {
            state: vec![BUFFER.directory().to_owned()],
            ..Directories::default()
        },
        credentials: vec![(CREDENTIAL.to_owned(), GIVE.to_owned())],
        network: Network::Internet,
        ..ProgramManifest::new(
            METRICS_UNIT.trim_end_matches(".service"),
            "Ship the machine's metrics to the project's telemetry receiver",
        )
    }
}

/// The status agent's unit (decision 0302): `atomos-node serve-status` as a
/// user of the moment, local sockets alone, no capability, no network,
/// handed systemd's socket -- [`atomos_node::status::SOCKET`], a stream for
/// Varlink's messages, every user's to connect to -- and started at boot
/// all the same: what it judges is judged whether anyone asks or not, and
/// a finding is raised in the journal as it is found.
#[must_use]
pub fn status_unit() -> Service {
    let mut service = Service::declared(
        ProgramManifest {
            own: Some(&atomos_programs::NODE),
            start: vec!["serve-status".to_owned()],
            kind: Kind::Notify,
            watchdog: Some(STATUS_WATCHDOG.to_owned()),
            restart: Restart::Recovering(RECOVERY),
            // What it reads, said here and never in its profile alone
            // (decision 0411): the time service's record, in the directory
            // the time service makes, and the kernel's list of power
            // supplies, each with `-` -- and the device tree their links
            // lead to, where `AppArmor` judges what is read
            // ([`crate::subsystem::DEVICE_TREE`]). The root's room is asked
            // by `statfs(2)`, which opens nothing; it writes nothing.
            readable: atomos_node::status::readings::Places::machine()
                .read()
                .iter()
                .map(|path| format!("-{}", path.display()))
                .chain([crate::subsystem::DEVICE_TREE.to_owned()])
                .collect(),
            // Its profile is enforced from its first start, compiled from
            // this manifest (roadmap M4.9).
            apparmor: Enforcement::Enforced,
            ..ProgramManifest::new(
                STATUS_UNIT.trim_end_matches(".service"),
                "Judge the machine's status and answer de.ts13.atomos.Status",
            )
        }
        .reaching(Network::Unix),
    )
    .in_layer(Layer::Agent)
    .at_boot(
        Stage::MultiUser,
        "what the machine is judged by is judged whether anyone asks or not, and a finding \
         is raised in the journal as it is found",
    );
    service.listening = Some(Listening {
        path: atomos_node::status::SOCKET.to_owned(),
        framing: Framing::Stream,
        mode: 0o666,
        owner: None,
    });
    service
}

/// A provider's socket and its service, an instance a connection, written
/// from its one declaration ([`Provider`]): the socket at
/// `/run/systemd/report/<interface>`, the metrics shipper's account's alone
/// to connect to; the service its declared account's, no network of its
/// own -- the connection is handed in --, of `/run` what it reads alone,
/// read-only, and a minute at the most, as every unit of atomos's is under
/// the baseline; the clocks read where it reads them ([`Provider::reads_clocks`]). In the agent's layer, as the shipper that asks it is: a
/// reading is to be answered while the workload is flooded.
fn provided(provider: &Provider) -> Service {
    let mut program =
        ProgramManifest::new(provider.unit, provider.description).running(provider.command);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.network = Network::None;
    program.user = match provider.account {
        Owner::Updater => User::Root(Root::Update),
        Owner::Named(account) => User::Fixed(account.to_owned()),
    };
    program.own_run = Some(
        provider
            .reads
            .iter()
            .map(|path| Shown::read(path))
            .collect(),
    );
    program.limits.time = Some("1min".to_owned());
    if provider.reads_clocks {
        program.clock = ClockAccess::Read;
    }
    let mut service = Service::declared(program).in_layer(Layer::Agent);
    service.accepting = Some(Accepting {
        at: Address::Path {
            path: atomos_metrics::socket(provider.interface)
                .to_string_lossy()
                .into_owned(),
            account: BUFFER.user.to_owned(),
        },
        connections: 4,
        answers: Answers::OverTheConnection,
        together: None,
    });
    service
}

/// The module.
#[derive(Debug)]
pub struct Telemetry;

impl Module for Telemetry {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    /// `atomos-node`, every machine's.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::NODE,
            mode: 0o755,
        }]
    }

    /// On every machine, which says its status by it (decision 0302) --
    /// and ships its journal by it where it does, observes a network kept
    /// apart by it where it is a client of one, whose unit the networks
    /// module writes (`crate::networks`), or lays a site's cluster's
    /// authorities down by it where it is a member (decision 0148). One
    /// module lays the program, whichever of its parts the machine runs.
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Telemetry {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // On every machine: the libraries, in a step of their own, which
        // the plan can put first -- another receiver is not a package
        // installed again (Q-106) -- and the status agent.
        let libraries = apt::installing(
            Step::new(
                ID,
                "Install the OpenSSL, Zstandard and XZ atomos-node links",
                crate::limits::INSTALLS,
            ),
            LINKS.iter().copied(),
        );
        let mut status = systemd::presets::deciding(Step::new(
            ID,
            "Serve the machine's status (atomos-node serve-status)",
            crate::limits::WRITES,
        ))
        .with(PART, STATUS_PART);
        for place in systemd::written_by(&status_unit()) {
            status = status.writes(place);
        }
        // A project that names a receiver, a machine whose vault opens at
        // boot -- nothing else would give the program its certificate --
        // and no class's device: elsewhere nothing of the shipper is
        // written, and the warning `unbuilt-telemetry` says so.
        let Some(telemetry) = config
            .telemetry
            .as_ref()
            .filter(|_| config.ships_its_journal())
        else {
            return Ok(vec![libraries, status]);
        };
        let to = &telemetry.value.to;
        // Where journald keeps it: on the pool the machine keeps its journal
        // on, or in memory (the journal module).
        let journal = if config.journal_pool().is_some() {
            PERSISTENT
        } else {
            VOLATILE
        };
        let providers = providers(config);
        let mut step = systemd::presets::deciding(Step::new(
            ID,
            format!("Ship the journal to {}", to.value),
            crate::limits::WRITES,
        ))
        .reads(Place::path(format!("{}/{UNIT}", systemd::PACKAGED)))
        .writes(Place::path(FILE))
        .writes(Place::path(table()))
        .declared("telemetry.to", at(to))
        .with(TO, to.value.as_written())
        .with(JOURNAL, journal)
        .with(ENTRY, entry(&config.name.value))
        .with(
            SOURCES,
            providers
                .iter()
                .map(|provider| provider.interface)
                .collect::<Vec<_>>()
                .join(" "),
        );
        step = withholding(step, config);
        if let Some(authority) = &telemetry.value.authority {
            step = step
                .writes(Place::path(AUTHORITY))
                .declared("telemetry.authority", at(authority))
                .with(RECEIVER_AUTHORITY, authority.value.as_str());
        }
        if let Some(security) = telemetry.value.security() {
            step = step
                .writes(Place::path(SECURITY_FILE))
                .declared("telemetry.security.to", at(security.to))
                .with(SECURITY_TO, security.to.value.as_written());
            if let Some(authority) = security.authority {
                step = step
                    .writes(Place::path(SECURITY_AUTHORITY))
                    .declared("telemetry.security.authority", at(authority))
                    .with(SECURITY_RECEIVER_AUTHORITY, authority.value.as_str());
            }
        }
        for (selection, name, _, _, said) in shippers(&step) {
            for place in systemd::written_by(&unit(journal, (selection, name, said))) {
                step = step.writes(place);
            }
        }
        if !providers.is_empty() {
            for service in std::iter::once(metrics_unit()).chain(providers.iter().map(provided)) {
                for place in systemd::written_by(&service) {
                    step = step.writes(place);
                }
            }
        }
        // The shipper's account made with the libraries, whose files their
        // step declares it writes.
        Ok(vec![
            libraries
                .declared("telemetry.to", at(to))
                .with(ACCOUNT, CURSOR.user),
            status,
            step,
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if !step.installs.is_empty() {
            apt::install(build, &Request::declared(step)?)?;
            if step.inputs.contains_key(ACCOUNT) {
                account::install(
                    build.image,
                    &Account::service(&atomos_config::accounts::JOURNAL_SHIPPER),
                )?;
            }
            return Ok(());
        }
        if step.inputs.get(PART).map(String::as_str) == Some(STATUS_PART) {
            return systemd::install(build.image, ID, &status_unit());
        }
        let input = |name: &str| {
            step.inputs.get(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step with no {name} in it, which the planner does not produce"),
            })
        };
        let (journal, entry) = (input(JOURNAL)?, input(ENTRY)?);
        let providers = input(SOURCES)?
            .split_whitespace()
            .map(|interface| {
                provider(interface).ok_or_else(|| Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step naming {interface:?}, which no provider is declared as, which the \
                         planner does not produce"
                    ),
                })
            })
            .collect::<Result<Vec<Provider>, Error>>()?;
        // What stays on the machine, in the journal's settings alone: a
        // security event is no line of a program that manages a network.
        let withheld = withheld(&input)?;
        // Root's alone, as every part of the table is: the names are nobody
        // else's business. Each of the agent's units is given it.
        let mut given = String::from(
            "# Written by atomos: atomos-node is given the machine's certificate for\n\
             # the telemetry receivers, its chain and its key, the machine's own entry\n\
             # of the project's vault (roadmap M7.5, M7.55, M7.2).\n",
        );
        for (selection, name, file, authority_file, said) in shippers(step) {
            let (to, authority) = match selection {
                Selection::Journal => (input(TO)?, step.inputs.get(RECEIVER_AUTHORITY)),
                Selection::Security => (
                    input(SECURITY_TO)?,
                    step.inputs.get(SECURITY_RECEIVER_AUTHORITY),
                ),
            };
            let (root, outside, coding) =
                authority_of(build.image, selection, authority, authority_file)?;
            let settings = Settings {
                to: to.clone(),
                root: root.to_owned(),
                outside,
                coding,
                journal: journal.clone(),
                // The metrics go with the journal, to its receiver.
                sources: match selection {
                    Selection::Journal => providers
                        .iter()
                        .map(|provider| provider.interface.to_owned())
                        .collect(),
                    Selection::Security => Vec::new(),
                },
                withheld: match selection {
                    Selection::Journal => withheld.clone(),
                    Selection::Security => Withheld::default(),
                },
            }
            .written()
            .map_err(systemfile::unwritable(ID))?;
            systemfile::install(
                build.image,
                &SystemFile {
                    path: file.to_owned(),
                    contents: settings,
                    because: format!(
                        "where atomos-node ships {} to, and where it reads the journal ({})",
                        match selection {
                            Selection::Journal => "the journal",
                            Selection::Security => "the security events",
                        },
                        field(selection, "to")
                    ),
                },
            )?;
            let _ = writeln!(given, "give\t{name}\t{CREDENTIAL}\t{entry}");
            systemd::install(build.image, ID, &unit(journal, (selection, name, said)))?;
        }
        if !providers.is_empty() {
            let _ = writeln!(given, "give\t{METRICS_UNIT}\t{CREDENTIAL}\t{entry}");
        }
        build
            .image
            .write(&table(), given.as_bytes(), 0o600)
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))?;
        if !providers.is_empty() {
            systemd::install(build.image, ID, &metrics_unit())?;
            for provider in &providers {
                systemd::install(build.image, ID, &provided(provider))?;
            }
        }
        Ok(())
    }
}

/// The file of the one authority the receiver of `selection` is taken by,
/// whether it is outside the project's domain, and the coding it is sent:
/// its own authority, written to `authority_file`, where the project names
/// one for a receiver outside its domain, sent gzip, the one coding every
/// receiver of OTLP's takes; and the project's root, which the trust module
/// puts there, where not -- the journal's receiver then the project's own
/// stores, sent Zstandard where their releases decode it ([`own_coding`]),
/// and the security receiver a system of its own (decision 0356 point 6),
/// whatever it decodes, sent gzip as well.
fn authority_of<'a>(
    image: &mut atomos_modulekit::rootfs::Rootfs,
    selection: Selection,
    authority: Option<&String>,
    authority_file: &'a str,
) -> Result<(&'a str, bool, Coding), Error> {
    let Some(authority) = authority else {
        let coding = match selection {
            Selection::Journal => own_coding(&STORES)?,
            Selection::Security => Coding::Gzip,
        };
        return Ok((Trust::FILE, false, coding));
    };
    systemfile::install_value(
        image,
        &SystemFile {
            path: authority_file.to_owned(),
            contents: authority.clone(),
            because: format!(
                "the authority atomos-node takes the receiver by, outside the project's domain \
                 ({})",
                field(selection, "authority")
            ),
        },
    )?;
    Ok((authority_file, true, Coding::Gzip))
}

/// The field of `selection`'s receiver named `key`: `telemetry.to`,
/// `telemetry.security.authority`.
fn field(selection: Selection, key: &str) -> String {
    match selection {
        Selection::Journal => format!("telemetry.{key}"),
        Selection::Security => format!("telemetry.security.{key}"),
    }
}

/// The shippers `step` writes: the journal's, and the security events'
/// where it names a security receiver.
fn shippers(
    step: &Step,
) -> Vec<(
    Selection,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
)> {
    SHIPPERS
        .into_iter()
        .filter(|(selection, ..)| {
            *selection == Selection::Journal || step.inputs.contains_key(SECURITY_TO)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_config::schema::telemetry::{BRAKE, PROVIDERS, SETS};
    use atomos_http::coding::Coding;
    use atomos_program_manifest::ClockAccess;

    use super::{STORES, Store, own_coding, provided};

    /// A provider whose service reads whether the clock is set is let
    /// read it -- the brake's metrics, whose `atomos-update brake metrics`
    /// counts the windows by the clocks (`clock_adjtime`, refused by the
    /// baseline's filter as SIGSYS without the grant) --, and no other is.
    /// Technique: partition of the declared providers by
    /// `reads_clocks`. Oracle: decision 0207 (the clock read where it is
    /// needed, nowhere else) and the refusal cut 7's QEMU run met.
    #[test]
    fn a_provider_that_reads_the_clocks_is_let_read_them_and_no_other() {
        assert_eq!([BRAKE.reads_clocks, SETS.reads_clocks], [true, false]);
        for provider in PROVIDERS {
            let clock = provided(&provider).program.clock;
            assert_eq!(
                clock == ClockAccess::Read,
                provider.reads_clocks,
                "{}: {clock:?}",
                provider.unit
            );
        }
    }

    /// The project's own stores are sent Zstandard, which each one's
    /// release decodes; a store whose release does not -- `VictoriaMetrics`
    /// at Debian's 1.112.0, which decoded gzip alone -- is refused by the
    /// build, named with its release. Technique: decision-table of the
    /// stores' releases.
    #[test]
    fn the_own_stores_are_sent_zstandard_only_where_each_release_decodes_it() {
        assert_eq!(own_coding(&STORES).ok(), Some(Coding::Zstd));
        let refused = own_coding(&[
            Store {
                name: "VictoriaMetrics",
                release: "v1.112.0",
                decodes: &[Coding::Gzip, Coding::Identity],
            },
            STORES[1],
        ])
        .err()
        .map(|error| atomos_error::said(&error));
        assert_eq!(
            refused.as_deref(),
            Some(
                "telemetry: the journal and the metrics are sent the project's own stores in zstd, \
                 which VictoriaMetrics v1.112.0 does not decode: a release of the store that \
                 decodes it is to be pinned first"
            )
        );
    }
}
