// SPDX-License-Identifier: Apache-2.0

//! `updates` -- a newer version written into the free slot, and the boots
//! of a new one counted ([decision 0061], [decision 0067]).
//!
//! A machine on a disk holds two slots, the system it runs in one and the
//! other empty or the version before. An update is three files and the
//! manifest an administrator signed over them, which `atomos publish`
//! pushes to the machine (decision 0098). This module writes what takes
//! them and what decides whether the new version stays:
//!
//! - **The updater**, for a machine of a project that admits an
//!   administrator: `atomos-update`. This module writes what the program is
//!   told -- the project, the machine, the administrators, the recovery key
//!   where the project has one, the velocity brake's limits it counts
//!   what an update does to them by (decision 0097) -- the floor the
//!   configuration alone holds the machine to, which the hardware's reader
//!   holds it to at every start (Q-513, decision 0099), is the image's
//!   own, which `identity` writes into every image -- the account its
//!   receiver runs as, `atomos-receive`, the keyring's table that gives
//!   the receiver the key its project made for the machine, the packages
//!   it needs, the units that run it (`units`) through the unit module,
//!   and the udev rules that link the slots; the build puts the program
//!   beside them. An administrator's `atomos publish`
//!   reaches the receiver over mutual TLS, with a certificate their key
//!   issued for this machine's principal and no other; the receiver hands
//!   the connection to the free slot's socket, and systemd starts that
//!   slot's *writer* for it: it reaches no network and no manager, and of
//!   the devices only its own slot's two partitions, by the names udev
//!   links them by. The writer trusts nothing the connection hands it: the
//!   manifest's signature is checked against the administrators the build
//!   wrote, each part's hash as it is written, and the UKI put on the ESP
//!   only once everything held. The running slot is neither allowed nor
//!   written, a version not newer than the running one never taken, a
//!   manifest past its thirty days refused, one built for another machine
//!   or past a barrier the running version has not reached refused, and a
//!   version whose tries ran out not tried again. Once one is written, the
//!   machine restarts into it, and the report -- the same receiver, the
//!   report's principal -- says whether it proved itself.
//! - **The boots counted**: systemd-boot starts the newest version's UKI
//!   by the version its `.osrel` says (`atomos_image::boot_entries`, the
//!   one model of its order), counting a try off its name on each start;
//!   `systemd-bless-boot` takes the count off once `boot-complete.target` is
//!   reached, which `systemd-boot-check-no-failures` holds back while any
//!   unit failed. A version whose three tries all end before that is sorted
//!   last, and the machine starts the one before, which counts no boots
//!   (`updates:blessed`).
//!
//! What a package's script enabled and this module does not want, the
//! image's preset disables (Q-398): `systemd-boot-update.service` above all,
//! which would put the package's unsigned systemd-boot onto an ESP whose
//! loader the build signed.
//!
//! [decision 0061]: ../../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md
//! [decision 0067]: ../../../../docs/decisions/0067-atomos-writes-its-own-updates.md

use std::fmt::Write as _;

use atomos_config::schema::Config;
use atomos_config::schema::update::{
    ADMINISTRATORS, BRAKE, BRAKE_KEEP_TIMER, ENTRIES, FLOOR, NETWORKS, NETWORKS_ACCOUNT, ON_TRIAL,
    PROGRAM, Published, QUORUM_ACCOUNT, RECEIVER, RECEIVER_KEY, RECOVERY, RESCUED_ON_TRIAL,
    RESTART_ACCOUNT, SLOT_RULES, TRIAL_GENERATOR, TRIAL_WINDOW, receiver_table,
};
use atomos_config::schema::vault::receiver_entry;
use atomos_cryptography::base64;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::migration::names::Name;
use atomos_modulekit::migration::vector::{Carrier, Granularity};
use atomos_modulekit::migration::{Component, Migrations};
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::facts::SLOT_LINKS;
use atomos_update::restart::Policy;
use atomos_update::settings::{FILE as SETTINGS, Settings};
use atomos_update::standing::CARRIED;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Carried, DIRECTORY, Failed, First, Timer};
use crate::systemfile::{self, SystemFile};

mod units;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("updates");

/// `systemd-bless-boot` and the check that holds it back.
const PACKAGES: &[&str] = &["systemd-boot"];

/// What `atomos-update` is linked against -- OpenSSL, and the TPM Software
/// Stack it keeps the minimum version, the record of the last version
/// marked good and the brake ledger's anchor in the TPM through
/// (`atomos-tpm`, decisions 0078, 0094 and 0097): ESAPI, the response codes
/// and marshalling, over atomos's own transmission interface, with the
/// device's TCTI systemd's stack comes with -- through which the brake's
/// clock unit reads the TPM's clock too, for a machine an administrator
/// pushes versions to. No tool of the TPM's: tpm2-tools left the image with
/// atomos's own binding (M3.309).
const UPDATING: &[&str] = &[
    "libssl3t64",
    systemd::TPM_STACK[0],
    systemd::TPM_STACK[1],
    systemd::TPM_STACK[2],
    systemd::TPM_STACK[3],
];

/// What holds `boot-complete.target` back while any unit failed.
const CHECK: &str = "systemd-boot-check-no-failures.service";

/// [`CHECK`] as a check of the boot's assessment: systemd's own unit orders
/// it after the default target, so that it judges every unit started
/// before; it needs nothing more.
const NO_FAILURE_CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: CHECK,
    prerequisites: &[],
    passed: None,
};

/// The minimum's read as a check of the boot's assessment (decision 0078):
/// it reads the TPM, and so waits for it ([`systemd::Prerequisite::Tpm`]).
/// Judged at its first start, as every check is: a version below the
/// minimum stays below it however often it is read. Its program asks the
/// TPM once (`atomos-update floor check`, through `atomos-tpm`) and waits
/// out nothing: a TPM that does not answer is said, and the check fails
/// (archreview-r1 item 3, the generated shell programs taken off images).
/// Its pass is the file it leaves on a passing verdict alone
/// ([`atomos_image::floor::PASS`]), which `boot-complete.target` asserts:
/// the unit runs alone in a PID namespace of its own, and systemd 257 may
/// count it as done while the check still runs (roadmap M9.101). Its
/// program says its act done itself, after the pass (roadmap M24.107): a
/// start counted done before that word is a failed one, which keeps
/// `boot-complete.target` from being reached and starts the fallback.
const FLOOR_CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: FLOOR,
    prerequisites: &[systemd::Prerequisite::Tpm],
    passed: Some(atomos_image::floor::PASS),
};

/// The version's own networks as a check of the boot's assessment
/// (REQ-UPDATE-247): its own unit orders it after NetworkManager and the
/// system bus, all it asks, and it waits for each network within its own
/// bound (`atomos_update::networks::PATIENCE`); it needs nothing more.
const NETWORKS_CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: NETWORKS,
    prerequisites: &[],
    passed: None,
};

/// The units the packages' scripts may enable that this module decides:
/// the check, required by `boot-complete.target`; the rest left off.
const DECIDED: &[&str] = &[CHECK, "systemd-boot-update.service"];

/// The component this module declares: atomos's release, the generation
/// of every version a machine takes.
pub const RELEASE: Name = Name::new("atomos-release");

/// Where a build carries [`RELEASE`] while images are laid from Debian: the
/// major of `base-files`, Debian's release (decision 0044). It leaves with
/// the images' exit from Debian (decision 0300, roadmap M24.29), when the
/// record names atomos's own release.
pub const RELEASE_CARRIER: Carrier = Carrier::Package {
    name: "base-files",
    granularity: Granularity::Major,
};

/// The module.
#[derive(Debug)]
pub struct Updates;

impl Module for Updates {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered first.
        &[apt::ID, systemfile::ID, systemd::ID]
    }

    /// atomos's release, the generation of every version a machine takes,
    /// moved one release at a time ([`crate::generations::ATOMOS_RELEASE`]),
    /// and carried, while images are laid from Debian, by the release
    /// `base-files` is of: the package that writes the release's number
    /// into `/etc/debian_version`, its version that number and the point
    /// release after it (`13.8`), so that the major is the release
    /// ([`RELEASE_CARRIER`]).
    fn migrations(&self) -> Migrations {
        Migrations::new().component(
            Component::new(RELEASE, crate::generations::ATOMOS_RELEASE).carried_by(RELEASE_CARRIER),
        )
    }

    fn package_units(&self) -> &'static [&'static str] {
        DECIDED
    }

    /// `atomos-update`, everyone's to run, as the receiver runs it as an
    /// account of its own; and `atomos-trial-generator`, everyone's to run,
    /// as systemd runs every generator its directory of generators names
    /// (decision 0067).
    fn programs(&self) -> &'static [Runs] {
        &[
            Runs {
                program: &atomos_programs::UPDATE,
                mode: 0o755,
            },
            Runs {
                program: &atomos_programs::TRIAL_GENERATOR,
                mode: 0o755,
            },
        ]
    }

    /// For a machine of a project that admits an administrator, who signs
    /// and pushes its versions (decisions 0067 and 0098).
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        config.published.is_some()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Updates {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        let published = config.published.as_ref();
        let packages = PACKAGES
            .iter()
            .chain(published.map_or(&[][..], |_| UPDATING))
            .copied();
        let mut step = apt::installing(
            Step::new(
                ID,
                if published.is_some() {
                    "Take a version an administrator pushes into the free slot, and count a new \
                     version's boots"
                } else {
                    "Count a new version's boots"
                },
                crate::limits::INSTALLS,
            ),
            packages,
        )
        .writes(Place::path(requiring(CHECK)))
        .writes(Place::path(format!(
            "{DIRECTORY}/{CHECK}.d/{}",
            systemd::BOOT_CHECK
        )));
        if let Some(published) = published {
            let settings = settings(config, published)
                .written()
                .map_err(systemfile::unwritable(ID))?;
            let brake = published.brake.text().map_err(systemfile::unwritable(ID))?;
            // The account the restart's wait runs as, which reads logind on
            // the system bus (M9.63), made with the others.
            step = step
                .declared("administrators", published.at)
                .with(RESTARTER_INPUT, RESTART_ACCOUNT)
                .with("settings", settings)
                .with("administrators", administrators(published))
                .with("brake", brake)
                .with("entries", published.entries.text())
                .writes(Place::path(SETTINGS))
                .writes(Place::path(ADMINISTRATORS))
                .writes(Place::path(BRAKE))
                .writes(Place::path(ENTRIES));
            // The table of standing its command line compiled from the
            // project's admission register, which the machine installs at
            // every start (decision 0379 item 15, as amended on
            // 2026-12-31).
            if let Some(table) = &published.standing {
                step = step
                    .with(STANDING_TABLE, base64::encode(table))
                    .writes(Place::path(CARRIED));
            }
        }
        // The project's recovery key, on every machine of a project that has
        // one, from its `recovery` block alone: the updater's, where it takes
        // updates, and what atomos Setup escrows the machine's own key to,
        // where its TPM opens its vault (decision 0258 as amended
        // 2026-12-24).
        if let Some(recovery) = &config.recovery {
            step = step
                .with("recovery", format!("{}\n", recovery.key))
                .writes(Place::path(RECOVERY));
        }
        // The receiver's account and its key, where its vault gives it one
        // and versions are pushed, not taken by stick alone (decision 0098).
        if config.receives_pushes() {
            step = step
                .with("receiver", receiver_entry(&config.name.value))
                .writes(Place::path(receiver_table()));
            // On a server of a site's cluster, the account its restart's
            // admission and its rejoin ask etcd as (roadmap M5.244).
            if config.cluster.is_some() {
                step = step.with("quorum", QUORUM_ACCOUNT);
            }
        }
        // The account the check of the version's own networks runs as,
        // made with the others, where the check is written.
        let checked = published.and_then(|_| networks_step(config));
        if checked.is_some() {
            step = step.with(CHECKER, NETWORKS_ACCOUNT);
        }
        let mut steps = vec![Failed::carried(step, config)];
        if let Some(published) = published {
            steps.push(units_step(config, published));
            steps.extend(checked);
        }
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if let Some(networks) = step.inputs.get(CHECKED) {
            systemd::install(build.image, ID, &units::networks(networks))?;
            // Its first verdict stands: it waits for NetworkManager within
            // its own bound, and a profile that is none for its card stays
            // none -- restarted, each run of up to 20 s, five seconds apart,
            // would never meet the start limit, and the version would wait
            // on trial for good (seen in QEMU on 2026-12-28).
            return systemd::boot_check(
                build.image,
                ID,
                &NETWORKS_CHECKED,
                Failed::declared(step)?,
            );
        }
        if let Some(versions) = step.inputs.get(PUSHED) {
            let listened: Vec<String> = versions
                .strip_prefix(PUSHED_ON)
                .map_or_else(Vec::new, |interfaces| {
                    interfaces.split(' ').map(str::to_owned).collect()
                });
            return units_written(step, build, &listened);
        }
        // What the step declared it installs: the updater's libraries
        // beside systemd-boot where the machine takes updates.
        apt::install(build, &Request::declared(step)?)?;
        // Decided here, as its unit asks: required by `boot-complete.target`.
        systemd::presets::enable(
            build.image,
            ID,
            CHECK,
            "a version on trial is marked good only after a start in which no unit failed \
             (decision 0067)",
        )?;
        let failed = Failed::declared(step)?;
        systemd::boot_check(build.image, ID, &NO_FAILURE_CHECKED, failed)?;
        let recovery = step.inputs.get("recovery").map(|recovery| {
            (
                RECOVERY,
                recovery,
                "the project's recovery key, the one signature that admits a second \
                 administrator and releases what the velocity brake blocks on its own, and \
                 the key atomos Setup escrows the machine's own key to",
            )
        });
        let published = match (
            step.inputs.get("settings"),
            step.inputs.get("administrators"),
            step.inputs.get("brake"),
            step.inputs.get("entries"),
        ) {
            (Some(settings), Some(administrators), Some(brake), Some(entries)) => {
                vec![
                    (SETTINGS, settings, "the project and the machine it is"),
                    (
                        ADMINISTRATORS,
                        administrators,
                        "whose signature the machine takes an update under",
                    ),
                    (
                        BRAKE,
                        brake,
                        "how many acts of each class one administrator and the project may make \
                     before the velocity brake blocks the next",
                    ),
                    (
                        ENTRIES,
                        entries,
                        "the entries that keep the workloads' data, each one a newer version no \
                     longer keeps a deletion the velocity brake counts",
                    ),
                ]
            }
            _ => Vec::new(),
        };
        if let Some(table) = step.inputs.get(STANDING_TABLE) {
            standing_laid(build.image, table)?;
        }
        if let Some(entry) = step.inputs.get("receiver") {
            account::install(
                build.image,
                &Account::service(&atomos_config::accounts::UPDATE_RECEIVER),
            )?;
            give_the_key(build.image, entry)?;
        }
        services_installed(step, build)?;
        for (path, contents, because) in published.into_iter().chain(recovery) {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: path.to_owned(),
                    contents: contents.clone(),
                    because: format!("updates: {because}"),
                },
            )?;
        }
        Ok(())
    }
}

/// The service accounts the first step's inputs ask for: the quorum's
/// (`quorum`), the restart's wait's ([`RESTARTER_INPUT`]) and the check of
/// the version's own networks' ([`CHECKER`]).
fn services_installed(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    for (input, service) in [
        ("quorum", &atomos_config::accounts::UPDATE_QUORUM),
        (RESTARTER_INPUT, &atomos_config::accounts::UPDATE_RESTART),
        (CHECKER, &atomos_config::accounts::UPDATE_NETWORKS),
    ] {
        if step.inputs.contains_key(input) {
            account::install(build.image, &Account::service(service))?;
        }
    }
    Ok(())
}

/// The input of the step that writes the check of the version's own
/// networks: each network it checks and its profile's uuid,
/// `<network>:<uuid>`, apart by commas.
const CHECKED: &str = "networks";

/// The input of the module's first step, which makes its accounts, where
/// the machine takes updates: the account the restart's wait runs as
/// ([`RESTART_ACCOUNT`], M9.63).
const RESTARTER_INPUT: &str = "restarter";

/// The input of the module's first step, which makes its accounts, where
/// the check of the version's own networks is written: the account it runs
/// as ([`NETWORKS_ACCOUNT`]).
const CHECKER: &str = "checker";

/// The step that writes the check of the version's own networks
/// (REQ-UPDATE-247): each administration and update network the machine
/// binds to a card ([`Config::checked_at_boot`]) named with its profile's
/// uuid, as the profile the build wrote for the machine has it, and the
/// unit made a check of the boot's assessment whose first verdict stands
/// ([`NETWORKS_CHECKED`]): its failure falls back at once. None where no
/// such network is, or the build binds no machine: an image an installer
/// binds has no profile yet to name.
fn networks_step(config: &Config) -> Option<Step> {
    let machine = config.machine.as_ref()?;
    let named: Vec<String> = config
        .checked_at_boot()
        .into_iter()
        .filter_map(|network| {
            let keyfile = format!("/{network}.nmconnection");
            let profile = machine
                .profiles
                .iter()
                .find(|profile| profile.path.ends_with(&keyfile))?;
            let uuid = profile
                .contents
                .lines()
                .find_map(|line| line.strip_prefix("uuid="))?;
            Some(format!("{network}:{uuid}"))
        })
        .collect();
    if named.is_empty() {
        return None;
    }
    let networks = named.join(",");
    let step = Failed::carried(
        Step::new(
            ID,
            "Check at every start that this version's administration and update networks come up",
            crate::limits::WRITES,
        ),
        config,
    )
    .with(CHECKED, networks.clone());
    Some(
        systemd::written_by(&units::networks(&networks))
            .into_iter()
            .chain(systemd::made_a_boot_check(&NETWORKS_CHECKED))
            .fold(step, Step::writes),
    )
}

/// The input of the step that writes the updater's units: `pushed on `
/// ([`PUSHED_ON`]) and the interfaces the receiver listens on
/// ([`atomos_config::openings::received_on`]) where versions are pushed to
/// the machine, `taken` where they are taken by stick alone.
const PUSHED: &str = "versions";

/// What [`PUSHED`] begins with where versions are pushed, before the
/// interfaces, each a word.
const PUSHED_ON: &str = "pushed on ";

/// The input whether something the machine reaches can set its clock
/// ([`atomos_config::schema::time::settable`]): `settable` or `unsettable`.
const SETTABLE: &str = "clock";

/// The input of a server of a site's cluster that versions are pushed to:
/// its cluster's name, whose quorum a restart is admitted by (roadmap
/// M5.244). None on any other machine.
const CLUSTER: &str = "cluster";

/// The input of the step that writes the updater's units where the image
/// carries a table of standing, and the unit that installs it is written:
/// where the table is kept -- `pool`, in its own place, a dataset of the
/// machine's pool (`atomos_config::state::STANDING`), or `esp`, on the ESP
/// of a machine without one. None elsewhere.
const REGISTERED: &str = "standing";

/// [`REGISTERED`]'s word for a table kept on the ESP.
const ON_THE_ESP: &str = "esp";

/// The input of the module's first step that carries the table of
/// standing ([`Published::standing`]): its bytes in base64.
const STANDING_TABLE: &str = "standing-table";

/// The input how many days the velocity brake's ledger is kept: the
/// security evidence's period, `retention.security_evidence` (decision
/// 0160).
const KEPT: &str = "evidence";

/// The step that writes the updater's units (decisions 0067 and 0098), with
/// the udev rules that link the slots, the drop-ins laid over units on a
/// counted boot and the generator that lays them, for a machine an
/// administrator signs versions for.
fn units_step(config: &Config, published: &Published) -> Step {
    let listened = atomos_config::openings::received_on(config);
    let pushed = !listened.is_empty();
    let settable = atomos_config::schema::time::settable(config);
    let cluster = config.cluster.as_ref().filter(|_| pushed);
    let kept = config.retention.security_evidence.days;
    let mut step = Failed::carried(
        Step::new(
            ID,
            "Write the units that run atomos-update",
            crate::limits::WRITES,
        ),
        config,
    )
    .declared("administrators", published.at)
    .with(
        PUSHED,
        if listened.is_empty() {
            "taken".to_owned()
        } else {
            format!("{PUSHED_ON}{}", listened.join(" "))
        },
    )
    .with(SETTABLE, if settable { "settable" } else { "unsettable" })
    .with(KEPT, kept.to_string())
    .writes(Place::path(SLOT_RULES))
    .writes(Place::path(ON_TRIAL))
    .writes(Place::path(RESCUED_ON_TRIAL));
    if let Some(cluster) = cluster {
        step = step.with(CLUSTER, cluster.name.clone());
    }
    let registered = published.standing.is_some();
    let on_the_esp = !config.keeps(atomos_config::state::Keeper::Standing);
    if registered {
        step = step.with(REGISTERED, if on_the_esp { ON_THE_ESP } else { "pool" });
    }
    // The generator's link, which an absolute path of a program always has.
    step = systemd::generator_link(TRIAL_GENERATOR)
        .map(Place::path)
        .into_iter()
        .fold(step, Step::writes);
    let kept_by = pushed.then(|| units::brake_keep(kept, settable));
    for service in units::services(&listened, settable, cluster.is_some())
        .into_iter()
        .chain(registered.then(|| units::standing(on_the_esp)))
        .chain(kept_by)
    {
        for place in systemd::written_by(&service) {
            step = step.writes(place);
        }
    }
    if pushed {
        for timer in [
            BRAKE_KEEP_TIMER.to_owned(),
            format!("timers.target.wants/{BRAKE_KEEP_TIMER}"),
        ] {
            step = step.writes(Place::path(format!("{}/{timer}", systemd::DIRECTORY)));
        }
    }
    for place in systemd::written_by_deadline(units::fallback_deadline().service)
        .into_iter()
        .chain(systemd::made_a_boot_check(&FLOOR_CHECKED))
        .chain(systemd::marked_by(units::trial_restart().target))
        .chain([systemd::reached_at(units::check_failed().name)])
    {
        step = step.writes(place);
    }
    step
}

/// What [`units_step`] writes: the updater's units, the fallback's
/// deadline and the target a check that fails reaches, which wants the
/// fallback, the minimum's read made a check of the boot's assessment
/// (decision 0078) -- whose failure for good falls back as every check's
/// does -- the slots' udev rules, the two drop-ins laid over a unit that
/// stops the machine, and over emergency and rescue mode, on a counted boot
/// (decision 0067), and the generator that lays them,
/// `atomos-trial-generator`.
fn units_written(step: &Step, build: &mut Build<'_>, listened: &[String]) -> Result<(), Error> {
    let settable = step.inputs.get(SETTABLE).map(String::as_str) == Some("settable");
    let clustered = step.inputs.contains_key(CLUSTER);
    let pushed = !listened.is_empty();
    let registered = step.inputs.get(REGISTERED).map(|kept| kept == ON_THE_ESP);
    let kept = step
        .inputs
        .get(KEPT)
        .and_then(|days| days.parse::<u64>().ok())
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: "the step that writes the updater's units says no days to keep the \
                      brake's ledger for"
                .to_owned(),
        })?;
    for service in units::services(listened, settable, clustered)
        .into_iter()
        .chain(registered.map(units::standing))
    {
        systemd::install(build.image, ID, &service)?;
    }
    if pushed {
        systemd::timer(
            build.image,
            ID,
            &Timer {
                service: &units::brake_keep(kept, settable),
                description: "Keep the velocity brake's ledger for the security evidence's \
                              period, every hour",
                calendar: units::BRAKE_KEPT_EVERY,
                spread: units::BRAKE_KEPT_SPREAD,
                first: First::AtItsDate,
            },
        )?;
    }
    systemd::deadline(build.image, ID, &units::fallback_deadline())?;
    systemd::marked(build.image, ID, &units::trial_restart())?;
    systemd::reached(build.image, &units::check_failed())?;
    systemd::boot_check(build.image, ID, &FLOOR_CHECKED, Failed::declared(step)?)?;
    systemd::carried(
        build.image,
        &Carried {
            path: ON_TRIAL,
            because: &[
                "A version on trial (decision 0067): a unit that stops the machine when it",
                "fails starts it again instead, a try counted off, until systemd-boot starts",
                "the version before -- the machine stops where that one fails.",
            ],
            success_restarts: false,
            failure_restarts: true,
            runs_at_most: None,
            bounds: &[],
        },
    )?;
    systemd::carried(
        build.image,
        &Carried {
            path: RESCUED_ON_TRIAL,
            because: &[
                "A version on trial (decision 0067) in emergency or rescue mode starts the",
                "machine again, a try counted off, rather than wait for a person.",
            ],
            success_restarts: true,
            failure_restarts: true,
            runs_at_most: Some(TRIAL_WINDOW),
            bounds: &[],
        },
    )?;
    // What lays them over those units on a counted boot.
    systemd::generator(build.image, TRIAL_GENERATOR)?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: SLOT_RULES.to_owned(),
            contents: slot_rules(),
            because: "updates: the slots linked by where they lie (decision 0067)".to_owned(),
        },
    )
}

/// The udev rules that link the two slots' partitions of the disk the
/// machine started from under [`SLOT_LINKS`] by where they lie -- the
/// names the writer's instances are allowed by. A partition's own name
/// says the same, but so does that of any disk of atomos plugged in beside
/// it: `atomos-update slot-of` says which a device is, of the disk the
/// verified root reads alone, and is asked of the partitions of a root's
/// and a root verity's type alone.
fn slot_rules() -> String {
    use atomos_image::gpt::Kind;
    let (root, verity) = (
        Kind::Root.guid().written(),
        Kind::RootVerity.guid().written(),
    );
    let links = SLOT_LINKS.trim_start_matches("/dev/");
    format!(
        "ACTION==\"remove\", GOTO=\"atomos_slots_end\"\n\
         SUBSYSTEM!=\"block\", GOTO=\"atomos_slots_end\"\n\
         ENV{{DEVTYPE}}==\"partition\", ENV{{ID_PART_ENTRY_TYPE}}==\"{root}|{verity}\", \
         IMPORT{{program}}=\"{PROGRAM} slot-of %k\"\n\
         ENV{{ATOMOS_SLOT}}==\"?*\", SYMLINK+=\"{links}/$env{{ATOMOS_SLOT}}\"\n\
         LABEL=\"atomos_slots_end\"\n"
    )
}

/// What the build tells `atomos-update` of the machine: its project and its
/// name as the project names it, on a server of a site's cluster its
/// cluster, whose quorum its restarts are admitted by (roadmap M5.244), and
/// where versions are pushed, how it restarts into one it wrote (M9.63) --
/// as a person in front of it allows on a machine with a desktop
/// (`session`), at once where it has none (`unattended`), each holding to
/// logind's block inhibitors until a deadline: written by the updater's
/// own writer ([`Settings::written`]).
fn settings(config: &Config, published: &Published) -> Settings {
    let restart = if config.desktop.is_some() {
        Policy::Session
    } else {
        Policy::Unattended
    };
    Settings {
        project: published.project.clone(),
        machine: config.name.value.to_string(),
        cluster: config.cluster.as_ref().map(|cluster| cluster.name.clone()),
        restart: config.receives_pushes().then_some(restart),
    }
}

/// The keyring's table of the receiver's key: this module's part of the
/// keyring's. The receiver -- each instance of its template, one for each
/// connection -- is given the key the project made for the machine, the
/// vault's entry `entry` (decision 0098), under the name its credential has.
fn give_the_key(image: &mut atomos_modulekit::rootfs::Rootfs, entry: &str) -> Result<(), Error> {
    let table = format!(
        "# Written by atomos: the receiver is given the key the project made for\n\
         # this machine, which its vault holds (decision 0098).\n\
         give\t{RECEIVER}\t{RECEIVER_KEY}\t{entry}\n"
    );
    image
        .write(&receiver_table(), table.as_bytes(), 0o600)
        .map_err(|error| Error::tree(ID, "the table of the receiver's key", error))
}

/// The administrators the project admits, a line each as
/// [`atomos_vault::administrator::Administrator`]'s `Display` writes it, the
/// one writer of the line, whose documentation is its grammar.
fn administrators(published: &Published) -> String {
    published
        .administrators
        .iter()
        .fold(String::new(), |mut text, entry| {
            let _ = writeln!(text, "{entry}");
            text
        })
}

/// The table of standing [`STANDING_TABLE`] carries, laid at [`CARRIED`],
/// everyone's to read: what the machine installs as its own, and holds no
/// secret -- and the directory of its own the machine installs it in
/// (`atomos_config::state::STANDING`), root's as its one writer is: in the
/// image, so that it is there to write where nothing is mounted over it,
/// and the dataset of the state model where a pool keeps it (the
/// coordinator's ruling of 2026-12-29 23:52: the image lays the directory,
/// owned by the writer's account).
fn standing_laid(image: &mut atomos_modulekit::rootfs::Rootfs, table: &str) -> Result<(), Error> {
    let bytes = base64::decode(table).map_err(|_| Error::Unsupported {
        module: ID,
        problem: "the table of standing the step carries is no base64".to_owned(),
    })?;
    let place = atomos_config::state::STANDING;
    image
        .directory(
            place.path,
            place.mode,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .map_err(|error| Error::tree(ID, format!("the table's place {}", place.path), error))?;
    image
        .write(CARRIED, &bytes, 0o644)
        .map_err(|error| Error::tree(ID, format!("the table of standing {CARRIED}"), error))
}

/// The link that makes `boot-complete.target` require `unit`, as
/// [`systemd::boot_check`] makes it.
fn requiring(unit: &str) -> String {
    format!("{DIRECTORY}/boot-complete.target.requires/{unit}")
}
