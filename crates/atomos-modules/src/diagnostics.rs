// SPDX-License-Identifier: Apache-2.0

//! The machine's one switch for detail (decision 0352), the `journal`
//! module's second step: where the image raises the detail of components
//! ([`atomos_config::schema::diagnostics`]), each of their services is given
//! systemd's own signal for it, `DEBUG_INVOCATION=1`, and the diagnostic
//! record their debug entries go to is opened. Where the image does not,
//! nothing is written: a machine says at debug detail what nobody asked for.
//!
//! ## What is written, and no configuration can change
//!
//! - **The signal, in a drop-in of each service of a raised component**
//!   (`50-atomos-diagnostics.conf`): `Environment=DEBUG_INVOCATION=1`, and
//!   beside it the day the raised detail ends,
//!   `ATOMOS_DIAGNOSTICS_EXPIRES=` the block's `expires`
//!   ([`atomos_journal::detail::EXPIRES`]), and that day's first second,
//!   `ATOMOS_DIAGNOSTICS_ENDS=` ([`atomos_journal::detail::ENDS`]), worked
//!   out here from the day the configuration judged, so that the journal
//!   keeps no calendar: every program of atomos's says its normal detail
//!   from that second on, whether it starts then or runs across it.
//!   systemd sets the variable itself for a service it restarts after a
//!   failure (`RestartMode=debug`, systemd.exec(5)); atomos uses the same
//!   variable for a service whose detail the image raises, which is beyond
//!   that documented cause and is what systemd's own daemons read
//!   (`log_setup()`, v257). Every process a service starts inherits it, so
//!   a helper a service runs says its detail too. A component's services
//!   are the system manager's units of the modules that configure it
//!   ([`MODULES`]): every service the module's steps name as written, by its
//!   own name -- the desktop's session, its shell's parts --; every unit
//!   named for a program of atomos's the module runs -- the program's own,
//!   each of its instances, and each whose name begins with the program's
//!   and a dash, by systemd's drop-ins for a template and for a prefix of a
//!   unit's name --; and each service of a package it runs. The units of a
//!   person's session manager are not among them: their builders read the
//!   same block where they write them.
//! - **`system`: the service manager at debug** (`LogLevel=debug` in a
//!   drop-in of `system.conf`), besides the services of every module no
//!   other component names. What the manager says at debug goes to the
//!   main journal: journald's namespaces take no line of the manager's or
//!   of the kernel's.
//! - **The record**: journald's namespace `atomos-record`
//!   ([`atomos_journal::RECORD`]), configured in
//!   `/etc/systemd/journald@atomos-record.conf` and listening from the
//!   start (`sockets.target` wants its socket, which stops where nothing
//!   does). On a pool in a dataset of its own, `<pool>/atomos-record`,
//!   with a reservation and a quota of a tenth of the journal's largest
//!   room, both the state pool's reserve unit's, so that it never takes
//!   the journal's
//!   ([`atomos_config::schema::journal::RECORD_DATASET`]; the journal
//!   module links its directory to it), and in memory where there is no
//!   pool -- compressed, never sealed, never handed to syslog, at most that
//!   room in either. Its days are kept by `atomos-time retain-journal`
//!   beside the journal's, at most 90 -- never journald's
//!   `MaxRetentionSec=`, which judges an entry by the clock as it read
//!   (decision 0295) -- and an image without the block removes its
//!   directory (the dataset's removal is the pools' acts' still to come). The shipper never reads it (decision
//!   0122): `journalctl --namespace=atomos-record` does, on the machine.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_config::schema::Config;
use atomos_config::schema::diagnostics::{Diagnostics, SYSTEM};
use atomos_config::schema::journal::{IN_MEMORY, RECORD_ROOM, for_journald};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::step::Step;
use atomos_program_manifest::Variable;

use crate::systemd::{self, Changed};
use crate::systemfile::{self, SystemFile};

/// The drop-in, without its directory or `.conf`, that raises a unit's
/// detail; read after the layer's and before the hardening's.
pub const DROP_IN: &str = "50-atomos-diagnostics";

/// systemd's signal that a service says its debug entries.
pub const SIGNAL: Variable = match Variable::new(atomos_journal::detail::SIGNAL) {
    Ok(variable) => variable,
    Err(_) => panic!("systemd's signal of detail is a variable a unit sets"),
};

/// The variable that carries the day the raised detail ends.
pub const EXPIRES: Variable = match Variable::new(atomos_journal::detail::EXPIRES) {
    Ok(variable) => variable,
    Err(_) => panic!("the day's variable is one a unit sets"),
};

/// The variable that carries that day's first second.
pub const ENDS: Variable = match Variable::new(atomos_journal::detail::ENDS) {
    Ok(variable) => variable,
    Err(_) => panic!("the first second's variable is one a unit sets"),
};

/// Where the record's journald reads its configuration: its own file, not
/// `journald.conf` -- a namespace's journald reads nothing of the main one's.
pub const RECORD_CONFIGURATION: &str = "/etc/systemd/journald@atomos-record.conf";

/// The socket of the record's journald, which `sockets.target` wants.
pub const RECORD_SOCKET: &str = "systemd-journald@atomos-record.socket";

/// The record's journald, which writes into the record's own dataset where
/// it is kept on a pool.
pub const RECORD_SERVICE: &str = "systemd-journald@atomos-record.service";

/// The directory under `/var/log` the record's journald is given where it
/// is kept on a pool: its dataset's mountpoint, by name.
const RECORD_LOGS: &str = "atomos-record";

/// The drop-in, without its directory or `.conf`, that gives the record's
/// journald its dataset: a name of its own, as raising nobody's detail.
pub const RECORD_DROP_IN: &str = "50-atomos-record";

/// The mode of the record's directory, the package's for a namespace's:
/// its group's files are journald's group's (`systemd-journal`).
const RECORD_MODE: u32 = 0o2755;

/// Where the service manager reads that it says its own debug.
pub const MANAGER: &str = "/etc/systemd/system.conf.d/50-atomos-diagnostics.conf";

/// How much smaller the record's room is than the journal's: a tenth, in
/// whole MiB.
const RECORD_SHARE: u64 = 10;

/// What the record's room is a whole number of.
const MIB: u64 = 1 << 20;

/// A tenth of `room`, in whole MiB, as journald reads a size.
fn share(room: u64) -> String {
    for_journald(room / RECORD_SHARE / MIB * MIB)
}

/// Each module that configures a component, by the component's name -- the
/// section of the configuration -- in the order of the modules' names. A
/// module named by no row is `system`'s.
pub const MODULES: &[(&str, &str)] = &[
    ("backup", "backup"),
    ("desktop", "desktop"),
    ("dyndns", "dyndns"),
    ("firewall", "firewall"),
    ("ingress", "firewall"),
    ("k3s", "workloads"),
    ("kea", "networks"),
    ("keyring", "vault"),
    ("kiosk", "kiosk"),
    ("networkmanager", "networks"),
    ("networks", "networks"),
    ("reflect", "networks"),
    ("services", "services"),
    ("signer", "updates"),
    ("ssh", "ssh"),
    ("storage", "pools"),
    ("telemetry", "telemetry"),
    ("threats", "threats"),
    ("time", "time"),
    ("unbound", "dns"),
    ("updates", "updates"),
    ("wireguard", "networks"),
    ("zfs", "pools"),
];

/// The component a module configures: its row's, or `system`.
#[must_use]
pub fn component_of(module: ModuleId) -> &'static str {
    MODULES
        .iter()
        .find(|(name, _)| *name == module.word())
        .map_or(SYSTEM, |(_, component)| component)
}

/// The input naming the services whose detail is raised, a space between;
/// the one input only this step has.
pub(crate) const UNITS: &str = "units";

/// The input saying whether the service manager says its debug.
const MANAGED: &str = "manager";

/// The input saying whether the record is kept on a pool.
const POOLED: &str = "pooled";

/// The input naming the day the raised detail ends.
const DAY: &str = "expires";

/// The input holding that day's first second, in seconds since 1970.
const FIRST_SECOND: &str = "ends";

/// The step of `module`, the `journal`, that raises the detail the image's
/// `diagnostics` block names; none where the block is not written.
///
/// # Errors
///
/// [`Error::Unsupported`] where the modules, which name the services of a
/// component, cannot be read; any error of a module's own planning.
pub(crate) fn step(
    module: ModuleId,
    config: &Config,
    generated: &Generated,
) -> Result<Option<Step>, Error> {
    let Some(block) = &config.diagnostics else {
        return Ok(None);
    };
    let diagnostics = &block.value;
    let ends = diagnostics.ends().ok_or_else(|| Error::Unsupported {
        module,
        problem: "a diagnostics block whose expires is no day, which reading the configuration \
                  refuses"
            .to_owned(),
    })?;
    let units = raised_units(module, config, generated, diagnostics)?;
    let managed = diagnostics.raises(SYSTEM);
    let pooled = config
        .journal_pool()
        .map_or_else(String::new, |pool| pool.name.value.clone());
    let mut step = Step::new(
        module,
        format!(
            "Raise the diagnostic detail of {}",
            diagnostics.raised().join(", ")
        ),
        crate::limits::WRITES,
    )
    .declared("diagnostics", atomos_config::schema::at(block))
    .reads_nothing()
    .writes(Place::path(RECORD_CONFIGURATION))
    .writes(Place::path(dropped_in("sockets.target")))
    .with(
        UNITS,
        units
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" "),
    )
    .with(MANAGED, if managed { "yes" } else { "no" })
    .with(POOLED, pooled.clone())
    .with(DAY, diagnostics.expires.value.clone())
    .with(FIRST_SECOND, ends.first_second().to_string());
    for unit in &units {
        step = step.writes(Place::path(dropped_in(unit)));
    }
    if !pooled.is_empty() {
        step = step.writes(Place::path(format!(
            "{}/{RECORD_SERVICE}.d/{RECORD_DROP_IN}.conf",
            systemd::DIRECTORY
        )));
    }
    if managed {
        step = step.writes(Place::path(MANAGER));
    }
    Ok(Some(step))
}

/// Does [`step`], for `module`: the drop-ins, the manager's level and the
/// record's configuration.
///
/// # Errors
///
/// [`Error::Unsupported`] for a step without its inputs or a unit's name
/// that is none; [`Error::Tree`] naming a file the image refuses.
pub(crate) fn run(module: ModuleId, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let input = |name: &str| {
        step.inputs.get(name).ok_or_else(|| Error::Unsupported {
            module,
            problem: format!("a step without its {name}, which the planner always gives it"),
        })
    };
    let (units, managed, pooled) = (input(UNITS)?, input(MANAGED)?, input(POOLED)?);
    let (expires, ends) = (input(DAY)?.as_str(), input(FIRST_SECOND)?.as_str());
    for unit in units.split(' ').filter(|unit| !unit.is_empty()) {
        systemd::change(
            build.image,
            &Changed {
                environment: &[(SIGNAL, "1"), (EXPIRES, expires), (ENDS, ends)],
                ..unchanged(
                    unit,
                    &[
                        "The image raises the detail of the component this service is part",
                        "of (diagnostics.debug, decision 0352): it says its debug entries,",
                        "into the diagnostic record, until the day diagnostics.expires names.",
                    ],
                )
            },
        )?;
    }
    systemd::change(
        build.image,
        &Changed {
            wants: &[RECORD_SOCKET],
            ..unchanged(
                "sockets.target",
                &[
                    "The diagnostic record's journald listens from the start: its socket",
                    "stops where nothing wants it (decision 0352).",
                ],
            )
        },
    )?;
    if !pooled.is_empty() {
        // journald's namespace names its directory by the machine's ID, a
        // link to the record's dataset there, which the state pool's
        // reserve unit lays at every start (decision 0352, section 6): the
        // record's journald starts after it. systemd refuses a link as a
        // service's directory of logs (ELOOP, status 240), so the service
        // is given the dataset's mountpoint itself, which it mounts first.
        let laying = atomos_config::schema::storage::Upkeep::Reserve.unit(pooled);
        systemd::change(
            build.image,
            &Changed {
                name: RECORD_DROP_IN,
                logs: Some((RECORD_LOGS, RECORD_MODE)),
                after: &[laying.as_str()],
                ..unchanged(
                    RECORD_SERVICE,
                    &[
                        "The diagnostic record is kept in a dataset of its own (decision 0352):",
                        "its journald is given that dataset, mounted at /var/log/atomos-record,",
                        "and writes through the link its directory in the journal's is, which",
                        "the state pool's reserve unit lays before it starts.",
                    ],
                )
            },
        )?;
    }
    if managed == "yes" {
        systemfile::install(
            build.image,
            &SystemFile {
                path: MANAGER.to_owned(),
                contents: "[Manager]\n\
                           # The image raises the system's detail: the service manager says \
                           its debug,\n\
                           # into the main journal -- journald's namespaces take none of its \
                           lines.\n\
                           LogLevel=debug\n"
                    .to_owned(),
                because: "the image raises the system's detail (diagnostics.debug)".to_owned(),
            },
        )?;
    }
    systemfile::install(
        build.image,
        &SystemFile {
            path: RECORD_CONFIGURATION.to_owned(),
            contents: record(!pooled.is_empty()),
            because: "where the diagnostic record is kept, and how much of it (decision 0352)"
                .to_owned(),
        },
    )
}

/// A change of `unit` that says `because` and changes nothing yet.
fn unchanged<'a>(unit: &'a str, because: &'a [&'a str]) -> Changed<'a> {
    Changed {
        unit,
        name: DROP_IN,
        layer: None,
        because,
        description: None,
        requires: &[],
        after: &[],
        bound_to: &[],
        wants: &[],
        part_of: &[],
        start_before: &[],
        start: &[],
        then: &[],
        stop: &[],
        credentials: &[],
        environment: &[],
        groups: &[],
        reloaded: &[],
        reload_cleared: false,
        logs: None,
        out_of_memory: None,
    }
}

/// Where the drop-in over `unit` is.
fn dropped_in(unit: &str) -> String {
    format!("{}/{unit}.d/{DROP_IN}.conf", systemd::DIRECTORY)
}

/// The services of the system manager whose detail `diagnostics` raises:
/// of every module of a raised component that plans a step for `config` --
/// `planner`, which plans this one, always -- each service its steps say
/// they write ([`written_services`]), the units named for each program of
/// atomos's it runs ([`named_for`]), and each service of a package it runs.
fn raised_units(
    planner: ModuleId,
    config: &Config,
    generated: &Generated,
    diagnostics: &Diagnostics,
) -> Result<BTreeSet<String>, Error> {
    let registry = modules(planner, crate::registry())?;
    let mut units = BTreeSet::new();
    for module in registry.ordered() {
        if !diagnostics.raises(component_of(module.id())) {
            continue;
        }
        // The planner's own steps are not asked, which would ask for this
        // one again. None of its services is missed: the journal's
        // retention runs atomos-time, raised with `time`, and its way back
        // to the pool runs journalctl.
        let steps = match module.legacy() {
            Some(legacy) if module.id() != planner => legacy.steps(config, generated)?,
            _ => Vec::new(),
        };
        let takes_part = module.id() == planner || !steps.is_empty();
        units.extend(steps.iter().flat_map(written_services));
        if let Some((_, services)) = DECLARED
            .iter()
            .find(|(name, _)| *name == module.id().word())
        {
            for service in *services {
                units.extend(named_for(service));
            }
        }
        if !takes_part {
            continue;
        }
        for runs in module.programs() {
            units.extend(named_for(runs.program.name));
        }
        units.extend(
            module
                .package_units()
                .iter()
                .filter(|unit| unit.ends_with(".service"))
                .map(|unit| (*unit).to_owned()),
        );
    }
    Ok(units)
}

/// The services of the system manager `step` names among its writes: each
/// unit file in systemd's own directory, no drop-in over one. A link there
/// -- a mask, an alias -- is a place as a file is, and named too: a drop-in
/// over a unit that never runs is read by nothing.
fn written_services(step: &Step) -> Vec<String> {
    step.names
        .iter()
        .filter_map(|place| match place {
            Place::Path(path) => path
                .strip_prefix(systemd::DIRECTORY.trim_start_matches('/'))?
                .strip_prefix('/')
                .filter(|unit| unit.ends_with(".service") && !unit.contains('/')),
            Place::Under(_) => None,
        })
        .map(str::to_owned)
        .collect()
}

/// The services of each module that plans no legacy step and runs no
/// program of its own, by its name: what another module's step writes for
/// it, raised wherever its component is -- a drop-in over a unit the image
/// does not hold is read by nothing.
const DECLARED: &[(&str, &[&str])] = &[
    ("kea", &["kea-dhcp4-server", "atomos-kea"]),
    ("networkmanager", &["NetworkManager"]),
    ("signer", &["atomos-device-signer"]),
    ("unbound", &["unbound"]),
];

/// The modules, which name the services of a component, as `registry`
/// read them; refused for `planner` where they could not be.
fn modules(
    planner: ModuleId,
    registry: Result<Registry, atomos_modulekit::registry::Error>,
) -> Result<Registry, Error> {
    registry.map_err(|error| Error::Unsupported {
        module: planner,
        problem: format!(
            "the modules, which name the services of a component: {}",
            atomos_error::said(&error)
        ),
    })
}

/// The units a program's detail is raised in: its own, its template's, and
/// the prefix of each whose name begins with the program's and a dash.
fn named_for(program: &str) -> [String; 3] {
    [
        format!("{program}.service"),
        format!("{program}@.service"),
        format!("{program}-.service"),
    ]
}

/// The record's journald configuration: on the pool beside the journal
/// where it is kept on one (`pooled`), in memory where it is not; a tenth
/// of the journal's largest room in either.
fn record(pooled: bool) -> String {
    let mut contents = String::from("[Journal]\n");
    if pooled {
        contents.push_str(
            "# Kept on the pool, in a dataset of its own beside the journal's.\nStorage=persistent\n",
        );
    } else {
        contents.push_str("# No pool: the record is lost at every boot.\nStorage=volatile\n");
    }
    let _ = write!(
        contents,
        "# A tenth of the journal's largest room, on the pool -- its dataset's quota -- and in memory.\n\
         SystemMaxUse={}\n\
         RuntimeMaxUse={}\n\
         # Each person's detail is a file they read; administrators read all.\n\
         SplitMode=uid\n\
         Compress=yes\n\
         Seal=no\n\
         # Synced every 15 s: a reset loses at most that of the record (measurement 0351).\n\
         SyncIntervalSec=15s\n\
         # A namespace's journald reads nothing of journald.conf: said again.\n\
         ForwardToSyslog=no\n",
        for_journald(RECORD_ROOM),
        share(IN_MEMORY),
    );
    contents
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;
    use atomos_modulekit::written::Written;

    use super::{DECLARED, MODULES, component_of, modules, named_for, record, run};

    #[test]
    fn every_component_a_module_configures_is_one_the_block_names() {
        for (module, component) in MODULES {
            assert!(
                atomos_config::schema::diagnostics::COMPONENTS.contains(component),
                "{module}: {component}"
            );
        }
        assert!(MODULES.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }

    #[test]
    fn every_module_the_table_names_is_registered() {
        let registry = crate::registry().expect("the modules");
        for (module, _) in MODULES {
            assert!(registry.named(module).is_some(), "{module}");
        }
    }

    /// The services raised for a module that declares are the ones it
    /// names: each module's unit, by its own constant.
    #[test]
    fn the_services_of_a_declaring_module_are_its_own_units() {
        let registry = crate::registry().expect("the modules");
        for (module, _) in DECLARED {
            let module = registry.named(module).expect("a module");
            assert!(module.legacy().is_none(), "{}", module.id().word());
        }
        let raised = |module: &str| {
            DECLARED
                .iter()
                .find(|(name, _)| *name == module)
                .map(|(_, services)| {
                    services
                        .iter()
                        .flat_map(|service| named_for(service))
                        .collect::<Vec<_>>()
                })
                .expect("a row")
        };
        assert!(raised("kea").contains(&crate::kea::UNIT.to_owned()));
        assert!(
            raised("kea")
                .contains(&atomos_config::expectations::kea_unit("lan").replace("@lan.", "@."))
        );
        assert!(raised("networkmanager").contains(&crate::networkmanager::UNIT.to_owned()));
        assert!(raised("signer").contains(&format!("{}.service", crate::signer::NAME)));
        assert!(raised("unbound").contains(&crate::unbound::UNIT.to_owned()));
    }

    /// Error guessing: a step the planner did not make, without the
    /// inputs it always gives, is refused naming the first it lacks; and
    /// modules that could not be read are refused naming why.
    #[test]
    fn a_step_without_its_inputs_or_its_modules_is_refused_naming_what_it_lacks() {
        let journal = ModuleId::new("journal");
        let mut image = Rootfs::new();
        let mut build = Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Refusing,
            written: &Written::default(),
        };
        let bare = Step::new(journal, "Raise nothing", crate::limits::WRITES);
        let refused = run(journal, &bare, &mut build).expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("a step without its units"),
            "{}",
            atomos_error::said(&refused)
        );
        let unread = modules(
            journal,
            Err(atomos_modulekit::registry::Error::Duplicate(ModuleId::new(
                "time",
            ))),
        )
        .expect_err("refused");
        assert!(
            atomos_error::said(&unread)
                .contains("the modules, which name the services of a component: "),
            "{}",
            atomos_error::said(&unread)
        );
    }

    #[test]
    fn a_module_no_row_names_is_the_system_s() {
        assert_eq!(component_of(ModuleId::new("unbound")), "dns");
        assert_eq!(component_of(ModuleId::new("journal")), "system");
    }

    #[test]
    fn a_program_s_detail_is_raised_in_its_unit_its_instances_and_its_prefix() {
        assert_eq!(
            named_for("atomos-time"),
            [
                "atomos-time.service",
                "atomos-time@.service",
                "atomos-time-.service"
            ]
        );
    }

    #[test]
    fn the_record_is_a_tenth_of_the_journal_s_largest_room_wherever_it_is_kept() {
        let pooled = record(true);
        assert!(pooled.contains("Storage=persistent\n"), "{pooled}");
        let in_memory = record(false);
        assert!(in_memory.contains("Storage=volatile\n"), "{in_memory}");
        for text in [&pooled, &in_memory] {
            for line in [
                "SystemMaxUse=409M\n",
                "RuntimeMaxUse=6M\n",
                "Compress=yes\n",
                "Seal=no\n",
                "SyncIntervalSec=15s\n",
                "ForwardToSyslog=no\n",
            ] {
                assert!(text.contains(line), "{line} in {text}");
            }
        }
    }
}
