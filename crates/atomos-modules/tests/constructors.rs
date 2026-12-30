// SPDX-License-Identifier: Apache-2.0

//! The base modules' typed constructors (decision 0275; roadmap M3.137;
//! §5a: the standard lives in the base module): a module declares a system
//! file or a system account through its base module, which decides what no
//! caller has an argument for, and holds a handle that proves the
//! declaration.

use atomos_composition::resource::{Content, Value};
use atomos_modulekit::declare::{Base, Declarations, Facts, Input, compose};
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::registry::{Derived, Registry};
use atomos_modules::account::{AccountModule, AccountRef, system_account};
use atomos_modules::systemfile::{FileRef, SystemFileModule, system_file};
use atomos_objects::{Line, Name, NormalPath};

/// A module that declares one system file and one system account through
/// the base modules, keeping their handles' texts.
struct Caller;

const CALLER: ModuleId = ModuleId::new("caller");

fn name(text: &str) -> Name {
    Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn path(text: &str) -> NormalPath {
    NormalPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

impl Module for Caller {
    fn id(&self) -> ModuleId {
        CALLER
    }

    fn declare(&self, _: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        let line =
            Line::read("hello").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file: FileRef = system_file(
            out,
            path("/etc/caller.conf"),
            Content::Lines(vec![Value::text(line)]),
        )?;
        let account: AccountRef = system_account(&mut out.accounts(), &name("caller"))?;
        assert_eq!(file.path(), &path("/etc/caller.conf"));
        assert_eq!(account.name(), &name("caller"));
        Ok(())
    }
}

/// What [`Caller`] declares on a machine of its own, with the two base
/// modules registered beside it, their framings `bases`.
fn composed(bases: Vec<Base>) -> Result<String, String> {
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let registry = Registry::new(
        vec![
            Box::new(Caller),
            Box::new(AccountModule),
            Box::new(SystemFileModule),
        ],
        |_| Derived::new([1; 32], false),
    )
    .and_then(|registry| registry.with_bases(bases))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The account module beside it, which declares the accounts' owner
    // the account contributes to.
    let instances = registry.instances(|id| id == CALLER || id == atomos_modules::account::ID);
    compose(&registry, &instances, &config, &Facts::default())
        .map(|finished| finished.canonical())
        .map_err(|error| atomos_error::said(&error))
}

/// Verifies: REQ-RESOURCE-38. Technique: scenario, both constructors.
/// Oracle: §5a and §12a (a system file is `0644`, owned by root; a service
/// account has no login and no home, its identifiers the accounts'
/// owner's), the primitivesplan study §2.3 (a constructor's declaration
/// passes through its base module's frame), and decision 0275 point 6 (one
/// canonical text).
#[test]
fn a_base_module_s_constructor_declares_its_standard_through_its_own_frame() {
    assert_eq!(
        composed(vec![
            atomos_modules::account::base(),
            atomos_modules::systemfile::base()
        ]),
        Ok("atomos-catalogue\ndeclarations 3\n\
            (account caller system allocated () /usr/sbin/nologin () no)\t\
            (caller/caller account/caller)\n\
            (file /etc/caller.conf (lines (hello)) 0644 (owner root root) no)\t\
            (caller/caller system-file/system-file)\n\
            (owns accounts (/etc/group /etc/gshadow /etc/passwd /etc/shadow) \
            (map (kept (list))))\t(account/account)\nexpectations 0\n"
            .to_owned())
    );
}

/// Verifies: REQ-RESOURCE-36. Technique: fault-injection -- the same
/// caller on a machine whose registry holds the base modules without their
/// framings. Oracle: the review of M3.137, finding 4: a frame is a base
/// module's only by the framing the registry holds for it, so a
/// constructor frames nothing where its module is not registered as a base.
#[test]
fn a_constructor_frames_only_where_the_registry_holds_its_base_module_s_framing() {
    assert_eq!(
        composed(vec![atomos_modules::account::base()]),
        Err(
            "caller: declares in the frame of system-file by a framing the registry does not \
             hold; only a base module frames, by its own"
                .to_owned()
        )
    );
}

/// A module that declares one system file at its path.
struct Placing(&'static str);

impl Module for Placing {
    fn id(&self) -> ModuleId {
        CALLER
    }

    fn declare(&self, _: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        system_file(out, path(self.0), Content::Lines(Vec::new())).map(|_| ())
    }
}

/// Verifies: REQ-RESOURCE-55. Technique: partition. Oracle: specification.
///
/// The places systemd reads units, links and drop-ins from -- a unit's
/// file, its drop-in, its enabling link, a package's unit, a daemon's
/// drop-in, a udev link file's -- and places beside them (Q-099; the
/// primitivesplan study §2.10: a plain file in `*.service.d/` is refused,
/// the kind owns it; systemd.unit(5), systemd-system.conf(5),
/// systemd.link(5)).
#[test]
fn a_system_file_is_refused_where_systemd_reads_units_and_drop_ins() {
    let declared = |at: &'static str| {
        let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let registry = Registry::new(
            vec![Box::new(Placing(at)), Box::new(SystemFileModule)],
            |_| Derived::new([1; 32], false),
        )
        .and_then(|registry| registry.with_bases(vec![atomos_modules::systemfile::base()]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let instances = registry.instances(|id| id == CALLER);
        compose(&registry, &instances, &config, &Facts::default())
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error))
    };
    for at in [
        "/etc/systemd/system/x.service",
        "/etc/systemd/system/x.service.d/a.conf",
        "/etc/systemd/system/multi-user.target.wants/x.service",
        "/usr/lib/systemd/system/x.service",
        "/etc/systemd/logind.conf.d/a.conf",
        "/etc/systemd/network/99-default.link.d/a.conf",
    ] {
        let refused = declared(at);
        assert!(
            refused
                .as_ref()
                .is_err_and(|said| said.contains(at) && said.contains("declare a unit")),
            "{at}: {refused:?}"
        );
    }
    for at in [
        "/etc/systemd/logind.conf",
        "/etc/systemd/network/10-a.network",
    ] {
        assert_eq!(declared(at), Ok(()), "{at}");
    }
}

/// Verifies: REQ-RESOURCE-62. Technique: exhaustive -- every kind. Oracle:
/// specification (decision 0275, amended 2026-12-26: what a base module
/// decides stays in the base module; Q-099).
///
/// The registry every build asks gives each kind of the tree's plain
/// entries to the system files' base module, each of systemd's units to
/// the unit module's and the accounts' kinds to the account module's
/// (roadmap M3.207), whose constructors alone declare them, and no other
/// kind to a base module.
#[test]
fn the_registry_gives_the_unit_tree_and_account_kinds_to_their_base_modules_alone() {
    let registry =
        atomos_modules::registry().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for kind in atomos_composition::ResourceKind::EVERY {
        let owner = match kind {
            atomos_composition::ResourceKind::File
            | atomos_composition::ResourceKind::Directory
            | atomos_composition::ResourceKind::Link => Some(atomos_modules::systemfile::ID),
            atomos_composition::ResourceKind::Unit
            | atomos_composition::ResourceKind::DropIn
            | atomos_composition::ResourceKind::Enablement => Some(atomos_modules::systemd::ID),
            atomos_composition::ResourceKind::Account
            | atomos_composition::ResourceKind::Group
            | atomos_composition::ResourceKind::Owns => Some(atomos_modules::account::ID),
            _ => None,
        };
        assert_eq!(registry.owner(kind), owner, "{}", kind.word());
    }
}
