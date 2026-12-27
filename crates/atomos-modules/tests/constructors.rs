// SPDX-License-Identifier: Apache-2.0

//! The base modules' typed constructors (decision 0275; roadmap M3.137;
//! §5a: the standard lives in the base module): a module declares a system
//! file or a system account through its base module, which decides what no
//! caller has an argument for, and holds a handle that proves the
//! declaration.

use atomos_composition::resource::{Content, Value};
use atomos_composition::{Line, Name, NormalPath};
use atomos_modulekit::declare::{Base, Declarations, Facts, Input, compose};
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::registry::{Derived, Registry};
use atomos_modules::account::{AccountModule, AccountRef, system_account};
use atomos_modules::systemfile::{FileRef, SystemFileModule, system_file};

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
        let account: AccountRef = system_account(out, name("caller"))?;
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
    let instances = registry.instances(|id| id == CALLER);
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
        Ok("atomos-catalogue\ndeclarations 2\n\
            (account caller system allocated () /usr/sbin/nologin ())\t\
            (caller/caller account/caller)\n\
            (file /etc/caller.conf (lines (hello)) 0644 (owner root root) no)\t\
            (caller/caller system-file/system-file)\nexpectations 0\n"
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
