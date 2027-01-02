// SPDX-License-Identifier: Apache-2.0

//! What a build tells whoever is watching it: every stage before the first
//! begins, and each as it begins and ends -- in order, from the cache or run.

mod common;

use std::sync::Mutex;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::progress::{Ended, Progress};
use atomos_engine::store::Cache;
use atomos_engine::{plan, run};
use atomos_modulekit::build::Build;
use atomos_modulekit::module::{Legacy, Module};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;

use common::modules::Writes;

/// Everything said, in the order it was said, and the key each step of
/// the plan ended under.
#[derive(Default)]
struct Recorded(Mutex<Vec<String>>, Mutex<Vec<String>>);

impl Recorded {
    fn said(&self) -> Vec<String> {
        self.0.lock().expect("one test at a time").clone()
    }
    fn say(&self, what: String) {
        self.0.lock().expect("one test at a time").push(what);
    }
    fn keys(&self) -> Vec<String> {
        self.1.lock().expect("one test at a time").clone()
    }
}

impl Progress for Recorded {
    fn began(&self, position: usize) {
        self.say(format!("began {position}"));
    }
    fn ended(&self, position: usize, how: Ended) {
        let (how, key) = match how {
            Ended::Done => ("Done", None),
            Ended::Found => ("Found", None),
            Ended::FromTheCache { key } => ("FromTheCache", Some(key)),
            Ended::Ran { key } => ("Ran", Some(key)),
        };
        self.say(format!("ended {position} {how}"));
        self.1.lock().expect("one test at a time").extend(key);
    }
}

#[test]
fn every_step_is_said_to_begin_and_end_in_order_and_how() {
    let registry = Registry::new(
        vec![
            Box::new(Writes {
                id: "first",
                after: &[],
            }),
            Box::new(Writes {
                id: "second",
                after: &[],
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    let config = common::config("");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-progress-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let cache = Cache::at(directory).expect("a cache");

    // Each step ends under its key, the same whether it ran or came from
    // the cache: what the record joins its time with (REQ-BUILD-17).
    let mut ran_under: Option<Vec<String>> = None;
    for (round, how) in [(1, "Ran"), (2, "FromTheCache")] {
        let recorded = Recorded::default();
        run::watched(
            &plan,
            &registry,
            &mut Rootfs::new(),
            &Sources::new("/nonexistent"),
            (&atomos_modulekit::sandbox::Refusing, None),
            (
                &cache,
                &atomos_engine::accounting::Accounting::of_the_clock_alone(
                    "a test that reads no step's cost",
                ),
            ),
            &recorded,
        )
        .unwrap_or_else(|error| panic!("round {round}: {}", atomos_error::said(&error)));
        assert_eq!(
            recorded.said(),
            [
                "began 0".to_owned(),
                format!("ended 0 {how}"),
                "began 1".to_owned(),
                format!("ended 1 {how}"),
            ],
            "round {round}"
        );
        let keys = recorded.keys();
        assert!(
            keys.len() == 2 && keys[0] != keys[1] && keys.iter().all(|key| !key.is_empty()),
            "round {round}: {keys:?}"
        );
        assert_eq!(
            ran_under.get_or_insert(keys.clone()),
            &keys,
            "round {round}"
        );
    }
}

/// A module whose one step installs packages, and names no archive.
struct Installs;

impl Module for Installs {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("installs")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Installs {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("installs"),
                "install something",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .writes_anything()
            .bounded(atomos_modulekit::room::Room::mebibytes(64, 4096)),
        ])
    }

    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        Ok(())
    }
}

#[test]
fn a_build_without_a_sandbox_is_not_refused_before_the_archive_is_read() {
    // A build whose sandbox cannot be made may still take every step from
    // the cache (decision 0055): the archive is asked first, which says
    // what the cache holds. Here no module names an archive, so it stops
    // at the indexes -- the stage after the release -- before the sandbox
    // is asked.
    let registry = Registry::new(vec![Box::new(Installs)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], true)
    })
    .expect("registers");
    let config = common::config("");
    let recorded = Recorded::default();
    let refused = atomos_engine::build::assemble(
        (
            &config.clone().into(),
            &registry,
            &Sources::new("/nonexistent"),
        ),
        (&atomos_modulekit::sandbox::Refusing, common::signing()),
        &Cache::none(),
        &atomos_engine::material::Given::new(),
        &recorded,
        Checked::Not(Unchecked::TestAuthority),
    );
    let Err(refused) = refused else {
        panic!("no archive, no build");
    };
    let said = atomos_error::said(&refused);
    assert!(said.contains("no module names an archive"), "{said}");
    assert_eq!(recorded.said(), ["began 0", "ended 0 Done", "began 1"]);
}

/// A module whose step builds from source and signs what it installs, as
/// OpenZFS's does.
struct Signs;

impl Module for Signs {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("signs")
    }
    fn signs_kernel_modules(&self) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Signs {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("signs"),
                "build and sign",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .writes_anything()
            .bounded(atomos_modulekit::room::Room::mebibytes(64, 4096)),
        ])
    }

    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        Ok(())
    }
}

#[test]
fn a_build_that_signs_a_module_goes_on_as_any_other() {
    // Every build has its db key (Q-405), so a plan with a step that signs
    // a module begins as any other, and stops where any build does whose
    // modules name no archive: at the indexes.
    let registry = Registry::new(vec![Box::new(Signs)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], true)
    })
    .expect("registers");
    let config = common::config("");
    let recorded = Recorded::default();
    let refused = atomos_engine::build::assemble(
        (
            &config.clone().into(),
            &registry,
            &Sources::new("/nonexistent"),
        ),
        (&atomos_modulekit::sandbox::Refusing, common::signing()),
        &Cache::none(),
        &atomos_engine::material::Given::new(),
        &recorded,
        Checked::Not(Unchecked::TestAuthority),
    );
    assert!(refused.is_err(), "a build without an archive");
    assert_eq!(
        recorded.said(),
        ["began 0", "ended 0 Done", "began 1"],
        "the archive asked, as ever"
    );
}

/// Verifies: REQ-BUILD-711. Technique: scenario. Oracle: specification.
#[test]
fn every_stage_is_known_before_the_first_begins() {
    let registry = Registry::new(vec![Box::new(Installs)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], true)
    })
    .expect("registers");
    let config = common::config("target: vm\n");
    let prepared = common::prepared(
        &config,
        &registry,
        &Sources::new("/nonexistent"),
        atomos_engine::material::Material::default(),
    );
    let stages = prepared.stages(&config);
    assert_eq!(
        stages.names(),
        [
            "Verify signed Debian archive release",
            "Read package indexes",
            "Check build sandbox",
            "install something",
            "Extract kernel for boot image",
            "Audit root filesystem for shipping",
            "Record installed packages",
            "Remove package tooling",
            "Build the image's caches",
            "Compress root filesystem (squashfs, zstd)",
            "Assemble initramfs and unified kernel image",
            "Write unified kernel image",
        ],
        "the image's caches built last, once the package tooling is out, for a plan that \
         installs (CONTRIBUTING §15.18, roadmap M15.102); the UKI written, of a virtual machine \
         too, whose disk is the installer's (decision 0141); and no build fits a test image out \
         (Q-185)"
    );
    assert_eq!(prepared.plan().len(), 1);
    // What each is, for the timeline that times a build by phase (roadmap
    // M15.49): one kind a stage, the plan's step by the module that does it.
    let module = prepared.plan().steps[0].module;
    assert_eq!(
        stages
            .kinds()
            .iter()
            .map(|kind| (kind.phase(), kind.module()))
            .collect::<Vec<_>>(),
        [
            ("fetch", None),
            ("fetch", None),
            ("check", None),
            ("step", Some(module)),
            ("assemble", None),
            ("assemble", None),
            ("assemble", None),
            ("assemble", None),
            ("assemble", None),
            ("pack", None),
            ("boot", None),
            ("output", None),
        ]
    );
    // A run of the steps alone -- the recipes of `--recipes-only` -- goes
    // through the stages up to the plan's last step, and assembles nothing.
    let through = stages.through_the_steps();
    assert_eq!(
        through.names(),
        [
            "Verify signed Debian archive release",
            "Read package indexes",
            "Check build sandbox",
            "install something",
        ]
    );
    assert_eq!(through.kinds().len(), 4);
}

#[test]
fn nobody_watching_hears_it_all_and_does_nothing() {
    let silent = atomos_engine::progress::Silent;
    silent.began(0);
    silent.ended(0, Ended::Done);
}

#[test]
fn a_vault_that_opens_at_boot_is_put_in_at_a_stage_of_its_own() {
    // The image carries the vault, which opens at boot (Q-115), however it
    // opens -- the TPM's way too (decision 0258); the keyring that opens it
    // is one of the programs the build installs.
    let stage = "Install the vault".to_owned();
    for (unlock, target, carried) in [
        ("hypervisor", "vm", true),
        ("passphrase", "vm", true),
        ("tpm", "installation", true),
    ] {
        let config = common::on(
            "networks:\n  - name: wan\n    internet: exposed\n",
            &format!(
                "target: {target}\nnetworks:\n  - network: wan\n    pppoe:\n      \
                 username: u\n      password: vault:isp\nvault:\n  unlock: {unlock}\n"
            ),
        );
        let prepared = common::prepared(
            &config,
            &Registry::new(Vec::new(), |_| {
                atomos_modulekit::registry::Derived::new([1; 32], true)
            })
            .expect("no modules is a registry"),
            &Sources::new("/nonexistent"),
            atomos_engine::material::Material::default(),
        );
        let names = prepared.stages(&config).names().to_vec();
        assert_eq!(names.contains(&stage), carried, "{unlock}: {names:?}");
        if carried {
            // After the kernel is out and before the tree is audited: the
            // audit is of what ships, the vault included.
            let at = |name: &str| names.iter().position(|named| named == name);
            assert!(
                at("Extract kernel for boot image") < at(&stage),
                "{names:?}"
            );
            assert!(
                at(&stage) < at("Audit root filesystem for shipping"),
                "{names:?}"
            );
        }
    }
}

/// A module that runs the keyring and the journal's shipper, whatever the
/// configuration, and does nothing else.
struct Running;

impl Module for Running {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("running")
    }
    fn programs(&self) -> &'static [atomos_modulekit::module::Runs] {
        &[
            atomos_modulekit::module::Runs {
                program: &atomos_programs::KEYRING,
                mode: 0o755,
            },
            atomos_modulekit::module::Runs {
                program: &atomos_programs::NODE,
                mode: 0o755,
            },
        ]
    }

    fn runs(&self, _: &atomos_config::schema::Config, _: &atomos_programs::Program) -> bool {
        true
    }
}

#[test]
fn the_programs_the_modules_run_are_put_in_at_a_stage_that_names_them() {
    // Requirement: the stage that lays the programs of atomos's own names
    // each its modules run, after the kernel is out and before the vault
    // and the audit (roadmap M15.101). Technique: a module that runs two.
    // Oracle: the stage's name, and its place among the stages.
    // A vault that opens for a PPPoE password.
    let config = common::on(
        "networks:\n  - name: wan\n    internet: exposed\n",
        "target: vm\nnetworks:\n  - network: wan\n    pppoe:\n      username: u\n      \
         password: vault:isp\nvault:\n  unlock: passphrase\n",
    );
    let prepared = common::prepared(
        &config,
        &Registry::new(vec![Box::new(Running)], |_| {
            atomos_modulekit::registry::Derived::new([1; 32], true)
        })
        .expect("one module"),
        &Sources::new("/nonexistent"),
        atomos_engine::material::Material::default(),
    );
    let names = prepared.stages(&config).names().to_vec();
    let at = |name: &str| names.iter().position(|named| named == name);
    let stage = "Install atomos's programs: atomos-keyring, atomos-node";
    assert!(at(stage).is_some(), "{names:?}");
    assert!(at("Extract kernel for boot image") < at(stage), "{names:?}");
    assert!(at(stage) < at("Install the vault"), "{names:?}");
}
