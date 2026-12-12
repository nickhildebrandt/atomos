// SPDX-License-Identifier: Apache-2.0

//! What a build tells whoever is watching it: every stage before the first
//! begins, and each as it begins and ends -- in order, from the cache or run.

mod common;

use std::sync::Mutex;

use atomos_engine::progress::{Ended, Progress};
use atomos_engine::store::Cache;
use atomos_engine::{plan, run};
use atomos_modulekit::build::Build;
use atomos_modulekit::module::Module;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;

use common::modules::Writes;

/// Everything said, in the order it was said.
#[derive(Default)]
struct Recorded(Mutex<Vec<String>>);

impl Recorded {
    fn said(&self) -> Vec<String> {
        self.0.lock().expect("one test at a time").clone()
    }
    fn say(&self, what: String) {
        self.0.lock().expect("one test at a time").push(what);
    }
}

impl Progress for Recorded {
    fn began(&self, position: usize) {
        self.say(format!("began {position}"));
    }
    fn ended(&self, position: usize, how: Ended) {
        self.say(format!("ended {position} {how:?}"));
    }
}

#[test]
fn every_step_is_said_to_begin_and_end_in_order_and_how() {
    let mut registry = Registry::new();
    for id in ["first", "second"] {
        registry
            .add(Box::new(Writes {
                id,
                after: &[],
                installs: false,
            }))
            .expect("registers");
    }
    let config = atomos_config::read("gw.yaml", "name: gw\n").expect("it parses");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-progress-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let cache = Cache::at(directory)
        .expect("a cache")
        .on("sha256:the-stand-in-base");

    for (round, how) in [(1, "Ran"), (2, "FromTheCache")] {
        let recorded = Recorded::default();
        run::watched(
            &plan,
            &registry,
            &mut Rootfs::new(),
            &Sources::new("/nonexistent"),
            (&atomos_modulekit::sandbox::Refusing, None),
            &cache,
            &recorded,
        )
        .unwrap_or_else(|error| panic!("round {round}: {error}"));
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
    }
}

/// A module whose one step installs packages, which a build with no sandbox
/// refuses before it fetches anything.
struct Installs;

impl Module for Installs {
    fn id(&self) -> &'static str {
        "installs"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        true
    }
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            Step::new(
                "installs",
                "install something",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .writes_anything(),
        ])
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        Ok(())
    }
}

#[test]
fn a_build_that_cannot_install_stops_at_its_first_stage() {
    // A build that cannot install stops before it fetches anything: the
    // stage that asks whether the sandbox can be made began, and did not end.
    let mut registry = Registry::new();
    registry.add(Box::new(Installs)).expect("registers");
    let config = atomos_config::read("gw.yaml", "name: gw\n").expect("it parses");
    let recorded = Recorded::default();
    let refused = atomos_engine::build::assemble(
        &config,
        &registry,
        &Sources::new("/nonexistent"),
        &atomos_modulekit::sandbox::Refusing,
        &Cache::none(),
        &atomos_engine::material::Given::new(),
        &recorded,
    );
    assert!(refused.is_err(), "no sandbox, no build");
    assert_eq!(recorded.said(), ["began 0"]);
}

/// A module whose step builds from source and signs what it installs, as
/// OpenZFS's does.
struct Signs;

impl Module for Signs {
    fn id(&self) -> &'static str {
        "signs"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        true
    }
    fn signs_kernel_modules(&self) -> bool {
        true
    }
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            Step::new(
                "signs",
                "build and sign",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .writes_anything(),
        ])
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        Ok(())
    }
}

#[test]
fn a_build_that_signs_a_module_without_a_db_key_goes_on_as_any_other() {
    // Q-164: without a db key the UKI is not signed, and a module is not
    // either -- the machine boots without Secure Boot, where Debian's kernel
    // loads it. So such a plan is not refused for the key: it begins, and
    // stops where any build does without a sandbox.
    let mut registry = Registry::new();
    registry.add(Box::new(Signs)).expect("registers");
    let config = atomos_config::read("gw.yaml", "name: gw\n").expect("it parses");
    let recorded = Recorded::default();
    let refused = atomos_engine::build::assemble_signed(
        (&config, &registry, &Sources::new("/nonexistent")),
        (&atomos_modulekit::sandbox::Refusing, None),
        &Cache::none(),
        &atomos_engine::material::Given::new(),
        &recorded,
    );
    let Err(error) = refused else {
        panic!("a build without a sandbox");
    };
    assert!(!error.to_string().contains("secure-boot-db.key"), "{error}");
    assert_eq!(recorded.said(), ["began 0"], "the sandbox asked, as ever");
}

#[test]
fn every_stage_is_known_before_the_first_begins() {
    let mut registry = Registry::new();
    registry.add(Box::new(Installs)).expect("registers");
    let config = atomos_config::read("gw.yaml", "name: gw\noutputs: [uki, raw, live_installer]\n")
        .expect("it parses");
    let prepared = atomos_engine::build::prepare(
        &config,
        &registry,
        &Sources::new("/nonexistent"),
        atomos_engine::material::Material::default(),
    )
    .expect("a plan");
    let stages = prepared.stages(&config);
    assert_eq!(
        stages.names(),
        [
            "Check build sandbox",
            "Fetch base image debian:trixie-slim",
            "Verify signed Debian archive release",
            "Read package indexes",
            "Fetch rescue shell (busybox-static)",
            "install something",
            "Extract kernel for boot image",
            "Audit root filesystem for shipping",
            "Record installed packages",
            "Compress root filesystem (squashfs, zstd)",
            "Assemble initramfs and unified kernel image",
            "Write unified kernel image",
            "Write raw disk image",
        ],
        "the installer medium is not built yet, and not a stage; and no build fits a test \
         image out (Q-185)"
    );
    assert_eq!(prepared.plan().len(), 1);
}

#[test]
fn nobody_watching_hears_it_all_and_does_nothing() {
    let silent = atomos_engine::progress::Silent;
    silent.began(0);
    silent.ended(0, Ended::Ran);
}

#[test]
fn a_vault_that_opens_at_boot_is_put_in_at_a_stage_of_its_own() {
    // The image carries the vault and the keyring when the machine opens it at
    // boot (Q-115); a TPM opens what the installer seals, and is not built.
    let stage = "Install the vault and the keyring that opens it".to_owned();
    for (unlock, target, carried) in [
        ("hypervisor", "vm", true),
        ("passphrase", "vm", true),
        ("tpm", "installation", false),
    ] {
        let config = atomos_config::read(
            "gw.yaml",
            &format!(
                "name: gw\ntarget: {target}\nnetworks:\n  - name: wan\n    role: consumer\n    \
                 address: pppoe\n    pppoe:\n      username: u\n      password: vault:isp\n\
                 vault:\n  unlock: {unlock}\n"
            ),
        )
        .expect("it parses");
        let prepared = atomos_engine::build::prepare(
            &config,
            &Registry::new(),
            &Sources::new("/nonexistent"),
            atomos_engine::material::Material::default(),
        )
        .expect("a plan");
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

#[test]
fn the_program_that_keeps_the_domain_is_put_in_with_the_vault_and_said_to_be() {
    let config = atomos_config::read(
        "gw.yaml",
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: wan\n    \
         role: consumer\n    address: dhcp\n    internet: exposed\nvault:\n  unlock: passphrase\n\
         dyndns:\n  rfc2136: ns1.example.net\n  \
         key_name: office-update.example.net\n  key: vault:tsig\n",
    )
    .expect("it parses");
    let prepared = atomos_engine::build::prepare(
        &config,
        &Registry::new(),
        &Sources::new("/nonexistent"),
        atomos_engine::material::Material::default(),
    )
    .expect("a plan");
    let names = prepared.stages(&config).names().to_vec();
    assert!(
        names
            .contains(&"Install the vault, the keyring that opens it and atomos-dyndns".to_owned()),
        "{names:?}"
    );
}
