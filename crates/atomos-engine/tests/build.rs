// SPDX-License-Identifier: Apache-2.0

//! A configuration, all the way to an image.
//!
//! The four pieces are tested where they live. What only this can answer is
//! whether they fit: a tree begun from nothing (Q-375), written into by a
//! step, and packed by the real packer, with the result being a filesystem
//! rather than a plausible pile of bytes.
//!
//! The module here is the test's own, not the standard library's — the engine
//! does not know a concrete module and this test does not teach it one (§5).
//! What is being tested is the order the four pieces go in.
//!
//! Nothing here installs a package, so nothing reaches a network: a whole
//! build from the test archive is `tests/offline.rs`.

use std::io::Cursor;

use atomos_config::schema::Config;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::store::Cache;
use atomos_engine::{build, material};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error as ModuleError, Legacy, Module};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::sandbox::Refusing;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;

/// The magic at the front of every squashfs image: `hsqs`, little-endian.
const MAGIC: [u8; 4] = [0x68, 0x73, 0x71, 0x73];

/// A module that writes one file.
#[derive(Debug)]
struct Sentinel;

impl Module for Sentinel {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("sentinel")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Sentinel {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, ModuleError> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("sentinel"),
                format!("mark the image {}", config.name.value),
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(atomos_modulekit::effects::Place::path(
                "/etc/atomos-built-by",
            ))
            .with("name", config.name.value.to_string()),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), ModuleError> {
        let name = step.inputs.get("name").map_or("", String::as_str);
        build
            .image
            .write("/etc/atomos-built-by", name.as_bytes(), 0o644)
            .map_err(|source| {
                ModuleError::tree(
                    atomos_modulekit::module::ModuleId::new("sentinel"),
                    "writing the mark",
                    source,
                )
            })
    }
}

/// A module that notes a directory made below a link that names nothing,
/// as laying the root's packages notes one.
#[derive(Debug)]
struct Laying;

impl Module for Laying {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("laying")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Laying {
    fn steps(&self, _config: &Config, _generated: &Generated) -> Result<Vec<Step>, ModuleError> {
        Ok(vec![
            Step::new(
                self.id(),
                "lay a member below a link",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(atomos_modulekit::effects::Place::path("/usr/bin")),
        ])
    }

    fn run(&self, _step: &Step, build: &mut Build<'_>) -> Result<(), ModuleError> {
        build
            .image
            .put(
                "/usr/bin",
                atomos_modulekit::rootfs::Entry::directory(0o755),
            )
            .map_err(|source| ModuleError::tree(self.id(), "making the directory", source))?;
        build
            .image
            .note_implied(atomos_modulekit::packages::Implied {
                package: "dash".to_owned(),
                member: "bin/sh".to_owned(),
                link: "bin".to_owned(),
                target: "usr/bin".to_owned(),
                directory: "usr/bin".to_owned(),
            });
        Ok(())
    }
}

/// Verifies: REQ-ENGINE-7. Technique: end-to-end through the build's
/// findings. Oracle: specification.
#[test]
fn a_directory_made_for_a_link_that_names_nothing_is_said_by_the_build() {
    // The repair is not kept in silence (M3.253): what a step noted beside
    // the tree is said with the build's findings, naming the package, its
    // member, the link and the directory -- as an operational finding, which
    // nothing acknowledges.
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let registry = Registry::new(vec![Box::new(Laying)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("one module");
    let built = build::assemble(
        (&config.clone().into(), &registry, &Sources::new(".")),
        (
            &Refusing,
            &atomos_engine::secure_boot::Signer::of_a_test_run().expect("a key of the run's own"),
        ),
        &Cache::none(),
        &material::Given::new(),
        &atomos_engine::progress::Silent,
        Checked::Not(Unchecked::TestAuthority),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    let said: Vec<&str> = built
        .warnings
        .iter()
        .filter(|warning| warning.id() == "directory-made-for-a-link")
        .map(|warning| warning.text.as_str())
        .collect();
    assert_eq!(
        said,
        ["/usr/bin made for dash's /bin/sh: the link /bin names usr/bin, which was not there"]
    );
    assert_eq!(built.report.implied.len(), 1, "kept with the report");
}

#[test]
fn a_configuration_becomes_a_filesystem_of_what_its_steps_wrote() {
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let registry = Registry::new(vec![Box::new(Sentinel)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("one module");

    let built = build::assemble(
        (&config.clone().into(), &registry, &Sources::new(".")),
        (
            &Refusing,
            &atomos_engine::secure_boot::Signer::of_a_test_run().expect("a key of the run's own"),
        ),
        &Cache::none(),
        // Nothing handed in: this configuration asks for no generated material,
        // so there is nothing for an earlier build to have left behind.
        &material::Given::new(),
        &atomos_engine::progress::Silent,
        Checked::Not(Unchecked::TestAuthority),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    // From nothing (Q-375): no base image, and no step here lays a root --
    // the package module does that -- so the tree is what the step wrote.
    assert_eq!(built.report.ran, ["mark the image gw"]);
    assert_eq!(
        built.rootfs.read("/etc/atomos-built-by"),
        Some(&b"gw"[..]),
        "the one file the step wrote"
    );
    assert!(
        built.rootfs.len() < 10,
        "nothing but it and its directories: {} paths",
        built.rootfs.len()
    );

    // And it packs into something a kernel would recognise. The delivery step
    // that wraps this in a bootable file needs a kernel in the image, which
    // needs the module standard library -- and the engine does not know one
    // (§5). So this stops where the engine's own knowledge stops.
    let mut image = Cursor::new(Vec::new());
    let tree = atomos_engine::bootstrap::tree(&built.rootfs, atomos_config::debian::RELEASED.at)
        .expect("a packable tree");
    atomos_image::squashfs::write(&tree, &mut image, &atomos_image::squashfs::Zstd::default())
        .expect("a written image");
    assert_eq!(
        image.into_inner()[..4],
        MAGIC,
        "what came out is a squashfs image"
    );
}

/// A sandbox that runs nothing and says one leftover beside it, as the
/// engine's says what a killed build left that it could not take away.
struct LeavingOne;

impl atomos_modulekit::sandbox::Sandbox for LeavingOne {
    fn run(
        &self,
        _: &mut atomos_modulekit::rootfs::Rootfs,
        _: &atomos_modulekit::sandbox::Grant,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        Ok(())
    }

    fn left_behind(&self) -> Vec<atomos_config::warnings::Warning> {
        vec![atomos_config::warnings::Warning::new(
            &atomos_config::warnings::SANDBOX_LEFTOVER,
            "/var/tmp/atomos-sandbox/killed-1 is left where it is",
        )]
    }
}

/// What the sandbox left beside it is said with the build's warnings, and
/// the build goes on (requirement M24.6 and the coordinator's ruling of
/// 2026-12-23 on the review's finding 1: a leftover under `no_new_privs`
/// never refuses a build, and never goes unsaid; technique: example;
/// oracle: the warning the sandbox gave, among the build's).
#[test]
fn what_the_sandbox_left_beside_it_is_said_with_the_build_s_warnings() {
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let registry = Registry::new(vec![Box::new(Sentinel)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("one module");
    let built = build::assemble(
        (&config.clone().into(), &registry, &Sources::new(".")),
        (
            &LeavingOne,
            &atomos_engine::secure_boot::Signer::of_a_test_run().expect("a key of the run's own"),
        ),
        &Cache::none(),
        &material::Given::new(),
        &atomos_engine::progress::Silent,
        Checked::Not(Unchecked::TestAuthority),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(built.report.ran, ["mark the image gw"], "the build went on");
    let left: Vec<&str> = built
        .warnings
        .iter()
        .filter(|warning| warning.id() == "sandbox-leftover")
        .map(|warning| warning.text.as_str())
        .collect();
    assert_eq!(
        left,
        ["/var/tmp/atomos-sandbox/killed-1 is left where it is"]
    );
}

#[test]
fn two_builds_of_one_configuration_pack_to_the_same_bytes() {
    // §13's headline promise, tested on the whole pipeline rather than on its
    // pieces: the packer, the initramfs compressor and the expectation set each
    // have a determinism test of their own, and none of them would notice a
    // module that wrote the time into a file or a step that iterated a map.
    //
    // Packages are the named exception and this configuration installs none, so
    // there is nothing here that comes from outside and changes on somebody
    // else's schedule.
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let packed = || {
        let registry = Registry::new(vec![Box::new(Sentinel)], |_| {
            atomos_modulekit::registry::Derived::new([1; 32], false)
        })
        .expect("one module");
        let built = build::assemble(
            (&config.clone().into(), &registry, &Sources::new(".")),
            (
                &Refusing,
                &atomos_engine::secure_boot::Signer::of_a_test_run()
                    .expect("a key of the run's own"),
            ),
            &Cache::none(),
            &material::Given::new(),
            &atomos_engine::progress::Silent,
            Checked::Not(Unchecked::TestAuthority),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

        let tree =
            atomos_engine::bootstrap::tree(&built.rootfs, atomos_config::debian::RELEASED.at)
                .expect("a packable tree");
        let mut image = Cursor::new(Vec::new());
        atomos_image::squashfs::write(&tree, &mut image, &atomos_image::squashfs::Zstd::default())
            .expect("a written image");
        image.into_inner()
    };

    let first = packed();
    let second = packed();
    assert_eq!(
        first.len(),
        second.len(),
        "two builds of one configuration produced images of different sizes"
    );
    assert!(
        first == second,
        "two builds of one configuration differ, first at byte {}",
        first
            .iter()
            .zip(&second)
            .position(|(a, b)| a != b)
            .unwrap_or(0)
    );
}
