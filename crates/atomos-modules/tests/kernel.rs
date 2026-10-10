// SPDX-License-Identifier: Apache-2.0

//! What the machine boots, in the image it boots.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Entry;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that behaves the way installing a kernel on Debian behaves: it
/// leaves a kernel, its modules, and — if nothing stopped it — an initramfs
/// its own hook built.
struct Packaging {
    asked: Mutex<Vec<String>>,
    /// Whether the hook that builds an initramfs ran anyway.
    hook_runs: bool,
}

impl Packaging {
    fn new(hook_runs: bool) -> Self {
        Self {
            asked: Mutex::new(Vec::new()),
            hook_runs,
        }
    }
}

impl Sandbox for Packaging {
    fn run(
        &self,
        image: &Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        for command in commands {
            asked.extend(command.iter().cloned());
        }
        asked.extend(
            environment
                .iter()
                .map(|(name, value)| format!("{name}={value}")),
        );

        let mut entries = image.entries().clone();
        if commands
            .iter()
            .flatten()
            .any(|word| word == "linux-image-amd64")
        {
            entries.insert("boot".to_owned(), Entry::directory(0o755));
            entries.insert(
                "boot/vmlinuz-6.12.0-amd64".to_owned(),
                Entry::file("a kernel", 0o644),
            );
            if self.hook_runs {
                entries.insert(
                    "boot/initrd.img-6.12.0-amd64".to_owned(),
                    Entry::file("thirty-six megabytes", 0o644),
                );
            }
        }
        Ok(Rootfs::seeded(entries).expect("a tree the image can hold"))
    }
}

fn build(sandbox: &Packaging) -> Rootfs {
    build_from("schema: 2\nname: gw\n", sandbox)
}

fn build_from(source: &str, sandbox: &Packaging) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

#[test]
fn every_image_gets_a_kernel_and_the_program_that_starts_it() {
    // No field, and no configuration that can ask for none: a machine that
    // cannot start is not a machine this project builds.
    let sandbox = Packaging::new(false);
    build(&sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"linux-image-amd64".to_owned()), "{asked:?}");
    assert!(asked.contains(&"systemd-boot-efi".to_owned()), "{asked:?}");
}

#[test]
fn no_package_builds_an_initramfs_in_this_image() {
    // The one this system boots is built by atomos and lives inside the UKI.
    // The kernel's own hook reads INITRD and stops.
    let sandbox = Packaging::new(false);
    build(&sandbox);
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"INITRD=No".to_owned()), "{asked:?}");
}

#[test]
fn an_initramfs_that_appeared_anyway_does_not_ship() {
    // The hook that makes it is a script in somebody else's package. Thirty-six
    // megabytes nothing reads is not something to find out about later.
    let image = build(&Packaging::new(true));
    assert!(!image.exists("/boot/initrd.img-6.12.0-amd64"));
    assert!(
        image.exists("/boot/vmlinuz-6.12.0-amd64"),
        "and the kernel is still there"
    );
}

#[test]
fn the_step_is_there_whatever_the_configuration_says() {
    for source in [
        "schema: 2\nname: gw\n",
        "schema: 2\nname: gw\npackages:\n  - vim\n",
    ] {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        let steps = plan::steps_of(&plan, "kernel");
        assert_eq!(steps.len(), 1, "{source}");
        assert_eq!(steps[0].step.summary, "Install Linux kernel and microcode");
    }
}

#[test]
fn every_image_gets_both_vendors_microcode_and_a_real_machine_the_firmware() {
    // §12c, Q-068: microcode is basic protection on every image; the general
    // firmware is for real hardware.
    let sandbox = Packaging::new(false);
    build(&sandbox);
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    for package in [
        "intel-microcode",
        "amd64-microcode",
        "firmware-linux-nonfree",
        "firmware-misc-nonfree",
    ] {
        assert!(asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
}

#[test]
fn a_virtual_machine_gets_the_microcode_and_no_firmware_blobs() {
    // Virtual hardware needs no firmware (Q-068); the microcode still ships,
    // because the image does not know what its host's processor will be.
    let sandbox = Packaging::new(false);
    build_from("schema: 2\nname: runner\ntarget: vm\n", &sandbox);
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"intel-microcode".to_owned()), "{asked:?}");
    for package in ["firmware-linux-nonfree", "firmware-misc-nonfree"] {
        assert!(!asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
}
