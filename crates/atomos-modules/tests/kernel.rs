// SPDX-License-Identifier: Apache-2.0

//! What the machine boots, in the image it boots.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::sandbox::{Refusal, Sandbox};

use common::build;

/// A sandbox that behaves the way installing a kernel on Debian behaves: it
/// leaves a kernel, its modules, and — if nothing stopped it — an initramfs
/// its own hook built.
struct KernelPackaging {
    asked: Mutex<Vec<String>>,
    /// Whether the hook that builds an initramfs ran anyway.
    hook_runs: bool,
}

impl KernelPackaging {
    fn new(hook_runs: bool) -> Self {
        Self {
            asked: Mutex::new(Vec::new()),
            hook_runs,
        }
    }
}

impl Sandbox for KernelPackaging {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        // What dpkg was handed, by name, and what it ran with.
        asked.extend(common::sandboxes::handed(commands));
        asked.extend(
            environment
                .iter()
                .map(|(name, value)| format!("{name}={value}")),
        );

        let mut entries = image.entries().clone();
        if common::sandboxes::handed(commands)
            .iter()
            .any(|name| name == "linux-image-amd64")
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
        image
            .undergo(&[], entries.into_iter().collect())
            .expect("a tree the image can hold");
        Ok(())
    }
}

#[test]
fn every_image_gets_a_kernel_and_the_program_that_starts_it() {
    // No field, and no configuration that can ask for none: a machine that
    // cannot start is not a machine this project builds.
    let sandbox = KernelPackaging::new(false);
    build("", &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"linux-image-amd64".to_owned()), "{asked:?}");
    assert!(asked.contains(&"systemd-boot-efi".to_owned()), "{asked:?}");
}

#[test]
fn no_package_builds_an_initramfs_in_this_image() {
    // The one this system boots is built by atomos and lives inside the UKI.
    // The kernel's own hook reads INITRD and stops.
    let sandbox = KernelPackaging::new(false);
    build("", &sandbox);
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"INITRD=No".to_owned()), "{asked:?}");
}

#[test]
fn an_initramfs_that_appeared_anyway_does_not_ship() {
    // The hook that makes it is a script in somebody else's package. Thirty-six
    // megabytes nothing reads is not something to find out about later.
    let image = build("", &KernelPackaging::new(true));
    assert!(!image.exists("/boot/initrd.img-6.12.0-amd64"));
    assert!(
        image.exists("/boot/vmlinuz-6.12.0-amd64"),
        "and the kernel is still there"
    );
}

#[test]
fn the_step_is_there_whatever_the_configuration_says() {
    for source in ["", "packages:\n  - vim\n"] {
        let config = common::projects::alone(source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        let steps = plan::steps_of(&plan, "kernel");
        assert_eq!(steps.len(), 1, "{source}");
        assert_eq!(
            steps[0].step.summary,
            "Install Linux kernel, microcode and firmware"
        );
    }
}

/// What the kernel step handed dpkg, for a machine `source` of a project
/// whose blocks are `blocks`.
fn asked_of(blocks: &str, source: &str) -> Vec<String> {
    let sandbox = KernelPackaging::new(false);
    common::build_on(blocks, source, &sandbox);
    sandbox.asked.lock().expect("nothing else holds it").clone()
}

/// The microcode and the general firmware, which the project's consent takes
/// on real hardware (Q-521).
const PROPRIETARY: [&str; 4] = [
    "intel-microcode",
    "amd64-microcode",
    "firmware-linux-nonfree",
    "firmware-misc-nonfree",
];

#[test]
fn a_real_machine_of_a_project_that_consents_gets_both_vendors_microcode_and_the_firmware() {
    let asked = asked_of("proprietary: true\n", "");
    for package in PROPRIETARY {
        assert!(asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
}

#[test]
fn a_virtual_machine_gets_no_microcode_and_no_firmware_blobs() {
    // The kernel loads no microcode under a hypervisor, and virtual hardware
    // needs no firmware (Q-521): neither, whatever the project consents to.
    let asked = asked_of("proprietary: true\n", "target: vm\noutputs: [qcow2]\n");
    assert!(asked.contains(&"linux-image-amd64".to_owned()), "{asked:?}");
    for package in PROPRIETARY {
        assert!(!asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
}

#[test]
fn a_real_machine_of_a_project_that_takes_nothing_proprietary_gets_the_kernel_alone() {
    let asked = asked_of("proprietary: false\n", "");
    assert!(asked.contains(&"linux-image-amd64".to_owned()), "{asked:?}");
    assert!(asked.contains(&"systemd-boot-efi".to_owned()), "{asked:?}");
    for package in PROPRIETARY {
        assert!(!asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
    let config = common::on("proprietary: false\n", "");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let steps = plan::steps_of(&plan, "kernel");
    assert_eq!(steps[0].step.summary, "Install Linux kernel");
    assert_eq!(
        steps[0].step.inputs.get("proprietary").map(String::as_str),
        Some("left out")
    );
}
