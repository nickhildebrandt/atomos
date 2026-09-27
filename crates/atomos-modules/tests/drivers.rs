// SPDX-License-Identifier: Apache-2.0

//! The hardware a machine has, and what an image gets for saying so.
//!
//! Three things are worth asserting and one of them is an omission. The
//! categories add packages, the graphics categories write their kernel modules
//! down where the boot will read them before anything locks the kernel, and a
//! configuration that names **no** category gets none of it — which is the whole
//! of §12c and the reason a server image is a server image.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that answers with the tree it was given and remembers what it was
/// asked to install.
#[derive(Default)]
struct Recording {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Recording {
    fn run(
        &self,
        image: &Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        for command in commands {
            asked.extend(command.iter().cloned());
        }
        Ok(Rootfs::seeded(image.entries().clone()))
    }
}

/// The file the modules are written into.
const MODULES_LOAD: &str = "/etc/modules-load.d/atomos-drivers.conf";

fn build(source: &str) -> (Rootfs, Vec<String>) {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let sandbox = Recording::default();
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));

    let asked = sandbox.asked.into_inner().expect("nothing else holds it");
    (image, asked)
}

fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(image.read(path).expect("a file").to_vec()).expect("a text file")
}

#[test]
fn a_configuration_that_names_no_hardware_gets_none_of_this() {
    // §12c from the other end: the minimal standard is what an image is when
    // nobody asked for anything. A server that carries a Mesa stack because
    // somewhere a default said graphics is the failure this block exists to
    // avoid.
    let (image, asked) = build("schema: 2\nname: gw\n");
    assert!(!image.exists(MODULES_LOAD));
    for name in [
        "mesa-vulkan-drivers",
        "pipewire",
        "firmware-iwlwifi",
        "xserver-xorg-core",
    ] {
        assert!(
            !asked.iter().any(|word| word == name),
            "{name} was installed without anybody asking"
        );
    }
}

#[test]
fn a_graphics_category_brings_the_stack_the_vendor_needs_and_the_one_they_share() {
    let (_, asked) = build("schema: 2\nname: gw\ndrivers: [amd_graphics]\n");

    for name in [
        // The vendor's half.
        "firmware-amd-graphics",
        "xserver-xorg-video-amdgpu",
        // And the half all three share, which is the part a person asking for
        // "AMD graphics" is not going to think of.
        "mesa-vulkan-drivers",
        "mesa-va-drivers",
        "mesa-vdpau-drivers",
        "libgl1-mesa-dri",
        "libvulkan1",
    ] {
        assert!(asked.iter().any(|word| word == name), "{name} is missing");
    }

    // Not the other vendors': a machine with an AMD card has no use for
    // nouveau's firmware, and §12c says only what was asked for is added.
    for name in ["firmware-nvidia-graphics", "xserver-xorg-video-nouveau"] {
        assert!(!asked.iter().any(|word| word == name), "{name} came along");
    }
}

#[test]
fn the_modules_a_graphics_card_needs_are_written_where_the_boot_reads_them() {
    // The reason this file exists rather than trusting udev: §12 sets
    // kernel.modules_disabled=1, systemd-sysctl.service runs
    // After=systemd-modules-load.service, and nothing orders udev against
    // either -- so a module named here is loaded before the lock by
    // construction, and one udev would have found may lose the race.
    let (image, _) = build("schema: 2\nname: gw\ndrivers: [nvidia_graphics, audio]\n");
    let written = text(&image, MODULES_LOAD);

    assert!(written.contains("nouveau"), "{written}");
    // Audio is not in it, and that is deliberate (Q-064): the sound and
    // wireless module names are neither few nor certain, and a name the kernel
    // does not have makes systemd-modules-load.service fail on every boot.
    assert!(!written.contains("snd"), "{written}");
}

#[test]
fn intel_gets_the_modesetting_driver_and_not_the_one_debian_advises_against() {
    // Debian's own documentation: for anything made since 2007 the driver to
    // use is the modesetting one inside xserver-xorg-core, and the separate
    // package is the older path. So the core is asked for by name here, where
    // the other two vendors get it as a dependency.
    let (image, asked) = build("schema: 2\nname: gw\ndrivers: [intel_graphics]\n");

    assert!(asked.iter().any(|word| word == "xserver-xorg-core"));
    assert!(
        !asked.iter().any(|word| word == "xserver-xorg-video-intel"),
        "the driver Debian advises against"
    );
    for name in ["intel-media-va-driver", "i965-va-driver"] {
        assert!(asked.iter().any(|word| word == name), "{name} is missing");
    }

    let written = text(&image, MODULES_LOAD);
    assert!(written.contains("i915"), "{written}");
    assert!(
        written.contains("xe"),
        "and the newer driver, on a release whose kernel has it:\n{written}"
    );
}

#[test]
fn audio_names_what_recommends_would_have_brought() {
    // The trap: recommends are never installed (§15.5), and ALSA's routing
    // configuration is a recommends of the sound library. Without it a modern
    // laptop has a sound card and no way to reach its speakers.
    let (_, asked) = build("schema: 2\nname: gw\ndrivers: [audio]\n");
    for name in [
        "pipewire",
        "wireplumber",
        "alsa-ucm-conf",
        "alsa-topology-conf",
        "firmware-sof-signed",
    ] {
        assert!(asked.iter().any(|word| word == name), "{name} is missing");
    }
}

#[test]
fn wifi_names_the_two_pieces_the_backend_only_recommends() {
    // Same trap, and this one is what makes a wireless network work at all:
    // network-manager *recommends* wpasupplicant and wireless-regdb, so both
    // are absent on a machine that installs only what it depends on.
    let (_, asked) = build("schema: 2\nname: gw\ndrivers: [wifi]\n");
    for name in [
        "wpasupplicant",
        "wireless-regdb",
        "firmware-iwlwifi",
        "firmware-realtek",
    ] {
        assert!(asked.iter().any(|word| word == name), "{name} is missing");
    }
}

#[test]
fn a_release_without_the_firmware_split_is_asked_for_what_it_has() {
    // Debian split firmware-nonfree into per-device packages in trixie. On
    // bookworm those names do not exist, and a build that asks for one fails
    // halfway through -- so the name comes from the release in the image.
    use atomos_modulekit::rootfs::Entry;

    let mut image = base::image();
    image
        .put(
            "/usr/lib/os-release",
            Entry::file("ID=debian\nVERSION_CODENAME=bookworm\n", 0o644),
        )
        .expect("an older image");

    let sandbox = Recording::default();
    atomos_modules::drivers::support(
        &mut atomos_modulekit::Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::Written::default(),
        },
        &[
            atomos_config::schema::Driver::NvidiaGraphics,
            atomos_config::schema::Driver::Wifi,
        ],
    )
    .expect("it installs");

    let asked = sandbox.asked.into_inner().expect("nothing else holds it");
    assert!(
        asked.iter().any(|word| word == "firmware-misc-nonfree"),
        "the package those files were in before the split"
    );
    for name in ["firmware-nvidia-graphics", "firmware-mediatek"] {
        assert!(
            !asked.iter().any(|word| word == name),
            "{name} does not exist on bookworm"
        );
    }
    // The ones that were always their own package are still asked for by name.
    assert!(asked.iter().any(|word| word == "firmware-iwlwifi"));

    // And the newer Intel driver is not written down for a kernel that has no
    // such module.
    let written = text(&image, MODULES_LOAD);
    assert!(!written.contains("xe"), "{written}");
}

#[test]
fn the_same_categories_in_a_different_order_are_the_same_step() {
    // §13: the step's key is its inputs, so two files that ask for the same
    // hardware differently must not be two builds.
    let key = |source: &str| {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "drivers")
            .first()
            .expect("the step")
            .key
    };
    assert_eq!(
        key("schema: 2\nname: gw\ndrivers: [audio, amd_graphics]\n"),
        key("schema: 2\nname: gw\ndrivers: [amd_graphics, audio]\n")
    );
    assert_ne!(
        key("schema: 2\nname: gw\ndrivers: [audio]\n"),
        key("schema: 2\nname: gw\ndrivers: [audio, wifi]\n")
    );
}

#[test]
fn a_step_that_names_something_that_is_not_a_category_is_refused() {
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let Err(error) = atomos_modules::drivers::Drivers.run(
        &Step::new("drivers", "install and configure the drivers for gpu")
            .with("categories", "gpu"),
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::Written::default(),
        },
    ) else {
        panic!("a category the configuration cannot say should be refused");
    };
    assert!(error.to_string().contains("gpu"), "{error}");
}

#[test]
fn a_step_with_nothing_in_it_says_so() {
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let Err(error) = atomos_modules::drivers::Drivers.run(
        &Step::new("drivers", "install and configure the drivers for nothing"),
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::Written::default(),
        },
    ) else {
        panic!("a step with no categories should be refused");
    };
    assert!(error.to_string().contains("categories"), "{error}");
}

#[test]
fn asking_for_nothing_directly_is_not_an_error() {
    // The interface other modules call, given an empty list: nothing to do is
    // not a failure, and a caller that has to check first is a caller that
    // forgets to.
    use atomos_modulekit::Build;

    let mut image = base::image();
    atomos_modules::drivers::support(
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::Written::default(),
        },
        &[],
    )
    .expect("nothing to do");
    assert!(!image.exists(MODULES_LOAD));
}

// --- the oracle --------------------------------------------------------

/// Every package name a category can ask for is a package Debian has.
///
/// The one thing this file cannot answer on its own: a name in a list is a name
/// somebody typed, and a typo in one is a build that fails after it has already
/// downloaded a base image and installed half of a system. So the names are
/// asked of a real package index — §7's rule, and the same reason `nft --check`
/// is asked about a ruleset.
///
/// The index is the build machine's own, so the names checked are the ones this
/// module would produce **for the release that machine is**. A machine on
/// bookworm therefore checks the pre-split firmware names and a machine on
/// trixie the split ones, which is exactly the distinction the module makes.
#[test]
#[ignore = "an oracle: needs apt-cache and a package index, and the mechanism stage runs it"]
fn every_package_a_category_names_is_a_package_debian_has() {
    use atomos_config::schema::Driver;

    let os_release = std::fs::read_to_string("/usr/lib/os-release")
        .or_else(|_| std::fs::read_to_string("/etc/os-release"))
        .expect("the build machine says what it is");
    let suite = os_release
        .lines()
        .find_map(|line| line.strip_prefix("VERSION_CODENAME="))
        .expect("and which release")
        .trim()
        .trim_matches('"');

    let every = [
        Driver::AmdGraphics,
        Driver::IntelGraphics,
        Driver::NvidiaGraphics,
        Driver::Audio,
        Driver::Wifi,
    ];
    let names = atomos_modules::drivers::packages(&every, suite);
    assert!(names.len() > 20, "the categories name more than {names:?}");

    let mut missing = Vec::new();
    for name in &names {
        let found = std::process::Command::new("apt-cache")
            .args(["show", name])
            .output()
            .expect("apt-cache runs");
        // A record with a version in it, rather than only a successful exit:
        // `apt-cache show` is content to print a virtual package's record, and
        // a virtual package is not something apt can install.
        let record = String::from_utf8_lossy(&found.stdout);
        if !found.status.success() || !record.contains("\nVersion: ") {
            missing.push(name.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "on {suite}, these are not packages: {missing:?}"
    );
}

#[test]
fn a_tree_that_will_not_take_the_packages_says_so_rather_than_writing_the_modules() {
    // The order matters: the modules file is written after the install, so a
    // refused install must not leave a machine that names drivers it does not
    // have. `/etc` as a link is the way a base image makes a write land
    // somewhere else, which is what the package module refuses.
    use atomos_modulekit::Build;

    let mut image = Rootfs::new();
    image
        .write("/usr/lib/os-release", b"VERSION_CODENAME=trixie\n", 0o644)
        .expect("it says which release it is");
    image.link("/etc", "usr/etc").expect("a link");

    let Err(error) = atomos_modules::drivers::support(
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::Written::default(),
        },
        &[atomos_config::schema::Driver::AmdGraphics],
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(error.to_string().contains("sources"), "{error}");
    assert!(!image.exists(MODULES_LOAD));
}
