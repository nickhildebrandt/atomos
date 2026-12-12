// SPDX-License-Identifier: Apache-2.0

//! The hardware a machine has, and what an image gets for saying so.
//!
//! Four things are worth asserting, and two of them are omissions. The
//! categories add packages; a wireless card is told the country the
//! configuration implies; no graphics category brings a display server; and a
//! configuration that names **no** category gets none of it — which is the whole
//! of §12c and the reason a server image is a server image. Nothing is written
//! about which kernel modules to load: the kernel's own device matching does
//! that, and module loading is open (§12).

mod common;

use atomos_config::read;
use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::rootfs::Rootfs;

use common::sandboxes::Recording;

/// Where a list of modules to load early used to be written. Nothing writes it
/// any more: it existed only for the module lock, and the lock is gone (§12).
const MODULES_LOAD: &str = "/etc/modules-load.d/atomos-drivers.conf";

/// The packages that are the X server, or are nothing without one.
const THE_X_SERVER: &[&str] = &[
    "xserver-xorg-core",
    "xserver-xorg-video-amdgpu",
    "xserver-xorg-video-radeon",
    "xserver-xorg-video-nouveau",
    "xserver-xorg-video-intel",
];

/// `source` built with a sandbox that keeps what it was asked: the tree, and
/// every word of every command apt was given.
fn build_asking(source: &str) -> (Rootfs, Vec<String>) {
    let sandbox = Recording::default();
    let image = common::build(source, &sandbox);
    (image, sandbox.words())
}

#[test]
fn a_configuration_that_names_no_hardware_gets_none_of_this() {
    // §12c from the other end: the minimal standard is what an image is when
    // nobody asked for anything. A server that carries a Mesa stack because
    // somewhere a default said graphics is the failure this block exists to
    // avoid.
    let (image, asked) = build_asking("name: gw\n");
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
    let (_, asked) = build_asking("name: gw\ndrivers: [amd_graphics]\n");

    for name in [
        // The vendor's half.
        "firmware-amd-graphics",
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
    assert!(
        !asked.iter().any(|word| word == "firmware-nvidia-graphics"),
        "firmware-nvidia-graphics came along"
    );
}

#[test]
fn no_graphics_category_brings_a_display_server() {
    // §12c: the display server is not ours to decide. A desktop that runs only
    // Wayland must not arrive with an X server it never asked for, so no
    // category names one or a driver that is nothing without one. The oracle
    // below checks the same thing against Debian's own dependency graph.
    let (image, asked) =
        build_asking("name: gw\ndrivers: [amd_graphics, intel_graphics, nvidia_graphics]\n");
    for name in THE_X_SERVER {
        assert!(
            !asked.iter().any(|word| word == name),
            "{name} binds the machine to the X server"
        );
    }
    // And the video path is whole without it: OpenGL, Vulkan, both video
    // acceleration interfaces, each vendor's firmware.
    for name in [
        "libgl1-mesa-dri",
        "mesa-vulkan-drivers",
        "mesa-va-drivers",
        "mesa-vdpau-drivers",
        "firmware-amd-graphics",
        "firmware-intel-graphics",
        "firmware-nvidia-graphics",
        "intel-media-va-driver",
        "i965-va-driver",
    ] {
        assert!(asked.iter().any(|word| word == name), "{name} is missing");
    }
    // Nothing is written to load early: that existed for the module lock only.
    assert!(!image.exists(MODULES_LOAD));
}

#[test]
fn audio_names_what_recommends_would_have_brought() {
    // The trap: recommends are never installed (§15.5), and ALSA's routing
    // configuration is a recommends of the sound library. Without it a modern
    // laptop has a sound card and no way to reach its speakers.
    let (_, asked) = build_asking("name: gw\ndrivers: [audio]\n");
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
    let (_, asked) = build_asking("name: gw\ndrivers: [wifi]\n");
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
fn the_same_categories_in_a_different_order_are_the_same_step() {
    // §13: the step's key is its inputs, so two files that ask for the same
    // hardware differently must not be two builds.
    let key = |source: &str| {
        let config = read("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "drivers")
            .first()
            .expect("the step")
            .key
    };
    assert_eq!(
        key("name: gw\ndrivers: [audio, amd_graphics]\n"),
        key("name: gw\ndrivers: [amd_graphics, audio]\n")
    );
    assert_ne!(
        key("name: gw\ndrivers: [audio]\n"),
        key("name: gw\ndrivers: [audio, wifi]\n")
    );
}

#[test]
fn a_step_that_names_something_that_is_not_a_category_is_refused() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::drivers::Drivers.run(
        &Step::new(
            "drivers",
            "install and configure the drivers for gpu",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("categories", "gpu"),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a category the configuration cannot say should be refused");
    };
    assert!(error.to_string().contains("gpu"), "{error}");
}

#[test]
fn a_step_with_nothing_in_it_says_so() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::drivers::Drivers.run(
        &Step::new(
            "drivers",
            "install and configure the drivers for nothing",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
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
    use atomos_modulekit::build::Build;

    let mut image = common::image();
    atomos_modules::drivers::support(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
        &[],
        "DE",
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
/// The index is fetched for this test alone, of the release every image is
/// built from (§12c), and checked against Debian's archive keyring, which
/// the engine keeps in its `data/` (§5d rule 7): never the build machine's own, which is whatever release it
/// runs and whatever it last fetched -- the test laptop had fetched nothing,
/// and every name read as missing.
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn every_package_a_category_names_is_a_package_debian_has() {
    use atomos_config::schema::drivers::Driver;

    let suite = atomos_config::debian::RELEASE;
    let index = Index::fetched(suite);

    let every = [
        Driver::AmdGraphics,
        Driver::IntelGraphics,
        Driver::NvidiaGraphics,
        Driver::Audio,
        Driver::Wifi,
    ];
    let names = atomos_modules::drivers::packages(&every);
    assert!(names.len() > 20, "the categories name more than {names:?}");

    let mut missing = Vec::new();
    for name in &names {
        let found = index.ask(&["show", name]);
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

    // And none of them pulls in the X server, which is §12c's rule asked of
    // Debian's own dependency graph rather than of our list: a Mesa package
    // that started depending on it would be found here rather than shipped.
    let mut binding = Vec::new();
    for name in &names {
        let graph = index.ask(&[
            "depends",
            "--recurse",
            "--no-recommends",
            "--no-suggests",
            "--no-conflicts",
            "--no-breaks",
            "--no-replaces",
            "--no-enhances",
            name,
        ]);
        let graph = String::from_utf8_lossy(&graph.stdout);
        if graph
            .lines()
            .any(|line| line.trim().trim_start_matches("Depends: ") == "xserver-xorg-core")
        {
            binding.push(name.clone());
        }
    }
    assert!(
        binding.is_empty(),
        "on {suite}, these bind the machine to the X server: {binding:?}"
    );
}

/// Debian's package index of one release, fetched by apt into a directory of
/// the test's own and asked there: apt's answer, with none of the build
/// machine's state in it.
struct Index {
    root: tempfile::TempDir,
}

impl Index {
    /// The index of `suite` -- every component the driver categories draw
    /// on -- fetched from Debian's archive and verified against its keyring.
    fn fetched(suite: &str) -> Self {
        let root = tempfile::Builder::new()
            .prefix("atomos-drivers-index-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let keyring = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../atomos-engine/data/debian-archive-keyring.pgp");
        for directory in ["state/lists/partial", "cache/archives/partial", "parts"] {
            std::fs::create_dir_all(root.path().join(directory)).expect("apt's directories");
        }
        std::fs::write(
            root.path().join("sources.list"),
            format!(
                "deb [signed-by={}] http://deb.debian.org/debian {suite} main contrib non-free \
                 non-free-firmware\n",
                keyring.display()
            ),
        )
        .expect("the source");
        let index = Self { root };
        let fetched = index.run("apt-get", &["update"]);
        assert!(
            fetched.status.success(),
            "apt could not fetch {suite}'s index: {}",
            String::from_utf8_lossy(&fetched.stderr)
        );
        index
    }

    /// `apt-cache`, asked of this index alone.
    fn ask(&self, arguments: &[&str]) -> std::process::Output {
        self.run("apt-cache", arguments)
    }

    fn run(&self, program: &str, arguments: &[&str]) -> std::process::Output {
        let at = |directory: &str| self.root.path().join(directory).display().to_string();
        let user = std::env::var("USER").unwrap_or_else(|_| "root".to_owned());
        let options = [
            format!("Dir::State={}", at("state")),
            format!("Dir::Cache={}", at("cache")),
            format!("Dir::Etc::SourceList={}", at("sources.list")),
            format!("Dir::Etc::SourceParts={}", at("parts")),
            format!("Dir::Etc::Preferences={}", at("preferences")),
            format!("Dir::Etc::PreferencesParts={}", at("parts")),
            "Debug::NoLocking=1".to_owned(),
            format!("APT::Sandbox::User={user}"),
            "Acquire::Languages=none".to_owned(),
        ];
        let mut command = std::process::Command::new(program);
        for option in &options {
            command.args(["-o", option]);
        }
        command
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{program} runs: {error}"))
    }
}

#[test]
fn a_tree_that_will_not_take_the_country_says_which_file() {
    // The packages in, and the country refused where a link would put it
    // somewhere else: said, naming the file, rather than a radio left in the
    // world domain and its supplicant unconfined.
    use atomos_modulekit::build::Build;

    let mut image = Rootfs::new();
    image
        .write("/usr/lib/os-release", b"VERSION_CODENAME=trixie\n", 0o644)
        .expect("it says which release it is");
    image
        .link("/etc/modprobe.d", "../usr/lib/modprobe.d")
        .expect("a link");

    let Err(error) = atomos_modules::drivers::support(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
        &[atomos_config::schema::drivers::Driver::Wifi],
        "DE",
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(
        error.to_string().contains("90-atomos-wireless.conf"),
        "{error}"
    );
    assert!(
        image
            .read("/etc/systemd/system/wpa_supplicant.service.d/90-atomos-hardening.conf")
            .is_none(),
        "nothing after what failed"
    );
}

#[test]
fn a_tree_that_will_not_take_the_packages_says_so() {
    // `/etc` as a link is the way a base image makes a write land somewhere
    // else, which is what the package module refuses -- and the drivers module
    // says so rather than carrying on.
    use atomos_modulekit::build::Build;

    let mut image = Rootfs::new();
    image
        .write("/usr/lib/os-release", b"VERSION_CODENAME=trixie\n", 0o644)
        .expect("it says which release it is");
    image.link("/etc", "usr/etc").expect("a link");

    let Err(error) = atomos_modules::drivers::support(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
        &[atomos_config::schema::drivers::Driver::AmdGraphics],
        "DE",
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(error.to_string().contains("sources"), "{error}");
    assert!(!image.exists(MODULES_LOAD));
}

// --- the wireless country ----------------------------------------------------

/// Where the wireless country is written.
const REGULATORY: &str = "/etc/modprobe.d/90-atomos-wireless.conf";

#[test]
fn a_wireless_card_is_told_the_country_the_configuration_implies() {
    // Derived from the timezone (Q-067): the machine is in Germany, and the
    // card is told so when the regulatory core loads.
    let (image, _) =
        build_asking("name: gw\nsystem:\n  timezone: Europe/Berlin\ndrivers: [wifi]\n");
    let written =
        String::from_utf8(image.read(REGULATORY).expect("the file").to_vec()).expect("text");
    assert!(
        written.contains("options cfg80211 ieee80211_regdom=DE\n"),
        "{written}"
    );
}

#[test]
fn nothing_is_written_about_a_country_for_a_machine_without_a_wireless_card() {
    let (image, _) =
        build_asking("name: gw\nsystem:\n  timezone: Europe/Berlin\ndrivers: [audio]\n");
    assert!(!image.exists(REGULATORY));
}

#[test]
fn the_country_reaches_the_key_only_where_it_decides_something() {
    // §13: a machine whose timezone moved has a different wireless file, so
    // its step must be a different step -- and a machine with no wireless card
    // must not be rebuilt for a country it never uses.
    let key = |source: &str| {
        let config = read("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "drivers")
            .first()
            .expect("the step")
            .key
    };
    let wifi = |zone: &str| format!("name: gw\nsystem:\n  timezone: {zone}\ndrivers: [wifi]\n");
    let audio = |zone: &str| format!("name: gw\nsystem:\n  timezone: {zone}\ndrivers: [audio]\n");

    assert_ne!(key(&wifi("America/Sao_Paulo")), key(&wifi("Europe/Berlin")));
    assert_eq!(
        key(&audio("America/Sao_Paulo")),
        key(&audio("Europe/Berlin"))
    );
}

#[test]
fn a_step_that_lost_its_country_falls_back_to_the_world_domain() {
    // The planner always gives a wireless step its country. A step without one
    // is refused nothing: the world domain is legal everywhere, which is the
    // one safe answer to "nobody said".
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    atomos_modules::drivers::Drivers
        .run(
            &Step::new(
                "drivers",
                "install and configure the drivers for wifi",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .with("categories", "wifi"),
            &mut Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &Recording::default(),
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .expect("it installs");
    let written =
        String::from_utf8(image.read(REGULATORY).expect("the file").to_vec()).expect("text");
    assert!(written.contains("ieee80211_regdom=00"), "{written}");
}
