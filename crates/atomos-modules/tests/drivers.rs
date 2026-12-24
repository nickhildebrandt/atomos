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
    build_asking_on("", source)
}

/// `source`, `gw`'s file in the project whose blocks are `blocks`, built as
/// [`build_asking`] builds one.
fn build_asking_on(blocks: &str, source: &str) -> (Rootfs, Vec<String>) {
    let sandbox = Recording::default();
    let image = common::build_on(blocks, source, &sandbox);
    (image, sandbox.installed())
}

/// The project blocks of one site, in `zone`: where a machine of it is.
fn sited_in(zone: &str) -> String {
    format!("sites:\n  - name: here\n    timezone: {zone}\n")
}

/// Every part of what is proprietary taken.
const TAKEN: atomos_config::proprietary::Parts = atomos_config::proprietary::Parts {
    microcode_and_firmware: true,
    firmware: true,
    codecs: true,
};

#[test]
fn a_configuration_that_names_no_hardware_gets_none_of_this() {
    // §12c from the other end: the minimal standard is what an image is when
    // nobody asked for anything. A server that carries a Mesa stack because
    // somewhere a default said graphics is the failure this block exists to
    // avoid.
    let (image, asked) = build_asking("");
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
    let (_, asked) = build_asking("hardware: [amd_graphics]\n");

    for name in [
        // The vendor's half.
        "firmware-amd-graphics",
        // And the half all three share, which is the part a person asking for
        // "AMD graphics" is not going to think of.
        "mesa-vulkan-drivers",
        "mesa-va-drivers",
        "libgl1-mesa-dri",
        "libegl-mesa0",
        "libvulkan1",
        // And what says at a console whether it works.
        "vulkan-tools",
        "vainfo",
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
        build_asking("hardware: [amd_graphics, intel_graphics, nvidia_graphics]\n");
    for name in THE_X_SERVER {
        assert!(
            !asked.iter().any(|word| word == name),
            "{name} binds the machine to the X server"
        );
    }
    // And the video path is whole without it: OpenGL through EGL, Vulkan,
    // video decoding through VA-API, each vendor's firmware.
    for name in [
        "libgl1-mesa-dri",
        "libegl-mesa0",
        "mesa-vulkan-drivers",
        "mesa-va-drivers",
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
fn a_graphics_category_names_its_vendor_s_part_and_the_wayland_stack_and_nothing_else() {
    // The whole list, each category alone: what the card needs drawn
    // through EGL and Vulkan, decoded through VA-API, and the two programs
    // that say at a console whether it works -- and so nothing an X client
    // alone uses (Q-301): no GLX, no VDPAU, no `glxinfo`.
    use atomos_config::schema::hardware::Hardware;
    use atomos_modules::drivers::packages;

    let shared = [
        "libegl-mesa0",
        "libgbm1",
        "libgl1-mesa-dri",
        "libvulkan1",
        "mesa-va-drivers",
        "mesa-vulkan-drivers",
        "vainfo",
        "vulkan-tools",
    ];
    let with = |own: &[&str]| -> Vec<String> {
        let mut names: Vec<String> = shared
            .iter()
            .chain(own)
            .map(|name| (*name).to_owned())
            .collect();
        names.sort_unstable();
        names
    };
    assert_eq!(
        packages(&[Hardware::AmdGraphics], TAKEN),
        with(&["firmware-amd-graphics"])
    );
    assert_eq!(
        packages(&[Hardware::NvidiaGraphics], TAKEN),
        with(&["firmware-nvidia-graphics"])
    );
    assert_eq!(
        packages(&[Hardware::IntelGraphics], TAKEN),
        with(&[
            "firmware-intel-graphics",
            "i965-va-driver",
            "intel-media-va-driver",
        ])
    );
}

#[test]
fn audio_names_what_recommends_would_have_brought() {
    // The trap: recommends are never installed (§15.5), and ALSA's routing
    // configuration is a recommends of the sound library. Without it a modern
    // laptop has a sound card and no way to reach its speakers.
    let (_, asked) = build_asking("hardware: [audio]\n");
    for name in ["alsa-ucm-conf", "alsa-topology-conf", "firmware-sof-signed"] {
        assert!(asked.iter().any(|word| word == name), "{name} is missing");
    }
}

#[test]
fn wifi_names_the_two_pieces_the_backend_only_recommends() {
    // Same trap, and this one is what makes a wireless network work at all:
    // network-manager *recommends* wpasupplicant and wireless-regdb, so both
    // are absent on a machine that installs only what it depends on.
    let (_, asked) = build_asking_on(&sited_in("Europe/Vienna"), "hardware: [wifi]\n");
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
fn a_project_that_takes_nothing_proprietary_gets_each_category_s_free_parts_alone() {
    // Q-521: no firmware -- Debian's non-free-firmware -- and no video
    // decoding, whose drivers Debian builds with H.264 and HEVC in them;
    // what is free of each category is installed as before.
    let blocks = format!("proprietary: false\n{}", sited_in("Europe/Vienna"));
    let (_, asked) = build_asking_on(
        &blocks,
        "hardware: [amd_graphics, intel_graphics, nvidia_graphics, audio, wifi]\n",
    );
    for name in [
        "libgl1-mesa-dri",
        "mesa-vulkan-drivers",
        "vulkan-tools",
        "alsa-ucm-conf",
        "wpasupplicant",
        "wireless-regdb",
    ] {
        assert!(asked.iter().any(|word| word == name), "{name} is missing");
    }
    for name in [
        "firmware-amd-graphics",
        "firmware-intel-graphics",
        "firmware-nvidia-graphics",
        "firmware-sof-signed",
        "firmware-intel-sound",
        "firmware-iwlwifi",
        "firmware-realtek",
        "mesa-va-drivers",
        "intel-media-va-driver",
        "i965-va-driver",
        "vainfo",
    ] {
        assert!(
            !asked.iter().any(|word| word == name),
            "{name} went in, and the project takes nothing proprietary"
        );
    }
    // The consent is an input of the step: the one is never served the
    // other's.
    let key = |blocks: &str| {
        let config = common::on(blocks, "hardware: [audio]\n");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "drivers")
            .first()
            .expect("the step")
            .key
    };
    assert_ne!(key("proprietary: true\n"), key("proprietary: false\n"));
}

#[test]
fn the_same_categories_in_a_different_order_are_the_same_step() {
    // §13: the step's key is its inputs, so two files that ask for the same
    // hardware differently must not be two builds.
    // At a site of one country: a radio among them is told its rules.
    let key = |source: &str| {
        let config = common::on(&sited_in("Europe/Vienna"), source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "drivers")
            .first()
            .expect("the step")
            .key
    };
    assert_eq!(
        key("hardware: [audio, amd_graphics]\n"),
        key("hardware: [amd_graphics, audio]\n")
    );
    assert_ne!(key("hardware: [audio]\n"), key("hardware: [audio, wifi]\n"));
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
    assert!(
        error.to_string().contains("gpu"),
        "{}",
        atomos_error::said(&error)
    );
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
    assert!(
        error.to_string().contains("categories"),
        "{}",
        atomos_error::said(&error)
    );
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
        TAKEN,
        "DE",
    )
    .expect("nothing to do");
    assert!(!image.exists(MODULES_LOAD));
}

// --- the oracle --------------------------------------------------------

/// Every package name a category can ask for is a package Debian has.
///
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
        &[atomos_config::schema::hardware::Hardware::Wifi],
        TAKEN,
        "DE",
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(
        error.to_string().contains("90-atomos-wireless.conf"),
        "{}",
        atomos_error::said(&error)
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
    // `/etc` as a link is the way a tree makes a write land somewhere else,
    // which is what the package module refuses -- and the drivers module says
    // so rather than carrying on.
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
        &[atomos_config::schema::hardware::Hardware::AmdGraphics],
        TAKEN,
        "DE",
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(
        error.to_string().contains("/etc/dpkg/dpkg.cfg.d/99-atomos"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!image.exists(MODULES_LOAD));
}

// --- the wireless country ----------------------------------------------------

/// Where the wireless country is written.
const REGULATORY: &str = "/etc/modprobe.d/90-atomos-wireless.conf";

#[test]
fn a_wireless_card_is_told_the_country_the_configuration_implies() {
    // Derived from the timezone (Q-067), which one country keeps: the
    // machine is in Austria, and the card is told so when the regulatory
    // core loads.
    let (image, _) = build_asking_on(&sited_in("Europe/Vienna"), "hardware: [wifi]\n");
    let written =
        String::from_utf8(image.read(REGULATORY).expect("the file").to_vec()).expect("text");
    assert!(
        written.contains("options cfg80211 ieee80211_regdom=AT\n"),
        "{written}"
    );
}

#[test]
fn nothing_is_written_about_a_country_for_a_machine_without_a_wireless_card() {
    let (image, _) = build_asking_on(&sited_in("Europe/Berlin"), "hardware: [audio]\n");
    assert!(!image.exists(REGULATORY));
}

#[test]
fn the_country_reaches_the_key_only_where_it_decides_something() {
    // §13: a machine whose timezone moved has a different wireless file, so
    // its step must be a different step -- and a machine with no wireless card
    // must not be rebuilt for a country it never uses.
    let key = |(blocks, source): common::Case<'_>| {
        let config = common::on(blocks, source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "drivers")
            .first()
            .expect("the step")
            .key
    };
    let (brazil, austria) = (sited_in("America/Sao_Paulo"), sited_in("Europe/Vienna"));
    let wifi = "hardware: [wifi]\n";
    let audio = "hardware: [audio]\n";

    assert_ne!(key((&brazil, wifi)), key((&austria, wifi)));
    assert_eq!(key((&brazil, audio)), key((&austria, audio)));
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

#[test]
fn the_supplicant_runs_as_a_user_of_its_own_with_two_capabilities() {
    // Decision 0243, point 9: not root. Its own account, no way in; its
    // unit told the user and the two capabilities its hardening bounds it
    // to; and the bus told that the user may hold its name.
    use atomos_modules::drivers::{SUPPLICANT_ACCOUNT, SUPPLICANT_POLICY};

    const SUPPLICANT_USER: &str =
        "/etc/systemd/system/wpa_supplicant.service.d/91-atomos-user.conf";

    let (image, _) = build_asking_on(&sited_in("Europe/Vienna"), "hardware: [wifi]\n");
    let text = |path: &str| {
        String::from_utf8(
            image
                .read(path)
                .unwrap_or_else(|| panic!("no {path}"))
                .to_vec(),
        )
        .expect("text")
    };
    let account = text("/etc/passwd")
        .lines()
        .find(|line| line.starts_with(&format!("{SUPPLICANT_ACCOUNT}:")))
        .map(str::to_owned)
        .expect("the supplicant's account");
    assert!(
        account.ends_with(":/nonexistent:/usr/sbin/nologin"),
        "{account}"
    );
    let unit = text(SUPPLICANT_USER);
    assert!(unit.contains("\nUser=atomos-wpa-supplicant\n"), "{unit}");
    assert!(
        unit.contains("\nAmbientCapabilities=\nAmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n"),
        "{unit}"
    );
    // The capabilities handed over are within what the hardening keeps.
    let hardening = text("/etc/systemd/system/wpa_supplicant.service.d/90-atomos-hardening.conf");
    assert!(
        hardening.contains("\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n"),
        "{hardening}"
    );
    let policy = text(SUPPLICANT_POLICY);
    assert!(policy.starts_with("<?xml version=\"1.0\"?>\n"), "{policy}");
    assert!(
        policy.contains(
            "<policy user=\"atomos-wpa-supplicant\">\n    <allow own=\"fi.w1.wpa_supplicant1\"/>\n  </policy>"
        ),
        "{policy}"
    );
    assert!(!policy.contains("send_"), "it asks nothing else: {policy}");
    // A machine without a wireless card has none of it.
    let (image, _) = build_asking_on(&sited_in("Europe/Berlin"), "hardware: [audio]\n");
    assert!(!image.exists(SUPPLICANT_USER) && !image.exists(SUPPLICANT_POLICY));
}
