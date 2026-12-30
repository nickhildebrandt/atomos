// SPDX-License-Identifier: Apache-2.0

//! The hardware a machine has, and what an image gets for saying so.
//!
//! Four things are worth asserting, and two of them are omissions. The
//! categories add packages; a wireless card is told the country the
//! configuration implies; no graphics category brings a display server; and a
//! configuration that names **no** category gets none of it — which is the whole
//! of §12c and the reason an image that asks for nothing gets nothing. Nothing
//! is written about which kernel modules to load: the kernel's own device
//! matching does that, and module loading is open (§12).

mod common;

use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::rootfs::{Content, Rootfs};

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

/// Germany, as a site that writes it is told it.
fn germany() -> atomos_config::country::Country {
    atomos_config::country::Country {
        code: "DE".to_owned(),
        because: "its site's `country`".to_owned(),
        line: None,
    }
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
    // nobody asked for anything. An image that carries a Mesa stack because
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

/// Verifies: REQ-IMAGE-341. Technique: decision-table. Oracle:
/// specification -- the rule's lines written out from the requirement's
/// two rows, a card's control device and an AMD ACP digital microphone's,
/// each with the program udev runs for it; how udev reads them is the
/// QEMU media test's (`the_card_is_initialised_by_the_drivers_rule`).
#[test]
fn a_sound_card_is_set_to_its_initial_state_by_alsactl_as_it_appears() {
    use atomos_modules::drivers::ALSA_INIT;

    let (image, _) = build_asking("hardware: [audio]\n");
    let rule = text_of(&image, ALSA_INIT);
    let mut lines = rule.lines();
    assert_eq!(
        lines.next(),
        Some(
            "# Written by atomos: each sound card set to its initial state as it appears, by \
             alsactl init, in place of alsa-utils' rule (M4.165)."
        ),
        "{rule}"
    );
    assert!(
        lines.next().is_some_and(|line| line.starts_with('#')),
        "{rule}"
    );
    let init = "/usr/sbin/alsactl -E HOME=/run/alsa -E XDG_RUNTIME_DIR=/run/alsa/runtime init";
    let every_card = "GOTO=\"atomos_alsa_init_every_card\"";
    assert_eq!(
        lines.collect::<Vec<_>>(),
        [
            "ACTION!=\"add\", GOTO=\"atomos_alsa_init_end\"".to_owned(),
            "SUBSYSTEM!=\"sound\", GOTO=\"atomos_alsa_init_end\"".to_owned(),
            "KERNEL!=\"controlC*\", GOTO=\"atomos_alsa_init_end\"".to_owned(),
            format!("TEST==\"device/device/acp3x-dmic-capture\", {every_card}"),
            format!("TEST==\"device/device/acp6x-dmic-capture\", {every_card}"),
            format!("TEST==\"device/device/acp63-dmic-capture\", {every_card}"),
            format!("TEST==\"device/device/acp-dmic-codec\", {every_card}"),
            format!("RUN+=\"{init} $attr{{device/number}}\""),
            "GOTO=\"atomos_alsa_init_end\"".to_owned(),
            "LABEL=\"atomos_alsa_init_every_card\"".to_owned(),
            format!("RUN+=\"{init}\""),
            "LABEL=\"atomos_alsa_init_end\"".to_owned(),
        ],
        "{rule}"
    );
    // A machine without a sound card has no rule for one.
    let (none, _) = build_asking("hardware: [bluetooth]\n");
    assert!(!none.exists(ALSA_INIT));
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
        plan::steps_of(&plan, atomos_modules::drivers::ID)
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
        plan::steps_of(&plan, atomos_modules::drivers::ID)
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
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::drivers::Drivers.run(
        &Step::new(
            atomos_modules::drivers::ID,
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
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::drivers::Drivers.run(
        &Step::new(
            atomos_modules::drivers::ID,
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
        None,
    )
    .expect("nothing to do");
    assert!(!image.exists(MODULES_LOAD));
}

// --- the oracle --------------------------------------------------------

/// Every package name a category can ask for is a package Debian has.
///
#[test]
fn a_tree_that_will_not_take_the_country_says_which_file() {
    // The packages in, and the country refused where a directory stands in
    // its file's place: said, naming the file, rather than a radio left in
    // the world domain and its supplicant unconfined.
    use atomos_modulekit::build::Build;

    let mut image = Rootfs::new();
    image
        .write("/usr/lib/os-release", b"VERSION_CODENAME=trixie\n", 0o644)
        .expect("it says which release it is");
    image
        .directory(
            "/etc/modprobe.d/90-atomos-wireless.conf",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory where the file goes");

    let Err(error) = atomos_modules::drivers::support(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
        &[atomos_config::schema::hardware::Hardware::Wifi],
        TAKEN,
        Some(&germany()),
    ) else {
        panic!("no file is written over a directory");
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_tree_that_will_not_take_the_packages_says_so() {
    // `/etc` as a link is the way a tree makes a write land somewhere else,
    // which is what the package module refuses -- and the drivers module says
    // so rather than carrying on.
    use atomos_modulekit::build::Build;

    let mut image = Rootfs::new();
    image
        .write("/usr/lib/os-release", b"VERSION_CODENAME=trixie\n", 0o644)
        .expect("it says which release it is");
    image
        .undergo(
            &[],
            vec![(
                "etc".to_owned(),
                atomos_modulekit::rootfs::Entry::symlink("usr/etc"),
            )],
        )
        .expect("laid as a package lays it");

    let Err(error) = atomos_modules::drivers::support(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
        &[atomos_config::schema::hardware::Hardware::AmdGraphics],
        TAKEN,
        None,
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

/// What the wireless file's header says the country was derived from:
/// the words between what it is and the questions it answers.
fn reason_written(file: &str) -> Option<&str> {
    file.lines()
        .next()?
        .strip_prefix("# Written by atomos: the country a wireless card may transmit in -- ")?
        .strip_suffix(" (Q-067, Q-518).")
}

/// The wireless file a drivers step carrying `country`'s inputs writes, as
/// the planner would make the step.
fn run_with(country: &atomos_config::country::Country) -> String {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    if let Err(error) = atomos_modules::drivers::Drivers.run(
        &Step::new(
            atomos_modules::drivers::ID,
            "install and configure the drivers for wifi",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("categories", "wifi")
        .with("country", country.code.as_str())
        .with("country_because", country.because.as_str()),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
    ) {
        panic!("it installs: {}", atomos_error::said(&error));
    }
    String::from_utf8(image.read(REGULATORY).expect("the file").to_vec()).expect("text")
}

#[test]
fn the_file_says_why_in_the_words_that_derived_the_country() {
    // The image's file and the build log say one reason, `country::of`'s,
    // so that the two cannot part: a site that writes its country, and a
    // zone one country keeps, through the plan the build runs.
    let vienna = sited_in("Europe/Vienna");
    for (blocks, code) in [
        (
            "sites:\n  - name: here\n    timezone: Europe/Berlin\n    country: DE\n",
            "DE",
        ),
        (vienna.as_str(), "AT"),
    ] {
        let derived = atomos_config::country::of(&common::on(blocks, "hardware: [wifi]\n"));
        assert_eq!(derived.code, code);
        let (image, _) = build_asking_on(blocks, "hardware: [wifi]\n");
        let written =
            String::from_utf8(image.read(REGULATORY).expect("the file").to_vec()).expect("text");
        assert_eq!(
            reason_written(&written),
            Some(derived.because.as_str()),
            "{written}"
        );
        assert!(
            written.ends_with(&format!("options cfg80211 ieee80211_regdom={code}\n")),
            "{written}"
        );
    }

    // A zone several countries keep: a radio there is refused before any
    // plan (atomos-config's `tests/country.rs`), so the world domain's
    // reason is carried by a step as the planner makes one, and written as
    // carried.
    let several = atomos_config::country::of(&common::on(
        &sited_in("Europe/Berlin"),
        "hardware: [audio]\n",
    ));
    assert_eq!(several.code, atomos_config::country::WORLD);
    let written = run_with(&several);
    assert_eq!(
        reason_written(&written),
        Some(several.because.as_str()),
        "{written}"
    );
    assert!(written.ends_with("ieee80211_regdom=00\n"), "{written}");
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
        plan::steps_of(&plan, atomos_modules::drivers::ID)
            .first()
            .expect("the step")
            .key
    };
    let (brazil, austria) = (sited_in("America/Sao_Paulo"), sited_in("Europe/Vienna"));
    let wifi = "hardware: [wifi]\n";
    let audio = "hardware: [audio]\n";

    assert_ne!(key((&brazil, wifi)), key((&austria, wifi)));
    assert_eq!(key((&brazil, audio)), key((&austria, audio)));

    // The reason is in the file, so in the key: Austria written is another
    // file than Austria by its zone. A line moved in the project file is
    // the same file, and the same step.
    let written = "sites:\n  - name: here\n    timezone: Europe/Vienna\n    country: AT\n";
    let moved = "sites:\n  - name: here\n    country: AT\n    timezone: Europe/Vienna\n";
    assert_ne!(key((&austria, wifi)), key((written, wifi)));
    assert_eq!(key((written, wifi)), key((moved, wifi)));
}

#[test]
fn a_step_that_lost_its_country_is_refused() {
    // The planner gives a wireless step its country and the reason for it,
    // always. A step without either was not made by it, and is refused
    // before anything is installed, as a step without its categories is,
    // rather than a reason invented for a radio.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let wireless = || {
        Step::new(
            atomos_modules::drivers::ID,
            "install and configure the drivers for wifi",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("categories", "wifi")
    };
    for step in [
        wireless(),
        wireless().with("country", "AT"),
        wireless().with("country_because", "the timezone Europe/Vienna is its alone"),
    ] {
        let mut image = common::image();
        let sandbox = Recording::default();
        let Err(error) = atomos_modules::drivers::Drivers.run(
            &step,
            &mut Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &sandbox,
                written: &atomos_modulekit::written::Written::default(),
            },
        ) else {
            panic!("a wireless step without its country should be refused: {step:?}");
        };
        assert!(
            error
                .to_string()
                .contains("a wireless card with no country to be told"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(sandbox.installed().is_empty(), "nothing installed");
        assert!(!image.exists(REGULATORY));
    }
}

#[test]
fn the_supplicant_runs_as_a_user_of_its_own_with_two_capabilities() {
    // Decision 0243, point 9: not root. Its own account, no way in; its
    // unit told the user and the two capabilities its hardening bounds it
    // to; and the bus told that the user may hold its name.
    use atomos_config::schema::hardware::SUPPLICANT_ACCOUNT;
    use atomos_modules::drivers::SUPPLICANT_POLICY;

    const SUPPLICANT_HARDENING: &str =
        "/etc/systemd/system/wpa_supplicant.service.d/90-atomos-hardening.conf";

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
    let unit = text(SUPPLICANT_HARDENING);
    assert!(unit.contains("\nUser=atomos-wpa-supplicant\n"), "{unit}");
    assert!(
        unit.contains("\nAmbientCapabilities=\nAmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n"),
        "{unit}"
    );
    // The capabilities handed over are within what the hardening keeps.
    let hardening = text(SUPPLICANT_HARDENING);
    assert!(
        hardening.contains("\nCapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n"),
        "{hardening}"
    );
    // Who may hold its name and who may call it is atomos's policy, whole:
    // nobody but those it names; the supplicant's user holds the name and
    // asks the bus for nothing else; and what drives the radio --
    // NetworkManager, as root -- calls it and hears its signals. Held to its
    // golden copy, read against dbus-daemon(1)'s grammar and decision 0243.
    common::golden_text("drivers/supplicant-policy", &text(SUPPLICANT_POLICY));
    // A machine without a wireless card has none of it.
    let (image, _) = build_asking_on(&sited_in("Europe/Berlin"), "hardware: [audio]\n");
    assert!(!image.exists(SUPPLICANT_HARDENING) && !image.exists(SUPPLICANT_POLICY));
}

// --- Bluetooth -----------------------------------------------------------------

/// BlueZ's two files, as the module writes them.
const BLUEZ_MAIN: &str = "/etc/bluetooth/main.conf";
const BLUEZ_INPUT: &str = "/etc/bluetooth/input.conf";

/// The text of `path` in `image`.
fn text_of(image: &Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not there"))
            .to_vec(),
    )
    .expect("text")
}

#[test]
fn bluetooth_brings_bluez_and_with_a_sound_server_pipewire_s_plugin() {
    // The daemon alone where nothing plays sound -- a keyboard and a mouse
    // need no codec -- and PipeWire's plugin with its codecs where a sound
    // server is there to play through it (ME-14).
    let (_, alone) = build_asking("hardware: [bluetooth]\n");
    assert!(alone.iter().any(|word| word == "bluez"), "{alone:?}");
    assert!(!alone.iter().any(|word| word == "libspa-0.2-bluetooth"));
    assert!(!alone.iter().any(|word| word == "pipewire"));

    let (_, with_audio) = build_asking("hardware: [audio, bluetooth]\n");
    for name in ["bluez", "pipewire", "libspa-0.2-bluetooth"] {
        assert!(
            with_audio.iter().any(|word| word == name),
            "{name} is missing"
        );
    }
    // And the plugin is no part of either category alone.
    let (_, audio) = build_asking("hardware: [audio]\n");
    assert!(!audio.iter().any(|word| word == "libspa-0.2-bluetooth"));
}

#[test]
fn bluetooth_s_firmware_is_every_controller_s_debian_can_distribute_under_the_consent() {
    use atomos_config::proprietary::Parts;
    use atomos_config::schema::hardware::Hardware;

    let taken = atomos_modules::drivers::packages(&[Hardware::Bluetooth], TAKEN);
    for name in [
        "firmware-iwlwifi",
        "firmware-realtek",
        "firmware-atheros",
        "firmware-mediatek",
        "bluez-firmware",
        "firmware-ti-connectivity",
    ] {
        assert!(taken.iter().any(|word| word == name), "{name}: {taken:?}");
    }
    assert!(
        !taken.iter().any(|word| word == "firmware-misc-nonfree"),
        "two dongles of 2009 are not worth every other device's firmware"
    );
    let free = atomos_modules::drivers::packages(
        &[Hardware::Bluetooth],
        Parts {
            microcode_and_firmware: false,
            firmware: false,
            codecs: false,
        },
    );
    assert_eq!(free, ["bluez"], "without the consent, BlueZ alone");
}

#[test]
fn bluetooth_pairs_only_securely_and_is_visible_only_for_a_while() {
    // The policy (M22.20, peripheral-security P6), every line of it as
    // bluetoothd reads it: visible for two minutes when asked, bonding only
    // with an agent, private addresses, no silent re-pairing, Secure
    // Connections alone; powered when it appears.
    let (image, _) = build_asking("hardware: [bluetooth]\n");
    let main = text_of(&image, BLUEZ_MAIN);
    let settings: Vec<&str> = main
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .collect();
    assert_eq!(
        settings,
        [
            "[General]",
            "DiscoverableTimeout = 120",
            "AlwaysPairable = false",
            "Privacy = device",
            "JustWorksRepairing = never",
            "SecureConnections = on",
            "[Policy]",
            "AutoEnable = true",
        ],
        "{main}"
    );
    assert!(main.starts_with("# Written by atomos"), "{main}");
    assert!(main.contains("CVE-2023-24023"), "and why: {main}");
    let input = text_of(&image, BLUEZ_INPUT);
    assert!(input.contains("\n[General]\n"), "{input}");
    assert!(input.contains("\nClassicBondedOnly = true\n"), "{input}");
    assert!(input.contains("CVE-2023-45866"), "and why: {input}");
}

#[test]
fn bluetooth_s_daemon_starts_with_a_controller_by_its_name_on_the_bus_and_confined() {
    let (image, _) = build_asking("hardware: [bluetooth]\n");
    for (link, unit) in [
        (
            "/etc/systemd/system/bluetooth.target.wants/bluetooth.service",
            "/usr/lib/systemd/system/bluetooth.service",
        ),
        (
            "/etc/systemd/system/dbus-org.bluez.service",
            "/usr/lib/systemd/system/bluetooth.service",
        ),
    ] {
        assert_eq!(
            image.entry(link).map(|entry| &entry.content),
            Some(&Content::Symlink(unit.to_owned())),
            "{link} names the package's unit"
        );
    }
    let drop_in = text_of(
        &image,
        "/etc/systemd/system/bluetooth.service.d/90-atomos-hardening.conf",
    );
    for line in [
        "NoNewPrivileges=yes\n",
        "SystemCallFilter=@system-service memfd_secret\n",
        "RestrictAddressFamilies=AF_UNIX AF_BLUETOOTH AF_ALG\n",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\n",
        "DeviceAllow=/dev/rfkill rw\n",
        "DeviceAllow=/dev/uhid rw\n",
        "DeviceAllow=/dev/uinput rw\n",
        "StateDirectory=bluetooth\n",
        "ConfigurationDirectoryMode=0755\n",
    ] {
        assert!(drop_in.contains(line), "{line:?} in:\n{drop_in}");
    }
    assert!(!drop_in.contains("PrivateDevices=yes"), "{drop_in}");
    assert!(drop_in.contains("# bluetoothd drives"), "why:\n{drop_in}");

    // Nothing of it on a machine without Bluetooth.
    let (none, _) = build_asking("hardware: [audio]\n");
    assert!(!none.exists(BLUEZ_MAIN));
    assert!(!none.exists("/etc/systemd/system/dbus-org.bluez.service"));
}

#[test]
fn bluetooth_s_daemon_runs_as_a_user_of_its_own_with_two_capabilities_and_its_devices() {
    // Roadmap M22.104, as decision 0243 point 9 runs the supplicant: not
    // root. Its own account, no way in; its unit told the user and the two
    // capabilities its hardening bounds it to; the bus told that the user
    // holds BlueZ's name and may call what registered with it, as
    // Debian's policy lets root; and the devices it opens its group's.
    use atomos_config::schema::hardware::BLUETOOTH_ACCOUNT;
    use atomos_modules::drivers::{BLUEZ_DEVICES, BLUEZ_POLICY};

    const BLUEZ_HARDENING: &str =
        "/etc/systemd/system/bluetooth.service.d/90-atomos-hardening.conf";

    let (image, _) = build_asking("hardware: [bluetooth]\n");
    let account = text_of(&image, "/etc/passwd")
        .lines()
        .find(|line| line.starts_with(&format!("{BLUETOOTH_ACCOUNT}:")))
        .map(str::to_owned)
        .expect("bluetoothd's account");
    assert!(
        account.ends_with(":/nonexistent:/usr/sbin/nologin"),
        "{account}"
    );
    assert!(
        text_of(&image, "/etc/group")
            .lines()
            .any(|line| line.starts_with(&format!("{BLUETOOTH_ACCOUNT}:"))),
        "its group"
    );
    let unit = text_of(&image, BLUEZ_HARDENING);
    assert!(
        unit.contains(&format!("\nUser={BLUETOOTH_ACCOUNT}\n")),
        "{unit}"
    );
    assert!(
        unit.contains(
            "\nAmbientCapabilities=\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\n"
        ),
        "{unit}"
    );
    let policy = text_of(&image, BLUEZ_POLICY);
    assert!(policy.starts_with("<?xml version=\"1.0\"?>\n"), "{policy}");
    assert!(
        policy.contains(&format!(
            "<policy user=\"{BLUETOOTH_ACCOUNT}\">\n    <allow own=\"org.bluez\"/>\n"
        )),
        "{policy}"
    );
    // One policy, its user's alone: what it grants is held call by call on
    // a running bus (`bluetooth_s_daemon_may_make_the_calls_bluez_makes_and_no_other`).
    assert_eq!(policy.matches("<policy ").count(), 1, "{policy}");
    assert_eq!(policy.matches("own=").count(), 1, "{policy}");
    let devices = text_of(&image, BLUEZ_DEVICES);
    for node in ["uhid", "uinput"] {
        assert!(
            devices.contains(&format!(
                "KERNEL==\"{node}\", GROUP=\"{BLUETOOTH_ACCOUNT}\", MODE=\"0660\", OPTIONS+=\"static_node={node}\"\n"
            )),
            "{node}:\n{devices}"
        );
    }
    assert!(
        devices.contains(&format!(
            "KERNEL==\"rfkill\", SUBSYSTEM==\"misc\", GROUP=\"{BLUETOOTH_ACCOUNT}\", MODE=\"0664\"\n"
        )),
        "{devices}"
    );
    // A machine without Bluetooth has none of it.
    let (none, _) = build_asking("hardware: [audio]\n");
    for path in [BLUEZ_HARDENING, BLUEZ_POLICY, BLUEZ_DEVICES] {
        assert!(!none.exists(path), "{path}");
    }
    assert!(
        none.read("/etc/passwd")
            .is_none_or(|accounts| !String::from_utf8_lossy(accounts).contains(BLUETOOTH_ACCOUNT))
    );
}

/// The names of the accounts the drivers' legacy part declares for the
/// machine `source` of a project of `blocks`.
fn drivers_accounts(blocks: &str, source: &str) -> Vec<String> {
    common::accounts::declared_accounts(
        &atomos_modules::drivers::Drivers,
        &common::on(blocks, source),
    )
    .into_iter()
    .map(|(name, _)| name)
    .collect()
}

/// Requirement: the drivers module declares the account of each daemon it
/// runs as a user of its own -- the supplicant's where the machine has a
/// wireless card, bluetoothd's where it has Bluetooth -- and no other
/// (decision 0243 point 9, roadmap M22.104 and M3.207). Technique:
/// equivalence partitioning over the categories, each alone, together and
/// none. Oracle: the step the module plans for the same configuration --
/// a wireless card's country among its inputs -- and the categories
/// written.
#[test]
fn each_daemon_s_account_is_declared_where_its_category_is_chosen() {
    use atomos_config::schema::hardware::{BLUETOOTH_ACCOUNT, SUPPLICANT_ACCOUNT};
    use atomos_modulekit::module::Legacy as _;

    let blocks = sited_in("Europe/Vienna");
    for (source, bluetooth) in [
        ("", false),
        ("hardware: [audio]\n", false),
        ("hardware: [wifi]\n", false),
        ("hardware: [bluetooth]\n", true),
        ("hardware: [audio, bluetooth, wifi]\n", true),
    ] {
        let steps = atomos_modules::drivers::Drivers
            .steps(
                &common::on(&blocks, source),
                &atomos_modulekit::material::Generated::default(),
            )
            .expect("its steps");
        let wireless = steps.iter().any(|step| step.inputs.contains_key("country"));
        let mut expected = Vec::new();
        if bluetooth {
            expected.push(BLUETOOTH_ACCOUNT);
        }
        if wireless {
            expected.push(SUPPLICANT_ACCOUNT);
        }
        let mut declared = drivers_accounts(&blocks, source);
        declared.sort();
        assert_eq!(declared, expected, "{source}");
        assert_eq!(wireless, source.contains("wifi"), "{source}");
    }
}

/// How long the test's bus is waited for, and each answer on it.
const BUS_PATIENCE: std::time::Duration = atomos_testkit::timeout::Timeout::Answer.duration();

/// The name BlueZ's daemon owns on the system bus, which its policy
/// grants it alone.
const BLUEZ: atomos_namespace::ReverseDomainName =
    atomos_namespace::ReverseDomainName::standard(atomos_namespace::Standard::BlueZ, "org.bluez");

/// Every call `bluetoothd` 5.82 makes of the programs registered with it
/// on an atomos machine that the policy grants -- one member of each
/// interface, at an object the agent, PipeWire or WirePlumber serves it at,
/// and the object managers at each root they register -- as interface,
/// member and path.
const BLUEZ_CALLS: &[(&str, &str, &str)] = &[
    (
        "org.bluez.Agent1",
        "RequestConfirmation",
        "/de/ts13/atomos/Bluetooth/Agent",
    ),
    (
        "org.bluez.MediaEndpoint1",
        "ClearConfiguration",
        "/MediaEndpoint/A2DPSink/sbc",
    ),
    ("org.bluez.Profile1", "NewConnection", "/Profile/HFPAG"),
    ("org.bluez.GattProfile1", "Release", "/midi/profile"),
    (
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        "/MediaEndpoint",
    ),
    (
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        "/MediaEndpointLE",
    ),
    (
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        "/org/freedesktop/pipewire/battery",
    ),
    (
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        "/midi",
    ),
];

/// What the policy grants `bluetoothd` no longer, as [`BLUEZ_CALLS`]: another
/// service's properties and object tree, the BLE-MIDI server atomos
/// switches off, a profile no registered program serves, and the
/// interfaces no program of an atomos machine registers.
const BLUEZ_REFUSED: &[(&str, &str, &str)] = &[
    // Another service's state, read or rewritten.
    (
        "org.freedesktop.DBus.Properties",
        "Set",
        "/fi/w1/wpa_supplicant1",
    ),
    (
        "org.freedesktop.DBus.Properties",
        "GetAll",
        "/MediaEndpoint",
    ),
    // Another service's object tree.
    (
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        "/org/freedesktop/NetworkManager",
    ),
    (
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        "/",
    ),
    // WirePlumber's BLE-MIDI server, switched off -- as first made,
    // and made again -- and its characteristics and descriptors; and a
    // profile's release elsewhere than WirePlumber's profile.
    (
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        "/midiserver0",
    ),
    (
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        "/midiserver1",
    ),
    (
        "org.bluez.GattCharacteristic1",
        "ReadValue",
        "/midiserver0/service/chr",
    ),
    (
        "org.bluez.GattDescriptor1",
        "ReadValue",
        "/midiserver0/service/chr/dsc",
    ),
    ("org.bluez.GattProfile1", "Release", "/org/example/profile"),
    // BlueZ's player is BlueZ's to serve, never to call; what no
    // program of an atomos machine registers is called on nobody.
    (
        "org.bluez.MediaPlayer1",
        "Play",
        "/org/bluez/hci0/dev_00/player0",
    ),
    (
        "org.bluez.LEAdvertisement1",
        "Release",
        "/org/bluez/advertisement",
    ),
    ("org.bluez.AdvertisementMonitor1", "Activate", "/monitor"),
    ("org.mpris.MediaPlayer2.Player", "Pause", "/media_player0"),
];

/// Whether the call `caller` makes of `member` of `interface` at `path` of
/// the connection `to` reaches it: `Ok` where it does -- it answers every
/// call -- or the name of the bus's refusal.
fn reaches(
    caller: &mut atomos_dbus::connection::Connection,
    to: &str,
    (interface, member, path): (&'static str, &str, &str),
) -> Result<(), String> {
    let call = atomos_dbus::message::Message::method_call(path, member)
        .and_then(|call| call.with_interface(standard(interface)))
        .and_then(|call| call.with_destination(to))
        .expect("a call");
    match caller.call(&call, BUS_PATIENCE) {
        Ok(_) => Ok(()),
        Err(atomos_dbus::connection::Error::Refused { name, .. }) => Err(name),
        Err(other) => panic!("the call failed: {}", atomos_error::said(&other)),
    }
}

/// `interface`, a name of the standard whose namespace it is within:
/// BlueZ's, freedesktop.org's or MPRIS's, the ones `bluetoothd` calls.
fn standard(interface: &'static str) -> atomos_namespace::ReverseDomainName {
    use atomos_namespace::Standard;
    let standard = [
        Standard::BlueZ,
        Standard::FreeDesktop,
        Standard::Mpris,
        Standard::WpaSupplicant,
    ]
    .into_iter()
    .find(|standard| atomos_namespace::is_within(interface, standard.namespace()))
    .unwrap_or_else(|| panic!("{interface} is no standard's the tests call"));
    atomos_namespace::ReverseDomainName::standard(standard, interface)
}

/// A program registered with BlueZ, on a thread of its own: a connection
/// that owns no name, as PipeWire and the pairing agent own none, and
/// answers every call it is sent until its bus ends.
fn registered(
    bus: &atomos_testkit::dbus_daemon::DbusDaemon,
) -> (String, std::thread::JoinHandle<()>) {
    let mut program = bus.connect();
    let name = program.unique_name().to_string();
    let serving = std::thread::spawn(move || {
        while let Ok(received) = program.receive(BUS_PATIENCE) {
            if let Some(call) =
                received.filter(|message| message.kind() == atomos_dbus::message::Kind::MethodCall)
            {
                let answer =
                    atomos_dbus::message::Message::method_return(&call).expect("an answer");
                program.send(&answer, BUS_PATIENCE).expect("answered");
            }
        }
    });
    (name, serving)
}

#[test]
fn bluetooth_s_daemon_may_make_the_calls_bluez_makes_and_no_other() {
    // Least privilege, on the reader of the policy itself: the image's
    // policy, its user named as the test's own, on Debian's system bus.
    // Each call bluez 5.82 makes of a registered program passes, and BlueZ's
    // name is held; the same calls from an account outside the policy are
    // refused. And what the policy no longer grants -- another service's
    // properties and object tree, a path no registered program serves --
    // is refused to the daemon too.
    use atomos_config::schema::hardware::BLUETOOTH_ACCOUNT;
    use atomos_modules::drivers::BLUEZ_POLICY;
    use atomos_testkit::dbus_daemon::{DbusDaemon, NOBODY};

    const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

    let (image, _) = build_asking("hardware: [bluetooth]\n");
    let policy = text_of(&image, BLUEZ_POLICY);
    let named = format!("<policy user=\"{BLUETOOTH_ACCOUNT}\">");
    assert!(policy.contains(&named), "{policy}");
    let own = atomos_testkit::peers::own_uid();
    let as_account = |uid: u32| policy.replace(&named, &format!("<policy user=\"{uid}\">"));

    // The daemon's account.
    let bus = DbusDaemon::system("bluez-policy", Some(&as_account(own)));
    let (program, serving) = registered(&bus);
    let mut daemon = bus.connect();
    assert_eq!(
        daemon
            .request_name(BLUEZ, 4, BUS_PATIENCE)
            .expect("BlueZ's name"),
        1
    );
    for &call in BLUEZ_CALLS {
        assert_eq!(reaches(&mut daemon, &program, call), Ok(()), "{call:?}");
    }
    for &refused in BLUEZ_REFUSED {
        assert_eq!(
            reaches(&mut daemon, &program, refused),
            Err(ACCESS_DENIED.to_owned()),
            "{refused:?}"
        );
    }
    drop(daemon);
    drop(bus);
    serving.join().expect("the program served");

    // An account outside the policy, one every machine has: `nobody`, or
    // root where the test runs as `nobody` -- a policy of an account the
    // machine does not have is one `dbus-daemon` leaves out whole.
    let outside = if own == NOBODY { 0 } else { NOBODY };
    let bus = DbusDaemon::system("bluez-policy", Some(&as_account(outside)));
    let (program, serving) = registered(&bus);
    let mut outsider = bus.connect();
    let refused = outsider
        .request_name(BLUEZ, 4, BUS_PATIENCE)
        .expect_err("BlueZ's name is its daemon's");
    assert!(
        matches!(&refused, atomos_dbus::connection::Error::Refused { name, .. } if name == ACCESS_DENIED),
        "{refused:?}"
    );
    for &call in BLUEZ_CALLS {
        assert_eq!(
            reaches(&mut outsider, &program, call),
            Err(ACCESS_DENIED.to_owned()),
            "{call:?}"
        );
    }
    drop(outsider);
    drop(bus);
    serving.join().expect("the program served");
}

#[test]
fn where_a_sound_server_meets_bluetooth_wireplumber_makes_no_ble_midi_server() {
    // Roadmap M4.179: the server, which offers the machine as a Bluetooth
    // MIDI instrument, is numbered anew as the session comes back to the
    // front, past what `bluetoothd`'s exact grants name -- so it is not
    // made, its list emptied over whatever was read before. Its device
    // enumeration is no part of the list, and stays. Where nothing plays
    // through Bluetooth, nothing of WirePlumber's is told anything.
    use atomos_modules::drivers::MIDI_SERVER;

    let (image, _) = build_asking("hardware: [audio, bluetooth]\n");
    let fragment = text_of(&image, MIDI_SERVER);
    assert!(
        fragment.starts_with("# Written by atomos: no BLE-MIDI server"),
        "{fragment}"
    );
    assert_eq!(
        fragment
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>(),
        ["override.monitor.bluez-midi.servers = []"],
        "{fragment}"
    );
    for alone in ["hardware: [bluetooth]\n", "hardware: [audio]\n"] {
        let (image, _) = build_asking(alone);
        assert!(!image.exists(MIDI_SERVER), "{alone}");
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_tree_that_will_not_take_bluez_s_policy_says_which_file() {
    // As the country: the file refused, said, and nothing after it -- no
    // daemon started without its policy.
    use atomos_modulekit::build::Build;

    let mut image = Rootfs::new();
    image
        .write("/usr/lib/os-release", b"VERSION_CODENAME=trixie\n", 0o644)
        .expect("it says which release it is");
    // The image's preset, which the root's step begins before any package
    // is installed.
    image
        .undergo(
            &[],
            vec![(
                atomos_modules::systemd::presets::PRESET
                    .trim_start_matches('/')
                    .to_owned(),
                atomos_modulekit::rootfs::Entry::file("", 0o644),
            )],
        )
        .expect("the image's preset");
    image
        .link("/etc/bluetooth", "../usr/lib/bluetooth")
        .expect("a link");

    let Err(error) = atomos_modules::drivers::support(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
        &[atomos_config::schema::hardware::Hardware::Bluetooth],
        TAKEN,
        None,
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(
        error.to_string().contains("main.conf"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        image
            .read("/etc/systemd/system/bluetooth.service.d/90-atomos-hardening.conf")
            .is_none(),
        "nothing after what failed"
    );
}

#[test]
fn a_bluetooth_step_is_run_from_its_category_s_word() {
    // The planner's step, run: the word `bluetooth` read back as the
    // category, beside a radio's, whose country its site settles -- of
    // Bluetooth none is asked: it hops in the 2.4 GHz band every country
    // gives it alike.
    let (image, _) = build_asking_on(&sited_in("Europe/Vienna"), "hardware: [bluetooth, wifi]\n");
    assert!(image.exists(BLUEZ_MAIN));
    assert!(image.exists(REGULATORY), "and the radio's beside it");
}

// --- The system bus's policies, compiled ---------------------------------------

/// The groups of the person a grant is not for: their own.
static SOMEBODY_ELSES_GROUPS: std::sync::LazyLock<atomos_bus_policy::Groups> =
    std::sync::LazyLock::new(|| atomos_bus_policy::Groups::of([1000]));

/// The person a grant is not for: a user of the people's range, in their
/// own group.
fn somebody_else() -> atomos_bus_policy::Principal<'static> {
    atomos_bus_policy::Principal {
        uid: 1000,
        groups: &SOMEBODY_ELSES_GROUPS,
    }
}

/// The system bus's policy file `path` of `image`, compiled after the bus's
/// defaults by the bus's own compiler with the image's own accounts --
/// what the machine's bus reads it as --, nothing set aside; and the
/// accounts.
fn compiled_in(
    image: &Rootfs,
    path: &str,
) -> (atomos_bus_policy::Policy, atomos_bus_policy::Accounts) {
    use atomos_bus_policy::{Accounts, Policy, Scope, compile_text};

    let accounts = Accounts::of(
        &text_of(image, "/etc/passwd"),
        &text_of(image, "/etc/group"),
    );
    let compiled = compile_text(
        Policy::of(Scope::System),
        path,
        &text_of(image, path),
        &accounts,
    )
    .unwrap_or_else(|error| panic!("{path} compiles: {}", atomos_error::said(&error)));
    let aside: Vec<String> = compiled.set_aside.iter().map(ToString::to_string).collect();
    assert!(aside.is_empty(), "{path}: {aside:?}");
    (compiled.policy, accounts)
}

/// The ids of the service account `name` of `accounts`, as the bus knows a
/// connection of its: its user's, and its own group's alone.
fn ids_of(accounts: &atomos_bus_policy::Accounts, name: &str) -> (u32, atomos_bus_policy::Groups) {
    let id = |table: &std::collections::BTreeMap<String, u32>, kind: &str| {
        *table
            .get(name)
            .unwrap_or_else(|| panic!("the image has the {kind} {name}"))
    };
    (
        id(&accounts.users, "user"),
        atomos_bus_policy::Groups::of([id(&accounts.groups, "group")]),
    )
}

/// A call of `member` on `interface`, at `path`.
fn call(path: &str, interface: &'static str, member: &str) -> atomos_dbus::message::Message {
    atomos_dbus::message::Message::method_call(path, member)
        .and_then(|call| call.with_interface(standard(interface)))
        .expect("a call")
}

/// Verifies: M22.37, REQ-PERM-110. Technique: decision table, act by principal. Oracle: dbus-daemon(1)'s semantics as the compiled policy judges them, and decision 0243 point 9.
/// The supplicant's bus policy, as the drivers module writes it, compiles by
/// the bus's own compiler, and grants what decision 0243 point 9 says: the
/// supplicant's user alone holds its name, what drives the radio --
/// NetworkManager, as root -- alone calls it, by its name or its holder's
/// unique name, and alone hears its signals.
#[test]
fn the_supplicant_s_bus_policy_compiles_and_grants_its_user_the_name_and_root_its_calls() {
    use atomos_bus_policy::Principal;
    use atomos_config::schema::hardware::{SUPPLICANT_ACCOUNT, SUPPLICANT_BUS_NAME};
    use atomos_dbus::message::Message;
    use atomos_modules::drivers::SUPPLICANT_POLICY;

    let (image, _) = build_asking_on(&sited_in("Europe/Vienna"), "hardware: [wifi]\n");
    let (policy, accounts) = compiled_in(&image, SUPPLICANT_POLICY);
    let (uid, groups) = ids_of(&accounts, SUPPLICANT_ACCOUNT);
    let supplicant = Principal {
        uid,
        groups: &groups,
    };
    let roots = atomos_bus_policy::Groups::of([0]);
    let root = Principal {
        uid: 0,
        groups: &roots,
    };
    let holder = [":1.7", SUPPLICANT_BUS_NAME];
    let create = call(
        "/fi/w1/wpa_supplicant1",
        SUPPLICANT_BUS_NAME,
        "CreateInterface",
    );
    let added = Message::signal(
        "/fi/w1/wpa_supplicant1",
        standard(SUPPLICANT_BUS_NAME),
        "InterfaceAdded",
    )
    .expect("a signal");
    // Its name: its user's, and nobody else's, root's neither.
    assert!(policy.own(supplicant, SUPPLICANT_BUS_NAME).allows());
    for other in [root, somebody_else()] {
        let decision = policy.own(other, SUPPLICANT_BUS_NAME);
        assert!(!decision.allows(), "{other} owns it by {decision}");
    }
    // Its calls and its signals: root's, and nobody else's.
    assert!(policy.send(root, &create, &holder).allows());
    assert!(policy.receive(root, &added, &holder).allows());
    let decision = policy.send(somebody_else(), &create, &holder);
    assert!(!decision.allows(), "somebody else calls it by {decision}");
    let decision = policy.receive(somebody_else(), &added, &holder);
    assert!(!decision.allows(), "somebody else hears it by {decision}");
    // Somebody else's signals reach somebody else as before: the denial is
    // the supplicant's alone.
    assert!(
        policy
            .receive(somebody_else(), &added, &[":1.9", "org.example.Other"])
            .allows()
    );
}

/// Verifies: M22.37, REQ-PERM-110. Technique: decision table, act by principal and destination. Oracle: dbus-daemon(1)'s semantics as the compiled policy judges them, and the policy's doc comment.
/// BlueZ's bus policy, as the drivers module writes it, compiles by the bus's
/// own compiler, and grants `bluetoothd`'s user BlueZ's name and the calls
/// BlueZ makes of what registered with it at any destination -- an object
/// manager asked at the paths named alone -- and no call of the properties'
/// interface, to the supplicant neither (roadmap M22.104, M4.179).
#[test]
fn bluez_s_bus_policy_compiles_and_grants_its_user_its_name_and_its_calls_but_not_the_supplicant() {
    use atomos_config::schema::hardware::{BLUETOOTH_ACCOUNT, SUPPLICANT_BUS_NAME};
    use atomos_modules::drivers::BLUEZ_POLICY;

    let (image, _) = build_asking("hardware: [bluetooth]\n");
    let (policy, accounts) = compiled_in(&image, BLUEZ_POLICY);
    let (uid, groups) = ids_of(&accounts, BLUETOOTH_ACCOUNT);
    let bluetoothd = atomos_bus_policy::Principal {
        uid,
        groups: &groups,
    };
    assert!(policy.own(bluetoothd, "org.bluez").allows());
    let decision = policy.own(somebody_else(), "org.bluez");
    assert!(!decision.allows(), "somebody else owns it by {decision}");
    // What registered with it is known by its unique name alone.
    let agent = [":1.42"];
    for (path, interface, member) in [
        ("/agent", "org.bluez.Agent1", "RequestConfirmation"),
        ("/agent", "org.bluez.MediaEndpoint1", "SetConfiguration"),
        ("/agent", "org.bluez.Profile1", "NewConnection"),
        (
            "/midi",
            "org.freedesktop.DBus.ObjectManager",
            "GetManagedObjects",
        ),
    ] {
        let message = call(path, interface, member);
        let decision = policy.send(bluetoothd, &message, &agent);
        assert!(decision.allows(), "{interface}: {decision}");
        let decision = policy.send(somebody_else(), &message, &agent);
        assert!(!decision.allows(), "somebody else, {interface}: {decision}");
    }
    // An object manager at a path not named, and the properties' interface
    // anywhere, are not its calls.
    for (path, interface, member) in [
        (
            "/agent",
            "org.freedesktop.DBus.ObjectManager",
            "GetManagedObjects",
        ),
        ("/agent", "org.freedesktop.DBus.Properties", "Get"),
    ] {
        let decision = policy.send(bluetoothd, &call(path, interface, member), &agent);
        assert!(!decision.allows(), "{path} {interface}: {decision}");
    }
    // Nor the supplicant's.
    let rewrite = call(
        "/fi/w1/wpa_supplicant1",
        "org.freedesktop.DBus.Properties",
        "Set",
    );
    let decision = policy.send(bluetoothd, &rewrite, &[":1.7", SUPPLICANT_BUS_NAME]);
    assert!(
        !decision.allows(),
        "it rewrites the supplicant by {decision}"
    );
}

/// Verifies: M22.37, REQ-PERM-115. Technique: error guessing, a form the compiler refuses. Oracle: the compiler's own refusal, said whole.
/// A bus policy a module would write that does not compile is refused where its
/// plan is made, naming the module, the file, the line and why
/// (`atomos_modules::bus::compiled_policy`, which every module that writes one
/// asks in its `steps()`); what the drivers module writes compiles, and its
/// plan is made.
#[test]
fn a_bus_policy_a_module_would_write_that_does_not_compile_is_refused_naming_the_file_and_line() {
    use atomos_modules::drivers::{ID, SUPPLICANT_POLICY};

    let Err(error) = atomos_modules::bus::compiled_policy(
        ID,
        SUPPLICANT_POLICY,
        "<busconfig>\n  <policy at_console=\"true\"/>\n</busconfig>\n",
    ) else {
        panic!("at_console is refused");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.starts_with(&format!(
            "drivers: {SUPPLICANT_POLICY}, the system bus's policy it would write, does not \
             compile: {SUPPLICANT_POLICY}, line 2, column 3: at_console is refused"
        )),
        "{said}"
    );
    // And what the module writes compiles: the plan of a machine with both
    // radios is made.
    let config = common::on(&sited_in("Europe/Vienna"), "hardware: [bluetooth, wifi]\n");
    let steps = atomos_modulekit::module::Legacy::steps(
        &atomos_modules::drivers::Drivers,
        &config,
        &atomos_modulekit::material::Generated::default(),
    )
    .unwrap_or_else(|error| panic!("the plan: {}", atomos_error::said(&error)));
    assert_eq!(steps.len(), 1);
}
