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

/// Germany, as a site that writes it is told it.
fn germany() -> atomos_config::country::Country {
    atomos_config::country::Country {
        code: "DE".to_owned(),
        because: "its site's `country`".to_owned(),
        line: None,
    }
}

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
        // The half both share, which is the part a person asking for
        // "AMD graphics" is not going to think of; the vendor's firmware is
        // the kernel step's, laid from linux-firmware (roadmap M24.15).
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

    // And no firmware of Debian's, whichever vendor's: the firmware is laid
    // from linux-firmware's release (decision 0300).
    for name in ["firmware-amd-graphics", "firmware-intel-graphics"] {
        assert!(!asked.iter().any(|word| word == name), "{name} came along");
    }
}

#[test]
fn no_graphics_category_brings_a_display_server() {
    // §12c: the display server is not ours to decide. A desktop that runs only
    // Wayland must not arrive with an X server it never asked for, so no
    // category names one or a driver that is nothing without one. The oracle
    // below checks the same thing against Debian's own dependency graph.
    let (image, asked) = build_asking("hardware: [amd_graphics, intel_graphics]\n");
    for name in THE_X_SERVER {
        assert!(
            !asked.iter().any(|word| word == name),
            "{name} binds the machine to the X server"
        );
    }
    // And the video path is whole without it: OpenGL through EGL, Vulkan,
    // video decoding through VA-API.
    for name in [
        "libgl1-mesa-dri",
        "libegl-mesa0",
        "mesa-vulkan-drivers",
        "mesa-va-drivers",
        "intel-media-va-driver-non-free",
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
    assert_eq!(packages(&[Hardware::AmdGraphics]), with(&[]));
    assert_eq!(
        packages(&[Hardware::IntelGraphics]),
        with(&["i965-va-driver", "intel-media-va-driver-non-free"])
    );
}

#[test]
fn audio_names_what_recommends_would_have_brought() {
    // The trap: recommends are never installed (§15.5), and ALSA's routing
    // configuration is a recommends of the sound library. Without it a modern
    // laptop has a sound card and no way to reach its speakers.
    let (_, asked) = build_asking("hardware: [audio]\n");
    for name in ["alsa-ucm-conf", "alsa-topology-conf"] {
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
    let (none, _) = build_asking("hardware: [amd_graphics]\n");
    assert!(!none.exists(ALSA_INIT));
}

#[test]
fn wifi_names_the_two_pieces_the_backend_only_recommends() {
    // Same trap, and this one is what makes a wireless network work at all:
    // network-manager *recommends* wpasupplicant and wireless-regdb, so both
    // are absent on a machine that installs only what it depends on.
    let (_, asked) = build_asking_on(&sited_in("Europe/Vienna"), "hardware: [wifi]\n");
    for name in ["wpasupplicant", "wireless-regdb"] {
        assert!(asked.iter().any(|word| word == name), "{name} is missing");
    }
}

/// Requirement: a category's free parts and its video decoding, and no
/// package of Debian's firmware (D-20261229-1147-10; roadmap M24.15).
/// Technique: one case of every category but Bluetooth. Oracle: the
/// decision's words and the packages' names.
#[test]
fn every_category_gets_its_free_parts_and_its_video_decoding_and_no_firmware_package() {
    // D-20261229-1147-10: every image carries the proprietary parts its
    // hardware needs -- the video decoding whose drivers Debian builds with
    // H.264 and HEVC in them -- beside what is free of each category; and no
    // package of Debian's non-free-firmware: the firmware is laid from
    // linux-firmware's release (roadmap M24.15).
    let (_, asked) = build_asking_on(
        &sited_in("Europe/Vienna"),
        "hardware: [amd_graphics, intel_graphics, audio, wifi]\n",
    );
    for name in [
        "libgl1-mesa-dri",
        "mesa-vulkan-drivers",
        "vulkan-tools",
        "alsa-ucm-conf",
        "wpasupplicant",
        "wireless-regdb",
        "mesa-va-drivers",
        "intel-media-va-driver-non-free",
        "i965-va-driver",
        "vainfo",
    ] {
        assert!(asked.iter().any(|word| word == name), "{name} is missing");
    }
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

/// Verifies: REQ-PERIPHERAL-133. Technique: exhaustive. Oracle:
/// relation -- the step reads a category by the word the configuration
/// spells it with, for every category there is ([`Hardware::ALL`], the one
/// list of them since `bluetooth` left it, decision 0406), each alone and
/// all of them in one step.
///
/// [`Hardware::ALL`]: atomos_config::schema::hardware::Hardware::ALL
#[test]
fn every_category_there_is_runs_as_a_step_by_its_word() {
    use atomos_config::schema::hardware::Hardware;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let words: Vec<&str> = Hardware::ALL
        .iter()
        .map(|hardware| hardware.word())
        .collect();
    let all = words.join(" ");
    for categories in words.iter().copied().chain([all.as_str()]) {
        let mut image = common::image();
        let step = Step::new(
            atomos_modules::drivers::ID,
            "install and configure the drivers",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("categories", categories);
        // A wireless card is told its country with the reason for it, as
        // the planner tells every step that has one.
        let country = germany();
        let step = if categories
            .split(' ')
            .any(|word| word == Hardware::Wifi.word())
        {
            step.with("country", country.code.as_str())
                .with("country_because", country.because.as_str())
        } else {
            step
        };
        atomos_modules::drivers::Drivers
            .run(
                &step,
                &mut Build {
                    image: &mut image,
                    sources: &common::nothing_to_read(),
                    sandbox: &Recording::default(),
                    written: &atomos_modulekit::written::Written::default(),
                },
            )
            .unwrap_or_else(|error| panic!("{categories}: {}", atomos_error::said(&error)));
    }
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
/// wireless card -- and no other (decision 0243 point 9, roadmap M3.207).
/// Technique: equivalence partitioning over the categories, each alone,
/// together and none. Oracle: the step the module plans for the same
/// configuration -- a wireless card's country among its inputs -- and the
/// categories written.
#[test]
fn each_daemon_s_account_is_declared_where_its_category_is_chosen() {
    use atomos_config::schema::hardware::SUPPLICANT_ACCOUNT;
    use atomos_modulekit::module::Legacy as _;

    let blocks = sited_in("Europe/Vienna");
    for source in [
        "",
        "hardware: [audio]\n",
        "hardware: [wifi]\n",
        "hardware: [audio, wifi]\n",
    ] {
        let steps = atomos_modules::drivers::Drivers
            .steps(
                &common::on(&blocks, source),
                &atomos_modulekit::material::Generated::default(),
            )
            .expect("its steps");
        let wireless = steps.iter().any(|step| step.inputs.contains_key("country"));
        let expected: Vec<&str> = if wireless {
            vec![SUPPLICANT_ACCOUNT]
        } else {
            Vec::new()
        };
        assert_eq!(drivers_accounts(&blocks, source), expected, "{source}");
        assert_eq!(wireless, source.contains("wifi"), "{source}");
    }
}

/// Where Debian's packages lay firmware, and the kernel looks for it.
const FIRMWARE: &str = "/usr/lib/firmware";

/// Verifies: REQ-PERIPHERAL-133. Technique: partition. Oracle:
/// specification -- decision 0406 and the coordinator's ruling of
/// 2026-12-27: of the firmware dpkg unpacks, one file of each kind of
/// Bluetooth controller's that Debian 13's packages ship is left out, and
/// the Wi-Fi cards' beside it stay, the combined chips' among them: a file
/// both halves of one chip load (the `MT7663`'s patch, Marvell's
/// combined firmware) and a name that leads to one (libertas' `SD8688`). Each
/// name as the package lays it, each Wi-Fi one as its driver names it.
#[test]
fn a_bluetooth_controller_s_firmware_is_left_out_and_every_wi_fi_card_s_stays() {
    use atomos_modules::apt::left_out;

    for bluetooth in [
        "intel/ibt-0040-0041.sfi",
        "rtl_bt",
        "rtl_bt/rtl8761b_fw.bin",
        "mediatek/BT_RAM_CODE_MT7922_1_1_hdr.bin",
        "mediatek/mt7925/BT_RAM_CODE_MT7925_1_1_hdr.bin",
        "mediatek/mt7622pr2h.bin",
        "mediatek/mt7668pr2h.bin",
        "qca",
        "qca/rampatch_00130300.bin",
        "qca/QCA2066/rampatch_usb_00130201.bin",
        "ar3k",
        "ar3k/AthrBT_0x01020001.dfu",
        "ath3k-1.fw",
        "ti-connectivity/TIInit_6.2.31.bts",
        "brcm/BCM-0bb4-0306.hcd",
        "nxp/uartuart8987_bt.bin",
        "nxp/uartspi_n61x_v1.bin.se",
        "nxp/helper_uart_3000000.bin",
    ] {
        assert!(
            left_out(&format!("{FIRMWARE}/{bluetooth}")),
            "{bluetooth} is kept"
        );
    }
    for wifi in [
        "intel",
        "iwlwifi-so-a0-gf-a0-89.ucode",
        "mediatek/mt7663pr2h.bin",
        "mediatek/mt7663pr2h_rebb.bin",
        "mediatek/WIFI_RAM_CODE_MT7922_1.bin",
        "mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin",
        "rtw88/rtw8822c_fw.bin",
        "rtw89/rtw8852b_fw-1.bin",
        "ath10k/QCA6174/hw3.0/firmware-6.bin",
        "ath11k/WCN6855/hw2.0/amss.bin",
        "brcm/brcmfmac43241b0-sdio.bin",
        "mrvl/sd8787_uapsta.bin",
        "mrvl/sdsd8997_combo_v4.bin",
        "mrvl/sd8688.bin",
        "libertas/sd8688.bin",
        "ti-connectivity/wl18xx-fw-4.bin",
        "nxp",
    ] {
        assert!(
            !left_out(&format!("{FIRMWARE}/{wifi}")),
            "{wifi} is left out"
        );
    }
}

/// `interface`, a name of the standard whose namespace it is within:
/// `wpa_supplicant`'s, the one the tests call.
fn standard(interface: &'static str) -> atomos_namespace::ReverseDomainName {
    let standard = atomos_namespace::Standard::WpaSupplicant;
    assert!(
        atomos_namespace::is_within(interface, standard.namespace()),
        "{interface} is no standard's the tests call"
    );
    atomos_namespace::ReverseDomainName::standard(standard, interface)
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
    // And what the module writes compiles: the plan of a machine with a
    // radio is made.
    let config = common::on(&sited_in("Europe/Vienna"), "hardware: [wifi]\n");
    let steps = atomos_modulekit::module::Legacy::steps(
        &atomos_modules::drivers::Drivers,
        &config,
        &atomos_modulekit::material::Generated::default(),
    )
    .unwrap_or_else(|error| panic!("the plan: {}", atomos_error::said(&error)));
    assert_eq!(steps.len(), 1);
}

// --- the oracle --------------------------------------------------------

/// The blocklist, held to the Debian kernel it is for.
///
/// Two questions a test of our own cannot answer. Whether a module that
/// *depends* on a blocked one was missed -- the kernel's own `modules.dep`
/// says what depends on what, so a driver Debian adds next year that needs
/// `firewire-core` is found here rather than left half-loadable. And whether
/// a blocked module is built into the kernel, where the kernel never loads
/// it and so never refuses it by name (`module_blacklist=`) -- its own
/// `modules.builtin` says what is.
///
/// The kernel is the one every image installs: the package
/// `linux-image-amd64` depends on, from Debian's archive as a build asks
/// it, laid whole by the engine's extractor -- not installed by dpkg, whose
/// filters leave the very modules judged here out -- and its `modules.dep`
/// made by Debian's own `depmod`, pinned (decision 0077), as the package's
/// `postinst` makes it. Not the build machine's kernel: the build machines
/// run Debian's cloud kernel, which carries neither Bluetooth nor Wi-Fi
/// (the coordinator's ruling of 2026-12-27, relayed by coretech-r30).
#[test]
#[ignore = "an oracle: needs Debian's archive and the pinned depmod, and the mechanism stage runs it"]
fn debian_s_kernel_has_no_blocked_module_built_in_and_none_needs_one_unlisted() {
    let debian = common::debian::Debian::asked();
    let (_, image) = debian
        .catalogue
        .newest("linux-image-amd64", "amd64")
        .expect("linux-image-amd64 in the archive");
    let kernel = image
        .relationships()
        .expect("linux-image-amd64's relationships read")
        .depends
        .iter()
        .flat_map(|relation| &relation.alternatives)
        .map(|alternative| alternative.name.as_str())
        .find(|name| name.starts_with("linux-image-"))
        .expect("the kernel linux-image-amd64 depends on");
    let (_, entry) = debian
        .catalogue
        .newest(kernel, "amd64")
        .expect("the kernel in the archive");
    let package = debian
        .fetch(&entry.path, entry.size)
        .unwrap_or_else(|error| panic!("{kernel}: {}", atomos_error::said(&error)));
    let mut laid = Rootfs::new();
    atomos_engine::bootstrap::extract(&mut laid, &[(kernel.to_owned(), package)])
        .unwrap_or_else(|error| panic!("{kernel}: {}", atomos_error::said(&error)));

    // Its module tree on a disk of the test's own, where depmod reads it.
    let release = kernel
        .strip_prefix("linux-image-")
        .expect("Debian names a kernel's package for its release");
    let under = format!("usr/lib/modules/{release}/");
    let base = tempfile::tempdir().expect("a directory of the test's own");
    for (path, entry) in laid.entries().range(under.clone()..) {
        if !path.starts_with(&under) {
            break;
        }
        if let atomos_modulekit::rootfs::Content::File(bytes) = &entry.content {
            let at = base.path().join(path);
            std::fs::create_dir_all(at.parent().expect("in a directory")).expect("made");
            std::fs::write(&at, bytes).expect("written");
        }
    }
    let made = atomos_testkit::run::pinned("/usr/sbin/depmod")
        .arg("-b")
        .arg(base.path())
        .args(["-m", "/usr/lib/modules", release])
        .output()
        .expect("depmod runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    if let Err(why) = blocklist_held_to(&base.path().join(&under)) {
        panic!("{why}");
    }
}

#[test]
fn a_kernel_that_carries_none_of_a_category_s_modules_is_refused_by_the_oracle() {
    // The oracle's breaker: a kernel with no Bluetooth module at all, as
    // Debian's cloud kernel is, judges nothing of the category, and so the
    // oracle refuses it rather than passing empty.
    let tree = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::write(
        tree.path().join("modules.builtin"),
        "kernel/fs/ext4/ext4.ko\n",
    )
    .expect("written");
    std::fs::write(
        tree.path().join("modules.dep"),
        "kernel/fs/squashfs/squashfs.ko.xz:\n",
    )
    .expect("written");
    let why = blocklist_held_to(tree.path()).expect_err("a kernel the oracle judges nothing in");
    assert!(why.contains("carries no bluetooth module"), "{why}");
}

/// The oracle over the kernel module tree at `tree` -- a kernel's
/// `/usr/lib/modules/<release>`, by its own `modules.builtin` and
/// `modules.dep`, read here apart from the reader under test: why it does
/// not hold, if it does not. Refused first, a kernel that carries no
/// module of a category whose modules need others, where nothing of it
/// would be judged.
fn blocklist_held_to(tree: &std::path::Path) -> Result<(), String> {
    let blocked: Vec<String> = atomos_config::expectations::blocklist::names()
        // As Kbuild spells a name, folded here as the oracle reads the
        // kernel's own files below: independent of the reader under test.
        .map(|name| name.replace('-', "_"))
        .collect();
    let read = |file: &str| {
        std::fs::read_to_string(tree.join(file)).map_err(|error| {
            format!(
                "{}: the kernel's own {file}: {}",
                tree.display(),
                atomos_error::said(&error)
            )
        })
    };
    let name = |path: &str| {
        let file = path.rsplit('/').next().unwrap_or(path);
        file.split(".ko").next().unwrap_or(file).replace('-', "_")
    };
    let in_the_kernel: Vec<String> = read("modules.builtin")?.lines().map(name).collect();
    let graph: Vec<(String, Vec<String>)> = read("modules.dep")?
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(module, needs)| (name(module), needs.split_whitespace().map(name).collect()))
        .collect();
    if in_the_kernel.is_empty() || graph.is_empty() {
        return Err(format!(
            "{}: the kernel lists nothing built in, or no module",
            tree.display()
        ));
    }
    let carried = |module: &String| {
        in_the_kernel.contains(module) || graph.iter().any(|(listed, _)| listed == module)
    };

    // A category whose modules need others the kernel carries some of, or
    // the oracle would judge nothing of it.
    for category in atomos_config::expectations::blocklist::BLOCKED
        .iter()
        .filter(|category| !category.needing.is_empty())
    {
        let ours: Vec<String> = category
            .refused
            .iter()
            .chain(category.needing)
            .map(|name| name.replace('-', "_"))
            .collect();
        if !ours.iter().any(carried) {
            return Err(format!(
                "{}: this kernel carries no {} module: the oracle judges nothing of it",
                tree.display(),
                category.refused.first().unwrap_or(&"such")
            ));
        }
    }

    // Nothing the list names is part of the kernel: each one is a module
    // of its own or not built at all (cramfs, today), and either way the
    // kernel refuses it by name.
    let built_in: Vec<&String> = blocked
        .iter()
        .filter(|module| in_the_kernel.contains(module))
        .collect();
    if !built_in.is_empty() {
        return Err(format!(
            "built into the kernel, where nothing refuses them: {built_in:?}"
        ));
    }

    // Nothing that needs a blocked module was left out of the list.
    let missed: Vec<&String> = graph
        .iter()
        .filter(|(module, needs)| {
            !blocked.contains(module) && needs.iter().any(|need| blocked.contains(need))
        })
        .map(|(module, _)| module)
        .collect();
    if !missed.is_empty() {
        return Err(format!(
            "these need a blocked module and are not blocked themselves: {missed:?}"
        ));
    }
    // And every module a category leaves off the command line needs one it
    // refuses there, so that the kernel refuses it with that one:
    // `modules.dep` lists every module a module needs, directly or not.
    for category in atomos_config::expectations::blocklist::BLOCKED {
        let refused: Vec<String> = category
            .refused
            .iter()
            .map(|name| name.replace('-', "_"))
            .collect();
        for needing in category.needing {
            let needing = needing.replace('-', "_");
            // A module this kernel does not build needs nothing here.
            if let Some((_, needs)) = graph.iter().find(|(module, _)| *module == needing)
                && !needs.iter().any(|need| refused.contains(need))
            {
                return Err(format!("{needing} needs none of {refused:?}: {needs:?}"));
            }
        }
    }
    Ok(())
}
