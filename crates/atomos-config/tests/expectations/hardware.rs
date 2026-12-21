// SPDX-License-Identifier: Apache-2.0

//! The hardware a machine is said to have, and what each category claims.

use std::collections::BTreeSet;

use atomos_config::expectations::Check;
use indoc::indoc;

use super::common::claims::{claims, claims_on};

#[test]
fn a_hardware_category_claims_what_can_be_asked_of_a_machine_without_the_hardware() {
    // The line worth holding: the image is tested in a virtual machine with no
    // graphics card, no sound card and no wireless card in it, so every claim
    // here is about what is *in* the image and settled about it. A claim that a
    // GPU works would fail on every run for the right reason, which is the same
    // as not being read.
    let expectations = claims(indoc! {"
        hardware: [amd_graphics, audio]
    "});
    let ids: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for expected in [
        "hardware:amd_graphics/installed",
        "hardware:audio/installed",
        "hardware:audio/starts_for_a_user",
    ] {
        assert!(ids.contains(expected), "missing {expected} from {ids:?}");
    }
    // Nothing is written down to load early any more: that existed only for
    // the module lock, and the lock is gone (§12, Q-064).
    assert!(!ids.iter().any(|id| id.ends_with("loads_before_the_lock")));

    // And the claim points at the line the category was written on, so a
    // failure names the declaration rather than only the package (§6).
    let installed = expectations
        .iter()
        .find(|expectation| expectation.id == "hardware:amd_graphics/installed")
        .expect("the claim");
    assert_eq!(installed.origin.field, "hardware");
    assert_eq!(installed.origin.line, Some(1));
}

#[test]
fn every_hardware_category_claims_that_its_own_keystone_package_is_installed() {
    // One claim per category, and the package chosen is in each case the one the
    // category would be useless without -- so a category that silently installed
    // nothing would be caught by the machine rather than by a reader.
    let expectations = claims_on(
        "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [wifi, intel_graphics, nvidia_graphics, amd_graphics, audio, bluetooth]\n",
    );

    let claimed = |id: &str| {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is missing"));
        match &claim.check {
            Check::CommandOutputContains { argv, .. } => argv.last().cloned().unwrap_or_default(),
            Check::FileContains { needle, .. } => needle.clone(),
            other => panic!("{id} is {other:?}"),
        }
    };

    for (id, expected) in [
        ("hardware:amd_graphics/installed", "firmware-amd-graphics"),
        (
            "hardware:intel_graphics/installed",
            "firmware-intel-graphics",
        ),
        (
            "hardware:nvidia_graphics/installed",
            "firmware-nvidia-graphics",
        ),
        ("hardware:audio/installed", "pipewire"),
        ("hardware:wifi/installed", "wpasupplicant"),
        ("hardware:bluetooth/installed", "bluez"),
    ] {
        // The package's paragraph in the image's list, by its name whole.
        assert_eq!(claimed(id), format!("Package: {expected}\n"), "for {id}");
    }
}

#[test]
fn choosing_nvidia_no_longer_forbids_the_proprietary_driver() {
    // The owner lifted the hard block (Q-065) and decided against offering the
    // proprietary driver (Q-072): nouveau is the only NVIDIA driver this project
    // installs, and no claim fails an image because somebody else's package put
    // `nvidia-driver` there.
    let with = claims("hardware: [nvidia_graphics]\n");
    assert!(
        !with
            .iter()
            .any(|expectation| expectation.id.contains("proprietary")),
        "no claim forbids the proprietary driver"
    );

    // Nothing is claimed about hardware nobody mentioned.
    let without = claims("");
    assert!(
        !without
            .iter()
            .any(|expectation| expectation.id.starts_with("hardware:"))
    );
}

#[test]
fn a_wireless_card_claims_the_country_the_kernel_answers() {
    // What the kernel answers, not what was written (Q-067): `iw reg get` asks
    // the regulatory core, so a database that did not load or a card that
    // ignored the hint is a failure here.
    // A zone one country keeps settles it; a zone several keep, as Berlin's
    // is Denmark's, Norway's and Sweden's too, is one the site writes.
    let told = claims_on(
        "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [wifi]\n",
    );
    let claim = told
        .iter()
        .find(|expectation| expectation.id == "hardware:wifi/country")
        .expect("the country claim");
    let Check::CommandOutputContains { argv, needle } = &claim.check else {
        panic!("a command claim");
    };
    assert_eq!(argv, &["iw", "reg", "get"]);
    assert_eq!(needle, "country AT:");

    // Where the country was written, the claim points at that line, because
    // that is where a wrong one is fixed (§6).
    let overridden = claims_on(
        "sites:\n  - name: here\n    timezone: Europe/Berlin\n    country: LI\n",
        "hardware: [wifi]\n",
    );
    let claim = overridden
        .iter()
        .find(|expectation| expectation.id == "hardware:wifi/country")
        .expect("the country claim");
    assert_eq!(
        (
            claim.origin.file(),
            claim.origin.field.as_str(),
            claim.origin.line
        ),
        ("atomos.project.yaml: ".to_owned(), "sites.country", Some(4))
    );

    // And none for a machine that has no wireless card to tell.
    let wired = claims("hardware: [audio]\n");
    assert!(
        !wired
            .iter()
            .any(|expectation| expectation.id == "hardware:wifi/country")
    );
}

// --- Bluetooth's codecs ------------------------------------------------------

/// The claim `hardware:bluetooth/codecs` of a machine with Bluetooth and a
/// sound server: its script, and its breaker's two scripts.
fn codecs_claimed() -> (String, String, String) {
    use atomos_config::expectations::Breaker;

    let claims = claims("hardware: [bluetooth, audio]\n");
    let claim = claims
        .iter()
        .find(|expectation| expectation.id == "hardware:bluetooth/codecs")
        .expect("the codecs are claimed where there is a sound server");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    let [shell, dash_c, script] = argv.as_slice() else {
        panic!("sh -c and a script: {argv:?}");
    };
    assert_eq!((shell.as_str(), dash_c.as_str()), ("sh", "-c"));
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    (script.clone(), breaks.clone(), mends.clone())
}

/// `script` run by `sh` with `/usr/lib/` meaning `root`: whether it
/// succeeded, and what it said.
fn ran_under(root: &std::path::Path, script: &str) -> (bool, String) {
    let script = script.replace("/usr/lib/", &format!("{}/", root.display()));
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(&script)
        .output()
        .expect("sh runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// A tree of `PipeWire`'s Bluetooth plugin, as Debian lays it out, with the
/// modules of `codecs` in it.
fn plugin_with(codecs: &[&str]) -> tempfile::TempDir {
    let root = tempfile::Builder::new()
        .prefix("atomos-codecs-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let modules = root.path().join("x86_64-linux-gnu/spa-0.2/bluez5");
    std::fs::create_dir_all(&modules).expect("made");
    for codec in codecs {
        std::fs::write(modules.join(format!("libspa-codec-bluez5-{codec}.so")), b"")
            .expect("written");
    }
    root
}

/// The modules Debian's `libspa-0.2-bluetooth` 1.4.2 ships, but the plugin
/// itself.
const DEBIAN_S: [&str; 8] = [
    "aptx",
    "faststream",
    "g722",
    "lc3",
    "ldac",
    "opus-g",
    "opus",
    "sbc",
];

#[test]
fn bluetooth_with_a_sound_server_claims_the_codecs_debian_builds_and_no_aac() {
    // ME-14 and DQ-21, asked of the plugin's modules as the machine lays them:
    // SBC, aptX, LDAC, LC3 and Opus there, and AAC, whose encoder Debian
    // does not build, not.
    let (script, _, _) = codecs_claimed();
    let debian = plugin_with(&DEBIAN_S);
    let (held, said) = ran_under(debian.path(), &script);
    assert!(held, "Debian's plugin holds the claim: {said}");

    let with_aac = plugin_with(&[DEBIAN_S.as_slice(), &["aac"]].concat());
    assert!(
        !ran_under(with_aac.path(), &script).0,
        "an AAC module fails it"
    );

    let without_lc3: Vec<&str> = DEBIAN_S
        .into_iter()
        .filter(|codec| *codec != "lc3")
        .collect();
    let short = plugin_with(&without_lc3);
    let (held, said) = ran_under(short.path(), &script);
    assert!(!held, "a codec missing fails it");
    assert!(said.contains("no lc3 in"), "and says which: {said}");
}

#[test]
fn the_codecs_claim_is_broken_by_moving_a_module_aside_and_mended_by_putting_it_back() {
    let (script, breaks, mends) = codecs_claimed();
    let debian = plugin_with(&DEBIAN_S);
    let (broke, said) = ran_under(debian.path(), &breaks);
    assert!(broke, "{said}");
    assert!(
        !ran_under(debian.path(), &script).0,
        "broken, the claim fails"
    );
    let (mended, said) = ran_under(debian.path(), &mends);
    assert!(mended, "{said}");
    let (held, said) = ran_under(debian.path(), &script);
    assert!(held, "mended, it holds again: {said}");
}

#[test]
fn bluetooth_without_a_sound_server_claims_no_codecs() {
    // A keyboard and a mouse need no codec: the plugin comes with a sound
    // server, and so does its claim.
    let claims = claims("hardware: [bluetooth]\n");
    assert!(
        claims
            .iter()
            .any(|expectation| expectation.id == "hardware:bluetooth/installed")
    );
    assert!(
        !claims
            .iter()
            .any(|expectation| expectation.id == "hardware:bluetooth/codecs")
    );
}

#[test]
fn bluetooth_s_daemon_is_measured_but_not_claimed_running() {
    // It starts when a controller appears, which a machine under test without
    // one never sees: held under its ceiling, as systemd measures a unit that
    // is not running too, and asked running by the acceptance test that gives
    // it a virtual controller.
    let with = claims("hardware: [bluetooth]\n");
    let measured = with
        .iter()
        .find(|expectation| expectation.id == "hardening:confined/bluetooth.service")
        .expect("measured");
    assert_eq!(
        measured.check,
        Check::CommandSucceeds {
            argv: [
                "systemd-analyze",
                "security",
                &format!(
                    "--threshold={}",
                    atomos_config::expectations::BLUETOOTH_EXPOSURE
                ),
                "bluetooth.service",
            ]
            .map(str::to_owned)
            .to_vec(),
        }
    );
    assert!(
        !with
            .iter()
            .any(|expectation| expectation.id == "hardening:running/bluetooth.service")
    );
    assert!(
        !claims("")
            .iter()
            .any(|expectation| expectation.id.ends_with("/bluetooth.service")),
        "and nothing of it without Bluetooth"
    );
}
