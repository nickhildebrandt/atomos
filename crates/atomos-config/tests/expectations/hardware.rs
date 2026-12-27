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
        users:
          - name: ada
            service: false
    "});
    let ids: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for expected in [
        "hardware:amd_graphics/installed",
        "hardware:audio/installed",
        // The sound server is the media stack's, which a sound card brings
        // for each person (decision 0220).
        "media:sound/starts_for_a_person/ada",
    ] {
        assert!(ids.contains(expected), "missing {expected} from {ids:?}");
    }
    assert!(!ids.contains("hardware:audio/starts_for_a_user"), "{ids:?}");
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
        "hardware: [wifi, intel_graphics, nvidia_graphics, amd_graphics, audio]\n",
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
        ("hardware:audio/installed", "alsa-ucm-conf"),
        ("hardware:wifi/installed", "wpasupplicant"),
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

#[test]
fn a_wireless_card_claims_that_a_member_of_netdev_may_not_call_its_supplicant() {
    // Decision 0243, point 9: what drives the radio alone calls the
    // supplicant on the system bus -- never a member of `netdev`, as
    // Debian's policy has it. Asked as such a process, of nobody's: the bus's
    // refusal, as `busctl` says it of any bus, is the answer asked for.
    let told = claims_on(
        "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [audio, wifi]\n",
    );
    let claim = told
        .iter()
        .find(|expectation| expectation.id == "hardware:wifi/supplicant_callers")
        .expect("the callers' claim");
    assert_eq!(claim.level, atomos_config::expectations::Level::Three);
    assert_eq!(
        (claim.origin.field.as_str(), claim.origin.line),
        ("hardware", Some(1))
    );
    assert_eq!(
        claim.check,
        Check::CommandRefused {
            argv: [
                "setpriv",
                "--reuid=65534",
                "--regid=65534",
                "--groups=netdev",
                "busctl",
                "--system",
                "--timeout=5",
                "call",
                "fi.w1.wpa_supplicant1",
                "/fi/w1/wpa_supplicant1",
                "org.freedesktop.DBus.Properties",
                "Get",
                "ss",
                "fi.w1.wpa_supplicant1",
                "Interfaces",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "Call failed: Access denied".to_owned(),
        }
    );
    // Broken by Debian's grant to the group written back beside atomos's
    // policy and the bus told to read it, and mended by its removal.
    assert_eq!(
        claim.breaker,
        atomos_config::expectations::Breaker::Commands {
            breaks: "printf '%s\\n' '<busconfig><policy group=\"netdev\"><allow \
                     send_destination=\"fi.w1.wpa_supplicant1\"/></policy></busconfig>' > \
                     /etc/dbus-1/system.d/zz-atomos-broken.conf && systemctl reload dbus.service"
                .to_owned(),
            mends: "rm /etc/dbus-1/system.d/zz-atomos-broken.conf && systemctl reload \
                    dbus.service"
                .to_owned(),
        }
    );
}
