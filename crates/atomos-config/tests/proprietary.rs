// SPDX-License-Identifier: Apache-2.0

//! What is proprietary in an image (the owner, 2026-12-29,
//! D-20261229-1147-10; decision 0118 as amended): every image carries the
//! parts its hardware needs, with no switch and no question -- the
//! project's former consent refused where it is written, its warning
//! refused where it is acknowledged -- what a machine carries, real or
//! virtual, with or without hardware categories or a desktop session, and
//! what is claimed and decided of it.

mod common;

use atomos_config::schema::Config;

/// The machine `gw`, its file `source`, in a project of `blocks`.
fn on(blocks: &str, source: &str) -> Config {
    common::projects::on(blocks, source)
        .unwrap_or_else(|error| panic!("the fixture assembles:\n{}", atomos_error::said(&error)))
}

/// What the machine `gw`, its file `source`, has decided of what is
/// proprietary in its image: what it carries, and why.
fn proprietary_decided(source: &str) -> (String, String) {
    atomos_config::decisions::derive(&on("", source))
        .into_iter()
        .find(|decision| decision.about == "proprietary")
        .map(|decision| (decision.decided, decision.because))
        .expect("decided")
}

/// Why every decision of it says it is carried: the owner's words, and the
/// manual's page that names each part.
const BECAUSE: &str = "every image carries the proprietary parts its hardware needs, and building \
                       it agrees to their terms (manual/src/concepts/what-is-not-free.md)";

/// Requirement: the project's former consent is no key any more and is
/// refused at its line, naming the decision, whatever is written under it;
/// in a machine's file it was never a key. Technique: equivalence classes of
/// the value written. Oracle: the removal's reason (decision 0082: nothing
/// is translated before 1.0).
#[test]
fn a_project_that_writes_proprietary_is_refused_at_its_line_naming_the_decision() {
    for written in ["true", "false", "yes"] {
        let source = format!(
            "name: gw\nproprietary: {written}\nmachines:\n  - name: gw\n    instances: one\n"
        );
        let Err(error) = atomos_config::project::read(atomos_config::project::FILE, &source) else {
            panic!("proprietary: {written} taken");
        };
        let said = atomos_error::said(&error);
        for part in [
            "proprietary is no key any more",
            "every image carries the proprietary parts its hardware needs",
            "manual/src/concepts/what-is-not-free.md",
            "2026-12-29",
            "decision 0118",
            "Take it out",
        ] {
            assert!(said.contains(part), "{written}: {part}: {said}");
        }
        assert!(said.contains(":2:"), "{written}: at its line: {said}");
    }
    let Err(error) = atomos_config::project::image("gw.atomos.yaml", "proprietary: true\n") else {
        panic!("a machine's own consent taken");
    };
    assert!(
        error.to_string().contains("proprietary"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Requirement: an acknowledgement of the former warning answers nothing
/// and is refused, saying why. Technique: one case. Oracle: the removed
/// finding's reason.
#[test]
fn an_acknowledgement_of_proprietary_left_out_is_refused_as_raised_no_more() {
    let refused = common::projects::on(
        "acknowledge:\n  - warning: proprietary-left-out\n    because: the foundation admits \
         free software alone\n",
        "",
    )
    .expect_err("an acknowledgement of nothing");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("\"proprietary-left-out\" is raised no more: no project leaves out"),
        "{said}"
    );
    assert!(said.contains("D-20261229-1147-10"), "{said}");
}

/// Requirement: every real machine carries both vendors' microcode and the
/// firmware its drivers ask for, claimed as the image's own: the firmware
/// by the record the kernel step lays (roadmap M24.15). Technique: one case per
/// target. Oracle: decision 0118 as amended.
#[test]
fn a_real_machine_carries_its_microcode_and_firmware_and_a_virtual_one_neither() {
    let real = on("", "target: installation\n");
    assert!(atomos_config::proprietary::microcode_and_firmware(&real));
    let claims: Vec<String> = atomos_config::expectations::derive(&real)
        .into_iter()
        .filter(|claim| claim.id.starts_with("base:"))
        .map(|claim| {
            format!(
                "{} {} {:?} {}",
                claim.id,
                claim.origin.field(),
                claim.origin.line(),
                claim.origin.in_project()
            )
        })
        .collect();
    assert_eq!(
        claims,
        [
            "base:microcode/revision base None false",
            "base:firmware target Some(1) false",
            "base:microcode/intel base None false",
            "base:microcode/amd base None false",
        ],
        "the firmware said at the machine's target, which every real machine lays some of"
    );
    let virtual_machine = on("", "target: vm\n");
    assert!(!atomos_config::proprietary::microcode_and_firmware(
        &virtual_machine
    ));
    let claimed: Vec<String> = atomos_config::expectations::derive(&virtual_machine)
        .into_iter()
        .filter(|claim| claim.id.starts_with("base:"))
        .map(|claim| String::from(claim.id))
        .collect();
    assert_eq!(claimed, ["base:microcode/revision"]);
    assert_eq!(
        proprietary_decided("target: vm\n"),
        (
            "nothing proprietary".to_owned(),
            format!(
                "a virtual machine's processor runs the microcode its host loads, its hardware \
                 needs no firmware and nothing on it decodes media; {BECAUSE}"
            )
        )
    );
}

/// Requirement: a `vm` target carries no firmware, whatever hardware
/// category it names (Q-466: "a `vm` target carries none"). Technique:
/// equivalence partitioning -- a category of each kind. Oracle: Q-466's
/// words: no firmware laid and no record claimed.
#[test]
fn a_virtual_machine_lays_and_claims_no_firmware_whatever_category_it_names() {
    // A site whose zone settles its country, which a radio needs.
    let blocks = "sites:\n  - name: here\n    timezone: Europe/Vienna\n";
    let config = on(
        blocks,
        "target: vm\nhardware: [amd_graphics, wifi, bluetooth, audio]\n",
    );
    assert!(!atomos_config::expectations::firmware_laid(&config));
    assert!(!atomos_config::proprietary::microcode_and_firmware(&config));
    assert!(
        atomos_config::expectations::derive(&config)
            .iter()
            .all(|claim| claim.id != "base:firmware")
    );
    let real = on(blocks, "hardware: [wifi]\n");
    assert!(atomos_config::expectations::firmware_laid(&real));
}

/// Requirement: `atomos validate` says what each machine carries of what is
/// proprietary, part by part, and why. Technique: decision table over the
/// target, the hardware categories and a desktop session. Oracle: the
/// owner's words and the categories' parts.
#[test]
fn what_a_machine_carries_is_decided_part_by_part() {
    assert_eq!(
        proprietary_decided(""),
        (
            "both vendors' processor microcode, loaded early; the general firmware".to_owned(),
            BECAUSE.to_owned()
        )
    );
    assert_eq!(
        proprietary_decided("hardware: [intel_graphics, audio]\n").0,
        "both vendors' processor microcode, loaded early; the general firmware; the firmware of \
         intel_graphics, audio; hardware video decoding through VA-API, H.264 and HEVC among it"
    );
    // A virtual machine that names a graphics category carries its
    // decoding, and no firmware and no microcode: a `vm` target carries
    // none (Q-466).
    assert_eq!(
        proprietary_decided("target: vm\nhardware: [amd_graphics]\n").0,
        "hardware video decoding through VA-API, H.264 and HEVC among it"
    );
    // A desktop session's apps play through GStreamer's sets of codecs
    // under patent pools, and its pages open in Chromium with its own --
    // on a virtual machine too.
    assert_eq!(
        proprietary_decided(
            "target: vm\nusers:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
             desktop:\n  users: [ada]\n"
        ),
        (
            "GStreamer's bad, ugly and libav sets for the desktop session's apps, H.264, HEVC \
             and AAC among them; Chromium, built with H.264 and AAC"
                .to_owned(),
            BECAUSE.to_owned()
        )
    );
    // A kiosk that shows a page shows it in Chromium; one that runs a
    // command carries no browser.
    assert_eq!(
        proprietary_decided(
            "target: vm\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
             url: https://example.org/\n"
        )
        .0,
        "Chromium, built with H.264 and AAC"
    );
    assert_eq!(
        proprietary_decided(
            "target: vm\nusers:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
             command: [/usr/bin/top]\n  display: text\n"
        )
        .0,
        "nothing proprietary"
    );
}

/// Requirement: a kiosk shows a page, in Chromium with its codecs, in every
/// project. Technique: one case. Oracle: the removed refusal of a page.
#[test]
fn a_kiosk_shows_a_page_in_every_project() {
    let kiosk = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
                 https://example.org/\n";
    assert!(
        common::projects::on("", kiosk).is_ok(),
        "{}",
        common::projects::on("", kiosk)
            .err()
            .map_or_else(String::new, |error| atomos_error::said(&error))
    );
}
