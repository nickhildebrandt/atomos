// SPDX-License-Identifier: Apache-2.0

//! The project's one consent for everything proprietary (the owner,
//! 2026-12-18; Q-521): written in every project, `true` or `false` and
//! nothing else; what it takes on a machine, real or virtual, with or
//! without hardware categories; what a machine goes without under
//! `false`, said as a warning at the project's line that only the
//! project's acknowledgement answers; and what is claimed and decided of
//! it.

mod common;

use atomos_config::proprietary::Parts;
use atomos_config::schema::Config;
use atomos_config::warnings::{self, Warning};

/// The machine `gw`, its file `source`, in a project of `blocks`.
fn on(blocks: &str, source: &str) -> Config {
    common::projects::on(blocks, source)
        .unwrap_or_else(|error| panic!("the fixture assembles:\n{}", atomos_error::said(&error)))
}

/// A project that takes nothing proprietary, and more of its blocks.
fn without(more: &str) -> String {
    format!("proprietary: false\n{more}")
}

/// The warning `proprietary-left-out`, where the machine raises it.
fn left_out(config: &Config) -> Option<Warning> {
    atomos_config::caveats::derive(config)
        .into_iter()
        .find(|warning| warning.id() == "proprietary-left-out")
}

#[test]
fn the_consent_is_true_or_false_and_nothing_else() {
    // YAML 1.2: `yes` is text, and a consent is a yes or no.
    for written in ["yes", "on", "y", "1", "maybe"] {
        let source = format!(
            "name: gw\nproprietary: {written}\nmachines:\n  - name: gw\n    instances: one\n"
        );
        let read = atomos_config::project::read(atomos_config::project::FILE, &source);
        let Err(atomos_config::error::Error::Parse {
            location, message, ..
        }) = read
        else {
            panic!("{written} taken as a consent: {read:?}");
        };
        assert_eq!(location.map(|at| at.line), Some(2), "{written}");
        assert!(
            message.contains("expected true or false here"),
            "{written}: {message}"
        );
    }
    // Written in a machine's file, it is no key of a machine's: the consent
    // has one home, the project (P1).
    let Err(error) = atomos_config::project::image("gw.atomos.yaml", "proprietary: true\n") else {
        panic!("a machine's own consent taken");
    };
    assert!(
        error.to_string().contains("proprietary"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_real_machine_of_a_project_that_consents_takes_its_microcode_and_firmware() {
    let config = on("proprietary: true\n", "target: installation\n");
    assert!(atomos_config::proprietary::taken(&config));
    assert_eq!(
        atomos_config::proprietary::parts(&config),
        Parts {
            microcode_and_firmware: true,
            codecs: true
        }
    );
    assert_eq!(
        atomos_config::proprietary::left_out(&config),
        Vec::<String>::new()
    );
    assert_eq!(left_out(&config), None);
    let claims: Vec<String> = atomos_config::expectations::derive(&config)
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
            "base:microcode/intel proprietary Some(1) true",
            "base:microcode/amd proprietary Some(1) true",
        ],
        "the firmware said at the machine's target, which every real machine lays some of, \
         the microcode at the project's consent, its first line"
    );
}

#[test]
fn a_virtual_machine_takes_no_microcode_or_firmware_whatever_the_project_consents_to() {
    let config = on("proprietary: true\n", "target: vm\n");
    assert!(atomos_config::proprietary::taken(&config));
    assert_eq!(
        atomos_config::proprietary::parts(&config),
        Parts {
            microcode_and_firmware: false,
            codecs: true
        },
        "a `vm` target carries no firmware (Q-466); its graphics decodes all the same"
    );
    let decided = atomos_config::decisions::derive(&config);
    let proprietary = decided
        .iter()
        .find(|decision| decision.about == "proprietary")
        .expect("decided");
    assert_eq!(proprietary.decided, "nothing proprietary");
    assert_eq!(
        proprietary.because,
        "a virtual machine's processor runs the microcode its host loads and its hardware needs \
         no firmware, so the project's `proprietary: true`, line 1 of its file, takes nothing \
         here"
    );
    // Under `false` it goes without nothing, and nothing is raised: an
    // acknowledgement of it would answer nothing.
    let config = on(&without(""), "target: vm\n");
    assert_eq!(
        atomos_config::proprietary::left_out(&config),
        Vec::<String>::new()
    );
    assert_eq!(left_out(&config), None);
}

/// Requirement: a `vm` target carries no firmware, whatever hardware
/// category it names and whatever its project consents to (Q-466: "a `vm`
/// target carries none"). Technique: equivalence partitioning -- a category
/// of each kind, under either consent. Oracle: Q-466's words: no firmware
/// laid, no record claimed, none said to be gone without.
#[test]
fn a_virtual_machine_lays_and_claims_no_firmware_whatever_category_it_names() {
    for consent in ["proprietary: true\n", "proprietary: false\n"] {
        // A site whose zone settles its country, which a radio needs.
        let blocks = format!("{consent}sites:\n  - name: here\n    timezone: Europe/Vienna\n");
        let config = on(
            &blocks,
            "target: vm\nhardware: [amd_graphics, wifi, bluetooth, audio]\n",
        );
        assert!(
            !atomos_config::expectations::firmware_laid(&config),
            "{consent}"
        );
        assert!(!atomos_config::proprietary::parts(&config).microcode_and_firmware);
        assert!(
            atomos_config::expectations::derive(&config)
                .iter()
                .all(|claim| claim.id != "base:firmware"),
            "{consent}"
        );
        assert!(
            atomos_config::proprietary::left_out(&config)
                .iter()
                .all(|part| !part.contains("firmware")),
            "{consent}"
        );
    }
    let real = on(
        "proprietary: false\nsites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [wifi]\n",
    );
    assert!(atomos_config::expectations::firmware_laid(&real));
}

#[test]
fn what_a_machine_takes_is_decided_and_said_with_the_consent_s_line() {
    let decided = |blocks: &str, source: &str| {
        atomos_config::decisions::derive(&on(blocks, source))
            .into_iter()
            .find(|decision| decision.about == "proprietary")
            .expect("decided")
    };
    let real = decided("proprietary: true\n", "");
    assert_eq!(
        real.decided,
        "both vendors' processor microcode, loaded early; the general firmware"
    );
    assert_eq!(
        real.because,
        "the project's `proprietary: true`, line 1 of its file"
    );
    let desk = decided("proprietary: true\n", "hardware: [intel_graphics, audio]\n");
    assert_eq!(
        desk.decided,
        "both vendors' processor microcode, loaded early; the general firmware; the firmware of \
         intel_graphics, audio; hardware video decoding through VA-API, H.264 and HEVC among it"
    );
    // A virtual machine that names a graphics category takes its decoding,
    // and no firmware and no microcode: a `vm` target carries none (Q-466).
    let passed = decided(
        "proprietary: true\n",
        "target: vm\nhardware: [amd_graphics]\n",
    );
    assert_eq!(
        passed.decided,
        "hardware video decoding through VA-API, H.264 and HEVC among it"
    );
    let none = decided(
        &without("sites:\n  - name: here\n    timezone: Europe/Vienna\n"),
        "hardware: [wifi]\n",
    );
    assert_eq!(none.decided, "nothing proprietary");
    assert_eq!(
        none.because,
        "the project's `proprietary: false`, line 1 of its file"
    );
}

#[test]
fn a_real_machine_of_a_project_that_takes_nothing_proprietary_is_told_what_it_goes_without() {
    let bare = on(&without(""), "");
    assert!(!atomos_config::proprietary::taken(&bare));
    assert_eq!(
        atomos_config::proprietary::parts(&bare),
        Parts {
            microcode_and_firmware: false,
            codecs: false
        }
    );
    let warning = left_out(&bare).expect("raised");
    assert_eq!(
        warning.text,
        "the project takes nothing proprietary (proprietary: false, line 1 of its file), so this \
         machine goes without processor microcode: no fix its vendor published since the \
         machine's own firmware was made is applied -- nearly every one is a published flaw of \
         the processor; the general firmware under a vendor's own terms: a network or storage \
         card whose firmware is not free stays dark"
    );
    assert_eq!(
        warning
            .at
            .as_ref()
            .map(|(field, at)| (field.as_str(), at.line)),
        Some(("proprietary", 1))
    );
    assert_eq!(
        warning.entry.kind,
        atomos_catalogue::Kind::Held,
        "held, never weighed away"
    );
    assert!(warnings::of_the_project(&bare, &warning));
    // And no microcode is claimed of it -- but its firmware is: the free
    // files a real machine lays whatever the project says, by their record.
    let claims = atomos_config::expectations::derive(&bare);
    assert!(
        claims
            .iter()
            .all(|claim| !claim.id.starts_with("base:microcode/") || claim.id.ends_with("revision"))
    );
    assert!(claims.iter().any(|claim| claim.id == "base:firmware"));

    // A machine with hardware is told of each category's firmware, and of
    // the video decoding of its graphics.
    let desk = on(
        &without("sites:\n  - name: here\n    timezone: Europe/Vienna\n"),
        "hardware: [wifi, intel_graphics]\n",
    );
    let said = atomos_config::proprietary::left_out(&desk);
    assert_eq!(said.len(), 4, "{said:?}");
    assert_eq!(
        said[2],
        "the firmware of intel_graphics, wifi (hardware) under a vendor's own terms: most \
         wireless cards, current graphics cards' acceleration and Intel's audio processors do \
         not start without it"
    );
    // In the warning's own words: what goes, and what stays.
    assert_eq!(
        said[3],
        "hardware video decoding through VA-API: Debian builds Mesa's and Intel's drivers for \
         it with H.264, HEVC and VC-1 in them, so none is installed, and the graphics card \
         decodes no video through it, AV1 and VP9 included -- while Mesa's \
         Vulkan drivers, which the category needs, still decode H.264 and H.265 through Vulkan \
         Video, which Debian builds into them, and Mesa's shared library, which OpenGL needs, \
         carries the same decoders, which no interface reaches without the VA-API and VDPAU \
         drivers"
    );
    // And it is decided as what stays.
    let decided = atomos_config::decisions::derive(&desk)
        .into_iter()
        .find(|decision| decision.about == "proprietary")
        .expect("decided");
    assert_eq!(
        decided.decided,
        "nothing proprietary but what Mesa carries: H.264 and H.265 decoded through Vulkan Video"
    );
    assert_eq!(
        decided.because,
        "the project's `proprietary: false`, line 1 of its file; Debian builds no Mesa without \
         those decoders, and a graphics card has no other drivers"
    );
    // What is claimed of a graphics card is what it still has: Mesa's.
    let claimed: Vec<String> = atomos_config::expectations::derive(&desk)
        .into_iter()
        .filter(|claim| claim.id == "hardware:intel_graphics/installed")
        .map(|claim| format!("{:?}", claim.check))
        .collect();
    assert!(claimed[0].contains("libgl1-mesa-dri"), "{claimed:?}");
    let consenting = on(
        "proprietary: true\nsites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [wifi, intel_graphics]\n",
    );
    // And with the consent the same: the card's firmware is the kernel
    // step's, claimed by its record (`base:firmware`; roadmap M24.15).
    let claimed: Vec<String> = atomos_config::expectations::derive(&consenting)
        .into_iter()
        .filter(|claim| claim.id == "hardware:intel_graphics/installed")
        .map(|claim| format!("{:?}", claim.check))
        .collect();
    assert!(claimed[0].contains("libgl1-mesa-dri"), "{claimed:?}");
}

#[test]
fn only_the_project_s_acknowledgement_answers_it_and_without_one_it_does_not_build() {
    let unacknowledged = on(&without(""), "");
    let Err(error) = warnings::acknowledged("gw.atomos.yaml", &unacknowledged) else {
        panic!("a weakening built unacknowledged");
    };
    let said = error.to_string();
    assert!(said.contains("proprietary-left-out"), "{said}");

    let acknowledged = on(
        &without(
            // The framed digest (`digest::framed`, domain "atomos finding facts") of
            // "proprietary-left-out", "", "proprietary: false; project: gw" -- the project's
            // name among the facts of a finding of its file's line -- as an independent
            // implementation (Python's hashlib over the length-prefixed fields) computes it.
            "acknowledge:\n  - warning: proprietary-left-out\n    digest: \
             4bb48bc98040db98263f5ad54b8a8238da0e1b3d8a99aed375ab1967f4ec7519\n    because: the \
             foundation admits free software alone\n",
        ),
        "",
    );
    assert!(warnings::acknowledged("gw.atomos.yaml", &acknowledged).is_ok());
    let raised = atomos_config::caveats::derive(&acknowledged);
    assert_eq!(
        warnings::answered_by_the_project(&acknowledged, &raised),
        std::collections::BTreeSet::from([("proprietary-left-out", None)])
    );
    let said = warnings::said(
        &acknowledged,
        raised,
        Some(atomos_catalogue::Known::Configuration),
    );
    assert_eq!(
        said.iter()
            .find(|said| said.warning.id() == "proprietary-left-out")
            .and_then(|said| said.because.as_deref()),
        Some("the foundation admits free software alone")
    );
}

#[test]
fn a_machine_alone_takes_what_atomos_recommends() {
    // atomos's own machine -- the prober's -- in the project it is read
    // in: the recommendation, as its site's UTC is.
    let config = atomos_config::project::alone(
        "prober.atomos.yaml",
        "prober",
        "target: vm\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(config.proprietary.value);
}

#[test]
fn a_codec_under_a_patent_pool_is_named_by_its_source_or_by_its_own_name() {
    use atomos_config::proprietary::{PATENT_POOL_BINARIES, PATENT_POOL_SOURCES, patent_pool};
    // Every package of a source named, whatever its own name.
    assert_eq!(
        patent_pool("libavcodec61", "ffmpeg"),
        Some("H.264, HEVC, VC-1 and AAC, decoded and encoded")
    );
    // A package of Mesa's by its own name; Mesa's others are not.
    assert_eq!(
        patent_pool("mesa-va-drivers", "mesa"),
        Some("Mesa's VA-API drivers, which Debian builds with H.264, HEVC and VC-1")
    );
    assert_eq!(patent_pool("libgl1-mesa-dri", "mesa"), None);
    // The royalty-free codecs are nobody's consent.
    for (name, source) in [
        ("libdav1d7", "dav1d"),
        ("libvpx9", "libvpx"),
        ("bash", "bash"),
    ] {
        assert_eq!(patent_pool(name, source), None, "{name}");
    }
    // Each list in the order of its names, each name once: one place to
    // look a name up in.
    for list in [PATENT_POOL_SOURCES, PATENT_POOL_BINARIES] {
        let names: Vec<&str> = list.iter().map(|(name, _)| *name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
    }
}

#[test]
fn a_kiosk_s_page_is_refused_where_the_project_takes_nothing_proprietary() {
    let kiosk = |shows: &str| {
        format!("users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n{shows}")
    };
    // A page is Chromium's, which Debian builds with patent-pooled codecs.
    let refused = common::projects::on(&without(""), &kiosk("  url: https://example.org/\n"))
        .expect_err("a page without consent");
    let page = atomos_error::said(&refused);
    assert!(
        page.contains(
            "a kiosk's page is shown in Chromium -- a browser Debian builds with \
             proprietary_codecs, H.264 and AAC in its own FFmpeg -- and the project takes \
             nothing proprietary (proprietary: false, line 1 of its file)"
        ),
        "{page}"
    );
    assert!(page.contains("kiosk.url"), "{page}");
    // An application needs neither on the console nor on a graphical
    // display: the atomos Desktop's compositor, which draws it, links no
    // codec (Weston's library, which linked FFmpeg, left with M22.15). And
    // a consenting project shows anything.
    for application in [
        kiosk("  command: [/usr/bin/top, -b]\n  display: text\n"),
        kiosk("  command: [/usr/bin/foot]\n  display: graphical\n"),
    ] {
        assert!(
            common::projects::on(&without(""), &application).is_ok(),
            "{application}"
        );
    }
    assert!(
        common::projects::on(
            "proprietary: true\n",
            &kiosk("  url: https://example.org/\n")
        )
        .is_ok()
    );
}

#[test]
fn a_desktop_session_s_codecs_follow_the_consent_and_are_said_either_way() {
    // Decision 0220: GStreamer's bad, ugly and libav sets, which a desktop
    // session's apps play through, are the consent's -- on a virtual
    // machine too, where nothing else is taken.
    let desktop = "target: vm\nusers:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                   desktop:\n  users: [ada]\n";
    let taken = atomos_config::decisions::derive(&on("proprietary: true\n", desktop))
        .into_iter()
        .find(|decision| decision.about == "proprietary")
        .expect("decided");
    assert_eq!(
        (taken.decided.as_str(), taken.because.as_str()),
        (
            "GStreamer's bad, ugly and libav sets for the desktop session's apps, H.264, HEVC \
             and AAC among them",
            "the project's `proprietary: true`, line 1 of its file"
        )
    );
    let config = on(&without(""), desktop);
    assert_eq!(
        atomos_config::proprietary::left_out(&config),
        [
            "the desktop session's codecs under patent pools: GStreamer's bad, ugly and libav \
             sets are not installed, so its apps play no H.264, HEVC or AAC and decode nothing \
             through the graphics card -- nor VP8, VP9 or AV1, whose decoders are FFmpeg's and \
             the bad set's, libvpx's never played through; Vorbis, Opus, FLAC and Theora play"
        ]
    );
    assert!(
        left_out(&config).is_some_and(|warning| warning.entry.kind == atomos_catalogue::Kind::Held),
        "held, never weighed away"
    );
}
