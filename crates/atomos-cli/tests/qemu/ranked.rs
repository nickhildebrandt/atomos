// SPDX-License-Identifier: Apache-2.0

//! Which UKI systemd-boot starts, stage 3 (decision 0078, amended
//! 2026-12-23; decision 0067, amended 2026-12-24): every UKI says its own
//! version in its signed `.osrel` -- `IMAGE_VERSION`, the moment of its
//! inputs, the first field systemd-boot 257 takes an entry's version from --
//! and systemd-boot ranks the entries as its `boot_entry_compare` does: one
//! with no tries left last; then by the version, the newest first, never by
//! `VERSION_ID`, the release of atomos that built the image, which a later
//! moment's image may say lower; then by the entry's ID, its file's name
//! without the boot counter, the latest first; and only between entries of
//! one ID that both count their boots by the tries left and done. Two
//! entries of one ID of which one counts nothing are equal to it, and keep
//! the order the ESP's directory lists them in: its sort is stable.
//!
//! Two UKIs of one build on one ESP, each signed with the build's db key,
//! which the firmware enrols: the image's own and a copy, each named, and
//! with its `.osrel`'s `IMAGE_VERSION` and `VERSION_ID` written, as the case
//! says, and its signed command line told apart by one word after the
//! image's own. Which one systemd-boot started is the word the kernel was
//! handed -- systemd-boot's own choice, as `atomos-init` says it on the
//! serial console, never a list of the menu's. The machine is stopped there:
//! `atomos-init` refuses a command line beyond the image's own, and what it
//! would start is not the case.
//!
//! Each case is the oracle of atomos's one model of that menu,
//! `atomos_image::boot_entries` (roadmap M9.84): what the model ranks first
//! of the ESP as the disk holds it is held to what systemd-boot started.

use std::path::{Path, PathBuf};

use atomos_image::uki::{self, Payload, Section};
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::building::{
    SIGNED_CONFIGURATION, around_with, built, enrolled_firmware, output, shipped, signed_as_built,
};
use crate::acceptance::slots::on_the_esp;
use crate::acceptance::vm::changed_in_its_project;

/// What each UKI's command line says after the image's own: this, and the
/// word the UKI is told apart by.
const TOLD: &str = "atomos.ranked=";

/// A moment later than any build's: the version the copy says, where it is
/// the later.
const LATER: &str = "20991231T2359Z";

/// A moment earlier than any build's: the version the copy says, where it
/// is written to rank lower.
const EARLIER: &str = "19700101T0000Z";

/// What stands for the build's own version in a name a case gives.
const BUILT: &str = "{built}";

/// What stands for the build's own version in lower case in a name a case
/// gives.
const BUILT_LOWER: &str = "{built:lower}";

/// One UKI on the ESP, as a case writes it: its name below `EFI/Linux` --
/// [`BUILT`] the build's version -- what its `.osrel` says, `IMAGE_VERSION`
/// (the image's own version where none is given) and `VERSION_ID`, and the
/// word its command line is told apart by.
struct Written<'a> {
    name: &'a str,
    image_version: Option<&'a str>,
    version_id: &'a str,
    word: &'a str,
}

/// An ESP as a case lays it out: the image's own UKI, and its copy beside
/// it; and whether the copy comes first in the directory, the image's own
/// moved after it.
struct Pair<'a> {
    own: Written<'a>,
    copy: Written<'a>,
    copy_first: bool,
}

#[test]
fn of_two_ukis_the_later_moment_built_by_the_earlier_release_is_the_one_systemd_boot_starts() {
    // Requirement: decision 0078 as amended 2026-12-23 -- systemd-boot
    // ranks the UKIs by the `.osrel`'s `IMAGE_VERSION`, the moment; an
    // image of a later moment built by an earlier release starts first.
    // Technique: equivalence partition, the release and the moment ranked
    // against each other. Oracle: systemd-boot itself, by the command line
    // it handed the kernel.
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built}.efi",
            image_version: None,
            version_id: "9",
            word: "built",
        },
        copy: Written {
            name: "atomos_20991231T2359Z.efi",
            image_version: Some(LATER),
            version_id: "1",
            word: "later",
        },
        copy_first: false,
    });
    assert_eq!(started, "later", "the UKI of the later moment");
}

#[test]
fn a_uki_named_later_whose_osrel_says_an_earlier_moment_is_not_the_one_systemd_boot_starts() {
    // The breaker of the test above: the later moment written so that it
    // ranks lower -- the copy's name the later, its `.osrel` the earlier
    // moment -- and the other starts. systemd-boot goes by the `.osrel`
    // before the name, so the ranking above is the moment's.
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built}.efi",
            image_version: None,
            version_id: "1",
            word: "built",
        },
        copy: Written {
            name: "atomos_20991231T2359Z.efi",
            image_version: Some(EARLIER),
            version_id: "9",
            word: "renamed",
        },
        copy_first: false,
    });
    assert_eq!(
        started, "built",
        "the UKI whose .osrel says the later moment"
    );
}

#[test]
fn of_two_ukis_of_one_moment_the_later_name_starts_though_it_counts_its_boots() {
    // Requirement: decision 0067 as amended 2026-12-24 -- of two entries of
    // one version systemd-boot 257 starts the later ID first, whether it
    // counts its boots or not (`boot_entry_compare`: the ID before the
    // count). Technique: equivalence partition, the counted one the later
    // name. Oracle: systemd-boot itself.
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built}.efi",
            image_version: None,
            version_id: "1",
            word: "uncounted",
        },
        copy: Written {
            name: "atomos_20991231T2359Z+3.efi",
            image_version: None,
            version_id: "1",
            word: "counted",
        },
        copy_first: false,
    });
    assert_eq!(started, "counted", "the later name, counting its boots");
}

#[test]
fn of_two_ukis_of_one_moment_the_later_name_starts_though_the_other_counts_none() {
    // The partition beside the test above: the uncounted one the later
    // name, the image's own counting its boots -- the later name starts
    // again, so the count decides nothing between two names.
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built}+3.efi",
            image_version: None,
            version_id: "1",
            word: "counted",
        },
        copy: Written {
            name: "atomos_20991231T2359Z.efi",
            image_version: None,
            version_id: "1",
            word: "uncounted",
        },
        copy_first: false,
    });
    assert_eq!(started, "uncounted", "the later name, counting none");
}

#[test]
fn of_one_version_and_name_counted_and_uncounted_the_uncounted_starts_in_either_order() {
    // Requirement: decision 0067 as amended 2026-12-24 -- of one name as
    // atomos writes it, its moment's `T` and `Z` upper case, the entry that
    // counts no boots starts before the one that does, wherever the ESP's
    // directory lists it: systemd-boot 257 folds an entry's ID to lower
    // case, and writes it anew from the file's name, its case kept, where
    // it strips a boot counter (`boot_entry_parse_tries`), so the two IDs
    // differ, and the lower-case one compares later and ranks first. The
    // pair a machine holds where a rename of the version that runs was cut
    // short. Technique: equivalence partition, both orders of the
    // directory. Oracle: systemd-boot itself.
    for copy_first in [false, true] {
        let started = started_of(&Pair {
            own: Written {
                name: "atomos_{built}.efi",
                image_version: None,
                version_id: "1",
                word: "uncounted",
            },
            copy: Written {
                name: "atomos_{built}+3.efi",
                image_version: None,
                version_id: "1",
                word: "counted",
            },
            copy_first,
        });
        assert_eq!(started, "uncounted", "the copy listed first: {copy_first}");
    }
}

#[test]
fn of_one_lower_case_name_counted_and_uncounted_the_first_the_directory_lists_starts() {
    // The breaker of the test above: the same pair under a name all lower
    // case, whose two IDs are equal -- `boot_entry_compare` returns nought
    // where either counts no boots, and its stable sort leaves them as the
    // ESP's directory lists them. It tells that the case of the name, not
    // the count, put the uncounted first above. Technique: equivalence
    // partition, both orders of the directory. Oracle: systemd-boot itself.
    for (copy_first, first) in [(false, "uncounted"), (true, "counted")] {
        let started = started_of(&Pair {
            own: Written {
                name: "atomos_{built:lower}.efi",
                image_version: None,
                version_id: "1",
                word: "uncounted",
            },
            copy: Written {
                name: "atomos_{built:lower}+3.efi",
                image_version: None,
                version_id: "1",
                word: "counted",
            },
            copy_first,
        });
        assert_eq!(started, first, "the one the directory lists first");
    }
}

#[test]
fn of_one_version_one_with_no_tries_left_starts_after_the_uncounted_though_listed_first() {
    // Requirement: decision 0067 -- an entry with no tries left is ranked
    // last, before anything else is compared: a version that failed its
    // three tries never starts before the one it falls back to. Technique:
    // boundary, no tries left; the spent one listed first and the later
    // name, both in lower case, so that the directory, the name and the
    // case of the IDs each rank it first, and the tries alone rank it
    // last. Oracle: systemd-boot itself.
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built:lower}.efi",
            image_version: None,
            version_id: "1",
            word: "uncounted",
        },
        copy: Written {
            name: "atomos_20991231t2359z+0-3.efi",
            image_version: None,
            version_id: "1",
            word: "spent",
        },
        copy_first: true,
    });
    assert_eq!(started, "uncounted", "the one with tries left");
}

/// Verifies: REQ-BOOT-216. Technique: scenario. Oracle: observation.
#[test]
fn atomos_test_of_a_disk_of_two_versions_tests_the_one_systemd_boot_starts() {
    // roadmap M9.84 -- `atomos test` of a disk lays its test
    // image over the UKI systemd-boot starts, as a machine that was updated
    // holds them: the version that ran, uncounted, and the newer one put in
    // place on trial, `+3-0`. Before M9.84 it laid it over the uncounted
    // one, ranked above every version, and the firmware started the newer
    // one, untested. Technique: scenario, the disk an update leaves.
    // Oracle: the run passes only where the image that boots is its test
    // image -- the newer one's, the one systemd-boot starts -- whose daemon
    // answers its claims.
    let at = workspace();
    let configuration = changed_in_its_project(&at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(&at, &configuration.display().to_string(), false, None);
    let built_uki = std::fs::read(output(&at, "efi")).expect("the UKI");
    // The version that ran before, a moment earlier than the build's: the
    // build's test image saying that moment, signed, so that it would start
    // and be told apart were it the one started.
    let tested = atomos_test_image::tested(
        &built_uki,
        &atomos_test_image::fitting::TestFitting::alone(
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        ),
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    let before = signed_as_built(
        &at,
        &restated(
            &tested,
            &Written {
                name: "atomos_19700101T0000Z.efi",
                image_version: Some(EARLIER),
                version_id: "1",
                word: "before",
            },
        ),
    );
    let kept = at.join("before.efi");
    std::fs::write(&kept, &before).expect("the version before kept beside the disk");
    let disk = at.join("updated.qcow2");
    around_with(&disk, &built_uki, &output(&at, "efi"), &[]);
    // The build's record beside the disk, as `atomos test` asks of one.
    std::fs::copy(
        output(&at, "manifest.json"),
        at.join("updated.manifest.json"),
    )
    .expect("the record beside the disk");
    let images = atomos_image::disk::BOOT_IMAGES;
    let version = atomos_engine::manifest::version(
        &std::fs::read_to_string(output(&at, "manifest.json")).expect("the record"),
    )
    .expect("a record that names its version");
    let newer = format!("{images}/atomos_{version}+3-0.efi");
    on_the_esp(
        &disk,
        &[
            (
                "/usr/bin/mmove",
                vec![
                    format!("::/{}", atomos_image::disk::boot_image(&version)),
                    format!("::/{newer}"),
                ],
            ),
            (
                "/usr/bin/mcopy",
                vec![
                    kept.display().to_string(),
                    format!("::/{images}/atomos_19700101T0000Z.efi"),
                ],
            ),
        ],
    );
    let esp = atomos_image::read::esp(&disk).expect("the disk's ESP");
    assert_eq!(esp.started().expect("one UKI started"), newer);
    let keys = at.join("keys").display().to_string();
    let (said, passed) = crate::acceptance::atomos_test::atomos_test_told(
        &disk,
        &at,
        &[
            "--keys",
            &keys,
            "--leave-out",
            "breaking",
            "--leave-out",
            "disk",
            "--leave-out",
            "delay",
            "--leave-out",
            "loss",
        ],
        &[],
    );
    assert!(
        passed,
        "the newer version's test image did not answer:\n{said}"
    );
    assert!(said.contains("Test passed"), "{said}");
}

/// The test image of [`SIGNED_CONFIGURATION`], built into a workspace of
/// its own, on a disk whose ESP holds it twice, laid out as `pair` says,
/// started on the firmware that enrols the build's db key: the word of the
/// one systemd-boot started.
fn started_of(pair: &Pair<'_>) -> String {
    let at = workspace();
    let (disk, ranked_first) = laid_out(&at, pair);
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            disks: vec![booted_from(&disk)],
            ..described(&at)
        },
    );
    let words = [pair.own.word, pair.copy.word];
    let said = plain(&machine.waiting_for(
        "a kernel handed a UKI's line",
        Timeout::Boot.duration(),
        |said| word_told(&plain(said)).is_some_and(|word| words.contains(&word)),
    ));
    let started = word_told(&said)
        .unwrap_or_else(|| panic!("no kernel was handed a UKI's line:\n{}", tail(&said)))
        .to_owned();
    assert_eq!(
        ranked_first, started,
        "atomos_image::boot_entries ranks first the UKI systemd-boot started"
    );
    started
}

/// The disk of `pair` in `at`: the image built, each of its two UKIs
/// restated and signed, written around the build and named on its ESP as
/// `pair` says, and listed by the ESP's directory in the order it says --
/// held to it as the ESP is read back; and the word of the UKI atomos's
/// model of systemd-boot's menu ranks first of that ESP.
fn laid_out<'a>(at: &Path, pair: &Pair<'a>) -> (PathBuf, &'a str) {
    let configuration = changed_in_its_project(at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(at, &configuration.display().to_string(), false, None);
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let version = atomos_engine::manifest::version(&record)
        .unwrap_or_else(|| panic!("a record that names its version: {record}"));
    let tested = atomos_test_image::tested(
        &std::fs::read(output(at, "efi")).expect("the UKI"),
        &atomos_test_image::fitting::TestFitting::alone(
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        ),
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    let place = |name: &str| {
        format!(
            "{}/{}",
            atomos_image::disk::BOOT_IMAGES,
            name.replace(BUILT_LOWER, &version.to_ascii_lowercase())
                .replace(BUILT, &version)
        )
    };
    let (own, copy) = (place(pair.own.name), place(pair.copy.name));
    let first = signed_as_built(at, &restated(&tested, &pair.own));
    let second = signed_as_built(at, &restated(&tested, &pair.copy));
    let disk = at.join("ranked.qcow2");
    let kept = at.join("copy.efi");
    std::fs::write(&kept, &second).expect("the copy kept beside the disk");
    // The image's own under the build's version's name, as the disk is
    // written. Then the directory made again, both written into it in the
    // case's order: FAT appends an entry to a directory with no gap, and a
    // rename to a longer name moves an entry to the end, so a directory
    // made anew is the one order a test can say.
    around_with(&disk, &first, &output(at, "efi"), &[]);
    let built_as = place("atomos_{built}.efi");
    let aside = "::/own.efi".to_owned();
    let own_in = ("/usr/bin/mmove", vec![aside.clone(), format!("::/{own}")]);
    let copy_in = (
        "/usr/bin/mcopy",
        vec![kept.display().to_string(), format!("::/{copy}")],
    );
    let mut steps = vec![
        ("/usr/bin/mmove", vec![format!("::/{built_as}"), aside]),
        (
            "/usr/bin/mrd",
            vec![format!("::/{}", atomos_image::disk::BOOT_IMAGES)],
        ),
        (
            "/usr/bin/mmd",
            vec![format!("::/{}", atomos_image::disk::BOOT_IMAGES)],
        ),
    ];
    if pair.copy_first {
        steps.extend([copy_in, own_in]);
    } else {
        steps.extend([own_in, copy_in]);
    }
    on_the_esp(&disk, &steps);
    let esp = atomos_image::read::esp(&disk).expect("the disk's ESP");
    let listed: Vec<String> = esp
        .files
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .filter(|name| name.starts_with(&atomos_image::disk::BOOT_IMAGES.to_ascii_lowercase()))
        .collect();
    let expected: Vec<String> = if pair.copy_first {
        vec![copy.to_ascii_lowercase(), own.to_ascii_lowercase()]
    } else {
        vec![own.to_ascii_lowercase(), copy.to_ascii_lowercase()]
    };
    assert_eq!(listed, expected, "the order the ESP's directory lists");
    let first = esp
        .menu()
        .into_iter()
        .next()
        .expect("an entry systemd-boot makes of the ESP");
    let named = |path: &str| {
        path.rsplit_once('/')
            .is_some_and(|(_, file)| file == first.file)
    };
    let ranked_first = if named(&own) {
        pair.own.word
    } else {
        assert!(named(&copy), "{} is neither UKI laid", first.file);
        pair.copy.word
    };
    (disk, ranked_first)
}

/// The word after [`TOLD`] where the serial console first says one whole:
/// the kernel's command line as the started UKI handed it.
fn word_told(said: &str) -> Option<&str> {
    let (_, after) = said.split_once(TOLD)?;
    let end = after.find(char::is_whitespace)?;
    Some(&after[..end])
}

/// `tested`, a test image, laid out again with its `.osrel`'s
/// `IMAGE_VERSION` and `VERSION_ID` as `written` says and its command line
/// told by `written`'s word -- every other section of its base its own,
/// byte for byte; its profiles and its policy are given it again as it is
/// signed ([`signed_as_built`]).
fn restated(tested: &[u8], written: &Written<'_>) -> Vec<u8> {
    let carried = |section: Section| {
        uki::carried(tested, section)
            .unwrap_or_else(|why| panic!("the test image's {}: {why}", section.word()))
    };
    let release = std::str::from_utf8(carried(Section::OsRelease)).expect("an os-release of text");
    let mut said = (false, false);
    let release: String = release
        .lines()
        .map(|line| {
            if let Some(own) = line.strip_prefix("IMAGE_VERSION=") {
                said.0 = true;
                format!("IMAGE_VERSION={}\n", written.image_version.unwrap_or(own))
            } else if line.starts_with("VERSION_ID=") {
                said.1 = true;
                format!("VERSION_ID={}\n", written.version_id)
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    assert_eq!(said, (true, true), "the image's os-release:\n{release}");
    let line = std::str::from_utf8(carried(Section::Cmdline)).expect("a command line of text");
    let line = format!("{} {TOLD}{}", line.trim_end(), written.word);
    let payloads: Vec<Payload<'_>> = [
        Section::OsRelease,
        Section::Cmdline,
        Section::Uname,
        Section::Claims,
        Section::Networks,
        Section::World,
        Section::Breakers,
        Section::Linux,
    ]
    .into_iter()
    .map(|section| Payload {
        section,
        data: match section {
            Section::OsRelease => release.as_bytes(),
            Section::Cmdline => line.as_bytes(),
            _ => carried(section),
        },
    })
    .collect();
    let stub = uki::stub_of(tested).expect("the test image's stub");
    let (mut image, open) =
        uki::open(&stub, &payloads, Section::Initrd, &[]).expect("the image laid out");
    image.extend_from_slice(carried(Section::Initrd));
    open.close(image).expect("the image closed")
}
