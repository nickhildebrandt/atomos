// SPDX-License-Identifier: Apache-2.0

//! Which entry systemd-boot starts, stage 3 (decision 0078, amended
//! 2026-12-23; decision 0067, amended 2026-12-24; roadmap M8.32): a
//! version is started by its system's entry in `loader/entries/`, the
//! Boot Loader Specification's first type, which names its UKI on its
//! `efi` line and says atomos's one sort key and its version
//! (`atomos_image::entries`) -- the moment of its inputs, never
//! `VERSION_ID`, the release of atomos that built the image, which a later
//! moment's image may say lower. systemd-boot ranks the entries as its
//! `boot_entry_compare` does: one with no tries left last; then by the sort
//! key; then by the version, the newest first; then by the entry's ID, its
//! file's name without the boot counter, the latest first; and only between
//! entries of one ID that both count their boots by the tries left and
//! done. Two entries of one ID of which one counts nothing are equal to it,
//! and keep the order the ESP's directory lists them in: its sort is
//! stable.
//!
//! Two entries on one ESP, each naming a UKI of one build signed with the
//! build's db key, which the firmware enrols: the image's own and a copy,
//! each entry named, and with its version written, as the case says, and
//! each UKI's signed command line told apart by one word after the image's
//! own. Which one systemd-boot started is the word the kernel was handed --
//! systemd-boot's own choice, as `atomos-init` says it on the serial
//! console, never a list of the menu's. The machine is stopped there:
//! `atomos-init` refuses a command line beyond the image's own, and what it
//! would start is not the case.
//!
//! Each case is the oracle of atomos's one model of that menu,
//! `atomos_image::boot_entries` (roadmap M9.84): what the model ranks first
//! of the ESP as the disk holds it is held to what systemd-boot started.

use std::path::{Path, PathBuf};

use atomos_image::entries::{self, Act, Entry, Version};
use atomos_image::uki::{self, Payload, Section};
use atomos_qemu::machine;
use atomos_testkit::qemu::{self, Machine, Machines, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::a_boot_of_atomos_test;
use crate::acceptance::booted::tail;
use crate::acceptance::building::{
    SIGNED_CONFIGURATION, around_with, built, enrolled_firmware, output, shipped, signed_as_built,
};
use crate::acceptance::slots::on_the_esp;
use crate::acceptance::vm::changed_in_its_project;

/// What each UKI's command line says after the image's own: this, and the
/// word the UKI is told apart by.
const TOLD: &str = "atomos.ranked=";

/// A moment later than any build's: the version the copy's entry says,
/// where it is the later.
const LATER: &str = "20991231t2359z";

/// A moment earlier than any build's: the version the copy's entry says,
/// where it is written to rank lower.
const EARLIER: &str = "19700101t0000z";

/// What stands for the build's own version in a name a case gives.
const BUILT: &str = "{built}";

/// Where the copy's UKI lies on the ESP: beside the image's own, under a
/// name no version has.
const COPY_UKI: &str = "EFI/ATOMOS/RANKED.EFI";

/// One entry on the ESP, as a case writes it: its name in `loader/entries`
/// -- [`BUILT`] the build's version -- the version it says (the image's own
/// where none is given), the word the command line of the UKI it starts
/// is told apart by, and the key it is sorted by -- `atomos`, as every
/// entry is written, but in a breaker's.
struct Written<'a> {
    name: &'a str,
    version: Option<&'a str>,
    word: &'a str,
    sort_key: &'a str,
}

/// An ESP as a case lays it out: the image's own entry, and its copy's
/// beside it; and whether the copy comes first in the directory, the
/// image's own moved after it.
struct Pair<'a> {
    own: Written<'a>,
    copy: Written<'a>,
    copy_first: bool,
}

#[test]
fn of_two_entries_the_later_moment_is_the_one_systemd_boot_starts() {
    // Requirement: decision 0078 as amended 2026-12-23 -- systemd-boot
    // ranks atomos's entries by the version each says, the moment.
    // Technique: equivalence partition, a later moment. Oracle:
    // systemd-boot itself, by the command line it handed the kernel.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built}.conf",
            version: None,
            word: "built",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy: Written {
            name: "atomos_20991231t2359z.conf",
            version: Some(LATER),
            word: "later",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy_first: false,
    });
    assert_eq!(started, "later", "the entry of the later moment");
}

#[test]
fn an_entry_named_later_whose_version_says_an_earlier_moment_is_not_the_one_systemd_boot_starts() {
    // The breaker of the test above: the later moment written so that it
    // ranks lower -- the copy's name the later, the version it says the
    // earlier moment -- and the other starts. systemd-boot goes by the
    // version before the name, so the ranking above is the moment's.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built}.conf",
            version: None,
            word: "built",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy: Written {
            name: "atomos_20991231t2359z.conf",
            version: Some(EARLIER),
            word: "renamed",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy_first: false,
    });
    assert_eq!(
        started, "built",
        "the entry whose version says the later moment"
    );
}

#[test]
fn of_two_entries_of_one_moment_the_later_name_starts_though_it_counts_its_boots() {
    // Requirement: decision 0067 as amended 2026-12-24 -- of two entries of
    // one version systemd-boot 257 starts the later ID first, whether it
    // counts its boots or not (`boot_entry_compare`: the ID before the
    // count). Technique: equivalence partition, the counted one the later
    // name. Oracle: systemd-boot itself.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built}.conf",
            version: None,
            word: "uncounted",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy: Written {
            name: "atomos_20991231t2359z+3.conf",
            version: None,
            word: "counted",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy_first: false,
    });
    assert_eq!(started, "counted", "the later name, counting its boots");
}

#[test]
fn of_two_entries_of_one_moment_the_later_name_starts_though_the_other_counts_none() {
    // The partition beside the test above: the uncounted one the later
    // name, the image's own counting its boots -- the later name starts
    // again, so the count decides nothing between two names.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built}+3.conf",
            version: None,
            word: "counted",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy: Written {
            name: "atomos_20991231t2359z.conf",
            version: None,
            word: "uncounted",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy_first: false,
    });
    assert_eq!(started, "uncounted", "the later name, counting none");
}

#[test]
fn of_one_version_and_name_counted_and_uncounted_the_first_the_directory_lists_starts() {
    // Requirement: decision 0067 as amended 2026-12-25 -- of one name as
    // atomos writes it, all in digits and small letters (REQ-BOOT-207), the
    // entry that counts no boots and the one that does have one ID:
    // systemd-boot 257 folds an entry's ID to lower case, writes it anew
    // from the file's name where it strips a boot counter
    // (`boot_entry_parse_tries`), and the name has nothing to fold.
    // `boot_entry_compare` returns nought where either counts no boots, and
    // its stable sort leaves the two as the ESP's directory lists them: the
    // count decides nothing. The pair a machine holds where a rename of the
    // version that runs was cut short, and `atomos-init` makes one of it
    // by whichever started. Technique: equivalence partition, both orders
    // of the directory. Oracle: systemd-boot itself.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    for (copy_first, first) in [(false, "uncounted"), (true, "counted")] {
        let started = started_of(&Pair {
            own: Written {
                name: "atomos_{built}.conf",
                version: None,
                word: "uncounted",
                sort_key: entries::SYSTEM_SORT_KEY,
            },
            copy: Written {
                name: "atomos_{built}+3.conf",
                version: None,
                word: "counted",
                sort_key: entries::SYSTEM_SORT_KEY,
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
    // name, so that the directory and the name each rank it first, and the
    // tries alone rank it last. Oracle: systemd-boot itself.
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let started = started_of(&Pair {
        own: Written {
            name: "atomos_{built}.conf",
            version: None,
            word: "uncounted",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy: Written {
            name: "atomos_20991231t2359z+0-3.conf",
            version: None,
            word: "spent",
            sort_key: entries::SYSTEM_SORT_KEY,
        },
        copy_first: true,
    });
    assert_eq!(started, "uncounted", "the one with tries left");
}

/// Verifies: REQ-BOOT-216. Technique: scenario. Oracle: observation.
#[test]
fn atomos_test_of_a_disk_of_two_versions_tests_the_one_systemd_boot_starts() {
    // roadmap M9.84 -- `atomos test` of a disk lays its test image over the
    // UKI systemd-boot starts, as a machine that was updated holds them:
    // the version that ran, its system entry uncounted, and the newer one
    // put in place on trial, its system entry `+3-0` (roadmap M8.32).
    // Before M9.84 it laid it over the uncounted one, and the firmware
    // started the newer one, untested. Technique: scenario, the disk an
    // update leaves. Oracle: the run passes only where the image that boots
    // is its test image -- the newer one's, the one systemd-boot starts --
    // whose daemon answers its claims.
    let _machines = qemu::declared(a_boot_of_atomos_test());
    let at = workspace();
    let configuration = changed_in_its_project(&at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(&at, &configuration.display().to_string(), false, None);
    let built_uki = std::fs::read(output(&at, "efi")).expect("the UKI");
    // The version that ran before, a moment earlier than the build's: the
    // build's test image told apart by its line, signed, so that it would
    // start and be told apart were it the one started.
    let tested = atomos_test_image::tested(
        &built_uki,
        &atomos_test_image::fitting::TestFitting::alone(
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        ),
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    let before = signed_as_built(&at, &restated(&tested, "before"));
    let earlier = Version::new(EARLIER).expect("a version");
    let kept = at.join("before.efi");
    std::fs::write(&kept, &before).expect("the version before kept beside the disk");
    let kept_entry = at.join("before.conf");
    std::fs::write(
        &kept_entry,
        entries::installed(earlier, entries::Kind::System),
    )
    .expect("its entry kept beside the disk");
    let disk = at.join("updated.qcow2");
    around_with(&disk, &built_uki, &output(&at, "efi"), &[]);
    // The build's record beside the disk, as `atomos test` asks of one.
    std::fs::copy(
        output(&at, "manifest.json"),
        at.join("updated.manifest.json"),
    )
    .expect("the record beside the disk");
    let version = atomos_engine::recorded::Head::read(
        &std::fs::read_to_string(output(&at, "manifest.json")).expect("the record"),
    )
    .ok()
    .and_then(|head| head.version().map(str::to_owned))
    .expect("a record that names its version");
    let newer = Version::new(&version).expect("a version");
    on_the_esp(
        &disk,
        &[
            (
                "/usr/bin/mmove",
                vec![
                    format!("::/{}", entries::path(newer, entries::Kind::System)),
                    format!("::/{}/atomos_{version}+3-0.conf", entries::ENTRIES),
                ],
            ),
            (
                "/usr/bin/mcopy",
                vec![
                    kept.display().to_string(),
                    format!("::/{}", atomos_image::disk::boot_image(EARLIER)),
                ],
            ),
            (
                "/usr/bin/mcopy",
                vec![
                    kept_entry.display().to_string(),
                    format!("::/{}", entries::path(earlier, entries::Kind::System)),
                ],
            ),
        ],
    );
    let esp = atomos_image::read::esp(&disk).expect("the disk's ESP");
    assert_eq!(
        esp.started().expect("one UKI started"),
        atomos_image::disk::boot_image(&version)
    );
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

/// A machine renamed between two versions, as the test laptop was: the
/// newer version's entry, put in place by an update on trial (`+3-0`) or
/// out of tries (`+0-3`), and the version before's, uncounted -- listed
/// first, as the ESP it was installed on lists it -- each sorted by
/// `atomos`, as every entry is written, or, where `by_name`, by its
/// machine's name, the new one later in the alphabet: the sort key every
/// image's UKI said before (the escape ledger's ESC-21).
fn renamed_later(newer: &'static str, by_name: bool) -> Pair<'static> {
    let key = |name: &'static str| {
        if by_name {
            name
        } else {
            entries::SYSTEM_SORT_KEY
        }
    };
    Pair {
        own: Written {
            name: newer,
            version: None,
            word: "newer",
            sort_key: key("qa-hp650g10"),
        },
        copy: Written {
            name: "atomos_19700101t0000z.conf",
            version: Some(EARLIER),
            word: "before",
            sort_key: key("laptop"),
        },
        copy_first: true,
    }
}

/// Verifies: REQ-BOOT-257. Technique: scenario. Oracle: observation. Escape: ESC-21.
#[test]
fn a_machine_renamed_later_in_the_alphabet_starts_its_newer_version_on_trial() {
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // The update of a renamed machine, its entries as atomos writes them:
    // each sorted by the one key, `atomos`, whatever the machine is named,
    // so that the version alone decides. Oracle: systemd-boot itself.
    let started = started_of(&renamed_later("atomos_{built}+3-0.conf", false));
    assert_eq!(started, "newer", "the newer version, on trial");
}

/// Verifies: REQ-BOOT-257. Technique: scenario. Oracle: observation.
#[test]
fn a_machine_renamed_later_in_the_alphabet_falls_back_to_its_version_before() {
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // The same machine once the newer version used up its tries: the
    // version before starts, second after the newer. A sort key of the
    // machine's name would start it too, so this case holds the fall back,
    // not ESC-21; its breaker is the case below. Oracle: systemd-boot
    // itself.
    let started = started_of(&renamed_later("atomos_{built}+0-3.conf", false));
    assert_eq!(
        started, "before",
        "the version before, the newer out of tries"
    );
}

/// Verifies: REQ-BOOT-257. Technique: scenario. Oracle: observation. Escape: ESC-21.
#[test]
fn a_sort_key_of_the_machine_s_name_starts_a_machine_renamed_later_on_its_version_before() {
    let _machines = qemu::declared(Machines::of(
        1,
        qemu::MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    // The breaker of the two above: each entry sorted by its machine's
    // name, as each UKI's `.osrel` sorted it before atomos wrote entries
    // of its own, which systemd-boot compares before the version -- the
    // version before starts, though the newer has its tries. Oracle:
    // systemd-boot itself.
    let started = started_of(&renamed_later("atomos_{built}+3-0.conf", true));
    assert_eq!(started, "before", "the old name's version, sorted first");
}

/// The test image of [`SIGNED_CONFIGURATION`], built into a workspace of
/// its own, on a disk whose ESP holds it twice, its two entries laid out as
/// `pair` says, started on the firmware that enrols the build's db key: the
/// word of the one systemd-boot started.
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
        "atomos_image::boot_entries ranks first the entry systemd-boot started"
    );
    started
}

/// The disk of `pair` in `at`: the image built, its UKI told by the own
/// entry's word written around the build, and the copy's UKI beside it at
/// [`COPY_UKI`]; the entries the build's layout wrote taken away, and the
/// two of `pair` written in their place, each naming its UKI, listed by the
/// ESP's directory in the order `pair` says -- held to it as the ESP is
/// read back; and the word of the entry atomos's model of systemd-boot's
/// menu ranks first of that ESP.
fn laid_out<'a>(at: &Path, pair: &Pair<'a>) -> (PathBuf, &'a str) {
    let configuration = changed_in_its_project(at, SIGNED_CONFIGURATION, |fixture| fixture);
    built(at, &configuration.display().to_string(), false, None);
    let record = std::fs::read_to_string(output(at, "manifest.json")).expect("the record");
    let version = atomos_engine::recorded::Head::read(&record)
        .unwrap_or_else(|unread| panic!("a build's record, {}: {record}", unread.why))
        .version()
        .unwrap_or_else(|| panic!("a record that names its version: {record}"))
        .to_owned();
    let tested = atomos_test_image::tested(
        &std::fs::read(output(at, "efi")).expect("the UKI"),
        &atomos_test_image::fitting::TestFitting::alone(
            &std::fs::read(shipped("atomos-testd")).expect("the daemon"),
        ),
    )
    .unwrap_or_else(|why| panic!("the image made from it for a test: {why}"));
    let named = |name: &str| format!("{}/{}", entries::ENTRIES, name.replace(BUILT, &version));
    let own_uki = atomos_image::disk::boot_image(&version);
    let (own, copy) = (named(pair.own.name), named(pair.copy.name));
    let first = signed_as_built(at, &restated(&tested, pair.own.word));
    let second = signed_as_built(at, &restated(&tested, pair.copy.word));
    let disk = at.join("ranked.qcow2");
    let kept = at.join("copy.efi");
    std::fs::write(&kept, &second).expect("the copy kept beside the disk");
    // Each entry's text kept beside the disk too, for mtools to copy in.
    let text = |written: &Written<'_>, efi: &str, file: &str| {
        let said = Version::new(written.version.unwrap_or(&version)).expect("a version");
        let path = at.join(file);
        std::fs::write(
            &path,
            entries::text(&Entry {
                act: Act::System,
                version: said,
                sort_key: written.sort_key,
                efi,
                profile: atomos_image::pcr::SYSTEM_PROFILE,
            }),
        )
        .expect("the entry kept beside the disk");
        path
    };
    let own_text = text(&pair.own, &own_uki, "own.conf");
    let copy_text = text(&pair.copy, COPY_UKI, "copy.conf");
    // The image's own UKI where the disk is written, the copy's beside it.
    // Then the directory of entries made again, both written into it in
    // the case's order: FAT appends an entry to a directory with no gap, so
    // a directory made anew is the one order a test can say.
    around_with(&disk, &first, &output(at, "efi"), &[]);
    let built_as = Version::new(&version).expect("a version");
    let mut steps = vec![(
        "/usr/bin/mcopy",
        vec![kept.display().to_string(), format!("::/{COPY_UKI}")],
    )];
    for kind in [entries::Kind::System, entries::Kind::Setup] {
        steps.push((
            "/usr/bin/mdel",
            vec![format!("::/{}", entries::path(built_as, kind))],
        ));
    }
    steps.push(("/usr/bin/mrd", vec![format!("::/{}", entries::ENTRIES)]));
    steps.push(("/usr/bin/mmd", vec![format!("::/{}", entries::ENTRIES)]));
    let own_in = (
        "/usr/bin/mcopy",
        vec![own_text.display().to_string(), format!("::/{own}")],
    );
    let copy_in = (
        "/usr/bin/mcopy",
        vec![copy_text.display().to_string(), format!("::/{copy}")],
    );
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
        .filter(|name| name.starts_with(entries::ENTRIES))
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
            .is_some_and(|(_, file)| file.eq_ignore_ascii_case(&first.file))
    };
    let ranked_first = if named(&own) {
        pair.own.word
    } else {
        assert!(named(&copy), "{} is neither entry laid", first.file);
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

/// `tested`, a test image, laid out again with its command line told by
/// `word` -- every other section of its base its own, byte for byte; its
/// profiles and its policy are given it again as it is signed
/// ([`signed_as_built`]).
fn restated(tested: &[u8], word: &str) -> Vec<u8> {
    let carried = |section: Section| {
        uki::carried(tested, section)
            .unwrap_or_else(|why| panic!("the test image's {}: {why}", section.word()))
    };
    let line = std::str::from_utf8(carried(Section::Cmdline)).expect("a command line of text");
    let line = format!("{} {TOLD}{word}", line.trim_end());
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
