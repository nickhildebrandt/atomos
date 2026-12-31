// SPDX-License-Identifier: Apache-2.0

//! An installation medium of the project (Q-324, decision 0133): every machine
//! it carries -- its system beside the ESP, its UKI, its settings and its
//! entry in systemd-boot's menu, which starts atomos Setup -- laid out in
//! either sector size, and refused where it could not start.

mod common;

use atomos_boot_disk::gpt::{self, Kind};
use atomos_boot_disk::sector::Size;
use atomos_image::disk::Error;
use atomos_image::installer::{self, Carried, Medium, Menu};
use atomos_image::verity;

use common::guid;

/// A system of `blocks` verity blocks, its bytes seeded by `seed`, and its
/// verity partition.
fn a_system(blocks: u32, seed: u32) -> (Vec<u8>, verity::Written) {
    let image: Vec<u8> = (0..blocks * 4096)
        .map(|n| u8::try_from((n + seed) % 251).expect("a byte"))
        .collect();
    let written = verity::write(&image, [7; 32]).expect("held");
    (image, written)
}

/// `machine` carried, its system `image` held by `written`: of their sizes.
fn carried<'a>(
    machine: &'a str,
    uki: &'a [u8],
    (image, written): (&[u8], &verity::Written),
) -> Carried<'a> {
    Carried {
        machine,
        uki,
        version: "20261220t0900z",
        loader: b"MZ, systemd-boot",
        settings: b"pools:\n  - pool: data\n    disks: [S1]\n",
        image: image.len() as u64,
        verity: written.partition.len() as u64,
        signed: &[],
    }
}

#[test]
fn a_medium_carries_each_machine_s_system_beside_the_esp_in_either_sector_size() {
    let (gw, gw_held) = a_system(3, 0);
    let (desk, desk_held) = a_system(5, 1);
    let machines = [
        carried("gw", b"MZ, the gateway's UKI", (&gw, &gw_held)),
        carried("desk", b"MZ, the desk's UKI", (&desk, &desk_held)),
    ];
    let menu = Menu::of(&machines).expect("each machine's version a moment");
    for sector in Size::ALL {
        let one = sector.bytes();
        let medium = Medium {
            sector,
            guid: guid(0),
            esp: guid(1),
            carried: &machines,
            menu: &menu,
            whole: None,
        };
        let laid = installer::lay_out(&medium).expect("a medium");
        let placed = laid.placed().clone();
        assert_eq!(placed, installer::place(&machines, &menu, sector));
        // The ESP a mebibyte in and a gibibyte large; each system after it,
        // a mebibyte to each part -- what they hold is a few blocks -- and its
        // verity partition where it ends.
        assert_eq!(
            placed.esp,
            ((1 << 20) / one, atomos_boot_disk::disk::ESP / one)
        );
        let mebibyte = (1 << 20) / one;
        let after = placed.esp.0 + placed.esp.1;
        assert_eq!(
            placed.systems,
            [
                [(after, mebibyte), (after + mebibyte, mebibyte)],
                [
                    (after + 2 * mebibyte, mebibyte),
                    (after + 3 * mebibyte, mebibyte)
                ],
            ],
            "in {sector} sectors"
        );
        assert_eq!(laid.bytes(), placed.sectors * one);
        assert_eq!(laid.bytes() % (1 << 20), 0, "a whole number of mebibytes");

        let extents = laid.extents();
        let at = |sector: u64| {
            extents
                .iter()
                .find(|extent| extent.at == sector * one)
                .map(|extent| extent.bytes)
        };
        // The systems are no extent: they go from their files where the
        // medium places them, never held in memory whole.
        for [image, verity] in &placed.systems {
            assert_eq!(at(image.0), None);
            assert_eq!(at(verity.0), None);
        }

        // The table, read as an update reads one: an ESP and two pairs of a
        // root and its verity, named for their place -- which are no slots,
        // so that no update writes over the other machine's system.
        let front = &extents.first().expect("the table").bytes;
        let found = gpt::read(front, sector).expect("a table");
        let held = found.held();
        let kinds: Vec<_> = held.iter().map(|held| held.kind).collect();
        assert_eq!(
            kinds,
            [
                Kind::EfiSystem,
                Kind::Root,
                Kind::RootVerity,
                Kind::Root,
                Kind::RootVerity
            ]
            .map(Kind::guid)
        );
        let names: Vec<&str> = held.iter().map(|held| held.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "EFI System",
                "medium-1",
                "medium-1-verity",
                "medium-2",
                "medium-2-verity"
            ]
        );
        assert_eq!(
            atomos_boot_disk::disk::slots(&found),
            None,
            "a medium has no slots"
        );
    }
}

/// `medium` laid out, written to `path` as `atomos installer write` writes
/// it, and its ESP read back.
fn written_and_read(medium: &Medium<'_>, path: &std::path::Path) -> atomos_image::read::Esp {
    let laid = installer::lay_out(medium).expect("a medium");
    let extents = laid.extents();
    let mut file = std::fs::File::create(path).expect("a file");
    atomos_image::raw::write(
        &atomos_image::sparse::Disk {
            sectors: laid.bytes() / atomos_image::sparse::SECTOR,
            extents: &extents,
        },
        &mut file,
    )
    .expect("written");
    atomos_image::read::esp(path).expect("an ESP")
}

#[test]
fn a_machine_whose_version_is_no_moment_has_no_menu_and_the_version_is_said() {
    // Its entry would have no name: refused, the version said.
    let (gw, gw_held) = a_system(3, 0);
    let machines = [
        carried("gw", b"MZ, the gateway's UKI", (&gw, &gw_held)),
        Carried {
            version: "today",
            ..carried("desk", b"MZ, the desk's UKI", (&gw, &gw_held))
        },
    ];
    let refused = Menu::of(&machines).expect_err("no moment");
    let said = atomos_error::said(&refused);
    assert!(said.contains("today"), "{said}");
}

/// That the ESP `file` reads holds the gateway's version signed for its
/// writer, each file of `signed` beside its UKI (Q-471).
fn signed_beside_the_gateway<'a>(
    file: impl Fn(&str) -> Option<&'a [u8]>,
    signed: &[(&str, &[u8])],
) {
    for (name, bytes) in signed {
        assert_eq!(
            file(&installer::signed("gw", name)),
            Some(*bytes),
            "the gateway's {name} beside its UKI"
        );
    }
    assert_eq!(
        installer::signed("gw", "manifest"),
        "EFI/atomos/gw/manifest"
    );
}

#[test]
fn a_medium_s_esp_holds_the_menu_and_each_machine_s_uki_in_either_sector_size() {
    let (gw, gw_held) = a_system(3, 0);
    let (desk, desk_held) = a_system(4, 2);
    // The gateway takes updates: its version signed for its writer, and
    // the approval of it, beside its UKI (Q-471).
    let signed: [(&str, &[u8]); 2] = [
        ("manifest", b"atomos-update\nproject office\n"),
        ("approval.abab", b"atomos-brake-approval\n"),
    ];
    let machines = [
        Carried {
            signed: &signed,
            ..carried("gw", b"MZ, the gateway's UKI", (&gw, &gw_held))
        },
        carried("desk", b"MZ, the desk's UKI", (&desk, &desk_held)),
    ];
    let menu = Menu::of(&machines).expect("each machine's version a moment");
    assert_eq!(menu.conf, "timeout menu-force\ndefault gw.conf\n");
    assert_eq!(
        menu.entries,
        [
            "title atomos Setup installing gw over its disks, the version is 20261220t0900z\n\
             sort-key atomos-001\nversion 20261220t0900z\noptions @1\nefi \
             /EFI/atomos/gw/atomos_20261220t0900z.efi\n",
            "title atomos Setup installing desk over its disks, the version is 20261220t0900z\n\
             sort-key atomos-002\nversion 20261220t0900z\noptions @1\nefi \
             /EFI/atomos/desk/atomos_20261220t0900z.efi\n",
        ]
    );
    let directory = tempfile::tempdir().expect("a directory");
    for sector in Size::ALL {
        let path = directory
            .path()
            .join(format!("medium-{}.raw", sector.bytes()));
        let medium = Medium {
            sector,
            guid: guid(0),
            esp: guid(1),
            carried: &machines,
            menu: &menu,
            whole: None,
        };
        let esp = written_and_read(&medium, &path);
        assert_eq!(esp.sector, sector, "the FAT counts in the disk's sectors");
        let file = |name: &str| {
            esp.files
                .iter()
                .find(|(path, _)| path.eq_ignore_ascii_case(name))
                .map(|(_, contents)| contents.as_slice())
        };
        assert_eq!(
            file(atomos_boot_disk::disk::BOOT_FILE),
            Some(&b"MZ, systemd-boot"[..]),
            "the first machine's boot loader at the fallback path"
        );
        assert_eq!(file(installer::LOADER_CONF), Some(menu.conf.as_bytes()));
        for (machine, entry) in ["gw", "desk"].into_iter().zip(&menu.entries) {
            assert_eq!(file(&installer::entry(machine)), Some(entry.as_bytes()));
        }
        assert_eq!(
            file(&installer::boot_image("gw", "20261220t0900z")),
            Some(&b"MZ, the gateway's UKI"[..])
        );
        assert_eq!(
            file(&installer::boot_image("desk", "20261220t0900z")),
            Some(&b"MZ, the desk's UKI"[..])
        );
        signed_beside_the_gateway(file, &signed);
        assert_eq!(
            esp.files.len(),
            10,
            "the boot loader, its settings, each machine's entry, UKI and settings, and the \
             gateway's signed version: {:?}",
            esp.files.iter().map(|(path, _)| path).collect::<Vec<_>>()
        );
        for machine in ["gw", "desk"] {
            assert_eq!(
                file(&installer::settings(machine)),
                Some(&b"pools:\n  - pool: data\n    disks: [S1]\n"[..]),
                "{machine}'s settings beside its UKI"
            );
        }
        // No version's UKI or system entry, as an installed machine's ESP
        // holds them: the medium starts its machines' Setup alone, and
        // nothing systemd-boot would rank as a version's system.
        assert!(
            esp.files.iter().all(|(path, _)| {
                let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
                !(directory.eq_ignore_ascii_case(atomos_boot_disk::esp::BOOT_IMAGES)
                    || (directory == atomos_image::entries::ENTRIES && name.starts_with("atomos_")))
            }),
            "a version's UKI or entry on the medium: {:?}",
            esp.files.iter().map(|(path, _)| path).collect::<Vec<_>>()
        );
        assert_eq!(
            esp.started().expect("one starts"),
            installer::boot_image("gw", "20261220t0900z")
        );
        starts_the_first_machine_s_uki(&path);
    }
}

/// Read as a disk, the medium at `path` starts the first machine's UKI
/// where nobody chooses -- by its entry -- and its loader starts it.
fn starts_the_first_machine_s_uki(path: &std::path::Path) {
    let read = atomos_image::read::image(path).expect("a disk");
    assert_eq!(read.uki, b"MZ, the gateway's UKI");
    assert_eq!(
        read.started,
        Some(atomos_image::read::Started {
            name: installer::entry_id("gw"),
            loader: b"MZ, systemd-boot".to_vec(),
        })
    );
}

/// The keys of the entry `text` in the order it says them, each with its
/// value: as the Boot Loader Specification reads an entry of its first
/// type, a key and its value on a line of their own, split at the first
/// white space.
fn keys(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(|line| {
            line.split_once(' ')
                .unwrap_or_else(|| panic!("{line:?} says a key and no value"))
        })
        .collect()
}

#[test]
fn each_machine_s_entry_starts_atomos_setup_from_its_uki_as_the_specification_writes_one() {
    // Requirement: the medium starts atomos Setup for the machine chosen,
    // which installs it (decision 0133 as amended 2026-12-26, M8.29), and
    // never its system. Technique: partition by the number of machines,
    // one and several. Oracle: the Boot Loader Specification's entries of
    // its first type -- the keys it defines, each once, `efi` a path from
    // the ESP's root -- and systemd's stub, which takes the load options'
    // leading `@<n>` as the profile to start, atomos Setup's the second
    // (`pcr::SETUP_PROFILE`).
    let (image, held) = a_system(1, 0);
    let one = [carried("gw", b"MZ", (&image, &held))];
    let several = [
        carried("gw", b"MZ", (&image, &held)),
        carried("desk", b"MZ", (&image, &held)),
        carried("printer", b"MZ", (&image, &held)),
    ];
    for machines in [&one[..], &several[..]] {
        let menu = Menu::of(machines).expect("each machine's version a moment");
        assert_eq!(menu.entries.len(), machines.len());
        assert_eq!(
            menu.conf,
            format!(
                "timeout menu-force\ndefault {}\n",
                installer::entry_id("gw")
            ),
            "the first machine's entry where nobody chooses"
        );
        for (number, (machine, text)) in machines.iter().zip(&menu.entries).enumerate() {
            let said = keys(text);
            let named: Vec<&str> = said.iter().map(|(key, _)| *key).collect();
            assert_eq!(
                named,
                ["title", "sort-key", "version", "options", "efi"],
                "{text}"
            );
            let value = |key: &str| {
                said.iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| *value)
            };
            assert_eq!(
                value("title"),
                Some(
                    format!(
                        "atomos Setup installing {} over its disks, the version is {}",
                        machine.machine, machine.version
                    )
                    .as_str()
                )
            );
            assert_eq!(
                value("sort-key"),
                Some(format!("atomos-{:03}", number + 1).as_str()),
                "sorted by its place in the project"
            );
            assert_eq!(value("version"), Some(machine.version));
            assert_eq!(
                value("efi"),
                Some(
                    format!(
                        "/{}",
                        installer::boot_image(machine.machine, machine.version)
                    )
                    .as_str()
                )
            );
            assert_eq!(
                value("options"),
                Some(format!("@{}", atomos_image::pcr::SETUP_PROFILE).as_str()),
                "atomos Setup's profile, and no other option"
            );
            assert_eq!(
                installer::entry(machine.machine),
                format!("loader/entries/{}", installer::entry_id(machine.machine))
            );
        }
    }
}

#[test]
fn the_esp_grows_past_a_gibibyte_where_the_machines_ukis_need_it() {
    // Three UKIs of four hundred mebibytes: more than the gibibyte an ESP
    // is, which a medium of many machines would otherwise not hold. Their
    // bytes are never touched: where everything goes follows from sizes.
    let (image, held) = a_system(1, 0);
    let large = vec![0u8; 400 << 20];
    let machines = ["a", "b", "c"].map(|machine| carried(machine, &large, (&image, &held)));
    let menu = Menu::of(&machines).expect("each machine's version a moment");
    let placed = installer::place(&machines, &menu, Size::Bytes4096);
    let esp = placed.esp.1 * 4096;
    assert!(esp > atomos_boot_disk::disk::ESP, "{esp} bytes");
    assert!(esp >= 3 * (400 << 20), "{esp} bytes hold the three");
    assert_eq!(esp % (1 << 20), 0, "a whole number of mebibytes");
}

#[test]
fn a_medium_of_no_machine_or_one_too_large_or_on_a_smaller_disk_is_refused() {
    let none = Menu::of(&[]).expect("each machine's version a moment");
    assert_eq!(none.conf, "timeout menu-force\ndefault .conf\n");
    let refused = installer::lay_out(&Medium {
        sector: Size::Bytes512,
        guid: guid(0),
        esp: guid(1),
        carried: &[],
        menu: &none,
        whole: None,
    })
    .expect_err("no machine");
    assert!(matches!(refused, Error::Unmachined), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        "every installation medium carries at least one machine, and this none"
    );

    // A system larger than a slot, which the machine could not hold: its
    // bytes untouched, as only its size is asked.
    let (_, held) = a_system(1, 0);
    let oversized =
        vec![0u8; usize::try_from(atomos_boot_disk::disk::SYSTEM + 4096).expect("in memory")];
    let machines = [carried("gw", b"MZ", (&oversized, &held))];
    let menu = Menu::of(&machines).expect("each machine's version a moment");
    let refused = installer::lay_out(&Medium {
        sector: Size::Bytes512,
        guid: guid(0),
        esp: guid(1),
        carried: &machines,
        menu: &menu,
        whole: None,
    })
    .expect_err("too large");
    assert!(matches!(refused, Error::Oversized { .. }), "{refused:?}");

    // A disk smaller than the medium; and one larger, whose last sector the
    // backup table goes to.
    let (image, held) = a_system(1, 0);
    let machines = [carried("gw", b"MZ", (&image, &held))];
    let menu = Menu::of(&machines).expect("each machine's version a moment");
    let medium = |whole| Medium {
        sector: Size::Bytes4096,
        guid: guid(0),
        esp: guid(1),
        carried: &machines,
        menu: &menu,
        whole: Some(whole),
    };
    let needed = installer::place(&machines, &menu, Size::Bytes4096).sectors;
    let refused = installer::lay_out(&medium(needed - 1)).expect_err("smaller");
    assert!(
        matches!(refused, Error::Smaller { whole, laid } if whole == needed - 1 && laid == needed),
        "{refused:?}"
    );
    let larger = installer::lay_out(&medium(needed + 256)).expect("larger");
    assert_eq!(larger.bytes(), (needed + 256) * 4096);
    let back = larger.extents().last().expect("the backup").at;
    assert_eq!(
        back,
        (needed + 256 - gpt::Written::reserved_at_the_end(Size::Bytes4096)) * 4096
    );

    // One machine carried twice: its entry would be two files of one name
    // on the ESP, which is refused rather than one written over the other.
    let twice = [machines[0], machines[0]];
    let menu = Menu::of(&twice).expect("each machine's version a moment");
    let refused = installer::lay_out(&Medium {
        sector: Size::Bytes512,
        guid: guid(0),
        esp: guid(1),
        carried: &twice,
        menu: &menu,
        whole: None,
    })
    .expect_err("twice");
    assert!(
        matches!(&refused, Error::Esp(atomos_fat::write::Error::Twice { path }) if path == "loader/entries/gw.conf"),
        "{refused:?}"
    );
}

#[test]
fn a_small_medium_is_a_seed_of_the_fuzz_target_read_image() {
    // Requirement: the reader of a medium's menu (`loader/loader.conf`, the
    // entry it names, the UKI that entry starts) is reached by the fuzz
    // target `read_image` from its corpus, not only through a FAT the
    // fuzzer would have to build from nothing (the review of mediumsetup,
    // finding 7). Technique: a seed laid out by the medium's own writer, as
    // a qcow2, which holds the medium's gibibyte of ESP in what it stores.
    // Oracle: the reader reads the seed as the medium it is -- the first
    // machine's UKI, by its entry -- and the corpus holds the seed as the
    // writer writes it now; `ATOMOS_BLESS=1` writes it again.
    let (gw, gw_held) = a_system(1, 0);
    let machines = [carried("gw", b"MZ, the gateway's UKI", (&gw, &gw_held))];
    let menu = Menu::of(&machines).expect("each machine's version a moment");
    let laid = installer::lay_out(&Medium {
        sector: Size::Bytes512,
        guid: guid(0),
        esp: guid(1),
        carried: &machines,
        menu: &menu,
        whole: None,
    })
    .expect("a medium");
    let extents = laid.extents();
    let mut seed = Vec::new();
    atomos_image::qcow2::write(
        &atomos_image::sparse::Disk {
            sectors: laid.bytes() / atomos_image::sparse::SECTOR,
            extents: &extents,
        },
        &mut seed,
    )
    .expect("written");
    let read = atomos_image::read::from_reader(
        std::io::Cursor::new(&seed),
        seed.len() as u64,
        std::path::Path::new("medium.qcow2"),
    )
    .expect("the seed, read");
    assert_eq!(read.uki, b"MZ, the gateway's UKI");
    assert_eq!(
        read.started.map(|started| started.name),
        Some(installer::entry_id("gw"))
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus/read_image/medium.qcow2");
    atomos_testkit::golden::held(&path, &seed);
}
