// SPDX-License-Identifier: Apache-2.0

//! An installer medium of the project (Q-324, decision 0133): every machine
//! it carries -- its system beside the ESP, its UKI and its entry in
//! systemd-boot's menu -- laid out in either sector size, and refused where
//! it could not start.

mod common;

use atomos_image::disk::{self, Error};
use atomos_image::gpt::{self, Kind};
use atomos_image::installer::{self, Carried, Medium, Menu};
use atomos_image::sector::Size;
use atomos_image::verity;

use common::guid;

/// A system of `blocks` verity blocks, its bytes seeded by `seed`, and its
/// verity partition.
fn a_system(blocks: u32, seed: u32) -> (Vec<u8>, verity::Written) {
    let image: Vec<u8> = (0..blocks * 4096)
        .map(|n| u8::try_from((n + seed) % 251).expect("a byte"))
        .collect();
    let written = verity::write(&image, [7; 32], [9; 16]).expect("held");
    (image, written)
}

/// `machine` carried, its system `image` held by `written`: of their sizes.
fn carried<'a>(
    machine: &'a str,
    uki: &'a [u8],
    (image, written): (&[u8], &verity::Written),
    proof: Option<&'a [u8]>,
) -> Carried<'a> {
    Carried {
        machine,
        uki,
        version: "20261220T0900Z",
        loader: b"MZ, systemd-boot",
        proof,
        image: image.len() as u64,
        verity: written.partition.len() as u64,
    }
}

#[test]
fn a_medium_carries_each_machine_s_system_beside_the_esp_in_either_sector_size() {
    let (gw, gw_held) = a_system(3, 0);
    let (desk, desk_held) = a_system(5, 1);
    let machines = [
        carried(
            "gw",
            b"MZ, the gateway's UKI",
            (&gw, &gw_held),
            Some(b"proof"),
        ),
        carried("desk", b"MZ, the desk's UKI", (&desk, &desk_held), None),
    ];
    let menu = Menu::of(&machines);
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
        assert_eq!(placed.esp, ((1 << 20) / one, disk::ESP / one));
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
        assert_eq!(disk::slots(&found), None, "a medium has no slots");
    }
}

/// Verifies: REQ-SIGN-107. Technique: partition. Oracle: specification (each machine's UKI
/// and manifest as given, beside each other).
#[test]
fn a_medium_s_esp_holds_the_menu_each_machine_s_uki_and_its_proof_in_either_sector_size() {
    let (gw, gw_held) = a_system(3, 0);
    let (desk, desk_held) = a_system(4, 2);
    let machines = [
        carried(
            "gw",
            b"MZ, the gateway's UKI",
            (&gw, &gw_held),
            Some(b"proof"),
        ),
        carried("desk", b"MZ, the desk's UKI", (&desk, &desk_held), None),
    ];
    let menu = Menu::of(&machines);
    assert_eq!(menu.conf, "timeout 10\ndefault gw.conf\n");
    assert_eq!(
        menu.entries,
        [
            "title gw\nsort-key atomos-001\nversion 20261220T0900Z\nefi \
             /EFI/atomos/gw/atomos_20261220T0900Z.efi\n",
            "title desk\nsort-key atomos-002\nversion 20261220T0900Z\nefi \
             /EFI/atomos/desk/atomos_20261220T0900Z.efi\n",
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
        let laid = installer::lay_out(&medium).expect("a medium");
        let extents = laid.extents();
        let mut file = std::fs::File::create(&path).expect("a file");
        atomos_image::raw::write(
            &atomos_image::sparse::Disk {
                sectors: laid.bytes() / atomos_image::sparse::SECTOR,
                extents: &extents,
            },
            &mut file,
        )
        .expect("written");
        let esp = atomos_image::read::esp(&path).expect("an ESP");
        assert_eq!(esp.sector, sector, "the FAT counts in the disk's sectors");
        let file = |name: &str| {
            esp.files
                .iter()
                .find(|(path, _)| path.eq_ignore_ascii_case(name))
                .map(|(_, contents)| contents.as_slice())
        };
        assert_eq!(
            file(disk::BOOT_FILE),
            Some(&b"MZ, systemd-boot"[..]),
            "the first machine's boot loader at the fallback path"
        );
        assert_eq!(file(installer::LOADER_CONF), Some(menu.conf.as_bytes()));
        assert_eq!(
            file("loader/entries/gw.conf"),
            Some(menu.entries[0].as_bytes())
        );
        assert_eq!(
            file("loader/entries/desk.conf"),
            Some(menu.entries[1].as_bytes())
        );
        assert_eq!(
            file(&installer::boot_image("gw", "20261220T0900Z")),
            Some(&b"MZ, the gateway's UKI"[..])
        );
        assert_eq!(
            file(&installer::boot_image("desk", "20261220T0900Z")),
            Some(&b"MZ, the desk's UKI"[..])
        );
        assert_eq!(
            file(&installer::boot_manifest("gw", "20261220T0900Z")),
            Some(&b"proof"[..])
        );
        assert_eq!(
            file(&installer::boot_manifest("desk", "20261220T0900Z")),
            None,
            "a machine that takes no updates has no proof"
        );
        assert!(
            esp.files
                .iter()
                .all(|(path, _)| !path.starts_with(disk::BOOT_IMAGES)),
            "no version under EFI/Linux, which systemd-boot would offer untitled"
        );
    }
}

#[test]
fn the_esp_grows_past_a_gibibyte_where_the_machines_ukis_need_it() {
    // Three UKIs of four hundred mebibytes: more than the gibibyte an ESP
    // is, which a medium of many machines would otherwise not hold. Their
    // bytes are never touched: where everything goes follows from sizes.
    let (image, held) = a_system(1, 0);
    let large = vec![0u8; 400 << 20];
    let machines = ["a", "b", "c"].map(|machine| carried(machine, &large, (&image, &held), None));
    let menu = Menu::of(&machines);
    let placed = installer::place(&machines, &menu, Size::Bytes4096);
    let esp = placed.esp.1 * 4096;
    assert!(esp > disk::ESP, "{esp} bytes");
    assert!(esp >= 3 * (400 << 20), "{esp} bytes hold the three");
    assert_eq!(esp % (1 << 20), 0, "a whole number of mebibytes");
}

#[test]
fn a_medium_of_no_machine_or_one_too_large_or_on_a_smaller_disk_is_refused() {
    let none = Menu::of(&[]);
    assert_eq!(none.conf, "timeout 10\ndefault .conf\n");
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
        "an installer medium carries at least one machine, and this none"
    );

    // A system larger than a slot, which the machine could not hold: its
    // bytes untouched, as only its size is asked.
    let (_, held) = a_system(1, 0);
    let oversized = vec![0u8; usize::try_from(disk::SYSTEM + 4096).expect("in memory")];
    let machines = [carried("gw", b"MZ", (&oversized, &held), None)];
    let menu = Menu::of(&machines);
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
    let machines = [carried("gw", b"MZ", (&image, &held), None)];
    let menu = Menu::of(&machines);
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
    let menu = Menu::of(&twice);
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
        matches!(&refused, Error::Esp(atomos_image::fat::Error::Twice { path }) if path == "loader/entries/gw.conf"),
        "{refused:?}"
    );
}
