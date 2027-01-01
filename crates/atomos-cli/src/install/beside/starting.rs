// SPDX-License-Identifier: Apache-2.0

//! How the firmware starts atomos from a disk `atomos install --beside`
//! writes, decided before the build (decisions 0061 and 0102): the boot
//! entry -- into this machine's firmware where it starts from the disk,
//! named by the disk's path as the firmware names it
//! ([`device_path::confirmed`]); said for another's firmware where it
//! cannot be written here, or why none is where atomos owns the fallback
//! path -- and this machine's Secure Boot.

use std::path::Path;

use atomos_error::Error;
use atomos_image::load_option::LoadOption;
use atomos_installer::firmware::boot_entry::BootEntries;
use atomos_installer::firmware::{Firmware, device_path};

use super::super::firmware::{self, SecureBoot};
use super::{Machine, Ours, Plan};

/// How the firmware starts atomos from the disk, decided before the build:
/// the boot entry, wherever one is written or needed; and, where this
/// machine starts from the disk, whether its Secure Boot lets it.
#[derive(Debug, Default)]
pub(super) struct Starting {
    pub(super) entry: Option<Entry>,
    pub(super) secure_boot: Option<SecureBoot>,
}

/// Why no boot entry is written into this machine's firmware, of a disk
/// that is a file.
pub(super) const A_FILE: &str =
    "the disk is a file, which the firmware of the machine it is put in starts, never this one's";

/// Why none is, of a disk the command says is for another machine.
const FOR_ANOTHER: &str = "the disk is for another machine (--for-another-machine), whose \
                           firmware this one cannot reach";

/// How the firmware starts atomos from the disk `at` -- a `device` of the
/// kernel's `numbers` or a file -- planned as `plan`, atomos's own on its ESP
/// `ours`: a boot entry into `machine`'s firmware where it starts from the
/// disk, whoever owns the fallback path (decision 0102); where the fallback
/// path is another system's, one said for another's firmware where the disk
/// is a file or for another machine, and refused where this machine's
/// firmware cannot take it; and where `machine` starts from the disk, its
/// Secure Boot held to the project's db certificate at `certificate`. The
/// block devices are under `devices`.
///
/// # Errors
///
/// A boot entry needed for a disk of this machine whose firmware UEFI did
/// not start, whose variables efivarfs does not show, or which does not
/// start from the disk -- each with what to do; Secure Boot that would
/// refuse atomos's boot loader ([`firmware::secure_boot`]); or a variable
/// that cannot be read.
pub(super) fn of(
    (plan, ours): (&Plan, &Ours),
    (at, device, numbers): (&Path, bool, (u32, u32)),
    machine: &Machine,
    (devices, certificate): (&Path, &Path),
) -> Result<Starting, Error> {
    let needed = !ours.fallback;
    // For another machine's firmware, the partition alone: this machine
    // cannot say how that one names the disk.
    let option = plan.option(&[]);
    let elsewhere = |why: &'static str| Starting {
        entry: Some(if needed {
            Entry::Elsewhere(option.clone(), why)
        } else {
            Entry::Unwritten(why.to_owned())
        }),
        secure_boot: None,
    };
    let unwritten = |why: String| Starting {
        entry: Some(Entry::Unwritten(why)),
        secure_boot: None,
    };
    if !device {
        return Ok(elsewhere(A_FILE));
    }
    if machine.another {
        return Ok(elsewhere(FOR_ANOTHER));
    }
    let variables = match (&machine.firmware, needed) {
        (Firmware::Variables(variables), _) => variables,
        (Firmware::Unmounted(efivars_at), false) => {
            return Ok(unwritten(format!(
                "this machine's firmware variables are not mounted at {}",
                efivars_at.display()
            )));
        }
        (Firmware::Absent, false) => {
            return Ok(unwritten("this machine was not started by UEFI".to_owned()));
        }
        (Firmware::Unread(why), false) => return Ok(unwritten(Firmware::unread(why))),
        (Firmware::Unmounted(efivars_at), true) => {
            return Err(Error::message(format!(
                "this machine's firmware variables are not mounted at {}, where atomos's boot entry \
             is written -- the fallback path of {}'s ESP is another system's: mount them, `mount \
             -t efivarfs efivarfs {}`, and install again, or give --for-another-machine where the \
             disk is for another machine; nothing has been written",
                efivars_at.display(),
                at.display(),
                efivars_at.display()
            )));
        }
        (Firmware::Absent, true) => {
            return Err(Error::message(format!(
                "this machine was not started by UEFI, so it has no firmware to write atomos's boot \
             entry into, and the fallback path of {}'s ESP is another system's: nothing here \
             would start atomos from it. Give --for-another-machine where the disk is for a \
             machine UEFI starts; nothing has been written",
                at.display()
            )));
        }
        (Firmware::Unread(why), true) => {
            return Err(Error::message(format!(
                "{}, where atomos's boot entry is to be written -- the fallback path of {}'s ESP is \
             another system's; nothing has been written",
                Firmware::unread(why),
                at.display()
            )));
        }
    };
    let starts = firmware::starts_from(
        variables,
        (plan.esp_guid(), numbers),
        (machine.root, devices),
    )?;
    let Some(why) = starts else {
        if needed {
            return Err(Error::message(format!(
                "{} is not a disk this machine starts from -- no boot entry of its firmware names \
                 its ESP, and its root is not on it -- so atomos's boot entry would go into the \
                 firmware of a machine that never starts the disk. Give --for-another-machine \
                 where the disk is for another machine, and the summary names the entry its \
                 firmware needs; nothing has been written",
                at.display()
            )));
        }
        return Ok(unwritten(
            "this machine does not start from the disk: no boot entry of its firmware names its \
             ESP, and its root is not on it"
                .to_owned(),
        ));
    };
    // Where atomos owns the fallback path, an entry all the same: the
    // firmware's own entry for the disk may hand what it starts data of its
    // own, and atomos's hands nothing (decision 0102).
    // Named by the disk's path, as the firmware names the disk itself,
    // where the firmware confirms it (decision 0102: HP's firmware deletes
    // an entry that names the partition alone).
    let (disk, named) = device_path::confirmed(&BootEntries::of(variables), devices, numbers);
    Ok(Starting {
        entry: Some(Entry::Here(
            plan.option(&disk),
            variables.clone(),
            why,
            named,
        )),
        secure_boot: Some(firmware::secure_boot(variables, certificate)?),
    })
}

/// The boot entry the firmware starts atomos by ([`LoadOption::atomos`] on
/// the ESP), and where it goes.
#[derive(Debug)]
pub(super) enum Entry {
    /// Into the firmware of the machine this runs on, through efivarfs at
    /// the place: it starts from the disk, for the reason said
    /// ([`firmware::starts_from`]); and how it names the disk -- by its
    /// path, as the firmware's own entry of that number does, or by the
    /// ESP's partition alone, and why ([`device_path::confirmed`]).
    Here(
        LoadOption,
        atomos_uefi_variables::Variables,
        &'static str,
        Result<u16, atomos_installer::firmware::device_path::Unnamed>,
    ),
    /// Into the firmware the disk starts on, which this installation cannot
    /// reach -- said, with why.
    Elsewhere(LoadOption, &'static str),
    /// None, where atomos owns the fallback path and the firmware starts
    /// it there -- said, with why none is written here.
    Unwritten(String),
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::path::{Path, PathBuf};

    use atomos_image::load_option::{LoadOption, Node};

    use super::super::tests::{
        LAPTOP_ESP, SECTORS, WHOLE, a_disk_beside_another_system, a_laptop_s_disk, atomos_s_entry,
        built_as_the_laptop_s, laptop, no_firmware, prepared_here, their_entry, uefi, variable,
        variable_written,
    };
    use super::super::{Ours, Plan};
    use super::{Entry, Firmware, Machine, SecureBoot, of};

    /// In `at`: a disk beside another system, its plan, and a directory of
    /// the firmware's variables, empty.
    fn beside_another_system(at: &Path) -> (PathBuf, Plan, PathBuf) {
        let disk = at.join("disk.raw");
        a_disk_beside_another_system(&disk, &[], "Basic data partition");
        let plan = Plan::of(
            &File::open(&disk).expect("opened"),
            SECTORS * 512,
            atomos_image::sector::Size::Bytes512,
        )
        .expect("a plan");
        let efivars = at.join("efivars");
        std::fs::create_dir(&efivars).expect("made");
        (disk, plan, efivars)
    }

    #[test]
    fn where_no_entry_can_be_written_here_the_firmware_the_disk_starts_on_is_told_which() {
        // A disk that is a file -- an image made on a build machine -- or
        // one for another machine is never this machine's firmware's; a
        // device of a machine UEFI did not start, whose variables are not
        // mounted, or which does not start from it, is refused where an
        // entry is needed, and passes where atomos owns the fallback path.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (disk, plan, efivars) = beside_another_system(at);
        let certificate = at.join("keys/secure-boot-db.crt");
        let (needed, owned) = (
            Ours::default(),
            Ours {
                fallback: true,
                ..Ours::default()
            },
        );
        let asked = |ours: &Ours, device: bool, machine: &Machine| {
            of(
                (&plan, ours),
                (&disk, device, (8, 0)),
                machine,
                (at, &certificate),
            )
        };
        let said = |refused: atomos_error::Error| atomos_error::said(refused.as_ref());
        let file = asked(&needed, false, &uefi(&efivars)).expect("a file");
        let Some(Entry::Elsewhere(option, why)) = &file.entry else {
            panic!("a file's entry written here: {file:?}");
        };
        assert_eq!(*option, atomos_s_entry());
        assert!(why.starts_with("the disk is a file"), "{why}");
        assert_eq!(file.secure_boot, None);
        let another = Machine {
            another: true,
            ..uefi(&efivars)
        };
        let Some(Entry::Elsewhere(_, why)) =
            asked(&needed, true, &another).expect("for another").entry
        else {
            panic!("an entry for another machine written here");
        };
        assert!(why.contains("--for-another-machine"), "{why}");
        // Refused where an entry is needed.
        let absent = said(asked(&needed, true, &no_firmware()).expect_err("no UEFI"));
        assert!(
            absent.starts_with("this machine was not started by UEFI"),
            "{absent}"
        );
        let unmounted = Machine {
            firmware: Firmware::Unmounted(efivars.clone()),
            ..no_firmware()
        };
        let refused = said(asked(&needed, true, &unmounted).expect_err("unmounted"));
        assert!(
            refused.contains("are not mounted at") && refused.contains("mount -t efivarfs"),
            "{refused}"
        );
        let elsewhere = said(asked(&needed, true, &uefi(&efivars)).expect_err("not its disk"));
        assert!(
            elsewhere.contains("is not a disk this machine starts from")
                && elsewhere.contains("--for-another-machine"),
            "{elsewhere}"
        );
        // Where atomos owns the fallback path, none is needed: nothing is
        // asked of a firmware that does not start from the disk, and why
        // none is written is said.
        for (device, machine, why) in [
            (true, no_firmware(), "this machine was not started by UEFI"),
            (
                true,
                unmounted,
                "this machine's firmware variables are not mounted at ",
            ),
            (
                true,
                uefi(&efivars),
                "this machine does not start from the disk",
            ),
            (false, uefi(&efivars), "the disk is a file"),
            (true, another, "the disk is for another machine"),
        ] {
            let starting = asked(&owned, device, &machine).expect("no entry needed");
            assert!(
                matches!(&starting.entry, Some(Entry::Unwritten(said)) if said.starts_with(why))
                    && starting.secure_boot.is_none(),
                "{starting:?}"
            );
        }
        // This machine's disk: an entry where atomos owns the fallback path
        // too, which hands its loader nothing where the firmware's own may
        // hand data of its own (decision 0102), and its Secure Boot asked;
        // under Secure Boot, refused without the certificate.
        variable_written(&efivars, "Boot0000", &their_entry());
        let starting = asked(&owned, true, &uefi(&efivars)).expect("this machine's");
        assert!(
            matches!(
                &starting.entry,
                Some(Entry::Here(option, _, _, Err(why)))
                    if *option == atomos_s_entry() && why.0.starts_with("the kernel shows no device")
            ),
            "{starting:?}"
        );
        assert_eq!(starting.secure_boot, Some(SecureBoot::Off));
        variable_written(&efivars, "SecureBoot", &[1]);
        let refused = said(asked(&needed, true, &uefi(&efivars)).expect_err("no certificate"));
        assert!(refused.contains("Secure Boot is on"), "{refused}");
        let unreadable = Machine {
            firmware: Firmware::Variables(atomos_uefi_variables::Variables::at(at.join("missing"))),
            ..no_firmware()
        };
        let why = said(asked(&needed, true, &unreadable).expect_err("unreadable"));
        assert!(why.starts_with("listing the firmware's variables"), "{why}");
    }

    #[test]
    fn a_firmware_whose_mount_table_does_not_read_is_said_and_never_taken_for_none() {
        // Requirement: whether this machine's variables are there is never
        // guessed from a mount table that did not read (setupinstall review,
        // finding 2, and its fix round's self-review: the beside path read
        // the table `unwrap_or_default`). Technique: partition -- an entry
        // needed, none needed. Oracle: `Firmware::unread`'s words.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (disk, plan, _) = beside_another_system(at);
        let certificate = at.join("keys/secure-boot-db.crt");
        let unread = Machine {
            firmware: Firmware::Unread("no table".to_owned()),
            ..no_firmware()
        };
        let asked = |fallback: bool| {
            of(
                (
                    &plan,
                    &Ours {
                        fallback,
                        ..Ours::default()
                    },
                ),
                (&disk, true, (8, 0)),
                &unread,
                (at, &certificate),
            )
        };
        let refused = atomos_error::said(asked(false).expect_err("no table").as_ref());
        assert!(
            refused.starts_with(&Firmware::unread("no table"))
                && refused.ends_with("nothing has been written"),
            "{refused}"
        );
        let starting = asked(true).expect("no entry needed");
        let unwritten = Firmware::unread("no table");
        assert!(
            matches!(&starting.entry, Some(Entry::Unwritten(why)) if *why == unwritten)
                && starting.secure_boot.is_none(),
            "{starting:?}"
        );
    }

    #[test]
    fn on_a_disk_the_kernel_shows_the_entry_names_it_by_its_path() {
        // Decision 0102: a virtio disk the kernel shows, named from the PCI
        // root bridge down, as the firmware names the disk itself -- where
        // the firmware's own entry for it confirms the path.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (disk, plan, efivars) = beside_another_system(at);
        variable_written(&efivars, "Boot0000", &their_entry());
        let root = at.join("sys/devices/pci0000:00");
        std::fs::create_dir_all(root.join("0000:00:05.0/virtio2/block/vdb")).expect("made");
        std::fs::create_dir_all(root.join("firmware_node")).expect("made");
        std::fs::write(root.join("firmware_node/uid"), "0\n").expect("written");
        std::os::unix::fs::symlink(root.join("0000:00:05.0/virtio2/block/vdb"), at.join("8:0"))
            .expect("linked");
        let owned = Ours {
            fallback: true,
            ..Ours::default()
        };
        let starting = of(
            (&plan, &owned),
            (&disk, true, (8, 0)),
            &uefi(&efivars),
            (at, &at.join("keys/secure-boot-db.crt")),
        )
        .expect("this machine's");
        // No entry of the firmware's own names the disk so: the short form,
        // and why.
        assert!(
            matches!(
                &starting.entry,
                Some(Entry::Here(option, _, _, Err(why)))
                    if *option == atomos_s_entry()
                        && why.0.starts_with(
                            "no entry the firmware made itself names the disk \
                             PciRoot(0x0)/Pci(0x5,0x0), as the kernel shows it"
                        )
            ),
            "{starting:?}"
        );
        assert_eq!(starting.secure_boot, Some(SecureBoot::Off));
        // The firmware's own entry for the disk, as EDK2's boot manager makes
        // it: the path confirmed, and written.
        let disk_s = vec![Node::pci_root(0), Node::pci(5, 0)];
        let firmware_s = LoadOption {
            attributes: atomos_image::load_option::ACTIVE,
            description: "UEFI Misc Device 2".to_owned(),
            path: disk_s.clone(),
            beyond: Vec::new(),
            optional: atomos_image::load_option::MADE_BY_THE_FIRMWARE.to_vec(),
        };
        variable_written(&efivars, "Boot0001", &firmware_s.bytes().expect("small"));
        let starting = of(
            (&plan, &owned),
            (&disk, true, (8, 0)),
            &uefi(&efivars),
            (at, &at.join("keys/secure-boot-db.crt")),
        )
        .expect("this machine's");
        let named = LoadOption {
            path: [disk_s, atomos_s_entry().path].concat(),
            ..atomos_s_entry()
        };
        assert!(
            matches!(&starting.entry, Some(Entry::Here(option, _, _, Ok(1))) if *option == named),
            "{starting:?}"
        );
    }

    /// Verifies: REQ-BOOT-240 (roadmap M8.32) on the test laptop as
    /// docs/planning/the-laptop-desktop.md has it -- Windows on the internal
    /// disk, its ESP and its boot entry its own; atomos's ESP on the USB
    /// disk, which the firmware started this time by its own entry for the
    /// disk, `Boot0003`, first in its order, handing it vendor data.
    /// Installed: Windows' entry and the firmware's byte for byte, their
    /// order kept behind atomos's own entry, and on atomos's ESP no
    /// `loader.conf` and no Setup entry (review of setupentrylay, finding
    /// 3). Technique: scenario, the firmware's variables in a directory.
    /// Oracle: specification -- UEFI 2.10 §3.1.3 `Boot####` and `BootOrder`.
    #[test]
    fn on_the_laptop_windows_entry_and_its_place_in_the_boot_order_stay_as_they_were() {
        use atomos_image::gpt::Guid;
        use atomos_image::load_option::HardDrive;
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (place, settings) = laptop(at, "users:\n  - name: nick\n    service: false\n");
        let disk = at.join("disk.raw");
        a_laptop_s_disk(&disk, 1143);
        // Windows Boot Manager on the internal disk's ESP, another GUID.
        let windows = LoadOption {
            description: "Windows Boot Manager".to_owned(),
            path: vec![
                Node::pci_root(0),
                Node::pci(6, 0),
                Node::HardDrive(HardDrive::of_a_gpt(
                    1,
                    Guid::from_bytes([0x57; 16]),
                    2048,
                    532_480,
                )),
                Node::File(r"\EFI\Microsoft\Boot\bootmgfw.efi".to_owned()),
            ],
            ..atomos_s_entry()
        }
        .bytes()
        .expect("small");
        // The firmware's own for the USB disk, naming its ESP, with its data.
        let usb = LoadOption {
            attributes: atomos_image::load_option::ACTIVE,
            description: "USB Hard Drive (UEFI) - SanDisk Portable SSD".to_owned(),
            path: vec![
                Node::pci_root(0),
                Node::pci(20, 0),
                Node::HardDrive(HardDrive::of_a_gpt(
                    1,
                    Guid::from_bytes([1; 16]),
                    LAPTOP_ESP.0,
                    LAPTOP_ESP.1,
                )),
            ],
            beyond: Vec::new(),
            optional: atomos_image::load_option::MADE_BY_THE_FIRMWARE.to_vec(),
        }
        .bytes()
        .expect("small");
        let efivars = at.join("efivars");
        std::fs::create_dir(&efivars).expect("made");
        variable_written(&efivars, "Boot0000", &windows);
        variable_written(&efivars, "Boot0003", &usb);
        variable_written(&efivars, "BootOrder", &[3, 0, 0, 0]);
        variable_written(&efivars, "BootCurrent", &[3, 0]);
        let (uki_at, ..) = built_as_the_laptop_s(at);
        let mut ready = prepared_here(&place, &settings, &disk);
        ready.device = true;
        ready.starting = of(
            (&ready.plan, &ready.ours),
            (&disk, true, (8, 0)),
            &uefi(&efivars),
            (at, &at.join("no.crt")),
        )
        .expect("this machine's");
        super::super::finished(
            ready,
            &uki_at,
            (true, at),
            &atomos_output::Output::new(false),
        )
        .expect("installed");
        let held = |name: &str| variable(&efivars, name).map(|held| held[4..].to_vec());
        assert_eq!(held("Boot0000"), Some(windows), "Windows' entry");
        assert_eq!(held("Boot0003"), Some(usb), "the firmware's entry");
        // atomos's entry under the first free number, first; the order
        // before behind it, as it was.
        assert!(held("Boot0001").is_some(), "atomos's entry");
        assert_eq!(held("BootOrder"), Some(vec![1, 0, 3, 0, 0, 0]));
        let file = File::open(&disk).expect("opened");
        let esp = atomos_fat::edit::Editor::open(&file, LAPTOP_ESP.0 * 512, LAPTOP_ESP.1 * 512)
            .expect("FAT32");
        let read = |path: &str| esp.file(path, WHOLE).expect("read");
        assert_eq!(read("loader/loader.conf"), None);
        assert_eq!(
            read("loader/entries/atomos_20261209t0130z-setup.conf"),
            None
        );
        assert!(read("loader/entries/atomos_20261209t0130z.conf").is_some());
    }
}
