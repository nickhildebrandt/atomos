// SPDX-License-Identifier: Apache-2.0

//! What a disk holds before it is written over (roadmap M8.50): read once,
//! through what its admission opened, before anything is written -- the
//! descriptor [`crate::admission::WholeDiskExclusive`] holds for this
//! program alone, never the disk's name again -- so that atomos Setup says
//! it of each disk it writes over, and refuses a disk that holds the atomos
//! installation of another machine than the one it installs. `atomos
//! install`, whose disks a person types by their paths, reads it all the
//! same and shows it not yet.
//!
//! The partition table is read by the one reader of tables
//! ([`atomos_image::gpt::read`]), and an atomos installation's ESP by the
//! one reader of a FAT volume on a disk ([`atomos_fat::edit`]):
//!
//! - no GUID partition table and no partition in a DOS one: the disk holds
//!   no partition table ([`Holds::Nothing`]);
//! - a table whose ESP holds an atomos machine's ID
//!   ([`crate::install::ID_ON_THE_ESP`], as every disk's of an installation
//!   holds it), or a partition of atomos's pool member's type: an atomos
//!   installation ([`Holds::Atomos`]): its table's own GUID, which atomos
//!   draws from the machine and the disk's serial and which alone tells
//!   whose installation it is ([`Holds::of_another`]), and the machine its
//!   settings on that ESP name ([`crate::install::SETTINGS_ON_THE_ESP`],
//!   read by the one reader of a machine's settings) where they name one,
//!   what it is called to a person;
//! - any other table, a DOS one or a GUID one atomos does not read among
//!   them: partitions ([`Holds::Partitions`]). What they are -- a file
//!   system's type and label, `BitLocker`, LVM, a foreign pool -- is the
//!   storage dialogue's reading (05-setupfindings), which extends this one.
//!
//! Nothing a disk says is taken on trust: the table is held to its
//! checksums, the ESP's files are read only as long as their bounds
//! ([`ID_LONGEST`](atomos_init::esp::ID_LONGEST), [`SETTINGS_LONGEST`]),
//! and an ESP that does not read as FAT32 tells of no installation.

use atomos_fat::edit::Editor;
use atomos_fat::medium::Medium;
use atomos_image::gpt::{self, Guid};
use atomos_image::sector;

/// The longest settings file read from a disk's ESP to learn the machine it
/// names: a mebibyte, far past any settings file -- one longer names no
/// machine here.
pub const SETTINGS_LONGEST: u32 = 1 << 20;

/// What a disk holds, as it is read before it is written over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holds {
    /// No partition table: a blank disk, or one no table is at the front
    /// of.
    Nothing,
    /// A partition table and partitions, none of them an atomos
    /// installation's.
    Partitions,
    /// An atomos installation.
    Atomos {
        /// Its partition table's own GUID, which atomos draws from the
        /// machine it installs and the disk's serial
        /// ([`crate::layout::disk_guid`]): what tells whose it is.
        disk: Guid,
        /// The machine its ESP's settings name, where they name one -- a
        /// class's device's name none, its image does -- and can be read:
        /// what it is called to a person.
        machine: Option<String>,
    },
}

impl Holds {
    /// Whether it is the atomos installation of another machine than
    /// `machine` on the disk the settings name by `serial`: its table's
    /// GUID none atomos writes there for `machine`
    /// ([`crate::layout::disk_guid`]), whatever its ESP names -- a name,
    /// none, or no ESP at all. What atomos Setup refuses to write over; a
    /// blank disk, or one without an atomos table, is no machine's.
    #[must_use]
    pub fn of_another(&self, machine: &str, serial: &str) -> bool {
        match self {
            Self::Atomos { disk, .. } => *disk != crate::layout::disk_guid(machine, serial),
            Self::Nothing | Self::Partitions => false,
        }
    }
}

/// As a person reads it after the disk's description: `holds no partition
/// table`, `holds partitions`, `holds the atomos installation of box`.
impl std::fmt::Display for Holds {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nothing => formatter.write_str("holds no partition table"),
            Self::Partitions => formatter.write_str("holds partitions"),
            Self::Atomos {
                machine: Some(machine),
                ..
            } => write!(formatter, "holds the atomos installation of {machine}"),
            Self::Atomos { machine: None, .. } => {
                formatter.write_str("holds an atomos installation that names no machine")
            }
        }
    }
}

/// What the disk `medium` -- of `bytes`, laid out in `sector` -- holds.
///
/// # Errors
///
/// What the disk said where its front or its ESP could not be read.
pub fn read(
    medium: &dyn Medium,
    sector: sector::Size,
    bytes: u64,
) -> Result<Holds, std::io::Error> {
    let front_bytes = gpt::front_bytes(sector);
    let length = usize::try_from(bytes).map_or(front_bytes, |bytes| bytes.min(front_bytes));
    let mut front = vec![0; length];
    medium.load(&mut front, 0)?;
    let table = match gpt::read(&front, sector) {
        Ok(table) => table,
        Err(gpt::Malformed::Unpartitioned) if !partitioned_by_dos(&front) => {
            return Ok(Holds::Nothing);
        }
        // A DOS table, or a GUID one no common tool writes: partitions,
        // none atomos's -- atomos writes only the usual GUID table.
        Err(_) => return Ok(Holds::Partitions),
    };
    let member = gpt::Kind::PoolMember.guid();
    let esp = gpt::Kind::EfiSystem.guid();
    let held = table.held();
    let a_member = held.iter().any(|partition| partition.kind == member);
    for partition in held.iter().filter(|partition| partition.kind == esp) {
        // A table may name an ESP past the disk's end, its CRCs whole: no
        // volume there to read.
        let Some((at, size)) = partition
            .extent
            .first()
            .checked_mul(sector.bytes())
            .zip(partition.extent.sectors().checked_mul(sector.bytes()))
            .filter(|(at, size)| at.checked_add(*size).is_some_and(|end| end <= bytes))
        else {
            continue;
        };
        if let Esp::Atomos(machine) = installation(medium, at, size)? {
            return Ok(Holds::Atomos {
                disk: table.guid(),
                machine,
            });
        }
    }
    Ok(if a_member {
        Holds::Atomos {
            disk: table.guid(),
            machine: None,
        }
    } else {
        Holds::Partitions
    })
}

/// Whether the master boot record at the front of `front` lists a
/// partition: its signature, `55 AA`, and an entry of its four whose type
/// is not nought (the UEFI Specification 2.10, 5.2.1, Legacy MBR).
fn partitioned_by_dos(front: &[u8]) -> bool {
    front.get(510..512) == Some(&[0x55, 0xaa][..])
        && front.get(446..510).is_some_and(|entries| {
            entries
                .as_chunks::<16>()
                .0
                .iter()
                .any(|entry| entry[4] != 0)
        })
}

/// What an ESP is.
enum Esp {
    /// Another system's, or none atomos wrote.
    Foreign,
    /// An atomos installation's, the machine its settings name where they
    /// name one and read.
    Atomos(Option<String>),
}

/// What the FAT32 volume of `size` bytes at `at` on `medium` is the ESP
/// of: an atomos installation where it holds an atomos machine's ID, and
/// another system's where it holds none or reads as no FAT32 volume.
///
/// # Errors
///
/// What the disk said.
fn installation(medium: &dyn Medium, at: u64, size: u64) -> Result<Esp, std::io::Error> {
    let unless_the_disk = |error: atomos_fat::edit::Error| match error {
        atomos_fat::edit::Error::Io(error) => Err(error),
        // What a volume says that atomos's reader does not take is no
        // installation atomos wrote: another system's, or damaged.
        _ => Ok(Esp::Foreign),
    };
    let volume = match Editor::open(medium, at, size) {
        Ok(volume) => volume,
        Err(error) => return unless_the_disk(error),
    };
    let id = match volume.file(crate::install::ID_ON_THE_ESP, atomos_init::esp::ID_LONGEST) {
        Ok(id) => id,
        Err(error) => return unless_the_disk(error),
    };
    if id
        .as_deref()
        .and_then(atomos_init::esp::machine_id)
        .is_none()
    {
        return Ok(Esp::Foreign);
    }
    let settings = match volume.file(crate::install::SETTINGS_ON_THE_ESP, SETTINGS_LONGEST) {
        Ok(settings) => settings,
        Err(error) => return unless_the_disk(error).map(|_| Esp::Atomos(None)),
    };
    // The name alone, read as every form of the settings writes it: a
    // field this Setup's reader would refuse never hides whose disk it is.
    Ok(Esp::Atomos(
        settings
            .and_then(|text| String::from_utf8(text).ok())
            .and_then(|text| atomos_settings::Settings::machine_named(&text)),
    ))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;
    use std::path::Path;

    use atomos_image::gpt::{Guid, Kind, Partition, Table};
    use atomos_image::sector::Size;
    use proptest::prelude::*;

    use super::{Holds, SETTINGS_LONGEST, read};

    /// The serial a test's settings name its disk by.
    const SERIAL: &str = "S1";

    /// The GUID of the table atomos writes on that disk for `machine`.
    fn disk_of(machine: &str) -> Guid {
        crate::layout::disk_guid(machine, SERIAL)
    }

    /// The GUID of a table no atomos installation draws: another tool's.
    fn another_tool_s() -> Guid {
        Guid::from_bytes([3; 16])
    }

    /// An atomos installation of `box`'s disk, its settings naming
    /// `machine` where they name one.
    fn box_s(machine: Option<&str>) -> Holds {
        Holds::Atomos {
            disk: disk_of("box"),
            machine: machine.map(str::to_owned),
        }
    }

    /// How large a test's disk is: room for its ESP of [`ESP`] and a
    /// partition beside it, in a sparse file.
    const DISK: u64 = 320 << 20;

    /// Where its ESP is and how large: from the first mebibyte, large
    /// enough to be FAT32 in sectors of 4096 bytes as well.
    const ESP: (u64, u64) = (1 << 20, 260 << 20);

    /// Where the partition beside it is, of a mebibyte.
    const BESIDE: u64 = 262 << 20;

    /// A machine's ID, as every installed disk's ESP holds it.
    const ID: &[u8] = b"0123456789abcdef0123456789abcdef\n";

    /// What a test lays out on a disk.
    #[derive(Debug, Clone)]
    enum Laid {
        /// Nothing: a blank disk.
        Blank,
        /// A DOS partition table with one partition.
        Dos,
        /// A GUID partition table: an ESP holding `files`, where there is
        /// one -- a volume of noughts where they are none -- and one
        /// partition of `beside`'s type beside it.
        Table {
            /// The ESP's files, where it has one.
            esp: Option<Vec<(String, Vec<u8>)>>,
            /// The partition beside it.
            beside: Kind,
            /// The table's own GUID.
            disk: Guid,
        },
    }

    /// The files an atomos installation's ESP holds, its settings
    /// `settings`, on a disk installed for `box`.
    fn installed(settings: &[u8]) -> Laid {
        installed_for("box", settings)
    }

    /// [`installed`], on a disk installed for `owner`.
    fn installed_for(owner: &str, settings: &[u8]) -> Laid {
        Laid::Table {
            disk: disk_of(owner),
            esp: Some(vec![
                ("EFI/ATOMOS/MACHINE.ID".to_owned(), ID.to_vec()),
                ("EFI/ATOMOS/SETTINGS.YML".to_owned(), settings.to_vec()),
            ]),
            beside: Kind::PoolMember,
        }
    }

    /// `laid` laid out at `path`, a disk of `sector`'s sectors.
    fn lay(path: &Path, sector: Size, laid: &Laid) {
        let file = std::fs::File::create(path).expect("a disk");
        file.set_len(DISK).expect("sparse");
        let per = sector.bytes();
        match laid {
            Laid::Blank => {}
            Laid::Dos => {
                let mut front = [0u8; 512];
                front[446 + 4] = 0x07;
                front[510..].copy_from_slice(&[0x55, 0xaa]);
                file.write_all_at(&front, 0).expect("written");
            }
            Laid::Table { esp, beside, disk } => {
                let mut partitions = vec![Partition {
                    kind: *beside,
                    guid: Guid::from_bytes([2; 16]),
                    first: BESIDE / per,
                    sectors: (1 << 20) / per,
                    name: "beside".to_owned(),
                }];
                if esp.is_some() {
                    partitions.insert(
                        0,
                        Partition {
                            kind: Kind::EfiSystem,
                            guid: Guid::from_bytes([1; 16]),
                            first: ESP.0 / per,
                            sectors: ESP.1 / per,
                            name: "EFI system partition".to_owned(),
                        },
                    );
                }
                let table = atomos_image::gpt::write(&Table {
                    guid: *disk,
                    sector,
                    sectors: DISK / per,
                    partitions,
                })
                .expect("a table");
                file.write_all_at(&table.front, 0).expect("written");
                file.write_all_at(&table.back, DISK - table.back.len() as u64)
                    .expect("written");
                if let Some(files) = esp.as_ref().filter(|files| !files.is_empty()) {
                    let files: Vec<atomos_fat::write::File<'_>> = files
                        .iter()
                        .map(|(path, contents)| atomos_fat::write::File { path, contents })
                        .collect();
                    let volume = atomos_fat::write::write(
                        &files,
                        atomos_fat::write::Layout {
                            hidden: u32::try_from(ESP.0 / per).expect("small"),
                            sectors: u32::try_from(ESP.1 / per).expect("small"),
                            sector: sector.fat(),
                        },
                        &atomos_fat::write::Format::ESP,
                    )
                    .expect("a volume");
                    for piece in &volume.pieces {
                        file.write_all_at(&piece.bytes, ESP.0 + piece.at)
                            .expect("written");
                    }
                }
            }
        }
    }

    /// What the disk `laid` out in `sector`'s sectors holds, as [`read`]
    /// reads it through a file.
    fn held(sector: Size, laid: &Laid) -> Holds {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, sector, laid);
        let file = std::fs::File::open(&path).expect("opened");
        read(&file, sector, DISK).expect("read")
    }

    #[test]
    fn what_a_disk_holds_is_read_from_its_table_and_its_esp() {
        // Requirement: roadmap M8.50, each disk written over said with what
        // it holds -- an atomos installation named as one, with its
        // machine's name where its ESP tells it, anything else as
        // partitions. Technique: partition, tables laid out as files --
        // none, DOS, another system's, an atomos installation of a machine
        // its settings name, of a class's device, one whose ID or settings
        // are past their bounds or do not read, a pool's member alone, an
        // ESP that is no FAT volume, a table whose checksum fails -- in
        // sectors of 512 and 4096 bytes. Oracle: the ESP's settings and
        // the table's type GUIDs laid out.
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let holds = |laid: &Laid| held(sector, laid);
            assert_eq!(holds(&Laid::Blank), Holds::Nothing);
            assert_eq!(holds(&Laid::Dos), Holds::Partitions);
            let windows = Laid::Table {
                esp: Some(vec![(
                    "EFI/Microsoft/Boot/bootmgfw.efi".to_owned(),
                    b"MZ".to_vec(),
                )]),
                beside: Kind::LinuxData,
                disk: another_tool_s(),
            };
            assert_eq!(holds(&windows), Holds::Partitions);
            assert_eq!(holds(&installed(b"hostname: box\n")), box_s(Some("box")));
            assert_eq!(
                holds(&installed(b"pools:\n  - pool: data\n    disks: [S1]\n")),
                box_s(None)
            );
        }
        let holds = |laid: &Laid| held(Size::Bytes512, laid);
        // Settings of another form -- a key this Setup does not know, a
        // field its reader refuses -- still name their machine: a change of
        // the settings never opens another machine's disk to be written.
        assert_eq!(
            holds(&installed(
                b"hostname: other\nadded-later: 1\nnetworks:\n  - network: lan\n    socket: nowhere\n    tagged: maybe\n"
            )),
            box_s(Some("other"))
        );
        // Settings that do not read, as UTF-8 or as YAML, or are past
        // their bound, name no machine.
        for unread in [
            b"\xff\xfe".to_vec(),
            b"hostname: [\n".to_vec(),
            vec![b'#'; SETTINGS_LONGEST as usize + 1],
        ] {
            assert_eq!(holds(&installed(&unread)), box_s(None));
        }
        // An ID past its bound, or no ID, is no installation of atomos's.
        let not_an_id = |id: &[u8]| Laid::Table {
            esp: Some(vec![
                ("EFI/ATOMOS/MACHINE.ID".to_owned(), id.to_vec()),
                (
                    "EFI/ATOMOS/SETTINGS.YML".to_owned(),
                    b"hostname: box\n".to_vec(),
                ),
            ]),
            beside: Kind::LinuxData,
            disk: another_tool_s(),
        };
        assert_eq!(holds(&not_an_id(&[b'0'; 40])), Holds::Partitions);
        assert_eq!(holds(&not_an_id(b"not an ID\n")), Holds::Partitions);
        // A pool's member alone, its ESP on another disk.
        let member = Laid::Table {
            esp: None,
            beside: Kind::PoolMember,
            disk: another_tool_s(),
        };
        assert_eq!(
            holds(&member),
            Holds::Atomos {
                disk: another_tool_s(),
                machine: None
            }
        );
        // An ESP of noughts is no FAT volume: another system's, or none.
        let unformatted = Laid::Table {
            esp: Some(Vec::new()),
            beside: Kind::LinuxData,
            disk: another_tool_s(),
        };
        assert_eq!(holds(&unformatted), Holds::Partitions);
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, Size::Bytes512, &installed(b"hostname: box\n"));
        // A whole table that names an ESP past the disk's end -- a disk
        // smaller than the one it was written for -- has no volume there
        // to read, never an abort: the pool's member beside it says atomos.
        let file = std::fs::File::open(&path).expect("opened");
        assert_eq!(
            read(&file, Size::Bytes512, ESP.0 + ESP.1 - 1).expect("read"),
            box_s(None)
        );
        // A table whose checksum fails is no table atomos wrote.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("opened");
        file.write_all_at(b"X", 512 + 60).expect("written");
        assert_eq!(
            read(&file, Size::Bytes512, DISK).expect("read"),
            Holds::Partitions
        );
        // A disk smaller than a table's front: its protective record still
        // names partitions, and it is never taken for blank; a blank one
        // holds none.
        assert_eq!(
            read(&file, Size::Bytes512, 1024).expect("read"),
            Holds::Partitions
        );
        let blank = directory.path().join("blank.raw");
        std::fs::write(&blank, [0; 1024]).expect("written");
        let blank = std::fs::File::open(&blank).expect("opened");
        assert_eq!(
            read(&blank, Size::Bytes512, 1024).expect("read"),
            Holds::Nothing
        );
    }

    #[test]
    fn what_a_disk_holds_is_read_through_whole_blocks_as_a_device_is() {
        // Requirement: the disk is read through what its admission opened,
        // past the page cache as a device is, in whole aligned blocks.
        // Technique: example, a file read through the installer's reader of
        // a device of 4096-byte blocks. Oracle: the same disk read through
        // the file as it is.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, Size::Bytes512, &installed(b"hostname: other\n"));
        let file = std::fs::File::open(&path).expect("opened");
        let alignment = atomos_init::direct::Alignment::reported(
            atomos_syscall::fs::StatxFlags::DIOALIGN.bits(),
            4096,
            4096,
        )
        .expect("an alignment");
        let direct = atomos_init::direct::Direct::new(&file, alignment);
        assert_eq!(
            read(&direct, Size::Bytes512, DISK).expect("read"),
            read(&file, Size::Bytes512, DISK).expect("read")
        );
    }

    /// A disk that answers nothing past its first `answered` bytes.
    struct Failing {
        file: std::fs::File,
        answered: u64,
    }

    impl atomos_fat::medium::Source for Failing {
        fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
            if at + bytes.len() as u64 > self.answered {
                return Err(std::io::Error::from_raw_os_error(5));
            }
            self.file.read_exact_at(bytes, at)
        }
    }

    impl atomos_fat::medium::Medium for Failing {
        fn store(&self, _: &[u8], _: u64) -> Result<(), std::io::Error> {
            Err(std::io::Error::from_raw_os_error(30))
        }

        fn settled(&self) -> Result<(), std::io::Error> {
            Ok(())
        }
    }

    #[test]
    fn a_disk_that_cannot_be_read_is_said_never_taken_for_blank() {
        // Requirement: what cannot be read is no disk that holds nothing
        // (detect and warn). Technique: fault injection -- the front
        // unread, the ESP unread. Oracle: the disk's own error, EIO.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("disk.raw");
        lay(&path, Size::Bytes512, &installed(b"hostname: box\n"));
        for answered in [0, ESP.0] {
            let failing = Failing {
                file: std::fs::File::open(&path).expect("opened"),
                answered,
            };
            let error = read(&failing, Size::Bytes512, DISK).expect_err("unread");
            assert_eq!(error.raw_os_error(), Some(5));
        }
        let failing = Failing {
            file: std::fs::File::open(&path).expect("opened"),
            answered: 0,
        };
        assert!(atomos_fat::medium::Medium::store(&failing, &[], 0).is_err());
        assert!(atomos_fat::medium::Medium::settled(&failing).is_ok());
    }

    #[test]
    fn what_a_disk_holds_is_said_as_a_person_reads_it() {
        // Requirement: roadmap M8.50, an atomos installation named as one,
        // with its machine's name where its ESP tells it. Technique:
        // exhaustive over the four. Oracle: the words written out.
        for (holds, said) in [
            (Holds::Nothing, "holds no partition table"),
            (Holds::Partitions, "holds partitions"),
            (box_s(Some("box")), "holds the atomos installation of box"),
            (
                box_s(None),
                "holds an atomos installation that names no machine",
            ),
        ] {
            assert_eq!(holds.to_string(), said);
        }
    }

    /// Any machine's name a test's settings write: one of few, so that the
    /// machine chosen and the one a disk holds meet often.
    fn any_machine() -> impl Strategy<Value = String> {
        proptest::sample::select(vec!["box", "gw", "desk01"]).prop_map(str::to_owned)
    }

    /// Any disk a test lays out, beside what it holds by construction and
    /// the machine whose installation it is, where it is one: its settings
    /// naming that machine, another, none, or none that read.
    fn any_laid() -> impl Strategy<Value = (Laid, Holds, Option<String>)> {
        let named = (any_machine(), any_machine()).prop_map(|(owner, named)| {
            (
                installed_for(&owner, format!("hostname: {named}\n").as_bytes()),
                Holds::Atomos {
                    disk: disk_of(&owner),
                    machine: Some(named),
                },
                Some(owner),
            )
        });
        let unnamed = (
            any_machine(),
            proptest::sample::select(vec![
                &b"pools:\n  - pool: data\n    disks: [S1]\n"[..],
                &b"hostname: [\n"[..],
                &b"\xff"[..],
            ]),
        )
            .prop_map(|(owner, settings)| {
                (
                    installed_for(&owner, settings),
                    Holds::Atomos {
                        disk: disk_of(&owner),
                        machine: None,
                    },
                    Some(owner),
                )
            });
        prop_oneof![
            Just((Laid::Blank, Holds::Nothing, None)),
            Just((Laid::Dos, Holds::Partitions, None)),
            Just((
                Laid::Table {
                    esp: Some(vec![("EFI/BOOT/BOOTX64.EFI".to_owned(), b"MZ".to_vec())]),
                    beside: Kind::LinuxData,
                    disk: another_tool_s(),
                },
                Holds::Partitions,
                None
            )),
            named,
            unnamed,
        ]
    }

    proptest! {
        // Each case lays out a disk with a FAT volume of 260 MiB in a
        // sparse file: a few dozen cover the kinds of disk and the three
        // machines many times over (§5d rule 34).
        #![proptest_config(atomos_testkit::properties::with_cases(48))]

        /// Roadmap M8.50: for any pair of a machine chosen and a disk's
        /// contents, the disk is another machine's -- refused -- exactly
        /// where it holds an atomos installation written for another
        /// machine, whatever its settings name or whether they name one;
        /// the chosen machine's own is never, a blank disk and another
        /// system's never.
        #[test]
        fn a_disk_is_another_machine_s_exactly_where_its_table_was_written_for_another(
            chosen in any_machine(),
            (laid, expected, owner) in any_laid(),
        ) {
            let holds = held(Size::Bytes512, &laid);
            prop_assert_eq!(&holds, &expected);
            prop_assert_eq!(
                holds.of_another(&chosen, SERIAL),
                owner.is_some_and(|owner| owner != chosen)
            );
        }
    }

    #[test]
    fn an_installation_named_by_nobody_is_another_machine_s_by_its_table() {
        // Requirement: roadmap M8.50 (setupconsent review, finding 1) -- a
        // disk of another class device, whose settings name no machine, or
        // whose settings are damaged, is refused by its table's GUID; the
        // machine's own is written again, whatever its settings say.
        // Technique: example. Oracle: the GUID atomos draws for the machine
        // and the serial.
        let unnamed = installed_for("desk01", b"pools: []\n");
        let holds = held(Size::Bytes512, &unnamed);
        assert!(holds.of_another("box", SERIAL), "{holds:?}");
        assert!(!holds.of_another("desk01", SERIAL), "{holds:?}");
        // The same machine on another serial is another disk's table.
        assert!(holds.of_another("desk01", "S2"), "{holds:?}");
        // Its settings naming `box` do not make it `box`'s.
        let lying = held(Size::Bytes512, &installed_for("other", b"hostname: box\n"));
        assert!(lying.of_another("box", SERIAL), "{lying:?}");
        assert!(!Holds::Nothing.of_another("box", SERIAL));
        assert!(!Holds::Partitions.of_another("box", SERIAL));
    }
}
