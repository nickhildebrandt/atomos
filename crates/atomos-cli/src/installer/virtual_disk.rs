// SPDX-License-Identifier: Apache-2.0

//! `atomos installer write <file> <machine>` of a virtual machine: its disk,
//! laid out by the installer for the hypervisor that starts it, as every
//! delivery is laid out for where it goes ([decision 0141], decision 0133).
//!
//! The machine's finished build -- its UKI, the system for its slot and the
//! boot loader -- is held to its record and the UKI to the db certificate,
//! as `atomos install` holds it, before a byte is written. Its disk is the
//! one layout every disk of atomos's is ([`atomos_engine::disks`]): the UKI
//! on an ESP, the system in slot A, slot B empty, and a partition for each
//! pool, empty and marked by a GUID drawn as the disk is written, as
//! `atomos install` draws an installed machine's (Q-543) -- listed on the
//! ESP, which the machine takes its members by (Q-370) -- laid out in the
//! logical sectors `--sector-size` says the hypervisor presents the disk
//! in, 512 bytes where it says none, and written in the format the file's
//! ending names ([`atomos_image::format`]), sparse wherever the format
//! keeps holes. What was written is read back through what it was written
//! through.
//!
//! [decision 0141]: ../../../../docs/decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, anyhow};
use atomos_image::format::Format;
use atomos_image::sector;
use atomos_output::{Output, Summary};

use super::{Asked, Installed, asked, not_the_build};
use crate::device::Onto;
use crate::install::{finished, proof_beside};

/// The format the file `destination` of the virtual machine `machine`'s
/// disk is to be in, by its ending.
///
/// # Errors
///
/// A file of no format's ending, said before anything is opened.
pub(super) fn format_of(destination: &Path, machine: &str) -> Result<Format, Error> {
    Format::of(destination).ok_or_else(|| {
        anyhow!(
            "{} ends in no ending of a disk image's format, and the ending says the format the \
             virtual machine {machine}'s disk is written in, its hypervisor's: name the file \
             with one of {} -- nothing has been written",
            destination.display(),
            Format::every_ending()
        )
    })
}

/// The disk of the virtual machine `machine`, from its finished build in
/// `images` -- held to its record, and its UKI to the db certificate in
/// `keys` or its own -- written into the file `destination`, `onto` as it
/// was found, in `format`, which its ending names ([`format_of`]).
///
/// # Errors
///
/// Why it was not written, said before anything was: a device, a name
/// `--yes` was given, a build its record or the db certificate does not
/// hold, no randomness to draw its members' GUIDs from, a disk larger than
/// its format describes -- or what went wrong writing it.
pub(super) fn write(
    (onto, destination, format): (Onto, &Path, Format),
    machine: &Installed,
    (images, keys): (&Path, Option<&PathBuf>),
    yes: (bool, Option<&str>),
    output: &Output,
) -> Result<(), Error> {
    let image = images.join(format!("{}.efi", machine.name));
    not_the_build(&onto, destination, &image)?;
    let sector = onto.sector();
    let into = onto.into_file(
        destination,
        &format!("the virtual machine {}'s disk", machine.name),
    )?;
    asked((None, destination), Asked::BeforeReading, yes, output)?;
    let built = finished::Build::of(&machine.place, &image, keys, output)?;
    let described = crate::slot::described(&image, built)?;
    let slot = described.slot(&image)?;
    let system = slot.in_its_slot();
    let system = atomos_image::disk::System {
        proof: proof_beside(
            &machine.config,
            &image,
            &described.uki,
            (system.version, system.proof),
        )?,
        ..system
    };
    // Each pool's member marked by a GUID drawn now, as `atomos install`
    // draws an installed machine's (Q-543), and listed on the ESP for the
    // machine to take it by (Q-370).
    let data = atomos_engine::disks::virtual_data(&machine.config.virtual_partitions())?;
    let list = if data.is_empty() {
        Vec::new()
    } else {
        atomos_engine::disks::listed(&data, atomos_image::disk::Transport::Internal).into_bytes()
    };
    let beside: Vec<atomos_image::fat::File<'_>> = (!list.is_empty())
        .then_some(atomos_image::fat::File {
            path: atomos_image::disk::MEMBERS_FILE,
            contents: &list,
        })
        .into_iter()
        .collect();
    let layout = atomos_engine::disks::around_the_uki(
        &machine.config.name.value,
        (&described.uki, &beside),
        system,
        data,
        sector,
    );
    let laid = atomos_image::disk::lay_out(&layout).context("laying the disk out")?;
    if let Some(largest) = format.largest().filter(|&largest| laid.bytes() > largest) {
        anyhow::bail!(
            "the virtual machine {}'s disk is {}, larger than the {} a {format} describes: name \
             a file of another format's ending, or give its pools less -- nothing has been \
             written",
            machine.name,
            atomos_output::size(laid.bytes()),
            atomos_output::size(largest)
        );
    }
    let named = destination
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned());
    if format == Format::Vmdk && !atomos_image::vmdk::names(&named) {
        anyhow::bail!(
            "{} is no name a VMDK's description can call its file by -- a quote or a control \
             character is in it: name the file otherwise -- nothing has been written",
            destination.display()
        );
    }
    let started = std::time::Instant::now();
    let mut file = into.emptied(destination)?;
    let extents = laid.extents();
    let disk = atomos_image::sparse::Disk {
        sectors: laid.bytes() / atomos_image::sparse::SECTOR,
        extents: &extents,
    };
    let bytes = laid_into(
        (&mut file, destination),
        (
            format,
            &disk,
            &atomos_engine::disks::identity(&machine.name, &named),
        ),
        (&described.uki, &list),
    )?;
    output.summary(&written(
        (&machine.name, &described.version),
        (destination, format, sector),
        (laid.bytes(), bytes, &layout.data),
        started.elapsed(),
    ));
    Ok(())
}

/// `disk` written into `file`, the file at `at`, in `format` with the
/// identifiers `identity` gives it, synced, and read back through it
/// ([`read_back`]) as holding the UKI `uki` and the list `list`: how large
/// the file is.
///
/// # Errors
///
/// What the format's writer or the file said, or a disk that does not read
/// back as it was written -- after which what the file holds is no disk to
/// start.
fn laid_into(
    (file, at): (&mut std::fs::File, &Path),
    (format, disk, identity): (
        Format,
        &atomos_image::sparse::Disk<'_>,
        &atomos_image::format::Identity,
    ),
    (uki, list): (&[u8], &[u8]),
) -> Result<u64, Error> {
    format
        .write(disk, identity, file)
        .map_err(|error| anyhow!(error))
        .and_then(|bytes| {
            file.sync_all()?;
            Ok(bytes)
        })
        .and_then(|bytes| {
            read_back(file, at, (uki, list))?;
            Ok(bytes)
        })
        .with_context(|| {
            format!(
                "writing the {format} {} -- what it holds is no disk to start: write it again",
                at.display()
            )
        })
}

/// The disk at `at` read back (§7) through `written`, what it was written
/// through, in its format: the UKI `uki` the firmware starts its version by,
/// and the list of members `list` beside it -- none where it is empty.
fn read_back(written: &std::fs::File, at: &Path, (uki, list): (&[u8], &[u8])) -> Result<(), Error> {
    let length = std::io::Seek::seek(&mut &*written, std::io::SeekFrom::End(0))
        .and_then(|length| {
            std::io::Seek::rewind(&mut &*written)?;
            Ok(length)
        })
        .with_context(|| format!("reading {} back", at.display()))?;
    let read = atomos_image::read::from_reader(written, length, at)
        .with_context(|| format!("reading {} back", at.display()))?;
    if read.uki != uki || read.started.is_none() {
        anyhow::bail!(
            "{} does not start what was built: its ESP holds another UKI, or none its \
             systemd-boot starts",
            at.display()
        );
    }
    if read.members.as_deref().unwrap_or_default() != list {
        anyhow::bail!(
            "{} does not list the pools' members as they were drawn",
            at.display()
        );
    }
    Ok(())
}

/// What `atomos installer write` says of a virtual machine's disk: the
/// machine and its version, where the disk went, in which format and
/// sectors, how large it is to the machine and in the file, its pools'
/// partitions, and how long it took.
fn written(
    (machine, version): (&str, &str),
    (at, format, sector): (&Path, Format, sector::Size),
    (disk, file, pools): (u64, u64, &[atomos_image::disk::Data]),
    took: std::time::Duration,
) -> Summary {
    let mut summary = Summary::new("Virtual machine's disk written");
    summary.row(["Machine".to_owned(), format!("{machine} {version}")]);
    summary.row(["Written to".to_owned(), at.display().to_string()]);
    summary.row(["Format".to_owned(), format.to_string()]);
    summary.row([
        "Laid out in".to_owned(),
        match sector {
            sector::Size::Bytes512 => format!(
                "{sector} sectors, as a hypervisor presents a disk unless it is told otherwise"
            ),
            sector::Size::Bytes4096 => format!(
                "{sector} sectors: tell the hypervisor to present the disk in them, as it \
                 presents one in 512-byte sectors otherwise -- QEMU's logical_block_size=4096"
            ),
        },
    ]);
    summary.row([
        "Size".to_owned(),
        format!(
            "{} to the machine, {} in the file",
            atomos_output::size(disk),
            atomos_output::size(file)
        ),
    ]);
    summary.row([
        "Pools".to_owned(),
        if pools.is_empty() {
            "none: nothing it writes outlives a start".to_owned()
        } else {
            pools
                .iter()
                .map(|pool| format!("{} of {}", pool.name, atomos_output::size(pool.bytes)))
                .collect::<Vec<_>>()
                .join(", ")
        },
    ]);
    summary.row(["Took".to_owned(), atomos_output::duration(took)]);
    summary
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_cli::arguments::Medium;
    use atomos_image::format::Format;
    use atomos_image::sector::Size;
    use atomos_output::Output;

    use crate::install::finished::tests::a_build;
    use crate::testing::enrolling::tests::{a_system, an_image};

    /// The machine `runner` of the project `lab` in `at`, a virtual machine
    /// of the pools `pools` -- its file's `pools:` block, none where empty
    /// -- beside an installed `desk`.
    fn lab(at: &Path, pools: &str) {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: lab\nproprietary: false\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\n    people: 4\nmachines:\n  - name: runner\n    instances: one\n  - name: desk\n    \
             instances: one\n",
        )
        .expect("a project");
        let chosen = "keyboard: us\nlocale: C.UTF-8\njournal: { keep: 90d }\nsleep: \
                      allowed\nusers:\n  - name: ada\n    service: false\n    shell: /bin/bash\n";
        std::fs::write(
            at.join("runner.atomos.yaml"),
            format!(
                "target: vm\n{chosen}{}",
                if pools.is_empty() {
                    String::new()
                } else {
                    format!("file_cache: 50%\npools:\n{pools}")
                }
            ),
        )
        .expect("a machine");
        std::fs::write(
            at.join("desk.atomos.yaml"),
            format!("target: installation\n{chosen}"),
        )
        .expect("a machine");
    }

    /// One pool, `data`, of a gibibyte.
    const ONE_POOL: &str = "  - name: data\n    capacity: 1GiB\n    disks: 1\n    mirrored: \
                            false\n    datasets:\n      - name: srv\n        path: /srv\n";

    /// The runner's finished build in `at`, as `atomos build` writes a
    /// virtual machine's: its UKI, its system and the boot loader, each in
    /// its record.
    fn built(at: &Path) -> Vec<u8> {
        let uki = an_image();
        let (system, verity) = a_system();
        a_build(
            at,
            ("runner", "runner"),
            (&uki, [&system, &verity, b"MZ, systemd-boot"]),
            crate::slot::tests::RECORDED,
        );
        uki
    }

    /// `atomos installer write` of the runner in `at` into `destination`,
    /// in `sector`, under `yes`.
    fn written(
        at: &Path,
        destination: &Path,
        sector: Option<Size>,
        yes: (bool, Option<&str>),
    ) -> Result<(), anyhow::Error> {
        super::super::command(
            &Medium::Write {
                destination: destination.to_owned(),
                config: Some(at.join("runner.atomos.yaml")),
                images: Some(at.to_owned()),
                keys: None,
                cache: None,
                sector_size: sector,
            },
            yes,
            &Output::new(false),
        )
    }

    /// Whether the files at `one` and `other` hold the same bytes: the same
    /// length, data where the other has data and holes where it has holes,
    /// and the same bytes in each stretch of data -- read by its stretches,
    /// so that a raw disk of twenty gigabytes is read for what it holds.
    fn same_file(one: &Path, other: &Path) -> bool {
        use std::os::unix::fs::FileExt as _;

        use atomos_syscall::fs::{SeekFrom, seek};
        let (one, other) = (
            std::fs::File::open(one).expect("opened"),
            std::fs::File::open(other).expect("opened"),
        );
        let length = one.metadata().expect("there").len();
        if other.metadata().expect("there").len() != length {
            return false;
        }
        let mut at = 0;
        while at < length {
            let data = seek(&one, SeekFrom::Data(at)).unwrap_or(length);
            if seek(&other, SeekFrom::Data(at)).unwrap_or(length) != data || data == length {
                return data == length && seek(&other, SeekFrom::Data(at)).is_err();
            }
            let hole = seek(&one, SeekFrom::Hole(data)).expect("a hole at the end");
            if seek(&other, SeekFrom::Hole(data)).expect("a hole at the end") != hole {
                return false;
            }
            let mut from = data;
            while from < hole {
                let take = usize::try_from((hole - from).min(1 << 20)).expect("a mebibyte");
                let (mut mine, mut theirs) = (vec![0; take], vec![0; take]);
                one.read_exact_at(&mut mine, from).expect("read");
                other.read_exact_at(&mut theirs, from).expect("read");
                if mine != theirs {
                    return false;
                }
                from += take as u64;
            }
            at = hole;
        }
        true
    }

    /// `result`'s error, said with its causes.
    fn refused(result: Result<(), anyhow::Error>) -> String {
        atomos_error::said(result.expect_err("refused").as_ref())
    }

    #[test]
    fn a_virtual_machine_s_disk_is_written_in_each_format_and_each_sector_size() {
        // Decision 0141: told by the file's ending, laid out in the sectors
        // said of it; read back as a hypervisor reads the format: the UKI
        // its systemd-boot starts, and the pool's partition by the GUID the
        // list beside it names -- drawn at every write, as `atomos install`
        // draws an installed machine's (Q-543).
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, ONE_POOL);
        let uki = built(at);
        let mut drawn = std::collections::BTreeSet::new();
        for format in Format::ALL {
            for sector in [Size::Bytes512, Size::Bytes4096] {
                let file = at.join(format!("runner-{}.{}", sector.bytes(), format.endings()[0]));
                written(at, &file, Some(sector), (true, None)).expect("written");
                let read = atomos_image::read::image(&file).expect("read back");
                assert_eq!(read.uki, uki, "{format} {sector}");
                assert!(read.started.is_some(), "{format} {sector}");
                let listed = atomos_pools::members::read(
                    &String::from_utf8(read.members.expect("listed")).expect("text"),
                )
                .expect("a list");
                let [member] = &listed[..] else {
                    panic!("{format} {sector}: not one member listed");
                };
                assert_eq!((member.pool.as_str(), member.number), ("data", 1));
                assert_eq!(member.transport, atomos_pools::members::Transport::Internal);
                assert!(
                    read.partitions.contains(&member.partition),
                    "{format} {sector}: {:?}",
                    read.partitions
                );
                assert!(
                    drawn.insert(member.partition),
                    "{format} {sector}: drawn twice"
                );
                assert_eq!(
                    atomos_image::read::sector(&file).expect("its table"),
                    sector,
                    "{format}"
                );
            }
        }
        // Over a file there already: what it held is gone.
        let again = at.join("again.qcow2");
        std::fs::write(&again, vec![0xAA; 64 << 20]).expect("written");
        written(at, &again, None, (true, None)).expect("written over");
        assert!(std::fs::read(&again).expect("read").starts_with(b"QFI\xfb"));
        assert_eq!(
            atomos_image::read::image(&again).expect("read back").uki,
            uki
        );
    }

    #[test]
    fn a_virtual_machine_without_pools_lists_none_and_its_disk_is_its_esp_and_slots() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, "");
        let uki = built(at);
        let file = at.join("runner.img");
        written(at, &file, None, (false, None)).expect("written");
        let read = atomos_image::read::image(&file).expect("read back");
        assert_eq!(read.uki, uki);
        assert_eq!(read.members, None);
        assert_eq!(read.partitions.len(), 5, "the ESP and both slots");
        // A disk as large as atomos's are held to be, in whole mebibytes,
        // a hole but for what it holds.
        assert_eq!(std::fs::metadata(&file).expect("there").len(), 19_074 << 20);
        // Nothing on it is drawn -- its identifiers are the machine's -- so
        // written again, in every format and either sector size, by the
        // same name in another directory (a VMDK's descriptor names its
        // file), it is the same file, byte for byte.
        let elsewhere = at.join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("a directory");
        for format in Format::ALL {
            for sector in [Size::Bytes512, Size::Bytes4096] {
                let name = format!("runner-{}.{}", sector.bytes(), format.endings()[0]);
                for into in [at, elsewhere.as_path()] {
                    written(at, &into.join(&name), Some(sector), (true, None)).expect("written");
                }
                assert!(
                    same_file(&elsewhere.join(&name), &at.join(&name)),
                    "{name} written twice is two files"
                );
            }
        }
        // And the comparison sees a byte that differs, in a raw disk's data.
        let changed = elsewhere.join("runner-512.img");
        std::os::unix::fs::FileExt::write_all_at(
            &std::fs::OpenOptions::new()
                .write(true)
                .open(&changed)
                .expect("opened"),
            b"X",
            1 << 20,
        )
        .expect("written");
        assert!(!same_file(&changed, &at.join("runner-512.img")));
    }

    #[test]
    fn what_is_no_virtual_machine_s_disk_is_refused_before_anything_is_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, ONE_POOL);
        built(at);
        // An ending of no format.
        let said = refused(written(at, &at.join("runner.vhdx"), None, (true, None)));
        assert!(
            said.contains("ends in no ending of a disk image's format")
                && said.contains(".qcow2, .vmdk, .vhd, .img, .raw"),
            "{said}"
        );
        assert!(!at.join("runner.vhdx").exists());
        // A name a VMDK's description cannot quote.
        let quoted = at.join("run\"ner.vmdk");
        let said = refused(written(at, &quoted, None, (true, None)));
        assert!(
            said.contains("no name a VMDK's description can call its file by"),
            "{said}"
        );
        assert!(!quoted.exists());
        // A device's name, which ends in none: refused as no file of a disk
        // image before it is opened -- never asked root for.
        let said = refused(written(at, Path::new("/dev/sdb"), None, (true, None)));
        assert!(
            said.contains("/dev/sdb ends in no ending") && !said.contains("root"),
            "{said}"
        );
        // A device's name given to --yes, for a file.
        let said = refused(written(
            at,
            &at.join("runner.qcow2"),
            None,
            (true, Some("sdb")),
        ));
        assert!(said.contains("--yes=sdb names a device"), "{said}");
        assert!(!at.join("runner.qcow2").exists());
        // A file of the build it is written from.
        let said = refused(written(at, &at.join("runner.root.raw"), None, (true, None)));
        assert!(said.contains("of a build it is written from"), "{said}");
        // A build that is not there.
        let elsewhere = tempfile::tempdir().expect("a directory");
        let said = refused(super::super::command(
            &Medium::Write {
                destination: at.join("runner.qcow2"),
                config: Some(at.join("runner.atomos.yaml")),
                images: Some(elsewhere.path().to_owned()),
                keys: None,
                cache: None,
                sector_size: None,
            },
            (true, None),
            &Output::new(false),
        ));
        assert!(said.contains("runner.manifest.json"), "{said}");
        assert!(!at.join("runner.qcow2").exists());
    }

    #[test]
    fn a_disk_larger_than_its_format_describes_is_refused_before_anything_is_written() {
        // Decision 0141: a VHD describes 2040 GiB at most, and a pool of
        // three tebibytes is more; the same disk as a qcow2 is written.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, &ONE_POOL.replace("1GiB", "3TiB"));
        built(at);
        let said = refused(written(at, &at.join("runner.vhd"), None, (true, None)));
        assert!(
            said.contains("larger than the 2.0 TiB a VHD disk image describes")
                && said.contains("nothing has been written"),
            "{said}"
        );
        assert!(!at.join("runner.vhd").exists());
        written(at, &at.join("runner.qcow2"), None, (true, None)).expect("written");
        assert!(at.join("runner.qcow2").is_file());
    }

    #[test]
    fn a_file_that_takes_no_disk_or_reads_none_back_is_said_to_hold_none() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("runner.qcow2");
        std::fs::write(&at, b"").expect("written");
        let front = [7u8; 512];
        let extents = [atomos_image::sparse::Extent {
            at: 0,
            bytes: &front,
        }];
        let disk = atomos_image::sparse::Disk {
            sectors: 8,
            extents: &extents,
        };
        let identity = atomos_engine::disks::identity("runner", "runner.qcow2");
        // A file opened for reading alone takes nothing written.
        let mut file = std::fs::File::open(&at).expect("opened");
        let refused = super::laid_into(
            (&mut file, &at),
            (Format::Qcow2, &disk, &identity),
            (b"a uki", b""),
        )
        .expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("writing the qcow2 disk image")
                && said.contains("what it holds is no disk to start"),
            "{said}"
        );
        // A pipe, which is read but cannot be sought in.
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let pipe = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
        let refused = super::read_back(&pipe, &at, (b"a uki", b"")).expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("back"), "{said}");
    }

    #[test]
    fn a_device_is_no_file_a_virtual_machine_s_disk_goes_into() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, "");
        built(at);
        let [place] = crate::reading::places(Some(&at.join("runner.atomos.yaml")))
            .expect("a machine")
            .try_into()
            .expect("one");
        let (config, _) = crate::reading::assembled(&at.join("atomos.project.yaml"), "runner")
            .expect("assembled");
        let machine = super::super::Installed {
            place,
            name: "runner".to_owned(),
            config,
        };
        let stick = at.join("stick.qcow2");
        let device = crate::device::tests::stood_in(&stick, 1 << 20, Size::Bytes512);
        let said = refused(super::write(
            (crate::device::Onto::Device(device), &stick, Format::Qcow2),
            &machine,
            (at, None),
            (true, None),
            &Output::new(false),
        ));
        assert!(
            said.contains("is the disk")
                && said.contains("the virtual machine runner's disk goes into a file"),
            "{said}"
        );
    }

    #[test]
    fn a_disk_that_does_not_read_back_as_written_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, ONE_POOL);
        let uki = built(at);
        let file = at.join("runner.qcow2");
        written(at, &file, None, (true, None)).expect("written");
        // The list as it was drawn, on the disk.
        let list = atomos_image::read::image(&file)
            .expect("read")
            .members
            .expect("listed");
        let opened = std::fs::File::open(&file).expect("opened");
        super::read_back(&opened, &file, (&uki, &list)).expect("as written");
        let said = format!(
            "{:#}",
            super::read_back(&opened, &file, (b"MZ, another", &list)).expect_err("another UKI")
        );
        assert!(said.contains("does not start what was built"), "{said}");
        let said = format!(
            "{:#}",
            super::read_back(&opened, &file, (&uki, b"")).expect_err("another list")
        );
        assert!(said.contains("does not list the pools' members"), "{said}");
        // A UKI read back is no disk its systemd-boot starts; what is
        // neither is not read at all.
        let said = format!(
            "{:#}",
            super::read_back(
                &std::fs::File::open(at.join("runner.efi")).expect("opened"),
                &file,
                (&uki, b"")
            )
            .expect_err("no disk")
        );
        assert!(said.contains("does not start what was built"), "{said}");
        std::fs::write(at.join("junk"), b"neither").expect("written");
        let said = format!(
            "{:#}",
            super::read_back(
                &std::fs::File::open(at.join("junk")).expect("opened"),
                &file,
                (&uki, b"")
            )
            .expect_err("nothing")
        );
        assert!(
            said.starts_with(&format!("reading {} back", file.display())),
            "{said}"
        );
    }

    #[test]
    fn the_summary_says_the_machine_its_format_its_sectors_and_its_pools() {
        let pools = [atomos_image::disk::Data {
            name: "data:1".to_owned(),
            bytes: 1 << 30,
            guid: atomos_image::gpt::Guid::from_bytes([1; 16]),
        }];
        let said = |sector, pools: &[atomos_image::disk::Data]| {
            super::written(
                ("runner", "20261220T1200Z"),
                (Path::new("runner.qcow2"), Format::Qcow2, sector),
                (21 << 30, 300 << 20, pools),
                std::time::Duration::ZERO,
            )
        };
        let expected = |laid: &str, pools: &str| {
            let mut summary = atomos_output::Summary::new("Virtual machine's disk written");
            summary.row(["Machine", "runner 20261220T1200Z"]);
            summary.row(["Written to", "runner.qcow2"]);
            summary.row(["Format", "qcow2 disk image"]);
            summary.row(["Laid out in", laid]);
            summary.row([
                "Size".to_owned(),
                format!(
                    "{} to the machine, {} in the file",
                    atomos_output::size(21 << 30),
                    atomos_output::size(300 << 20)
                ),
            ]);
            summary.row(["Pools".to_owned(), pools.to_owned()]);
            summary.row(["Took", &atomos_output::duration(std::time::Duration::ZERO)]);
            summary
        };
        assert_eq!(
            said(Size::Bytes512, &pools),
            expected(
                "512-byte sectors, as a hypervisor presents a disk unless it is told otherwise",
                &format!("data:1 of {}", atomos_output::size(1 << 30))
            )
        );
        assert_eq!(
            said(Size::Bytes4096, &[]),
            expected(
                "4096-byte sectors: tell the hypervisor to present the disk in them, as it \
                 presents one in 512-byte sectors otherwise -- QEMU's logical_block_size=4096",
                "none: nothing it writes outlives a start"
            )
        );
    }
}
