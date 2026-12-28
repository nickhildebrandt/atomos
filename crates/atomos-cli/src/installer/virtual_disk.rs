// SPDX-License-Identifier: Apache-2.0

//! `atomos installer write <file> <machine>` of a virtual machine: its disk,
//! laid out by the installer for the hypervisor that starts it, as every
//! delivery is laid out for where it goes ([decision 0141], decision 0133).
//!
//! The machine's finished build -- its UKI, the system for its slot and the
//! boot loader -- is held to its record and the UKI to the db certificate,
//! as `atomos install` holds it, before a byte is written. Its disk is the
//! one layout every disk of atomos's is ([`atomos_installer::layout`]): the UKI
//! on an ESP, the system in slot A, slot B empty, and a partition for each
//! pool, empty and marked by a GUID drawn as the disk is written, as
//! `atomos install` draws an installed machine's (Q-543) -- listed on the
//! ESP, which the machine takes its members by (Q-370) -- laid out in the
//! logical sectors `--sector-size` says the hypervisor presents the disk
//! in, 512 bytes where it says none.
//!
//! It is written as the one image every hypervisor imports (Q-427, decision
//! 0141 as amended): a sparse raw file, `.img` or `.raw`
//! ([`atomos_image::raw`]), which QEMU, libvirt and Proxmox import as it is,
//! and beside it, under the same name ending `.vmdk`, the flat VMDK
//! descriptor VMware reads that same file through ([`atomos_image::vmdk`]).
//! No format of any one hypervisor's is written. What was written is read
//! back through what it was written through.
//!
//! [decision 0141]: ../../../../docs/decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md

use std::io::{Read as _, Seek as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_image::sector;
use atomos_installer::device::Onto;
use atomos_output::{Output, Summary};

use super::{Asked, Installed, asked, not_the_build};
use crate::install::finished;

/// The file `destination` of the virtual machine `machine`'s disk, held to
/// its name: a raw disk's, `.img` or `.raw` ([`atomos_image::raw::named`]).
///
/// # Errors
///
/// A file named otherwise -- for a format of one hypervisor's, or for none
/// -- said before anything is opened, with the name to write instead.
pub(super) fn named(destination: &Path, machine: &str) -> Result<(), Error> {
    if atomos_image::raw::named(destination) {
        return Ok(());
    }
    let stem = destination
        .file_stem()
        .map_or_else(|| machine.into(), |stem| stem.to_string_lossy());
    anyhow::bail!(
        "{} is no raw disk's file, and the virtual machine {machine}'s disk is one sparse raw \
         image for every hypervisor (decision 0141 as amended, Q-427): name it {stem}.img or \
         {stem}.raw -- QEMU, libvirt and Proxmox import it as it is, and VMware reads it \
         through the descriptor {stem}.vmdk written beside it -- nothing has been written",
        destination.display()
    )
}

/// Where the descriptor VMware reads the raw disk at `destination` through
/// goes: beside it, under its name ending `.vmdk`.
fn descriptor_of(destination: &Path) -> PathBuf {
    destination.with_extension("vmdk")
}

/// The disk of the virtual machine `machine`, from its finished build in
/// `images` -- held to its record, and its UKI to the db certificate in
/// `keys` or its own -- written into the file `destination`, `onto` as it
/// was found, as a sparse raw disk, and its descriptor beside it.
///
/// # Errors
///
/// Why it was not written, said before anything was: a device, a name
/// `--yes` was given, a name the descriptor cannot call the file by, a
/// descriptor's place that is the disk's own file or a link, a build its
/// record or the db certificate does not hold, no randomness to draw its
/// members' GUIDs from, a vault that opens at boot, which every installer
/// refuses ([`crate::install::keyed_by_setup_alone`]) -- or what went wrong
/// writing either file.
pub(super) fn write(
    (onto, destination): (Onto, &Path),
    machine: &Installed,
    (images, keys): (&Path, Option<&PathBuf>),
    yes: (bool, Option<&str>),
    output: &Output,
) -> Result<(), Error> {
    let image = images.join(format!("{}.efi", machine.name));
    crate::install::keyed_by_setup_alone(&machine.name, &machine.config)?;
    not_the_build(&onto, destination, &image)?;
    let Some(named) = destination
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .filter(|named| atomos_image::vmdk::names(named))
    else {
        anyhow::bail!(
            "{} is no name the descriptor VMware reads the disk through can call it by -- it is \
             no text, or a quote or a control character is in it: name the file otherwise -- \
             nothing has been written",
            destination.display()
        );
    };
    let descriptor = descriptor_of(destination);
    let beside = Onto::opened(&descriptor, None)?;
    not_the_build(&beside, &descriptor, &image)?;
    if let (Some(disk), Some(described)) = (onto.identity()?, beside.identity()?)
        && disk == described
    {
        anyhow::bail!(
            "{} is the file {} names too, and the descriptor goes beside the disk, never into \
             it: name the file otherwise -- nothing has been written",
            descriptor.display(),
            destination.display()
        );
    }
    let sector = onto.sector();
    let into = onto.into_file(
        destination,
        &format!("the virtual machine {}'s disk", machine.name),
    )?;
    let beside = beside.into_file(
        &descriptor,
        &format!(
            "the descriptor of the virtual machine {}'s disk",
            machine.name
        ),
    )?;
    no_other_file(&beside, &descriptor, named)?;
    asked((None, destination), Asked::BeforeReading, yes, output)?;
    let built = finished::Build::of(&machine.place, &image, keys, output)?;
    let described = crate::slot::described(&image, built)?;
    let slot = described.slot(&image)?;
    let system = slot.in_its_slot();
    let (data, list) = members(&machine.config)?;
    let on_the_esp: Vec<atomos_image::fat::File<'_>> = (!list.is_empty())
        .then_some(atomos_image::fat::File {
            path: atomos_image::disk::MEMBERS_FILE,
            contents: &list,
        })
        .into_iter()
        .collect();
    let layout = atomos_installer::layout::around_the_uki(
        &machine.config.name.value,
        (&described.uki, &on_the_esp),
        system,
        data,
        (sector, atomos_config::requirements::BOOT_DISK),
    );
    let laid = atomos_image::disk::lay_out(&layout).context("laying the disk out")?;
    let started = std::time::Instant::now();
    let mut file = into.emptied(destination)?;
    let extents = laid.extents();
    let disk = atomos_image::sparse::Disk {
        sectors: laid.bytes() / atomos_image::sparse::SECTOR,
        extents: &extents,
    };
    let stored = laid_into((&mut file, destination), &disk, (&described.uki, &list))?;
    let text = atomos_image::vmdk::descriptor(
        &disk,
        named,
        atomos_installer::layout::vmdk_content_id(&machine.name),
    )?;
    described_into((&mut beside.emptied(&descriptor)?, &descriptor), &text)?;
    output.summary(&written(
        (&machine.name, &described.version),
        (destination, &descriptor, sector),
        (laid.bytes(), stored, &layout.data),
        started.elapsed(),
    ));
    Ok(())
}

/// Each pool's member of the virtual machine `config` describes, marked
/// by a GUID drawn now, as `atomos install` draws an installed machine's
/// (Q-543), and their list on the ESP for the machine to take them by
/// (Q-370) -- no list where there is no pool.
///
/// # Errors
///
/// No randomness to draw the GUIDs from.
fn members(
    config: &atomos_config::schema::Config,
) -> Result<(Vec<atomos_image::disk::Data>, Vec<u8>), Error> {
    let partitions = config.virtual_partitions();
    let sizes: Vec<(&str, u64)> = partitions
        .iter()
        .map(|partition| (partition.pool.as_str(), partition.bytes))
        .collect();
    let data = atomos_installer::layout::virtual_data(&sizes)?;
    let list = if data.is_empty() {
        Vec::new()
    } else {
        atomos_installer::layout::listed(&data, atomos_image::disk::Transport::Internal)
            .into_bytes()
    };
    Ok((data, list))
}

/// The largest file read as a descriptor at the descriptor's place: a
/// descriptor is lines of text, a few hundred bytes as VMware and this
/// writer make one, and a file larger than this is a disk, whatever it
/// begins with.
const DESCRIPTOR_BOUND: usize = 64 << 10;

/// The file `beside` at `at`, where the descriptor of the raw disk `named`
/// goes, held to holding nothing a descriptor would destroy: nothing,
/// nothing yet, or the descriptor of that disk itself -- one an earlier
/// write left there, whose extents name `named` and no other file, written
/// over as the disk beside it is. A descriptor of another disk -- a VMware
/// machine's own, whose `<machine>.vmdk` names its `<machine>-flat.vmdk`, or
/// the one `runner.img` left where `runner.raw` would put its own -- is that
/// disk's way in, and a file of anything else -- a disk of VMware's own,
/// say -- is what it is: neither is written over by a name nobody gave.
///
/// # Errors
///
/// A file there that is no descriptor of `named`, or one that cannot be
/// read.
fn no_other_file(
    beside: &atomos_installer::device::IntoFile,
    at: &Path,
    named: &str,
) -> Result<(), Error> {
    let atomos_installer::device::IntoFile::There(file) = beside else {
        return Ok(());
    };
    let held = file
        .metadata()
        .and_then(|metadata| {
            let length = usize::try_from(metadata.len())
                .unwrap_or(usize::MAX)
                .min(DESCRIPTOR_BOUND + 1);
            let mut held = vec![0; length];
            std::os::unix::fs::FileExt::read_exact_at(file, &mut held, 0).map(|()| held)
        })
        .with_context(|| format!("cannot read {}", at.display()))?;
    let described = std::str::from_utf8(&held)
        .ok()
        .filter(|text| {
            held.len() <= DESCRIPTOR_BOUND && text.starts_with(atomos_image::vmdk::FIRST_LINE)
        })
        .map(atomos_image::vmdk::extent_files);
    match described {
        _ if held.is_empty() => Ok(()),
        Some(files) if files == [named] => Ok(()),
        Some(files) => anyhow::bail!(
            "{} is the descriptor of another disk -- its extents name {}, not {named} -- and \
             VMware's way into that disk: move it, or name the disk otherwise -- nothing has \
             been written",
            at.display(),
            if files.is_empty() {
                "no file".to_owned()
            } else {
                files
                    .iter()
                    .map(|file| format!("{file:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
        None => anyhow::bail!(
            "{} is there, and is no VMDK descriptor -- where the descriptor of the disk goes, \
             beside it: move it, or name the disk otherwise -- nothing has been written",
            at.display()
        ),
    }
}

/// `disk` written into `file`, the file at `at`, as a sparse raw disk,
/// synced, and read back through it ([`read_back`]) as holding the UKI
/// `uki` and the list `list`: how much of the file system the file takes,
/// its holes left out -- measured, as the file system allocated it.
///
/// # Errors
///
/// What the writer or the file said, or a disk that does not read back as
/// it was written -- after which what the file holds is no disk to start.
fn laid_into(
    (file, at): (&mut std::fs::File, &Path),
    disk: &atomos_image::sparse::Disk<'_>,
    (uki, list): (&[u8], &[u8]),
) -> Result<u64, Error> {
    atomos_image::raw::write(disk, file)
        .map_err(anyhow::Error::from)
        .and_then(|_| {
            file.sync_all()?;
            read_back(file, at, (uki, list))?;
            Ok(file.metadata()?.blocks() * 512)
        })
        .with_context(|| {
            format!(
                "writing the raw disk {} -- what it holds is no disk to start: write it again",
                at.display()
            )
        })
}

/// The disk at `at` read back (§7) through `written`, what it was written
/// through: the UKI `uki` the firmware starts its version by, and the list
/// of members `list` beside it -- none where it is empty.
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

/// The descriptor `text` written into `file`, the file at `at`, synced, and
/// read back through it (§7): the text as it was written.
///
/// # Errors
///
/// What the file said, or a descriptor that does not read back as written.
fn described_into((file, at): (&mut std::fs::File, &Path), text: &str) -> Result<(), Error> {
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| file.rewind())
        .and_then(|()| {
            let mut read = String::new();
            file.read_to_string(&mut read)?;
            Ok(read)
        })
        .map_err(anyhow::Error::from)
        .and_then(|read| {
            if read == text {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "it reads back as other text than was written"
                ))
            }
        })
        .with_context(|| {
            format!(
                "writing the descriptor {} -- VMware reads no disk through it: write it again",
                at.display()
            )
        })
}

/// What `atomos installer write` says of a virtual machine's disk: the
/// machine and its version, where the disk went and the descriptor beside
/// it, the sectors it is laid out in, how large it is to the machine and
/// what its file takes, its pools' partitions, and how long it took.
fn written(
    (machine, version): (&str, &str),
    (at, descriptor, sector): (&Path, &Path, sector::Size),
    (disk, stored, pools): (u64, u64, &[atomos_image::disk::Data]),
    took: std::time::Duration,
) -> Summary {
    let mut summary = Summary::new("Virtual machine's disk written");
    summary.row(["Machine".to_owned(), format!("{machine} {version}")]);
    summary.row([
        "Written to".to_owned(),
        format!(
            "{}, a sparse raw disk every hypervisor imports",
            at.display()
        ),
    ]);
    summary.row([
        "For VMware".to_owned(),
        format!(
            "{}, the flat VMDK descriptor it reads the same file through",
            descriptor.display()
        ),
    ]);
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
            "{} to the machine, of which the file takes {}, the rest holes",
            atomos_output::size(disk),
            atomos_output::size(stored)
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
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use atomos_image::sector::Size;
    use atomos_output::Output;

    use crate::command_line::arguments::Medium;
    use crate::install::finished::tests::a_build;
    use crate::testing::enrolling::tests::{a_system, an_image};

    /// The machine `runner` of the project `lab` in `at`, a virtual machine
    /// of the pools `pools` -- its file's `pools:` block, none where empty
    /// -- beside an installed `desk`.
    fn lab(at: &Path, pools: &str) {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: lab\nproprietary: false\nretention:\n  security_evidence: 90d\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\n    people: 4\nmachines:\n  - name: runner\n    instances: one\n  - name: desk\n    \
             instances: one\n\
             organisation: Example Studio\ntitle: The office's machines\nlanguage: en\n",
        )
        .expect("a project");
        let chosen = "keyboard: us\nlocale: C.UTF-8\nsleep: \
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
    const ONE_POOL: &str = "  - name: data\n    capacity: 1GiB\n    disks: 1\n    \
                            datasets:\n      - name: srv\n        path: /srv\n";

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
                settings: Vec::new(),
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

    /// The extents the descriptor at `at` describes, as a reader of the
    /// format reads its extent description: each one's size in sectors of
    /// 512 bytes and the file it names, every one flat from that file's
    /// start.
    fn described(at: &Path) -> Vec<(u64, String)> {
        std::fs::read_to_string(at)
            .expect("a descriptor")
            .lines()
            .filter_map(|line| line.strip_prefix("RW "))
            .map(|extent| {
                let (size, flat) = extent.split_once(" FLAT \"").expect("a flat extent");
                let name = flat.strip_suffix("\" 0").expect("from the file's start");
                (size.parse().expect("sectors"), name.to_owned())
            })
            .collect()
    }

    #[test]
    fn a_virtual_machine_s_disk_is_one_sparse_raw_file_and_its_descriptor_in_each_sector_size() {
        // Decision 0141 as amended (Q-427): one raw image, laid out in the
        // sectors said of it, the descriptor VMware reads it through beside
        // it; read back as a hypervisor reads it: the UKI its systemd-boot
        // starts, and the pool's partition by the GUID the list beside it
        // names -- drawn at every write, as `atomos install` draws an
        // installed machine's (Q-543).
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, ONE_POOL);
        let uki = built(at);
        let mut drawn = std::collections::BTreeSet::new();
        for (ending, sector) in [("img", Size::Bytes512), ("raw", Size::Bytes4096)] {
            let file = at.join(format!("runner-{}.{ending}", sector.bytes()));
            written(at, &file, Some(sector), (true, None)).expect("written");
            let read = atomos_image::read::image(&file).expect("read back");
            assert_eq!(read.format, atomos_image::read::Format::Raw);
            assert_eq!(read.uki, uki, "{sector}");
            assert!(read.started.is_some(), "{sector}");
            let listed = atomos_pools_model::members::read(
                &String::from_utf8(read.members.expect("listed")).expect("text"),
            )
            .expect("a list");
            let [member] = &listed[..] else {
                panic!("{sector}: not one member listed");
            };
            assert_eq!((member.pool.as_str(), member.number), ("data", 1));
            assert_eq!(
                member.transport,
                atomos_pools_model::members::Transport::Internal
            );
            assert!(
                read.partitions.contains(&member.partition),
                "{sector}: {:?}",
                read.partitions
            );
            assert!(drawn.insert(member.partition), "{sector}: drawn twice");
            assert_eq!(
                atomos_image::read::sector(&file).expect("its table"),
                sector
            );
            // The descriptor beside it names it, by its name alone, and its
            // exact size.
            let length = std::fs::metadata(&file).expect("there").len();
            assert_eq!(
                described(&file.with_extension("vmdk")),
                [(
                    length / 512,
                    file.file_name()
                        .expect("named")
                        .to_string_lossy()
                        .into_owned()
                )],
                "{sector}"
            );
            // Sparse, measured: of a disk of more than eighteen gibibytes, the
            // file takes what its tables, its ESP's and its slots' hold -- a
            // few mebibytes -- the rest holes.
            let stored = std::fs::metadata(&file).expect("there").blocks() * 512;
            assert!(
                stored < 64 << 20 && stored * 100 < length,
                "{sector}: {stored} bytes stored of {length}"
            );
        }
        // Over a file there already, and the descriptor an earlier write
        // left beside it -- one of this disk, whose extent names it: what
        // each held is gone.
        let again = at.join("again.img");
        std::fs::write(&again, vec![0xAA; 64 << 20]).expect("written");
        std::fs::write(
            at.join("again.vmdk"),
            "# Disk DescriptorFile\nCID=00000001\nRW 8 FLAT \"again.img\" 0\n",
        )
        .expect("written");
        written(at, &again, None, (true, None)).expect("written over");
        assert_eq!(
            atomos_image::read::image(&again).expect("read back").uki,
            uki
        );
        assert_eq!(
            described(&at.join("again.vmdk")),
            [(
                std::fs::metadata(&again).expect("there").len() / 512,
                "again.img".to_owned()
            )]
        );
        // An empty file where the descriptor goes holds nothing it would
        // destroy: it is written into.
        let empty = at.join("empty.vmdk");
        std::fs::write(&empty, b"").expect("written");
        let there =
            atomos_installer::device::IntoFile::There(std::fs::File::open(&empty).expect("opened"));
        super::no_other_file(&there, &empty, "empty.img").expect("taken");
    }

    /// Verifies: REQ-VAULT-347. Technique: decision table -- the ways a
    /// vault opens at boot, and none. Oracle: the coordinator's rulings of
    /// 2026-12-27 and 2026-12-28 on archreview-r91. A virtual machine whose
    /// vault opens at boot -- by its TPM, its hypervisor or a passphrase --
    /// is refused in the words every installer says, by the name of the
    /// warning its build says (`unbuilt-tpm-staging`), nothing written,
    /// whatever image it is written from; one with no vault is written.
    #[test]
    fn a_virtual_machine_whose_vault_opens_at_boot_is_refused_on_every_way() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, ONE_POOL);
        let runner = at.join("runner.atomos.yaml");
        let plain = std::fs::read_to_string(&runner).expect("read");
        let (file, descriptor) = (at.join("runner.img"), at.join("runner.vmdk"));
        for way in ["tpm", "hypervisor", "passphrase"] {
            // Its pool encrypted, which its vault opens.
            let encrypted = plain.replace("    disks: 1\n", "    disks: 1\n    encrypted: true\n");
            std::fs::write(&runner, format!("{encrypted}vault:\n  unlock: {way}\n"))
                .expect("written");
            built(at);
            let said = refused(written(at, &file, None, (true, None)));
            assert!(
                said.starts_with("runner's vault opens at boot with the device's own key")
                    && said.contains("05-setupbundle")
                    && said.contains("06-setupseals")
                    && said.contains("nothing has been written")
                    && said.contains("`unbuilt-tpm-staging`"),
                "{way}: {said}"
            );
            assert!(!file.exists() && !descriptor.exists(), "{way}");
        }
        // No vault: written from the image that ships.
        std::fs::write(&runner, &plain).expect("written");
        built(at);
        written(at, &file, None, (true, None)).expect("written");
    }

    #[test]
    fn a_virtual_machine_without_pools_lists_none_and_is_the_same_disk_written_twice() {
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
        // written again, in either sector size, by the same name in another
        // directory, it is the same file, byte for byte, and the same
        // descriptor: it names the disk beside it by its name alone.
        let elsewhere = at.join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("a directory");
        for sector in [Size::Bytes512, Size::Bytes4096] {
            let name = format!("runner-{}.img", sector.bytes());
            for into in [at, elsewhere.as_path()] {
                written(at, &into.join(&name), Some(sector), (true, None)).expect("written");
            }
            assert!(
                same_file(&elsewhere.join(&name), &at.join(&name)),
                "{name} written twice is two files"
            );
            let descriptor = format!("runner-{}.vmdk", sector.bytes());
            assert_eq!(
                std::fs::read(elsewhere.join(&descriptor)).expect("read"),
                std::fs::read(at.join(&descriptor)).expect("read"),
                "{descriptor} written twice is two descriptors"
            );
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
        // A name of a format of one hypervisor's, or of none: refused with
        // the one image's name to write instead (Q-427).
        for name in [
            "runner.qcow2",
            "runner.vmdk",
            "runner.vhd",
            "runner.vhdx",
            "runner",
        ] {
            let said = refused(written(at, &at.join(name), None, (true, None)));
            assert!(
                said.contains("is no raw disk's file")
                    && said.contains("one sparse raw image for every hypervisor")
                    && said.contains("decision 0141 as amended, Q-427")
                    && said.contains("name it runner.img or runner.raw")
                    && said.contains("the descriptor runner.vmdk written beside it")
                    && said.contains("nothing has been written"),
                "{name}: {said}"
            );
            assert!(!at.join(name).exists(), "{name}");
        }
        // A name the descriptor cannot quote, or that is no text, which it
        // could name only as another file.
        let unquotable = at.join("run\"ner.img");
        let untextual = at
            .join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"run\xffner.img"));
        for name in [&unquotable, &untextual] {
            let said = refused(written(at, name, None, (true, None)));
            assert!(
                said.contains(
                    "no name the descriptor VMware reads the disk through can call it by"
                ) && said.contains("nothing has been written"),
                "{said}"
            );
            assert!(!name.exists());
        }
        // A device's name, which is no raw disk's file: refused before it is
        // opened -- never asked root for.
        let said = refused(written(at, Path::new("/dev/sdb"), None, (true, None)));
        assert!(
            said.contains("/dev/sdb is no raw disk's file")
                && said.contains("name it sdb.img")
                && !said.contains("root"),
            "{said}"
        );
        // A device's name given to --yes, for a file.
        let said = refused(written(
            at,
            &at.join("runner.img"),
            None,
            (true, Some("sdb")),
        ));
        assert!(said.contains("--yes=sdb names a device"), "{said}");
        assert!(!at.join("runner.img").exists());
        assert!(!at.join("runner.vmdk").exists());
        // A file of the build it is written from.
        let said = refused(written(at, &at.join("runner.root.raw"), None, (true, None)));
        assert!(said.contains("of a build it is written from"), "{said}");
        // A build that is not there.
        let elsewhere = tempfile::tempdir().expect("a directory");
        let said = refused(super::super::command(
            &Medium::Write {
                destination: at.join("runner.img"),
                config: Some(at.join("runner.atomos.yaml")),
                images: Some(elsewhere.path().to_owned()),
                keys: None,
                settings: Vec::new(),
                cache: None,
                sector_size: None,
            },
            (true, None),
            &Output::new(false),
        ));
        assert!(said.contains("runner.manifest.json"), "{said}");
        assert!(!at.join("runner.img").exists());
        assert!(!at.join("runner.vmdk").exists());
    }

    #[test]
    fn a_descriptor_s_place_that_holds_anything_else_is_never_written_over() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, "");
        built(at);
        // A descriptor's place that is a link, or the disk's own file under
        // a second name: nothing is written through either.
        std::os::unix::fs::symlink(at.join("elsewhere.vmdk"), at.join("linked.vmdk"))
            .expect("a link");
        let said = refused(written(at, &at.join("linked.img"), None, (true, None)));
        assert!(said.contains("linked.vmdk is a link"), "{said}");
        assert!(!at.join("linked.img").exists());
        std::fs::write(at.join("twice.img"), b"held").expect("written");
        atomos_testkit::links::hard(at.join("twice.img"), at.join("twice.vmdk")).expect("a link");
        let said = refused(written(at, &at.join("twice.img"), None, (true, None)));
        assert!(
            said.contains("twice.vmdk is the file")
                && said.contains("the descriptor goes beside the disk, never into it"),
            "{said}"
        );
        assert_eq!(std::fs::read(at.join("twice.img")).expect("read"), b"held");
        // A file of anything but a descriptor where the descriptor goes --
        // a disk of VMware's own, say: never written over by a name nobody
        // gave, and the disk beside it not written either.
        std::fs::write(at.join("theirs.vmdk"), b"KDMV, a disk of VMware's own").expect("written");
        let said = refused(written(at, &at.join("theirs.img"), None, (true, None)));
        assert!(
            said.contains("theirs.vmdk is there, and is no VMDK descriptor")
                && said.contains("move it, or name the disk otherwise"),
            "{said}"
        );
        assert_eq!(
            std::fs::read(at.join("theirs.vmdk")).expect("read"),
            b"KDMV, a disk of VMware's own"
        );
        assert!(!at.join("theirs.img").exists());
        // A file larger than any descriptor is a disk, whatever its first
        // line says; and so is one that is no text.
        for (name, bytes) in [
            (
                "large",
                [
                    atomos_image::vmdk::FIRST_LINE.as_bytes(),
                    b"\nRW 8 FLAT \"large.img\" 0\n",
                    &vec![b'#'; 64 << 10],
                ]
                .concat(),
            ),
            (
                "binary",
                [atomos_image::vmdk::FIRST_LINE.as_bytes(), b"\n\xff\xfe"].concat(),
            ),
        ] {
            let descriptor = at.join(format!("{name}.vmdk"));
            std::fs::write(&descriptor, &bytes).expect("written");
            let said = refused(written(
                at,
                &at.join(format!("{name}.img")),
                None,
                (true, None),
            ));
            assert!(
                said.contains(&format!("{name}.vmdk is there, and is no VMDK descriptor")),
                "{said}"
            );
            assert_eq!(std::fs::read(&descriptor).expect("read"), bytes);
        }
        // One that cannot be read is said so.
        let unreadable = at.join("locked.vmdk");
        std::fs::write(&unreadable, b"# Disk DescriptorFile\n").expect("written");
        let write_only = atomos_installer::device::IntoFile::There(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&unreadable)
                .expect("opened"),
        );
        let said = refused(super::no_other_file(&write_only, &unreadable, "locked.img"));
        assert!(
            said.contains(&format!("cannot read {}", unreadable.display())),
            "{said}"
        );
    }

    #[test]
    fn a_descriptor_of_another_disk_is_never_written_over() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, "");
        built(at);
        // A descriptor of another disk is that disk's way in: a VMware
        // machine's own, naming its flat file; the one `pair.img` left,
        // where `pair.raw` would put its own; one naming this disk and
        // another; one whose extents name no file at all. None is written
        // over, nor the disk beside it.
        for (disk, descriptor, text, names) in [
            (
                "vm.img",
                "vm.vmdk",
                "# Disk DescriptorFile\nCID=fffffffe\nRW 41943040 FLAT \"vm-flat.vmdk\" 0\n\
                 ddb.uuid = \"60 00 C2 9b\"\n",
                "\"vm-flat.vmdk\", not vm.img",
            ),
            (
                "pair.raw",
                "pair.vmdk",
                "# Disk DescriptorFile\nRW 8 FLAT \"pair.img\" 0\n",
                "\"pair.img\", not pair.raw",
            ),
            (
                "split.img",
                "split.vmdk",
                "# Disk DescriptorFile\nRW 8 FLAT \"split.img\" 0\nRW 8 FLAT \"more.img\" 0\n",
                "\"split.img\", \"more.img\", not split.img",
            ),
            (
                "zero.img",
                "zero.vmdk",
                "# Disk DescriptorFile\nRW 8 ZERO\n",
                "no file, not zero.img",
            ),
        ] {
            std::fs::write(at.join(descriptor), text).expect("written");
            let said = refused(written(at, &at.join(disk), None, (true, None)));
            assert!(
                said.contains(&format!(
                    "{descriptor} is the descriptor of another disk -- its extents name {names} --"
                )) && said.contains("move it, or name the disk otherwise"),
                "{said}"
            );
            assert_eq!(
                std::fs::read_to_string(at.join(descriptor)).expect("read"),
                text
            );
            assert!(!at.join(disk).exists(), "{disk}");
        }
    }

    #[test]
    fn a_file_that_takes_no_disk_or_reads_none_back_is_said_to_hold_none() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("runner.img");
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
        // A file opened for reading alone takes nothing written.
        let mut file = std::fs::File::open(&at).expect("opened");
        let refused =
            super::laid_into((&mut file, &at), &disk, (b"a uki", b"")).expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains(&format!("writing the raw disk {}", at.display()))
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
    fn a_descriptor_that_is_not_written_or_reads_back_otherwise_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path().join("runner.vmdk");
        // Written and read back as written.
        let mut file = std::fs::File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&at)
            .expect("made");
        super::described_into((&mut file, &at), "# Disk DescriptorFile\n").expect("written");
        assert_eq!(
            std::fs::read_to_string(&at).expect("read"),
            "# Disk DescriptorFile\n"
        );
        // A file opened for reading alone takes nothing written.
        let mut read_only = std::fs::File::open(&at).expect("opened");
        let said = atomos_error::said(
            super::described_into((&mut read_only, &at), "text")
                .expect_err("refused")
                .as_ref(),
        );
        assert!(
            said.contains(&format!("writing the descriptor {}", at.display()))
                && said.contains("VMware reads no disk through it"),
            "{said}"
        );
        // One not emptied first, holding more than is written, reads back
        // as other text.
        let mut longer = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&at)
            .expect("opened");
        let said = atomos_error::said(
            super::described_into((&mut longer, &at), "# Disk")
                .expect_err("refused")
                .as_ref(),
        );
        assert!(
            said.contains("reads back as other text than was written"),
            "{said}"
        );
    }

    #[test]
    fn a_disk_that_does_not_read_back_as_written_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        lab(at, ONE_POOL);
        let uki = built(at);
        let file = at.join("runner.img");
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
    fn the_summary_says_the_machine_its_files_its_sectors_and_its_pools() {
        let pools = [atomos_image::disk::Data {
            name: "data:1".to_owned(),
            bytes: 1 << 30,
            guid: atomos_image::gpt::Guid::from_bytes([1; 16]),
        }];
        let said = |sector, pools: &[atomos_image::disk::Data]| {
            super::written(
                ("runner", "20261220t1200z"),
                (Path::new("runner.img"), Path::new("runner.vmdk"), sector),
                (21 << 30, 300 << 20, pools),
                std::time::Duration::ZERO,
            )
        };
        let expected = |laid: &str, pools: &str| {
            let mut summary = atomos_output::Summary::new("Virtual machine's disk written");
            summary.row(["Machine", "runner 20261220t1200z"]);
            summary.row([
                "Written to",
                "runner.img, a sparse raw disk every hypervisor imports",
            ]);
            summary.row([
                "For VMware",
                "runner.vmdk, the flat VMDK descriptor it reads the same file through",
            ]);
            summary.row(["Laid out in", laid]);
            summary.row([
                "Size".to_owned(),
                format!(
                    "{} to the machine, of which the file takes {}, the rest holes",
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
