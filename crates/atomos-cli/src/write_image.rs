// SPDX-License-Identifier: Apache-2.0

//! `atomos write-image`: a disk image onto a device, as `dd` writes it, and
//! visibly (Q-085, Q-111).
//!
//! Building an image and putting it on a stick are two acts, so this is a
//! command of its own and nothing in a configuration: it writes a `raw` image
//! -- or, once there is one, an installer medium -- onto a device, with the
//! progress on the screen. Everything that could stop it is asked before the
//! first byte is written: whether the image is one, whether the device is a
//! whole disk, large enough and in use by nothing, and whether this is root,
//! which writing to a device needs -- never found out halfway.
//!
//! **And a person says yes to the disk by name** (Q-111): its vendor, model,
//! size and whether it is removable, out of `/sys/block`, and the word `yes`
//! typed out -- or `--yes`, for a script. A run with nobody there and no
//! `--yes` is refused before the first step. A disk that is not removable is
//! not refused: a server's second disk is a disk somebody writes an image onto.
//!
//! What the image does not store is not written as zeroes: the device is told
//! to zero those ranges itself (`fallocate` with `FALLOC_FL_ZERO_RANGE`, the
//! kernel's `BLKZEROOUT`), which a disk that knows how does without a byte of
//! them crossing the bus.

use std::cell::Cell;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_output::{Output, Route, Summary};

/// How much is read and written at once.
const CHUNK: usize = 4 << 20;

/// What the image is written onto.
#[derive(Debug, PartialEq, Eq)]
enum Destination {
    /// A whole disk: a stick, a card, a drive.
    Device,
    /// A file, which an image can be copied into like any other.
    File,
}

/// How far the write is, said to the step it is.
struct Moved<'a> {
    route: &'a Route,
    step: usize,
    done: Cell<u64>,
    total: u64,
}

impl Moved<'_> {
    fn advance(&self, bytes: u64) {
        self.done.set(self.done.get() + bytes);
        self.route.bytes(self.step, self.done.get(), self.total);
    }
}

/// Write `source` onto `destination`, confirmed by a person or by `--yes`.
///
/// # Errors
///
/// Why it was not written, said before anything was -- or what went wrong
/// while it was, naming how far it got.
pub(crate) fn write_image(
    source: &Path,
    destination: &Path,
    yes: bool,
    output: &Output,
) -> Result<()> {
    let kind = destination_of(destination)?;
    the_image_is_not_where_it_goes(source, destination)?;
    // Before the first step: a run that would stop to ask, with nobody there
    // to answer, is refused now rather than halfway (§6b).
    if kind == Destination::Device && !yes && !atomos_tui::attended() {
        return Err(atomos_tui::Error::Unattended(format!(
            "writing over {}",
            destination.display()
        ))
        .into());
    }

    let route = output.route(format!(
        "Write {} to {}",
        source.display(),
        destination.display()
    ));
    let checking_source = route.add(format!("Check source image {}", source.display()));
    let checking_destination = route.add(format!("Check destination {}", destination.display()));
    let writing = route.add("Write image");
    let flushing = route.add(if kind == Destination::Device {
        "Flush to the device"
    } else {
        "Flush to disk"
    });
    route.plan();

    let (mut image, size) = route.run(checking_source, || {
        // Looked at before it is opened: opening a named pipe waits for
        // somebody to write into it, which nobody may ever do.
        let found = std::fs::metadata(source)
            .with_context(|| format!("cannot read {}", source.display()))?;
        // A pipe or a device has no length to look at both ends of: an image
        // is a file atomos wrote.
        if !found.is_file() {
            anyhow::bail!(
                "{} is not a file: an image is the `raw` file a build wrote",
                source.display()
            );
        }
        let mut image = std::fs::File::open(source)
            .with_context(|| format!("cannot read {}", source.display()))?;
        let size = found.len();
        is_a_disk_image(&mut image, size).with_context(|| format!("{}", source.display()))?;
        Ok::<_, anyhow::Error>((image, size))
    })?;
    let (mut out, disk) = route.run(checking_destination, || match kind {
        Destination::Device => {
            the_device(source, destination, size).map(|(file, disk)| (file, Some(disk)))
        }
        Destination::File => std::fs::File::create(destination)
            .map(|file| (Out::buffered(file), None))
            .with_context(|| format!("cannot write {}", destination.display())),
    })?;

    if let Some(disk) = &disk
        && !yes
    {
        let confirmed = output.suspended(|| {
            atomos_tui::confirm(
                &format!(
                    "Everything on {} ({disk}) will be overwritten.",
                    destination.display()
                ),
                "yes",
            )
        })?;
        if !confirmed {
            anyhow::bail!(
                "not confirmed, and nothing has been written to {}",
                destination.display()
            );
        }
    }

    let moved = Moved {
        route: &route,
        step: writing,
        done: Cell::new(0),
        total: size,
    };
    let interrupted = |error: anyhow::Error| {
        error.context(format!(
            "writing {} to {}: what is there now is neither the old contents nor the image",
            source.display(),
            destination.display()
        ))
    };
    route
        .run(writing, || copy(&mut image, &mut out, size, &kind, &moved))
        .map_err(interrupted)?;
    // On the device, not in the page cache: a stick pulled out the moment this
    // says it is done has the image on it.
    route
        .run(flushing, || {
            out.file
                .sync_all()
                .context("making sure it reached the device")
        })
        .map_err(interrupted)?;
    route.finish();

    output.summary(&written(
        source,
        destination,
        disk.as_deref(),
        size,
        route.elapsed(),
    ));
    Ok(())
}

/// What `write-image` says when it is done.
fn written(
    source: &Path,
    destination: &Path,
    disk: Option<&str>,
    size: u64,
    took: std::time::Duration,
) -> Summary {
    let mut summary = Summary::new("Image written");
    summary.row(["Image", &source.display().to_string()]);
    summary.row([
        "Written to".to_owned(),
        match disk {
            Some(disk) => format!("{} ({disk})", destination.display()),
            None => destination.display().to_string(),
        },
    ]);
    summary.row([
        "Size",
        &format!("{} ({size} bytes)", atomos_output::size(size)),
    ]);
    summary.row(["Took", &atomos_output::duration(took)]);
    if disk.is_some() {
        if let Some(rate) = per_second(size, took) {
            summary.row(["Rate", &format!("{}/s", atomos_output::size(rate))]);
        }
        summary.row(["Device", "flushed; it may be removed now"]);
    }
    summary
}

/// Bytes a second, over a time long enough to say one.
///
/// Only for a device, where every byte of the image goes out, holes as
/// zeroes: into a file the holes stay holes and the data may be shared rather
/// than copied, and the size over the time is a number nothing moved at.
fn per_second(bytes: u64, took: std::time::Duration) -> Option<u64> {
    let micros = u64::try_from(took.as_micros())
        .ok()
        .filter(|micros| *micros >= 1_000_000)?;
    u64::try_from(u128::from(bytes) * 1_000_000 / u128::from(micros)).ok()
}

/// Refuse what is not a disk image: a GUID partition table where one starts,
/// and none of the formats only a hypervisor reads.
fn is_a_disk_image(image: &mut std::fs::File, size: u64) -> Result<()> {
    if size < 1024 {
        anyhow::bail!("too short to be a disk image: {size} bytes");
    }
    let mut front = [0u8; 1024];
    image
        .read_exact(&mut front)
        .context("too short to be a disk image")?;
    let mut back = [0u8; 512];
    image.seek(SeekFrom::Start(size - 512))?;
    image.read_exact(&mut back)?;
    image.seek(SeekFrom::Start(0))?;
    refused(&front, &back).map_or(Ok(()), |why| Err(anyhow::anyhow!(why)))
}

/// Why an image whose first kilobyte and last sector these are is not one to
/// write onto a disk, if it is not.
fn refused(front: &[u8; 1024], back: &[u8; 512]) -> Option<String> {
    let hypervisors = [(&b"QFI\xfb"[..], "qcow2"), (&b"KDMV"[..], "VMDK")];
    if let Some((_, format)) = hypervisors
        .iter()
        .find(|(magic, _)| front.starts_with(magic))
    {
        return Some(format!(
            "a {format} disk, which a hypervisor reads and a machine does not: write the raw \
             image, the one ending in .img"
        ));
    }
    if back.starts_with(b"conectix") {
        return Some(
            "a VHD, which is the raw disk with a footer a machine has no use for: write the raw \
             image, the one ending in .img"
                .to_owned(),
        );
    }
    (front[510..512] != [0x55, 0xaa] || &front[512..520] != b"EFI PART").then(|| {
        "not a disk image with a GUID partition table, which is what atomos writes: a `raw` \
         image from `output`"
            .to_owned()
    })
}

/// Refuse to write an image over itself -- by its own name, another link to
/// it, or a device that is the image's own: the destination is emptied before
/// a byte is copied, and what was the image would be gone.
fn the_image_is_not_where_it_goes(source: &Path, destination: &Path) -> Result<()> {
    let (Ok(image), Ok(there)) = (std::fs::metadata(source), std::fs::metadata(destination)) else {
        return Ok(());
    };
    let same_file = image.dev() == there.dev() && image.ino() == there.ino();
    let same_device = image.file_type().is_block_device()
        && there.file_type().is_block_device()
        && image.rdev() == there.rdev();
    if same_file || same_device {
        anyhow::bail!(
            "{} is the image {} itself, and writing it there would empty it before a byte was \
             copied: name another destination",
            destination.display(),
            source.display()
        );
    }
    Ok(())
}

/// Whether the destination is a device or a file -- or something that is
/// neither, which is refused.
fn destination_of(destination: &Path) -> Result<Destination> {
    match std::fs::metadata(destination) {
        Ok(found) if found.file_type().is_block_device() => Ok(Destination::Device),
        Ok(found) if found.is_file() => Ok(Destination::File),
        Ok(_) => anyhow::bail!(
            "{} is neither a disk nor a file: name the disk, /dev/sdb for example, or a file",
            destination.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Destination::File),
        Err(error) => {
            Err(error).with_context(|| format!("cannot look at {}", destination.display()))
        }
    }
}

/// The device, opened for this program alone, once everything that would
/// stop the write has been asked; and what it is, as a person recognises it.
fn the_device(source: &Path, device: &Path, size: u64) -> Result<(Out, String)> {
    // First, because it is the one a person can do something about at once.
    if !rustix::process::geteuid().is_root() {
        anyhow::bail!(
            "writing to {} needs root, and nothing has been written: run it as `sudo atomos \
             write-image {} {}`",
            device.display(),
            source.display(),
            device.display()
        );
    }
    let rdev = std::fs::metadata(device)
        .with_context(|| format!("cannot look at {}", device.display()))?
        .rdev();
    let numbers = (rustix::fs::major(rdev), rustix::fs::minor(rdev));
    let sys = PathBuf::from(format!("/sys/dev/block/{}:{}", numbers.0, numbers.1));
    if sys.join("partition").exists() {
        anyhow::bail!(
            "{} is a partition, and an image is a whole disk with its own table: name the disk \
             it is on",
            device.display()
        );
    }
    let used = in_use(
        &sys,
        &std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(),
    );
    if !used.is_empty() {
        anyhow::bail!(
            "{} is in use -- mounted at {} -- and nothing has been written: unmount it first",
            device.display(),
            used.join(", ")
        );
    }
    // Exclusively: the kernel refuses a device something else holds, which is
    // what a check of the mounts cannot see -- a swap, a RAID, a volume group.
    let block = std::fs::read_to_string(sys.join("queue/logical_block_size"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(512);
    sectors_fit(device, block)?;
    let mut out = Out::open(device, true, block).with_context(|| {
        format!(
            "{} could not be opened for this program alone -- something holds it, a swap, a \
             RAID or a volume group -- and nothing has been written",
            device.display()
        )
    })?;
    let holds = out
        .file
        .seek(SeekFrom::End(0))
        .with_context(|| format!("cannot tell how large {} is", device.display()))?;
    out.file.seek(SeekFrom::Start(0))?;
    if holds < size {
        anyhow::bail!(
            "{} holds {holds} bytes and the image is {size}: it does not fit, and nothing has \
             been written",
            device.display()
        );
    }
    Ok((out, described(&sys, holds)))
}

/// Whether a device's sectors are the image's: a partition table is laid out
/// in sectors, and the image's are 512 bytes. On a disk of 4096-byte sectors
/// the firmware and the kernel look for the table at byte 4096, find nothing,
/// and the disk that was written does not boot -- with every byte of it where
/// it was meant to go.
fn sectors_fit(device: &Path, block: u64) -> Result<()> {
    if block == 512 {
        return Ok(());
    }
    anyhow::bail!(
        "{} has sectors of {block} bytes, and the image's partition table is laid out in sectors \
         of 512: firmware would look for it at byte {block} and find none. Nothing has been \
         written; a disk of 512-byte sectors -- most USB sticks and SATA disks -- takes it",
        device.display()
    )
}

/// A disk as a person recognises it: who made it, what it is called, how
/// large it is, and whether it comes out -- `SanDisk Cruzer Blade, 28.7 GiB,
/// removable`. What the kernel does not know is left out rather than guessed.
fn described(sys: &Path, holds: u64) -> String {
    let read = |name: &str| {
        std::fs::read_to_string(sys.join(name))
            .ok()
            .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|text| !text.is_empty())
    };
    let mut parts = Vec::new();
    let maker: Vec<String> = [read("device/vendor"), read("device/model")]
        .into_iter()
        .flatten()
        .collect();
    if !maker.is_empty() {
        parts.push(maker.join(" "));
    }
    parts.push(atomos_output::size(holds));
    parts.push(
        match read("removable").as_deref() {
            Some("1") => "removable",
            _ => "not removable",
        }
        .to_owned(),
    );
    parts.join(", ")
}

/// Where the disk under `sys` or any of its partitions is mounted, as
/// `/proc/self/mountinfo` says.
fn in_use(sys: &Path, mountinfo: &str) -> Vec<String> {
    let mut numbers: Vec<String> = std::fs::read_to_string(sys.join("dev"))
        .map(|dev| vec![dev.trim().to_owned()])
        .unwrap_or_default();
    if let Ok(entries) = std::fs::read_dir(sys) {
        for entry in entries.flatten() {
            if entry.path().join("partition").exists()
                && let Ok(dev) = std::fs::read_to_string(entry.path().join("dev"))
            {
                numbers.push(dev.trim().to_owned());
            }
        }
    }
    mounted(&numbers, mountinfo)
}

/// The mount points of these devices, by their numbers, in a mountinfo.
fn mounted(numbers: &[String], mountinfo: &str) -> Vec<String> {
    mountinfo
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let (number, point) = (fields.get(2)?, fields.get(4)?);
            numbers
                .iter()
                .any(|wanted| wanted == number)
                .then(|| (*point).to_owned())
        })
        .collect()
}

/// Every byte of the image onto the destination: what the image stores, and
/// zeroes where it stores nothing -- on a device, which holds whatever was
/// there before; a file is left with holes where the image has them.
fn copy(
    image: &mut std::fs::File,
    out: &mut Out,
    size: u64,
    kind: &Destination,
    progress: &Moved<'_>,
) -> Result<()> {
    let mut storage = vec![0u8; CHUNK + ALIGNED];
    // A buffer the kernel can move straight to the device: aligned in memory,
    // which a vector of bytes is not of its own accord.
    let start = storage.as_ptr().align_offset(ALIGNED).min(ALIGNED);
    let buffer = &mut storage[start..start + CHUNK];
    let mut at = 0;
    while at < size {
        // Where the image next holds anything; the end when nothing does. A
        // filesystem that cannot say is taken to hold data here, so that
        // nothing it holds is taken for a hole.
        let data = match rustix::fs::seek(&*image, rustix::fs::SeekFrom::Data(at)) {
            Ok(data) => data.min(size),
            Err(rustix::io::Errno::NXIO) => size,
            Err(_) => at,
        };
        if data > at {
            let hole = data - at;
            if *kind == Destination::Device {
                out.zero(hole, buffer)?;
            } else {
                out.skip(hole)?;
            }
            progress.advance(hole);
            at = data;
            continue;
        }
        let hole = rustix::fs::seek(&*image, rustix::fs::SeekFrom::Hole(at)).unwrap_or(size);
        // Into a file, by the kernel and not through this program: on a
        // filesystem that shares extents the data is not even copied.
        if *kind == Destination::File && out.copied(image, at, hole.min(size) - at, progress)? {
            at = hole.min(size);
            continue;
        }
        image.seek(SeekFrom::Start(at))?;
        let mut left = hole.min(size) - at;
        while left > 0 {
            let take = usize::try_from(left.min(CHUNK as u64))?;
            image.read_exact(&mut buffer[..take])?;
            out.write(&buffer[..take])?;
            progress.advance(take as u64);
            left -= take as u64;
            at += take as u64;
        }
    }
    if *kind == Destination::File {
        out.file.set_len(size)?;
    }
    Ok(())
}

/// What a buffer is aligned to for a write past the page cache: the largest
/// logical block a disk has.
const ALIGNED: usize = 4096;

/// Where the bytes go, and how.
///
/// Onto a device, **past the page cache** (`O_DIRECT`): what the progress says
/// is written is on the device rather than in memory, and the flush at the end
/// is not a minute of silence while a stick takes the hundreds of megabytes the
/// page cache held back. Such a write wants its buffer, its place and its
/// length aligned to the device's logical block; one that is not -- the end of
/// an image whose size is no multiple of it -- goes through the page cache
/// instead, and the flush at the end covers it.
struct Out {
    file: std::fs::File,
    direct: bool,
    block: u64,
    at: u64,
}

impl Out {
    /// A device, or a file standing in for one in a test: for this program
    /// alone if `exclusive`, and past the page cache where the kernel takes
    /// that for it.
    fn open(path: &Path, exclusive: bool, block: u64) -> std::io::Result<Self> {
        let opened = |direct: bool| {
            let mut flags = rustix::fs::OFlags::empty();
            if exclusive {
                flags |= rustix::fs::OFlags::EXCL;
            }
            if direct {
                flags |= rustix::fs::OFlags::DIRECT;
            }
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(flags.bits().cast_signed())
                .open(path)
        };
        match opened(true) {
            Ok(file) => Ok(Self {
                file,
                direct: true,
                block: block.max(1),
                at: 0,
            }),
            // A filesystem that takes no write past its cache.
            Err(error) if error.raw_os_error() == Some(rustix::io::Errno::INVAL.raw_os_error()) => {
                opened(false).map(Self::buffered)
            }
            Err(error) => Err(error),
        }
    }

    /// A file, written through the page cache.
    fn buffered(file: std::fs::File) -> Self {
        Self {
            file,
            direct: false,
            block: 1,
            at: 0,
        }
    }

    /// Whether a write of these bytes here can go past the page cache.
    fn aligned(&self, bytes: &[u8]) -> bool {
        self.at.is_multiple_of(self.block)
            && (bytes.len() as u64).is_multiple_of(self.block)
            && bytes.as_ptr().align_offset(ALIGNED) == 0
    }

    /// From here on through the page cache.
    fn through_the_cache(&mut self) -> std::io::Result<()> {
        if self.direct {
            let flags = rustix::fs::fcntl_getfl(&self.file)?;
            rustix::fs::fcntl_setfl(&self.file, flags - rustix::fs::OFlags::DIRECT)?;
            self.direct = false;
        }
        Ok(())
    }

    /// These bytes, here.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if self.direct && !self.aligned(bytes) {
            self.through_the_cache()?;
        }
        self.file.write_all(bytes)?;
        self.at += bytes.len() as u64;
        Ok(())
    }

    /// This many bytes of the image from `from` on, copied by the kernel; or
    /// nothing and `false` where it copies none between these two files.
    fn copied(
        &mut self,
        image: &std::fs::File,
        from: u64,
        length: u64,
        progress: &Moved<'_>,
    ) -> std::io::Result<bool> {
        /// As much as is asked of the kernel at once: often enough for the
        /// progress to move.
        const AT_ONCE: u64 = 64 << 20;
        let (mut source, mut target, mut left) = (from, self.at, length);
        while left > 0 {
            let take = usize::try_from(left.min(AT_ONCE)).map_err(std::io::Error::other)?;
            match rustix::fs::copy_file_range(
                image,
                Some(&mut source),
                &self.file,
                Some(&mut target),
                take,
            ) {
                Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(copied) => {
                    left -= copied as u64;
                    progress.advance(copied as u64);
                }
                Err(
                    rustix::io::Errno::XDEV
                    | rustix::io::Errno::INVAL
                    | rustix::io::Errno::NOSYS
                    | rustix::io::Errno::OPNOTSUPP,
                ) if left == length => return Ok(false),
                Err(error) => return Err(error.into()),
            }
        }
        self.at = target;
        self.file.seek(SeekFrom::Start(self.at))?;
        Ok(true)
    }

    /// Past this many bytes the image does not hold, leaving a file's hole.
    fn skip(&mut self, length: u64) -> std::io::Result<()> {
        self.at += length;
        self.file.seek(SeekFrom::Start(self.at)).map(drop)
    }

    /// This many zeroes from here.
    ///
    /// The device is told to zero the range itself -- `FALLOC_FL_ZERO_RANGE`,
    /// the kernel's `BLKZEROOUT` -- which a disk that can does without the
    /// zeroes crossing the bus, and the kernel does for one that cannot.
    /// Written by hand only where the kernel refuses the call: a device older
    /// than it, or a range it will not take.
    fn zero(&mut self, length: u64, buffer: &mut [u8]) -> std::io::Result<()> {
        if rustix::fs::fallocate(
            &self.file,
            rustix::fs::FallocateFlags::ZERO_RANGE | rustix::fs::FallocateFlags::KEEP_SIZE,
            self.at,
            length,
        )
        .is_ok()
        {
            return self.skip(length);
        }
        buffer.fill(0);
        let mut left = length;
        while left > 0 {
            let take =
                usize::try_from(left.min(buffer.len() as u64)).map_err(std::io::Error::other)?;
            self.write(&buffer[..take])?;
            left -= take as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_output::Output;

    use super::{ALIGNED, Out, mounted, per_second, refused, sectors_fit, write_image};

    #[test]
    fn a_disk_of_other_sectors_than_the_image_s_is_refused_before_a_byte() {
        let device = Path::new("/dev/sdx");
        sectors_fit(device, 512).expect("the image's own");
        let said = sectors_fit(device, 4096)
            .expect_err("a 4Kn disk")
            .to_string();
        assert!(said.contains("sectors of 4096 bytes"), "{said}");
        assert!(said.contains("Nothing has been written"), "{said}");
    }

    /// The first kilobyte of a GPT disk.
    fn gpt() -> [u8; 1024] {
        let mut front = [0u8; 1024];
        front[510..512].copy_from_slice(&[0x55, 0xaa]);
        front[512..520].copy_from_slice(b"EFI PART");
        front
    }

    #[test]
    fn only_a_disk_with_a_partition_table_is_written() {
        assert_eq!(refused(&gpt(), &[0; 512]), None);
        let mut qcow2 = [0u8; 1024];
        qcow2[..4].copy_from_slice(b"QFI\xfb");
        assert!(refused(&qcow2, &[0; 512]).is_some_and(|why| why.contains("qcow2")));
        let mut vmdk = [0u8; 1024];
        vmdk[..4].copy_from_slice(b"KDMV");
        assert!(refused(&vmdk, &[0; 512]).is_some_and(|why| why.contains("VMDK")));
        let mut footer = [0u8; 512];
        footer[..8].copy_from_slice(b"conectix");
        assert!(refused(&gpt(), &footer).is_some_and(|why| why.contains("VHD")));
        assert!(refused(&[0; 1024], &[0; 512]).is_some_and(|why| why.contains("GUID")));
    }

    #[test]
    fn a_rate_is_said_only_over_a_second() {
        let second = std::time::Duration::from_secs(1);
        assert_eq!(per_second(4 << 30, 8 * second), Some(512 << 20));
        assert_eq!(per_second(4 << 30, second / 2), None);
        assert_eq!(per_second(4 << 30, std::time::Duration::ZERO), None);
    }

    /// Write data, zeroes and a tail that no block is a multiple of, as a
    /// device would be written, into a file in `directory`; answer whether the
    /// writes went past the page cache, and what the file holds.
    fn as_onto_a_device(directory: &Path) -> (bool, Vec<u8>) {
        std::fs::create_dir_all(directory).expect("made");
        let path = directory.join(format!("device-{}", std::process::id()));
        std::fs::write(&path, vec![0xee; 5 * ALIGNED]).expect("what was there before");
        let mut out = Out::open(&path, false, 512).expect("opened");
        let direct = out.direct;
        let mut storage = vec![0u8; 3 * ALIGNED];
        let start = storage.as_ptr().align_offset(ALIGNED);
        let buffer = &mut storage[start..start + 2 * ALIGNED];
        buffer.fill(0x11);
        out.write(buffer).expect("two blocks");
        out.zero(ALIGNED as u64, buffer).expect("one of zeroes");
        out.write(&[0x22; 100]).expect("a tail");
        out.file.sync_all().expect("flushed");
        let held = std::fs::read(&path).expect("there");
        let _ = std::fs::remove_file(&path);
        (direct, held)
    }

    #[test]
    fn a_device_is_written_past_the_cache_where_it_can_be_and_through_it_where_not() {
        let expected = |held: &[u8]| {
            held[..2 * ALIGNED].iter().all(|byte| *byte == 0x11)
                && held[2 * ALIGNED..3 * ALIGNED].iter().all(|byte| *byte == 0)
                && held[3 * ALIGNED..3 * ALIGNED + 100]
                    .iter()
                    .all(|byte| *byte == 0x22)
                && held[3 * ALIGNED + 100..].iter().all(|byte| *byte == 0xee)
        };
        // A filesystem that writes past its cache, as a disk does: the tail
        // goes through the cache after the blocks went past it.
        let (direct, held) =
            as_onto_a_device(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/devices"));
        assert!(expected(&held), "every byte where it belongs");
        // And one that takes no such write: through the cache from the start.
        let (cached, held) = as_onto_a_device(&std::env::temp_dir().join("atomos-devices"));
        assert!(expected(&held), "every byte where it belongs");
        assert!(
            direct || !cached,
            "where one goes past the cache, it is the disk's"
        );
    }

    #[test]
    fn a_device_is_in_use_where_it_or_a_partition_of_it_is_mounted() {
        let mountinfo = "22 1 259:2 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw\n\
                         30 22 8:17 / /media/stick rw - vfat /dev/sdb1 rw\n\
                         31 22 0:5 / /dev rw - devtmpfs udev rw\n";
        let numbers = ["8:16".to_owned(), "8:17".to_owned()];
        assert_eq!(mounted(&numbers, mountinfo), ["/media/stick"]);
        assert_eq!(
            mounted(&["8:32".to_owned()], mountinfo),
            Vec::<String>::new()
        );
    }

    #[test]
    fn an_image_copied_into_a_file_is_the_image_holes_and_all() {
        let directory =
            std::env::temp_dir().join(format!("atomos-write-image-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("made");
        let source = directory.join("gw.img");
        let mut image = vec![0u8; 16 << 20];
        image[..1024].copy_from_slice(&gpt());
        image[(9 << 20)..(9 << 20) + 5].copy_from_slice(b"later");
        std::fs::write(&source, &image).expect("written");
        let destination = directory.join("copy.img");

        let output = Output::new(false);
        write_image(&source, &destination, false, &output).expect("written");
        let copied = std::fs::read(&destination).expect("there");
        let refused = write_image(&directory.join("missing"), &destination, false, &output);
        let onto_a_directory = write_image(&source, &directory, false, &output);
        // Never over itself, by its own name or by another: the image would be
        // emptied before a byte of it was copied.
        let link = directory.join("link.img");
        std::os::unix::fs::symlink(&source, &link).expect("a link");
        let said = |result: anyhow::Result<()>| format!("{:#}", result.expect_err("refused"));
        let over_itself = said(write_image(&source, &source, false, &output));
        let over_a_link = said(write_image(&source, &link, false, &output));
        let still = std::fs::read(&source).expect("there");
        // A named pipe nobody writes into: refused, not waited on.
        let pipe = directory.join("pipe");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &pipe,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .expect("a pipe");
        let from_a_pipe = said(write_image(&pipe, &destination, false, &output));
        let from_a_device = said(write_image(
            Path::new("/dev/null"),
            &destination,
            false,
            &output,
        ));
        let short = directory.join("short.img");
        std::fs::write(&short, b"too short").expect("written");
        let too_short = said(write_image(&short, &destination, false, &output));
        let _ = std::fs::remove_dir_all(&directory);
        assert!(copied == image, "the copy is the image");
        assert!(refused.is_err());
        assert!(format!("{:#}", onto_a_directory.expect_err("refused")).contains("neither a disk"));
        for said in [&over_itself, &over_a_link] {
            assert!(said.contains("is the image"), "{said}");
        }
        assert!(still == image, "and the image is as it was");
        assert!(from_a_pipe.contains("is not a file"), "{from_a_pipe}");
        assert!(from_a_device.contains("is not a file"), "{from_a_device}");
        assert!(too_short.contains("too short"), "{too_short}");
    }

    #[test]
    fn a_device_is_refused_to_anybody_but_root_before_anything_is_written() {
        // Only where this is not root: as root the refusal would not come,
        // and no test writes onto a real disk.
        if rustix::process::geteuid().is_root() {
            return;
        }
        let Some(disk) = std::fs::read_dir("/sys/block")
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| Path::new("/dev").join(entry.file_name()))
            .find(|path| path.exists())
        else {
            return;
        };
        let directory =
            std::env::temp_dir().join(format!("atomos-write-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("made");
        let source = directory.join("gw.img");
        let mut image = vec![0u8; 1 << 20];
        image[..1024].copy_from_slice(&gpt());
        std::fs::write(&source, &image).expect("written");
        // Confirmed in advance, so that what refuses it is the one thing
        // asked before any question: whether this is root.
        let said = write_image(&source, &disk, true, &Output::new(false))
            .map_err(|error| format!("{error:#}"));
        let _ = std::fs::remove_dir_all(&directory);
        let said = said.expect_err("refused");
        assert!(
            said.contains("needs root") && said.contains("nothing has been written"),
            "{said}"
        );
        assert!(said.contains("sudo atomos write-image"), "{said}");
    }

    /// The whole way onto a device: a loop device over a file, which only
    /// root can make -- `sudo cargo test -p atomos-cli -- --ignored
    /// onto_a_loop_device`.
    #[test]
    #[ignore = "needs root, to make a loop device and write onto it"]
    fn onto_a_loop_device_every_byte_is_written_holes_as_zeroes() {
        let directory =
            std::env::temp_dir().join(format!("atomos-write-loop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("made");
        let source = directory.join("gw.img");
        let mut image = vec![0u8; 8 << 20];
        image[..1024].copy_from_slice(&gpt());
        image[(5 << 20)..(5 << 20) + 5].copy_from_slice(b"later");
        std::fs::write(&source, &image).expect("written");
        // What the device held before: not zeroes, so that a hole left
        // unwritten would show.
        let backing = directory.join("disk");
        std::fs::write(&backing, vec![0xee; 16 << 20]).expect("written");
        let attached = std::process::Command::new("losetup")
            .args(["--find", "--show"])
            .arg(&backing)
            .output()
            .expect("losetup runs");
        let device = String::from_utf8_lossy(&attached.stdout).trim().to_owned();
        let written = write_image(&source, Path::new(&device), true, &Output::new(false));
        let _ = std::process::Command::new("losetup")
            .args(["-d", &device])
            .status();
        let on_the_disk = std::fs::read(&backing).expect("there");
        let _ = std::fs::remove_dir_all(&directory);
        written.expect("written onto the device");
        assert!(
            on_the_disk[..image.len()] == image[..],
            "every byte, holes as zeroes"
        );
        assert!(
            on_the_disk[image.len()..].iter().all(|byte| *byte == 0xee),
            "and no more"
        );
    }
}
