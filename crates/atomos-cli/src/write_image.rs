// SPDX-License-Identifier: Apache-2.0

//! `atomos write-image`: a disk image onto a device, as `dd` writes it, and
//! visibly (Q-085).
//!
//! Building an image and putting it on a stick are two acts, so this is a
//! command of its own and nothing in a configuration: it writes a `raw` image
//! -- or, once there is one, an installer medium -- onto a device, every byte
//! of it, with the progress on the screen. Everything that could stop it is
//! asked before the first byte is written: whether the image is one, whether
//! the device is a whole disk, large enough and in use by nothing, and whether
//! this is root, which writing to a device needs -- never found out halfway.

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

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

/// How `write-image` says how far it is.
pub(crate) struct Progress {
    /// A bar on the terminal, or nothing when the output is not one.
    bar: Option<indicatif::ProgressBar>,
}

impl Progress {
    /// On this bar, which the display draws when the error stream is a
    /// terminal and nobody asked for quiet; a line at the end either way.
    pub(crate) fn new(bar: Option<indicatif::ProgressBar>) -> Self {
        Self { bar }
    }

    fn start(&self, total: u64) {
        if let Some(bar) = &self.bar {
            bar.set_length(total);
            bar.set_style(
                indicatif::ProgressStyle::with_template(
                    "  {bar:40} {bytes} of {total_bytes}, {bytes_per_sec}, {eta} left",
                )
                .unwrap_or_else(|_| indicatif::ProgressStyle::default_bar()),
            );
        }
    }

    fn advance(&self, bytes: u64) {
        if let Some(bar) = &self.bar {
            bar.inc(bytes);
        }
    }

    fn done(&self) {
        if let Some(bar) = &self.bar {
            bar.finish_and_clear();
        }
    }
}

/// Write `source` onto `destination`; answers what to say about it.
///
/// # Errors
///
/// Why it was not written, said before anything was -- or what went wrong
/// while it was, naming how far it got.
pub(crate) fn write_image(
    source: &Path,
    destination: &Path,
    progress: &Progress,
) -> Result<String> {
    let mut image =
        std::fs::File::open(source).with_context(|| format!("cannot read {}", source.display()))?;
    let size = image
        .metadata()
        .with_context(|| format!("cannot read {}", source.display()))?
        .len();
    is_a_disk_image(&mut image, size).with_context(|| format!("{}", source.display()))?;

    let kind = destination_of(destination)?;
    let mut out = match kind {
        Destination::Device => the_device(source, destination, size)?,
        Destination::File => std::fs::File::create(destination)
            .with_context(|| format!("cannot write {}", destination.display()))?,
    };

    let started = std::time::Instant::now();
    progress.start(size);
    let copied = copy(&mut image, &mut out, size, &kind, progress)
        .and_then(|()| {
            // On the device, not in the page cache: a stick pulled out the
            // moment this says it is done has the image on it.
            out.sync_all().context("making sure it reached the device")
        })
        .with_context(|| {
            format!(
                "writing {} to {}: what is there now is neither the old contents nor the image",
                source.display(),
                destination.display()
            )
        });
    progress.done();
    copied?;
    Ok(format!(
        "wrote {} to {}: {size} bytes in {:.1?}{}",
        source.display(),
        destination.display(),
        started.elapsed(),
        if kind == Destination::Device {
            "; it may be removed now"
        } else {
            ""
        }
    ))
}

/// Refuse what is not a disk image: a GUID partition table where one starts,
/// and none of the formats only a hypervisor reads.
fn is_a_disk_image(image: &mut std::fs::File, size: u64) -> Result<()> {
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
/// stop the write has been asked.
fn the_device(source: &Path, device: &Path, size: u64) -> Result<std::fs::File> {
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
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(rustix::fs::OFlags::EXCL.bits().cast_signed())
        .open(device)
        .with_context(|| {
            format!(
                "{} could not be opened for this program alone -- something holds it, a swap, a \
                 RAID or a volume group -- and nothing has been written",
                device.display()
            )
        })?;
    let holds = file
        .seek(SeekFrom::End(0))
        .with_context(|| format!("cannot tell how large {} is", device.display()))?;
    file.seek(SeekFrom::Start(0))?;
    if holds < size {
        anyhow::bail!(
            "{} holds {holds} bytes and the image is {size}: it does not fit, and nothing has \
             been written",
            device.display()
        );
    }
    Ok(file)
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
    out: &mut std::fs::File,
    size: u64,
    kind: &Destination,
    progress: &Progress,
) -> Result<()> {
    let mut buffer = vec![0u8; CHUNK];
    let mut at = 0;
    while at < size {
        // Where the image next holds anything; the end when nothing.
        let data = rustix::fs::seek(&*image, rustix::fs::SeekFrom::Data(at)).unwrap_or(size);
        if data > at {
            let hole = data - at;
            if *kind == Destination::Device {
                zeroes(out, hole, &mut buffer, progress)?;
            } else {
                out.seek(SeekFrom::Current(i64::try_from(hole)?))?;
                progress.advance(hole);
            }
            at = data;
            continue;
        }
        let hole = rustix::fs::seek(&*image, rustix::fs::SeekFrom::Hole(at)).unwrap_or(size);
        image.seek(SeekFrom::Start(at))?;
        let mut left = hole.min(size) - at;
        while left > 0 {
            let take = usize::try_from(left.min(CHUNK as u64))?;
            image.read_exact(&mut buffer[..take])?;
            out.write_all(&buffer[..take])?;
            progress.advance(take as u64);
            left -= take as u64;
            at += take as u64;
        }
    }
    if *kind == Destination::File {
        out.set_len(size)?;
    }
    Ok(())
}

/// This many zeroes, written.
fn zeroes(
    out: &mut std::fs::File,
    mut left: u64,
    buffer: &mut [u8],
    progress: &Progress,
) -> Result<()> {
    buffer.fill(0);
    while left > 0 {
        let take = usize::try_from(left.min(buffer.len() as u64))?;
        out.write_all(&buffer[..take])?;
        progress.advance(take as u64);
        left -= take as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Progress, mounted, refused, write_image};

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

        let said = write_image(&source, &destination, &Progress::new(None)).expect("written");
        let copied = std::fs::read(&destination).expect("there");
        let refused = write_image(
            &directory.join("missing"),
            &destination,
            &Progress::new(None),
        );
        let onto_a_directory = write_image(&source, &directory, &Progress::new(None));
        let _ = std::fs::remove_dir_all(&directory);
        assert!(copied == image, "the copy is the image");
        assert!(said.contains("16777216 bytes"), "{said}");
        assert!(refused.is_err());
        assert!(format!("{:#}", onto_a_directory.expect_err("refused")).contains("neither a disk"));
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
        let said =
            write_image(&source, &disk, &Progress::new(None)).map_err(|error| format!("{error:#}"));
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
        let written = write_image(&source, Path::new(&device), &Progress::new(None));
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
