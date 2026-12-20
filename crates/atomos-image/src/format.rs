// SPDX-License-Identifier: Apache-2.0

//! The formats a virtual machine's disk is written in, one for each kind of
//! hypervisor, and which of them a file is to be: told by its ending, as a
//! hypervisor's import tells them (decision 0141).
//!
//! Each is another way of writing one disk down ([`crate::sparse::Disk`]):
//! the installer lays the disk out once, for the sectors the hypervisor is
//! to present it in, and writes it in the format the file it goes into
//! names. None of the four records a logical sector size: a hypervisor is
//! told that apart from the file, and a disk laid out in 4096-byte sectors
//! is a table it finds only when it is ([`crate::sector`]).

use std::path::Path;

use crate::sparse::{Disk, Sink};

/// A format a hypervisor takes a disk in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// qcow2: QEMU's, libvirt's and Proxmox's.
    Qcow2,
    /// A stream-optimised VMDK: VMware's and VirtualBox's, and what the
    /// clouds that import a VMware disk take.
    Vmdk,
    /// A fixed VHD: Hyper-V's, and the one format Azure takes.
    Vhd,
    /// The disk byte for byte, written sparse: what every hypervisor
    /// imports.
    Raw,
}

impl Format {
    /// Every format, in the order the manual lists them.
    pub const ALL: [Self; 4] = [Self::Qcow2, Self::Vmdk, Self::Vhd, Self::Raw];

    /// Its name, as a person writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Qcow2 => "qcow2",
            Self::Vmdk => "vmdk",
            Self::Vhd => "vhd",
            Self::Raw => "raw",
        }
    }

    /// The endings of a file in it, the first the one it is known by: a raw
    /// disk's file is an `.img` or a `.raw` alike, as hypervisors name it
    /// either way.
    #[must_use]
    pub fn endings(self) -> &'static [&'static str] {
        match self {
            Self::Qcow2 => &["qcow2"],
            Self::Vmdk => &["vmdk"],
            Self::Vhd => &["vhd"],
            Self::Raw => &["img", "raw"],
        }
    }

    /// The format a file at `path` is to be, by its ending -- in any case,
    /// as a file system that ignores it may hand the name -- or none where
    /// it ends in none of theirs.
    #[must_use]
    pub fn of(path: &Path) -> Option<Self> {
        let ending = path.extension()?.to_str()?.to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|format| format.endings().contains(&ending.as_str()))
    }

    /// Every ending a format is told by, as a refusal names them: `.qcow2,
    /// .vmdk, .vhd, .img, .raw`.
    #[must_use]
    pub fn every_ending() -> String {
        Self::ALL
            .iter()
            .flat_map(|format| format.endings())
            .map(|ending| format!(".{ending}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The largest disk this format describes, in bytes, where its tables
    /// bound it by the disk's size alone: a qcow2's two pebibytes, a VHD's
    /// 2040 GiB. None for a raw disk, which nothing of its own bounds, nor
    /// for a VMDK, whose bound is what its file comes to -- its writer's to
    /// say.
    #[must_use]
    pub fn largest(self) -> Option<u64> {
        match self {
            Self::Qcow2 => Some(crate::qcow2::LARGEST),
            Self::Vhd => Some(crate::vhd::LARGEST),
            Self::Vmdk | Self::Raw => None,
        }
    }

    /// `disk` written into `out` in this format, with the identifiers
    /// `identity` gives the formats that carry one: how large the file is.
    ///
    /// # Errors
    ///
    /// What the format's writer refuses -- a disk larger than it describes
    /// -- or what `out` said.
    pub fn write(
        self,
        disk: &Disk<'_>,
        identity: &Identity,
        out: &mut (impl Sink + ?Sized),
    ) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        Ok(match self {
            Self::Qcow2 => crate::qcow2::write(disk, &mut Writing(out))?.bytes,
            Self::Vmdk => {
                crate::vmdk::write(disk, &identity.vmdk_name, identity.vmdk, &mut Writing(out))?
            }
            Self::Vhd => crate::vhd::write(disk, identity.vhd, out)?,
            Self::Raw => crate::raw::write(disk, out)?,
        })
    }
}

/// What it is, as a person names it: `qcow2 disk image`.
impl std::fmt::Display for Format {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Qcow2 => "qcow2 disk image",
            Self::Vmdk => "VMDK disk image",
            Self::Vhd => "VHD disk image",
            Self::Raw => "raw disk image",
        })
    }
}

/// The identifiers a disk's file carries beside its partition table, of the
/// formats that carry one: derived by the caller from what the disk is,
/// never drawn, so that one disk written twice is one file (§13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// What a VMDK's description names its file.
    pub vmdk_name: String,
    /// A VMDK's content identifier.
    pub vmdk: u32,
    /// A VHD's unique identifier.
    pub vhd: [u8; 16],
}

/// A [`Sink`] as the writers that stream take it, by `Write` alone.
struct Writing<'a, S: Sink + ?Sized>(&'a mut S);

impl<S: Sink + ?Sized> std::io::Write for Writing<'_, S> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Format, Identity};
    use crate::sparse::{Disk, Extent};

    #[test]
    fn a_format_is_told_by_its_file_s_ending_and_by_no_other() {
        for (path, format) in [
            ("runner.qcow2", Some(Format::Qcow2)),
            ("runner.QCOW2", Some(Format::Qcow2)),
            ("runner.vmdk", Some(Format::Vmdk)),
            ("/srv/vms/runner.vhd", Some(Format::Vhd)),
            ("runner.img", Some(Format::Raw)),
            ("runner.raw", Some(Format::Raw)),
            ("runner", None),
            ("runner.qcow", None),
            ("runner.vhdx", None),
            ("runner.efi", None),
            (".qcow2", None),
        ] {
            assert_eq!(Format::of(Path::new(path)), format, "{path}");
        }
        assert_eq!(Format::every_ending(), ".qcow2, .vmdk, .vhd, .img, .raw");
        let words: Vec<&str> = Format::ALL.iter().map(|format| format.word()).collect();
        assert_eq!(words, ["qcow2", "vmdk", "vhd", "raw"]);
        let largest: Vec<Option<u64>> = Format::ALL.iter().map(|format| format.largest()).collect();
        assert_eq!(largest, [Some(2 << 50), None, Some(2040 << 30), None]);
        let said: Vec<String> = Format::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "qcow2 disk image",
                "VMDK disk image",
                "VHD disk image",
                "raw disk image"
            ]
        );
    }

    #[test]
    fn each_format_writes_the_one_disk_as_its_own_writer_does() {
        // The same disk, in each format: what the format's writer makes of
        // it, byte for byte, and how large that is.
        let extents = [
            Extent {
                at: 0,
                bytes: b"front",
            },
            Extent {
                at: 1 << 20,
                bytes: b"middle",
            },
        ];
        let disk = Disk {
            sectors: 8192,
            extents: &extents,
        };
        let identity = Identity {
            vmdk_name: "runner.vmdk".to_owned(),
            vmdk: 0x1234_5678,
            vhd: [7; 16],
        };
        for format in Format::ALL {
            let mut written = std::io::Cursor::new(Vec::new());
            let bytes = format
                .write(&disk, &identity, &mut written)
                .expect("written");
            let mut expected = std::io::Cursor::new(Vec::new());
            match format {
                Format::Qcow2 => {
                    crate::qcow2::write(&disk, &mut expected).expect("written");
                }
                Format::Vmdk => {
                    crate::vmdk::write(&disk, "runner.vmdk", 0x1234_5678, &mut expected)
                        .expect("written");
                }
                Format::Vhd => {
                    crate::vhd::write(&disk, [7; 16], &mut expected).expect("written");
                }
                Format::Raw => {
                    crate::raw::write(&disk, &mut expected).expect("written");
                }
            }
            assert_eq!(written.get_ref(), expected.get_ref(), "{format}");
            assert_eq!(bytes, written.get_ref().len() as u64, "{format}");
        }
    }

    /// A file that takes nothing: a disk full, or gone.
    struct Refusing;

    impl std::io::Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the disk is full"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("the disk is full"))
        }
    }

    impl std::io::Seek for Refusing {
        fn seek(&mut self, _: std::io::SeekFrom) -> std::io::Result<u64> {
            Err(std::io::Error::other("the disk is full"))
        }
    }

    impl crate::sparse::Sink for Refusing {
        fn set_len(&mut self, _: u64) -> std::io::Result<()> {
            Err(std::io::Error::other("the disk is full"))
        }
    }

    #[test]
    fn a_file_that_takes_nothing_is_said_by_every_format_and_a_disk_too_large_refused() {
        let disk = Disk {
            sectors: 2048,
            extents: &[Extent { at: 0, bytes: b"x" }],
        };
        let identity = Identity {
            vmdk_name: "gw.vmdk".to_owned(),
            vmdk: 0,
            vhd: [0; 16],
        };
        for format in Format::ALL {
            let error = format
                .write(&disk, &identity, &mut Refusing)
                .expect_err("the file takes nothing");
            assert!(
                atomos_journal::said(error.as_ref()).contains("the disk is full"),
                "{format}: {}",
                atomos_journal::said(error.as_ref())
            );
        }
        // A disk past what VHD describes: refused by its writer, never
        // written short.
        let vast = Disk {
            sectors: u64::MAX / 512,
            extents: &[],
        };
        let error = Format::Vhd
            .write(&vast, &identity, &mut std::io::Cursor::new(Vec::new()))
            .expect_err("too large");
        let said = atomos_journal::said(error.as_ref());
        assert!(said.contains("larger than"), "{said}");
        // What it stands in for refuses every call, as a full disk does.
        let mut refusing = Refusing;
        assert!(std::io::Write::flush(&mut refusing).is_err());
        assert!(crate::sparse::Sink::set_len(&mut refusing, 1).is_err());
        // And what a writer flushes reaches the file it writes.
        let mut file = std::io::Cursor::new(Vec::new());
        let mut writing = super::Writing(&mut file);
        std::io::Write::write_all(&mut writing, b"grain").expect("written");
        std::io::Write::flush(&mut writing).expect("flushed");
        assert_eq!(file.into_inner(), b"grain");
    }
}
