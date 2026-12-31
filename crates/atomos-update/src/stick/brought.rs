// SPDX-License-Identifier: Apache-2.0

//! [`brought`]: what only a machine's root does -- the installed machine's
//! ESP and image mounted, its image made a verified device -- and so only
//! a machine reaches, measured in the QEMU tests that run it
//! (`ci/coverage-machines.tsv`).

use std::path::{Path, PathBuf};

use atomos_syscall::mount::{MountFlags, UnmountFlags};

use super::{Error, Stick};
use crate::installed::{self, ESP, Good, Installed, Laid, MAPPED, ROOT};
use crate::machine::Machine;
use crate::written::{self, Pass, Written};

/// The version `stick` carries written into the free slot of the installed
/// machine on its disk, judged as `pass` says, with the certificates of
/// the project the system doing it was started by, `signers` -- the ones
/// the UKI the machine's ESP marks good is admitted by -- and its processor
/// `processor`: what was written. The installed machine's ESP and image are
/// unmounted again before this returns, whatever it returns.
///
/// # Errors
///
/// [`Error::Installed`]: the machine not read -- no ESP and two slots, no
/// version marked good, its UKI not admitted, no slot holding it, a mount
/// refused; [`Error::Written`]: what the writer refused or could not do,
/// as it says it; [`Error::Closed`]: written, and what was opened of the
/// installed machine did not let go.
pub fn brought(
    stick: Stick<'_>,
    signers: &atomos_image::signed_data::Vouching,
    processor: &atomos_hardware::cpuid::Processor,
    pass: Pass,
) -> Result<Written, Error> {
    let system = Path::new("/");
    let laid = installed::laid(system, stick.disk)?;
    let mut opened = Opened::esp(&laid, stick.at)?;
    let good = installed::good(&opened.esp, &laid, signers)?;
    let (slot, root_hash) = (good.slot, good.root_hash);
    let root = opened.rooted(&laid, good, stick.at)?;
    let (floor, _) = crate::kept::read(stick.tpm);
    let anchor = crate::ledger::read(&opened.esp)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|ledger| ledger.map_err(|error| atomos_error::said(&error)))
        .and_then(|ledger| {
            crate::kept::Kept::open(stick.tpm)
                .and_then(|mut kept| kept.anchor_kept(ledger.anchor()))
                .map(|(_, _, now)| now)
                .map_err(|error| atomos_error::said(&error))
        });
    let machine = Machine::installed(Installed {
        root,
        esp: opened.esp.clone(),
        efivars: system.join(atomos_uefi_variables::EFIVARS.trim_start_matches('/')),
        slots: laid.slots.clone(),
        good: slot,
        root_hash,
        floor: floor.map_err(|error| atomos_error::said(&error)),
        anchor,
        hardware: atomos_hardware::inventory::Inventory::of(system, None, processor)
            .map_err(|error| atomos_error::said(&error)),
        sensed: Err(super::UNSENSED.to_owned()),
    });
    let written = written::written(&machine, stick.medium, pass, slot.other());
    let closed = opened.closed();
    // The writer's refusal before what did not let go: it is what the
    // person acts on.
    let written = written?;
    match closed {
        Ok(()) => Ok(written),
        Err(Error::Unclosed { left }) => Err(Error::Closed {
            version: written.version,
            left,
        }),
        Err(other) => Err(other),
    }
}

/// The installed machine's ESP and the image in the slot it marks good,
/// mounted under a directory of the reader's own -- [`ESP`] and [`ROOT`]
/// -- for as long as this is held: the image read-only through dm-verity,
/// its device the device-mapper's [`MAPPED`], the ESP as the kernel's FAT
/// driver writes it, which the writer writes through as on a running
/// machine (`crate::esp`). [`Opened::closed`] unmounts both and takes the
/// device away, and says what did not let go; dropped unclosed -- on the
/// way out of an error -- it tries the same, and what does not let go then
/// stays behind the error that is said, until the restart atomos Setup
/// ends in.
#[derive(Debug)]
pub struct Opened {
    /// Where the ESP is mounted.
    esp: PathBuf,
    /// Whether it is mounted there still.
    esp_mounted: bool,
    /// Where the image is mounted, where it is.
    root: Option<PathBuf>,
    /// The version the ESP marks good, and its system, once its device is
    /// asked for.
    good: Option<Good>,
}

impl Opened {
    /// Where the ESP is mounted.
    #[must_use]
    pub fn esp_at(&self) -> &Path {
        &self.esp
    }

    /// The ESP of `laid` mounted under `at`: what [`installed::good`] reads the version
    /// marked good of, before the image in its slot is opened
    /// ([`Opened::rooted`]).
    ///
    /// # Errors
    ///
    /// [`Error::Made`] and [`Error::Mounted`].
    pub fn esp(laid: &Laid, at: &Path) -> Result<Self, Error> {
        let esp = made(&at.join(ESP))?;
        // As `atomos-init` mounts the running machine's: its files root's
        // alone.
        mounted(
            &laid.esp,
            &esp,
            "vfat",
            atomos_boot_disk::esp::RUNNING_OPTIONS,
        )?;
        Ok(Self {
            esp,
            esp_mounted: true,
            root: None,
            good: None,
        })
    }

    /// The image of `good`, in its slot of `laid`, made a verified device
    /// and mounted read-only under `at` beside the ESP.
    ///
    /// # Errors
    ///
    /// [`Error::Made`], [`Error::Mapped`] and [`Error::Mounted`].
    pub fn rooted(&mut self, laid: &Laid, good: Good, at: &Path) -> Result<PathBuf, Error> {
        let [system, verity] = &laid.slots[good.slot.index()];
        let root = made(&at.join(ROOT))?;
        let named = good.root.clone();
        // Held before the device is asked for: one made in part is taken
        // away as one made whole.
        self.good = Some(good);
        let device = atomos_init::verity::device::made(
            MAPPED,
            &named,
            (&system.to_string_lossy(), &verity.to_string_lossy()),
        )?;
        mounted(&device, &root, "squashfs", "")?;
        self.root = Some(root.clone());
        Ok(root)
    }
}

impl Opened {
    /// Everything this opened let go of again: the image unmounted, its
    /// device taken away, the ESP unmounted -- each tried whatever the one
    /// before it said.
    ///
    /// # Errors
    ///
    /// [`Error::Unclosed`], saying each that did not let go.
    pub fn closed(mut self) -> Result<(), Error> {
        let left = self.undone();
        if left.is_empty() {
            Ok(())
        } else {
            Err(Error::Unclosed {
                left: left.join("; "),
            })
        }
    }

    /// What is still open let go of, and what did not let go, each said.
    fn undone(&mut self) -> Vec<String> {
        let mut left = Vec::new();
        let mut unmounted = |path: &Path| {
            if let Err(errno) = atomos_syscall::mount::unmount(path, UnmountFlags::empty()) {
                left.push(format!(
                    "{} is mounted still: {}",
                    path.display(),
                    atomos_error::said(&errno)
                ));
            }
        };
        if let Some(root) = self.root.take() {
            unmounted(&root);
        }
        let removed = self
            .good
            .take()
            .map(|_| atomos_init::verity::device::removed(MAPPED));
        if std::mem::take(&mut self.esp_mounted) {
            unmounted(&self.esp);
        }
        if let Some(Err(unmade)) = removed {
            left.push(atomos_error::said(&unmade));
        }
        left
    }
}

impl Drop for Opened {
    /// The fallback on the way out of an error: what [`Opened::closed`]
    /// lets go of, tried, and what does not let go stays behind the error
    /// said, until the machine starts again.
    fn drop(&mut self) {
        self.undone();
    }
}

/// The directory `path`, made where it is not there.
fn made(path: &Path) -> Result<PathBuf, Error> {
    std::fs::create_dir_all(path).map_err(|source| Error::Made {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(path.to_path_buf())
}

/// `source`, a `file_system`, mounted at `target` with `data`: neither
/// devices nor set-user-ID programs nor any program run from it.
fn mounted(source: &Path, target: &Path, file_system: &str, data: &str) -> Result<(), Error> {
    let mut flags = MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC;
    if file_system == "squashfs" {
        flags |= MountFlags::RDONLY;
    }
    atomos_syscall::mount::mount(source, target, file_system, flags, data).map_err(|source_error| {
        Error::Mounted {
            mounted: source.to_path_buf(),
            target: target.to_path_buf(),
            source: source_error,
        }
    })
}

#[cfg(test)]
mod tests {
    //! What is let go of, and what is said of what did not let go.

    use super::Opened;
    use crate::stick::Error;

    /// Verifies: REQ-UPDATE-160. Technique: fault-injection. Oracle: specification.
    #[test]
    fn what_does_not_let_go_is_said_and_nothing_opened_closes_quietly() {
        let directory = tempfile::tempdir().expect("a directory");
        // An ESP said to be mounted where nothing is: the kernel refuses
        // to unmount it, to a process without the right or not, and that
        // is said.
        let opened = Opened {
            esp: directory.path().to_path_buf(),
            esp_mounted: true,
            root: None,
            good: None,
        };
        let Err(Error::Unclosed { left }) = opened.closed() else {
            panic!("nothing mounted there is let go of");
        };
        assert!(
            left.starts_with(&format!(
                "{} is mounted still: ",
                directory.path().display()
            )),
            "{left}"
        );
        // Nothing open: closed, nothing said.
        let closed = Opened {
            esp: directory.path().to_path_buf(),
            esp_mounted: false,
            root: None,
            good: None,
        };
        assert!(closed.closed().is_ok());
    }
}
