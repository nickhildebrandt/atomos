// SPDX-License-Identifier: Apache-2.0

//! The smallest machine QEMU runs, for the tests alone ([`Minimal`]): a
//! virtual machine a person starts inside a booted atomos, as a developer
//! does, which the workflow suite proves no wall stands in the way of
//! (roadmap M4.79). It is no machine atomos starts, so decision 0063's one
//! PC does not apply to it: no Secure Boot firmware, no TPM, no QMP. What
//! it is told is said here all the same, beside [`super::Machine`], so that
//! no test writes QEMU's options of its own (CONTRIBUTING §5).
//!
//! Built only with the crate's `minimal` feature, which only tests turn on:
//! no program of atomos's is built with it (the features file's
//! `workspace-tests` root names it, the `workspace` root does not).

use std::path::PathBuf;

use super::arguments::file;
use super::{Accelerator, Error, SANDBOX};

/// The I/O port of its exit device, QEMU's `isa-debug-exit`: a byte
/// written to it ends QEMU with that byte's [`Minimal::exit_status`].
pub const EXIT_PORT: u16 = 0xf4;

/// The machine: QEMU's `pc` board with its own BIOS, `SeaBIOS`, booting
/// the one disk's first sector, with a serial line on QEMU's standard
/// input and output and an exit device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minimal {
    /// How its processors are given it, told alone, so that QEMU fails
    /// where it cannot have it and never falls back to another in silence:
    /// [`Accelerator::Kvm`] where the system it runs on has `/dev/kvm`,
    /// [`Accelerator::Emulated`] -- QEMU's TCG, its clock the host's, as a
    /// boot sector needs none of `icount`'s -- only where it has none.
    pub accelerator: Accelerator,
    /// The disk it boots, raw: a boot sector, at least. Its writes are
    /// thrown away.
    pub disk: PathBuf,
}

impl Minimal {
    /// Everything QEMU is told of it, in one order: its accelerator, its
    /// board and memory, nothing of QEMU's own defaults or of the host's
    /// configuration, its system calls filtered as every machine's
    /// ([`SANDBOX`]), its serial line, its disk and its exit device.
    ///
    /// # Errors
    ///
    /// Its disk's path is no UTF-8.
    pub fn arguments(&self) -> Result<Vec<String>, Error> {
        Ok(vec![
            "-accel".to_owned(),
            match self.accelerator {
                Accelerator::Kvm => "kvm",
                Accelerator::Emulated => "tcg",
            }
            .to_owned(),
            "-machine".to_owned(),
            "pc".to_owned(),
            "-m".to_owned(),
            "16M".to_owned(),
            "-sandbox".to_owned(),
            SANDBOX.to_owned(),
            "-nodefaults".to_owned(),
            "-no-user-config".to_owned(),
            "-display".to_owned(),
            "none".to_owned(),
            "-no-reboot".to_owned(),
            "-chardev".to_owned(),
            "stdio,id=serial".to_owned(),
            "-serial".to_owned(),
            "chardev:serial".to_owned(),
            "-drive".to_owned(),
            format!(
                "if=ide,index=0,media=disk,format=raw,snapshot=on,{}",
                file(&self.disk)?
            ),
            "-device".to_owned(),
            format!("isa-debug-exit,iobase={EXIT_PORT:#x},iosize=0x04"),
        ])
    }

    /// The status QEMU ends with when `byte` is written to [`EXIT_PORT`]:
    /// `byte` shifted left by one, with the lowest bit set -- odd, so that
    /// none but 1 is a status QEMU ends with of its own. None for a byte
    /// above 0x7f, whose status is past the 8 bits a process ends with.
    #[must_use]
    pub fn exit_status(byte: u8) -> Option<u8> {
        byte.checked_mul(2).map(|doubled| doubled | 1)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{EXIT_PORT, Minimal};
    use crate::machine::{Accelerator, Error, SANDBOX};

    #[test]
    fn the_minimal_machine_is_a_bios_pc_with_one_accelerator_a_serial_line_a_disk_and_an_exit() {
        let told = Minimal {
            accelerator: Accelerator::Kvm,
            disk: PathBuf::from("boot,1.img"),
        }
        .arguments()
        .expect("told");
        assert_eq!(
            told,
            [
                "-accel",
                "kvm",
                "-machine",
                "pc",
                "-m",
                "16M",
                "-sandbox",
                SANDBOX,
                "-nodefaults",
                "-no-user-config",
                "-display",
                "none",
                "-no-reboot",
                "-chardev",
                "stdio,id=serial",
                "-serial",
                "chardev:serial",
                "-drive",
                "if=ide,index=0,media=disk,format=raw,snapshot=on,\
                 file.driver=file,file.filename=boot,,1.img",
                "-device",
                "isa-debug-exit,iobase=0xf4,iosize=0x04",
            ]
        );
        // One accelerator, never a second to fall back to.
        assert_eq!(told.iter().filter(|word| *word == "-accel").count(), 1);
        let emulated = Minimal {
            accelerator: Accelerator::Emulated,
            disk: PathBuf::from("boot,1.img"),
        }
        .arguments()
        .expect("told");
        assert_eq!(emulated[..2], ["-accel", "tcg"]);
        assert_eq!(emulated[2..], told[2..]);
        // No firmware file is named: the board's own BIOS starts it.
        assert!(!told.iter().any(|word| word.contains("pflash")));
        assert_eq!(EXIT_PORT, 0xf4);
    }

    #[test]
    fn a_byte_written_to_the_exit_port_is_an_odd_status_of_its_own_while_it_fits() {
        assert_eq!(Minimal::exit_status(0x10), Some(33));
        assert_eq!(Minimal::exit_status(0), Some(1));
        assert_eq!(Minimal::exit_status(0x7f), Some(255));
        assert_eq!(Minimal::exit_status(0x80), None);
        assert!(
            (0..=0x7f_u8)
                .all(|byte| Minimal::exit_status(byte).is_some_and(|status| status % 2 == 1))
        );
    }

    #[test]
    fn a_disk_whose_path_is_no_unicode_is_refused() {
        use std::os::unix::ffi::OsStrExt as _;
        let disk = PathBuf::from(std::ffi::OsStr::from_bytes(b"boot\xff.img"));
        assert_eq!(
            Minimal {
                accelerator: Accelerator::Emulated,
                disk: disk.clone()
            }
            .arguments(),
            Err(Error::NotUnicode { path: disk })
        );
    }
}
