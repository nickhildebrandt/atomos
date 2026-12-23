// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`, the time service (decision 0207), put into every image:
//! the program alone. The units that run it and its configuration are the
//! `time` module's, written as every module writes.

use atomos_config::schema::time::PROGRAM;
use atomos_modulekit::rootfs::Rootfs;

use crate::build::Error;
use crate::deliver;

/// `atomos-time` written where the time service's units and every unit that
/// waits for the clock run it (decision 0207), in every image: everyone's to
/// run, as its units run it as its own account and as a user of the moment,
/// and root's tools ask it `wait` and `status`; and linked against the
/// image's own libraries (decision 0039), or the build stops here rather
/// than the machine at its first wait for the clock. No configuration goes
/// without it, so the build is handed it as it is the init
/// ([`crate::build::Delivery::time`]): a missing program is the caller's
/// mistake, which the type already refuses.
pub(crate) fn written(rootfs: &mut Rootfs, program: &[u8]) -> Result<(), Error> {
    deliver::loadable(rootfs, program, "atomos-time")?;
    rootfs
        .write(PROGRAM, program, 0o755)
        .map_err(|error| Error::TimeLaid(Box::new(error)))
}

#[cfg(test)]
mod tests {
    //! `atomos-time`, put into every image where the time service's units
    //! and every unit that waits for the clock run it (decision 0207).

    use atomos_config::schema::time::PROGRAM;
    use atomos_modulekit::rootfs::Rootfs;

    use crate::build::Error;
    use crate::time::written;

    /// A program that needs nothing to start, as far as anything asks: a
    /// 64-bit ELF for x86-64 with no program headers -- as the build's own
    /// tests hand `atomos-ingress` and `atomos-feeds`.
    fn program() -> Vec<u8> {
        let mut out = vec![0u8; 0x40];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        out
    }

    #[test]
    fn every_image_carries_atomos_time_for_everyone_to_run() {
        let program = program();
        let mut rootfs = Rootfs::new();
        written(&mut rootfs, &program).expect("written");
        assert_eq!(rootfs.read(PROGRAM), Some(&program[..]));
        assert_eq!(
            rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
            Some(0o755)
        );
    }

    #[test]
    fn a_time_service_the_image_cannot_run_is_refused_before_the_machine_starts() {
        let mut rootfs = Rootfs::new();
        let refused = written(&mut rootfs, b"no program").expect_err("no program");
        assert!(matches!(refused, Error::Deliver(_)), "{refused:?}");
        assert_eq!(rootfs.read(PROGRAM), None);
        // A directory where it goes is said, naming what was being laid.
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(PROGRAM, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused = written(&mut rootfs, &program()).expect_err("occupied");
        assert!(matches!(refused, Error::TimeLaid(_)), "{refused:?}");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "putting atomos-time into the image at {PROGRAM}, which every machine keeps or \
                 waits for its clock with: "
            )),
            "{said}"
        );
    }
}
