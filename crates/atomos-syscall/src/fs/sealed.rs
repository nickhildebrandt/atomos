// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A memory file that holds given bytes, sealed against every change: the
//! one way atomos makes one ([`memfd_sealed`]), as systemd keeps one
//! (`memfd_new_and_seal`, `src/basic/memfd-util.c`). What a program hands
//! others to read -- a picture, a table, a keymap, a model kept across a
//! restart -- is made here: `memfd_create(2)` open to sealing, closed
//! across an exec, and with no permission to execute, sealed against ever
//! being given one (`MFD_NOEXEC_SEAL`, as systemd makes every memory file
//! where the kernel takes it, and as a kernel run with `vm.memfd_noexec=2`
//! demands); the bytes written by position, so that the file's offset,
//! which every descriptor of the file shares, stays at its start; and then
//! [`SEALS`], after which no holder of a descriptor can write, grow, shrink
//! or seal it again, nor run it as a program, and each reads what was
//! written.
//!
//! A secret never goes into one: a memory file is shared memory the
//! kernel may swap, and a secret is held in `atomos-secret`'s memory
//! (decision D-20261224-1434-23).

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;

use atomos_syscall_process::Errno;

use super::{MemfdFlags, SealFlags};
use crate::path::Argument;

/// The seals [`memfd_sealed`] adds once the bytes are in: no write, no
/// growth, no shrinking, and no seal added after. The file carries
/// [`SealFlags::EXEC`] beside them from its making.
pub const SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::SHRINK)
    .union(SealFlags::GROW)
    .union(SealFlags::SEAL);

atomos_error::error! {
    /// The step of [`memfd_sealed`] that failed, and what the kernel answered.
    #[derive(Debug)]
    pub enum Unsealed {
        /// No memory file was made: a name the call cannot take (a NUL in it,
        /// or longer than 249 bytes), no memory, or no descriptor left.
        #[error("no memory file was made")]
        Made(#[source] Errno),
        /// The bytes were not written into it: what the write answered, no
        /// memory left for them or a limit of the file's size among it.
        #[error("the bytes were not written into the memory file")]
        Written(#[source] io::Error),
        /// `fcntl(F_ADD_SEALS)` refused the seals.
        #[error("the memory file was not sealed")]
        Sealed(#[source] Errno),
    }
}

impl From<Unsealed> for io::Error {
    /// The kind of what the kernel answered, with the step that failed
    /// said and the answer its source.
    fn from(unsealed: Unsealed) -> Self {
        let kind = match &unsealed {
            Unsealed::Made(errno) | Unsealed::Sealed(errno) => errno.kind(),
            Unsealed::Written(error) => error.kind(),
        };
        Self::new(kind, unsealed)
    }
}

/// A memory file named `name` -- what `/proc` shows, `memfd:` before it --
/// that holds `bytes` from its start, its offset at its start, sealed with
/// [`SEALS`] and [`SealFlags::EXEC`], no permission to execute on it, and
/// closed when the process executes a program.
///
/// # Errors
///
/// [`Unsealed`], naming the step that failed: the file made, the bytes
/// written, the seals added.
pub fn memfd_sealed(name: impl Argument, bytes: &[u8]) -> Result<File, Unsealed> {
    let file = super::memfd_create(name, MemfdFlags::ALLOW_SEALING | MemfdFlags::NOEXEC_SEAL)
        .map_err(Unsealed::Made)?;
    filled(File::from(file), bytes)
}

/// `file` holding `bytes` from its start and sealed with [`SEALS`].
#[expect(
    clippy::disallowed_methods,
    reason = "the one writer of a memory file sealed against every change (archreview-r113 R113-8)"
)]
fn filled(file: File, bytes: &[u8]) -> Result<File, Unsealed> {
    // By position: a write by the offset would leave it at the end, where
    // every holder of a descriptor of the file would then start to read.
    file.write_all_at(bytes, 0).map_err(Unsealed::Written)?;
    super::fcntl_add_seals(&file, SEALS).map_err(Unsealed::Sealed)?;
    Ok(file)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the seals' own tests, on memory files they made: a further seal refused, memory files sealed by hand before they are filled, and a mode asked of a sealed one"
)]
mod tests {
    use std::fs::File;
    use std::io::{self, Read as _, Seek as _};
    use std::os::unix::fs::FileExt as _;

    use atomos_syscall_process::Errno;
    use proptest::prelude::{Just, any, prop_assert_eq, prop_oneof, proptest};

    use super::{SEALS, Unsealed, filled, memfd_sealed};
    use crate::fs::{MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, fstat};
    use crate::io::{FdFlags, fcntl_getfd};

    /// Where the offset every descriptor of `file` shares stands.
    fn offset(mut file: &File) -> u64 {
        file.stream_position().expect("its offset")
    }

    /// The bytes of `length` a seed draws: a byte for each place, cheap to
    /// make for a mebibyte.
    fn drawn(length: usize, seed: u64) -> Vec<u8> {
        (0..u64::try_from(length).expect("a length"))
            .map(|at| {
                seed.wrapping_add(at)
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    .to_be_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn a_sealed_memory_file_holds_its_bytes_from_its_start() {
        let mut file = memfd_sealed("atomos-syscall", b"the bytes").expect("made");
        assert_eq!(offset(&file), 0);
        // Read from the shared offset, as a holder of another descriptor
        // reads it, with no seek before.
        let mut read = Vec::new();
        file.read_to_end(&mut read).expect("read");
        assert_eq!(read, b"the bytes");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Technique: property over the length, at a page's edges and
        /// drawn up to a mebibyte. Oracle: what was written, and
        /// `fstat(2)`'s size.
        #[test]
        fn a_sealed_memory_file_of_any_length_is_that_long_and_holds_the_bytes(
            length in prop_oneof![
                Just(0_usize),
                Just(1),
                Just(4095),
                Just(4096),
                Just(4097),
                0_usize..=1 << 20,
            ],
            seed in any::<u64>(),
        ) {
            let bytes = drawn(length, seed);
            let file = memfd_sealed("atomos-syscall", &bytes).expect("made");
            prop_assert_eq!(
                fstat(&file).expect("its status").st_size,
                i64::try_from(length).expect("a length")
            );
            prop_assert_eq!(offset(&file), 0);
            let mut read = vec![0; length];
            file.read_exact_at(&mut read, 0).expect("read");
            prop_assert_eq!(read, bytes);
        }
    }

    #[test]
    fn a_sealed_memory_file_carries_its_seals_and_refuses_every_change() {
        let file = memfd_sealed(c"atomos-syscall", b"kept").expect("made");
        assert_eq!(
            fcntl_get_seals(&file),
            Ok(SealFlags::WRITE
                | SealFlags::SHRINK
                | SealFlags::GROW
                | SealFlags::SEAL
                | SealFlags::EXEC)
        );
        assert_eq!(
            SEALS | SealFlags::EXEC,
            fcntl_get_seals(&file).expect("its seals")
        );
        let refused = |result: io::Result<()>| result.map_err(|error| error.raw_os_error());
        assert_eq!(
            refused(file.write_all_at(b"X", 0)),
            Err(Some(Errno::PERM.raw_os_error()))
        );
        assert_eq!(
            refused(file.set_len(64)),
            Err(Some(Errno::PERM.raw_os_error()))
        );
        assert_eq!(
            refused(file.set_len(1)),
            Err(Some(Errno::PERM.raw_os_error()))
        );
        assert_eq!(fcntl_add_seals(&file, SealFlags::empty()), Err(Errno::PERM));
        let mut read = [0; 4];
        file.read_exact_at(&mut read, 0).expect("read");
        assert_eq!(&read, b"kept");
    }

    /// Technique: the permission asked of the file and a change of it
    /// tried. Oracle: `memfd_create(2)`'s `MFD_NOEXEC_SEAL`: no execute
    /// bit, and `F_SEAL_EXEC` refusing a `fchmod(2)` that sets one, `EPERM`.
    #[test]
    fn a_sealed_memory_file_can_never_be_run_as_a_program() {
        use std::os::unix::fs::PermissionsExt as _;

        let file = memfd_sealed("atomos-syscall", b"#!/bin/sh\n").expect("made");
        assert_eq!(fstat(&file).expect("its status").st_mode & 0o111, 0);
        assert_eq!(
            file.set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(|error| error.raw_os_error()),
            Err(Some(Errno::PERM.raw_os_error()))
        );
        assert_eq!(fstat(&file).expect("its status").st_mode & 0o111, 0);
    }

    #[test]
    fn a_sealed_memory_file_is_closed_on_exec() {
        let file = memfd_sealed("atomos-syscall", b"").expect("made");
        let flags = fcntl_getfd(&file).expect("its flags");
        assert!(flags.contains(FdFlags::CLOEXEC), "{flags:?}");
    }

    #[test]
    fn each_step_that_fails_is_said_with_what_the_kernel_answered() {
        // A name the kernel cannot take: none is made.
        let unmade = memfd_sealed("a\0b", b"bytes").expect_err("refused");
        assert!(
            matches!(unmade, Unsealed::Made(Errno::INVAL)),
            "{}",
            atomos_error::said(&unmade)
        );
        // A file sealed against writing before it is filled.
        let written = File::from(
            crate::fs::memfd_create("atomos-syscall", MemfdFlags::ALLOW_SEALING).expect("made"),
        );
        fcntl_add_seals(&written, SealFlags::WRITE).expect("sealed");
        let unwritten = filled(written, b"bytes").expect_err("refused");
        assert!(
            matches!(&unwritten, Unsealed::Written(error) if error.raw_os_error() == Some(Errno::PERM.raw_os_error())),
            "{}",
            atomos_error::said(&unwritten)
        );
        // A file made without leave to seal is born sealed against seals:
        // written, and then refused them.
        let unsealable = File::from(
            crate::fs::memfd_create("atomos-syscall", MemfdFlags::empty()).expect("made"),
        );
        let kept = unsealable.try_clone().expect("a second descriptor");
        let unsealed = filled(unsealable, b"bytes").expect_err("refused");
        assert!(
            matches!(unsealed, Unsealed::Sealed(Errno::PERM)),
            "{}",
            atomos_error::said(&unsealed)
        );
        let mut read = [0; 5];
        kept.read_exact_at(&mut read, 0).expect("read");
        assert_eq!(&read, b"bytes");
        assert_eq!(
            atomos_error::said(&unsealed),
            format!(
                "the memory file was not sealed: {}",
                atomos_error::said(&Errno::PERM)
            )
        );
    }

    #[test]
    fn a_failed_step_is_an_io_error_of_its_answer_s_kind_that_says_the_step() {
        for (unsealed, kind, said) in [
            (
                Unsealed::Made(Errno::MFILE),
                io::Error::from(Errno::MFILE).kind(),
                "no memory file was made",
            ),
            (
                Unsealed::Written(io::Error::from(Errno::NOSPC)),
                io::ErrorKind::StorageFull,
                "the bytes were not written into the memory file",
            ),
            (
                Unsealed::Sealed(Errno::PERM),
                io::ErrorKind::PermissionDenied,
                "the memory file was not sealed",
            ),
        ] {
            let error = io::Error::from(unsealed);
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), said);
            assert!(
                atomos_error::said(&error).starts_with(&format!("{said}: ")),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
