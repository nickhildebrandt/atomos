// SPDX-License-Identifier: Apache-2.0

//! The one sealed transport of pixels: the helper's memory sealed against
//! every change (REQ-PAINT-10), and the parent's check of every seal and of
//! a length of exactly the stride times the height before it maps a byte
//! (REQ-PAINT-9), with a breaker for each seal and each length. Moved with
//! the transport from the decode helper's and its client's tests.

use std::io::Write as _;
use std::os::unix::fs::FileExt as _;

use atomos_confinement::frame::{self, Breach, SEALS};
use atomos_syscall::fs::{MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, memfd_create};
use proptest::prelude::*;

/// A memory file holding `bytes`, with `seals` alone.
fn memory(bytes: &[u8], seals: SealFlags) -> std::fs::File {
    let mut file = std::fs::File::from(
        memfd_create("frame", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
            .expect("a memory file"),
    );
    file.write_all(bytes).expect("written");
    fcntl_add_seals(&file, seals).expect("sealed");
    file
}

/// Verifies: REQ-PAINT-10. Technique: state transition (a sealed memory refuses every change). Oracle: the kernel's answers (`memfd_create(2)`, `fcntl(2)`'s `F_SEAL_*`).
#[test]
fn a_frames_memory_is_sealed_against_every_change() {
    let memory = frame::sealed(&[1, 2, 3, 4]).expect("sealed");
    let seals = fcntl_get_seals(&memory).expect("its seals");
    assert!(
        seals.contains(SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL)
    );
    let mut read = [0; 4];
    memory.read_exact_at(&mut read, 0).expect("read");
    assert_eq!(read, [1, 2, 3, 4]);
    assert!(memory.write_at(&[9], 0).is_err(), "a sealed byte written");
    assert!(memory.set_len(8).is_err(), "a sealed memory grown");
    assert!(memory.set_len(2).is_err(), "a sealed memory shrunk");
    assert!(
        fcntl_add_seals(&memory, SealFlags::WRITE).is_err(),
        "a sealed memory sealed again"
    );
}

/// Verifies: REQ-PAINT-9. Technique: decision table over the four seals (each missing alone is a breaker; all four the control). Oracle: specification (decision 0247 §3: every seal).
#[test]
fn a_memory_without_any_one_seal_is_refused_and_one_with_all_four_is_taken() {
    let pixels = [0_u8; 12];
    for missing in [
        SealFlags::WRITE,
        SealFlags::GROW,
        SealFlags::SHRINK,
        SealFlags::SEAL,
    ] {
        let partial = memory(&pixels, SEALS.difference(missing));
        assert!(
            matches!(frame::checked(partial, 4, 3), Err(Breach::Unsealed)),
            "{missing:?} missing"
        );
    }
    let whole = frame::checked(memory(&pixels, SEALS), 4, 3).expect("taken");
    assert_eq!(whole.length(), 12);
    assert_eq!(fcntl_get_seals(whole.memory()).expect("its seals"), SEALS);
}

/// Verifies: REQ-PAINT-9. Technique: boundary value analysis (a byte short, a byte long, exactly). Oracle: specification (stride times height).
#[test]
fn a_memory_a_byte_short_or_long_of_stride_times_height_is_refused() {
    for (length, taken) in [(11, false), (12, true), (13, false)] {
        let checked = frame::checked(memory(&vec![0; length], SEALS), 4, 3);
        match checked {
            Ok(sealed) => assert!(taken && sealed.length() == 12, "{length}"),
            Err(Breach::Length {
                length: found,
                expected,
            }) => assert!(
                !taken && found == length as u64 && expected == 12,
                "{length}"
            ),
            Err(other) => panic!("{length}: {}", atomos_error::said(&other)),
        }
    }
}

/// Verifies: REQ-PAINT-9. Technique: fault injection (a file of the right length that is no sealed memory; a descriptor that is no file). Oracle: the kernel's answers to `F_GET_SEALS` (a file never sealed; `EINVAL` for a socket).
#[test]
fn a_descriptor_that_is_no_sealed_memory_is_refused() {
    let mut file = tempfile::tempfile().expect("a file");
    file.write_all(&[0; 12]).expect("written");
    assert!(matches!(frame::checked(file, 4, 3), Err(Breach::Unsealed)));
    let (socket, _peer) = std::os::unix::net::UnixDatagram::pair().expect("a socket");
    let socket = std::fs::File::from(std::os::fd::OwnedFd::from(socket));
    assert!(matches!(
        frame::checked(socket, 4, 3),
        Err(Breach::State(_))
    ));
}

proptest! {
    // 64 cases, fewer than the tier's: each makes, seals, checks and maps
    // a memory file of its own.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-PAINT-9, REQ-PAINT-10. Technique: property (round trip). Oracle: the bytes written.
    #[test]
    fn any_frame_sealed_by_the_helper_is_taken_by_the_parent_with_its_bytes(
        stride in 1_u32..64,
        height in 1_u32..64,
        seed in any::<u8>(),
    ) {
        let length = (stride * height) as usize;
        let pixels: Vec<u8> = (0..length).map(|at| seed.wrapping_add(at.to_le_bytes()[0])).collect();
        let sealed = frame::checked(frame::sealed(&pixels).expect("sealed"), stride, height)
            .expect("taken");
        let mut read = vec![0; length];
        sealed.memory().read_exact_at(&mut read, 0).expect("read");
        prop_assert_eq!(read, pixels);
    }
}
