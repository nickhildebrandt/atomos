// SPDX-License-Identifier: Apache-2.0

//! The binding's preconditions, each pinned by a test of its own, and the
//! account its streams' allocations go through.

use std::alloc::Layout;
use std::ffi::c_int;
use std::ptr;

use super::{
    Account, Compressing, Decompressing, HEADER, admitted, ffi, held, version, with_account,
};
use crate::Error;

/// bzlib.h's `BZ_PARAM_ERROR`, an init's answer to an argument libbzip2 has
/// not: a code the binding names no branch of its own for, so not among its
/// declarations.
const PARAM_ERROR: i128 = -2;

/// bzlib.h's `BZ_SEQUENCE_ERROR` and `BZ_CONFIG_ERROR`, likewise.
const REFUSALS: [c_int; 2] = [-1, -9];

/// libbzip2's stream of nothing, at block size 9: `BZh9`, the
/// end-of-stream magic, and a stream CRC of 0.
const NOTHING: [u8; 14] = [
    0x42, 0x5a, 0x68, 0x39, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0x00, 0x00, 0x00, 0x00,
];

/// An allocator that has nothing to give.
fn exhausted(_: Layout) -> *mut u8 {
    ptr::null_mut()
}

/// What `decompressing` makes of all of `input`, into room of `room` bytes
/// a call, and whether the stream ended.
fn decompressed(
    decompressing: &mut Decompressing,
    input: &[u8],
    room: usize,
) -> (Vec<u8>, Result<bool, Error>) {
    let (mut out, mut rest) = (Vec::new(), input);
    loop {
        let mut output = vec![0_u8; room];
        let made = decompressing.decompress(rest, &mut output);
        let (read, written) = (made.read, made.written);
        out.extend_from_slice(&output[..written]);
        rest = &rest[read..];
        match decompressing.said(&made) {
            Ok(false) if read > 0 || written > 0 => {}
            ended => return (out, ended),
        }
    }
}

/// What `compressing` makes of `input` handed whole and finished.
fn compressed(compressing: &mut Compressing, input: &[u8]) -> Vec<u8> {
    let (mut out, mut rest) = (Vec::new(), input);
    loop {
        let mut output = [0_u8; 256];
        let made = compressing.compress(rest, &mut output, true);
        out.extend_from_slice(&output[..made.written]);
        rest = &rest[made.read..];
        if compressing.said(&made).expect("compressed") {
            return out;
        }
    }
}

/// `hello` compressed at block size 9 by libbzip2.
fn hello() -> Vec<u8> {
    compressed(&mut Compressing::new(9).expect("a compressor"), b"hello")
}

/// Verifies: BZ-1. Technique: worked example, and a breaker of the
/// compressor's init. Oracle: libbzip2's manual, 3.3.1 -- a stream made by
/// its init compresses nothing to libbzip2's stream of nothing and
/// decompresses it; an init handed a block size libbzip2 has not answers
/// `BZ_PARAM_ERROR`, nothing in it to end.
#[test]
fn a_stream_is_made_by_its_init_and_an_init_libbzip2_refuses_leaves_nothing_taken() {
    let mut compressing = Compressing::new(9).expect("a compressor");
    assert_eq!(compressed(&mut compressing, b""), NOTHING);
    let mut decompressing = Decompressing::new(u64::MAX).expect("a decompressor");
    assert_eq!(
        decompressed(&mut decompressing, &NOTHING, 64),
        (Vec::new(), Ok(true))
    );
    for level in [0, 10, -1] {
        let made = Compressing::new(level).map(drop);
        assert!(
            matches!(
                made,
                Err(Error::Refused(ref failure))
                    if (failure.call(), failure.code())
                        == ("BZ2_bzCompressInit", PARAM_ERROR)
            ),
            "{level}: {made:?}"
        );
    }
}

/// Verifies: BZ-2. Technique: boundary. Oracle: libbzip2's manual, 3.3.4,
/// `bzalloc` -- every block of a stream's goes through its account: a
/// decompressor's peak is what its state and a block of 900 kB took, the
/// same bound lets it decompress, and a byte less is refused as the
/// bound's, not as memory the machine has not.
#[test]
fn a_stream_s_allocations_are_its_account_s_and_held_to_its_bound() {
    let stream = hello();
    let mut decompressing = Decompressing::new(u64::MAX).expect("a decompressor");
    let _ = decompressed(&mut decompressing, &stream, 64);
    let peak = decompressing.peak();
    assert!(
        peak > 4 * 900_000,
        "four bytes a byte of a block of 900 kB, and the state: {peak}"
    );
    let mut held = Decompressing::new(peak).expect("a decompressor");
    assert_eq!(
        decompressed(&mut held, &stream, 64),
        (b"hello".to_vec(), Ok(true))
    );
    assert_eq!(held.peak(), peak);
    let refused = Decompressing::new(peak - 1).and_then(|mut short| {
        let (_, ended) = decompressed(&mut short, &stream, 64);
        ended.map(drop)
    });
    assert_eq!(refused, Err(Error::Bounded { limit: peak - 1 }));
    assert!(matches!(
        Decompressing::new(0).map(drop),
        Err(Error::Bounded { limit: 0 })
    ));
}

/// Verifies: BZ-3. Technique: boundary, fault injection. Oracle: the
/// account's specification -- a block aligned as `malloc(3)` aligns, its
/// bytes counted until it is given back; the byte past the bound refused
/// and said so; a count below zero, or an allocator with nothing, answered
/// with none and not said to be the bound's; a null address given back
/// changes nothing.
#[test]
fn an_account_takes_and_gives_back_each_block_within_its_bound() {
    let account = Account::new(100);
    let block = account.take(3, 20, std::alloc::alloc);
    assert!(!block.is_null());
    assert_eq!(block.addr() % HEADER, 0);
    assert_eq!((account.allocations.held(), account.peak()), (60, 60));
    let second = account.take(40, 1, std::alloc::alloc);
    assert_eq!((account.allocations.held(), account.peak()), (100, 100));
    assert!(account.take(1, 1, std::alloc::alloc).is_null());
    assert!(account.allocations.bounded());
    // SAFETY: BZ-3: blocks `take` answered, each given back once.
    unsafe { account.give(block) };
    // SAFETY: BZ-3: as above.
    unsafe { account.give(second) };
    // SAFETY: BZ-3: null, which changes nothing.
    unsafe { account.give(ptr::null_mut()) };
    assert_eq!((account.allocations.held(), account.peak()), (0, 100));
    let empty = account.take(0, 8, std::alloc::alloc);
    // SAFETY: BZ-3: as above.
    unsafe { account.give(empty) };
    let unbound = Account::new(u64::MAX);
    assert!(unbound.take(1, 8, exhausted).is_null());
    assert!(unbound.take(-1, 8, std::alloc::alloc).is_null());
    assert!(unbound.take(8, c_int::MIN, std::alloc::alloc).is_null());
    assert!(!unbound.allocations.bounded());
    assert_eq!(unbound.allocations.held(), 0);
}

/// Verifies: BZ-2, BZ-3. Technique: fault injection. Oracle:
/// atomos-foreign's containment -- a callback's body that panics answers
/// its failure value to libbzip2 and keeps the panic in the stream's
/// account; libbzip2's memory failure is the bound's where the account
/// says the bound refused, and the machine's else.
#[test]
fn a_callback_s_panic_is_kept_and_each_failure_is_named() {
    let account = Account::new(10);
    let opaque = ptr::from_ref(&account).cast_mut().cast();
    // SAFETY: BZ-2: the address of a live account.
    let answer = unsafe { with_account(opaque, -1, |_| panic!("a callback's own")) };
    assert_eq!(answer, -1);
    assert!(account.caught.holds());
    assert!(matches!(
        account.failure("BZ2_bzDecompress", ffi::BZ_MEM_ERROR),
        Error::Unallocated(_)
    ));
    assert!(account.allocations.take(10) && !account.allocations.take(1));
    assert_eq!(
        account.failure("BZ2_bzDecompress", ffi::BZ_MEM_ERROR),
        Error::Bounded { limit: 10 }
    );
    for code in [ffi::BZ_DATA_ERROR, ffi::BZ_DATA_ERROR_MAGIC] {
        assert!(matches!(
            account.failure("BZ2_bzDecompress", code),
            Error::Data(_)
        ));
    }
    for code in REFUSALS {
        assert!(matches!(
            account.failure("BZ2_bzDecompress", code),
            Error::Refused(_)
        ));
    }
}

/// Verifies: BZ-4. Technique: boundary -- input and output of one byte a
/// call, and of none. Oracle: libbzip2's manual, 3.3.2 and 3.3.5 -- what a
/// call takes and writes is counted within the slices it is handed, and a
/// call that can make no progress takes and writes nothing and is no
/// failure.
#[test]
fn a_call_takes_and_writes_within_the_slices_it_is_handed() {
    let stream = hello();
    let mut decompressing = Decompressing::new(u64::MAX).expect("a decompressor");
    let (mut out, mut rest) = (Vec::new(), &stream[..]);
    loop {
        let mut byte = [0_u8; 1];
        let made = decompressing.decompress(&rest[..rest.len().min(1)], &mut byte);
        assert!(made.read <= 1 && made.written <= 1);
        out.extend_from_slice(&byte[..made.written]);
        rest = &rest[made.read..];
        if decompressing.said(&made).expect("decompressed") {
            break;
        }
    }
    assert_eq!(out, b"hello");
    let mut idle = Decompressing::new(u64::MAX).expect("a decompressor");
    let made = idle.decompress(&[], &mut []);
    assert_eq!((made.read, made.written), (0, 0));
    assert_eq!(idle.said(&made), Ok(false));
    let mut compressing = Compressing::new(1).expect("a compressor");
    let mut room = [0_u8; 1];
    let made = compressing.compress(b"hello", &mut room, false);
    assert_eq!((made.read, made.written), (5, 0));
    assert_eq!(compressing.said(&made), Ok(false));
}

/// Verifies: BZ-5. Technique: worked example, decision table. Oracle:
/// libbzip2's version, held to the series the binding is generated from.
#[test]
fn the_version_is_read_and_held_to_the_series() {
    assert_ne!(version(), "");
    assert_eq!(admitted(), Ok(()));
    for (said, admitted) in [
        ("1.0.8, 13-Jul-2019", true),
        ("1.0.6", true),
        ("1.1.0", true),
        ("0.9.5d", false),
        ("1", false),
        ("", false),
    ] {
        assert_eq!(held(said).is_ok(), admitted, "{said}");
    }
}

/// Verifies: BZ-1. Technique: error guessing, a stream of no bzip2
/// header. Oracle: libbzip2's manual, 3.3.5 -- `BZ_DATA_ERROR_MAGIC`,
/// the stream's failure, with no text of libbzip2's.
#[test]
fn a_stream_of_no_bzip2_header_is_the_data_s_failure() {
    let mut decompressing = Decompressing::new(u64::MAX).expect("a decompressor");
    let (out, ended) = decompressed(&mut decompressing, b"not bzip2", 64);
    assert_eq!(out, Vec::<u8>::new());
    assert!(
        matches!(
            ended,
            Err(Error::Data(ref failure))
                if failure.call() == "BZ2_bzDecompress"
                    && failure.code() == i128::from(ffi::BZ_DATA_ERROR_MAGIC)
        ),
        "{ended:?}"
    );
}

/// Verifies: BZ-6. Technique: decision table. Oracle: bzlib.h's
/// `bz_stream` -- a stream and its account go to another thread together,
/// which the compiler holds, and a stream made on one thread decompresses
/// on another.
#[test]
fn a_stream_goes_to_another_thread_with_its_account() {
    fn send<T: Send>() {}
    send::<Decompressing>();
    send::<Compressing>();
    let stream = hello();
    let mut decompressing = Decompressing::new(u64::MAX).expect("a decompressor");
    let out = std::thread::spawn(move || decompressed(&mut decompressing, &stream, 64))
        .join()
        .expect("joined");
    assert_eq!(out, (b"hello".to_vec(), Ok(true)));
}

/// Verifies: BZ-1, BZ-2. Technique: state-transition -- each stream read
/// through its borrowed form, and dropped while its thread unwinds.
/// Oracle: the binding's own structure -- an owner's borrowed form names
/// the owner's object, a held account is said as its account is, and a
/// stream dropped as its thread unwinds, a callback's panic still kept in
/// its account, does not resume that panic over the unwinding one (a panic
/// while panicking, which aborts): the caller's own panic is what unwinds.
#[test]
fn a_stream_s_forms_name_one_object_and_one_dropped_while_unwinding_keeps_its_panic() {
    let decompressing = Decompressing::new(u64::MAX).expect("a decompressor");
    assert_eq!(
        decompressing.stream.borrowed().as_ptr(),
        decompressing.stream.as_ptr()
    );
    assert_eq!(
        format!("{:?}", decompressing.account),
        format!("{:?}", *decompressing.account)
    );
    let compressing = Compressing::new(1).expect("a compressor");
    assert_eq!(
        compressing.stream.borrowed().as_ptr(),
        compressing.stream.as_ptr()
    );
    for opaque in [decompressing.account.opaque(), compressing.account.opaque()] {
        // SAFETY: BZ-2: the address of a stream's live account.
        unsafe { with_account(opaque, (), |_| panic!("a callback's own")) };
    }
    assert!(decompressing.account.caught.holds() && compressing.account.caught.holds());
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let both = (decompressing, compressing);
        std::panic::panic_any(both.0.account.allocations.held());
    }));
    let held = unwound.expect_err("unwound");
    assert!(held.downcast_ref::<u64>().is_some());
}

/// Verifies: BZ-4. Technique: state-transition -- a run of no input, and a
/// call after the stream's end. Oracle: `bzlib.c`, `BZ2_bzCompress` -- a
/// run that would make no progress is answered `BZ_RUN_OK` without the
/// call, which libbzip2 would answer `BZ_PARAM_ERROR`; a call on a stream
/// that ended is in no state to be taken, `BZ_SEQUENCE_ERROR`, a refusal.
#[test]
fn a_run_of_no_input_is_no_call_and_one_after_the_end_is_refused() {
    let mut compressing = Compressing::new(1).expect("a compressor");
    let mut output = [0_u8; 64];
    let idle = compressing.compress(&[], &mut output, false);
    assert_eq!((idle.read, idle.written), (0, 0));
    assert_eq!(compressing.said(&idle), Ok(false));
    assert!(compressed(&mut compressing, b"hello").starts_with(b"BZh1"));
    let after = compressing.compress(b"more", &mut output, false);
    assert!(
        matches!(compressing.said(&after), Err(Error::Refused(ref failure)) if failure.code() == -1),
        "{after:?}"
    );
}
