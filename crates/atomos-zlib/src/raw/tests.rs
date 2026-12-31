// SPDX-License-Identifier: Apache-2.0

//! The binding's preconditions, each pinned by a test of its own, and the
//! account its streams' allocations go through.

use std::alloc::Layout;
use std::ptr;

use super::{
    Account, Deflating, HEADER, Inflating, admitted, crc32, ffi, held, version, with_account,
};
use crate::Error;

/// zlib.h's `Z_STREAM_ERROR`, an init's answer to an argument zlib has not:
/// a code the binding names no branch of its own for, so not among its
/// declarations.
const STREAM_ERROR: i128 = -2;

/// zlib.h's `Z_VERSION_ERROR`, likewise.
const VERSION_ERROR: i32 = -6;

/// zlib's stream of `hello`, at level 6: RFC 1950's header `78 9c`, the
/// deflate stream, and the Adler-32 of `hello`.
const HELLO: [u8; 13] = [
    0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x06, 0x2c, 0x02, 0x15,
];

/// An allocator that has nothing to give.
fn exhausted(_: Layout) -> *mut u8 {
    ptr::null_mut()
}

/// What `inflating` makes of all of `input`, into room of `room` bytes a
/// call, and whether the stream ended.
fn inflated(
    inflating: &mut Inflating,
    input: &[u8],
    room: usize,
) -> (Vec<u8>, Result<bool, Error>) {
    let (mut out, mut rest) = (Vec::new(), input);
    loop {
        let mut output = vec![0_u8; room];
        let made = inflating.inflate(rest, &mut output);
        let (read, written) = (made.read, made.written);
        out.extend_from_slice(&output[..written]);
        rest = &rest[read..];
        match inflating.said("inflate", made) {
            Ok(false) if read > 0 || written > 0 => {}
            ended => return (out, ended),
        }
    }
}

/// What `deflating` makes of `input` handed whole and finished.
fn deflated(deflating: &mut Deflating, input: &[u8]) -> Vec<u8> {
    let (mut out, mut rest) = (Vec::new(), input);
    loop {
        let mut output = [0_u8; 256];
        let made = deflating.deflate(rest, &mut output, true);
        out.extend_from_slice(&output[..made.written]);
        rest = &rest[made.read..];
        if deflating.said("deflate", made).expect("deflated") {
            return out;
        }
    }
}

/// Verifies: ZL-1. Technique: worked example, and a breaker of each init.
/// Oracle: zlib.h -- a stream made by its init inflates zlib's own stream
/// of `hello`; an init handed a window or a level zlib does not have
/// answers `Z_STREAM_ERROR`, and its storage goes uncleared, nothing in it
/// taken.
#[test]
fn a_stream_is_made_by_its_init_and_an_init_zlib_refuses_leaves_nothing_taken() {
    let mut inflating = Inflating::new(15, u64::MAX).expect("an inflater");
    assert_eq!(
        inflated(&mut inflating, &HELLO, 64),
        (b"hello".to_vec(), Ok(true))
    );
    for (made, call) in [
        (Inflating::new(7, u64::MAX).map(drop), "inflateInit2_"),
        (Deflating::new(10, 15).map(drop), "deflateInit2_"),
        (Deflating::new(6, 7).map(drop), "deflateInit2_"),
    ] {
        assert!(
            matches!(
                made,
                Err(Error::Refused(ref failure))
                    if (failure.call(), failure.code()) == (call, STREAM_ERROR)
            ),
            "{call}: {made:?}"
        );
    }
}

/// Verifies: ZL-2. Technique: boundary. Oracle: zlib.h, `zalloc` -- every
/// block of a stream's goes through its account: an inflater's peak is
/// what its state and window took, the same bound lets it inflate, and a
/// byte less is refused as the bound's, not as memory the machine has not.
#[test]
fn a_stream_s_allocations_are_its_account_s_and_held_to_its_bound() {
    // A byte of room a call: the stream spans calls, so that zlib keeps
    // its window between them and takes it.
    let mut inflating = Inflating::new(15, u64::MAX).expect("an inflater");
    let _ = inflated(&mut inflating, &HELLO, 1);
    let peak = inflating.peak();
    assert!(peak > 32 << 10, "a window of 32 KiB and the state: {peak}");
    let mut held = Inflating::new(15, peak).expect("an inflater");
    assert_eq!(
        inflated(&mut held, &HELLO, 1),
        (b"hello".to_vec(), Ok(true))
    );
    assert_eq!(held.peak(), peak);
    let refused = Inflating::new(15, peak - 1).and_then(|mut short| {
        let (_, ended) = inflated(&mut short, &HELLO, 1);
        ended.map(drop)
    });
    assert_eq!(refused, Err(Error::Bounded { limit: peak - 1 }));
    assert!(matches!(
        Inflating::new(15, 0).map(drop),
        Err(Error::Bounded { limit: 0 })
    ));
}

/// Verifies: ZL-3. Technique: boundary, fault injection. Oracle: the
/// account's specification -- a block aligned as `malloc(3)` aligns, its
/// bytes counted until it is given back; the byte past the bound refused
/// and said so; an allocator with nothing, or a size no layout holds,
/// answered with none and not said to be the bound's; a null address
/// given back changes nothing.
#[test]
fn an_account_takes_and_gives_back_each_block_within_its_bound() {
    let account = Account::new(100);
    let block = account.take(60, std::alloc::alloc);
    assert!(!block.is_null());
    assert_eq!(block.addr() % HEADER, 0);
    assert_eq!((account.allocations.held(), account.peak()), (60, 60));
    let second = account.take(40, std::alloc::alloc);
    assert_eq!((account.allocations.held(), account.peak()), (100, 100));
    assert!(account.take(1, std::alloc::alloc).is_null());
    assert!(account.allocations.bounded());
    // SAFETY: ZL-3: blocks `take` answered, each given back once.
    unsafe { account.give(block) };
    // SAFETY: ZL-3: as above.
    unsafe { account.give(second) };
    // SAFETY: ZL-3: null, which changes nothing.
    unsafe { account.give(ptr::null_mut()) };
    assert_eq!((account.allocations.held(), account.peak()), (0, 100));
    let empty = account.take(0, std::alloc::alloc);
    // SAFETY: ZL-3: as above.
    unsafe { account.give(empty) };
    let unbound = Account::new(u64::MAX);
    assert!(unbound.take(8, exhausted).is_null());
    assert!(unbound.take(u64::MAX, std::alloc::alloc).is_null());
    assert!(!unbound.allocations.bounded());
    assert_eq!(unbound.allocations.held(), 0);
}

/// Verifies: ZL-2, ZL-3. Technique: fault injection. Oracle:
/// atomos-foreign's containment -- a callback's body that panics answers
/// its failure value to zlib and keeps the panic in the stream's account;
/// zlib's memory failure is the bound's where the account says the bound
/// refused, and the machine's else.
#[test]
fn a_callback_s_panic_is_kept_and_each_failure_is_named() {
    let account = Account::new(10);
    let opaque = ptr::from_ref(&account).cast_mut().cast();
    // SAFETY: ZL-2: the address of a live account.
    let answer = unsafe { with_account(opaque, -1, |_| panic!("a callback's own")) };
    assert_eq!(answer, -1);
    assert!(account.caught.holds());
    let unallocated = account.failure("inflate", ffi::Z_MEM_ERROR, "insufficient memory".into());
    assert!(
        matches!(unallocated, Error::Unallocated(ref failure) if failure.text() == "insufficient memory")
    );
    assert!(account.allocations.take(10) && !account.allocations.take(1));
    assert_eq!(
        account.failure("inflate", ffi::Z_MEM_ERROR, String::new()),
        Error::Bounded { limit: 10 }
    );
    assert!(matches!(
        account.failure("inflate", ffi::Z_NEED_DICT, String::new()),
        Error::Data(_)
    ));
    assert!(matches!(
        account.failure("inflate", VERSION_ERROR, String::new()),
        Error::Refused(_)
    ));
}

/// Verifies: ZL-4. Technique: boundary -- input and output of one byte a
/// call, and of none. Oracle: zlib.h, `inflate` and `deflate` -- what a
/// call takes and writes is counted within the slices it is handed, and a
/// call that can make no progress takes and writes nothing and is no
/// failure.
#[test]
fn a_call_takes_and_writes_within_the_slices_it_is_handed() {
    let mut inflating = Inflating::new(15, u64::MAX).expect("an inflater");
    let (mut out, mut rest) = (Vec::new(), &HELLO[..]);
    loop {
        let mut byte = [0_u8; 1];
        let made = inflating.inflate(&rest[..rest.len().min(1)], &mut byte);
        assert!(made.read <= 1 && made.written <= 1);
        out.extend_from_slice(&byte[..made.written]);
        rest = &rest[made.read..];
        if inflating.said("inflate", made).expect("inflated") {
            break;
        }
    }
    assert_eq!(out, b"hello");
    let mut idle = Inflating::new(15, u64::MAX).expect("an inflater");
    let made = idle.inflate(&[], &mut []);
    assert_eq!((made.read, made.written), (0, 0));
    assert_eq!(idle.said("inflate", made), Ok(false));
    let mut deflating = Deflating::new(6, 15).expect("a deflater");
    let stream = deflated(&mut deflating, b"hello");
    assert_eq!(stream, HELLO);
}

/// Verifies: ZL-5. Technique: worked example. Oracle: RFC 1952's CRC-32
/// of `123456789`, CBF43926, whole and carried on; a raw stream whose
/// first reference reads the dictionary it was set; zlib's version, held to
/// the series the binding is generated from.
#[test]
fn a_dictionary_a_crc_and_the_version_are_read_during_the_call() {
    assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xCBF4_3926);
    assert_eq!(crc32(7, b""), 7);
    // A raw stream of one fixed block: a match of length 5 at distance 5,
    // read from a dictionary of `hello`, then the end of the block.
    let mut inflating = Inflating::new(-15, u64::MAX).expect("an inflater");
    inflating.set_dictionary(b"hello").expect("set");
    let (out, ended) = inflated(&mut inflating, &[0x03, 0x13, 0x00], 64);
    assert_eq!((out, ended), (b"hello".to_vec(), Ok(true)));
    let mut zlib = Inflating::new(15, u64::MAX).expect("an inflater");
    assert!(matches!(
        zlib.set_dictionary(b"hello"),
        Err(Error::Refused(_))
    ));
    zlib.reset().expect("reset");
    assert_ne!(version(), "");
    assert_eq!(admitted(), Ok(()));
    for (said, admitted) in [
        ("1.3.1", true),
        ("1.3.0-zlib-rs-0.6.10", true),
        ("1.4", true),
        ("2.0.0", true),
        ("1.2.13", false),
        ("1", false),
        ("", false),
    ] {
        assert_eq!(held(said).is_ok(), admitted, "{said}");
    }
}

/// Verifies: ZL-6. Technique: error guessing, a stream of no zlib header.
/// Oracle: zlib.h -- a failure's `msg`, read at once, names it.
#[test]
fn a_failure_carries_zlib_s_word_for_it() {
    let mut inflating = Inflating::new(15, u64::MAX).expect("an inflater");
    let (out, ended) = inflated(&mut inflating, b"not zlib", 64);
    assert_eq!(out, Vec::<u8>::new());
    assert!(
        matches!(
            ended,
            Err(Error::Data(ref failure))
                if failure.call() == "inflate"
                    && failure.code() == i128::from(ffi::Z_DATA_ERROR)
                    && !failure.text().is_empty()
        ),
        "{ended:?}"
    );
}

/// Verifies: ZL-7. Technique: decision table. Oracle: zlib.h's word on
/// threads -- a stream and its account go to another thread together,
/// which the compiler holds, and a stream made on one thread inflates on
/// another.
#[test]
fn a_stream_goes_to_another_thread_with_its_account() {
    fn send<T: Send>() {}
    send::<Inflating>();
    send::<Deflating>();
    let mut inflating = Inflating::new(15, u64::MAX).expect("an inflater");
    let out = std::thread::spawn(move || inflated(&mut inflating, &HELLO, 64))
        .join()
        .expect("joined");
    assert_eq!(out, (b"hello".to_vec(), Ok(true)));
}

/// Verifies: ZL-1, ZL-2. Technique: state-transition -- each stream read
/// through its borrowed form, and dropped while its thread unwinds.
/// Oracle: the binding's own structure -- an owner's borrowed form names
/// the owner's object, a held account is said as its account is, and a
/// stream dropped as its thread unwinds, a callback's panic still kept in
/// its account, does not resume that panic over the unwinding one (a panic
/// while panicking, which aborts): the caller's own panic is what unwinds.
#[test]
fn a_stream_s_forms_name_one_object_and_one_dropped_while_unwinding_keeps_its_panic() {
    let inflating = Inflating::new(15, u64::MAX).expect("an inflater");
    assert_eq!(
        inflating.stream.borrowed().as_ptr(),
        inflating.stream.as_ptr()
    );
    assert_eq!(
        format!("{:?}", inflating.account),
        format!("{:?}", *inflating.account)
    );
    let deflating = Deflating::new(6, 15).expect("a deflater");
    assert_eq!(
        deflating.stream.borrowed().as_ptr(),
        deflating.stream.as_ptr()
    );
    for opaque in [inflating.account.opaque(), deflating.account.opaque()] {
        // SAFETY: ZL-2: the address of a stream's live account.
        unsafe { with_account(opaque, (), |_| panic!("a callback's own")) };
    }
    assert!(inflating.account.caught.holds() && deflating.account.caught.holds());
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let both = (inflating, deflating);
        std::panic::panic_any(both.0.account.allocations.held());
    }));
    let held = unwound.expect_err("unwound");
    assert!(held.downcast_ref::<u64>().is_some());
}
