// SPDX-License-Identifier: Apache-2.0

//! The safe layer: any bytes round-tripped through each framing, and a
//! gzip member framed around a raw stream as its writer frames it.

use proptest::prelude::*;

use super::{Deflate, Error, Framing, Inflate, Step, crc32};

/// A deflater of `framing` at `level`.
#[expect(
    clippy::disallowed_methods,
    reason = "the binding's own tests of its deflater: the owner table grants this file"
)]
fn deflater(framing: Framing, level: u32) -> Result<Deflate, Error> {
    Deflate::new(framing, level)
}

/// An inflater of `framing`, its allocations unbound.
#[expect(
    clippy::disallowed_methods,
    reason = "the binding's own tests of its inflater: the owner table grants this file"
)]
fn inflater(framing: Framing) -> Inflate {
    Inflate::new(framing, u64::MAX).expect("an inflater")
}

/// What `deflate` makes of `input`, handed in pieces of `piece` bytes and
/// finished, into room of `room` bytes a call.
fn deflated_whole(deflate: &mut Deflate, input: &[u8], piece: usize, room: usize) -> Vec<u8> {
    let (mut out, mut rest) = (Vec::new(), input);
    loop {
        let finish = rest.len() <= piece;
        let mut output = vec![0_u8; room];
        let step = deflate.deflate(&rest[..rest.len().min(piece)], &mut output, finish);
        out.extend_from_slice(&output[..step.written]);
        rest = &rest[step.read..];
        if step.ended.expect("deflated") {
            return out;
        }
    }
}

/// What `inflate` makes of `input`, into room of `room` bytes a call, and
/// the last step's end.
fn inflated_whole(
    inflate: &mut Inflate,
    input: &[u8],
    room: usize,
) -> (Vec<u8>, Result<bool, Error>) {
    inflated_counted(inflate, input, room).0
}

/// [`inflated_whole`]'s answer, and the bytes of `input` the steps said
/// they took.
fn inflated_counted(
    inflate: &mut Inflate,
    input: &[u8],
    room: usize,
) -> ((Vec<u8>, Result<bool, Error>), usize) {
    let (mut out, mut rest) = (Vec::new(), input);
    loop {
        let mut output = vec![0_u8; room];
        let Step {
            read,
            written,
            ended,
        } = inflate.inflate(rest, &mut output);
        out.extend_from_slice(&output[..written]);
        rest = &rest[read..];
        match ended {
            Ok(false) if read > 0 || written > 0 => {}
            ended => return ((out, ended), input.len() - rest.len()),
        }
    }
}

/// Verifies: ZL-4, ZL-5. Technique: worked example. Oracle: RFC 1952 -- a
/// member of a header of ten bytes, a raw stream, and the CRC-32 and the
/// length of what it holds, inflated by gzip's framing; its input counted
/// over the member and over a second after a reset; a member whose CRC-32
/// is wrong the data's failure.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the binding's own test sums the member's trailer by its crc32(): the owner table \
              grants this file"
)]
fn a_gzip_member_framed_around_a_raw_stream_inflates() {
    let body = b"a member of gzip's, framed by its writer";
    let mut member = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    member.extend(deflated_whole(
        &mut deflater(Framing::Gzip, 6).expect("a deflater"),
        body,
        usize::MAX,
        64,
    ));
    member.extend(crc32(0, body).to_le_bytes());
    member.extend(u32::try_from(body.len()).expect("short").to_le_bytes());
    let mut inflate = inflater(Framing::Gzip);
    assert_eq!(
        inflated_counted(&mut inflate, &member, 7),
        ((body.to_vec(), Ok(true)), member.len())
    );
    inflate.reset().expect("reset");
    assert_eq!(
        inflated_counted(&mut inflate, &member, 64),
        ((body.to_vec(), Ok(true)), member.len())
    );
    let at = member.len() - 8;
    member[at] ^= 1;
    let mut broken = inflater(Framing::Gzip);
    let (out, ended) = inflated_whole(&mut broken, &member, 64);
    assert_eq!(out, body);
    assert!(matches!(ended, Err(Error::Data(_))), "{ended:?}");
}

/// Verifies: ZL-1. Technique: boundary. Oracle: zlib.h, `deflateInit2` --
/// the levels 0 to 9 make a deflater, and 10 is refused.
#[test]
fn a_deflater_is_made_at_each_level_zlib_has() {
    for level in 0..=9 {
        assert!(deflater(Framing::Raw, level).is_ok(), "{level}");
    }
    assert!(matches!(
        deflater(Framing::Zlib, 10),
        Err(Error::Refused(_))
    ));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: ZL-4. Technique: property-based, any bytes at any level in
    /// any piece and room. Oracle: the round trip -- what is deflated in a
    /// framing inflates in it to the bytes it was, its stream ended.
    #[test]
    fn any_bytes_deflated_inflate_to_themselves(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096),
        level in 0_u32..=9,
        framing in prop_oneof![Just(Framing::Zlib), Just(Framing::Raw)],
        piece in 1_usize..512,
        room in 1_usize..512,
    ) {
        let stream = deflated_whole(&mut deflater(framing, level).expect("a deflater"), &bytes, piece, room);
        let mut inflate = inflater(framing);
        prop_assert_eq!(inflated_counted(&mut inflate, &stream, room), ((bytes, Ok(true)), stream.len()));
    }
}

/// Verifies: ZL-5. Technique: partition -- a raw stream and a gzip member.
/// Oracle: zlib.h, `inflateSetDictionary` -- a raw inflater takes a window
/// before its first byte and inflates its stream after it; a stream of a
/// header, gzip's, takes none, `Z_STREAM_ERROR`, a refusal.
#[test]
fn a_raw_stream_takes_a_dictionary_and_a_gzip_member_refuses_one() {
    let body = b"a stream read after its window";
    let mut raw = inflater(Framing::Raw);
    raw.set_dictionary(&vec![0; 32 << 10])
        .expect("a raw stream's window");
    let stream = deflated_whole(
        &mut deflater(Framing::Raw, 6).expect("a deflater"),
        body,
        usize::MAX,
        64,
    );
    assert_eq!(
        inflated_whole(&mut raw, &stream, 64),
        (body.to_vec(), Ok(true))
    );
    assert!(matches!(
        inflater(Framing::Gzip).set_dictionary(b"x"),
        Err(Error::Refused(_))
    ));
}
