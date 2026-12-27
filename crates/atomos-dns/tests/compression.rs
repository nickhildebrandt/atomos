// SPDX-License-Identifier: Apache-2.0

//! A name compressed by pointers (RFC 1035 section 4.1.4), read by the one
//! reader every message and DHCP's option 119 go through (decision 0271),
//! and the malformed compression RFC 9267 section 2 names: pointers that
//! loop, point forward or into the header, and names that grow past their
//! bound through them.
//!
//! Boundary values at each bound -- 255 bytes, 63 a label, 128 pointers --
//! with RFC 1035's own example message as the oracle of what is read.

mod common;

use atomos_dns::name::{self, MOST_POINTERS, Name};
use atomos_dns::{Error, Fault};

use common::name;

/// The offset at which a message's names may begin: past its header.
const NAMES: usize = 12;

/// Twelve bytes of a header, which hold no name.
fn blank_header() -> Vec<u8> {
    vec![0; NAMES]
}

#[test]
fn rfc_1035_s_example_names_are_read_through_their_pointers() {
    // Section 4.1.4: F.ISI.ARPA at 20, FOO.F.ISI.ARPA at 40 as FOO and a
    // pointer to 20, ARPA at 64 as a pointer to 26, and the root at 92.
    let mut message = vec![0; 20];
    message.extend_from_slice(b"\x01F\x03ISI\x04ARPA\x00");
    message.resize(40, 0);
    message.extend_from_slice(b"\x03FOO\xC0\x14");
    message.resize(64, 0);
    message.extend_from_slice(b"\xC0\x1A");
    message.resize(92, 0);
    message.push(0);
    assert_eq!(
        name::read(&message, 20, NAMES),
        Ok((name("F.ISI.ARPA"), 32))
    );
    assert_eq!(
        name::read(&message, 40, NAMES),
        Ok((name("FOO.F.ISI.ARPA"), 46)),
        "what follows the name begins after its pointer"
    );
    assert_eq!(name::read(&message, 64, NAMES), Ok((name("ARPA"), 66)));
    assert_eq!(name::read(&message, 92, NAMES), Ok((Name::root(), 93)));
}

/// Verifies: REQ-TIME-253. Technique: syntax. Oracle: specification.
#[test]
fn a_pointer_that_does_not_point_back_is_refused() {
    let mut message = blank_header();
    message.extend_from_slice(b"\x05local\x00");
    for (bytes, at) in [
        // A pointer to itself.
        (&b"\xC0\x13"[..], 19),
        // One forward, to the root after it.
        (b"\xC0\x15\x00", 19),
        // A label, then a pointer to the label: back past the name's start
        // but not before it.
        (b"\x01a\xC0\x13", 21),
    ] {
        let mut looping = message.clone();
        looping.extend_from_slice(bytes);
        assert_eq!(
            name::read(&looping, 19, NAMES).map(|(name, _)| name),
            Err(Error::new(at, Fault::PointerNotBackward)),
            "{bytes:?}"
        );
    }
    // Two pointers that point at each other: the second points no further
    // back than the first did.
    let mut pair = blank_header();
    pair.extend_from_slice(b"\xC0\x0E\xC0\x0C");
    assert_eq!(
        name::read(&pair, 14, NAMES),
        Err(Error::new(12, Fault::PointerNotBackward))
    );
    // A label followed back onto the pointer that reached it.
    let mut onto = blank_header();
    onto.extend_from_slice(b"\x01a\xC0\x0C");
    assert_eq!(
        name::read(&onto, 14, NAMES),
        Err(Error::new(14, Fault::PointerNotBackward))
    );
}

#[test]
fn a_pointer_into_the_header_is_refused_and_none_where_names_begin_at_zero() {
    let mut message = blank_header();
    message.extend_from_slice(b"\xC0\x0B");
    assert_eq!(
        name::read(&message, 12, NAMES),
        Err(Error::new(12, Fault::PointerBeforeNames))
    );
    // Option 119 counts its pointers from its first byte (RFC 3397).
    let option = b"\x03com\x00\xC0\x00";
    assert_eq!(name::read(option, 5, 0), Ok((name("com"), 7)));
}

#[test]
fn a_name_follows_no_more_pointers_than_it_may_have_labels() {
    // The root at 12; then pointers, each to the one before it.
    let chain = |pointers: usize| {
        let mut bytes = blank_header();
        bytes.push(0);
        for index in 0..pointers {
            let target = 12 + if index == 0 { 0 } else { 1 + 2 * (index - 1) };
            let target = u16::try_from(target).expect("short");
            bytes.extend_from_slice(&(0xC000 | target).to_be_bytes());
        }
        bytes
    };
    let within = chain(MOST_POINTERS);
    assert_eq!(
        name::read(&within, within.len() - 2, NAMES),
        Ok((Name::root(), within.len())),
        "the root, after {MOST_POINTERS} pointers"
    );
    let beyond = chain(MOST_POINTERS + 1);
    assert_eq!(
        name::read(&beyond, beyond.len() - 2, NAMES).map(|(name, _)| name),
        Err(Error::new(13, Fault::TooManyPointers)),
        "refused at the pointer one too many"
    );
}

#[test]
fn a_name_longer_than_255_bytes_is_refused_however_it_grows() {
    let label = [&[63u8][..], &[b'x'; 63]].concat();
    let mut bytes = blank_header();
    for _ in 0..3 {
        bytes.extend_from_slice(&label);
    }
    bytes.push(61);
    bytes.extend_from_slice(&[b'y'; 61]);
    let mut longest = bytes.clone();
    longest.push(0);
    assert_eq!(
        name::read(&longest, NAMES, NAMES).map(|(name, after)| (name.wire_length(), after)),
        Ok((255, NAMES + 255)),
        "255 bytes in place"
    );
    bytes.extend_from_slice(b"\x01z\x00");
    assert_eq!(
        name::read(&bytes, NAMES, NAMES),
        Err(Error::new(NAMES + 254, Fault::NameTooLong))
    );
    // Grown past it through a pointer: a label before a pointer to the
    // longest name.
    let mut pointed = longest.clone();
    let start = pointed.len();
    pointed.extend_from_slice(b"\x01a\xC0\x0C");
    assert_eq!(
        name::read(&pointed, start, NAMES),
        Err(Error::new(NAMES + 192, Fault::NameTooLong)),
        "refused at the label in the name pointed to that makes it so"
    );
}

/// Verifies: REQ-TIME-253. Technique: syntax. Oracle: specification.
#[test]
fn bytes_cut_short_or_of_a_reserved_label_type_are_refused_where_they_break() {
    let mut message = blank_header();
    message.extend_from_slice(b"\x05local\x00");
    for (bytes, at, fault) in [
        (&b""[..], 19, Fault::NamePastEnd),
        (b"\x05loc", 19, Fault::LabelPastEnd),
        (b"\x05local", 25, Fault::NamePastEnd),
        (b"\xC0", 19, Fault::PointerCutShort),
        // `01` and `10` in a length's top bits (RFC 6891 section 5).
        (b"\x40", 19, Fault::ReservedLabelType),
        (b"\x80", 19, Fault::ReservedLabelType),
    ] {
        let mut cut = message.clone();
        cut.extend_from_slice(bytes);
        assert_eq!(
            name::read(&cut, 19, NAMES).map(|(name, _)| name),
            Err(Error::new(at, fault)),
            "{bytes:?}"
        );
    }
    assert_eq!(
        name::read(&message, 100, NAMES),
        Err(Error::new(100, Fault::NamePastEnd)),
        "a name asked for past the end"
    );
}
