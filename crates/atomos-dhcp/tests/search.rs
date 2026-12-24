// SPDX-License-Identifier: Apache-2.0

//! The search domains of option 119 (RFC 3397): names in DNS's wire form,
//! compressed, every pointer pointing further back than the last.

use atomos_dhcp::name::{self, DomainName};
use atomos_dhcp::search::{self, Error, MOST};
use atomos_dns::Fault;
use proptest::prelude::*;

/// The names `texts` say, each of which is one.
fn domains(texts: &[&str]) -> Vec<DomainName> {
    texts
        .iter()
        .map(|text| text.parse().expect("a name"))
        .collect()
}

#[test]
fn rfc_3397_s_own_example_is_read_through_its_pointers() {
    // Section 3: "eng.apple.com." and "marketing.apple.com.", the second's
    // tail a pointer to the first's "apple.com" at offset 4.
    let option = [
        3, b'e', b'n', b'g', 5, b'a', b'p', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, //
        9, b'm', b'a', b'r', b'k', b'e', b't', b'i', b'n', b'g', 0xc0, 0x04,
    ];
    assert_eq!(
        search::read(&option),
        Ok(domains(&["eng.apple.com", "marketing.apple.com"]))
    );
}

#[test]
fn a_name_that_is_a_pointer_alone_and_chains_of_pointers_are_followed() {
    let option = [
        3, b'c', b'o', b'm', 0, // com, at 0
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0xc0, 0x00, // example.com, at 5
        3, b'l', b'a', b'n', 0xc0, 0x05, // lan.example.com: a pointer to a pointer
        0xc0, 0x0f, // lan.example.com again, a pointer alone
    ];
    assert_eq!(
        search::read(&option),
        Ok(domains(&[
            "com",
            "example.com",
            "lan.example.com",
            "lan.example.com"
        ]))
    );
}

#[test]
fn written_names_read_back_as_themselves() {
    let names = domains(&["lan.example.org", "example.org", "corp"]);
    let bytes = search::bytes(&names);
    assert_eq!(bytes.len(), 17 + 13 + 6);
    assert_eq!(search::read(&bytes), Ok(names));
}

#[test]
fn every_way_bytes_are_no_list_is_refused_and_said() {
    let refused = |bytes: &[u8], expected: Error, said: &str| {
        let error = search::read(bytes).expect_err("no list");
        assert_eq!(error, expected, "{bytes:?}");
        assert_eq!(atomos_error::said(&error), said);
    };
    let malformed = |at: usize, fault: Fault| Error::Malformed(atomos_dns::Error::new(at, fault));
    refused(&[], Error::Empty, "no name");
    refused(
        &[3, b'l', b'a'],
        malformed(0, Fault::LabelPastEnd),
        "a name that is no DNS name: a label that runs past the end at byte 0",
    );
    refused(
        &[3, b'l', b'a', b'n'],
        malformed(4, Fault::NamePastEnd),
        "a name that is no DNS name: a name that runs past the end at byte 4",
    );
    refused(
        &[3, b'l', b'a', b'n', 0xc0],
        malformed(4, Fault::PointerCutShort),
        "a name that is no DNS name: a compression pointer cut short at byte 4",
    );
    // A pointer to itself, one forward, and one to its own name's start:
    // each could loop.
    let forward = "a name that is no DNS name: a compression pointer that does not point back \
                   at byte 0";
    refused(
        &[0xc0, 0x00],
        malformed(0, Fault::PointerNotBackward),
        forward,
    );
    refused(
        &[0xc0, 0x05, 0],
        malformed(0, Fault::PointerNotBackward),
        forward,
    );
    refused(
        &[1, b'a', 0xc0, 0x00],
        malformed(2, Fault::PointerNotBackward),
        "a name that is no DNS name: a compression pointer that does not point back at byte 2",
    );
    // A pointer back past the name's start, but into it rather than before
    // it: refused.
    refused(
        &[1, b'a', 0, 1, b'b', 0xc0, 0x04],
        malformed(5, Fault::PointerNotBackward),
        "a name that is no DNS name: a compression pointer that does not point back at byte 5",
    );
    for reserved in [0x40, 0x80] {
        refused(
            &[reserved, 0],
            malformed(0, Fault::ReservedLabelType),
            "a name that is no DNS name: a label of a type DNS reserves at byte 0",
        );
    }
    let error = search::read(&[3, b'l', b'_', b'n', 0]).expect_err("no name a machine takes");
    assert_eq!(error, Error::Name(name::Error::Label));
    assert_eq!(
        atomos_error::said(&error),
        "a name that is none a machine takes: a label that is not one to 63 letters, digits and \
         hyphens, beginning and ending with no hyphen"
    );
    refused(
        &[0],
        Error::Name(name::Error::Empty),
        "a name that is none a machine takes: a name of no label",
    );
    let many: Vec<u8> = [1, b'a', 0].repeat(MOST + 1);
    refused(&many, Error::Many, "more than 32 names");
    assert_eq!(
        search::read(&[1, b'a', 0].repeat(MOST)).map(|names| names.len()),
        Ok(MOST)
    );
}

#[test]
fn a_name_longer_than_dns_allows_is_refused_at_the_label_that_made_it_so() {
    // Four labels of 63 letters are 257 bytes with their lengths and the
    // root, past RFC 1035's 255: refused at the fourth, at byte 192, before
    // any more labels are kept -- whatever follows, a fifth or a pointer.
    let label = |letter: u8| {
        let mut bytes = vec![63];
        bytes.extend([letter; 63]);
        bytes
    };
    let long_at = |at| {
        Err(Error::Malformed(atomos_dns::Error::new(
            at,
            Fault::NameTooLong,
        )))
    };
    let mut long: Vec<u8> = (b'a'..=b'd').flat_map(label).collect();
    long.extend(label(b'e'));
    long.push(0);
    assert_eq!(search::read(&long), long_at(192));
    // Three and one of 61 are 255 bytes: the longest name taken.
    let mut longest: Vec<u8> = (b'a'..=b'c').flat_map(label).collect();
    longest.push(61);
    longest.extend([b'd'; 61]);
    longest.push(0);
    assert_eq!(search::read(&longest).map(|names| names.len()), Ok(1));
    // A name made long through a pointer back into an earlier one: the
    // labels it points at count as its own, and the third of them, at byte
    // 128, makes it so.
    let mut pointed: Vec<u8> = (b'a'..=b'c').flat_map(label).collect();
    pointed.push(0);
    pointed.extend(label(b'z'));
    pointed.extend([0xc0, 0x00]);
    assert_eq!(search::read(&pointed), long_at(128));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_bytes_are_search_domains_or_refused_and_never_loop(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        if let Ok(names) = search::read(&bytes) {
            prop_assert!(!names.is_empty() && names.len() <= MOST);
        }
    }

    #[test]
    fn pointer_heavy_bytes_are_search_domains_or_refused(
        bytes in proptest::collection::vec(prop_oneof![Just(0xc0u8), 0u8..8, Just(b'a')], 0..64),
    ) {
        let _ = search::read(&bytes);
    }
}
