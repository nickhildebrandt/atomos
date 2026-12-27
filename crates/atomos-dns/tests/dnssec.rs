// SPDX-License-Identifier: Apache-2.0

//! DNSSEC's records (RFC 4034, decision 0271): a zone's key and its tag
//! (section 2, appendix B), a signature over a set and what it is computed
//! over (sections 3.1.8.1 and 6), the proof of what is not there and its
//! type bitmap (section 4), and a record's canonical form (section 6.2 as
//! RFC 6840 section 5.1 corrects it).
//!
//! The oracles are RFC 4034's own examples -- section 2.3's key, whose tag
//! section 3.3's signature names, section 4.3's NSEC with its RDATA octet
//! by octet -- the root zone's KSK-2017 and its published tag, and the
//! layouts the sections give, written here byte by byte; each refusal is
//! one equivalence class of malformed input at its boundary. The round
//! trips are properties.

mod common;

use std::net::Ipv4Addr;

use atomos_dns::dnssec::{
    self, Key, NextSecure, PROTOCOL, RecordSignature, SECURE_ENTRY_POINT, ZONE_KEY,
};
use atomos_dns::message::{
    CLASS_IN, Data, Record, TYPE_A, TYPE_DNSKEY, TYPE_MX, TYPE_NSEC, TYPE_RRSIG,
};
use atomos_dns::name::Name;
use atomos_dns::{Error, Fault};
use proptest::collection::vec;
use proptest::prelude::*;

use common::{a_name, name, owned};

/// A record as RFC 1035 section 4.1.3 lays it out, its names uncompressed:
/// `owner` as it is on the wire, its type, class and TTL, and `data` after
/// its length.
fn laid(owner: &[u8], kind: u16, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = owner.to_vec();
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&class.to_be_bytes());
    bytes.extend_from_slice(&ttl.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

/// The RDATA of RFC 4034 section 3.3's RRSIG over the A set of
/// `host.example.com.`, as section 3.1 lays it out: type A, algorithm 5,
/// 3 labels, an original TTL of 86400, the expiration 20030322173103 and
/// the inception 20030220173103 (in seconds since 1970, by date(1):
/// 1,048,354,263 and 1,045,762,263), key tag 2642, the signer
/// `example.com.` uncompressed, and the signature.
fn rfc_4034_signature_rdata() -> Vec<u8> {
    let mut rdata = vec![0, 1, 5, 3];
    for field in [86_400_u32, 1_048_354_263, 1_045_762_263] {
        rdata.extend_from_slice(&field.to_be_bytes());
    }
    rdata.extend_from_slice(&2642_u16.to_be_bytes());
    rdata.extend_from_slice(b"\x07example\x03com\x00");
    rdata.extend_from_slice(&common::rfc_4034_signature());
    rdata
}

/// RFC 4034 section 2.3's DNSKEY reads as its fields, writes back as its
/// RDATA, and has the tag 2642 that section 3.3's RRSIG names it by.
/// Technique: the RFC's own example. Oracle: section 2.3 (flags 256, a
/// zone key; protocol 3; algorithm 5) and section 3.3 ("a DNSKEY RR whose
/// algorithm is 5 and whose key tag is 2642"), the tag by appendix B.
#[test]
fn rfc_4034_s_example_key_has_the_tag_its_example_signature_names() {
    let public = common::rfc_4034_public_key();
    assert_eq!(public.len(), 130);
    let rdata = [&[0x01, 0x00, 3, 5][..], &public].concat();
    let key = Key::read(&rdata).expect("a key");
    assert_eq!(
        key,
        Key {
            flags: ZONE_KEY,
            protocol: PROTOCOL,
            algorithm: 5,
            public,
        }
    );
    assert_eq!((ZONE_KEY, PROTOCOL), (256, 3));
    assert_eq!(key.tag(), 2642);
    assert_eq!(key.rdata(), rdata);
    assert_eq!(
        key.data(),
        Data::Other {
            kind: TYPE_DNSKEY,
            data: rdata,
        }
    );
}

/// The root zone's KSK-2017 has the tag 20326 IANA publishes it with.
/// Technique: a published example of appendix B's sum over 264 bytes.
/// Oracle: IANA's root trust anchor (KSK-2017: flags 257, algorithm 8, key
/// tag 20326).
#[test]
fn the_root_zone_s_key_of_2017_has_the_tag_20326() {
    let key = Key {
        flags: ZONE_KEY | SECURE_ENTRY_POINT,
        protocol: PROTOCOL,
        algorithm: 8,
        public: common::root_key_2017(),
    };
    assert_eq!(key.flags, 257);
    assert_eq!(key.rdata().len(), 264);
    assert_eq!(key.tag(), 20326);
    assert_eq!(Key::read(&key.rdata()), Ok(key));
}

/// A key's tag is appendix B's sum of its RDATA as 16-bit words, an odd
/// last byte the high half of a word, the carry added once -- but an
/// RSA/MD5 key's, which is the modulus's least significant 24 bits' most
/// significant 16, or 0 where the key is too short to hold them.
/// Technique: equivalence classes -- an odd and an even RDATA, RSA/MD5 and
/// another algorithm over the same bytes -- each worked by hand, and the
/// boundary of an RSA/MD5 key of two bytes. Oracle: RFC 4034 appendix B's code and appendix B.1's
/// definition ("the most significant 16 bits of the least significant 24
/// bits in the public key modulus"; its parenthesis "the 4th to last and
/// 3rd to last octets" says otherwise, and is not followed: of 24 bits,
/// the top 16 are the 3rd and 2nd to last octets).
#[test]
fn a_key_s_tag_is_appendix_b_s_sum_or_an_rsa_md5_modulus_s_bits() {
    // An exponent of one byte, 3, and a modulus ending 0x12 0x34 0x56
    // (RFC 3110 section 2's layout).
    let public = vec![0x01, 0x03, 0xC0, 0xFF, 0xEE, 0x12, 0x34, 0x56];
    let md5 = Key {
        flags: ZONE_KEY,
        protocol: PROTOCOL,
        algorithm: 1,
        public: public.clone(),
    };
    assert_eq!(md5.tag(), 0x1234);
    // A key of two bytes has no 24 bits to read the tag off.
    let short = Key {
        public: vec![0x12, 0x34],
        ..md5.clone()
    };
    assert_eq!(short.tag(), 0);
    // 0x0100 + 0x0305 + 0x0103 + 0xC0FF + 0xEE12 + 0x3456 = 0x1E86F;
    // 0xE86F + 0x1 = 0xE870.
    let sha1 = Key {
        algorithm: 5,
        public,
        ..md5
    };
    assert_eq!(sha1.tag(), 0xE870);
    // 0x0000 + 0x0308 + 0xAB00: the odd last byte the high half.
    let odd = Key {
        flags: 0,
        protocol: PROTOCOL,
        algorithm: 8,
        public: vec![0xAB],
    };
    assert_eq!(odd.tag(), 0xAE08);
}

/// A key's RDATA shorter than its four fixed bytes is refused at its end;
/// of four, it is a key of no public bytes. Technique: boundary values --
/// three bytes and four. Oracle: RFC 4034 section 2.1's layout (flags,
/// protocol, algorithm, then the public key).
#[test]
fn a_key_shorter_than_its_fixed_fields_is_refused() {
    assert_eq!(
        Key::read(&[1, 0, 3]),
        Err(Error::new(3, Fault::DataNotFilled))
    );
    assert_eq!(
        Key::read(&[1, 0, 3, 13]),
        Ok(Key {
            flags: ZONE_KEY,
            protocol: PROTOCOL,
            algorithm: 13,
            public: Vec::new(),
        })
    );
}

/// RFC 4034 section 3.3's RRSIG reads as its fields and writes back as its
/// RDATA; a signer in upper case is written as it was made. Technique: the
/// RFC's own example, and the signer's case as an equivalence class.
/// Oracle: sections 3.1 (the layout) and 3.3 (the example's fields).
#[test]
fn rfc_4034_s_example_signature_reads_as_its_fields_and_writes_back() {
    let rdata = rfc_4034_signature_rdata();
    let read = RecordSignature::read(&rdata).expect("a signature");
    assert_eq!(
        read,
        RecordSignature {
            covered: TYPE_A,
            algorithm: 5,
            labels: 3,
            original_ttl: 86_400,
            expiration: 1_048_354_263,
            inception: 1_045_762_263,
            key_tag: 2642,
            signer: name("example.com"),
            signature: common::rfc_4034_signature(),
        }
    );
    assert_eq!(read.signature.len(), 128);
    assert_eq!(read.rdata(), rdata);
    assert_eq!(
        read.data(),
        Data::Other {
            kind: TYPE_RRSIG,
            data: rdata.clone(),
        }
    );
    let upper = [&rdata[..18], b"\x07Example\x03COM\x00", &rdata[31..]].concat();
    let read = RecordSignature::read(&upper).expect("a signature");
    assert_eq!(read.signer.wire(), b"\x07Example\x03COM\x00");
    assert_eq!(read.rdata(), upper, "the signer's case as it was made");
}

/// An RRSIG's RDATA that ends before its signer does is refused, and so is
/// a signer compressed -- by a pointer alone, or after a label -- at its
/// pointer. Technique: boundary values -- 17 bytes, 18, a
/// label cut short -- and equivalence classes of compression. Oracle: RFC
/// 4034 section 3.1's 18 octets before the signer, and section 3.1.7 ("A
/// sender MUST NOT use DNS name compression on the Signer's Name field").
#[test]
fn a_signature_cut_short_or_of_a_compressed_signer_is_refused() {
    let rdata = rfc_4034_signature_rdata();
    for (data, refused) in [
        (&rdata[..17], Error::new(17, Fault::DataNotFilled)),
        (&rdata[..18], Error::new(18, Fault::NamePastEnd)),
        (&rdata[..22], Error::new(18, Fault::LabelPastEnd)),
    ] {
        assert_eq!(RecordSignature::read(data), Err(refused), "{}", data.len());
    }
    // Its first byte, the covered type's high octet, is zero: the root, to
    // which each pointer here leads.
    for (signer, at) in [(&b"\xC0\x00"[..], 18), (b"\x03www\xC0\x00", 22)] {
        let compressed = [&rdata[..18], signer, &[0xAB; 4]].concat();
        assert_eq!(
            RecordSignature::read(&compressed),
            Err(Error::new(at, Fault::NameCompressed)),
            "{signer:?}"
        );
    }
}

/// An NSEC whose next name is compressed is refused at its pointer, even
/// where the pointer leads nowhere a name could be; a next name of a label
/// type reading refuses is refused as reading refuses it. Technique:
/// equivalence classes -- a pointer first, a pointer after a label, a
/// reserved label type. Oracle: RFC 4034 section 4.1.1 (the next name
/// never compressed) and RFC 1035 section 4.1.4 ("The 10 and 01
/// combinations are reserved").
#[test]
fn a_proof_whose_next_name_is_compressed_is_refused_at_its_pointer() {
    let bitmap = [0, 1, 0x40];
    for (next, refused) in [
        (&b"\xC0\x00"[..], Error::new(0, Fault::NameCompressed)),
        (b"\x01a\xC0\x00", Error::new(2, Fault::NameCompressed)),
        (b"\x01a\x40", Error::new(2, Fault::ReservedLabelType)),
    ] {
        assert_eq!(
            NextSecure::read(&[next, &bitmap[..]].concat()),
            Err(refused),
            "{next:?}"
        );
    }
}

/// RFC 4034 section 4.3's NSEC reads as its next name and the five types
/// of its two windows, and writes back as the section's RDATA, octet by
/// octet -- from its types in any order, one twice. Technique: the RFC's
/// own example. Oracle: section 4.3 (the RDATA in full) and section 4.1.2
/// (the bitmap's windows).
#[test]
fn rfc_4034_s_example_proof_reads_and_writes_as_its_octets() {
    let rdata = common::rfc_4034_next_secure();
    let read = NextSecure::read(&rdata).expect("a proof");
    assert_eq!(read.next, name("host.example.com"));
    assert_eq!(read.kinds, [TYPE_A, TYPE_MX, TYPE_RRSIG, TYPE_NSEC, 1234]);
    assert_eq!(read.rdata(), rdata);
    let written = NextSecure {
        next: name("host.example.com"),
        kinds: vec![1234, TYPE_NSEC, TYPE_A, TYPE_MX, TYPE_RRSIG, TYPE_A],
    };
    assert_eq!(written.rdata(), rdata);
    // One window alone: A, MX, RRSIG and NSEC, the section's first.
    let first = NextSecure {
        next: name("host.example.com"),
        kinds: vec![TYPE_A, TYPE_MX, TYPE_RRSIG, TYPE_NSEC],
    };
    assert_eq!(
        first.rdata(),
        [&rdata[..18], &[0, 6, 0x40, 0x01, 0, 0, 0, 0x03]].concat()
    );
    assert_eq!(
        written.data(),
        Data::Other {
            kind: TYPE_NSEC,
            data: rdata,
        }
    );
}

/// A type bitmap that breaks a rule of section 4.1.2 is refused at the
/// first byte of the window that breaks it; a window of 32 octets, its
/// last bit set, is taken. Technique: one equivalence class a rule --
/// windows out of order, a window twice, an empty map, a map of 33 octets,
/// a trailing zero octet, a window cut short in its map or its two fixed
/// octets -- and the boundary of 32 octets. Oracle: RFC 4034 section
/// 4.1.2 ("Blocks are present ... in increasing numerical order", "a
/// single octet bitmap length (from 1 to 32)", "Blocks with no types
/// present MUST NOT be included", "Trailing zero octets in the bitmap MUST
/// be omitted").
#[test]
fn a_type_bitmap_that_breaks_a_rule_is_refused_at_its_window() {
    let next = b"\x01a\x00";
    let mut longest = vec![0; 32];
    longest[31] = 0x01;
    let mut longer = vec![0; 33];
    longer[32] = 0x01;
    for (bitmap, at) in [
        (vec![1, 1, 0x40, 0, 1, 0x40], 6),
        (vec![0, 1, 0x40, 0, 1, 0x20], 6),
        (vec![0, 0], 3),
        ([&[0, 33][..], &longer].concat(), 3),
        (vec![0, 2, 0x40, 0], 3),
        (vec![0, 4, 0x40], 3),
        (vec![0], 3),
        (vec![0, 1, 0x40, 1], 6),
    ] {
        assert_eq!(
            NextSecure::read(&[&next[..], &bitmap].concat()),
            Err(Error::new(at, Fault::TypeBitmap)),
            "{bitmap:?}"
        );
    }
    for (window, kind) in [(0, 255), (255, u16::MAX)] {
        let rdata = [&next[..], &[window, 32], &longest].concat();
        let read = NextSecure::read(&rdata).expect("a proof");
        assert_eq!(read.kinds, [kind]);
        assert_eq!(read.rdata(), rdata);
    }
}

/// That `data`, owned by `Host.Example.COM`, is in canonical form under a
/// TTL of 3600: its owner in lower case, and `expected` its RDATA.
fn canonical_is(data: Data, expected: &[u8]) {
    let kind = data.kind();
    let record = owned("Host.Example.COM", data);
    let owner = b"\x04host\x07example\x03com\x00";
    assert_eq!(
        dnssec::canonical(&record, 3600),
        Ok(laid(owner, kind, CLASS_IN, 3600, expected)),
        "{kind}"
    );
}

/// `text` as a name on the wire.
fn wire(text: &str) -> Vec<u8> {
    name(text).wire().to_vec()
}

/// A record in canonical form has its owner and the names of NS, CNAME,
/// PTR, SOA, SRV, MX and RFC 1035's other name types in lower case, every
/// other byte kept, under the TTL handed. Technique: one equivalence class
/// a type of section 6.2's list this crate reads the names of. Oracle: RFC
/// 4034 section 6.2 items 1 to 3 and 5.
#[test]
fn the_canonical_form_lowers_the_owner_and_the_names_section_6_2_lists() {
    canonical_is(
        Data::NameServer(name("NS1.Example.COM")),
        &wire("ns1.example.com"),
    );
    canonical_is(
        Data::CanonicalName(name("WWW.Example.COM")),
        &wire("www.example.com"),
    );
    canonical_is(
        Data::Pointer(name("Printer.Example.COM")),
        &wire("printer.example.com"),
    );
    let numbers: Vec<u8> = [2026_u32, 3600, 600, 86_400, 60]
        .iter()
        .flat_map(|number| number.to_be_bytes())
        .collect();
    canonical_is(
        Data::StartOfAuthority {
            primary: name("NS1.Example.COM"),
            mailbox: name("HostMaster.Example.COM"),
            serial: 2026,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 60,
        },
        &[
            wire("ns1.example.com"),
            wire("hostmaster.example.com"),
            numbers,
        ]
        .concat(),
    );
    canonical_is(
        Data::Service {
            priority: 1,
            weight: 2,
            port: 631,
            target: name("Printer.Example.COM"),
        },
        &[vec![0, 1, 0, 2, 0x02, 0x77], wire("printer.example.com")].concat(),
    );
    canonical_is(
        Data::Other {
            kind: TYPE_MX,
            data: [vec![0, 10], wire("MX.Example.COM")].concat(),
        },
        &[vec![0, 10], wire("mx.example.com")].concat(),
    );
    // MB, one name; MINFO, two (RFC 1035 sections 3.3.3 and 3.3.7).
    canonical_is(
        Data::Other {
            kind: 7,
            data: wire("MB.Example.COM"),
        },
        &wire("mb.example.com"),
    );
    canonical_is(
        Data::Other {
            kind: 14,
            data: [wire("R.Example.COM"), wire("E.Example.COM")].concat(),
        },
        &[wire("r.example.com"), wire("e.example.com")].concat(),
    );
}

/// A record in canonical form has an RRSIG's signer in lower case and its
/// signature kept byte for byte, an NSEC's next name kept as it is, and
/// the data of a type outside section 6.2's list -- A, TXT, and HINFO,
/// which the list names in error -- kept as it is. Technique: equivalence
/// classes -- RRSIG and NSEC, which RFC 6840 tells apart, and types of no
/// names. Oracle: RFC 4034 section 6.2 item 3 as RFC 6840 section 5.1
/// corrects it ("DNS names in the RDATA section of NSEC resource records
/// are not converted to lowercase. DNS names in the RDATA section of RRSIG
/// resource records are converted to lowercase"; HINFO records "are not
/// subject to case conversion").
#[test]
fn the_canonical_form_lowers_a_signer_and_keeps_a_next_name_and_other_bytes() {
    let signed = rfc_4034_signature_rdata();
    canonical_is(
        Data::Other {
            kind: TYPE_RRSIG,
            data: [&signed[..18], b"\x07Example\x03COM\x00", b"SIGNATURE"].concat(),
        },
        &[&signed[..18], b"\x07example\x03com\x00", b"SIGNATURE"].concat(),
    );
    let next = [wire("Next.Example.COM"), vec![0, 1, 0x40]].concat();
    canonical_is(
        Data::Other {
            kind: TYPE_NSEC,
            data: next.clone(),
        },
        &next,
    );
    canonical_is(
        Data::Other {
            kind: 13,
            data: b"\x03CPU\x02OS".to_vec(),
        },
        b"\x03CPU\x02OS",
    );
    // An MX shorter than its preference holds no name to lower.
    canonical_is(
        Data::Other {
            kind: TYPE_MX,
            data: b"M".to_vec(),
        },
        b"M",
    );
    canonical_is(Data::Text(vec![b"Upper Case".to_vec()]), b"\x0AUpper Case");
    canonical_is(Data::Address4(Ipv4Addr::new(192, 0, 2, 1)), &[192, 0, 2, 1]);
}

/// A record of a type of section 6.2's list whose names the crate does
/// not read -- RP, AFSDB, RT, SIG, PX, NXT, NAPTR, KX, A6, DNAME -- has no
/// canonical form and is refused, and so is an RRSIG whose data is none.
/// Technique: one case a type of the class, and an RRSIG cut short.
/// Oracle: RFC 4034 section 6.2 item 3's list, whose names in lower case
/// no bytes kept as they are could give.
#[test]
fn a_record_whose_names_the_crate_does_not_read_has_no_canonical_form() {
    for kind in [17_u16, 18, 21, 24, 26, 30, 35, 36, 38, 39] {
        let record = owned(
            "example",
            Data::Other {
                kind,
                data: name("Target.Example").wire().to_vec(),
            },
        );
        assert_eq!(
            dnssec::canonical(&record, 60),
            Err(Error::new(0, Fault::CanonicalFormUnread)),
            "{kind}"
        );
    }
    let cut = owned(
        "example",
        Data::Other {
            kind: TYPE_RRSIG,
            data: vec![0, 1, 5],
        },
    );
    assert_eq!(
        dnssec::canonical(&cut, 60),
        Err(Error::new(3, Fault::DataNotFilled))
    );
}

/// A record whose data is longer than its length can say has no canonical
/// form, and no signature is computed over a set that holds one.
/// Technique: boundary values -- 65,535 bytes of data taken, 65,536
/// refused. Oracle: RFC 1035 section 4.1.3 (RDLENGTH, 16 bits), which the
/// canonical form keeps (RFC 4034 section 6.2: "the wire format of the
/// RR").
#[test]
fn a_record_longer_than_its_length_can_say_has_no_canonical_form() {
    let of = |length: usize| {
        owned(
            "a.example",
            Data::Other {
                kind: 65_280,
                data: vec![0; length],
            },
        )
    };
    assert!(dnssec::canonical(&of(65_535), 60).is_ok());
    assert!(over_a_private_type(2).signed(&[of(65_535)]).is_ok());
    assert_eq!(
        dnssec::canonical(&of(65_536), 60).map_err(|error| error.fault),
        Err(Fault::DataTooLong)
    );
    assert_eq!(
        over_a_private_type(2)
            .signed(&[of(65_536)])
            .map_err(|error| error.fault),
        Err(Fault::DataTooLong)
    );
}

/// A signature over a set of the private type 65280 whose owner has
/// `labels` labels, made by the key of `Example` -- the signer's case as
/// it was made.
fn over_a_private_type(labels: u8) -> RecordSignature {
    RecordSignature {
        covered: 65_280,
        algorithm: 13,
        labels,
        original_ttl: 3600,
        expiration: 2,
        inception: 1,
        key_tag: 0x1234,
        signer: name("Example"),
        signature: vec![9; 4],
    }
}

/// The fields a signature from [`over_a_private_type`] of `labels` is
/// computed over: its fields but the signature, its signer in lower case.
fn fields_of_a_private_type(labels: u8) -> Vec<u8> {
    let mut fields = vec![0xFF, 0x00, 13, labels, 0, 0, 0x0E, 0x10];
    fields.extend_from_slice(&[0, 0, 0, 2, 0, 0, 0, 1, 0x12, 0x34]);
    fields.extend_from_slice(b"\x07example\x00");
    fields
}

/// What a signature is computed over: its fields with the signer in lower
/// case, then the set's records in canonical form under the original TTL,
/// ordered by their RDATA as octets -- a shorter before a longer it
/// begins, which no order of the whole records gives -- and a record twice
/// once. Technique: a set whose RDATA order and whole-record order differ
/// (RDATA [1, 2, 3] before [2], though its length is larger), a prefix
/// ([1, 2] before [1, 2, 3]), a duplicate, and the empty set. Oracle: RFC
/// 4034 section 3.1.8.1 (the signature's RDATA without the signature, the
/// signer canonical; each RR in canonical form and order, the TTL the
/// original) and section 6.3 ("the absence of
/// an octet sorts before a zero octet"; "remove all but one of the
/// duplicate RR(s)").
#[test]
fn a_signature_is_computed_over_its_set_in_canonical_form_and_order() {
    let signature = over_a_private_type(2);
    let of = |data: &[u8]| {
        owned(
            "A.Example",
            Data::Other {
                kind: 65_280,
                data: data.to_vec(),
            },
        )
    };
    let set = [of(&[2]), of(&[1, 2, 3]), of(&[1, 2]), of(&[2])];
    let owner = b"\x01a\x07example\x00";
    let expected = [
        fields_of_a_private_type(2),
        laid(owner, 65_280, CLASS_IN, 3600, &[1, 2]),
        laid(owner, 65_280, CLASS_IN, 3600, &[1, 2, 3]),
        laid(owner, 65_280, CLASS_IN, 3600, &[2]),
    ]
    .concat();
    assert_eq!(signature.signed(&set), Ok(expected));
    assert_eq!(
        signature.signed(&[]),
        Ok(fields_of_a_private_type(2)),
        "an empty set: the fields alone"
    );
    assert_eq!(
        signature.rdata()[18..27],
        *b"\x07Example\x00",
        "its own RDATA keeps the signer as it was made"
    );
}

/// A record whose owner has more labels than the signature says is signed
/// as the wildcard it was made from: `*.` and the owner's rightmost labels
/// as many as the signature says. Technique: equivalence classes -- one
/// label more, two labels more, as many, one label of one. Oracle: RFC
/// 4035 section 5.3.2 (`if rrsig_labels < fqdn_labels`, the name is `*.`
/// and "the rightmost `rrsig_label` labels of the fqdn"), RFC 4034
/// section 3.1.8.1 (the wildcard label included in the owner) and section
/// 6.2 item 4.
#[test]
fn a_wildcard_s_records_are_signed_under_the_wildcard() {
    let signature = over_a_private_type(2);
    let of = |owner: &str| {
        owned(
            owner,
            Data::Other {
                kind: 65_280,
                data: vec![5],
            },
        )
    };
    for owner in ["Host.Sub.Example", "a.b.Sub.Example"] {
        assert_eq!(
            signature.signed(&[of(owner)]),
            Ok([
                fields_of_a_private_type(2),
                laid(b"\x01*\x03sub\x07example\x00", 65_280, CLASS_IN, 3600, &[5]),
            ]
            .concat()),
            "{owner}"
        );
    }
    assert_eq!(
        signature.signed(&[of("Sub.Example")]),
        Ok([
            fields_of_a_private_type(2),
            laid(b"\x03sub\x07example\x00", 65_280, CLASS_IN, 3600, &[5]),
        ]
        .concat()),
        "as many labels as it says: the owner itself"
    );
    assert_eq!(
        over_a_private_type(1).signed(&[of("Host.Example")]),
        Ok([
            fields_of_a_private_type(1),
            laid(b"\x01*\x07example\x00", 65_280, CLASS_IN, 3600, &[5]),
        ]
        .concat())
    );
}

/// A record of another type than the signature covers, one owned by a
/// name of fewer labels than it says, a set of two owners or two classes,
/// and one of a type with no canonical form here are refused; a set whose
/// owners differ in case alone is one set. Technique: one equivalence
/// class a rule. Oracle: RFC 4034 section 3.1.8.1 (each record of the set
/// "MUST have the RR type listed in the RRSIG RR's Type Covered field"),
/// section 3 (a signature covers one owner's set of one class and type,
/// RFC 2181 section 5), section 3.1.3
/// ("The value of the Labels field MUST be less than or equal to the
/// number of labels in the RRSIG owner name") and section 6.2 item 3.
#[test]
fn a_record_not_of_the_signed_set_is_refused() {
    let signature = over_a_private_type(2);
    let address = owned("a.example", Data::Address4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(
        signature.signed(&[address]),
        Err(Error::new(0, Fault::NotTheSet))
    );
    let shallow = owned(
        "example",
        Data::Other {
            kind: 65_280,
            data: vec![5],
        },
    );
    assert_eq!(
        signature.signed(&[shallow]),
        Err(Error::new(0, Fault::NotTheSet))
    );
    let private = |owner: &str, class: u16| Record {
        class,
        ..owned(
            owner,
            Data::Other {
                kind: 65_280,
                data: vec![5],
            },
        )
    };
    for other in [private("b.example", CLASS_IN), private("a.example", 3)] {
        assert_eq!(
            signature.signed(&[private("a.example", CLASS_IN), other.clone()]),
            Err(Error::new(0, Fault::NotTheSet)),
            "{other:?}"
        );
    }
    signature
        .signed(&[
            private("a.example", CLASS_IN),
            private("A.Example", CLASS_IN),
        ])
        .expect("one set");
    let redirection = RecordSignature {
        covered: 39,
        ..over_a_private_type(2)
    };
    let dname = owned(
        "a.example",
        Data::Other {
            kind: 39,
            data: name("b.example").wire().to_vec(),
        },
    );
    assert_eq!(
        redirection.signed(&[dname]),
        Err(Error::new(0, Fault::CanonicalFormUnread))
    );
}

/// Any key: any flags, protocol and algorithm, and up to 64 public bytes.
fn any_key() -> impl Strategy<Value = Key> {
    (any::<(u16, u8, u8)>(), vec(any::<u8>(), 0..=64)).prop_map(
        |((flags, protocol, algorithm), public)| Key {
            flags,
            protocol,
            algorithm,
            public,
        },
    )
}

/// Any signature: any fields, any signer, up to 64 bytes of signature.
fn any_record_signature() -> impl Strategy<Value = RecordSignature> {
    (
        any::<(u16, u8, u8)>(),
        any::<[u32; 3]>(),
        any::<u16>(),
        a_name(),
        vec(any::<u8>(), 0..=64),
    )
        .prop_map(
            |((covered, algorithm, labels), times, key_tag, signer, signature)| RecordSignature {
                covered,
                algorithm,
                labels,
                original_ttl: times[0],
                expiration: times[1],
                inception: times[2],
                key_tag,
                signer,
                signature,
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Every proof written reads back with its next name byte for byte and
    /// its types in ascending order, each once. Technique: property-based
    /// over any next name and any types, repeated and unordered. Oracle:
    /// RFC 4034 section 4.1.2 (windows in increasing order; a type a bit)
    /// and the round trip.
    #[test]
    fn every_proof_written_reads_back_with_its_types_sorted_once(
        next in a_name(),
        kinds in vec(any::<u16>(), 0..=20),
    ) {
        let written = NextSecure { next: next.clone(), kinds: kinds.clone() };
        let read = NextSecure::read(&written.rdata()).expect("a proof");
        let mut expected = kinds;
        expected.sort_unstable();
        expected.dedup();
        prop_assert_eq!(read.next.wire(), next.wire());
        prop_assert_eq!(&read.kinds, &expected);
        prop_assert_eq!(read.rdata(), written.rdata());
    }

    /// Every key written reads back as itself. Technique: property-based
    /// over any fields. Oracle: the round trip of RFC 4034 section 2.1's
    /// layout.
    #[test]
    fn every_key_written_reads_back_as_itself(key in any_key()) {
        prop_assert_eq!(Key::read(&key.rdata()), Ok(key));
    }

    /// Every signature written reads back as itself, its signer's case
    /// and all, and writes the same bytes again. Technique: property-based
    /// over any fields and signer. Oracle: the round trip of RFC 4034
    /// section 3.1's layout.
    #[test]
    fn every_signature_written_reads_back_as_itself(signature in any_record_signature()) {
        let rdata = signature.rdata();
        let read = RecordSignature::read(&rdata).expect("a signature");
        prop_assert_eq!(read.signer.wire(), signature.signer.wire());
        prop_assert_eq!(read.rdata(), rdata);
        prop_assert_eq!(read, signature);
    }
}

/// The root has no labels to make a wildcard of: a signature of no labels
/// over the root's set signs the root. Technique: boundary value -- zero
/// labels. Oracle: RFC 4034 section 3.1.3 ("Root (".") has a Labels field
/// value of 0").
#[test]
fn a_signature_of_no_labels_over_the_root_s_set_signs_the_root() {
    let signature = over_a_private_type(0);
    let record = Record {
        name: Name::root(),
        class: CLASS_IN,
        ttl: 60,
        data: Data::Other {
            kind: 65_280,
            data: vec![5],
        },
    };
    assert_eq!(
        signature.signed(&[record]),
        Ok([
            fields_of_a_private_type(0),
            laid(b"\x00", 65_280, CLASS_IN, 3600, &[5]),
        ]
        .concat())
    );
}
