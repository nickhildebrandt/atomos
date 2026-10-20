// SPDX-License-Identifier: Apache-2.0

//! The world a test stands a machine in, as the prober serves it: the names
//! the claims ask about, one zone at the root, signed for the run (Q-144,
//! Q-151, Q-191).
//!
//! Signed here, on the machine that runs the test, because signing is
//! cryptography and the prober's daemon links nothing: it serves the records
//! it is handed and holds no key. The key is the test world's, Ed25519
//! (algorithm 15, RFC 8080), from a seed written below -- as the Secure Boot
//! tests' snakeoil key is a key everybody has. A test image is made once and
//! kept, so the key it trusts has to be the same at every run, and nothing
//! else trusts it: only a test image carries its anchor, never one that ships
//! (Q-169).
//!
//! Everything a validator asks of a zone is here: the names' addresses, the
//! zone's own SOA, NS and DNSKEY, and an NSEC chain over every name, so that a
//! name or a type that is not there is proven not to be (RFC 4034, RFC 4035).

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What the world says of the names the claims ask about: the one the
/// machine's resolver is asked to prove it reaches the world with
/// (`dns:reaches/`), whose address has stood since 1993; and one that answers
/// with an address of a private network, as a rebinding attack does, which a
/// resolver that asks only the internet must not pass on
/// (`dns:refuses_rebinding`) -- under `.example`, which no real name is.
pub const NAMES: &[(&str, Ipv4Addr)] = &[
    ("a.root-servers.net", Ipv4Addr::new(198, 41, 0, 4)),
    ("rebinding.example", Ipv4Addr::new(192, 168, 1, 5)),
    (BOGUS, Ipv4Addr::new(192, 0, 2, 66)),
];

/// A name the world serves with its signature broken: what a validating
/// resolver refuses, and one that does not passes on (`dns:validates`).
pub const BOGUS: &str = "bogus.example";

/// The seed of the test world's key: 32 bytes, as Ed25519's are.
const SEED: &[u8; 32] = b"atomos test world: trust nowhere";

/// How long an answer may be kept: an hour, as the world's would be.
const TTL: u32 = 3600;

/// Ed25519 (RFC 8080).
const ALGORITHM: u8 = 15;

/// The record types the zone holds, by their numbers (RFC 1035, RFC 4034).
const A: u16 = 1;
const NS: u16 = 2;
const SOA: u16 = 6;
const RRSIG: u16 = 46;
const NSEC: u16 = 47;
const DNSKEY: u16 = 48;

/// How long before the run a signature is valid from, for a clock a little
/// behind, and how long after it: longer than any test runs.
const BEFORE: Duration = Duration::from_hours(1);
const AFTER: Duration = Duration::from_hours(30 * 24);

/// The world's zone, signed, three ways.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World {
    /// What the prober is handed and serves: a record a line, `<owner>
    /// <type> <ttl> <rdata in hex>`, the owner with its final dot and the
    /// signatures among them.
    pub zone: String,
    /// What a validating dnsmasq is told to trust: `trust-anchor=` and the
    /// key's DS (RFC 4034, 5), SHA-256.
    pub anchor: String,
    /// The zone as an RFC 1035 master file, for the programs that check it.
    pub master: String,
}

/// What signing could not do.
#[derive(Debug, thiserror::Error)]
#[error("signing the test's world: {what} failed: {why}")]
pub struct Error {
    /// What was being done.
    what: &'static str,
    /// What OpenSSL said.
    why: String,
}

/// One record: whose, of which type, and what it says -- on the wire, and as
/// a zone file writes it.
struct Record {
    owner: String,
    kind: u16,
    data: Vec<u8>,
    text: String,
}

/// The world, signed with the test world's key, valid from a little before
/// `now` to well after it.
///
/// # Errors
///
/// [`Error`] where OpenSSL could not read the key or sign with it.
pub fn signed(now: SystemTime) -> Result<World, Error> {
    signed_by(SEED, now)
}

/// What a validating dnsmasq in a test image is told to trust: the test
/// world's key, as `trust-anchor=` writes it -- its tag, its algorithm and
/// its SHA-256. Written out, as the key is: what its seed makes, which a test
/// holds it to.
pub const ANCHOR: &str =
    "trust-anchor=.,24709,15,2,1440729e762bed55c164d0b2409230dd90c1efc1ab269fa085a423fe35979a45\n";

/// The world, signed with the key `seed` makes: another world than the
/// test's, for showing that a validator trusts one key and not another.
///
/// # Errors
///
/// [`Error`] where OpenSSL could not make the key or sign with it.
pub fn signed_by(seed: &[u8; 32], now: SystemTime) -> Result<World, Error> {
    let key = key_of(seed)?;
    let public = key
        .raw_public_key()
        .map_err(failed("reading the zone's key"))?;
    // The key that signs everything, and that the image under test trusts:
    // a zone key and a secure entry point (flags 257), the protocol 3 always
    // is (RFC 4034, 2.1).
    let dnskey = [&[1u8, 1, 3, ALGORITHM][..], &public].concat();
    let tag = key_tag(&dnskey);

    let mut records = named(&dnskey, &public);
    chained(&mut records);
    signatures(&mut records, &key, tag, now)?;

    let mut zone = String::new();
    let mut master = String::new();
    for record in &records {
        // The signature over the bogus name's address, broken in what the
        // prober serves and honest in what the zone's checkers read: its last
        // byte turned. Not the one over its NSEC, which proves other names
        // are not there.
        let mut data = record.data.clone();
        if record.kind == RRSIG
            && record.owner == format!("{BOGUS}.")
            && data.starts_with(&A.to_be_bytes())
            && let Some(last) = data.last_mut()
        {
            *last ^= 0xff;
        }
        let _ = writeln!(
            zone,
            "{} {} {TTL} {}",
            record.owner,
            record.kind,
            hex(&data)
        );
        let _ = writeln!(
            master,
            "{}\t{TTL}\tIN\t{}\t{}",
            record.owner,
            name_of(record.kind),
            record.text
        );
    }
    Ok(World {
        zone,
        anchor: anchored(&dnskey),
        master,
    })
}

/// The Ed25519 key `seed` is.
fn key_of(seed: &[u8; 32]) -> Result<openssl::pkey::PKey<openssl::pkey::Private>, Error> {
    openssl::pkey::PKey::private_key_from_raw_bytes(seed, openssl::pkey::Id::ED25519)
        .map_err(failed("making the world's key"))
}

/// A trust anchor for the root, as dnsmasq's `trust-anchor=` writes one: the
/// key's tag, its algorithm and the SHA-256 of the key (RFC 4034, 5).
fn anchored(dnskey: &[u8]) -> String {
    let digest = openssl::sha::sha256(&[&wire(".")[..], dnskey].concat());
    format!(
        "trust-anchor=.,{},{ALGORITHM},2,{}\n",
        key_tag(dnskey),
        hex(&digest)
    )
}

/// What OpenSSL could not do, while doing `what`.
fn failed(what: &'static str) -> impl Fn(openssl::error::ErrorStack) -> Error {
    move |error| Error {
        what,
        why: error.to_string(),
    }
}

/// The zone's own records -- its SOA, its name server and its key -- and the
/// names' addresses.
fn named(dnskey: &[u8], public: &[u8]) -> Vec<Record> {
    let mut records = vec![
        Record {
            owner: ".".to_owned(),
            kind: SOA,
            data: [
                wire("a.root-servers.net"),
                wire("nobody.invalid"),
                [1u32, 1800, 900, 604_800, TTL]
                    .iter()
                    .flat_map(|field| field.to_be_bytes())
                    .collect(),
            ]
            .concat(),
            text: format!("a.root-servers.net. nobody.invalid. 1 1800 900 604800 {TTL}"),
        },
        Record {
            owner: ".".to_owned(),
            kind: NS,
            data: wire("a.root-servers.net"),
            text: "a.root-servers.net.".to_owned(),
        },
        Record {
            owner: ".".to_owned(),
            kind: DNSKEY,
            data: dnskey.to_vec(),
            text: format!(
                "257 3 {ALGORITHM} {}",
                openssl::base64::encode_block(public)
            ),
        },
    ];
    for (name, address) in NAMES {
        records.push(Record {
            owner: format!("{name}."),
            kind: A,
            data: address.octets().to_vec(),
            text: address.to_string(),
        });
    }
    records
}

/// The chain: every owner, in canonical order, says which comes next and
/// which types it has -- the last naming the first again.
fn chained(records: &mut Vec<Record>) {
    let mut owners: Vec<String> = records.iter().map(|record| record.owner.clone()).collect();
    owners.sort_by(|a, b| canonical(a, b));
    owners.dedup();
    for (at, owner) in owners.iter().enumerate() {
        let next = &owners[(at + 1) % owners.len()];
        let mut kinds: Vec<u16> = records
            .iter()
            .filter(|record| &record.owner == owner)
            .map(|record| record.kind)
            .chain([RRSIG, NSEC])
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        records.push(Record {
            owner: owner.clone(),
            kind: NSEC,
            data: [wire(next), bitmap(&kinds)].concat(),
            text: format!(
                "{next} {}",
                kinds
                    .iter()
                    .map(|kind| name_of(*kind))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        });
    }
}

/// A signature over every set of records of one owner and one type (RFC
/// 4034, 3.1.8.1): what the signature says of itself, and the set in
/// canonical form, signed as one.
fn signatures(
    records: &mut Vec<Record>,
    key: &openssl::pkey::PKey<openssl::pkey::Private>,
    tag: u16,
    now: SystemTime,
) -> Result<(), Error> {
    let since = |moment: SystemTime| -> u32 {
        u32::try_from(
            moment
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
        )
        .unwrap_or(u32::MAX)
    };
    let (inception, expiration) = (now - BEFORE, now + AFTER);
    let mut sets: Vec<(String, u16)> = records
        .iter()
        .map(|record| (record.owner.clone(), record.kind))
        .collect();
    sets.sort_by(|(a, x), (b, y)| canonical(a, b).then(x.cmp(y)));
    sets.dedup();
    for (owner, kind) in sets {
        let mut set: Vec<&Record> = records
            .iter()
            .filter(|record| record.owner == owner && record.kind == kind)
            .collect();
        set.sort_by(|a, b| a.data.cmp(&b.data));
        let labels = u8::try_from(owner.split('.').filter(|label| !label.is_empty()).count())
            .unwrap_or(u8::MAX);
        let mut header = Vec::new();
        header.extend_from_slice(&kind.to_be_bytes());
        header.extend_from_slice(&[ALGORITHM, labels]);
        header.extend_from_slice(&TTL.to_be_bytes());
        header.extend_from_slice(&since(expiration).to_be_bytes());
        header.extend_from_slice(&since(inception).to_be_bytes());
        header.extend_from_slice(&tag.to_be_bytes());
        header.extend_from_slice(&wire("."));
        let mut signed = header.clone();
        for record in &set {
            signed.extend_from_slice(&wire(&record.owner));
            signed.extend_from_slice(&record.kind.to_be_bytes());
            signed.extend_from_slice(&1u16.to_be_bytes());
            signed.extend_from_slice(&TTL.to_be_bytes());
            signed.extend_from_slice(&rdlength(&record.data).to_be_bytes());
            signed.extend_from_slice(&record.data);
        }
        let signature = openssl::sign::Signer::new_without_digest(key)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(&signed))
            .map_err(failed("signing a set of records"))?;
        records.push(Record {
            text: format!(
                "{} {ALGORITHM} {labels} {TTL} {} {} {tag} . {}",
                name_of(kind),
                crate::moment::compact(expiration),
                crate::moment::compact(inception),
                openssl::base64::encode_block(&signature)
            ),
            owner,
            kind: RRSIG,
            data: [header, signature].concat(),
        });
    }
    Ok(())
}

/// A name as the wire carries it: its labels, in lower case, each after its
/// length, and the empty label of the root last.
fn wire(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        out.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
        out.extend(label.bytes().map(|byte| byte.to_ascii_lowercase()));
    }
    out.push(0);
    out
}

/// Two names in DNSSEC's canonical order (RFC 4034, 6.1): label by label
/// from the root, each compared in lower case as bytes, the shorter name
/// first where one ends.
fn canonical(a: &str, b: &str) -> Ordering {
    let labels = |name: &str| -> Vec<Vec<u8>> {
        name.split('.')
            .filter(|label| !label.is_empty())
            .rev()
            .map(|label| label.to_ascii_lowercase().into_bytes())
            .collect()
    };
    labels(a).cmp(&labels(b))
}

/// The types an NSEC says its owner has (RFC 4034, 4.1.2): the first window
/// of 256, as long as its last type needs.
fn bitmap(kinds: &[u16]) -> Vec<u8> {
    let last = kinds.iter().copied().max().unwrap_or(0);
    let mut map = vec![0u8; usize::from(last / 8) + 1];
    for kind in kinds {
        map[usize::from(kind / 8)] |= 0x80 >> (kind % 8);
    }
    [vec![0, u8::try_from(map.len()).unwrap_or(u8::MAX)], map].concat()
}

/// A key's tag, as the records that name it carry it (RFC 4034, appendix B).
fn key_tag(dnskey: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for (at, byte) in dnskey.iter().enumerate() {
        sum += if at % 2 == 0 {
            u32::from(*byte) << 8
        } else {
            u32::from(*byte)
        };
    }
    sum += (sum >> 16) & 0xffff;
    u16::try_from(sum & 0xffff).unwrap_or(u16::MAX)
}

/// How long a record's data is, as the wire says it.
fn rdlength(data: &[u8]) -> u16 {
    u16::try_from(data.len()).unwrap_or(u16::MAX)
}

/// A type's name, as a zone file writes it.
fn name_of(kind: u16) -> &'static str {
    match kind {
        A => "A",
        NS => "NS",
        SOA => "SOA",
        RRSIG => "RRSIG",
        NSEC => "NSEC",
        _ => "DNSKEY",
    }
}

/// Bytes as lower-case hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::{
        A, ANCHOR, BOGUS, NSEC, RRSIG, bitmap, canonical, key_tag, signed, signed_by, wire,
    };
    use std::cmp::Ordering;

    #[test]
    fn names_are_ordered_from_the_root_as_dnssec_orders_them() {
        // RFC 4034, 6.1's own example, in order.
        let ordered = [
            ".",
            "example.",
            "a.example.",
            "yljkjljk.a.example.",
            "Z.a.example.",
            "zABC.a.EXAMPLE.",
            "z.example.",
            "*.z.example.",
        ];
        for pair in ordered.windows(2) {
            assert_eq!(canonical(pair[0], pair[1]), Ordering::Less, "{pair:?}");
        }
        assert_eq!(canonical("A.example.", "a.example"), Ordering::Equal);
    }

    #[test]
    fn a_name_is_its_labels_in_lower_case_and_the_root_last() {
        assert_eq!(wire("."), [0]);
        assert_eq!(wire("A.b."), [1, b'a', 1, b'b', 0]);
        assert_eq!(wire("a.b"), wire("a.b."));
    }

    #[test]
    fn a_type_bitmap_holds_every_type_named_and_no_other() {
        // RFC 4034, 4.3's example: A, MX, RRSIG, NSEC and type 1234 -- here
        // the first window only, as this zone has no type past 255.
        assert_eq!(
            bitmap(&[A, 15, RRSIG, NSEC]),
            [0, 6, 0x40, 0x01, 0, 0, 0, 0x03]
        );
    }

    #[test]
    fn a_key_s_tag_is_rfc_4034_s() {
        // The root zone's KSK-2017, as IANA publishes it, tag 20326.
        let public = openssl::base64::decode_block(
            "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
        )
        .expect("base64");
        let dnskey = [&[1u8, 1, 3, 8][..], &public].concat();
        assert_eq!(key_tag(&dnskey), 20326);
    }

    #[test]
    fn the_world_is_every_name_signed_its_chain_closed_and_its_anchor_its_key() {
        let world = signed(std::time::SystemTime::now()).expect("signed");
        // Every name and the zone's own sets, each with its signature.
        for (owner, kind) in [
            (".", "SOA"),
            (".", "NS"),
            (".", "DNSKEY"),
            (".", "NSEC"),
            ("a.root-servers.net.", "A"),
            ("a.root-servers.net.", "NSEC"),
            ("rebinding.example.", "A"),
            ("rebinding.example.", "NSEC"),
            ("bogus.example.", "A"),
            ("bogus.example.", "NSEC"),
        ] {
            assert!(
                world
                    .master
                    .lines()
                    .any(|line| line.starts_with(&format!("{owner}\t3600\tIN\t{kind}\t"))),
                "{owner} {kind} in:\n{}",
                world.master
            );
            assert!(
                world
                    .master
                    .lines()
                    .any(|line| line.starts_with(&format!("{owner}\t3600\tIN\tRRSIG\t{kind} 15 "))),
                "a signature over {owner} {kind}"
            );
        }
        // The chain, in canonical order, back to the root.
        for (owner, next) in [
            (".", "bogus.example."),
            ("bogus.example.", "rebinding.example."),
            ("rebinding.example.", "a.root-servers.net."),
            ("a.root-servers.net.", "."),
        ] {
            assert!(
                world
                    .master
                    .lines()
                    .any(|line| line.starts_with(&format!("{owner}\t3600\tIN\tNSEC\t{next} "))),
                "{owner} -> {next} in:\n{}",
                world.master
            );
        }
        assert!(
            world.anchor.starts_with("trust-anchor=.,"),
            "{}",
            world.anchor
        );
        // The test world's key, the same at every run, and another seed's
        // another key.
        assert_eq!(world.anchor, ANCHOR);
        assert_ne!(
            signed_by(&[7; 32], std::time::SystemTime::now())
                .expect("signed")
                .anchor,
            world.anchor
        );
        assert!(world.anchor.contains(",15,2,"), "{}", world.anchor);
        // What the prober is handed is the same records, a line each.
        assert_eq!(world.zone.lines().count(), world.master.lines().count());
        assert!(
            world.zone.lines().all(|line| line.split(' ').count() == 4),
            "{}",
            world.zone
        );
    }

    #[test]
    fn what_the_prober_is_handed_breaks_the_bogus_name_s_signature_and_nothing_else() {
        // Every record the same, in the same order, but the one signature,
        // which is the honest one with its last byte turned.
        let world = signed(std::time::SystemTime::now()).expect("signed");
        let served: Vec<&str> = world.zone.lines().collect();
        let broken: Vec<&&str> = served
            .iter()
            .filter(|line| line.starts_with(&format!("{BOGUS}. {RRSIG} 3600 0001")))
            .collect();
        assert_eq!(broken.len(), 1, "{}", world.zone);
        let honest = world
            .master
            .lines()
            .find(|line| line.starts_with(&format!("{BOGUS}.\t3600\tIN\tRRSIG\tA ")))
            .and_then(|line| line.rsplit(' ').next())
            .and_then(|signature| openssl::base64::decode_block(signature).ok())
            .expect("the honest signature");
        let data = broken[0].rsplit(' ').next().expect("its data");
        let last = u8::from_str_radix(&data[data.len() - 2..], 16).expect("hex");
        assert_eq!(last, honest.last().expect("a signature") ^ 0xff);
        assert_eq!(served.len(), world.master.lines().count());
        // And the record the signature covers, as it was.
        assert!(
            served
                .iter()
                .any(|line| *line == format!("{BOGUS}. {A} 3600 c0000242")),
            "{}",
            world.zone
        );
        // Its NSEC's signature is the honest one, as it is in the zone file.
        let honest_nsec = super::hex(
            &world
                .master
                .lines()
                .find(|line| line.starts_with(&format!("{BOGUS}.\t3600\tIN\tRRSIG\tNSEC ")))
                .and_then(|line| line.rsplit(' ').next())
                .and_then(|signature| openssl::base64::decode_block(signature).ok())
                .expect("the NSEC's signature"),
        );
        assert!(
            served.iter().any(|line| line
                .starts_with(&format!("{BOGUS}. {RRSIG} 3600 {NSEC:04x}"))
                && line.ends_with(&honest_nsec)),
            "{}",
            world.zone
        );
    }

    #[test]
    #[ignore = "an oracle: needs BIND's dnssec-verify, and the mechanism stage runs it"]
    fn dnssec_verify_finds_the_world_fully_signed_by_its_key() {
        // BIND's own check of a signed zone: every set signed, by a key the
        // zone holds, valid now, and the NSEC chain over every name closed.
        // One key signs it all, a combined signing key, which `-z` tells it
        // to take as the zone's signing key though it is flagged an entry
        // point.
        let world = signed(std::time::SystemTime::now()).expect("signed");
        let file = std::env::temp_dir().join(format!("atomos-world-{}.zone", std::process::id()));
        std::fs::write(&file, &world.master).expect("a writable temporary directory");
        let out = std::process::Command::new("dnssec-verify")
            .args(["-z", "-o", "."])
            .arg(&file)
            .output()
            .expect("dnssec-verify runs; the mechanism stage checks that it is installed");
        let _ = std::fs::remove_file(&file);
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{said}\n{}", world.master);
        assert!(said.contains("Zone fully signed"), "{said}");
        assert!(said.contains("ED25519: KSKs: 1 active"), "{said}");
    }
}
