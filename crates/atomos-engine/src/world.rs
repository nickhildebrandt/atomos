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
//!
//! And the world's clock (Q-150): the time servers a machine keeps time from
//! are named in the zone where they are names, and served by the prober with
//! a certificate for every one of them, which the test world's authority
//! signs for the run. The authority is made from a seed too, Ed25519 again,
//! and so is the same certificate at every run, which a test image alone
//! trusts; chrony's TLS checks an Ed25519 chain as it checks any.

use std::cmp::Ordering;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The names the claims ask about, and what the world answers each with:
/// the claims' own, so that what they ask and what answers are one list.
pub use atomos_config::expectations::world::NAMES;

/// Where the world stands the time servers every machine keeps time from by
/// default: where they stand in the real one.
use atomos_config::expectations::world::CLOCKS;

/// The name served with its signature broken.
pub const BOGUS: &str = atomos_config::expectations::world::FORGED.0;

/// The seed of the test world's key: 32 bytes, as Ed25519's are.
const SEED: &[u8; 32] = b"atomos test world: trust nowhere";

/// The seed of the authority the world's clock is certified by.
const CLOCK_SEED: &[u8; 32] = b"atomos test world: whose clock? ";

/// The seed of the host key the world's SFTP target answers with (V6).
const TARGET_SEED: &[u8; 32] = b"atomos test world: backed up to?";

/// Where a server the world serves by a name it has no address for stands:
/// the upper half of the range RFC 2544 sets aside for testing networks,
/// from its first address on -- which nothing on the internet routes, and
/// which a validating dnsmasq does not refuse as a rebinding, as it refuses
/// the documentation's TEST-NETs (RFC 5737) with `stop-dns-rebind`. The lower
/// half's first network is the one the prober hands a public network by
/// DHCP.
const CLOCKS_FROM: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 1);

/// How long the authority's certificate is valid, by the seconds since 1970
/// it is valid from and to: from the start of 2026 for a hundred years, the
/// same at every run.
const AUTHORITY_FROM: i64 = 1_767_225_600;
const AUTHORITY_TO: i64 = 4_922_899_200;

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
    /// What the prober serves the world's clock with, its ACME server and
    /// the provider the machine keeps its domain with: a certificate for every
    /// server the world was asked to serve -- the time servers the machine
    /// keeps time from, and the provider's -- and for Let's Encrypt's name,
    /// signed by the test world's authority ([`authority`]), and its key --
    /// PEM, the certificate first. Empty where it serves none.
    pub clock: String,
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
/// `now` to well after it -- with `served`, the servers the world stands for
/// by name or by address -- the time servers the machine keeps time from,
/// and the provider it keeps its domain with (Q-135): each name in the zone,
/// at the address the claims' world gives it or at one of RFC 2544's testing
/// network's, and a certificate for every one.
///
/// # Errors
///
/// [`Error`] where OpenSSL could not read the key or sign with it.
pub fn signed(now: SystemTime, served: &[String]) -> Result<World, Error> {
    signed_naming(now, served, &[])
}

/// The world as [`signed`] signs it, with `names` in its zone besides: the
/// names the operator's tests ask the machine's resolver for (Q-186), each
/// at the address its test names, or at the next of RFC 2544's testing
/// network's after the servers'. A name the world has already keeps its
/// address.
///
/// # Errors
///
/// [`Error`] where OpenSSL could not read the key or sign with it.
pub fn signed_naming(
    now: SystemTime,
    served: &[String],
    names: &[(String, Option<Ipv4Addr>)],
) -> Result<World, Error> {
    let mut world = signed_with(SEED, now, &placed(served, names))?;
    world.clock = clock(now, served)?;
    Ok(world)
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
    signed_with(seed, now, &[])
}

/// The world, signed with the key `seed` makes, with the time servers'
/// names at their addresses besides its own.
fn signed_with(
    seed: &[u8; 32],
    now: SystemTime,
    clocks: &[(String, Ipv4Addr)],
) -> Result<World, Error> {
    let key = key_of(seed)?;
    let public = key
        .raw_public_key()
        .map_err(failed("reading the zone's key"))?;
    // The key that signs everything, and that the image under test trusts:
    // a zone key and a secure entry point (flags 257), the protocol 3 always
    // is (RFC 4034, 2.1).
    let dnskey = [&[1u8, 1, 3, ALGORITHM][..], &public].concat();
    let tag = key_tag(&dnskey);

    let mut records = named(&dnskey, &public, clocks);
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
            crate::manifest::hex(&data)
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
        clock: String::new(),
    })
}

/// Where each time server named by a name stands in the world, and each
/// name a test asks for: at the address the claims' world gives a server or
/// the test gives the name, or at the next of [`CLOCKS_FROM`]'s. A server
/// named by its address needs no name, and a name the world has already
/// keeps its address.
fn placed(clocks: &[String], names: &[(String, Option<Ipv4Addr>)]) -> Vec<(String, Ipv4Addr)> {
    let mut next = u32::from(CLOCKS_FROM);
    let mut out: Vec<(String, Ipv4Addr)> = Vec::new();
    let asked = clocks
        .iter()
        .map(|clock| (clock, None))
        .chain(names.iter().map(|(name, address)| (name, *address)));
    for (written, given) in asked {
        let name = written.trim_end_matches('.').to_ascii_lowercase();
        if name.parse::<Ipv4Addr>().is_ok()
            || NAMES.iter().any(|(known, _)| *known == name)
            || out.iter().any(|(placed, _)| *placed == name)
        {
            continue;
        }
        let known = CLOCKS
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, address)| Ipv4Addr::from(*address));
        let address = known.or(given).unwrap_or_else(|| {
            next += 1;
            Ipv4Addr::from(next - 1)
        });
        out.push((name, address));
    }
    out
}

/// The name OpenSSL looks the test world's authority up by in a directory
/// of certificates, `<hash of its subject>.0`, as `c_rehash` names Debian's
/// -- what a program that reads `SSL_CERT_DIR` through OpenSSL finds it as.
///
/// # Errors
///
/// [`Error`] where OpenSSL could not make or read the certificate.
pub fn authority_looked_up_as() -> Result<String, Error> {
    let pem = authority()?;
    let certificate = openssl::x509::X509::from_pem(pem.as_bytes()).map_err(|error| Error {
        what: "reading the authority's certificate",
        why: error.to_string(),
    })?;
    Ok(format!("{:08x}.0", certificate.subject_name_hash()))
}

/// The certificate of the test world's authority, PEM: made from its seed,
/// and so the same at every run -- what a test image trusts the world's
/// clock by.
///
/// # Errors
///
/// [`Error`] where OpenSSL could not make the key or the certificate.
pub fn authority() -> Result<String, Error> {
    let key = clock_key()?;
    let certificate = certified(&key, |builder| {
        let name = issuer()?;
        builder.set_subject_name(&name)?;
        builder.set_issuer_name(&name)?;
        builder.set_pubkey(&key)?;
        let serial = openssl::bn::BigNum::from_u32(1)?.to_asn1_integer()?;
        builder.set_serial_number(&serial)?;
        let (from, to) = (
            openssl::asn1::Asn1Time::from_unix(AUTHORITY_FROM)?,
            openssl::asn1::Asn1Time::from_unix(AUTHORITY_TO)?,
        );
        builder.set_not_before(&from)?;
        builder.set_not_after(&to)?;
        builder.append_extension(
            openssl::x509::extension::BasicConstraints::new()
                .critical()
                .ca()
                .pathlen(0)
                .build()?,
        )?;
        builder.append_extension(
            openssl::x509::extension::KeyUsage::new()
                .critical()
                .key_cert_sign()
                .build()?,
        )?;
        let identifier = openssl::x509::extension::SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))?;
        builder.append_extension(identifier)
    })
    .map_err(failed("certifying the world's authority"))?;
    pem_of(&certificate)
}

/// The certificate the world's servers serve with, and its key: for every
/// name and address in `clocks` -- the time servers, and the domain's
/// provider -- from a little before `now` to well after it, signed by the
/// world's authority. Nothing where `clocks` is empty.
fn clock(now: SystemTime, clocks: &[String]) -> Result<String, Error> {
    if clocks.is_empty() {
        return Ok(String::new());
    }
    let signer = clock_key()?;
    let issued_by = openssl::x509::X509::from_pem(authority()?.as_bytes())
        .map_err(failed("reading the world's authority"))?;
    let key = openssl::pkey::PKey::generate_ed25519().map_err(failed("making the clock's key"))?;
    let since = |moment: SystemTime| {
        i64::try_from(
            moment
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
        )
        .unwrap_or(i64::MAX)
    };
    let certificate = certified(&signer, |builder| {
        let mut subject = openssl::x509::X509NameBuilder::new()?;
        subject.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "atomos test world clock")?;
        builder.set_subject_name(&subject.build())?;
        builder.set_issuer_name(issued_by.subject_name())?;
        builder.set_pubkey(&key)?;
        let mut serial = openssl::bn::BigNum::new()?;
        serial.rand(64, openssl::bn::MsbOption::MAYBE_ZERO, false)?;
        let serial = serial.to_asn1_integer()?;
        builder.set_serial_number(&serial)?;
        let (from, to) = (
            openssl::asn1::Asn1Time::from_unix(since(now - BEFORE))?,
            openssl::asn1::Asn1Time::from_unix(since(now + AFTER))?,
        );
        builder.set_not_before(&from)?;
        builder.set_not_after(&to)?;
        builder.append_extension(
            openssl::x509::extension::BasicConstraints::new()
                .critical()
                .build()?,
        )?;
        builder.append_extension(
            openssl::x509::extension::KeyUsage::new()
                .critical()
                .digital_signature()
                .build()?,
        )?;
        builder.append_extension(
            openssl::x509::extension::ExtendedKeyUsage::new()
                .server_auth()
                .build()?,
        )?;
        let mut names = openssl::x509::extension::SubjectAlternativeName::new();
        // And the world's ACME server, which serves with the same.
        names.dns(atomos_config::expectations::world::ACME.0);
        for clock in clocks {
            if clock.parse::<Ipv4Addr>().is_ok() {
                names.ip(clock);
            } else {
                names.dns(clock);
            }
        }
        let names = names.build(&builder.x509v3_context(Some(&issued_by), None))?;
        builder.append_extension(names)?;
        let identifier = openssl::x509::extension::AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(&issued_by), None))?;
        builder.append_extension(identifier)
    })
    .map_err(failed("certifying the world's clock"))?;
    let key = key
        .private_key_to_pem_pkcs8()
        .map_err(failed("writing the clock's key"))?;
    Ok(pem_of(&certificate)? + &String::from_utf8_lossy(&key))
}

/// The key of the world's authority, from its seed.
fn clock_key() -> Result<openssl::pkey::PKey<openssl::pkey::Private>, Error> {
    openssl::pkey::PKey::private_key_from_raw_bytes(CLOCK_SEED, openssl::pkey::Id::ED25519)
        .map_err(failed("making the world's authority's key"))
}

/// Who the world's authority is, by name.
fn issuer() -> Result<openssl::x509::X509Name, openssl::error::ErrorStack> {
    let mut name = openssl::x509::X509NameBuilder::new()?;
    name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "atomos test world")?;
    Ok(name.build())
}

/// A certificate version 3, as `fill` makes it, signed with `key`: Ed25519,
/// which hashes nothing first.
fn certified(
    key: &openssl::pkey::PKey<openssl::pkey::Private>,
    fill: impl FnOnce(&mut openssl::x509::X509Builder) -> Result<(), openssl::error::ErrorStack>,
) -> Result<openssl::x509::X509, openssl::error::ErrorStack> {
    let mut builder = openssl::x509::X509Builder::new()?;
    builder.set_version(2)?;
    fill(&mut builder)?;
    builder.sign(key, openssl::hash::MessageDigest::null())?;
    Ok(builder.build())
}

/// A certificate as PEM.
fn pem_of(certificate: &openssl::x509::X509) -> Result<String, Error> {
    certificate
        .to_pem()
        .map(|pem| String::from_utf8_lossy(&pem).into_owned())
        .map_err(failed("writing a certificate"))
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
        crate::manifest::hex(&digest)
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
/// names' addresses, the time servers' among them.
fn named(dnskey: &[u8], public: &[u8], clocks: &[(String, Ipv4Addr)]) -> Vec<Record> {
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
    let clocks = clocks
        .iter()
        .map(|(name, address)| (name.as_str(), address.octets()));
    for (name, address) in NAMES.into_iter().chain(clocks) {
        records.push(Record {
            owner: format!("{name}."),
            kind: A,
            data: address.to_vec(),
            text: Ipv4Addr::from(address).to_string(),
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
/// What the prober holds to as the provider the machine keeps its domain
/// with (Q-135, Q-170): the terms it is handed -- the domain, how it takes an
/// update, with the secret the test's copy of the vault holds, and where it
/// is asked -- and the hosts it is asked at, which the world names and
/// certifies as it does the time servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provided {
    /// The terms, as the prober's daemon reads them
    /// (docs/boot/testd.md, "The world's provider of the domain").
    pub terms: String,
    /// The hosts it is asked at, by name or address.
    pub hosts: Vec<String>,
}

/// What a provider could not be stood for with.
#[derive(Debug, thiserror::Error)]
#[error("standing for the provider of {domain}: {why}")]
pub struct Unprovided {
    domain: String,
    why: &'static str,
}

/// The provider `keeper` names, as the prober stands for it, with `secret`,
/// the password or the key the vault holds for the machine: dyndns2's
/// update, from the account's Basic authentication, or a zone's primary
/// server taking an update signed with the key -- the zone the domain's
/// parent, or the domain itself where it has no parent but a top-level one
/// -- and the address `address_from` asks for, where the machine asks.
///
/// # Errors
///
/// [`Unprovided`] for a server the block's check would have refused, or a
/// key that is not base64, as `tsig-keygen` prints one.
pub fn provided(
    keeper: &atomos_config::expectations::wire::Keeper,
    secret: &[u8],
) -> Result<Provided, Unprovided> {
    use atomos_config::schema::dyndns::{Protocol, primary_at, url_at};
    let refused = |why| Unprovided {
        domain: keeper.domain.clone(),
        why,
    };
    let domain = keeper.domain.trim_end_matches('.').to_ascii_lowercase();
    // As the program reads its credential: without the line's end.
    let mut secret = secret;
    while let [rest @ .., b'\n'] = secret {
        secret = rest;
    }
    let mut terms = format!("domain\t{domain}\n");
    let mut hosts = Vec::new();
    let mut serve = |what: &str, (host, port): (String, u16)| {
        let _ = writeln!(terms, "serve\t{what}\t{host}\t{port}");
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    };
    let update = match keeper.protocol {
        Protocol::Dyndns2 => {
            let (host, port, path) =
                url_at(&keeper.server).ok_or_else(|| refused("its update is no HTTPS URL"))?;
            serve("update", (host, port));
            let account = [keeper.account.as_bytes(), b":", secret].concat();
            format!(
                "dyndns2\t{path}\tBasic {}\n",
                openssl::base64::encode_block(&account)
            )
        }
        Protocol::Rfc2136 => {
            let (host, port) =
                primary_at(&keeper.server).ok_or_else(|| refused("its server is no host"))?;
            let key = openssl::base64::decode_block(String::from_utf8_lossy(secret).trim())
                .map_err(|_| refused("its key is not base64, as tsig-keygen prints a key"))?;
            let zone = domain
                .split_once('.')
                .filter(|(_, parent)| parent.contains('.'))
                .map_or(domain.as_str(), |(_, parent)| parent);
            let line = format!(
                "rfc2136\t{zone}\t{}\t{}\t{host}\n",
                keeper.account.trim_end_matches('.').to_ascii_lowercase(),
                crate::manifest::hex(&key)
            );
            serve("update", (host, port));
            line
        }
    };
    if let Some(from) = &keeper.address_from {
        let (host, port, _) =
            url_at(from).ok_or_else(|| refused("its address_from is no HTTPS URL"))?;
        serve("address", (host, port));
    }
    terms.push_str(&update);
    Ok(Provided { terms, hosts })
}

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

// --- the world's SFTP target -------------------------------------------

/// The target a machine backs up to, as the prober stands for it (V6): the
/// terms its daemon reads, the host key it answers with, and the host it is
/// asked at.
#[derive(Debug, Clone)]
pub struct Backed {
    /// A line each, the fields apart by tabs: `target`, the host, the port,
    /// the account and the directory; `allow`, the key the machine is let in
    /// by, as `authorized_keys` takes it.
    pub terms: String,
    /// The private host key, as OpenSSH writes it.
    pub host_key: String,
    /// The host, by name or address.
    pub host: String,
}

/// What the target could not be stood for with.
#[derive(Debug, thiserror::Error)]
#[error("standing for the backup's target {to}: {why}")]
pub struct Unbacked {
    to: String,
    why: &'static str,
}

/// The target `backup` names, as the prober stands for it, with `key`, the
/// machine's private key the test's copy of its vault holds: the account
/// the address names, let in by that key's public half alone.
///
/// # Errors
///
/// [`Unbacked`] for an address the check would have refused, a key that is
/// not an OpenSSH one, or a host key OpenSSL could not make.
pub fn backed(
    backup: &atomos_config::expectations::wire::BackedUp,
    key: &[u8],
) -> Result<Backed, Unbacked> {
    let refused = |why| Unbacked {
        to: backup.to.clone(),
        why,
    };
    let (user, host, port, directory) = atomos_config::schema::backup::sftp_parts(&backup.to)
        .ok_or_else(|| refused("not an SFTP address"))?;
    let allowed = public_of(key).ok_or_else(|| refused("its key is not an OpenSSH one"))?;
    let (host_key, _) = target_host_key().map_err(|_| refused("OpenSSL made no host key"))?;
    Ok(Backed {
        terms: format!("target\t{host}\t{port}\t{user}\t{directory}\nallow\t{allowed}\n"),
        host_key,
        host: host.to_owned(),
    })
}

/// The host key the world's SFTP target answers with, made from its seed and
/// so the same at every run: as OpenSSH writes the private half, for the
/// prober, and the public half as `known_hosts` takes it, `ssh-ed25519
/// <base64>`, for a test image beside the host key its configuration pins.
///
/// # Errors
///
/// [`Error`] where OpenSSL could not make the key.
pub fn target_host_key() -> Result<(String, String), Error> {
    let key =
        openssl::pkey::PKey::private_key_from_raw_bytes(TARGET_SEED, openssl::pkey::Id::ED25519)
            .map_err(failed("making the world's target's host key"))?;
    let public = key
        .raw_public_key()
        .map_err(failed("reading the target's public key"))?;
    let private = key
        .raw_private_key()
        .map_err(failed("reading the target's private key"))?;
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, &public);
    // OpenSSH's own format, unencrypted: the key's public half plain, then
    // the private section -- a check repeated, the type, both halves, a
    // comment -- padded to a whole number of blocks of eight.
    let mut section = Vec::new();
    section.extend([0x61, 0x74, 0x6f, 0x6d, 0x61, 0x74, 0x6f, 0x6d]);
    ssh_string(&mut section, b"ssh-ed25519");
    ssh_string(&mut section, &public);
    ssh_string(
        &mut section,
        &[private.as_slice(), public.as_slice()].concat(),
    );
    ssh_string(&mut section, b"atomos test world");
    let mut pad = 1u8;
    while section.len() % 8 != 0 {
        section.push(pad);
        pad += 1;
    }
    let mut body = b"openssh-key-v1\0".to_vec();
    ssh_string(&mut body, b"none");
    ssh_string(&mut body, b"none");
    ssh_string(&mut body, b"");
    body.extend(1u32.to_be_bytes());
    ssh_string(&mut body, &blob);
    ssh_string(&mut body, &section);
    let encoded = openssl::base64::encode_block(&body);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for line in encoded.as_bytes().chunks(70) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    Ok((
        pem,
        format!("ssh-ed25519 {}", openssl::base64::encode_block(&blob)),
    ))
}

/// The public half of an OpenSSH private key, as `authorized_keys` takes it:
/// read off the key's own header, which carries it plain, encrypted or not.
#[must_use]
pub fn public_of(private: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(private).ok()?;
    // Between its two lines: a key cut off before its end is no key.
    let (_, after) = text.split_once("-----BEGIN OPENSSH PRIVATE KEY-----")?;
    let (inner, _) = after.split_once("-----END OPENSSH PRIVATE KEY-----")?;
    let joined: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
    let body = openssl::base64::decode_block(&joined).ok()?;
    let mut rest = body.strip_prefix(b"openssh-key-v1\0")?;
    for _ in 0..3 {
        rest = skip_string(rest)?;
    }
    let (count, after) = rest.split_first_chunk::<4>()?;
    if u32::from_be_bytes(*count) != 1 {
        return None;
    }
    let (blob, _) = read_string(after)?;
    let (kind, _) = read_string(blob)?;
    let kind = std::str::from_utf8(kind).ok()?;
    Some(format!("{kind} {}", openssl::base64::encode_block(blob)))
}

/// A string as SSH writes one: its length, four bytes big-endian, and it.
fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend(bytes);
}

/// The string at the start of `bytes`, and what follows it.
fn read_string(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    (rest.len() >= length).then(|| rest.split_at(length))
}

/// What follows the string at the start of `bytes`.
fn skip_string(bytes: &[u8]) -> Option<&[u8]> {
    read_string(bytes).map(|(_, rest)| rest)
}

#[cfg(test)]
mod tests {
    use super::{
        A, ANCHOR, BOGUS, NSEC, RRSIG, authority, bitmap, canonical, key_tag, placed, provided,
        signed, signed_by, signed_naming, wire,
    };
    use std::cmp::Ordering;
    use std::net::Ipv4Addr;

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
        let world = signed(std::time::SystemTime::now(), &[]).expect("signed");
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
            ("acme-v02.api.letsencrypt.org.", "A"),
            ("acme-v02.api.letsencrypt.org.", "NSEC"),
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
            ("a.root-servers.net.", "acme-v02.api.letsencrypt.org."),
            ("acme-v02.api.letsencrypt.org.", "."),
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
    fn the_provider_is_stood_for_with_the_secret_the_machine_is_given() {
        use atomos_config::expectations::wire::Keeper;
        use atomos_config::schema::dyndns::Protocol;
        let keeper = |protocol, server: &str, address_from: Option<&str>| Keeper {
            protocol,
            server: server.to_owned(),
            domain: "Office.example.com".to_owned(),
            account: "office-update.example.net.".to_owned(),
            entry: "tsig".to_owned(),
            address_from: address_from.map(str::to_owned),
        };
        // RFC 2136: the key in hex, from the base64 tsig-keygen prints, the
        // domain's parent its zone, the server where it is asked.
        let signed = provided(
            &keeper(Protocol::Rfc2136, "ns1.example.net:5353", None),
            b"AAECAw==\n",
        )
        .expect("stood for");
        assert_eq!(
            signed.terms,
            "domain\toffice.example.com\nserve\tupdate\tns1.example.net\t5353\nrfc2136\t\
             example.com\toffice-update.example.net\t00010203\tns1.example.net\n"
        );
        assert_eq!(signed.hosts, ["ns1.example.net"]);
        // dyndns2: the account's Basic authentication, as the program sends
        // it -- `office-update.example.net.:pass:word` -- and the address
        // asked for, at the same host.
        let asked = provided(
            &keeper(
                Protocol::Dyndns2,
                "https://dyndns.example.net/nic/update",
                Some("https://dyndns.example.net/ip"),
            ),
            b"pass:word\n",
        )
        .expect("stood for");
        let basic = openssl::base64::encode_block(b"office-update.example.net.:pass:word");
        assert!(
            asked
                .terms
                .ends_with(&format!("dyndns2\t/nic/update\tBasic {basic}\n")),
            "{}",
            asked.terms
        );
        assert!(
            asked.terms.contains(
                "serve\tupdate\tdyndns.example.net\t443\nserve\taddress\t\
                           dyndns.example.net\t443\n"
            ),
            "{}",
            asked.terms
        );
        assert_eq!(asked.hosts, ["dyndns.example.net"]);
        // A domain under a top-level one is its own zone; a key that is not
        // base64 is refused.
        let mut top = keeper(Protocol::Rfc2136, "192.0.2.53", None);
        top.domain = "example.com".to_owned();
        assert!(
            provided(&top, b"AAECAw==")
                .expect("stood for")
                .terms
                .contains("rfc2136\texample.com\t")
        );
        assert!(provided(&top, b"not base64!").is_err());
    }

    #[test]
    fn the_world_s_authority_is_the_same_certificate_at_every_run() {
        // What a test image trusts is made once and kept: the authority has
        // to be the same at every run, written down as its digest.
        let pem = authority().expect("certified");
        assert_eq!(authority().expect("again"), pem);
        let certificate = openssl::x509::X509::from_pem(pem.as_bytes()).expect("a certificate");
        let digest = crate::manifest::hex(
            &certificate
                .digest(openssl::hash::MessageDigest::sha256())
                .expect("its digest"),
        );
        assert_eq!(digest, AUTHORITY_DIGEST, "{pem}");
        // Its own, and nobody else's: it signed itself.
        let key = certificate.public_key().expect("its key");
        assert!(certificate.verify(&key).expect("checked"));
    }

    /// The SHA-256 of the world's authority's certificate: what its seed and
    /// its fixed fields make, held to.
    const AUTHORITY_DIGEST: &str =
        "32637e4e7f55f9867a07a1633b7556491e89140ee9329e92c0f72bcb4da86f9f";

    #[test]
    fn the_world_s_clock_is_certified_for_every_time_server_and_by_the_authority() {
        let clocks = [
            "ptbtime1.ptb.de".to_owned(),
            "clock.example.net".to_owned(),
            "10.0.0.123".to_owned(),
        ];
        let world = signed(std::time::SystemTime::now(), &clocks).expect("signed");
        let at = world
            .clock
            .find("-----BEGIN PRIVATE KEY-----")
            .expect("the key after the certificate");
        let certificate =
            openssl::x509::X509::from_pem(&world.clock.as_bytes()[..at]).expect("a certificate");
        let key = openssl::pkey::PKey::private_key_from_pem(&world.clock.as_bytes()[at..])
            .expect("a key");
        assert!(
            certificate.public_key().expect("its key").public_eq(&key),
            "the key is the certificate's"
        );
        // Every server by the name or the address it is asked by.
        let names: Vec<String> = certificate
            .subject_alt_names()
            .expect("names")
            .iter()
            .map(|name| {
                name.dnsname().map_or_else(
                    || {
                        let octets: [u8; 4] = name
                            .ipaddress()
                            .expect("an address")
                            .try_into()
                            .expect("IPv4");
                        Ipv4Addr::from(octets).to_string()
                    },
                    str::to_owned,
                )
            })
            .collect();
        // And the world's ACME server's name first, which serves with it.
        assert_eq!(names[0], atomos_config::expectations::world::ACME.0);
        assert_eq!(names[1..], clocks);
        // Signed by the authority a test image trusts, and valid now.
        let authority =
            openssl::x509::X509::from_pem(authority().expect("certified").as_bytes()).expect("it");
        let mut store = openssl::x509::store::X509StoreBuilder::new().expect("a store");
        store.add_cert(authority).expect("trusted");
        let store = store.build();
        let mut context = openssl::x509::X509StoreContext::new().expect("a context");
        let chain = openssl::stack::Stack::new().expect("a chain");
        assert!(
            context
                .init(
                    &store,
                    &certificate,
                    &chain,
                    openssl::x509::X509StoreContextRef::verify_cert
                )
                .expect("checked"),
            "{}",
            world.clock
        );
        // The names in the zone, each where the world places it; the address
        // needs none.
        for (owner, address) in [
            ("ptbtime1.ptb.de.", "192.53.103.108"),
            ("clock.example.net.", "198.19.0.1"),
        ] {
            assert!(
                world
                    .master
                    .lines()
                    .any(|line| line == format!("{owner}\t3600\tIN\tA\t{address}")),
                "{owner} in:\n{}",
                world.master
            );
        }
        assert!(!world.master.contains("10.0.0.123"), "{}", world.master);
        // And a machine that keeps time from nothing has no clock.
        assert_eq!(
            signed(std::time::SystemTime::now(), &[])
                .expect("signed")
                .clock,
            ""
        );
    }

    #[test]
    fn a_time_server_is_placed_once_where_the_world_has_it_or_in_a_testing_network() {
        let clocks: Vec<String> = [
            "sth2.nts.netnod.se",
            "a.example",
            "A.Example",
            "a.root-servers.net",
            "b.example",
            "192.0.2.9",
        ]
        .iter()
        .map(|clock| (*clock).to_owned())
        .collect();
        assert_eq!(
            placed(&clocks, &[]),
            [
                (
                    "sth2.nts.netnod.se".to_owned(),
                    Ipv4Addr::new(194, 58, 207, 74)
                ),
                ("a.example".to_owned(), Ipv4Addr::new(198, 19, 0, 1)),
                ("b.example".to_owned(), Ipv4Addr::new(198, 19, 0, 2)),
            ]
        );
    }

    #[test]
    fn a_name_a_test_asks_for_is_placed_where_it_says_or_after_the_servers() {
        // Q-186: at the address the test names; else after the servers --
        // and a name the world has, or one asked twice, keeps its place.
        let clocks = ["a.example".to_owned()];
        let names = [
            ("wiki.example.org.".to_owned(), None),
            (
                "shop.example.net".to_owned(),
                Some(Ipv4Addr::new(203, 0, 113, 7)),
            ),
            ("A.Example".to_owned(), Some(Ipv4Addr::new(203, 0, 113, 8))),
            (
                "a.root-servers.net".to_owned(),
                Some(Ipv4Addr::new(203, 0, 113, 9)),
            ),
            (
                "wiki.example.org".to_owned(),
                Some(Ipv4Addr::new(203, 0, 113, 10)),
            ),
        ];
        assert_eq!(
            placed(&clocks, &names),
            [
                ("a.example".to_owned(), Ipv4Addr::new(198, 19, 0, 1)),
                ("wiki.example.org".to_owned(), Ipv4Addr::new(198, 19, 0, 2)),
                ("shop.example.net".to_owned(), Ipv4Addr::new(203, 0, 113, 7)),
            ]
        );
        let world = signed_naming(std::time::SystemTime::now(), &[], &names).expect("signed");
        assert!(
            world
                .master
                .contains("shop.example.net.\t3600\tIN\tA\t203.0.113.7"),
            "{}",
            world.master
        );
        assert!(world.clock.is_empty(), "a name is no server of the time");
    }

    #[test]
    fn what_the_prober_is_handed_breaks_the_bogus_name_s_signature_and_nothing_else() {
        // Every record the same, in the same order, but the one signature,
        // which is the honest one with its last byte turned.
        let world = signed(std::time::SystemTime::now(), &[]).expect("signed");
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
        let honest_nsec = crate::manifest::hex(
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
        let world = signed(std::time::SystemTime::now(), &[]).expect("signed");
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

    #[test]
    fn the_world_s_target_lets_in_the_machine_s_key_and_answers_with_its_own() {
        let (private, public) = super::target_host_key().expect("the host key");
        assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        // Its own public half, read back off its header.
        assert_eq!(
            super::public_of(private.as_bytes()).as_deref(),
            Some(public.as_str())
        );
        assert!(
            public.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"),
            "{public}"
        );
        let backed = super::backed(
            &atomos_config::expectations::wire::BackedUp {
                to: "sftp://restic@nas.example.com:2222/srv/restic".to_owned(),
                key: "backup-ssh".to_owned(),
            },
            private.as_bytes(),
        )
        .expect("stood for");
        assert_eq!(
            backed.terms,
            format!("target\tnas.example.com\t2222\trestic\t/srv/restic\nallow\t{public}\n")
        );
        assert_eq!(backed.host, "nas.example.com");
        assert!(super::public_of(b"not a key").is_none());
    }

    #[test]
    fn a_target_is_not_stood_for_at_an_address_or_with_a_key_it_cannot_take() {
        let (private, _) = super::target_host_key().expect("the host key");
        let backed = |to: &str, key: &[u8]| {
            super::backed(
                &atomos_config::expectations::wire::BackedUp {
                    to: to.to_owned(),
                    key: "backup-ssh".to_owned(),
                },
                key,
            )
            .map(|_| ())
            .map_err(|refused| (refused.to, refused.why))
        };
        assert_eq!(
            backed("https://nas.example.com/restic", private.as_bytes()),
            Err((
                "https://nas.example.com/restic".to_owned(),
                "not an SFTP address"
            ))
        );
        assert_eq!(
            backed("sftp://restic@nas.example.com/srv/restic", b"not a key"),
            Err((
                "sftp://restic@nas.example.com/srv/restic".to_owned(),
                "its key is not an OpenSSH one"
            ))
        );
    }

    #[test]
    fn a_private_key_cut_short_or_holding_two_keys_has_no_public_half_read_off_it() {
        let (private, public) = super::target_host_key().expect("the host key");
        // Its END line gone: cut off, whatever stood before it.
        let cut = private.replace("-----END OPENSSH PRIVATE KEY-----", "");
        assert_eq!(super::public_of(cut.as_bytes()), None);
        // A file of the format holding two keys, which no file OpenSSH
        // writes does: whose public half would be the one?
        let mut body = b"openssh-key-v1\0".to_vec();
        for plain in [&b"none"[..], b"none", b""] {
            super::ssh_string(&mut body, plain);
        }
        let blob =
            openssl::base64::decode_block(public.split_once(' ').expect("a kind and its key").1)
                .expect("base64");
        let headed = |count: u32| {
            let mut whole = body.clone();
            whole.extend(count.to_be_bytes());
            super::ssh_string(&mut whole, &blob);
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
                openssl::base64::encode_block(&whole)
            )
        };
        assert_eq!(super::public_of(headed(2).as_bytes()), None);
        // And the same header, one key in it, is read: the count was all.
        assert_eq!(super::public_of(headed(1).as_bytes()), Some(public));
    }
}
