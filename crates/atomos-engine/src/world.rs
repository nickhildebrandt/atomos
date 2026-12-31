// SPDX-License-Identifier: Apache-2.0

//! The world a test stands a machine in, as the prober serves it: the names
//! the claims ask about, one zone at the root, signed for the run (Q-144,
//! Q-151, Q-191).
//!
//! Signed here, on the machine that runs the test, because signing is
//! cryptography and the prober's daemon links nothing: it serves the records
//! it is handed and holds no key. The key is the test world's, Ed25519
//! (algorithm 15, RFC 8080), from a seed written below: a key everybody
//! has. A test image is made once and kept, so the key it trusts has to be
//! the same at every run, and nothing else trusts it: only a test image
//! carries its anchor, never one that ships (Q-169).
//!
//! Everything a validator asks of a zone is here: the names' addresses, the
//! zone's own SOA, NS and DNSKEY, and an NSEC chain over every name, so that a
//! name or a type that is not there is proven not to be (RFC 4034, RFC 4035).
//! One zone is delegated unsigned: its NS set at the cut, unsigned as a
//! delegation's is, and the NSEC there that proves it has no DS (RFC 4035,
//! 2.2 and 5.2) -- and beneath it the zone's own records, which the prober
//! serves as that zone's server would, and which neither the chain nor a
//! signature covers, nor the master file, which is the root zone's alone.
//!
//! And the world's clock (Q-150): the time servers a machine keeps time from
//! are named in the zone where they are names, and served by the prober with
//! a certificate for every one of them, which the test world's authority
//! signs for the run. The authority is made from a seed too, Ed25519 again,
//! and so is the same certificate at every run, which a test image alone
//! trusts; OpenSSL, the TLS of the time service's client and of the
//! world's server alike, checks and presents an Ed25519 chain as it does
//! any.

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Where the world stands the time servers every machine keeps time from by
/// default: where they stand in the real one.
use atomos_config::expectations::world::CLOCKS;
/// The names the claims ask about, and what the world answers each with:
/// the claims' own, so that what they ask and what answers are one list --
/// and the TLSA record of one of them, and the zone delegated unsigned.
use atomos_config::expectations::world::{CERTIFIED, NAMES, UNSIGNED};
use atomos_cryptography::Refused;
use atomos_cryptography::certificate::{self, Certificate, Issuer, Purpose, Request, Role, Serial};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_cryptography::tls::trust::Hashed;
// The record types the zone holds, by the numbers DNS's one codec names
// them by (RFC 1035, RFC 4034, RFC 6698).
use atomos_dns::message::{
    TYPE_A as A, TYPE_DNSKEY as DNSKEY, TYPE_NS as NS, TYPE_NSEC as NSEC, TYPE_RRSIG as RRSIG,
    TYPE_SOA as SOA, TYPE_TLSA as TLSA,
};
use atomos_dns::name::Name;

/// The name served with its signature broken.
pub const BOGUS: &str = atomos_config::expectations::world::FORGED.0;

/// The seed of the test world's key: 32 bytes, as Ed25519's are.
const SEED: &[u8; 32] = b"atomos test world: trust nowhere";

/// The seed of the authority the world's clock is certified by.
const CLOCK_SEED: &[u8; 32] = b"atomos test world: whose clock? ";

/// Where a server the world serves by a name it has no address for stands:
/// the upper half of the range RFC 2544 sets aside for testing networks,
/// from its first address on -- which nothing on the internet routes, and
/// which a validating resolver does not refuse as a rebinding: no network of
/// somebody's own, which is all Unbound's `private-address` names. The lower
/// half's first network is the one the prober hands an exposed network by
/// DHCP.
const CLOCKS_FROM: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 1);

/// How long the authority's certificate is valid, by the seconds since 1970
/// it is valid from and to: from the start of 2026 for a hundred years, the
/// same at every run.
const AUTHORITY_FROM: i64 = 1_767_225_600;
const AUTHORITY_TO: i64 = 4_922_899_200;

/// Who the world's authority is, by name.
const AUTHORITY: &str = "atomos test world";

/// How long an answer may be kept: an hour, as the world's would be.
const TTL: u32 = 3600;

/// Ed25519 (RFC 8080).
const ALGORITHM: u8 = 15;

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
    /// What a validating Unbound is told to trust: a `trust-anchor:` of the
    /// key's DS (RFC 4034, 5), SHA-256, in a fragment of its configuration.
    pub anchor: String,
    /// The zone as an RFC 1035 master file, for the programs that check it.
    pub master: String,
    /// What the prober serves the world's clock with, and the provider the
    /// machine keeps its domain with, its pages and its resolvers over TLS:
    /// a certificate for every server the world was asked to serve -- the
    /// time servers the machine keeps time from, the provider's, and the
    /// names the resolvers prove -- signed by the test world's authority
    /// ([`authority`]), and its key -- PEM, the certificate first. Empty
    /// where it serves none.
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
    owner: Name,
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
    signed_naming(now, served, &[], &[])
}

/// The world as [`signed`] signs it, with `names` in its zone besides: the
/// names the operator's tests ask the machine's resolver for (Q-186), each
/// at the address its test names, or at the next of RFC 2544's testing
/// network's after the servers'. A name the world has already keeps its
/// address. And the certificate for `proven` besides: the names the world's
/// resolvers prove over TLS (RFC 7858) -- certified, never placed, since a
/// resolver is asked at its address and never looked up by its name.
///
/// # Errors
///
/// [`Error`] where OpenSSL could not read the key or sign with it.
pub fn signed_naming(
    now: SystemTime,
    served: &[String],
    names: &[(String, Option<Ipv4Addr>)],
    proven: &[String],
) -> Result<World, Error> {
    let mut world = signed_with(SEED, now, &placed(served, names))?;
    let mut certified = served.to_vec();
    for name in proven {
        if !certified.contains(name) {
            certified.push(name.clone());
        }
    }
    world.clock = clock(now, &certified)?;
    Ok(world)
}

/// What a validating Unbound in a test image is told to trust: the test
/// world's key, as a DS record of the root -- its tag, its algorithm and its
/// SHA-256 -- beside the root's own keys, which validation takes either of.
/// Written out, as the key is: what its seed makes, which a test holds it
/// to.
pub const ANCHOR: &str = "server:\n    trust-anchor: \". DS 24709 15 2 \
                          1440729e762bed55c164d0b2409230dd90c1efc1ab269fa085a423fe35979a45\"\n";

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
        .public()
        .and_then(|public| public.raw())
        .map_err(failed("reading the zone's key"))?;
    // The key that signs everything, and that the image under test trusts:
    // a zone key and a secure entry point (flags 257), the protocol 3 always
    // is (RFC 4034, 2.1).
    let dnskey = [&[1u8, 1, 3, ALGORITHM][..], &public].concat();
    let tag = key_tag(&dnskey);

    let mut records = named(&dnskey, &public, clocks)?;
    chained(&mut records);
    signatures(&mut records, &key, tag, now)?;
    let cuts = cuts(&records);

    let mut zone = String::new();
    let mut master = String::new();
    for record in &records {
        // The signature over the bogus name's address, broken in what the
        // prober serves and honest in what the zone's checkers read: its last
        // byte turned. Not the one over its NSEC, which proves other names
        // are not there.
        let mut data = record.data.clone();
        if record.kind == RRSIG
            && record.owner.to_string() == BOGUS
            && data.starts_with(&A.to_be_bytes())
            && let Some(last) = data.last_mut()
        {
            *last ^= 0xff;
        }
        let _ = writeln!(
            zone,
            "{} {} {TTL} {}",
            absolute(&record.owner),
            record.kind,
            atomos_hexadecimal::encode(&data)
        );
        if beneath(&cuts, &record.owner) {
            continue;
        }
        let _ = writeln!(
            master,
            "{}\t{TTL}\tIN\t{}\t{}",
            absolute(&record.owner),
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
/// of certificates, `<hash of its subject>.0`, as `openssl rehash` names
/// Debian's ([`Hashed`]) -- what a program
/// that reads `SSL_CERT_DIR` through OpenSSL finds it as.
///
/// # Errors
///
/// [`Error`] where OpenSSL could not make or read the certificate.
pub fn authority_looked_up_as() -> Result<String, Error> {
    let pem = authority()?;
    let root = Hashed::read(pem.as_bytes()).map_err(|error| Error {
        what: "reading the authority's certificate",
        why: atomos_error::said(&error),
    })?;
    Ok(root.name(0))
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
    let public = key
        .public()
        .map_err(failed("reading the world's authority's key"))?;
    let certificate = certificate::issue(
        &Request {
            subject: AUTHORITY,
            serial: Serial::Fixed(1),
            from: AUTHORITY_FROM,
            until: AUTHORITY_TO,
            role: Role::Authority { path_length: 0 },
            purpose: None,
            names: &[],
            permitted: None,
        },
        &public,
        Issuer::Itself(&key),
    )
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
    let issued_by = Certificate::read_pem(authority()?.as_bytes())
        .map_err(failed("reading the world's authority"))?;
    let key = PrivateKey::generate(Kind::Ed25519).map_err(failed("making the clock's key"))?;
    let since = |moment: SystemTime| {
        i64::try_from(
            moment
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
        )
        .unwrap_or(i64::MAX)
    };
    let names: Vec<&str> = clocks.iter().map(String::as_str).collect();
    let certificate = key
        .public()
        .and_then(|public| {
            certificate::issue(
                &Request {
                    subject: "atomos test world clock",
                    serial: Serial::Random,
                    from: since(now - BEFORE),
                    until: since(now + AFTER),
                    role: Role::Leaf,
                    purpose: Some(Purpose::Server),
                    names: &names,
                    permitted: None,
                },
                &public,
                Issuer::Authority(&issued_by, &signer),
            )
        })
        .map_err(failed("certifying the world's clock"))?;
    let key = key.pem().map_err(failed("writing the clock's key"))?;
    Ok(pem_of(&certificate)? + key.expose_secret())
}

/// The key of the world's authority, from its seed.
fn clock_key() -> Result<PrivateKey, Error> {
    PrivateKey::ed25519_from_seed(CLOCK_SEED).map_err(failed("making the world's authority's key"))
}

/// A certificate as PEM.
fn pem_of(certificate: &Certificate) -> Result<String, Error> {
    certificate.pem().map_err(failed("writing a certificate"))
}

/// The Ed25519 key `seed` is.
fn key_of(seed: &[u8; 32]) -> Result<PrivateKey, Error> {
    PrivateKey::ed25519_from_seed(seed).map_err(failed("making the world's key"))
}

/// A trust anchor for the root, as a fragment of Unbound's configuration
/// says one: a DS record of the key's tag, its algorithm and the SHA-256 of
/// the key (RFC 4034, 5).
fn anchored(dnskey: &[u8]) -> String {
    let digest = atomos_cryptography::digest::standard(
        atomos_cryptography::digest::Standard::DelegationSigner,
        &[Name::root().wire(), dnskey].concat(),
    );
    format!(
        "server:\n    trust-anchor: \". DS {} {ALGORITHM} 2 {}\"\n",
        key_tag(dnskey),
        atomos_hexadecimal::encode(digest)
    )
}

/// What OpenSSL could not do, while doing `what`.
fn failed(what: &'static str) -> impl Fn(Refused) -> Error {
    move |error| Error {
        what,
        why: error.to_string(),
    }
}

/// The zone's own records -- its SOA, its name server and its key -- and the
/// names' addresses, the time servers' among them.
fn named(
    dnskey: &[u8],
    public: &[u8],
    clocks: &[(String, Ipv4Addr)],
) -> Result<Vec<Record>, Error> {
    let server = name("a.root-servers.net")?;
    let mut records = vec![
        Record {
            owner: Name::root(),
            kind: SOA,
            data: [
                server.canonical_wire(),
                name("nobody.invalid")?.canonical_wire(),
                [1u32, 1800, 900, 604_800, TTL]
                    .iter()
                    .flat_map(|field| field.to_be_bytes())
                    .collect(),
            ]
            .concat(),
            text: format!("a.root-servers.net. nobody.invalid. 1 1800 900 604800 {TTL}"),
        },
        Record {
            owner: Name::root(),
            kind: NS,
            data: server.canonical_wire(),
            text: "a.root-servers.net.".to_owned(),
        },
        Record {
            owner: Name::root(),
            kind: DNSKEY,
            data: dnskey.to_vec(),
            text: format!(
                "257 3 {ALGORITHM} {}",
                atomos_cryptography::base64::encode(public)
            ),
        },
    ];
    let clocks = clocks
        .iter()
        .map(|(name, address)| (name.as_str(), address.octets()));
    for (owner, address) in NAMES.into_iter().chain(clocks) {
        records.push(Record {
            owner: name(owner)?,
            kind: A,
            data: address.to_vec(),
            text: Ipv4Addr::from(address).to_string(),
        });
    }
    // The TLSA record of the host DANE's names port 443 of: the world's
    // authority, which issues every certificate the world serves, as a
    // trust anchor of the host's own (usage 2, DANE-TA), by the SHA-256
    // (matching type 1) of its key's SubjectPublicKeyInfo (selector 1) --
    // the same digest of the same bytes as RFC 7469's pin of the key.
    let authority = clock_key()?
        .public()
        .and_then(|public| public.der())
        .map_err(failed("reading the world's authority's key"))?;
    let pinned = atomos_cryptography::digest::standard(
        atomos_cryptography::digest::Standard::SpkiPin,
        &authority,
    );
    records.push(Record {
        owner: name(CERTIFIED)?,
        kind: TLSA,
        data: [&[2u8, 1, 1][..], &pinned].concat(),
        text: format!("2 1 1 {}", hex::encode_upper(pinned)),
    });
    // The zone delegated unsigned: its name server -- the world's, which
    // answers for it too -- and beneath it every name at its one address,
    // a wildcard (RFC 4592) of the zone's own, unsigned.
    let unsigned = name(UNSIGNED.0)?;
    records.push(Record {
        owner: unsigned.clone(),
        kind: NS,
        data: server.canonical_wire(),
        text: "a.root-servers.net.".to_owned(),
    });
    records.push(Record {
        owner: name(&format!("*.{}", UNSIGNED.0))?,
        kind: A,
        data: UNSIGNED.1.to_vec(),
        text: Ipv4Addr::from(UNSIGNED.1).to_string(),
    });
    Ok(records)
}

/// The zone cuts among `records`: every owner but the root's that holds an
/// NS set, below which the records are the delegated zone's own.
fn cuts(records: &[Record]) -> Vec<Name> {
    let mut cuts: Vec<Name> = records
        .iter()
        .filter(|record| record.kind == NS && !record.owner.is_root())
        .map(|record| record.owner.clone())
        .collect();
    cuts.sort();
    cuts.dedup();
    cuts
}

/// Whether `owner` is beneath one of `cuts`: a name of a delegated zone's
/// own, which the root zone neither chains nor signs.
fn beneath(cuts: &[Name], owner: &Name) -> bool {
    cuts.iter().any(|cut| owner != cut && owner.is_within(cut))
}

/// `text` as a DNS name, in lower case.
fn name(text: &str) -> Result<Name, Error> {
    text.parse::<Name>()
        .map(|name| name.lowercased())
        .map_err(|error| Error {
            what: "naming a record",
            why: atomos_error::said(&error),
        })
}

/// `name` as a zone file writes an owner: with its final dot.
fn absolute(name: &Name) -> String {
    if name.is_root() {
        ".".to_owned()
    } else {
        format!("{name}.")
    }
}

/// The chain: every owner, in canonical order, says which comes next and
/// which types it has -- the last naming the first again; none beneath a
/// zone cut, which is the delegated zone's to chain.
fn chained(records: &mut Vec<Record>) {
    let cuts = cuts(records);
    let mut owners: Vec<Name> = records
        .iter()
        .map(|record| record.owner.clone())
        .filter(|owner| !beneath(&cuts, owner))
        .collect();
    owners.sort();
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
            data: [next.canonical_wire(), bitmap(&kinds)].concat(),
            text: format!(
                "{} {}",
                absolute(next),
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
/// canonical form, signed as one -- but the NS set at a zone cut, which is
/// the delegated zone's and no signature of the parent's covers, and every
/// set beneath it (RFC 4035, 2.2).
fn signatures(
    records: &mut Vec<Record>,
    key: &PrivateKey,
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
    let cuts = cuts(records);
    let mut sets: Vec<(Name, u16)> = records
        .iter()
        .filter(|record| {
            !(beneath(&cuts, &record.owner) || (record.kind == NS && cuts.contains(&record.owner)))
        })
        .map(|record| (record.owner.clone(), record.kind))
        .collect();
    sets.sort();
    sets.dedup();
    for (owner, kind) in sets {
        let mut set: Vec<&Record> = records
            .iter()
            .filter(|record| record.owner == owner && record.kind == kind)
            .collect();
        set.sort_by(|a, b| a.data.cmp(&b.data));
        let labels = u8::try_from(owner.label_count()).unwrap_or(u8::MAX);
        let mut header = Vec::new();
        header.extend_from_slice(&kind.to_be_bytes());
        header.extend_from_slice(&[ALGORITHM, labels]);
        header.extend_from_slice(&TTL.to_be_bytes());
        header.extend_from_slice(&since(expiration).to_be_bytes());
        header.extend_from_slice(&since(inception).to_be_bytes());
        header.extend_from_slice(&tag.to_be_bytes());
        header.extend_from_slice(Name::root().wire());
        let mut signed = header.clone();
        for record in &set {
            signed.extend_from_slice(&record.owner.canonical_wire());
            signed.extend_from_slice(&record.kind.to_be_bytes());
            signed.extend_from_slice(&1u16.to_be_bytes());
            signed.extend_from_slice(&TTL.to_be_bytes());
            signed.extend_from_slice(&rdlength(&record.data).to_be_bytes());
            signed.extend_from_slice(&record.data);
        }
        let signature = key
            .sign(&signed)
            .map_err(failed("signing a set of records"))?;
        records.push(Record {
            text: format!(
                "{} {ALGORITHM} {labels} {TTL} {} {} {tag} . {}",
                name_of(kind),
                crate::moment::compact(expiration),
                crate::moment::compact(inception),
                atomos_cryptography::base64::encode(&signature)
            ),
            owner,
            kind: RRSIG,
            data: [header, signature].concat(),
        });
    }
    Ok(())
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
                atomos_cryptography::base64::encode(&account)
            )
        }
        Protocol::Rfc2136 => {
            let (host, port) =
                primary_at(&keeper.server).ok_or_else(|| refused("its server is no host"))?;
            let key = atomos_cryptography::base64::decode(String::from_utf8_lossy(secret).trim())
                .map_err(|_| refused("its key is not base64, as tsig-keygen prints a key"))?;
            let zone = domain
                .split_once('.')
                .filter(|(_, parent)| parent.contains('.'))
                .map_or(domain.as_str(), |(_, parent)| parent);
            let line = format!(
                "rfc2136\t{zone}\t{}\t{}\t{host}\n",
                keeper.account.trim_end_matches('.').to_ascii_lowercase(),
                atomos_hexadecimal::encode(&key)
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
        TLSA => "TLSA",
        _ => "DNSKEY",
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_cryptography::certificate::{self, Certificate};
    use atomos_cryptography::key::PrivateKey;
    use atomos_dns::name::Name;

    use super::{
        A, ANCHOR, AUTHORITY_FROM, BOGUS, NSEC, RRSIG, absolute, authority, bitmap, clock_key,
        key_tag, name, placed, provided, signed, signed_by, signed_naming,
    };

    #[test]
    fn a_name_is_lower_case_and_written_with_its_final_dot() {
        let named = name("A.Root-Servers.NET.").expect("a name");
        assert_eq!(named.wire(), b"\x01a\x0croot-servers\x03net\x00");
        assert_eq!(absolute(&named), "a.root-servers.net.");
        assert_eq!(absolute(&Name::root()), ".");
        let error = name(&"x".repeat(64)).expect_err("no name");
        assert_eq!(
            error.to_string(),
            "signing the test's world: naming a record failed: a label longer than 63 bytes at \
             byte 0"
        );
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
        let public = atomos_cryptography::base64::decode(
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
        // The chain, in canonical order, back to the root: the TLSA's owner
        // below its host, the cut of the zone delegated unsigned among the
        // names, and nothing beneath that cut.
        for (owner, next) in [
            (".", "bogus.example."),
            ("bogus.example.", "dane.example."),
            ("dane.example.", "_443._tcp.dane.example."),
            ("_443._tcp.dane.example.", "listed.example."),
            ("listed.example.", "rebinding.example."),
            ("rebinding.example.", "unsigned.example."),
            ("unsigned.example.", "a.root-servers.net."),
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
            world
                .anchor
                .starts_with("server:\n    trust-anchor: \". DS "),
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
        assert!(world.anchor.contains(" 15 2 "), "{}", world.anchor);
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn the_zone_delegated_unsigned_is_cut_out_of_the_chain_and_dane_s_record_signed() {
        // Technique: example-based over the master file and the prober's
        // records. Oracle: RFC 4035, 5.2 -- an insecure delegation is its
        // NS set unsigned and an NSEC at the cut without a DS -- and RFC
        // 6698's TLSA record, signed as every set of the zone is.
        let world = signed(std::time::SystemTime::now(), &[]).expect("signed");
        // Each line of the master file that begins so, after the owner,
        // its TTL and its class.
        let lines = |owner: &str, begun: &str| -> Vec<&str> {
            world
                .master
                .lines()
                .filter(|line| line.starts_with(&format!("{owner}\t3600\tIN\t{begun}")))
                .collect()
        };
        assert_eq!(
            lines("unsigned.example.", "NS\t"),
            ["unsigned.example.\t3600\tIN\tNS\ta.root-servers.net."]
        );
        assert_eq!(lines("unsigned.example.", "RRSIG\tNS "), Vec::<&str>::new());
        assert_eq!(
            lines("unsigned.example.", "NSEC\t"),
            ["unsigned.example.\t3600\tIN\tNSEC\ta.root-servers.net. NS RRSIG NSEC"]
        );
        assert_eq!(
            lines("_443._tcp.dane.example.", "TLSA\t2 1 1 ").len(),
            1,
            "{}",
            world.master
        );
        assert_eq!(lines("_443._tcp.dane.example.", "RRSIG\tTLSA 15 ").len(), 1);
        // What the prober is handed is the same records, a line each, and
        // beneath the cut the delegated zone's own, which the master file
        // of the root zone has not: every name there at its one address,
        // unsigned.
        let beneath: Vec<&str> = world
            .zone
            .lines()
            .filter(|line| line.ends_with(".unsigned.example. 1 3600 c613fffe"))
            .collect();
        assert_eq!(
            beneath,
            ["*.unsigned.example. 1 3600 c613fffe"],
            "{}",
            world.zone
        );
        assert_eq!(world.zone.lines().count(), world.master.lines().count() + 1);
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
        let basic = atomos_cryptography::base64::encode(b"office-update.example.net.:pass:word");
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
        // A domain under a top-level one is its own zone, and a primary
        // whose port the block does not name is asked over TLS on DNS over
        // TLS's (RFC 7858); a key that is not base64 is refused.
        let mut top = keeper(Protocol::Rfc2136, "ns1.example.net", None);
        top.domain = "example.com".to_owned();
        let terms = provided(&top, b"AAECAw==").expect("stood for").terms;
        assert!(terms.contains("rfc2136\texample.com\t"), "{terms}");
        assert!(
            terms.contains("serve\tupdate\tns1.example.net\t853\n"),
            "{terms}"
        );
        assert!(provided(&top, b"not base64!").is_err());
    }

    #[test]
    fn the_world_s_authority_is_the_same_certificate_at_every_run() {
        // What a test image trusts is made once and kept: the authority has
        // to be the same at every run, written down as its digest.
        let pem = authority().expect("certified");
        assert_eq!(authority().expect("again"), pem);
        let certificate = Certificate::read_pem(pem.as_bytes()).expect("a certificate");
        let digest = atomos_hexadecimal::encode(certificate.fingerprint().expect("its digest"));
        assert_eq!(digest, AUTHORITY_DIGEST, "{pem}");
        // Its own, and nobody else's: it signed itself, and is an anchor
        // that chains to itself.
        assert!(certificate.certifies(&clock_key().expect("the authority's key")));
        certificate::verify(
            &certificate,
            &[],
            std::slice::from_ref(&certificate),
            Some(AUTHORITY_FROM + 1),
        )
        .expect("verified");
    }

    /// The SHA-256 of the world's authority's certificate: what its seed and
    /// its fixed fields make, held to.
    const AUTHORITY_DIGEST: &str =
        "f6dc12224a7612e1391fae04418faf3ff243380712cbe8dc2eba0d4d1a5c8012";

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
            Certificate::read_pem(&world.clock.as_bytes()[..at]).expect("a certificate");
        let key = PrivateKey::read_pem(&world.clock.as_bytes()[at..]).expect("a key");
        assert!(certificate.certifies(&key), "the key is the certificate's");
        // Every server by the name it is asked by, and the address by an
        // address, as the `openssl` command reads them.
        assert_eq!(certificate.dns_names(), clocks[..2]);
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("clock.pem");
        std::fs::write(&path, &world.clock[..at]).expect("written");
        let text = atomos_testkit::run::command("openssl")
            .args(["x509", "-noout", "-ext", "subjectAltName", "-in"])
            .arg(&path)
            .output()
            .expect("openssl runs");
        assert!(text.status.success());
        assert!(
            String::from_utf8_lossy(&text.stdout)
                .contains("DNS:ptbtime1.ptb.de, DNS:clock.example.net, IP Address:10.0.0.123"),
            "{}",
            String::from_utf8_lossy(&text.stdout)
        );
        // Signed by the authority a test image trusts, and valid now.
        let authority =
            Certificate::read_pem(authority().expect("certified").as_bytes()).expect("it");
        let verified = certificate::verify(&certificate, &[], &[authority], None);
        assert!(verified.is_ok(), "{verified:?}: {}", world.clock);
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
    fn the_names_the_resolvers_prove_are_certified_once_and_never_placed() {
        // Quad9's name, which a machine asks 9.9.9.9 to prove over TLS
        // (RFC 7858): in the certificate beside the time server's, once
        // though the time server's list has it too, and nowhere in the
        // zone -- a resolver is asked at its address.
        let world = signed_naming(
            std::time::SystemTime::now(),
            &["ptbtime1.ptb.de".to_owned()],
            &[],
            &[
                "dns.quad9.net".to_owned(),
                "ptbtime1.ptb.de".to_owned(),
                "dns.quad9.net".to_owned(),
            ],
        )
        .expect("signed");
        let certificate = Certificate::read_pem(world.clock.as_bytes()).expect("one");
        assert_eq!(
            certificate.dns_names(),
            ["ptbtime1.ptb.de", "dns.quad9.net"]
        );
        assert!(!world.master.contains("quad9"), "{}", world.master);
        // A world whose resolvers alone are over TLS is certified all the
        // same: the prober serves them with it.
        let now = std::time::SystemTime::now();
        let alone = signed_naming(now, &[], &[], &["dns.quad9.net".to_owned()]).expect("signed");
        assert!(
            alone.clock.contains("-----BEGIN PRIVATE KEY-----"),
            "{}",
            alone.clock
        );
        assert_eq!(alone.zone, signed(now, &[]).expect("signed").zone);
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
        let world = signed_naming(std::time::SystemTime::now(), &[], &names, &[]).expect("signed");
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
            .and_then(|signature| atomos_cryptography::base64::decode(signature).ok())
            .expect("the honest signature");
        let data = broken[0].rsplit(' ').next().expect("its data");
        let last = u8::from_str_radix(&data[data.len() - 2..], 16).expect("hex");
        assert_eq!(last, honest.last().expect("a signature") ^ 0xff);
        // The root zone's records, and the delegated zone's one beside them.
        assert_eq!(served.len(), world.master.lines().count() + 1);
        // And the record the signature covers, as it was.
        assert!(
            served.iter().any(|line| *line
                == format!(
                    "{BOGUS}. {A} 3600 {}",
                    atomos_hexadecimal::encode(atomos_config::expectations::world::FORGED.1)
                )),
            "{}",
            world.zone
        );
        // Its NSEC's signature is the honest one, as it is in the zone file.
        let honest_nsec = atomos_hexadecimal::encode(
            world
                .master
                .lines()
                .find(|line| line.starts_with(&format!("{BOGUS}.\t3600\tIN\tRRSIG\tNSEC ")))
                .and_then(|line| line.rsplit(' ').next())
                .and_then(|signature| atomos_cryptography::base64::decode(signature).ok())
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
        let file = tempfile::Builder::new()
            .prefix("atomos-world-")
            .suffix(".zone")
            .tempfile()
            .expect("a file of the test's own");
        std::fs::write(file.path(), &world.master).expect("a writable temporary directory");
        let out = atomos_testkit::run::command("dnssec-verify")
            .args(["-z", "-o", "."])
            .arg(file.path())
            .output()
            .expect("dnssec-verify runs; the mechanism stage checks that it is installed");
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
