// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: logs built event by event, as
//! a firmware records them, and the Secure Boot databases a log of PCR 7
//! measures.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_attestation::event_log::prediction::{Change, Components, Error, Loaded, SecureBoot};
use atomos_attestation::event_log::replay::Verified;
use atomos_attestation::event_log::variable::Variable;
use atomos_attestation::event_log::{Algorithm, Digest, Event, Kind, Log, Specification};
use atomos_cryptography::digest::{Sha2, tcg_event};
use atomos_image::gpt::Guid;
use atomos_image::signature_list::{
    self, GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE, List, SHA256, Signature, X509,
};
use atomos_image::signed_data::Presented;

/// `TPM_ALG_SHA256`.
pub(crate) const SHA256_BANK: u16 = 0x000B;

/// `TPM_ALG_SHA384`: a second bank, as swtpm's PC TPM has, whose digests a
/// replay of the SHA-256 bank passes over.
pub(crate) const SHA384_BANK: u16 = 0x000C;

/// The owner of every entry a test enrols.
pub(crate) const OWNER: Guid = Guid::stored([0x0a; 16]);

/// The Specification ID event of a PC client's firmware of PFP 1.06 with a
/// SHA-256 and a SHA-384 bank, as edk2 writes it.
pub(crate) fn specification() -> Specification {
    Specification {
        platform_class: 0,
        family_minor: 0,
        family_major: 2,
        revision: 106,
        word_size: 2,
        algorithms: vec![
            Algorithm {
                id: SHA256_BANK,
                size: 32,
            },
            Algorithm {
                id: SHA384_BANK,
                size: 48,
            },
        ],
        vendor: Vec::new(),
    }
}

/// An event of `kind` into `pcr` whose digests are of `data`, as the PFP
/// says most are, in both banks.
pub(crate) fn event(pcr: u32, kind: Kind, data: &[u8]) -> Event {
    measured_as(pcr, kind, data, data)
}

/// An event of `kind` into `pcr` with `data` whose digests are of
/// `measured` in both banks: the separator's error form's of the value 1,
/// an authority's of its entry, or a digest of what its type does not say.
pub(crate) fn measured_as(pcr: u32, kind: Kind, data: &[u8], measured: &[u8]) -> Event {
    Event {
        pcr,
        kind,
        digests: vec![
            Digest {
                algorithm: SHA256_BANK,
                value: tcg_event(Sha2::Sha256, measured),
            },
            Digest {
                algorithm: SHA384_BANK,
                value: tcg_event(Sha2::Sha384, measured),
            },
        ],
        data: data.to_vec(),
    }
}

/// An event of `kind` into `pcr` with `data` whose SHA-256 digest is
/// `digest`, its SHA-384 digest a stand-in: what a firmware records where
/// the data describe what it measured -- an image -- rather than are it,
/// whose digests no reader holds to the data.
pub(crate) fn measuring(pcr: u32, kind: Kind, data: &[u8], digest: [u8; 32]) -> Event {
    Event {
        pcr,
        kind,
        digests: vec![
            Digest {
                algorithm: SHA256_BANK,
                value: digest.to_vec(),
            },
            Digest {
                algorithm: SHA384_BANK,
                value: vec![0x38; 48],
            },
        ],
        data: data.to_vec(),
    }
}

/// An `EV_NO_ACTION` event of `data`, its digests noughts (PFP section
/// 10.4.5).
pub(crate) fn no_action(data: &[u8]) -> Event {
    Event {
        pcr: 0,
        kind: Kind::NoAction,
        digests: vec![
            Digest {
                algorithm: SHA256_BANK,
                value: vec![0; 32],
            },
            Digest {
                algorithm: SHA384_BANK,
                value: vec![0; 48],
            },
        ],
        data: data.to_vec(),
    }
}

/// A log of [`specification`] and `events`.
pub(crate) fn log(events: Vec<Event>) -> Log {
    let mut log = Log::new(specification()).expect("a specification of two banks");
    for event in events {
        log.push(event).expect("an event of the log's banks");
    }
    log
}

/// A signature database of one list of `kind` per entry, each owned by
/// [`OWNER`]: as firmware keeps one list per certificate.
pub(crate) fn database(entries: &[(Guid, &[u8])]) -> Vec<u8> {
    let lists: Vec<List> = entries
        .iter()
        .map(|(kind, data)| List {
            kind: *kind,
            header: Vec::new(),
            size: 16 + data.len(),
            signatures: vec![Signature {
                owner: OWNER,
                data: data.to_vec(),
            }],
        })
        .collect();
    signature_list::bytes(&lists)
}

/// An entry of `data` as an authority's event measures it: its owner,
/// [`OWNER`], then its data.
pub(crate) fn entry(data: &[u8]) -> Vec<u8> {
    let mut entry = OWNER.bytes().to_vec();
    entry.extend(data);
    entry
}

/// The `EV_EFI_VARIABLE_DRIVER_CONFIG` event of PCR 7 that measures `name`
/// of `vendor` holding `data`.
pub(crate) fn configuration(vendor: Guid, name: &str, data: &[u8]) -> Event {
    event(
        7,
        Kind::VariableDriverConfiguration,
        &Variable::new(vendor, name, data.to_vec()).bytes(),
    )
}

/// The `EV_EFI_VARIABLE_AUTHORITY` event of PCR 7 that measures the entry
/// of db holding `data`.
pub(crate) fn authority(data: &[u8]) -> Event {
    event(
        7,
        Kind::VariableAuthority,
        &Variable::new(IMAGE_SECURITY_DATABASE, "db", entry(data)).bytes(),
    )
}

/// A certificate as a test's db holds it: bytes nobody but the test reads.
pub(crate) fn certificate(name: &str) -> Vec<u8> {
    format!("certificate {name}").into_bytes()
}

/// What a machine's start measures under Secure Boot, as edk2 measures it
/// (PFP section 3.3.4.8): `SecureBoot`, PK, KEK, db and dbx, the
/// separators of PCRs 0 to 7, the boot loader in PCR 4 and the authority
/// that verified it, a driver of an option ROM in PCR 2, and a driver of
/// the firmware's own in PCR 0.
pub(crate) struct Start {
    /// `SecureBoot`'s value.
    pub(crate) secure_boot: u8,
    /// PK's content.
    pub(crate) platform_key: Vec<u8>,
    /// KEK's content.
    pub(crate) key_exchange_keys: Vec<u8>,
    /// db's content.
    pub(crate) allowed: Vec<u8>,
    /// dbx's content.
    pub(crate) forbidden: Vec<u8>,
    /// The entries of db the firmware measures as authorities, each its
    /// data.
    pub(crate) authorities: Vec<Vec<u8>>,
}

/// The Authenticode digest of the boot loader of every [`Start`].
pub(crate) const LOADER: [u8; 32] = [0x4c; 32];

/// The Authenticode digest of the option ROM's driver of every [`Start`].
pub(crate) const OPTION_ROM: [u8; 32] = [0x0e; 32];

/// The Authenticode digest of the firmware's own driver of every [`Start`].
pub(crate) const EMBEDDED: [u8; 32] = [0x0f; 32];

impl Start {
    /// A start under Secure Boot of the project's key `key` alone, which
    /// verified the boot loader.
    pub(crate) fn of(key: &[u8]) -> Self {
        Self {
            secure_boot: 1,
            platform_key: database(&[(X509, key)]),
            key_exchange_keys: database(&[(X509, key)]),
            allowed: database(&[(X509, key)]),
            forbidden: database(&[(SHA256, &[0xdd; 32])]),
            authorities: vec![key.to_vec()],
        }
    }

    /// Its log.
    pub(crate) fn log(&self) -> Log {
        let mut events = vec![
            measuring(0, Kind::BootServicesDriver, b"embedded", EMBEDDED),
            configuration(GLOBAL_VARIABLE, "SecureBoot", &[self.secure_boot]),
            configuration(GLOBAL_VARIABLE, "PK", &self.platform_key),
            configuration(GLOBAL_VARIABLE, "KEK", &self.key_exchange_keys),
            configuration(IMAGE_SECURITY_DATABASE, "db", &self.allowed),
            configuration(IMAGE_SECURITY_DATABASE, "dbx", &self.forbidden),
            measuring(2, Kind::BootServicesDriver, b"option rom", OPTION_ROM),
        ];
        events.extend((0..8).map(|pcr| event(pcr, Kind::Separator, &[0; 4])));
        events.extend(self.authorities.iter().map(|data| authority(data)));
        events.push(measuring(
            4,
            Kind::BootServicesApplication,
            b"loader",
            LOADER,
        ));
        log(events)
    }
}

/// `events` with the one at `at` of `kind`, and of `data` where given: a
/// log forged from a firmware's own events, each digest kept, so that its
/// replay is the TPM's and only its types, and its data where the new
/// type's digest is not of them, lie.
pub(crate) fn relabelled(events: &[Event], at: usize, kind: Kind, data: Option<&[u8]>) -> Log {
    let mut forged = events.to_vec();
    forged[at].kind = kind;
    if let Some(data) = data {
        forged[at].data = data.to_vec();
    }
    log(forged)
}

/// Every PCR the PFP allots the firmware (its table 1).
pub(crate) const ALLOTTED: [u32; 18] =
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 23];

/// `log` held to the values it yields itself, of every PCR the PFP allots:
/// as a TPM that read them would hold it, for the tests whose subject is
/// what follows verification.
pub(crate) fn verified(log: &Log) -> Verified<'_> {
    let pcrs = log.replay().expect("a log of the SHA-256 bank");
    let read: Vec<(u32, [u8; 32])> = ALLOTTED
        .iter()
        .map(|pcr| (*pcr, pcrs.value(*pcr).expect("an allotted PCR")))
        .collect();
    log.verify(&read)
        .expect("a log that holds to its own values")
}

/// What a test asks of a log once verified ([`verified`]).
pub(crate) trait HeldToItself {
    /// [`Verified::predicted`] of the log held to itself, Secure Boot's
    /// state kept.
    fn predicted(&self, changes: &[Change], components: Components) -> Result<[u8; 32], Error>;
    /// [`Verified::predicted`] of the log held to itself, Secure Boot
    /// switched on and the next start loading `loaded`.
    fn switched_on(&self, changes: &[Change], loaded: &[Presented]) -> Result<[u8; 32], Error>;
    /// [`Verified::loaded`] of the log held to itself.
    fn loaded(&self) -> Result<Vec<Loaded>, Error>;
}

impl HeldToItself for Log {
    fn predicted(&self, changes: &[Change], components: Components) -> Result<[u8; 32], Error> {
        verified(self).predicted(changes, components, SecureBoot::Kept)
    }

    fn switched_on(&self, changes: &[Change], loaded: &[Presented]) -> Result<[u8; 32], Error> {
        verified(self).predicted(
            changes,
            Components::Unknown,
            SecureBoot::SwitchedOn { loaded },
        )
    }

    fn loaded(&self) -> Result<Vec<Loaded>, Error> {
        verified(self).loaded()
    }
}

/// PCR 7 as `log` yields it.
pub(crate) fn pcr_7(log: &Log) -> [u8; 32] {
    log.replay()
        .expect("a log of the SHA-256 bank")
        .value(7)
        .expect("PCR 7 is the firmware's")
}

/// The PCRs of a recorded start's `.pcrs`, a line `<PCR> <value>` each,
/// each with its value.
pub(crate) fn pcrs(text: &str) -> Vec<(u32, [u8; 32])> {
    text.lines()
        .map(|line| {
            let (pcr, value) = line.split_once(' ').expect("a PCR and its value");
            let bytes: [u8; 32] =
                atomos_hexadecimal::decode(value).expect("32 bytes as hexadecimal");
            (pcr.parse().expect("a PCR's number"), bytes)
        })
        .collect()
}
