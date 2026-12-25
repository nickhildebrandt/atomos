// SPDX-License-Identifier: Apache-2.0

//! What identifies a TPM and what it was made as, asked by the commands of
//! [`super::commands`] for the capture: the keys the privacy check refuses
//! in an archive, and the fixed properties the `tpm` topic keeps.
//!
//! **The keys.** An endorsement key is the TPM's for its life, and its
//! certificate names the TPM's maker and the chip; no archive may hold it
//! (decision 0263's capture). It is read the way `tpm2_createek` reads it:
//! `TPM2_CreatePrimary` under `TPM_RH_ENDORSEMENT` with the default
//! template -- the TCG EK Credential Profile 2.5's L-1 (RSA 2048) and L-2
//! (NIST P-256) -- gives the same key every time, persisted or not; the
//! object is flushed at once, and nothing of the TPM is written. The
//! storage root key's public half is the file `systemd-tpm2-setup` writes;
//! [`read`] reads it, and a response's, to its unique part: an RSA key's
//! modulus, an ECC key's point.
//!
//! **The properties.** [`fixed_properties`] asks the TPM what it was made
//! as -- its maker, its family and its firmware's version -- by one
//! `TPM2_GetCapability`, and keeps nothing of the properties that say
//! what was done with it.

use std::fmt::Write as _;
use std::io::{Read, Write};

use super::commands::{self, ENDORSEMENT};
use super::{Error, Reader, error_number};

/// The public half of the storage root key, as `systemd-tpm2-setup`
/// writes it.
pub const STORAGE_ROOT_KEY: &str = "/run/systemd/tpm2-srk-public-key.tpm2b_public";

/// The policy every default endorsement key carries, `PolicySecret` of the
/// endorsement hierarchy (the EK Credential Profile's policy A).
pub const POLICY_A: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
];

/// `TPM_ALG_RSA`.
const RSA: u16 = 0x0001;
/// `TPM_ALG_ECC`.
const ECC: u16 = 0x0023;
/// `TPM_ALG_NULL`.
const NULL: u16 = 0x0010;
/// `TPM_ALG_ECDAA`, the one scheme with a count after its hash.
const ECDAA: u16 = 0x001a;
/// `TPM_ALG_RSAES`, the one scheme with nothing after it.
const RSAES: u16 = 0x0015;

/// One of the TCG's default endorsement key templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Template {
    /// L-1: RSA 2048, AES-128 CFB.
    Rsa,
    /// L-2: NIST P-256, AES-128 CFB.
    Ecc,
}

impl Template {
    /// The template, a `TPMT_PUBLIC`.
    #[must_use]
    pub fn public(self) -> Vec<u8> {
        let mut public = Vec::new();
        let (kind, unique): (u16, &[u8]) = match self {
            Self::Rsa => (RSA, &[0x01, 0x00]),
            Self::Ecc => (ECC, &[]),
        };
        public.extend(kind.to_be_bytes());
        // nameAlg SHA-256; fixedTPM, fixedParent, sensitiveDataOrigin,
        // adminWithPolicy, restricted, decrypt.
        public.extend([0x00, 0x0b, 0x00, 0x03, 0x00, 0xb2, 0x00, 0x20]);
        public.extend(POLICY_A);
        // AES, 128 bits, CFB; no scheme.
        public.extend([0x00, 0x06, 0x00, 0x80, 0x00, 0x43, 0x00, 0x10]);
        match self {
            Self::Rsa => {
                // 2048 bits, the default exponent, a modulus of 256 noughts.
                public.extend([0x08, 0x00, 0x00, 0x00, 0x00, 0x00]);
                public.extend(unique);
                public.extend([0_u8; 256]);
            }
            Self::Ecc => {
                // NIST P-256, no KDF, a point of two noughts of 32 bytes.
                public.extend([0x00, 0x03, 0x00, 0x10]);
                for _ in 0..2 {
                    public.extend([0x00, 0x20]);
                    public.extend([0_u8; 32]);
                }
            }
        }
        public
    }
}

/// A scheme read past: its algorithm and the details it has.
fn scheme(reader: &mut Reader<'_>, what: &'static str) -> Result<(), Error> {
    match reader.u16(what)? {
        NULL | RSAES => {}
        ECDAA => {
            reader.take(4, what)?;
        }
        _ => {
            reader.take(2, what)?;
        }
    }
    Ok(())
}

/// A `TPM2B_PUBLIC` read to its unique part: an RSA key's modulus, an ECC
/// key's point, its two coordinates one after the other.
///
/// # Errors
///
/// [`Error::Short`] where the structure ends early, [`Error::Algorithm`]
/// for a key of another kind.
pub fn read(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    unique(Reader { bytes }.sized("public area")?)
}

/// A `TPMT_PUBLIC` read to its unique part (as [`read`]).
fn unique(public: &[u8]) -> Result<Vec<u8>, Error> {
    let mut reader = Reader { bytes: public };
    let kind = reader.u16("type")?;
    reader.take(6, "name algorithm and attributes")?;
    reader.sized("policy")?;
    if reader.u16("symmetric algorithm")? != NULL {
        reader.take(4, "symmetric key size and mode")?;
    }
    scheme(&mut reader, "scheme")?;
    match kind {
        RSA => {
            reader.take(6, "key size and exponent")?;
            Ok(reader.sized("modulus")?.to_vec())
        }
        ECC => {
            reader.take(2, "curve")?;
            scheme(&mut reader, "key derivation")?;
            let mut point = reader.sized("point's x")?.to_vec();
            point.extend(reader.sized("point's y")?);
            Ok(point)
        }
        other => Err(Error::Algorithm(other)),
    }
}

/// The endorsement key of `template` made on `device`: its unique part.
/// The object is flushed once it is read.
///
/// # Errors
///
/// [`Error`] where the TPM could not be asked, refused, or answered what
/// does not read.
pub fn endorsement_key(
    device: &mut (impl Read + Write + ?Sized),
    template: Template,
) -> Result<Vec<u8>, Error> {
    let object = commands::create_primary(device, ENDORSEMENT, &template.public())?;
    let key = unique(&object.public);
    commands::flushed(device, object.handle)?;
    key
}

/// `TPM_RC_ASYMMETRIC` and `TPM_RC_CURVE`, by their format-1 numbers: the
/// chip has no ECC, or not the curve asked for.
const NO_CURVE: [u32; 2] = [0x001, 0x026];

/// The machine's endorsement keys made on `device`: the RSA key every TPM
/// makes, and the ECC key where the chip has P-256.
///
/// # Errors
///
/// [`Error`] where a key was not made and read, but for a chip that has no
/// P-256: the check would not know what to look for.
pub fn endorsement_keys(device: &mut (impl Read + Write + ?Sized)) -> Result<Vec<Vec<u8>>, Error> {
    let mut keys = vec![endorsement_key(device, Template::Rsa)?];
    match endorsement_key(device, Template::Ecc) {
        Ok(key) => keys.push(key),
        Err(Error::Refused { code, .. })
            if error_number(code).is_some_and(|number| NO_CURVE.contains(&number)) => {}
        Err(error) => return Err(error),
    }
    Ok(keys)
}

/// `PT_FIXED`: the first of the properties a TPM is made with, its maker,
/// its family, its firmware's version and its limits (TPM 2.0 Part 2,
/// 6.13); `PT_VAR`, the first of those that change, follows them.
pub const FIXED: u32 = 0x0000_0100;

/// `PT_VAR`.
pub const VARIABLE: u32 = 0x0000_0200;

/// How many properties are asked for: more than `PT_FIXED` has.
pub const MOST_PROPERTIES: u32 = 128;

/// The fixed properties' names, from `PT_FIXED` on, TPM 2.0 Part 2's
/// `TPM_PT_*` without its prefix.
pub const FIXED_NAMES: [&str; 13] = [
    "FAMILY_INDICATOR",
    "LEVEL",
    "REVISION",
    "DAY_OF_YEAR",
    "YEAR",
    "MANUFACTURER",
    "VENDOR_STRING_1",
    "VENDOR_STRING_2",
    "VENDOR_STRING_3",
    "VENDOR_STRING_4",
    "VENDOR_TPM_TYPE",
    "FIRMWARE_VERSION_1",
    "FIRMWARE_VERSION_2",
];

/// A TPM's fixed properties: its answer, and each property by its tag
/// with its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Properties {
    /// What followed the response's header, as the TPM laid it out (a
    /// `TPMS_CAPABILITY_DATA` after its `moreData`), but holding the fixed
    /// properties alone: a TPM answers a count from `PT_FIXED` on into
    /// `PT_VAR`, whose lockout counter, permanent flags and audit counters
    /// say what was done with the TPM, not what it is. Its `moreData` is
    /// the TPM's where every property it gave was fixed, and nought where
    /// the fixed ones ended within the answer.
    pub answer: Vec<u8>,
    /// Each fixed property, its tag and its value.
    pub values: Vec<(u32, u32)>,
}

impl Properties {
    /// A line each: the property's name -- its tag in hexadecimal where it
    /// has none here --, its value in hexadecimal, and its four bytes as
    /// text where they are printable ASCII, a maker's or a vendor's string,
    /// its noughts left off.
    #[must_use]
    pub fn table(&self) -> String {
        let mut table = String::new();
        for (tag, value) in &self.values {
            let name = tag
                .checked_sub(FIXED)
                .and_then(|index| FIXED_NAMES.get(usize::try_from(index).ok()?))
                .map_or_else(|| format!("{tag:#010x}"), |name| (*name).to_owned());
            let bytes = value.to_be_bytes();
            let text: String = bytes
                .iter()
                .filter(|byte| **byte != 0)
                .map(|byte| char::from(*byte))
                .collect();
            let printable = !text.is_empty()
                && text
                    .chars()
                    .all(|character| character.is_ascii_graphic() || character == ' ');
            let shown = if printable { text.as_str() } else { "-" };
            // Writing to a string cannot fail.
            let _ = writeln!(table, "{name}\t{value:#010x}\t{shown}");
        }
        table
    }
}

/// The fixed properties of the TPM on `device`, asked in one
/// `TPM2_GetCapability`; those of `PT_VAR` and after it, which an answer
/// may hold besides, left out.
///
/// # Errors
///
/// [`Error`] where the TPM could not be asked, refused, or answered what
/// does not read.
pub fn fixed_properties(device: &mut (impl Read + Write + ?Sized)) -> Result<Properties, Error> {
    let listed = commands::properties(device, FIXED, MOST_PROPERTIES)?;
    let values: Vec<(u32, u32)> = listed
        .values
        .iter()
        .copied()
        .filter(|(tag, _)| (FIXED..VARIABLE).contains(tag))
        .collect();
    let ended = values.len() < listed.values.len();
    let mut kept = vec![u8::from(listed.more && !ended)];
    kept.extend(commands::PROPERTIES.to_be_bytes());
    kept.extend(
        u32::try_from(values.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for (tag, value) in &values {
        kept.extend(tag.to_be_bytes());
        kept.extend(value.to_be_bytes());
    }
    Ok(Properties {
        answer: kept,
        values,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};

    use super::{Properties, Template, endorsement_key, endorsement_keys, fixed_properties, read};
    use crate::tpm::commands::PROPERTIES;
    use crate::tpm::{Error, MOST_RESPONSE, flush};

    /// A TPM that answers each command written with the next response
    /// given, and keeps what it was written.
    pub(crate) struct Scripted {
        pub(crate) responses: Vec<Vec<u8>>,
        pub(crate) written: Vec<Vec<u8>>,
    }

    impl Write for Scripted {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.push(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for Scripted {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            if self.responses.is_empty() {
                return Err(std::io::Error::other("no response"));
            }
            let response = self.responses.remove(0);
            into[..response.len()].copy_from_slice(&response);
            Ok(response.len())
        }
    }

    /// A response of `code` without an authorization area, as
    /// `TPM2_GetCapability`'s, `TPM2_FlushContext`'s and every refusal
    /// are (TPM 2.0 Part 1, 18.8), with `body`.
    pub(crate) fn response(code: u32, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0x80, 0x01];
        bytes.extend(u32::try_from(body.len() + 10).expect("small").to_be_bytes());
        bytes.extend(code.to_be_bytes());
        bytes.extend(body);
        bytes
    }

    /// `TPM2_CreatePrimary`'s answer of the object `handle` whose
    /// `TPMT_PUBLIC` is `public`, as TPM 2.0 Part 3, 24.1, lays it out:
    /// the handle, the parameters' size, the public area, empty creation
    /// data and hash, a ticket of no digest and the object's Name.
    pub(crate) fn created_primary(handle: u32, public: &[u8]) -> Vec<u8> {
        let mut parameters = sized(public);
        parameters.extend([0x00, 0x00, 0x00, 0x00]);
        parameters.extend([0x80, 0x21, 0x40, 0x00, 0x00, 0x0b, 0x00, 0x00]);
        parameters.extend(sized(&crate::tpm::commands::name(public)));
        let mut bytes = vec![0x80, 0x02];
        bytes.extend(
            u32::try_from(10 + 4 + 4 + parameters.len())
                .expect("small")
                .to_be_bytes(),
        );
        bytes.extend(0_u32.to_be_bytes());
        bytes.extend(handle.to_be_bytes());
        bytes.extend(
            u32::try_from(parameters.len())
                .expect("small")
                .to_be_bytes(),
        );
        bytes.extend(parameters);
        bytes
    }

    /// `public` as a `TPM2B_PUBLIC`.
    fn sized(public: &[u8]) -> Vec<u8> {
        let mut bytes = u16::try_from(public.len())
            .expect("small")
            .to_be_bytes()
            .to_vec();
        bytes.extend(public);
        bytes
    }

    /// The template of `template` as the TPM answers it: its unique part
    /// filled with `fill`.
    fn made(template: Template, fill: u8) -> Vec<u8> {
        let mut public = template.public();
        let unique = match template {
            Template::Rsa => 256,
            Template::Ecc => 2 * 32 + 2,
        };
        let length = public.len();
        for byte in &mut public[length - unique..] {
            if *byte == 0 {
                *byte = fill;
            }
        }
        if template == Template::Ecc {
            // The y coordinate's size, which the fill took.
            let at = length - 32 - 2;
            public[at..at + 2].copy_from_slice(&[0x00, 0x20]);
        }
        public
    }

    /// The command that makes the endorsement key of `template`:
    /// `TPM2_CreatePrimary` under the endorsement hierarchy, by its empty
    /// password, of the template.
    fn create_primary(template: Template) -> Vec<u8> {
        let mut command = vec![0x80, 0x02];
        let mut body = Vec::new();
        // TPM_RH_ENDORSEMENT.
        body.extend(0x4000_000b_u32.to_be_bytes());
        // One password session (TPM_RS_PW), an empty nonce, the session
        // kept, the empty password.
        body.extend(9_u32.to_be_bytes());
        body.extend(0x4000_0009_u32.to_be_bytes());
        body.extend([0x00, 0x00, 0x01, 0x00, 0x00]);
        // inSensitive: no user authorisation, no data.
        body.extend([0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);
        body.extend(sized(&template.public()));
        // outsideInfo empty, no PCRs.
        body.extend([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        command.extend(u32::try_from(body.len() + 10).expect("small").to_be_bytes());
        command.extend(0x0000_0131_u32.to_be_bytes());
        command.extend(body);
        command
    }

    #[test]
    fn the_rsa_template_is_the_tcg_s_default_l_1_and_its_command_is_create_primary() {
        let public = Template::Rsa.public();
        assert_eq!(public.len(), 2 + 2 + 4 + 2 + 32 + 6 + 2 + 2 + 4 + 2 + 256);
        assert_eq!(
            &public[..8],
            [0x00, 0x01, 0x00, 0x0b, 0x00, 0x03, 0x00, 0xb2]
        );
        let mut tpm = Scripted {
            responses: vec![
                created_primary(0x8000_0001, &made(Template::Rsa, 1)),
                response(0, &[]),
            ],
            written: Vec::new(),
        };
        endorsement_key(&mut tpm, Template::Rsa).expect("made");
        assert_eq!(tpm.written[0], create_primary(Template::Rsa));
        assert_eq!(
            tpm.written[1],
            [
                0x80, 0x01, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x01, 0x65, 0x80, 0x00, 0x00, 0x01
            ]
        );
        assert_eq!(flush(0x8000_0001), tpm.written[1]);
        // The template reads as an RSA key of a modulus of 256 noughts.
        assert_eq!(read(&sized(&public)).expect("reads"), vec![0; 256]);
        let ecc = Template::Ecc.public();
        assert_eq!(read(&sized(&ecc)).expect("reads"), vec![0; 64]);
    }

    #[test]
    fn an_endorsement_key_is_made_read_and_flushed() {
        for (template, length) in [(Template::Rsa, 256), (Template::Ecc, 64)] {
            let mut tpm = Scripted {
                responses: vec![
                    created_primary(0x8000_0002, &made(template, 0xa5)),
                    response(0, &[]),
                ],
                written: Vec::new(),
            };
            let key = endorsement_key(&mut tpm, template).expect("made");
            assert_eq!(key, vec![0xa5; length], "{template:?}");
            assert_eq!(tpm.written, [create_primary(template), flush(0x8000_0002)]);
        }
    }

    /// The responses of a key of `template` made as handle `handle` and
    /// flushed.
    fn made_and_flushed(template: Template, handle: u32, fill: u8) -> [Vec<u8>; 2] {
        [
            created_primary(handle, &made(template, fill)),
            response(0, &[]),
        ]
    }

    #[test]
    fn both_keys_are_made_where_the_chip_has_p_256_and_the_rsa_key_alone_where_not() {
        let mut responses = made_and_flushed(Template::Rsa, 0x8000_0000, 1).to_vec();
        responses.extend(made_and_flushed(Template::Ecc, 0x8000_0001, 2));
        let mut tpm = Scripted {
            responses,
            written: Vec::new(),
        };
        assert_eq!(
            endorsement_keys(&mut tpm).expect("made"),
            [vec![1; 256], vec![2; 64]]
        );
        let mut responses = made_and_flushed(Template::Rsa, 0x8000_0000, 1).to_vec();
        // TPM_RC_CURVE: the chip has no P-256.
        responses.push(response(0x2e6, &[]));
        let mut tpm = Scripted {
            responses,
            written: Vec::new(),
        };
        assert_eq!(endorsement_keys(&mut tpm).expect("made"), [vec![1; 256]]);
        // TPM_RC_ASYMMETRIC: the chip has no ECC at all.
        let mut responses = made_and_flushed(Template::Rsa, 0x8000_0000, 1).to_vec();
        responses.push(response(0x2c1, &[]));
        let mut tpm = Scripted {
            responses,
            written: Vec::new(),
        };
        assert_eq!(endorsement_keys(&mut tpm).expect("made"), [vec![1; 256]]);
        // Any other refusal of the ECC key leaves the check without it,
        // and is said; so is one of format 0 whose number looks alike.
        for code in [0x101, 0x126] {
            let mut responses = made_and_flushed(Template::Rsa, 0x8000_0000, 1).to_vec();
            responses.push(response(code, &[]));
            let mut tpm = Scripted {
                responses,
                written: Vec::new(),
            };
            assert!(
                matches!(
                    endorsement_keys(&mut tpm),
                    Err(Error::Refused { command: "TPM2_CreatePrimary", code: said }) if said == code
                ),
                "{code:#x}"
            );
        }
        let mut tpm = Scripted {
            responses: vec![response(0x9a2, &[])],
            written: Vec::new(),
        };
        assert!(endorsement_keys(&mut tpm).is_err());
    }

    #[test]
    fn a_refusal_or_an_answer_that_does_not_read_is_said() {
        let mut tpm = Scripted {
            responses: vec![response(0x9a2, &[])],
            written: Vec::new(),
        };
        let refused = endorsement_key(&mut tpm, Template::Rsa).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the TPM refused TPM2_CreatePrimary with code 0x9a2"
        );
        let mut tpm = Scripted {
            responses: vec![vec![0x80, 0x01, 0x00]],
            written: Vec::new(),
        };
        assert!(matches!(
            endorsement_key(&mut tpm, Template::Rsa),
            Err(Error::Short("header"))
        ));
        let mut tpm = Scripted {
            responses: Vec::new(),
            written: Vec::new(),
        };
        assert!(matches!(
            endorsement_key(&mut tpm, Template::Ecc),
            Err(Error::Reached(_))
        ));
        // A key made and then not flushed is said, its key not handed on.
        let mut tpm = Scripted {
            responses: vec![
                created_primary(0x8000_0003, &made(Template::Rsa, 1)),
                response(0x101, &[]),
            ],
            written: Vec::new(),
        };
        assert!(matches!(
            endorsement_key(&mut tpm, Template::Rsa),
            Err(Error::Refused {
                command: "TPM2_FlushContext",
                code: 0x101
            })
        ));
        // A key made whose public area is no key is flushed all the same,
        // and said.
        let mut tpm = Scripted {
            responses: vec![
                created_primary(0x8000_0004, &[0x00, 0x08]),
                response(0, &[]),
            ],
            written: Vec::new(),
        };
        assert!(matches!(
            endorsement_key(&mut tpm, Template::Rsa),
            Err(Error::Short("name algorithm and attributes"))
        ));
        assert_eq!(tpm.written[1], flush(0x8000_0004));
        assert_eq!(MOST_RESPONSE, 4_096);
    }

    #[test]
    fn a_public_area_that_ends_early_or_is_no_key_is_refused_by_name() {
        assert!(matches!(read(&[]), Err(Error::Short("public area"))));
        let public = Template::Rsa.public();
        assert!(matches!(
            read(&sized(&public[..public.len() - 1])),
            Err(Error::Short("modulus"))
        ));
        let mut keyed_hash = public.clone();
        keyed_hash[..2].copy_from_slice(&[0x00, 0x08]);
        let refused = read(&sized(&keyed_hash)).expect_err("no key");
        assert_eq!(
            refused.to_string(),
            "the key is of algorithm 0x0008, neither RSA nor ECC"
        );
        // A scheme with a hash, one with a count after it, and a symmetric
        // algorithm of none.
        let mut signing = Template::Ecc.public();
        signing.splice(42..50, [0x00, 0x10, 0x00, 0x18, 0x00, 0x0b]);
        assert_eq!(read(&sized(&signing)).expect("reads"), vec![0; 64]);
        let mut anonymous = Template::Ecc.public();
        anonymous.splice(42..50, [0x00, 0x10, 0x00, 0x1a, 0x00, 0x0b, 0x00, 0x01]);
        assert_eq!(read(&sized(&anonymous)).expect("reads"), vec![0; 64]);
        let mut decrypting = Template::Rsa.public();
        decrypting.splice(48..50, [0x00, 0x15]);
        assert_eq!(read(&sized(&decrypting)).expect("reads"), vec![0; 256]);
        assert!(matches!(
            read(&sized(&Template::Ecc.public()[..60])),
            Err(Error::Short("point's x"))
        ));
    }

    #[test]
    fn the_fixed_properties_are_asked_in_one_command_and_said_a_line_each() {
        let mut body = vec![0];
        body.extend(6_u32.to_be_bytes());
        body.extend(4_u32.to_be_bytes());
        for (tag, value) in [
            (0x105_u32, 0x4946_5800_u32),
            (0x10b, 0x0007_0055),
            (0x12e, 7),
            (0x200, 1),
        ] {
            body.extend(tag.to_be_bytes());
            body.extend(value.to_be_bytes());
        }
        let mut tpm = Scripted {
            responses: vec![response(0, &body)],
            written: Vec::new(),
        };
        let properties = fixed_properties(&mut tpm).expect("asked");
        // TPM2_GetCapability of the TPM's properties, 128 of them from
        // PT_FIXED on, without sessions.
        let mut asked = vec![0x80, 0x01, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x01, 0x7a];
        asked.extend(PROPERTIES.to_be_bytes());
        asked.extend(0x100_u32.to_be_bytes());
        asked.extend(128_u32.to_be_bytes());
        assert_eq!(tpm.written, [asked]);
        // The answer kept as the TPM laid it out, the variable property
        // taken out of it and its count, and no more to come.
        let mut fixed = vec![0];
        fixed.extend(6_u32.to_be_bytes());
        fixed.extend(3_u32.to_be_bytes());
        fixed.extend(&body[9..9 + 3 * 8]);
        assert_eq!(properties.answer, fixed);
        // A TPM that gave fixed properties alone and has more: its own
        // `moreData`.
        let mut more = vec![1];
        more.extend(6_u32.to_be_bytes());
        more.extend(1_u32.to_be_bytes());
        more.extend(0x105_u32.to_be_bytes());
        more.extend(0x4946_5800_u32.to_be_bytes());
        let mut tpm = Scripted {
            responses: vec![response(0, &more)],
            written: Vec::new(),
        };
        assert_eq!(fixed_properties(&mut tpm).expect("asked").answer, more);
        assert_eq!(
            properties.values,
            [(0x105, 0x4946_5800), (0x10b, 0x0007_0055), (0x12e, 7)]
        );
        assert_eq!(
            properties.table(),
            "MANUFACTURER\t0x49465800\tIFX\nFIRMWARE_VERSION_1\t0x00070055\t-\n0x0000012e\t0x00000007\t-\n"
        );
        assert_eq!(
            Properties {
                answer: Vec::new(),
                values: vec![(0x0ff, 0)]
            }
            .table(),
            "0x000000ff\t0x00000000\t-\n"
        );
        // An answer that ends before a property it counts, or inside one.
        let mut tpm = Scripted {
            responses: vec![response(0, &body[..body.len() - 2])],
            written: Vec::new(),
        };
        assert!(matches!(
            fixed_properties(&mut tpm),
            Err(Error::Short("property's value"))
        ));
        let mut tpm = Scripted {
            responses: vec![response(0, &body[..9])],
            written: Vec::new(),
        };
        assert!(matches!(
            fixed_properties(&mut tpm),
            Err(Error::Short("property"))
        ));
    }
}
