// SPDX-License-Identifier: Apache-2.0

//! The commands the harness sends a TPM. The keys that identify it, read
//! for the privacy check: its endorsement keys, made again from the
//! endorsement hierarchy's seed by the TCG's default templates, and the
//! storage root key systemd keeps the public half of.
//!
//! An endorsement key is the TPM's for its life, and its certificate names
//! the TPM's maker and the chip; no archive may hold it (decision 0263's
//! capture). It is read the way `tpm2_createek` reads it: `TPM2_CreatePrimary`
//! under `TPM_RH_ENDORSEMENT` with the default template -- the TCG EK
//! Credential Profile 2.5's L-1 (RSA 2048) and L-2 (NIST P-256), as
//! `atomos-attestation` writes them -- gives the same key
//! every time, persisted or not; the object is flushed at
//! once, and nothing of the TPM is written. The commands go through the
//! kernel's resource manager, `/dev/tpmrm0`, as plain writes and reads:
//! one command a write, its response a read (TPM 2.0 Library, Part 3).
//!
//! [`fixed_properties`] asks the TPM what it was made as -- its maker, its
//! family and its firmware's version -- by `TPM2_GetCapability`, for the
//! `tpm` capture.
//!
//! [`read`] reads a `TPM2B_PUBLIC` -- a response's or the file
//! `systemd-tpm2-setup` writes -- to its unique part: an RSA key's modulus,
//! an ECC key's point. The public area within is read by the one reader of
//! the structure atomos has, `atomos-attestation`'s (the coordinator's
//! ruling coretech-r3).

use std::fmt::Write as _;
use std::io::{Read, Write};

use atomos_attestation::Malformed;
use atomos_attestation::endorsement::Template;
use atomos_attestation::public::{KEYED_HASH, Parameters, Public, SYMMETRIC_CIPHER};

/// The resource manager's device.
pub const DEVICE: &str = "/dev/tpmrm0";

/// The public half of the storage root key, as `systemd-tpm2-setup`
/// writes it.
pub const STORAGE_ROOT_KEY: &str = "/run/systemd/tpm2-srk-public-key.tpm2b_public";

/// The most a response is: the TPM's own `MAX_RESPONSE_SIZE` on every
/// chip that exists.
pub const MOST_RESPONSE: usize = 4_096;

/// `TPM2_CreatePrimary` of `template` under the endorsement hierarchy,
/// authorised by its empty password.
#[must_use]
pub fn create_primary(template: Template) -> Vec<u8> {
    let template = template.marshalled();
    let mut body = Vec::new();
    // TPM_RH_ENDORSEMENT.
    body.extend(0x4000_000b_u32.to_be_bytes());
    // One password session (TPM_RS_PW), empty nonce, no attributes,
    // the empty password.
    body.extend(9_u32.to_be_bytes());
    body.extend(0x4000_0009_u32.to_be_bytes());
    body.extend([0x00, 0x00, 0x00, 0x00, 0x00]);
    // inSensitive: no user authorisation, no data.
    body.extend([0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);
    body.extend(sized(&template));
    // outsideInfo empty, no PCRs.
    body.extend([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    framed(0x8002, 0x0000_0131, &body)
}

/// `TPM2_FlushContext` of `handle`.
#[must_use]
pub fn flush(handle: u32) -> Vec<u8> {
    framed(0x8001, 0x0000_0165, &handle.to_be_bytes())
}

/// `bytes` behind its size as 16 bits.
fn sized(bytes: &[u8]) -> Vec<u8> {
    let mut sized = u16::try_from(bytes.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes()
        .to_vec();
    sized.extend(bytes);
    sized
}

/// A command of `tag` and `code` with `body`.
fn framed(tag: u16, code: u32, body: &[u8]) -> Vec<u8> {
    let size = u32::try_from(body.len() + 10).unwrap_or(u32::MAX);
    let mut command = tag.to_be_bytes().to_vec();
    command.extend(size.to_be_bytes());
    command.extend(code.to_be_bytes());
    command.extend(body);
    command
}

/// Why a key was not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The device could not be written or read.
    #[error("the TPM could not be asked")]
    Reached(#[source] std::io::Error),
    /// The TPM answered with an error code.
    #[error("the TPM refused {command} with code {code:#x}")]
    Refused {
        /// The command.
        command: &'static str,
        /// `TPM_RC`.
        code: u32,
    },
    /// What was read is not what the format says.
    #[error("the TPM's answer ends before its {0}")]
    Short(&'static str),
    /// The public area within is no `TPMT_PUBLIC`.
    #[error("the TPM's public area does not read")]
    Structure(#[from] Malformed),
    /// A key of a kind no endorsement key is.
    #[error("the key is of algorithm {0:#06x}, neither RSA nor ECC")]
    Algorithm(u16),
}

/// What a reader has read of a TPM structure.
struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    /// The next `count` bytes, said as `what` where they are missing.
    fn take(&mut self, count: usize, what: &'static str) -> Result<&'a [u8], Error> {
        if self.bytes.len() < count {
            return Err(Error::Short(what));
        }
        let (taken, rest) = self.bytes.split_at(count);
        self.bytes = rest;
        Ok(taken)
    }

    /// The next 16 bits.
    fn u16(&mut self, what: &'static str) -> Result<u16, Error> {
        let taken = self.take(2, what)?;
        Ok(u16::from_be_bytes([taken[0], taken[1]]))
    }

    /// The next 32 bits.
    fn u32(&mut self, what: &'static str) -> Result<u32, Error> {
        let taken = self.take(4, what)?;
        Ok(u32::from_be_bytes([taken[0], taken[1], taken[2], taken[3]]))
    }

    /// The next sized buffer, a `TPM2B`.
    fn sized(&mut self, what: &'static str) -> Result<&'a [u8], Error> {
        let size = self.u16(what)?;
        self.take(usize::from(size), what)
    }
}

/// A `TPM2B_PUBLIC` read to its unique part: an RSA key's modulus, an ECC
/// key's point, its two coordinates one after the other.
///
/// # Errors
///
/// [`Error::Short`] where the response ends before its size or its area,
/// [`Error::Structure`] where the area is no `TPMT_PUBLIC`,
/// [`Error::Algorithm`] for a key of another kind.
pub fn read(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut cursor = Cursor { bytes };
    match Public::read(cursor.sized("public area")?)?.parameters {
        Parameters::Rsa { modulus, .. } => Ok(modulus),
        Parameters::Ecc { mut x, y, .. } => {
            x.extend(y);
            Ok(x)
        }
        Parameters::KeyedHash { .. } => Err(Error::Algorithm(KEYED_HASH)),
        Parameters::SymmetricCipher { .. } => Err(Error::Algorithm(SYMMETRIC_CIPHER)),
    }
}

/// `command` written to `device` and its response read: what follows the
/// response's header.
fn asked<'a>(
    device: &mut (impl Read + Write),
    command: &[u8],
    named: &'static str,
    response: &'a mut [u8; MOST_RESPONSE],
) -> Result<&'a [u8], Error> {
    device.write_all(command).map_err(Error::Reached)?;
    let length = device.read(response).map_err(Error::Reached)?;
    let mut cursor = Cursor {
        bytes: &response[..length],
    };
    cursor.take(6, "header")?;
    match cursor.u32("response code")? {
        0 => Ok(cursor.bytes),
        code => Err(Error::Refused {
            command: named,
            code,
        }),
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
    device: &mut (impl Read + Write),
    template: Template,
) -> Result<Vec<u8>, Error> {
    let mut response = [0_u8; MOST_RESPONSE];
    let answer = asked(
        device,
        &create_primary(template),
        "TPM2_CreatePrimary",
        &mut response,
    )?;
    let mut cursor = Cursor { bytes: answer };
    let handle = cursor.u32("object handle")?;
    cursor.take(4, "parameter size")?;
    let key = read(cursor.bytes);
    let mut flushed = [0_u8; MOST_RESPONSE];
    asked(device, &flush(handle), "TPM2_FlushContext", &mut flushed)?;
    key
}

/// `TPM_CAP_TPM_PROPERTIES`.
pub const PROPERTIES: u32 = 0x0000_0006;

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

/// `TPM2_GetCapability` of `count` properties of `capability` from
/// `property`.
#[must_use]
pub fn capability(capability: u32, property: u32, count: u32) -> Vec<u8> {
    let mut body = capability.to_be_bytes().to_vec();
    body.extend(property.to_be_bytes());
    body.extend(count.to_be_bytes());
    framed(0x8001, 0x0000_017a, &body)
}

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
pub fn fixed_properties(device: &mut (impl Read + Write)) -> Result<Properties, Error> {
    let mut response = [0_u8; MOST_RESPONSE];
    let answer = asked(
        device,
        &capability(PROPERTIES, FIXED, MOST_PROPERTIES),
        "TPM2_GetCapability",
        &mut response,
    )?;
    let mut cursor = Cursor { bytes: answer };
    let more = cursor.take(1, "more data")?[0];
    cursor.take(4, "capability")?;
    let count = cursor.u32("property count")?;
    let mut values = Vec::new();
    let mut ended = false;
    for _ in 0..count {
        let tag = cursor.u32("property")?;
        let value = cursor.u32("property's value")?;
        if (FIXED..VARIABLE).contains(&tag) {
            values.push((tag, value));
        } else {
            ended = true;
        }
    }
    let mut kept = vec![if ended { 0 } else { more }];
    kept.extend(PROPERTIES.to_be_bytes());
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

/// A response code of format 1 (TPM 2.0 Part 2, 6.6.3): an error about a
/// handle, a parameter or a session, its number in bits 0 to 5.
const FORMAT_ONE: u32 = 0x080;

/// The number of a format-1 response code.
const FORMAT_ONE_NUMBER: u32 = 0x03f;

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
pub fn endorsement_keys(device: &mut (impl Read + Write)) -> Result<Vec<Vec<u8>>, Error> {
    let mut keys = vec![endorsement_key(device, Template::Rsa2048)?];
    match endorsement_key(device, Template::EccP256) {
        Ok(key) => keys.push(key),
        Err(Error::Refused { code, .. })
            if code & FORMAT_ONE != 0 && NO_CURVE.contains(&(code & FORMAT_ONE_NUMBER)) => {}
        Err(error) => return Err(error),
    }
    Ok(keys)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};

    use atomos_attestation::endorsement::Template;
    use atomos_attestation::public::{Parameters, Public, Scheme};
    use atomos_cryptography::digest::Sha2;

    use super::{
        Error, MOST_RESPONSE, Properties, capability, create_primary, endorsement_key,
        endorsement_keys, fixed_properties, flush, read,
    };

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

    /// A response of `code` with `body`.
    pub(crate) fn response(code: u32, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0x80, 0x02];
        bytes.extend(u32::try_from(body.len() + 10).expect("small").to_be_bytes());
        bytes.extend(code.to_be_bytes());
        bytes.extend(body);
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
        let mut public = template.marshalled();
        let unique = if template == Template::Rsa2048 {
            256
        } else {
            2 * 32 + 2
        };
        let length = public.len();
        for byte in &mut public[length - unique..] {
            if *byte == 0 {
                *byte = fill;
            }
        }
        if template == Template::EccP256 {
            // The y coordinate's size, which the fill took.
            let at = length - 32 - 2;
            public[at..at + 2].copy_from_slice(&[0x00, 0x20]);
        }
        public
    }

    #[test]
    fn the_rsa_template_is_the_tcg_s_default_l_1_and_its_command_is_create_primary() {
        let public = Template::Rsa2048.marshalled();
        assert_eq!(public.len(), 2 + 2 + 4 + 2 + 32 + 6 + 2 + 2 + 4 + 2 + 256);
        assert_eq!(
            &public[..8],
            [0x00, 0x01, 0x00, 0x0b, 0x00, 0x03, 0x00, 0xb2]
        );
        let command = create_primary(Template::Rsa2048);
        assert_eq!(&command[..2], [0x80, 0x02]);
        assert_eq!(
            u32::from_be_bytes(command[2..6].try_into().expect("four")),
            u32::try_from(command.len()).expect("small")
        );
        assert_eq!(
            &command[6..14],
            [0x00, 0x00, 0x01, 0x31, 0x40, 0x00, 0x00, 0x0b]
        );
        assert_eq!(
            flush(0x8000_0001),
            [
                0x80, 0x01, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x01, 0x65, 0x80, 0x00, 0x00, 0x01
            ]
        );
        // The template reads as an RSA key of a modulus of 256 noughts.
        assert_eq!(read(&sized(&public)).expect("reads"), vec![0; 256]);
        let ecc = Template::EccP256.marshalled();
        assert_eq!(read(&sized(&ecc)).expect("reads"), vec![0; 64]);
    }

    #[test]
    fn an_endorsement_key_is_made_read_and_flushed() {
        for (template, length) in [(Template::Rsa2048, 256), (Template::EccP256, 64)] {
            let mut created = 0x8000_0002_u32.to_be_bytes().to_vec();
            created.extend(0_u32.to_be_bytes());
            created.extend(sized(&made(template, 0xa5)));
            let mut tpm = Scripted {
                responses: vec![response(0, &created), response(0, &[])],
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
        let mut created = handle.to_be_bytes().to_vec();
        created.extend(0_u32.to_be_bytes());
        created.extend(sized(&made(template, fill)));
        [response(0, &created), response(0, &[])]
    }

    #[test]
    fn both_keys_are_made_where_the_chip_has_p_256_and_the_rsa_key_alone_where_not() {
        let mut responses = made_and_flushed(Template::Rsa2048, 0x8000_0000, 1).to_vec();
        responses.extend(made_and_flushed(Template::EccP256, 0x8000_0001, 2));
        let mut tpm = Scripted {
            responses,
            written: Vec::new(),
        };
        assert_eq!(
            endorsement_keys(&mut tpm).expect("made"),
            [vec![1; 256], vec![2; 64]]
        );
        let mut responses = made_and_flushed(Template::Rsa2048, 0x8000_0000, 1).to_vec();
        // TPM_RC_CURVE: the chip has no P-256.
        responses.push(response(0x2e6, &[]));
        let mut tpm = Scripted {
            responses,
            written: Vec::new(),
        };
        assert_eq!(endorsement_keys(&mut tpm).expect("made"), [vec![1; 256]]);
        // TPM_RC_ASYMMETRIC: the chip has no ECC at all.
        let mut responses = made_and_flushed(Template::Rsa2048, 0x8000_0000, 1).to_vec();
        responses.push(response(0x2c1, &[]));
        let mut tpm = Scripted {
            responses,
            written: Vec::new(),
        };
        assert_eq!(endorsement_keys(&mut tpm).expect("made"), [vec![1; 256]]);
        // Any other refusal of the ECC key leaves the check without it,
        // and is said; so is one of format 0 whose number looks alike.
        for code in [0x101, 0x126] {
            let mut responses = made_and_flushed(Template::Rsa2048, 0x8000_0000, 1).to_vec();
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
        let refused = endorsement_key(&mut tpm, Template::Rsa2048).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the TPM refused TPM2_CreatePrimary with code 0x9a2"
        );
        let mut tpm = Scripted {
            responses: vec![vec![0x80, 0x01, 0x00]],
            written: Vec::new(),
        };
        assert!(matches!(
            endorsement_key(&mut tpm, Template::Rsa2048),
            Err(Error::Short("header"))
        ));
        let mut tpm = Scripted {
            responses: Vec::new(),
            written: Vec::new(),
        };
        assert!(matches!(
            endorsement_key(&mut tpm, Template::EccP256),
            Err(Error::Reached(_))
        ));
        // A key made and then not flushed is said, its key not handed on.
        let mut created = 0x8000_0003_u32.to_be_bytes().to_vec();
        created.extend(0_u32.to_be_bytes());
        created.extend(sized(&made(Template::Rsa2048, 1)));
        let mut tpm = Scripted {
            responses: vec![response(0, &created), response(0x101, &[])],
            written: Vec::new(),
        };
        assert!(matches!(
            endorsement_key(&mut tpm, Template::Rsa2048),
            Err(Error::Refused {
                command: "TPM2_FlushContext",
                code: 0x101
            })
        ));
        assert_eq!(MOST_RESPONSE, 4_096);
    }

    #[test]
    fn a_public_area_that_ends_early_or_is_no_key_is_refused_by_name() {
        assert!(matches!(read(&[]), Err(Error::Short("public area"))));
        let public = Template::Rsa2048.marshalled();
        assert!(matches!(
            read(&sized(&public[..public.len() - 1])),
            Err(Error::Structure(malformed)) if malformed.to_string()
                == "not a TPMT_PUBLIC: at byte 58, its modulus would take 256 bytes, and 255 are left"
        ));
        let keyed_hash = Public {
            name_hash: Sha2::Sha256,
            attributes: 0,
            policy: Vec::new(),
            parameters: Parameters::KeyedHash {
                scheme: Scheme::Null,
                unique: vec![0; 32],
            },
        };
        let refused = read(&keyed_hash.marshalled_sized().expect("bytes")).expect_err("no key");
        assert_eq!(
            refused.to_string(),
            "the key is of algorithm 0x0008, neither RSA nor ECC"
        );
        // A scheme with a hash, one with a count after it, and a symmetric
        // algorithm of none.
        let mut signing = Template::EccP256.marshalled();
        signing.splice(42..50, [0x00, 0x10, 0x00, 0x18, 0x00, 0x0b]);
        assert_eq!(read(&sized(&signing)).expect("reads"), vec![0; 64]);
        let mut anonymous = Template::EccP256.marshalled();
        anonymous.splice(42..50, [0x00, 0x10, 0x00, 0x1a, 0x00, 0x0b, 0x00, 0x01]);
        assert_eq!(read(&sized(&anonymous)).expect("reads"), vec![0; 64]);
        let mut decrypting = Template::Rsa2048.marshalled();
        decrypting.splice(48..50, [0x00, 0x15]);
        assert_eq!(read(&sized(&decrypting)).expect("reads"), vec![0; 256]);
        assert!(matches!(
            read(&sized(&Template::EccP256.marshalled()[..60])),
            Err(Error::Structure(malformed)) if malformed.to_string()
                == "not a TPMT_PUBLIC: at byte 56, its point's x would take 32 bytes, and 4 are left"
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
        assert_eq!(tpm.written, [capability(6, 0x100, 128)]);
        assert_eq!(
            &tpm.written[0][..10],
            [0x80, 0x01, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x01, 0x7a]
        );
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
        // An answer that ends before a property it counts.
        let mut tpm = Scripted {
            responses: vec![response(0, &body[..body.len() - 2])],
            written: Vec::new(),
        };
        assert!(matches!(
            fixed_properties(&mut tpm),
            Err(Error::Short("property's value"))
        ));
    }
}
