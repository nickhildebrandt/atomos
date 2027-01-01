// SPDX-License-Identifier: Apache-2.0

//! The information elements an access point announces (IEEE 802.11-2020,
//! section 9.4.2), as `wpa_supplicant` hands them on in a BSS's `IEs`
//! property: [`read`], the one reader of them -- the fuzz target
//! `read_bss_ies` feeds it.
//!
//! **Anyone in radio range writes these bytes.** A beacon is unauthenticated,
//! so every length is held to the buffer and every element to its own
//! grammar before anything is taken from it; an element that breaks its
//! grammar refuses the whole announcement ([`Error`]), as a frame a parser
//! cannot read whole is no frame. An element atomos does not read is passed
//! over by its length, as the standard asks of a receiver (section 9.4.2.1).
//!
//! What is read is what the Network Manager decides by:
//!
//! - the SSID (element 0), 32 bytes at most, an all-zero or empty one the
//!   mark of a hidden network;
//! - the RSN element (48, section 9.4.2.24): the group and pairwise
//!   ciphers, the AKM suites and the capabilities -- management frame
//!   protection capable and required among them; its optional fields
//!   absent from the first one missing on, with the standard's defaults;
//! - the RSN extension element (244, section 9.4.2.241): whether the access
//!   point takes SAE's hash-to-element (H2E);
//! - two vendor elements (221): WPA's first version (OUI 00:50:F2, type 1),
//!   which marks a network of the security atomos refuses, and the Wi-Fi
//!   Alliance's OWE transition element (OUI 50:6F:9A, type 0x1C), which
//!   names the encrypted twin of an open network.

/// An element's identifier: the SSID.
pub const SSID: u8 = 0;

/// An element's identifier: the RSN element.
pub const RSN: u8 = 48;

/// An element's identifier: a vendor's element.
pub const VENDOR: u8 = 221;

/// An element's identifier: the RSN extension element.
pub const RSN_EXTENSION: u8 = 244;

/// The longest SSID (section 9.4.2.2).
pub const LONGEST_SSID: usize = 32;

/// The organisation of IEEE 802.11's own suites (00-0F-AC).
const IEEE: [u8; 3] = [0x00, 0x0f, 0xac];

/// Microsoft's organisation, whose vendor element type 1 is WPA's first
/// version.
const MICROSOFT: [u8; 3] = [0x00, 0x50, 0xf2];

/// The Wi-Fi Alliance's organisation.
const WIFI_ALLIANCE: [u8; 3] = [0x50, 0x6f, 0x9a];

/// The Wi-Fi Alliance's type of the OWE transition element.
const OWE_TRANSITION: u8 = 0x1c;

/// The RSN capabilities' bit: management frame protection required.
const PROTECTION_REQUIRED: u16 = 1 << 6;

/// The RSN extension's bit: SAE hash-to-element.
const HASH_TO_ELEMENT: u8 = 1 << 5;

atomos_error::error! {
    /// Why an announcement was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// An element whose length runs past the announcement's end.
        #[error("element {id} at byte {at} is {length} bytes long, past the announcement's end")]
        Truncated {
            /// Its identifier.
            id: u8,
            /// Where it starts.
            at: usize,
            /// The length it claims.
            length: usize,
        },
        /// An element of a kind atomos reads that breaks that kind's grammar.
        #[error("the {element} breaks its grammar: {why}")]
        Malformed {
            /// Which element.
            element: &'static str,
            /// What is wrong with it.
            why: &'static str,
        },
        /// An element of a kind that may come once, twice.
        #[error("the {0} comes twice")]
        Twice(&'static str),
    }
}

/// A cipher suite (section 9.4.2.24.2, table 9-149).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cipher {
    /// WEP with a 40-bit key.
    Wep40,
    /// TKIP.
    Tkip,
    /// CCMP-128.
    Ccmp128,
    /// WEP with a 104-bit key.
    Wep104,
    /// BIP-CMAC-128, a group management cipher.
    BipCmac128,
    /// Group addressed traffic not allowed.
    GroupNotAllowed,
    /// GCMP-128.
    Gcmp128,
    /// GCMP-256.
    Gcmp256,
    /// CCMP-256.
    Ccmp256,
    /// BIP-GMAC-128.
    BipGmac128,
    /// BIP-GMAC-256.
    BipGmac256,
    /// BIP-CMAC-256.
    BipCmac256,
    /// Another suite: a vendor's, or one of IEEE's atomos does not know.
    Other(u32),
}

impl Cipher {
    /// The suite of a selector's four bytes.
    fn of(selector: [u8; 4]) -> Self {
        let [a, b, c, kind] = selector;
        if [a, b, c] != IEEE {
            return Self::Other(u32::from_be_bytes(selector));
        }
        match kind {
            1 => Self::Wep40,
            2 => Self::Tkip,
            4 => Self::Ccmp128,
            5 => Self::Wep104,
            6 => Self::BipCmac128,
            7 => Self::GroupNotAllowed,
            8 => Self::Gcmp128,
            9 => Self::Gcmp256,
            10 => Self::Ccmp256,
            11 => Self::BipGmac128,
            12 => Self::BipGmac256,
            13 => Self::BipCmac256,
            _ => Self::Other(u32::from_be_bytes(selector)),
        }
    }

    /// Whether atomos encrypts with it: CCMP or GCMP, never WEP or TKIP.
    #[must_use]
    pub const fn is_strong(self) -> bool {
        matches!(
            self,
            Self::Ccmp128 | Self::Gcmp128 | Self::Gcmp256 | Self::Ccmp256
        )
    }
}

/// An authentication and key management suite (section 9.4.2.24.3, table
/// 9-151).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Akm {
    /// IEEE 802.1X with SHA-1 (1).
    Ieee8021x,
    /// A pre-shared key with SHA-1: WPA2-Personal (2).
    Psk,
    /// Fast transition with IEEE 802.1X (3).
    FtIeee8021x,
    /// Fast transition with a pre-shared key (4).
    FtPsk,
    /// IEEE 802.1X with SHA-256 (5).
    Ieee8021xSha256,
    /// A pre-shared key with SHA-256 (6).
    PskSha256,
    /// SAE: WPA3-Personal (8).
    Sae,
    /// Fast transition with SAE (9).
    FtSae,
    /// Suite B with SHA-256 (11).
    SuiteB,
    /// Suite B with SHA-384: WPA3-Enterprise's 192-bit mode (12).
    SuiteB192,
    /// Fast transition with IEEE 802.1X and SHA-384 (13).
    FtIeee8021xSha384,
    /// Opportunistic wireless encryption: Enhanced Open (18).
    Owe,
    /// SAE with a group-dependent hash (24).
    SaeExtendedKey,
    /// Fast transition with SAE and a group-dependent hash (25).
    FtSaeExtendedKey,
    /// Another suite: a vendor's, FILS, or one atomos does not know.
    Other(u32),
}

impl Akm {
    /// The suite of a selector's four bytes.
    fn of(selector: [u8; 4]) -> Self {
        let [a, b, c, kind] = selector;
        if [a, b, c] != IEEE {
            return Self::Other(u32::from_be_bytes(selector));
        }
        match kind {
            1 => Self::Ieee8021x,
            2 => Self::Psk,
            3 => Self::FtIeee8021x,
            4 => Self::FtPsk,
            5 => Self::Ieee8021xSha256,
            6 => Self::PskSha256,
            8 => Self::Sae,
            9 => Self::FtSae,
            11 => Self::SuiteB,
            12 => Self::SuiteB192,
            13 => Self::FtIeee8021xSha384,
            18 => Self::Owe,
            24 => Self::SaeExtendedKey,
            25 => Self::FtSaeExtendedKey,
            _ => Self::Other(u32::from_be_bytes(selector)),
        }
    }

    /// Whether it authenticates by IEEE 802.1X: an enterprise network.
    #[must_use]
    pub const fn is_enterprise(self) -> bool {
        matches!(
            self,
            Self::Ieee8021x
                | Self::FtIeee8021x
                | Self::Ieee8021xSha256
                | Self::SuiteB
                | Self::SuiteB192
                | Self::FtIeee8021xSha384
        )
    }
}

/// The RSN element (section 9.4.2.24).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rsn {
    /// The group data cipher.
    pub group: Cipher,
    /// The pairwise ciphers offered.
    pub pairwise: Vec<Cipher>,
    /// The AKM suites offered.
    pub akms: Vec<Akm>,
    /// The RSN capabilities field.
    pub capabilities: u16,
}

impl Rsn {
    /// Whether management frame protection is required of a station.
    #[must_use]
    pub const fn protection_required(&self) -> bool {
        self.capabilities & PROTECTION_REQUIRED != 0
    }
}

/// The OWE transition element: the BSS that encrypts what this open one
/// carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OweTransition {
    /// The encrypted twin's BSSID.
    pub bssid: [u8; 6],
    /// Its SSID.
    pub ssid: Vec<u8>,
}

/// What an announcement says that atomos reads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Elements {
    /// The SSID, where the announcement carries one.
    pub ssid: Option<Vec<u8>>,
    /// The RSN element.
    pub rsn: Option<Rsn>,
    /// Whether the RSN extension says SAE's hash-to-element is taken.
    pub hash_to_element: bool,
    /// Whether WPA's first version is announced.
    pub wpa: bool,
    /// The OWE transition element.
    pub owe_transition: Option<OweTransition>,
}

/// The elements `input` holds, each read by its own grammar.
///
/// # Errors
///
/// [`Error`] for the first element that runs past the end, breaks its
/// grammar, or comes twice where it may come once.
pub fn read(input: &[u8]) -> Result<Elements, Error> {
    let mut elements = Elements::default();
    // The RSN extension element's first octet: unique, as every element
    // read here is but WPA's first version's marker.
    let mut extension: Option<u8> = None;
    let mut at = 0;
    while at < input.len() {
        let id = input[at];
        let Some(&length) = input.get(at + 1) else {
            return Err(Error::Truncated { id, at, length: 0 });
        };
        let length = usize::from(length);
        let body = input
            .get(at + 2..at + 2 + length)
            .ok_or(Error::Truncated { id, at, length })?;
        match id {
            SSID => {
                if body.len() > LONGEST_SSID {
                    return Err(Error::Malformed {
                        element: "SSID",
                        why: "an SSID is 32 bytes at most",
                    });
                }
                once(&mut elements.ssid, body.to_vec(), "SSID")?;
            }
            RSN => once(&mut elements.rsn, rsn(body)?, "RSN element")?,
            RSN_EXTENSION => {
                let first = body.first().ok_or(Error::Malformed {
                    element: "RSN extension element",
                    why: "it has no field",
                })?;
                once(&mut extension, *first, "RSN extension element")?;
            }
            VENDOR => vendor(body, &mut elements)?,
            _ => {}
        }
        at += 2 + length;
    }
    elements.hash_to_element = extension.is_some_and(|first| first & HASH_TO_ELEMENT != 0);
    Ok(elements)
}

/// `value` put into `slot`, which must be empty.
fn once<T>(slot: &mut Option<T>, value: T, element: &'static str) -> Result<(), Error> {
    if slot.replace(value).is_some() {
        return Err(Error::Twice(element));
    }
    Ok(())
}

/// The fields of an RSN element, read in order; a field absent ends them,
/// those after it at their defaults (section 9.4.2.24.1).
fn rsn(body: &[u8]) -> Result<Rsn, Error> {
    let malformed = |why| Error::Malformed {
        element: "RSN element",
        why,
    };
    let mut fields = Fields { body, at: 0 };
    let version = fields.u16().ok_or(malformed("it has no version"))?;
    if version != 1 {
        return Err(malformed("its version is not 1"));
    }
    let mut rsn = Rsn {
        group: Cipher::Ccmp128,
        pairwise: vec![Cipher::Ccmp128],
        akms: vec![Akm::Ieee8021x],
        capabilities: 0,
    };
    if fields.done() {
        return Ok(rsn);
    }
    rsn.group = Cipher::of(
        fields
            .selector()
            .ok_or(malformed("its group cipher is cut"))?,
    );
    if fields.done() {
        return Ok(rsn);
    }
    rsn.pairwise = fields
        .list()
        .ok_or(malformed("its pairwise ciphers are cut"))?
        .into_iter()
        .map(Cipher::of)
        .collect();
    if fields.done() {
        return Ok(rsn);
    }
    rsn.akms = fields
        .list()
        .ok_or(malformed("its AKM suites are cut"))?
        .into_iter()
        .map(Akm::of)
        .collect();
    if fields.done() {
        return Ok(rsn);
    }
    rsn.capabilities = fields.u16().ok_or(malformed("its capabilities are cut"))?;
    // The PMKIDs and the group management cipher may follow; atomos
    // decides by neither, and the length already holds them in the element.
    Ok(rsn)
}

/// A vendor's element: WPA's first version or the OWE transition element;
/// any other is passed over.
fn vendor(body: &[u8], elements: &mut Elements) -> Result<(), Error> {
    // An element shorter than an organisation and a type names nothing
    // atomos reads, and is passed over as `wpa_supplicant` passes it over.
    let (Some(organisation), Some(&kind)) = (body.get(..3), body.get(3)) else {
        return Ok(());
    };
    match (organisation, kind) {
        (organisation, 1) if organisation == MICROSOFT => elements.wpa = true,
        (organisation, OWE_TRANSITION) if organisation == WIFI_ALLIANCE => {
            let malformed = |why| Error::Malformed {
                element: "OWE transition element",
                why,
            };
            let rest = &body[4..];
            let bssid: [u8; 6] = rest
                .get(..6)
                .and_then(|bssid| bssid.try_into().ok())
                .ok_or(malformed("its BSSID is cut"))?;
            let length = usize::from(*rest.get(6).ok_or(malformed("its SSID is cut"))?);
            if length > LONGEST_SSID {
                return Err(malformed("an SSID is 32 bytes at most"));
            }
            let ssid = rest
                .get(7..7 + length)
                .ok_or(malformed("its SSID is cut"))?
                .to_vec();
            once(
                &mut elements.owe_transition,
                OweTransition { bssid, ssid },
                "OWE transition element",
            )?;
        }
        _ => {}
    }
    Ok(())
}

/// An element's body, read field by field.
struct Fields<'a> {
    body: &'a [u8],
    at: usize,
}

impl Fields<'_> {
    /// Whether every byte was read.
    const fn done(&self) -> bool {
        self.at >= self.body.len()
    }

    /// The next `n` bytes.
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let taken = self.body.get(self.at..self.at + n)?;
        self.at += n;
        Some(taken)
    }

    /// A little-endian 16-bit field.
    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    /// A suite selector.
    fn selector(&mut self) -> Option<[u8; 4]> {
        self.take(4).and_then(|bytes| bytes.try_into().ok())
    }

    /// A count, then that many suite selectors: none of zero (a list of
    /// none is a field present and empty).
    fn list(&mut self) -> Option<Vec<[u8; 4]>> {
        let count = self.u16()?;
        (0..count).map(|_| self.selector()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{Akm, Cipher, Elements, Error, OweTransition, read};

    /// An RSN element offering `akms` with CCMP, and `capabilities`.
    fn rsn(akms: &[u8], capabilities: u16) -> Vec<u8> {
        let mut body = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
        body.extend(u16::try_from(akms.len()).unwrap().to_le_bytes());
        for akm in akms {
            body.extend([0x00, 0x0f, 0xac, *akm]);
        }
        body.extend(capabilities.to_le_bytes());
        let mut element = vec![48, u8::try_from(body.len()).unwrap()];
        element.extend(body);
        element
    }

    #[test]
    fn a_wpa3_transition_network_is_read_whole() {
        let mut input = vec![0, 4, b'h', b'o', b'm', b'e'];
        input.extend(rsn(&[2, 8], 0x0080));
        input.extend([244, 1, 0x20]);
        let elements = read(&input).unwrap();
        assert_eq!(elements.ssid.as_deref(), Some(&b"home"[..]));
        let found = elements.rsn.unwrap();
        assert_eq!(found.akms, [Akm::Psk, Akm::Sae]);
        assert_eq!(found.pairwise, [Cipher::Ccmp128]);
        assert!(!found.protection_required());
        assert!(elements.hash_to_element);
    }

    #[test]
    fn an_rsn_element_cut_short_takes_the_standard_s_defaults() {
        let elements = read(&[48, 2, 1, 0]).unwrap();
        let found = elements.rsn.unwrap();
        assert_eq!(found.group, Cipher::Ccmp128);
        assert_eq!(found.pairwise, [Cipher::Ccmp128]);
        assert_eq!(found.akms, [Akm::Ieee8021x]);
        // The group alone: TKIP.
        let found = read(&[48, 6, 1, 0, 0x00, 0x0f, 0xac, 2])
            .unwrap()
            .rsn
            .unwrap();
        assert_eq!(found.group, Cipher::Tkip);
        assert_eq!(found.pairwise, [Cipher::Ccmp128]);
        // The pairwise ciphers too, then nothing.
        let input = [48, 12, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2];
        let found = read(&input).unwrap().rsn.unwrap();
        assert_eq!(found.pairwise, [Cipher::Tkip]);
        assert_eq!(found.akms, [Akm::Ieee8021x]);
        // The AKMs too, and no capabilities.
        let mut body = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
        body.extend([1, 0, 0x00, 0x0f, 0xac, 18]);
        let mut input = vec![48, u8::try_from(body.len()).unwrap()];
        input.extend(body);
        let found = read(&input).unwrap().rsn.unwrap();
        assert_eq!(found.akms, [Akm::Owe]);
        assert_eq!(found.capabilities, 0);
    }

    #[test]
    fn every_known_suite_is_named_and_others_kept_by_their_selector() {
        let ciphers: Vec<Cipher> = (0..=14)
            .map(|kind| Cipher::of([0x00, 0x0f, 0xac, kind]))
            .collect();
        assert_eq!(
            ciphers,
            [
                Cipher::Other(0x000f_ac00),
                Cipher::Wep40,
                Cipher::Tkip,
                Cipher::Other(0x000f_ac03),
                Cipher::Ccmp128,
                Cipher::Wep104,
                Cipher::BipCmac128,
                Cipher::GroupNotAllowed,
                Cipher::Gcmp128,
                Cipher::Gcmp256,
                Cipher::Ccmp256,
                Cipher::BipGmac128,
                Cipher::BipGmac256,
                Cipher::BipCmac256,
                Cipher::Other(0x000f_ac0e),
            ]
        );
        assert_eq!(
            Cipher::of([0x00, 0x50, 0xf2, 4]),
            Cipher::Other(0x0050_f204)
        );
        let strong: Vec<bool> = ciphers.iter().map(|cipher| cipher.is_strong()).collect();
        assert_eq!(
            strong,
            [
                false, false, false, false, true, false, false, false, true, true, true, false,
                false, false, false
            ]
        );
        let akms: Vec<Akm> = (0..=26)
            .map(|kind| Akm::of([0x00, 0x0f, 0xac, kind]))
            .collect();
        let named: Vec<Akm> = akms
            .iter()
            .copied()
            .filter(|akm| !matches!(akm, Akm::Other(_)))
            .collect();
        assert_eq!(
            named,
            [
                Akm::Ieee8021x,
                Akm::Psk,
                Akm::FtIeee8021x,
                Akm::FtPsk,
                Akm::Ieee8021xSha256,
                Akm::PskSha256,
                Akm::Sae,
                Akm::FtSae,
                Akm::SuiteB,
                Akm::SuiteB192,
                Akm::FtIeee8021xSha384,
                Akm::Owe,
                Akm::SaeExtendedKey,
                Akm::FtSaeExtendedKey,
            ]
        );
        assert_eq!(Akm::of([0x00, 0x50, 0xf2, 2]), Akm::Other(0x0050_f202));
        let enterprise: Vec<Akm> = named
            .iter()
            .copied()
            .filter(|akm| akm.is_enterprise())
            .collect();
        assert_eq!(
            enterprise,
            [
                Akm::Ieee8021x,
                Akm::FtIeee8021x,
                Akm::Ieee8021xSha256,
                Akm::SuiteB,
                Akm::SuiteB192,
                Akm::FtIeee8021xSha384
            ]
        );
    }

    #[test]
    fn the_vendor_elements_atomos_reads_are_read_and_others_passed_over() {
        let mut input = vec![221, 4, 0x00, 0x50, 0xf2, 1];
        input.extend([221, 5, 0x00, 0x50, 0xf2, 4, 9]);
        input.extend([
            221, 14, 0x50, 0x6f, 0x9a, 0x1c, 2, 0, 0, 0, 0, 1, 3, b'o', b'w', b'e',
        ]);
        input.extend([7, 3, b'D', b'E', b' ']);
        let elements = read(&input).unwrap();
        assert!(elements.wpa);
        assert_eq!(
            elements.owe_transition,
            Some(OweTransition {
                bssid: [2, 0, 0, 0, 0, 1],
                ssid: b"owe".to_vec(),
            })
        );
        // The OWE transition element may name an operating class after the
        // SSID: passed over.
        let input = [
            221, 14, 0x50, 0x6f, 0x9a, 0x1c, 2, 0, 0, 0, 0, 1, 1, b'x', 81, 6,
        ];
        assert_eq!(read(&input).unwrap().owe_transition.unwrap().ssid, b"x");
    }

    #[test]
    fn a_vendor_element_shorter_than_an_organisation_and_a_type_is_passed_over() {
        for short in [
            &[221, 3, 0x00, 0x50, 0xf2][..],
            &[221, 2, 0x00, 0x50],
            &[221, 0],
        ] {
            assert_eq!(read(short).unwrap(), Elements::default(), "{short:?}");
        }
    }

    #[test]
    fn what_breaks_a_grammar_refuses_the_announcement_naming_it() {
        let cases: [(&[u8], &str); 13] = [
            (
                &[0],
                "element 0 at byte 0 is 0 bytes long, past the announcement's end",
            ),
            (
                &[0, 2, b'a'],
                "element 0 at byte 0 is 2 bytes long, past the announcement's end",
            ),
            (
                &[0, 33, b'a'],
                "element 0 at byte 0 is 33 bytes long, past the announcement's end",
            ),
            (
                &[48, 0],
                "the RSN element breaks its grammar: it has no version",
            ),
            (
                &[48, 2, 2, 0],
                "the RSN element breaks its grammar: its version is not 1",
            ),
            (
                &[48, 4, 1, 0, 0, 0],
                "the RSN element breaks its grammar: its group cipher is cut",
            ),
            (
                &[48, 7, 1, 0, 0x00, 0x0f, 0xac, 4, 1],
                "the RSN element breaks its grammar: its pairwise ciphers are cut",
            ),
            (
                &[48, 12, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4],
                "",
            ),
            (
                &[244, 0],
                "the RSN extension element breaks its grammar: it has no field",
            ),
            (
                &[221, 9, 0x50, 0x6f, 0x9a, 0x1c, 2, 0, 0, 0, 0],
                "the OWE transition element breaks its grammar: its BSSID is cut",
            ),
            (
                &[221, 10, 0x50, 0x6f, 0x9a, 0x1c, 2, 0, 0, 0, 0, 1],
                "the OWE transition element breaks its grammar: its SSID is cut",
            ),
            (
                &[221, 12, 0x50, 0x6f, 0x9a, 0x1c, 2, 0, 0, 0, 0, 1, 2, b'x'],
                "the OWE transition element breaks its grammar: its SSID is cut",
            ),
            (
                &[221, 11, 0x50, 0x6f, 0x9a, 0x1c, 2, 0, 0, 0, 0, 1, 33],
                "the OWE transition element breaks its grammar: an SSID is 32 bytes at most",
            ),
        ];
        for (input, said) in cases {
            match read(input) {
                Ok(_) => assert_eq!(said, "", "{input:?} is read"),
                Err(error) => assert_eq!(error.to_string(), said, "{input:?}"),
            }
        }
        let mut long = vec![0, 33];
        long.extend([b'a'; 33]);
        assert_eq!(
            read(&long).unwrap_err().to_string(),
            "the SSID breaks its grammar: an SSID is 32 bytes at most"
        );
        let mut rsn_cut = vec![48, 14, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
        rsn_cut.extend([1, 0]);
        assert_eq!(
            read(&rsn_cut).unwrap_err().to_string(),
            "the RSN element breaks its grammar: its AKM suites are cut"
        );
        let mut capabilities_cut = vec![48, 19, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f];
        capabilities_cut.extend([0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0]);
        assert_eq!(
            read(&capabilities_cut).unwrap_err().to_string(),
            "the RSN element breaks its grammar: its capabilities are cut"
        );
    }

    #[test]
    fn an_element_that_may_come_once_refuses_a_second() {
        assert_eq!(read(&[0, 1, b'a', 0, 1, b'b']), Err(Error::Twice("SSID")));
        let mut twice = rsn(&[8], 0);
        twice.extend(rsn(&[8], 0));
        assert_eq!(read(&twice), Err(Error::Twice("RSN element")));
        let owe = [221, 11, 0x50, 0x6f, 0x9a, 0x1c, 2, 0, 0, 0, 0, 1, 0];
        let mut twice = owe.to_vec();
        twice.extend(owe);
        assert_eq!(read(&twice), Err(Error::Twice("OWE transition element")));
        // Requirement: the RSN extension element is unique in a beacon
        // (IEEE 802.11-2020 section 9.4.2.241), and an announcement that
        // repeats it is refused whole as the module says, whatever either
        // copy says. Technique: partition (the copies agreeing, and each
        // order of disagreeing on hash-to-element); oracle: specification.
        for (first, second) in [(0x20, 0x20), (0x20, 0x00), (0x00, 0x20)] {
            let mut twice = rsn(&[8], 0);
            twice.extend([244, 1, first, 244, 1, second]);
            assert_eq!(
                read(&twice),
                Err(Error::Twice("RSN extension element")),
                "{first:#04x} then {second:#04x}"
            );
        }
        assert_eq!(
            Error::Twice("RSN extension element").to_string(),
            "the RSN extension element comes twice"
        );
    }

    #[test]
    fn required_protection_is_read_from_the_capabilities() {
        let found = read(&rsn(&[8], 0x00c0)).unwrap().rsn.unwrap();
        assert!(found.protection_required());
        let found = read(&rsn(&[8], 0x0080)).unwrap().rsn.unwrap();
        assert!(!found.protection_required());
    }
}
