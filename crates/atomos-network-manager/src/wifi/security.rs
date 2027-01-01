// SPDX-License-Identifier: Apache-2.0

//! How a network is secured, read from what its access points announce
//! ([`Security::of`]), and the one network block a profile joins it with
//! ([`block`]): the policy of Wi-Fi's security (research
//! atomos-network-manager, protocols strand section 6.2; the owner's A-4 of
//! 2026-12-18).
//!
//! **What is joined.** RSN alone, with CCMP or GCMP: WPA3-Personal (SAE),
//! WPA2-Personal, the two together, Enhanced Open (OWE, its transition mode
//! included) and open networks. WEP, WPA's first version and TKIP are
//! refused (A-4: no WEP; TKIP and WPA's first version broken alike).
//! WPA2/WPA3-Enterprise is IEEE 802.1X, roadmap M21.13's, and refused here
//! until then.
//!
//! **What is asked.** Management frames are protected wherever an access
//! point offers it, and required where SAE alone or OWE is spoken. A
//! network the plan declares -- the operator's -- is joined by SAE alone,
//! by hash-to-element alone (WPA3-Personal, its protection required), as
//! decided for it with M4.28: an access point of the same name offering a
//! pre-shared key alone, or hunting and pecking, is not joined. Declared is
//! not the project's own (decision 0137): no network over the air is that
//! without 802.1X's proof, whatever its name.
//!
//! **No downgrade by a twin.** A profile that holds a passphrase joins only
//! access points that ask for one: an open or OWE access point of the same
//! name -- the cheapest evil twin -- is never joined with it, and the
//! network block never names `NONE` beside a key's management. Where any
//! access point of the network offers SAE, or it was joined by SAE before,
//! the block is SAE alone: a twin offering a pre-shared key alone would
//! otherwise be handed the handshake's second message, from which the
//! passphrase is guessed offline. A twin offering SAE alone to a network
//! of pre-shared keys can only keep it from being joined, as jamming can.
//! A profile without a passphrase is not handed a network that asks for
//! one; it is asked for the passphrase instead -- and a network declared,
//! proved to ask a secret, or any access point of which asks one in range
//! is never joined open or by OWE: a profile whose passphrase is not to
//! hand (a person's keyring still locked) is never downgraded to an open
//! twin. A beacon forged to ask a secret can only keep an open network
//! from being joined, as jamming can.

use serde::{Deserialize, Serialize};

use crate::supplicant::elements::{Akm, Cipher, Elements, OweTransition};
use crate::supplicant::network::{self, Block, KeyManagement, Passphrase, Protection};

/// A security atomos refuses to join.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weakness {
    /// WEP: privacy announced without RSN or WPA.
    Wep,
    /// WPA's first version, without RSN.
    Wpa,
    /// RSN with TKIP as its group cipher, or its only pairwise one.
    Tkip,
    /// RSN that offers no cipher or key management atomos speaks.
    Unknown,
    /// Elements that could not be read.
    Unreadable,
}

impl Weakness {
    /// The word it is said by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Wep => "wep",
            Self::Wpa => "wpa",
            Self::Tkip => "tkip",
            Self::Unknown => "unknown",
            Self::Unreadable => "unreadable",
        }
    }
}

/// The key managements of a personal network, in the order atomos prefers
/// them: SAE before a pre-shared key.
pub const PERSONAL: [KeyManagement; 5] = [
    KeyManagement::Sae,
    KeyManagement::FtSae,
    KeyManagement::WpaPsk,
    KeyManagement::WpaPskSha256,
    KeyManagement::FtPsk,
];

/// What a personal network's access point offers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Personal {
    /// The key managements it offers, in [`PERSONAL`]'s order.
    pub managements: Vec<KeyManagement>,
    /// Whether it requires management frames protected.
    pub protection_required: bool,
    /// Whether its SAE is by hash-to-element (its RSN extension says so).
    pub hash_to_element: bool,
}

impl Personal {
    /// Whether it offers SAE: WPA3-Personal.
    #[must_use]
    pub fn sae(&self) -> bool {
        self.managements
            .iter()
            .any(|management| management.is_sae())
    }

    /// Whether it offers a pre-shared key: WPA2-Personal.
    #[must_use]
    pub fn psk(&self) -> bool {
        self.managements
            .iter()
            .any(|management| management.is_psk())
    }
}

/// How a BSS is secured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Security {
    /// Open: no encryption at all.
    Open,
    /// Open, naming its OWE twin.
    OweTransition(OweTransition),
    /// Enhanced Open: encrypted, with no secret.
    Owe,
    /// Personal: a passphrase proves the station.
    Personal(Personal),
    /// Enterprise: IEEE 802.1X (roadmap M21.13).
    Enterprise,
    /// A security atomos refuses.
    Refused(Weakness),
}

impl Security {
    /// How a BSS that says `privacy` and announces `elements` is secured.
    #[must_use]
    pub fn of(privacy: bool, elements: &Elements) -> Self {
        let Some(rsn) = &elements.rsn else {
            return if elements.wpa {
                Self::Refused(Weakness::Wpa)
            } else if privacy {
                Self::Refused(Weakness::Wep)
            } else if let Some(transition) = &elements.owe_transition {
                Self::OweTransition(transition.clone())
            } else {
                Self::Open
            };
        };
        let weakness = |cipher: Cipher| match cipher {
            Cipher::Tkip => Weakness::Tkip,
            Cipher::Wep40 | Cipher::Wep104 => Weakness::Wep,
            _ => Weakness::Unknown,
        };
        if !rsn.group.is_strong() {
            return Self::Refused(weakness(rsn.group));
        }
        if !rsn.pairwise.iter().any(|cipher| cipher.is_strong()) {
            let first = rsn.pairwise.first().copied();
            return Self::Refused(first.map_or(Weakness::Unknown, weakness));
        }
        let mut personal = Personal {
            managements: Vec::new(),
            protection_required: rsn.protection_required(),
            hash_to_element: elements.hash_to_element,
        };
        for akm in &rsn.akms {
            // SAE's extended-key suites (24, 25) are passed over: trixie's
            // `wpa_supplicant` 2.10 has no `SAE-EXT-KEY`, which came with 2.11.
            let management = match akm {
                Akm::Sae => KeyManagement::Sae,
                Akm::FtSae => KeyManagement::FtSae,
                Akm::Psk => KeyManagement::WpaPsk,
                Akm::PskSha256 => KeyManagement::WpaPskSha256,
                Akm::FtPsk => KeyManagement::FtPsk,
                _ => continue,
            };
            if !personal.managements.contains(&management) {
                personal.managements.push(management);
            }
        }
        personal
            .managements
            .sort_by_key(|management| PERSONAL.iter().position(|known| known == management));
        if !personal.managements.is_empty() {
            Self::Personal(personal)
        } else if rsn.akms.contains(&Akm::Owe) {
            Self::Owe
        } else if rsn.akms.iter().any(|akm| akm.is_enterprise()) {
            Self::Enterprise
        } else {
            Self::Refused(Weakness::Unknown)
        }
    }

    /// The word the interface says its class by.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::OweTransition(_) | Self::Owe => "owe",
            Self::Personal(personal) => match (personal.sae(), personal.psk()) {
                (true, false) => "wpa3Personal",
                (true, true) => "wpa2Wpa3Personal",
                (false, _) => "wpa2Personal",
            },
            Self::Enterprise => "enterprise",
            Self::Refused(_) => "refused",
        }
    }
}

atomos_error::error! {
    /// Why a network is not joined as a profile asks.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unjoinable {
        /// Its security is one atomos refuses.
        #[error("its security is refused ({})", .0.word())]
        Weak(Weakness),
        /// It is an enterprise network.
        #[error("it authenticates by IEEE 802.1X, which comes with roadmap M21.13")]
        Enterprise,
        /// It is joined by SAE alone -- the plan declares it, or it was
        /// joined by SAE before -- and offers no SAE.
        #[error(
            "it is joined by WPA3-Personal (SAE) alone -- the plan declares it, or it was joined so \
             before -- and it offers no SAE"
        )]
        NoSae,
        /// The plan declares it, and its SAE is not by hash-to-element.
        #[error("the plan declares it, its SAE is by hash-to-element alone, and it offers none")]
        NoHashToElement,
        /// It asks a passphrase, and the profile holds none.
        #[error("it asks for a passphrase, and none is known")]
        NeedsPassphrase,
        /// It asks none, and the profile holds one: a twin of the profile's
        /// network, never joined.
        #[error(
            "it asks for no passphrase, and its profile holds one: it is not the network the profile was made for"
        )]
        Unprotected,
        /// The block could not be made: the passphrase cannot be used.
        #[error("its network block could not be made")]
        Block(#[source] network::Error),
        /// No access point of it is in range.
        #[error("no access point of it is in range")]
        Absent,
        /// `wpa_supplicant` did not join it in time.
        #[error("it was not joined within a minute of being asked")]
        Unanswered,
    }
}

/// What joining a network proved of it, each more than the one before,
/// kept with its profile: that it asks a secret -- never joined without one
/// after, by an open or OWE twin -- and that it takes SAE, which asks one
/// too -- never joined by a pre-shared key after (WPA3's transition
/// disable, trusted on first use).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proven {
    /// Nothing.
    #[default]
    Nothing,
    /// It asks a secret.
    Secret,
    /// It takes SAE.
    Sae,
}

/// A network a profile joins: what is known of it to join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted<'a> {
    /// Its SSID.
    pub ssid: &'a [u8],
    /// Whether it hides its SSID: looked for by name.
    pub hidden: bool,
    /// Whether the plan declares it: SAE alone, by hash-to-element alone.
    pub declared: bool,
    /// What joining it proved.
    pub proven: Proven,
    /// Its passphrase, where one is known.
    pub passphrase: Option<&'a Passphrase>,
}

/// The network block `wanted` joins its network with, given how its access
/// points in range are secured, strongest first.
///
/// With a passphrase: the personal access points, their offers together,
/// SAE first. **SAE alone** where any of them offers it, the plan declares
/// the network, or it was joined by SAE before -- so that a twin offering a
/// pre-shared key alone never gets the handshake's second message, from
/// which a passphrase is guessed offline; the plan's networks by
/// hash-to-element alone. Without one: OWE before open, and neither for a
/// network declared, proved by SAE, known to ask a secret or any access
/// point of which in range asks one, which is asked for its passphrase.
///
/// # Errors
///
/// [`Unjoinable`] where no access point in range can be joined as the
/// profile asks, naming why by the strongest access point's security.
pub fn block(wanted: &Wanted<'_>, seen: &[&Security]) -> Result<Block, Unjoinable> {
    let Some(first) = seen.first() else {
        return Err(Unjoinable::Absent);
    };
    let Some(passphrase) = wanted.passphrase else {
        // Where any access point of the network asks a secret, the network
        // is joined with one alone: an open or OWE twin -- anyone's to set
        // up -- never gets the join a missing passphrase would hand it, as
        // a twin offering a pre-shared key alone never gets SAE's.
        let asking = seen.iter().copied().find(|security| {
            !matches!(
                security,
                Security::Open | Security::OweTransition(_) | Security::Owe
            )
        });
        let unprotected = !wanted.declared && wanted.proven == Proven::Nothing && asking.is_none();
        let owe = seen
            .iter()
            .any(|security| matches!(security, Security::Owe | Security::OweTransition(_)));
        if unprotected && owe {
            return made(wanted, vec![KeyManagement::Owe], Protection::Required, None);
        }
        if unprotected && seen.iter().any(|security| **security == Security::Open) {
            return made(
                wanted,
                vec![KeyManagement::None],
                Protection::Disabled,
                None,
            );
        }
        return Err(refusal(asking.unwrap_or(first)).unwrap_or(Unjoinable::NeedsPassphrase));
    };
    let personal: Vec<&Personal> = seen
        .iter()
        .filter_map(|security| match security {
            Security::Personal(personal) => Some(personal),
            _ => None,
        })
        .collect();
    let sae_alone =
        wanted.declared || wanted.proven == Proven::Sae || personal.iter().any(|offer| offer.sae());
    let offers: Vec<&Personal> = personal
        .iter()
        .copied()
        .filter(|offer| !sae_alone || offer.sae())
        .filter(|offer| !wanted.declared || offer.hash_to_element)
        .collect();
    if offers.is_empty() {
        return Err(if personal.iter().any(|offer| offer.sae()) {
            Unjoinable::NoHashToElement
        } else if personal.is_empty() {
            refusal(first).unwrap_or(Unjoinable::Unprotected)
        } else {
            Unjoinable::NoSae
        });
    }
    let management: Vec<KeyManagement> = PERSONAL
        .into_iter()
        .filter(|management| !(sae_alone && management.is_psk()))
        .filter(|management| {
            offers
                .iter()
                .any(|offer| offer.managements.contains(management))
        })
        .collect();
    let protection = if sae_alone || offers.iter().all(|offer| offer.protection_required) {
        Protection::Required
    } else {
        Protection::Optional
    };
    let block = made(wanted, management, protection, Some(passphrase))?;
    Ok(if wanted.declared {
        block.by_hash_to_element_alone()
    } else {
        block
    })
}

/// The block of `wanted`'s network.
fn made(
    wanted: &Wanted<'_>,
    management: Vec<KeyManagement>,
    protection: Protection,
    passphrase: Option<&Passphrase>,
) -> Result<Block, Unjoinable> {
    Block::new(
        wanted.ssid.to_vec(),
        management,
        protection,
        passphrase.cloned(),
        wanted.hidden,
    )
    .map_err(Unjoinable::Block)
}

/// Why a BSS secured so is never joined, whatever the profile holds.
fn refusal(security: &Security) -> Option<Unjoinable> {
    match security {
        Security::Refused(weakness) => Some(Unjoinable::Weak(*weakness)),
        Security::Enterprise => Some(Unjoinable::Enterprise),
        Security::Open | Security::OweTransition(_) | Security::Owe | Security::Personal(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Personal, Proven, Security, Unjoinable, Wanted, Weakness, block};
    use crate::supplicant::elements::{self, Elements, OweTransition};
    use crate::supplicant::network::{KeyManagement, Passphrase, Protection};

    /// The elements of a BSS offering `akms` with `pairwise` and `group`
    /// ciphers (IEEE's suite numbers) and `capabilities`.
    fn rsn(akms: &[u8], pairwise: u8, group: u8, capabilities: u16) -> Elements {
        let mut body = vec![
            1, 0, 0x00, 0x0f, 0xac, group, 1, 0, 0x00, 0x0f, 0xac, pairwise,
        ];
        body.extend(u16::try_from(akms.len()).unwrap().to_le_bytes());
        for akm in akms {
            body.extend([0x00, 0x0f, 0xac, *akm]);
        }
        body.extend(capabilities.to_le_bytes());
        let mut input = vec![48, u8::try_from(body.len()).unwrap()];
        input.extend(body);
        elements::read(&input).unwrap()
    }

    /// A BSS offering `akms` with CCMP, protection required where
    /// `required`, and SAE by hash-to-element where `h2e`.
    fn offering(akms: &[u8], required: bool, h2e: bool) -> Security {
        let mut elements = rsn(akms, 4, 4, if required { 0xc0 } else { 0x80 });
        elements.hash_to_element = h2e;
        Security::of(true, &elements)
    }

    fn personal(managements: Vec<KeyManagement>, required: bool, h2e: bool) -> Security {
        Security::Personal(Personal {
            managements,
            protection_required: required,
            hash_to_element: h2e,
        })
    }

    #[test]
    fn each_security_is_read_from_what_a_bss_announces() {
        assert_eq!(Security::of(false, &Elements::default()), Security::Open);
        assert_eq!(
            Security::of(true, &Elements::default()),
            Security::Refused(Weakness::Wep)
        );
        let wpa = Elements {
            wpa: true,
            ..Elements::default()
        };
        assert_eq!(Security::of(true, &wpa), Security::Refused(Weakness::Wpa));
        let twin = OweTransition {
            bssid: [2, 0, 0, 0, 0, 9],
            ssid: b"hidden-owe".to_vec(),
        };
        let transition = Elements {
            owe_transition: Some(twin.clone()),
            ..Elements::default()
        };
        assert_eq!(
            Security::of(false, &transition),
            Security::OweTransition(twin)
        );
        assert_eq!(Security::of(true, &rsn(&[18], 4, 4, 0xc0)), Security::Owe);
        assert_eq!(
            Security::of(true, &rsn(&[1], 4, 4, 0)),
            Security::Enterprise
        );
        assert_eq!(
            Security::of(true, &rsn(&[0x0e], 4, 4, 0)),
            Security::Refused(Weakness::Unknown)
        );
        assert_eq!(
            Security::of(true, &rsn(&[2, 6, 8, 9, 2], 4, 4, 0x80)),
            personal(
                vec![
                    KeyManagement::Sae,
                    KeyManagement::FtSae,
                    KeyManagement::WpaPsk,
                    KeyManagement::WpaPskSha256
                ],
                false,
                false
            )
        );
        assert_eq!(
            offering(&[8], true, true),
            personal(vec![KeyManagement::Sae], true, true)
        );
    }

    #[test]
    fn weak_ciphers_are_refused_by_what_they_are() {
        let cases = [
            // TKIP as the group cipher, or the only pairwise one.
            (rsn(&[2], 2, 2, 0), Weakness::Tkip),
            (rsn(&[2], 4, 2, 0), Weakness::Tkip),
            (rsn(&[2], 2, 4, 0), Weakness::Tkip),
            // WEP as the group cipher.
            (rsn(&[2], 4, 1, 0), Weakness::Wep),
            (rsn(&[2], 4, 5, 0), Weakness::Wep),
            // Group traffic not allowed: a group cipher no block names.
            (rsn(&[8], 4, 7, 0), Weakness::Unknown),
            // A vendor's pairwise cipher alone.
            (rsn(&[2], 99, 4, 0), Weakness::Unknown),
        ];
        for (elements, weakness) in cases {
            assert_eq!(
                Security::of(true, &elements),
                Security::Refused(weakness),
                "{elements:?}"
            );
        }
        // No pairwise cipher at all.
        let input = [
            48, 14, 1, 0, 0x00, 0x0f, 0xac, 4, 0, 0, 1, 0, 0x00, 0x0f, 0xac, 8,
        ];
        let empty = elements::read(&input).unwrap();
        assert_eq!(
            Security::of(true, &empty),
            Security::Refused(Weakness::Unknown)
        );
    }

    #[test]
    fn sae_s_extended_key_suites_are_not_spoken_by_trixie_s_supplicant() {
        assert_eq!(
            offering(&[24], true, true),
            Security::Refused(Weakness::Unknown)
        );
        assert_eq!(
            offering(&[4, 24], true, false),
            personal(vec![KeyManagement::FtPsk], true, false)
        );
        assert_eq!(offering(&[25, 18], true, false), Security::Owe);
    }

    #[test]
    fn every_security_has_its_word() {
        let class = |sae: bool, psk: bool| {
            let mut managements = Vec::new();
            if sae {
                managements.push(KeyManagement::Sae);
            }
            if psk {
                managements.push(KeyManagement::WpaPsk);
            }
            personal(managements, false, false)
        };
        let words: Vec<&str> = [
            Security::Open,
            Security::OweTransition(OweTransition {
                bssid: [0; 6],
                ssid: Vec::new(),
            }),
            Security::Owe,
            class(true, false),
            class(true, true),
            class(false, true),
            Security::Enterprise,
            Security::Refused(Weakness::Wep),
        ]
        .iter()
        .map(Security::word)
        .collect();
        assert_eq!(
            words,
            [
                "open",
                "owe",
                "owe",
                "wpa3Personal",
                "wpa2Wpa3Personal",
                "wpa2Personal",
                "enterprise",
                "refused"
            ]
        );
        let weaknesses: Vec<&str> = [
            Weakness::Wep,
            Weakness::Wpa,
            Weakness::Tkip,
            Weakness::Unknown,
            Weakness::Unreadable,
        ]
        .into_iter()
        .map(Weakness::word)
        .collect();
        assert_eq!(weaknesses, ["wep", "wpa", "tkip", "unknown", "unreadable"]);
    }

    fn passphrase() -> Passphrase {
        Passphrase::new("correct horse".to_owned())
    }

    fn wanted(passphrase: Option<&Passphrase>, declared: bool) -> Wanted<'_> {
        Wanted {
            ssid: b"home",
            hidden: false,
            declared,
            proven: Proven::Nothing,
            passphrase,
        }
    }

    #[test]
    fn a_person_s_network_of_pre_shared_keys_is_joined_by_every_offer() {
        let secret = passphrase();
        let wpa2 = offering(&[2], false, false);
        let ft = offering(&[4, 6], false, false);
        let made = block(&wanted(Some(&secret), false), &[&wpa2, &ft]).unwrap();
        assert_eq!(
            made.key_management(),
            [
                KeyManagement::WpaPsk,
                KeyManagement::WpaPskSha256,
                KeyManagement::FtPsk
            ]
        );
        assert_eq!(made.protection(), Protection::Optional);
        assert!(!made.hash_to_element_only());
        // Every access point requiring protection: required.
        let required = offering(&[2], true, false);
        let made = block(&wanted(Some(&secret), false), &[&required]).unwrap();
        assert_eq!(made.protection(), Protection::Required);
    }

    #[test]
    fn where_any_access_point_offers_sae_the_network_is_joined_by_sae_alone() {
        let secret = passphrase();
        // A transition network: SAE alone, protection required.
        let transition = offering(&[2, 8, 9], false, false);
        let made = block(&wanted(Some(&secret), false), &[&transition]).unwrap();
        assert_eq!(
            made.key_management(),
            [KeyManagement::Sae, KeyManagement::FtSae]
        );
        assert_eq!(made.protection(), Protection::Required);
        // A twin offering a pre-shared key alone, strongest in range,
        // beside a WPA3 network: left out, so that it is never handed the
        // handshake's second message.
        let twin = offering(&[2], false, false);
        let real = offering(&[8], true, false);
        let made = block(&wanted(Some(&secret), false), &[&twin, &real]).unwrap();
        assert_eq!(made.key_management(), [KeyManagement::Sae]);
        // A network joined by SAE before: SAE alone, even where only the
        // twin is in range.
        let proven = Wanted {
            proven: Proven::Sae,
            ..wanted(Some(&secret), false)
        };
        assert_eq!(block(&proven, &[&twin]), Err(Unjoinable::NoSae));
        let made = block(&proven, &[&real]).unwrap();
        assert_eq!(made.key_management(), [KeyManagement::Sae]);
        // An SAE password no pre-shared key takes joins SAE alone.
        let long = Passphrase::new("x".repeat(80));
        let made = block(&wanted(Some(&long), false), &[&transition]).unwrap();
        assert_eq!(
            made.key_management(),
            [KeyManagement::Sae, KeyManagement::FtSae]
        );
    }

    #[test]
    fn the_plan_s_network_is_joined_by_sae_alone_by_hash_to_element_alone() {
        let secret = passphrase();
        let transition = offering(&[2, 8], false, true);
        let made = block(&wanted(Some(&secret), true), &[&transition]).unwrap();
        assert_eq!(made.key_management(), [KeyManagement::Sae]);
        assert_eq!(made.protection(), Protection::Required);
        assert!(made.hash_to_element_only());
        let wpa2 = offering(&[2], false, false);
        assert_eq!(
            block(&wanted(Some(&secret), true), &[&wpa2]),
            Err(Unjoinable::NoSae)
        );
        // SAE by hunting and pecking alone: not the plan's access point.
        let looping = offering(&[8], true, false);
        assert_eq!(
            block(&wanted(Some(&secret), true), &[&looping]),
            Err(Unjoinable::NoHashToElement)
        );
        let made = block(&wanted(Some(&secret), true), &[&looping, &transition]).unwrap();
        assert!(made.hash_to_element_only());
    }

    #[test]
    fn a_network_declared_proved_by_sae_or_secured_is_never_joined_without_its_passphrase() {
        let proven = Wanted {
            proven: Proven::Sae,
            ..wanted(None, false)
        };
        // A person's WPA2 network, its secret locked away in the keyring.
        let secured = Wanted {
            proven: Proven::Secret,
            ..wanted(None, false)
        };
        for twin in [Security::Open, Security::Owe] {
            assert_eq!(
                block(&wanted(None, true), &[&twin]),
                Err(Unjoinable::NeedsPassphrase)
            );
            assert_eq!(block(&proven, &[&twin]), Err(Unjoinable::NeedsPassphrase));
            assert_eq!(block(&secured, &[&twin]), Err(Unjoinable::NeedsPassphrase));
        }
    }

    #[test]
    fn a_twin_without_a_passphrase_is_never_joined_with_one() {
        let secret = passphrase();
        for twin in [Security::Open, Security::Owe] {
            assert_eq!(
                block(&wanted(Some(&secret), false), &[&twin]),
                Err(Unjoinable::Unprotected)
            );
        }
        // Beside the real network, the twin is left out.
        let real = offering(&[8], true, false);
        let made = block(&wanted(Some(&secret), false), &[&Security::Open, &real]).unwrap();
        assert_eq!(made.key_management(), [KeyManagement::Sae]);
        assert!(!made.key_management().contains(&KeyManagement::None));
    }

    #[test]
    fn a_network_that_asks_a_secret_is_never_joined_open_for_want_of_one() {
        // Its passphrase not to hand, the network asking one beside an open
        // or OWE twin, whichever is stronger: asked for, never joined open.
        let owe = Security::OweTransition(OweTransition {
            bssid: [0; 6],
            ssid: b"x".to_vec(),
        });
        for asking in [offering(&[2], false, false), offering(&[8], true, false)] {
            for twin in [&Security::Open, &Security::Owe, &owe] {
                for seen in [[twin, &asking], [&asking, twin]] {
                    assert_eq!(
                        block(&wanted(None, false), &seen),
                        Err(Unjoinable::NeedsPassphrase)
                    );
                }
            }
        }
        // An access point refused, or of 802.1X, asks a secret too: named.
        for (asking, refused) in [
            (Security::Enterprise, Unjoinable::Enterprise),
            (
                Security::Refused(Weakness::Wep),
                Unjoinable::Weak(Weakness::Wep),
            ),
        ] {
            assert_eq!(
                block(&wanted(None, false), &[&Security::Open, &asking]),
                Err(refused)
            );
        }
    }

    #[test]
    fn open_and_owe_networks_are_joined_without_a_secret_owe_first() {
        let made = block(&wanted(None, false), &[&Security::Open]).unwrap();
        assert_eq!(made.key_management(), [KeyManagement::None]);
        assert_eq!(made.protection(), Protection::Disabled);
        let twin = Security::OweTransition(OweTransition {
            bssid: [0; 6],
            ssid: b"x".to_vec(),
        });
        let made = block(&wanted(None, false), &[&twin, &Security::Owe]).unwrap();
        assert_eq!(made.key_management(), [KeyManagement::Owe]);
        assert_eq!(made.protection(), Protection::Required);
        let made = block(&wanted(None, false), &[&Security::Open, &twin]).unwrap();
        assert_eq!(made.key_management(), [KeyManagement::Owe]);
    }

    #[test]
    fn what_is_never_joined_is_refused_naming_why() {
        let secret = passphrase();
        assert_eq!(block(&wanted(None, false), &[]), Err(Unjoinable::Absent));
        let wpa2 = offering(&[2], false, false);
        assert_eq!(
            block(&wanted(None, false), &[&wpa2]),
            Err(Unjoinable::NeedsPassphrase)
        );
        for (security, refused) in [
            (Security::Enterprise, Unjoinable::Enterprise),
            (
                Security::Refused(Weakness::Wep),
                Unjoinable::Weak(Weakness::Wep),
            ),
        ] {
            assert_eq!(
                block(&wanted(None, false), &[&security]),
                Err(refused.clone())
            );
            assert_eq!(
                block(&wanted(Some(&secret), false), &[&security]),
                Err(refused)
            );
        }
        let short = Passphrase::new("short".to_owned());
        assert!(matches!(
            block(&wanted(Some(&short), false), &[&wpa2]),
            Err(Unjoinable::Block(_))
        ));
        let said: Vec<String> = [
            Unjoinable::Weak(Weakness::Tkip),
            Unjoinable::Enterprise,
            Unjoinable::NoSae,
            Unjoinable::NoHashToElement,
            Unjoinable::NeedsPassphrase,
            Unjoinable::Unprotected,
            Unjoinable::Absent,
            Unjoinable::Unanswered,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "its security is refused (tkip)",
                "it authenticates by IEEE 802.1X, which comes with roadmap M21.13",
                "it is joined by WPA3-Personal (SAE) alone -- the plan declares it, or it was joined so before -- and it offers no SAE",
                "the plan declares it, its SAE is by hash-to-element alone, and it offers none",
                "it asks for a passphrase, and none is known",
                "it asks for no passphrase, and its profile holds one: it is not the network the profile was made for",
                "no access point of it is in range",
                "it was not joined within a minute of being asked",
            ]
        );
    }
}
