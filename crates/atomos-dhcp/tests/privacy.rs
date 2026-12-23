// SPDX-License-Identifier: Apache-2.0

//! What a machine tells a network about itself: everything on the
//! project's own network, proven by 802.1X or, on a cable, by the plan
//! that places this machine on it, and RFC 7844's anonymity profile on
//! every other.

mod common;

use atomos_dhcp::option;
use atomos_dhcp::privacy::{Grounds, Identity, Medium, Proof, Standing};
use proptest::prelude::*;

use common::CARD;

/// The project's own network, proven by an 802.1X server certificate.
fn proven_own() -> Standing {
    Standing::Own {
        proof: Proof::ServerCertificate([7; 32]),
        identity: identity(),
    }
}

#[test]
fn only_a_proven_network_is_the_project_s_own() {
    assert!(proven_own().is_own());
    assert!(!Standing::Foreign.is_own());
}

/// Who the machine is wherever its network is its own.
fn identity() -> Identity {
    Identity {
        association: 0x0102_0304,
        duid: vec![0, 4, 0xaa, 0xbb],
        host_name: "desk".to_owned(),
    }
}

/// Whose network the link of `grounds` is on, as the engine takes it from
/// `Proof::of`: its own with the proof found, foreign without one.
fn standing(grounds: &Grounds) -> Standing {
    match Proof::of(grounds) {
        Some(proof) => Standing::Own {
            proof,
            identity: identity(),
        },
        None => Standing::Foreign,
    }
}

/// What the client says on its own network: its DUID, its host name and
/// Rapid Commit, and it asks for NTP's servers.
fn says_who_it_is(standing: &Standing) {
    assert_eq!(
        standing.client_identifier(CARD),
        [255, 1, 2, 3, 4, 0, 4, 0xaa, 0xbb]
    );
    assert_eq!(standing.host_name(), Some("desk"));
    assert!(standing.rapid_commit());
    assert!(standing.asked().contains(&option::NTP_SERVERS));
}

/// What the client says on a foreign network (RFC 7844): the card's
/// address as its identifier, no host name, no Rapid Commit, and it asks
/// for the captive portal's API in place of NTP's servers.
fn keeps_to_the_anonymity_profile(standing: &Standing) {
    assert_eq!(
        standing.client_identifier(CARD),
        [1, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
    );
    assert_eq!(standing.host_name(), None);
    assert!(!standing.rapid_commit());
    assert_eq!(standing.asked().last(), Some(&option::CAPTIVE_PORTAL));
}

/// Every medium, whether the plan places this machine on the network, and
/// either certificate, partitioned
/// (the coordinator's answer to Q-539, as amended 2026-12-23): a verified
/// 802.1X certificate proves any network the project's own; on a cable, the
/// plan's declaration that places this machine on the network proves it
/// too; every other network is foreign.
#[test]
fn a_network_is_own_by_its_certificate_or_on_a_cable_where_the_plan_places_this_machine() {
    for medium in [Medium::Wired, Medium::Wireless] {
        for places_this_machine in [true, false] {
            let verified = Grounds {
                medium,
                places_this_machine,
                certificate: Some([9; 32]),
            };
            assert_eq!(
                Proof::of(&verified),
                Some(Proof::ServerCertificate([9; 32])),
                "{verified:?}"
            );
            says_who_it_is(&standing(&verified));

            let unverified = Grounds {
                medium,
                places_this_machine,
                certificate: None,
            };
            if (medium, places_this_machine) == (Medium::Wired, true) {
                assert_eq!(Proof::of(&unverified), Some(Proof::Declared));
                says_who_it_is(&standing(&unverified));
            } else {
                assert_eq!(Proof::of(&unverified), None, "{unverified:?}");
                keeps_to_the_anonymity_profile(&standing(&unverified));
            }
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Whatever certificate 802.1X verified, on whatever link and whether or
    /// not the plan places this machine there: it is the proof, carried as
    /// it was verified.
    #[test]
    fn a_verified_certificate_is_the_proof_as_it_was_verified(
        certificate in any::<[u8; 32]>(),
        wired in any::<bool>(),
        places_this_machine in any::<bool>(),
    ) {
        let grounds = Grounds {
            medium: if wired { Medium::Wired } else { Medium::Wireless },
            places_this_machine,
            certificate: Some(certificate),
        };
        prop_assert_eq!(Proof::of(&grounds), Some(Proof::ServerCertificate(certificate)));
    }
}

#[test]
fn the_own_network_is_asked_for_ntp_and_a_foreign_one_for_its_portal() {
    assert_eq!(
        proven_own().asked(),
        [
            option::SUBNET_MASK,
            option::ROUTER,
            option::DOMAIN_NAME_SERVER,
            option::DOMAIN_NAME,
            option::INTERFACE_MTU,
            option::NTP_SERVERS,
            option::DOMAIN_SEARCH,
            option::CLASSLESS_STATIC_ROUTE,
        ]
    );
    assert_eq!(
        Standing::Foreign.asked(),
        [
            option::SUBNET_MASK,
            option::ROUTER,
            option::DOMAIN_NAME_SERVER,
            option::DOMAIN_NAME,
            option::INTERFACE_MTU,
            option::DOMAIN_SEARCH,
            option::CLASSLESS_STATIC_ROUTE,
            option::CAPTIVE_PORTAL,
        ]
    );
    // Neither asks what RFC 7844 or the policy keeps out: WPAD, classful
    // routes, the vendor's class, NIS, IPv6-only preferred.
    for asked in [proven_own().asked(), Standing::Foreign.asked()] {
        for never in [
            option::WEB_PROXY_AUTO_DISCOVERY,
            option::STATIC_ROUTE,
            option::VENDOR_CLASS_IDENTIFIER,
            option::IPV6_ONLY_PREFERRED,
            40,
            41,
        ] {
            assert!(!asked.contains(&never), "{never} in {asked:?}");
        }
    }
}

#[test]
fn the_client_identifier_is_the_duid_at_home_and_the_card_elsewhere() {
    // RFC 4361, section 6.1: type 255, the association, the DUID.
    assert_eq!(
        proven_own().client_identifier(CARD),
        [255, 1, 2, 3, 4, 0, 4, 0xaa, 0xbb]
    );
    // RFC 7844, section 3.5: type 1 and the card's (randomised) address.
    assert_eq!(
        Standing::Foreign.client_identifier(CARD),
        [1, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
    );
}

#[test]
fn the_host_name_and_rapid_commit_are_said_on_the_own_network_alone() {
    assert_eq!(proven_own().host_name(), Some("desk"));
    assert_eq!(Standing::Foreign.host_name(), None);
    assert!(proven_own().rapid_commit());
    assert!(!Standing::Foreign.rapid_commit());
}
