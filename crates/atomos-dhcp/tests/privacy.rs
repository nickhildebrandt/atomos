// SPDX-License-Identifier: Apache-2.0

//! What a machine tells a network about itself: everything on the
//! project's own network, proven cryptographically, and RFC 7844's
//! anonymity profile on every other.

mod common;

use atomos_dhcp::option;
use atomos_dhcp::privacy::{Grounds, Identity, Medium, Mobility, Proof, Standing};

use common::CARD;

/// The project's own network, proven by an 802.1X server certificate.
fn proven_own() -> Standing {
    Standing::Own {
        proof: Proof::ServerCertificate([7; 32]),
        identity: Identity {
            association: 0x0102_0304,
            duid: vec![0, 4, 0xaa, 0xbb],
            host_name: "desk".to_owned(),
        },
    }
}

#[test]
fn only_a_proven_network_is_the_project_s_own() {
    assert!(proven_own().is_own());
    assert!(!Standing::Foreign.is_own());
}

#[test]
fn a_declared_wired_network_is_own_on_a_stationary_machine_and_802_1x_everywhere() {
    // The coordinator's answer to Q-539: the plan's word on a machine that
    // does not move and its cable; 802.1X on any; nothing else.
    let grounds = |declared_own, medium, mobility, certificate| Grounds {
        declared_own,
        medium,
        mobility,
        certificate,
    };
    let certificate = Some([9; 32]);
    for (medium, mobility) in [
        (Medium::Wired, Mobility::Stationary),
        (Medium::Wired, Mobility::Mobile),
        (Medium::Wireless, Mobility::Stationary),
        (Medium::Wireless, Mobility::Mobile),
    ] {
        for declared_own in [true, false] {
            assert_eq!(
                Proof::of(&grounds(declared_own, medium, mobility, certificate)),
                Some(Proof::ServerCertificate([9; 32])),
                "{medium:?} {mobility:?} {declared_own}"
            );
        }
        let declared = Proof::of(&grounds(true, medium, mobility, None));
        if (medium, mobility) == (Medium::Wired, Mobility::Stationary) {
            assert_eq!(declared, Some(Proof::Declared));
        } else {
            // A laptop at a stranger's cable, any machine over the air:
            // foreign, and no host name sent.
            assert_eq!(declared, None, "{medium:?} {mobility:?}");
        }
        assert_eq!(Proof::of(&grounds(false, medium, mobility, None)), None);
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
