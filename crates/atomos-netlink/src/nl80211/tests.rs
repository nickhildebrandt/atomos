// SPDX-License-Identifier: Apache-2.0

//! nl80211's messages, written here as the kernel writes them
//! (`net/wireless/nl80211.c`: `nl80211_send_wiphy` in its split parts,
//! `nl80211_send_iface`, `nl80211_get_reg_do`, `nl80211_reg_change_event`),
//! and read back; the numbers held to the kernel's own headers
//! (linux-raw-sys).

use std::collections::BTreeSet;

use linux_raw_sys::netlink as kernel;
use proptest::prelude::{any, proptest};

use super::{
    Combination, Country, DfsRegion, ExtendedFeature, Interface, InterfaceType, Limit, Nl80211,
    Regulatory, RegulatoryChange, Rule, Wiphy, interfaces, merged, regulatory_domain,
    set_regulatory_domain, wiphys,
};
use crate::attributes::{Malformed, Writer, read};
use crate::generic::{Command, Family, Generic};

/// Nested flags, one per interface type, as `nl80211_put_iftypes` writes
/// them.
fn flags(writer: &mut Writer, kind: u16, types: &[u16]) {
    writer.nest(kind, |nest| {
        for flag in types {
            nest.flag(*flag);
        }
    });
}

/// The first part of a wiphy's split dump: its index, name and types.
fn first_part(index: u32) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.u32(1, index).string(2, "phy0");
    flags(&mut writer, 32, &[2, 3, 6]);
    flags(&mut writer, 121, &[6]);
    writer.bytes().expect("written").into_vec()
}

/// A later part: its index and name again, its commands, combinations and
/// extended features, as `mac80211_hwsim` has them -- a station and an
/// access point at once, on one channel.
fn later_part(index: u32) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.u32(1, index).string(2, "phy0");
    writer.nest(50, |commands| {
        commands.u32(1, 37).u32(2, 46);
    });
    writer.nest(120, |combinations| {
        combinations.nest(1, |combination| {
            combination.nest(1, |limits| {
                limits.nest(1, |limit| {
                    limit.u32(1, 2);
                    flags(limit, 2, &[2]);
                });
                limits.nest(2, |limit| {
                    limit.u32(1, 1);
                    flags(limit, 2, &[3]);
                });
            });
            combination.u32(2, 2).flag(3).u32(4, 1);
        });
    });
    // Bits 41 and 49 set: beacon protection and channel validation.
    let mut features = vec![0_u8; 9];
    features[5] = 1 << 1;
    features[6] = 1 << 1;
    writer.put(217, &features).flag(216);
    writer.bytes().expect("written").into_vec()
}

/// Verifies: REQ-NETLINK-24. Technique: partition. Oracle: specification.
/// The numbers of the commands, attributes and features read are the
/// kernel's (`linux/nl80211.h`).
#[test]
fn the_numbers_are_the_kernel_s() {
    use kernel::nl80211_attrs as attrs;
    use kernel::nl80211_commands as commands;
    assert_eq!(super::GET_WIPHY, commands::NL80211_CMD_GET_WIPHY as u8);
    assert_eq!(super::NEW_WIPHY, commands::NL80211_CMD_NEW_WIPHY as u8);
    assert_eq!(super::DELETED_WIPHY, commands::NL80211_CMD_DEL_WIPHY as u8);
    assert_eq!(
        super::GET_INTERFACE,
        commands::NL80211_CMD_GET_INTERFACE as u8
    );
    assert_eq!(
        super::SET_INTERFACE,
        commands::NL80211_CMD_SET_INTERFACE as u8
    );
    assert_eq!(
        super::NEW_INTERFACE,
        commands::NL80211_CMD_NEW_INTERFACE as u8
    );
    assert_eq!(
        super::DELETED_INTERFACE,
        commands::NL80211_CMD_DEL_INTERFACE as u8
    );
    assert_eq!(
        super::REQUEST_SET_REGULATORY,
        commands::NL80211_CMD_REQ_SET_REG as u8
    );
    assert_eq!(super::GET_REGULATORY, commands::NL80211_CMD_GET_REG as u8);
    assert_eq!(
        super::REGULATORY_CHANGE,
        commands::NL80211_CMD_REG_CHANGE as u8
    );
    assert_eq!(
        super::WIPHY_REGULATORY_CHANGE,
        commands::NL80211_CMD_WIPHY_REG_CHANGE as u8
    );
    assert_eq!(
        super::AUTHENTICATE,
        commands::NL80211_CMD_AUTHENTICATE as u32
    );
    for (ours, theirs) in [
        (super::WIPHY, attrs::NL80211_ATTR_WIPHY),
        (super::WIPHY_NAME, attrs::NL80211_ATTR_WIPHY_NAME),
        (super::INTERFACE_INDEX, attrs::NL80211_ATTR_IFINDEX),
        (super::INTERFACE_NAME, attrs::NL80211_ATTR_IFNAME),
        (super::INTERFACE_TYPE, attrs::NL80211_ATTR_IFTYPE),
        (
            super::SUPPORTED_INTERFACE_TYPES,
            attrs::NL80211_ATTR_SUPPORTED_IFTYPES,
        ),
        (super::REGULATORY_COUNTRY, attrs::NL80211_ATTR_REG_ALPHA2),
        (super::REGULATORY_RULES, attrs::NL80211_ATTR_REG_RULES),
        (
            super::REGULATORY_INITIATOR,
            attrs::NL80211_ATTR_REG_INITIATOR,
        ),
        (super::REGULATORY_TYPE, attrs::NL80211_ATTR_REG_TYPE),
        (
            super::SUPPORTED_COMMANDS,
            attrs::NL80211_ATTR_SUPPORTED_COMMANDS,
        ),
        (
            super::INTERFACE_COMBINATIONS,
            attrs::NL80211_ATTR_INTERFACE_COMBINATIONS,
        ),
        (
            super::SOFTWARE_INTERFACE_TYPES,
            attrs::NL80211_ATTR_SOFTWARE_IFTYPES,
        ),
        (super::DFS_REGION, attrs::NL80211_ATTR_DFS_REGION),
        (super::WIRELESS_DEVICE, attrs::NL80211_ATTR_WDEV),
        (
            super::SPLIT_WIPHY_DUMP,
            attrs::NL80211_ATTR_SPLIT_WIPHY_DUMP,
        ),
        (
            super::SELF_MANAGED_REGULATORY,
            attrs::NL80211_ATTR_WIPHY_SELF_MANAGED_REG,
        ),
        (super::EXTENDED_FEATURES, attrs::NL80211_ATTR_EXT_FEATURES),
    ] {
        assert_eq!(u32::from(ours), theirs as u32, "{theirs:?}");
    }
}

/// Verifies: REQ-NETLINK-24. Technique: exhaustive. Oracle: specification.
/// The extended features and interface types read are the kernel's
/// (`linux/nl80211.h`), every interface type among them; a number of none
/// is another type.
#[test]
fn the_features_and_interface_types_are_the_kernel_s() {
    use kernel::nl80211_ext_feature_index as features;
    use kernel::nl80211_iftype as types;
    for (ours, theirs) in [
        (
            ExtendedFeature::BeaconProtection,
            features::NL80211_EXT_FEATURE_BEACON_PROTECTION,
        ),
        (
            ExtendedFeature::BeaconProtectionClient,
            features::NL80211_EXT_FEATURE_BEACON_PROTECTION_CLIENT,
        ),
        (
            ExtendedFeature::OperatingChannelValidation,
            features::NL80211_EXT_FEATURE_OPERATING_CHANNEL_VALIDATION,
        ),
    ] {
        assert_eq!(ours.bit(), theirs as usize, "{theirs:?}");
    }
    for (ours, theirs) in [
        (InterfaceType::Adhoc, types::NL80211_IFTYPE_ADHOC),
        (InterfaceType::Station, types::NL80211_IFTYPE_STATION),
        (InterfaceType::AccessPoint, types::NL80211_IFTYPE_AP),
        (
            InterfaceType::AccessPointVlan,
            types::NL80211_IFTYPE_AP_VLAN,
        ),
        (InterfaceType::Distribution, types::NL80211_IFTYPE_WDS),
        (InterfaceType::Monitor, types::NL80211_IFTYPE_MONITOR),
        (InterfaceType::MeshPoint, types::NL80211_IFTYPE_MESH_POINT),
        (
            InterfaceType::DirectClient,
            types::NL80211_IFTYPE_P2P_CLIENT,
        ),
        (InterfaceType::DirectOwner, types::NL80211_IFTYPE_P2P_GO),
        (
            InterfaceType::DirectDevice,
            types::NL80211_IFTYPE_P2P_DEVICE,
        ),
        (InterfaceType::OutsideContext, types::NL80211_IFTYPE_OCB),
        (InterfaceType::NeighbourAwareness, types::NL80211_IFTYPE_NAN),
    ] {
        assert_eq!(InterfaceType::of(theirs as u16), ours, "{theirs:?}");
    }
    assert_eq!(InterfaceType::of(0), InterfaceType::Other(0));
    assert_eq!(InterfaceType::of(99), InterfaceType::Other(99));
}

/// Verifies: REQ-NETLINK-24. Technique: partition. Oracle: specification.
/// A wiphy's split parts are read and made whole: its types, its
/// combination of a station beside an access point, its protections, and
/// the host's SME.
#[test]
fn a_wiphy_s_parts_are_made_whole_and_say_what_it_runs_and_protects() {
    let Ok(Nl80211::Wiphy(first)) = Nl80211::read(3, &first_part(0)) else {
        panic!("a wiphy");
    };
    let Ok(Nl80211::Wiphy(later)) = Nl80211::read(3, &later_part(0)) else {
        panic!("a wiphy");
    };
    let Ok(Nl80211::Wiphy(another)) = Nl80211::read(3, &first_part(1)) else {
        panic!("a wiphy");
    };
    assert!(
        !first.has(ExtendedFeature::BeaconProtection),
        "not said in the first part"
    );
    let whole = merged([first, later, another]);
    assert_eq!(whole.len(), 2);
    let phy = &whole[0];
    assert_eq!((phy.index, phy.name.as_str()), (0, "phy0"));
    assert_eq!(
        phy.interface_types,
        BTreeSet::from([
            InterfaceType::Station,
            InterfaceType::AccessPoint,
            InterfaceType::Monitor
        ])
    );
    assert_eq!(
        phy.combinations,
        [Combination {
            limits: vec![
                Limit {
                    most: 2,
                    types: BTreeSet::from([InterfaceType::Station])
                },
                Limit {
                    most: 1,
                    types: BTreeSet::from([InterfaceType::AccessPoint])
                },
            ],
            most: 2,
            channels: 1,
            beacons_match: true,
        }]
    );
    assert!(phy.access_point_beside_station());
    assert!(phy.has(ExtendedFeature::BeaconProtection));
    assert!(!phy.has(ExtendedFeature::BeaconProtectionClient));
    assert!(phy.has(ExtendedFeature::OperatingChannelValidation));
    assert!(phy.host_sme());
    assert!(phy.self_managed_regulatory);
    // The second wiphy said its first part alone: no combination, no
    // access point beside a station.
    assert!(!whole[1].access_point_beside_station());
    assert!(!whole[1].host_sme());
}

/// A wiphy of `types`, with `combinations` and `software` types.
fn radio(
    types: &[InterfaceType],
    software: &[InterfaceType],
    combinations: Vec<Combination>,
) -> Wiphy {
    Wiphy {
        index: 0,
        name: "phy0".to_owned(),
        interface_types: types.iter().copied().collect(),
        software_interface_types: software.iter().copied().collect(),
        combinations,
        commands: BTreeSet::new(),
        extended_features: Vec::new(),
        self_managed_regulatory: false,
    }
}

fn limit(most: u32, types: &[InterfaceType]) -> Limit {
    Limit {
        most,
        types: types.iter().copied().collect(),
    }
}

/// Verifies: REQ-NETLINK-24. Technique: decision-table. Oracle: specification.
/// An access point beside a station: by a combination that places each in
/// a limit with room and holds both in its most, or by one of them being a
/// software type; never where the wiphy is not both.
#[test]
fn an_access_point_beside_a_station_is_judged_by_the_combinations() {
    use InterfaceType::{AccessPoint, Monitor, Station};
    let combination = |limits: Vec<Limit>, most: u32| Combination {
        limits,
        most,
        channels: 1,
        beacons_match: false,
    };
    let both = [Station, AccessPoint];
    // One limit holding both types, room for two.
    assert!(
        radio(&both, &[], vec![combination(vec![limit(2, &both)], 2)])
            .access_point_beside_station()
    );
    // One limit of both types, room for one only.
    assert!(
        !radio(&both, &[], vec![combination(vec![limit(1, &both)], 2)])
            .access_point_beside_station()
    );
    // Room in the limits, but not in the most.
    assert!(
        !radio(
            &both,
            &[],
            vec![combination(
                vec![limit(1, &[Station]), limit(1, &[AccessPoint])],
                1
            )]
        )
        .access_point_beside_station()
    );
    // The first limit takes the station where the second alone holds the
    // access point: the matching tries the other placing.
    assert!(
        radio(
            &both,
            &[],
            vec![combination(vec![limit(1, &both), limit(1, &[Station])], 2)]
        )
        .access_point_beside_station()
    );
    // No combination with an access point.
    assert!(
        !radio(
            &both,
            &[],
            vec![combination(vec![limit(2, &[Station, Monitor])], 2)]
        )
        .access_point_beside_station()
    );
    // A software type needs no combination.
    assert!(radio(&both, &[AccessPoint], vec![]).access_point_beside_station());
    // Not both types at all.
    assert!(!radio(&[Station], &[AccessPoint], vec![]).access_point_beside_station());
    assert!(!radio(&[AccessPoint], &[Station], vec![]).access_point_beside_station());
}

/// Verifies: REQ-NETLINK-24. Technique: partition. Oracle: specification.
#[test]
fn interfaces_and_their_changes_are_read() {
    let mut writer = Writer::new();
    writer
        .u32(3, 4)
        .string(4, "wlan0")
        .u32(1, 0)
        .u32(5, 2)
        .put(153, &7_u64.to_ne_bytes());
    let bytes = writer.bytes().expect("written");
    let interface = Interface {
        wiphy: 0,
        device: 7,
        netdev: Some((4, "wlan0".to_owned())),
        kind: Some(InterfaceType::Station),
    };
    assert_eq!(
        Nl80211::read(7, &bytes),
        Ok(Nl80211::Interface(interface.clone()))
    );
    assert_eq!(
        Nl80211::read(6, &bytes),
        Ok(Nl80211::InterfaceChanged(interface.clone()))
    );
    assert_eq!(
        Nl80211::read(8, &bytes),
        Ok(Nl80211::InterfaceGone(interface))
    );
    // A Wi-Fi Direct device: no netdev.
    let mut device = Writer::new();
    device.u32(1, 0).put(153, &8_u64.to_ne_bytes());
    assert_eq!(
        Nl80211::read(7, &device.bytes().expect("written")),
        Ok(Nl80211::Interface(Interface {
            wiphy: 0,
            device: 8,
            netdev: None,
            kind: None,
        }))
    );
    // An index without a name, and a device number of the wrong size.
    let mut half = Writer::new();
    half.u32(3, 4).u32(1, 0).put(153, &8_u64.to_ne_bytes());
    assert_eq!(
        Nl80211::read(7, &half.bytes().expect("written")),
        Err(Malformed)
    );
    let mut short = Writer::new();
    short.u32(1, 0).u32(153, 8);
    assert_eq!(
        Nl80211::read(7, &short.bytes().expect("written")),
        Err(Malformed)
    );
    let mut gone = Writer::new();
    gone.u32(1, 3).string(2, "phy3");
    assert_eq!(
        Nl80211::read(4, &gone.bytes().expect("written")),
        Ok(Nl80211::WiphyGone(3))
    );
}

/// Verifies: REQ-NETLINK-24. Technique: partition. Oracle: specification.
/// A regulatory domain: its country, radar region and rules, each region
/// and a region of none, a domain without its country and a rule without
/// its end.
#[test]
fn a_regulatory_domain_is_read() {
    let mut writer = Writer::new();
    writer.string(33, "DE").u8(146, 2);
    writer.nest(34, |rules| {
        rules.nest(1, |rule| {
            rule.u32(1, 0)
                .u32(2, 2_400_000)
                .u32(3, 2_483_500)
                .u32(4, 40_000)
                .u32(5, 0)
                .u32(6, 2_000);
        });
        rules.nest(2, |rule| {
            rule.u32(1, 1 << 4)
                .u32(2, 5_250_000)
                .u32(3, 5_330_000)
                .u32(4, 80_000)
                .u32(5, 0)
                .u32(6, 2_000)
                .u32(7, 60_000);
        });
    });
    let bytes = writer.bytes().expect("written");
    assert_eq!(
        Nl80211::read(31, &bytes),
        Ok(Nl80211::Regulatory(Regulatory {
            country: "DE".to_owned(),
            wiphy: None,
            dfs: Some(DfsRegion::Etsi),
            rules: vec![
                Rule {
                    flags: 0,
                    start: 2_400_000,
                    end: 2_483_500,
                    bandwidth: 40_000,
                    antenna_gain: 0,
                    eirp: 2_000,
                    cac: None,
                },
                Rule {
                    flags: 16,
                    start: 5_250_000,
                    end: 5_330_000,
                    bandwidth: 80_000,
                    antenna_gain: 0,
                    eirp: 2_000,
                    cac: Some(60_000),
                },
            ],
        }))
    );
    for (region, said) in [
        (0, DfsRegion::Unset),
        (1, DfsRegion::Fcc),
        (3, DfsRegion::Japan),
    ] {
        let mut writer = Writer::new();
        writer.string(33, "00").u8(146, region).u32(1, 2);
        let Ok(Nl80211::Regulatory(domain)) = Nl80211::read(31, &writer.bytes().expect("written"))
        else {
            panic!("a domain");
        };
        assert_eq!((domain.dfs, domain.wiphy), (Some(said), Some(2)));
    }
    let mut unknown = Writer::new();
    unknown.string(33, "00").u8(146, 4);
    assert_eq!(
        Nl80211::read(31, &unknown.bytes().expect("written")),
        Err(Malformed)
    );
    let mut countryless = Writer::new();
    countryless.u8(146, 1);
    assert_eq!(
        Nl80211::read(31, &countryless.bytes().expect("written")),
        Err(Malformed)
    );
    // A rule without its end.
    let mut ruled = Writer::new();
    ruled.string(33, "00").nest(34, |rules| {
        rules.nest(1, |rule| {
            rule.u32(1, 0).u32(2, 1);
        });
    });
    assert_eq!(
        Nl80211::read(31, &ruled.bytes().expect("written")),
        Err(Malformed)
    );
}

/// Verifies: REQ-NETLINK-24. Technique: partition. Oracle: specification.
/// A change of the regulatory domain, announced as the kernel's or as one
/// wiphy's, and one without its kind, malformed.
#[test]
fn a_regulatory_domain_s_change_is_read() {
    let mut change = Writer::new();
    change.u8(48, 1).u8(49, 0).string(33, "DE");
    let change = change.bytes().expect("written");
    let changed = RegulatoryChange {
        initiator: 1,
        kind: 0,
        country: Some("DE".to_owned()),
        wiphy: None,
    };
    assert_eq!(
        Nl80211::read(36, &change),
        Ok(Nl80211::RegulatoryChanged(changed.clone()))
    );
    assert_eq!(
        Nl80211::read(113, &change),
        Ok(Nl80211::RegulatoryChanged(changed))
    );
    let mut kindless = Writer::new();
    kindless.u8(48, 1);
    assert_eq!(
        Nl80211::read(36, &kindless.bytes().expect("written")),
        Err(Malformed)
    );
}

/// Verifies: REQ-NETLINK-24, REQ-NETLINK-4. Technique: partition. Oracle: specification.
#[test]
fn a_message_of_a_command_not_read_or_without_what_it_needs_is_malformed() {
    for command in [0, 1, 2, 5, 27, 37, 200] {
        assert_eq!(
            Nl80211::read(command, &first_part(0)),
            Err(Malformed),
            "{command}"
        );
    }
    // A wiphy without its name, a combination without its most, a limit
    // without its types, a command of the wrong size.
    let mut nameless = Writer::new();
    nameless.u32(1, 0);
    assert_eq!(
        Nl80211::read(3, &nameless.bytes().expect("written")),
        Err(Malformed)
    );
    let mut writer = Writer::new();
    writer
        .u32(1, 0)
        .string(2, "phy0")
        .nest(120, |combinations| {
            combinations.nest(1, |combination| {
                combination.u32(4, 1);
            });
        });
    assert_eq!(
        Nl80211::read(3, &writer.bytes().expect("written")),
        Err(Malformed)
    );
    let mut writer = Writer::new();
    writer
        .u32(1, 0)
        .string(2, "phy0")
        .nest(120, |combinations| {
            combinations.nest(1, |combination| {
                combination.nest(1, |limits| {
                    limits.nest(1, |limit| {
                        limit.u32(1, 1);
                    });
                });
                combination.u32(2, 1).u32(4, 1);
            });
        });
    assert_eq!(
        Nl80211::read(3, &writer.bytes().expect("written")),
        Err(Malformed)
    );
    let mut writer = Writer::new();
    writer.u32(1, 0).string(2, "phy0").nest(50, |commands| {
        commands.u8(1, 37);
    });
    assert_eq!(
        Nl80211::read(3, &writer.bytes().expect("written")),
        Err(Malformed)
    );
    // An interface of a type past every type's 16 bits.
    let mut typed = Writer::new();
    typed
        .u32(1, 0)
        .put(153, &9_u64.to_ne_bytes())
        .u32(5, 0x1_0000);
    assert_eq!(
        Nl80211::read(7, &typed.bytes().expect("written")),
        Err(Malformed)
    );
}

/// Verifies: REQ-NETLINK-24. Technique: partition. Oracle: specification.
/// The requests: the split dump of wiphys, the interfaces, the domain read,
/// and the domain set to a country's -- its code with its NUL, as iw writes
/// it.
#[test]
fn the_requests_are_written_as_the_kernel_reads_them() {
    let asked = wiphys().expect("written");
    assert_eq!(asked.command(), 1);
    assert_eq!(asked.attributes(), [4, 0, 174, 0]);
    assert_eq!(interfaces().expect("written").command(), 5);
    assert_eq!(regulatory_domain().expect("written").command(), 31);
    let set = set_regulatory_domain(Country::new("DE").expect("a country")).expect("written");
    assert_eq!(set.command(), 27);
    let said = read(set.attributes()).expect("attributes");
    assert_eq!((said[0].kind, said[0].value), (33, &b"DE\0"[..]));
    assert_eq!(
        read(
            set_regulatory_domain(Country::WORLD)
                .expect("written")
                .attributes()
        )
        .expect("attributes")[0]
            .value,
        b"00\0"
    );
}

/// Verifies: REQ-NETLINK-24. Technique: boundary. Oracle: specification.
/// A country is two capital letters or the world's `00`.
#[test]
fn a_country_is_two_capital_letters_or_the_world() {
    assert_eq!(
        Country::new("DE")
            .map(|country| country.code().to_owned())
            .as_deref(),
        Some("DE")
    );
    assert_eq!(Country::new("00"), Some(Country::WORLD));
    for refused in ["de", "D", "DEU", "", "0D", "D1", "99", "\u{c4}E"] {
        assert_eq!(Country::new(refused), None, "{refused}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-NETLINK-24, REQ-NETLINK-4. Technique: property. Oracle: invariant.
    /// Property: any bytes are read as nl80211's or refused, never a panic.
    #[test]
    fn any_bytes_are_read_as_nl80211_s_or_refused(
        command in any::<u8>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let _ = Nl80211::read(command, &bytes);
    }

    /// Verifies: REQ-NETLINK-24. Technique: property. Oracle: invariant.
    /// Property: a wiphy made whole holds what every one of its parts said,
    /// whatever the order the parts come in.
    #[test]
    fn a_wiphy_is_the_same_whole_whatever_the_order_of_its_parts(swap in any::<bool>()) {
        let first = Nl80211::read(3, &first_part(0));
        let later = Nl80211::read(3, &later_part(0));
        let (Ok(Nl80211::Wiphy(first)), Ok(Nl80211::Wiphy(later))) = (first, later) else {
            panic!("parts");
        };
        let parts = if swap { vec![later.clone(), first.clone()] } else { vec![first.clone(), later.clone()] };
        let whole = merged(parts);
        proptest::prop_assert_eq!(whole.len(), 1);
        proptest::prop_assert!(whole[0].interface_types.is_superset(&first.interface_types));
        proptest::prop_assert_eq!(&whole[0].combinations, &later.combinations);
        proptest::prop_assert_eq!(&whole[0].extended_features, &later.extended_features);
    }
}

/// Verifies: REQ-NETLINK-24, REQ-NETLINK-21. Technique: partition. Oracle: specification.
/// The regulatory group carries a beacon hint (`NL80211_CMD_REG_BEACON_HINT`,
/// 42), which no reader of atomos reads, beside the changes of the domain:
/// it is passed over, and the change after it read.
#[test]
fn a_beacon_hint_among_the_regulatory_announcements_is_passed_over() {
    let notified = |command: u8, written: fn(&mut Writer)| {
        let message = Command::of::<Nl80211>(command, written)
            .expect("written")
            .to(0x1c);
        crate::Requests::default()
            .framed(&message, 0)
            .bytes()
            .to_vec()
    };
    let datagram = [
        notified(42, |hint| {
            hint.u32(1, 0);
        }),
        notified(36, |change| {
            change.u8(48, 1).u8(49, 0).string(33, "DE");
        }),
    ]
    .concat();
    let mut heard = Vec::new();
    crate::announced(&datagram, |message: Generic<Nl80211>| {
        heard.push(message.message);
    })
    .expect("read, and passed over");
    assert_eq!(
        heard,
        [Nl80211::RegulatoryChanged(RegulatoryChange {
            initiator: 1,
            kind: 0,
            country: Some("DE".to_owned()),
            wiphy: None,
        })]
    );
}

/// Verifies: REQ-NETLINK-24, REQ-NETLINK-21. Technique: partition. Oracle: specification.
/// The fuzz target's seeds read as the kernel's answers they stand for: a
/// wiphy in two parts -- its types and commands, then a combination of a
/// station and an access point and its extended features --, made whole,
/// and the world's regulatory domain with one rule.
#[test]
fn the_fuzzers_seeds_are_read() {
    let read = |name: &str| {
        let request = wiphys().expect("written").to(0x15);
        let mut answer = crate::Requests::default().framed(&request, 0).answer();
        let mut said = Vec::new();
        let heard = answer.read(
            &crate::seed("read_nl80211_message", name),
            |message: crate::generic::Generic<Nl80211>| said.push(message.message),
        );
        (heard.expect("read"), said)
    };
    let (heard, said) = read("wiphy.bin");
    assert_eq!(heard, crate::Heard::Dumped);
    let parts = said.into_iter().filter_map(|message| match message {
        Nl80211::Wiphy(wiphy) => Some(wiphy),
        _ => None,
    });
    let [wiphy]: [Wiphy; 1] = merged(parts).try_into().expect("one wiphy");
    assert_eq!((wiphy.index, wiphy.name.as_str()), (0, "phy0"));
    assert_eq!(
        wiphy.interface_types,
        BTreeSet::from([InterfaceType::Station, InterfaceType::AccessPoint])
    );
    assert!(wiphy.host_sme());
    assert!(wiphy.access_point_beside_station());
    for feature in [
        ExtendedFeature::BeaconProtection,
        ExtendedFeature::BeaconProtectionClient,
        ExtendedFeature::OperatingChannelValidation,
    ] {
        assert!(wiphy.has(feature), "{feature:?}");
    }
    let (heard, said) = read("regulatory.bin");
    assert_eq!(heard, crate::Heard::Acknowledged);
    assert_eq!(
        said,
        [Nl80211::Regulatory(Regulatory {
            country: "00".to_owned(),
            wiphy: None,
            dfs: Some(DfsRegion::Unset),
            rules: vec![Rule {
                flags: 0,
                start: 2_402_000,
                end: 2_472_000,
                bandwidth: 40_000,
                antenna_gain: 0,
                eirp: 2000,
                cac: None,
            }],
        })]
    );
}
