// SPDX-License-Identifier: Apache-2.0

//! The profiles a machine's networks become (Q-052, Q-060): what the image
//! declares, bound by what the settings say, and nothing else.

use atomos_settings::{
    Address, Authentication, Declared, File, Peer, Place, Settings, Tunnel, Unbound, Wlan, port_of,
    profiles, vlan_of,
};

/// Where the profiles go.
const KEYFILES: &str = "etc/NetworkManager/system-connections";

/// A gateway's three networks: one it runs on a socket of its own, a guest
/// network tagged on the same socket, and a wireless one it joins and routes
/// out of.
fn declared() -> Vec<Declared> {
    vec![
        Declared {
            name: "private".to_owned(),
            address: Address::Manual("192.168.10.1/24".to_owned()),
            vlan: Some(10),
            way_out: false,
            place: None,
            gateway: None,
            resolvers: Vec::new(),
            wlan: None,
            joined: None,
        },
        Declared {
            name: "guests".to_owned(),
            address: Address::Manual("192.168.40.1/24".to_owned()),
            vlan: Some(40),
            way_out: false,
            place: None,
            gateway: None,
            resolvers: Vec::new(),
            wlan: None,
            joined: None,
        },
        Declared {
            name: "office".to_owned(),
            address: Address::Dhcp,
            vlan: None,
            way_out: true,
            place: None,
            gateway: None,
            resolvers: Vec::new(),
            wlan: Some(wlan("Office 5GHz")),
            joined: None,
        },
    ]
}

/// The gateway with its way out on a fixed address its provider handed it,
/// and the provider's router beside it (Q-275).
fn fixed() -> Vec<Declared> {
    let mut networks = declared();
    networks[2] = Declared {
        name: "office".to_owned(),
        address: Address::Manual("198.51.100.20/24".to_owned()),
        vlan: None,
        way_out: true,
        place: None,
        gateway: Some("198.51.100.1".to_owned()),
        resolvers: vec!["9.9.9.9".to_owned(), "149.112.112.112".to_owned()],
        wlan: None,
        joined: None,
    };
    networks
}

/// A wireless network broadcast as `ssid`, its passphrase the vault's
/// `office-wlan`.
fn wlan(ssid: &str) -> Wlan {
    Wlan {
        ssid: ssid.to_owned(),
        entry: "office-wlan".to_owned(),
    }
}

/// The same gateway, the wireless network it joins broadcast as `ssid`.
fn joining(ssid: &str) -> Vec<Declared> {
    let mut networks = declared();
    networks[2].wlan = Some(wlan(ssid));
    networks
}

/// Names a key file would misread written as they are: a leading space it
/// drops, a backslash it takes for an escape, semicolons it takes for a list
/// of bytes -- and one that is not ASCII at all.
const AWKWARD_SSIDS: [(&str, &str); 6] = [
    (" Office", "\\sOffice"),
    ("  two", "\\s\\stwo"),
    ("back\\slash", "back\\\\slash"),
    ("1;2;", "1\\\\;2\\\\;"),
    ("trailing ", "trailing "),
    ("Caf\u{e9}", "67;97;102;195;169;"),
];

fn settings(hostname: &str) -> Settings {
    Settings::read(&format!(
        "hostname: {hostname}\nnetworks:\n  - network: private\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: false\n  - network: guests\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: true\n  - network: office\n    socket: \
         a4:bb:6d:00:1f:09\n    tagged: false\n"
    ))
    .expect("settings")
}

/// The same gateway with its private network on a bond of two sockets, in
/// LACP, and the guest network tagged on the bond.
fn bonded(hostname: &str) -> Settings {
    Settings::read(&format!(
        "hostname: {hostname}\nbonds:\n  - name: trunk\n    sockets: \
         [a4:bb:6d:00:1f:02, a4:bb:6d:00:1f:03]\nnetworks:\n  - network: private\n    socket: \
         trunk\n    tagged: false\n  - network: guests\n    socket: trunk\n    tagged: true\n  \
         - network: office\n    socket: a4:bb:6d:00:1f:09\n    tagged: false\n"
    ))
    .expect("settings")
}

/// The same gateway on identical hardware, its sockets named by the PCI slots
/// they are in (Q-119): the bond of two, and the wireless card.
fn slotted(hostname: &str) -> Settings {
    Settings::read(&format!(
        "hostname: {hostname}\nbonds:\n  - name: trunk\n    sockets: \
         [pci-0000:03:00.0, pci-0000:03:00.1]\nnetworks:\n  - network: private\n    socket: \
         trunk\n    tagged: false\n  - network: guests\n    socket: trunk\n    tagged: true\n  \
         - network: office\n    socket: pci-0000:04:00.0\n    tagged: false\n"
    ))
    .expect("settings")
}

/// A gateway whose uplink is a PPPoE session: on a socket of its own, or --
/// the commonest German uplink -- tagged with VLAN 7 on the modem's socket,
/// which carries nothing else (Q-121).
fn uplink(authentication: Option<Authentication>) -> Vec<Declared> {
    let mut networks = declared();
    networks[2] = Declared {
        name: "external".to_owned(),
        address: Address::Pppoe {
            username: "isp-user@provider".to_owned(),
            authentication,
            entry: "isp".to_owned(),
        },
        vlan: Some(7),
        way_out: true,
        place: None,
        gateway: None,
        resolvers: Vec::new(),
        wlan: None,
        joined: None,
    };
    networks
}

/// The PPPoE uplink's settings: on the socket untagged, tagged there, or on a
/// bond.
fn dialled(how: &str) -> Settings {
    let (bonds, socket, tagged) = match how {
        "untagged" => ("", "a4:bb:6d:00:1f:09", false),
        "tagged" => ("", "a4:bb:6d:00:1f:09", true),
        bonded => (
            "bonds:\n  - name: modem\n    mode: active-backup\n    sockets: \
             [a4:bb:6d:00:1f:08, a4:bb:6d:00:1f:09]\n",
            "modem",
            bonded != "bonded untagged",
        ),
    };
    Settings::read(&format!(
        "hostname: gw01\n{bonds}networks:\n  - network: private\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: false\n  - network: guests\n    socket: \
         a4:bb:6d:00:1f:02\n    tagged: true\n  - network: external\n    socket: {socket}\n    \
         tagged: {tagged}\n"
    ))
    .expect("settings")
}

/// The gateway, with a `WireGuard` network of its own beside its wired ones
/// (Q-132): two peers, one key with a slash and a plus in it.
fn tunnelled() -> Vec<Declared> {
    let mut networks = declared();
    networks.push(Declared {
        name: "vpn".to_owned(),
        address: Address::Tunnel(Tunnel {
            interface: "vpn".to_owned(),
            address: "10.99.0.1/24".to_owned(),
            port: 51821,
            entry: "wireguard_vpn".to_owned(),
            peers: vec![
                Peer::device(PHONE, "10.99.0.2"),
                Peer::device(LAPTOP, "10.99.0.3"),
            ],
            to: None,
        }),
        vlan: None,
        way_out: false,
        place: None,
        gateway: None,
        resolvers: Vec::new(),
        wlan: None,
        joined: None,
    });
    networks
}

/// The gateway, its private network joined by a `WireGuard` access (Q-132):
/// the tunnel beside the wire, with the machine's address there alone.
fn joined() -> Vec<Declared> {
    let mut networks = declared();
    networks[0].joined = Some(Tunnel {
        interface: "private-wg".to_owned(),
        address: "192.168.10.1/32".to_owned(),
        port: 51820,
        entry: "wireguard_private".to_owned(),
        peers: vec![Peer::device(LAPTOP, "192.168.10.201")],
        to: None,
    });
    networks
}

/// The gateway as Berlin's end of a link between sites, `ber-ham` (Q-274):
/// at its address on its network alone, the other end let in from the other
/// site's networks, dialled at its fixed address, the way kept open.
fn linked() -> Vec<Declared> {
    let mut networks = declared();
    networks.push(Declared {
        name: "ber-ham".to_owned(),
        address: Address::Tunnel(Tunnel {
            interface: "ber-ham".to_owned(),
            address: "192.168.10.1/32".to_owned(),
            port: 51820,
            entry: "wireguard_ber-ham_gw01".to_owned(),
            peers: vec![Peer {
                public: LAPTOP.to_owned(),
                allowed: vec!["192.168.20.0/24".to_owned(), "192.168.30.0/24".to_owned()],
                endpoint: Some("198.51.100.20:51820".to_owned()),
                keepalive: true,
            }],
            to: Some("gw-hamburg".to_owned()),
        }),
        vlan: None,
        way_out: false,
        place: None,
        gateway: None,
        resolvers: Vec::new(),
        wlan: None,
        joined: None,
    });
    networks
}

/// Two peers' public keys, as `wg pubkey` prints them.
const PHONE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const LAPTOP: &str = "+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=";

fn file<'a>(files: &'a [atomos_settings::File], path: &str) -> &'a atomos_settings::File {
    files
        .iter()
        .find(|file| file.path == path)
        .unwrap_or_else(|| {
            panic!(
                "no {path} among {:?}",
                files.iter().map(|f| &f.path).collect::<Vec<_>>()
            )
        })
}

#[test]
fn every_socket_gets_its_name_and_every_network_its_profile() {
    let files = profiles(&declared(), &settings("gw01")).expect("bound");
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "etc/NetworkManager/system-connections/guests.nmconnection",
            "etc/NetworkManager/system-connections/office.nmconnection",
            "etc/NetworkManager/system-connections/private.nmconnection",
            "etc/atomos/secrets",
            "etc/systemd/network/10-atomos-office.link",
            "etc/systemd/network/10-atomos-private.link",
        ],
        "a link per socket, by its untagged network, a profile per network, and which vault \
         entry each secret the profiles leave to an agent is"
    );

    let link = &file(&files, "etc/systemd/network/10-atomos-private.link").contents;
    assert!(
        link.contains("[Match]\nMACAddress=a4:bb:6d:00:1f:02\n"),
        "{link}"
    );
    assert!(link.contains("[Link]\nName=private\n"), "{link}");

    let private = file(
        &files,
        "etc/NetworkManager/system-connections/private.nmconnection",
    );
    assert_eq!(
        private.mode, 0o600,
        "NetworkManager refuses one anybody can read"
    );
    for line in [
        "id=private\n",
        "type=ethernet\n",
        "interface-name=private\n",
        "method=manual\naddress1=192.168.10.1/24\nnever-default=true\n",
        "[ipv6]\nmethod=disabled\n",
    ] {
        assert!(
            private.contents.contains(line),
            "{line:?} in:\n{}",
            private.contents
        );
    }

    let guests = &file(
        &files,
        "etc/NetworkManager/system-connections/guests.nmconnection",
    )
    .contents;
    assert!(
        guests.contains("type=vlan\n")
            && guests.contains("[vlan]\nid=40\nparent=private\nflags=1\n"),
        "a VLAN device on the socket's untagged network:\n{guests}"
    );

    let office = &file(
        &files,
        "etc/NetworkManager/system-connections/office.nmconnection",
    )
    .contents;
    for line in [
        "type=wifi\n",
        "ssid=Office 5GHz\n",
        // WPA3-Personal alone, management frames protected, required.
        "[wifi-security]\nkey-mgmt=sae\npmf=3\npsk-flags=1\n",
        "method=auto\n",
    ] {
        assert!(office.contains(line), "{line:?} in:\n{office}");
    }
    assert!(!office.contains("wpa-psk"), "no WPA2:\n{office}");
    assert!(
        !office.contains("never-default"),
        "the way out routes by default:\n{office}"
    );
    assert!(
        !office.contains("psk="),
        "no secret in a profile:\n{office}"
    );
}

#[test]
fn settings_that_name_no_machine_are_named_before_they_are_bound() {
    // A class's device's settings name nothing (Q-273): each profile is
    // written for a machine by its name, which its image gives first.
    let mut unnamed = settings("gw01");
    unnamed.hostname = None;
    assert_eq!(
        profiles(&declared(), &unnamed).expect_err("for no machine"),
        Unbound::Unnamed
    );
}

#[test]
fn a_network_keeps_its_identity_on_its_machine_and_nowhere_else() {
    let uuid = |hostname: &str, network: &str| -> String {
        let files = profiles(&declared(), &settings(hostname)).expect("bound");
        let contents = &file(
            &files,
            &format!("etc/NetworkManager/system-connections/{network}.nmconnection"),
        )
        .contents;
        contents
            .lines()
            .find_map(|line| line.strip_prefix("uuid="))
            .expect("a uuid")
            .to_owned()
    };
    assert_eq!(uuid("gw01", "private"), uuid("gw01", "private"), "§13");
    assert_ne!(uuid("gw01", "private"), uuid("gw01", "guests"));
    assert_ne!(uuid("gw01", "private"), uuid("gw02", "private"));
    let shape: Vec<usize> = uuid("gw01", "private").split('-').map(str::len).collect();
    assert_eq!(shape, [8, 4, 4, 4, 12]);
}

#[test]
fn a_binding_that_does_not_fit_the_image_is_refused() {
    let mut fewer = declared();
    fewer.retain(|network| network.name != "office");
    assert_eq!(
        profiles(&fewer, &settings("gw01")),
        Err(Unbound::NotDeclared("office".to_owned()))
    );

    let mut more = declared();
    more.push(Declared {
        name: "lab".to_owned(),
        address: Address::Dhcp,
        vlan: None,
        way_out: false,
        place: None,
        gateway: None,
        resolvers: Vec::new(),
        wlan: None,
        joined: None,
    });
    assert_eq!(
        profiles(&more, &settings("gw01")),
        Err(Unbound::NotBound("lab".to_owned()))
    );

    let mut idless = declared();
    idless[1].vlan = None;
    assert_eq!(
        profiles(&idless, &settings("gw01")),
        Err(Unbound::TaggedWithoutId("guests".to_owned()))
    );

    let mut wireless = declared();
    wireless[1].wlan = Some(wlan("Guests"));
    assert_eq!(
        profiles(&wireless, &settings("gw01")),
        Err(Unbound::TaggedWireless("guests".to_owned()))
    );

    let mut pppoe = declared();
    pppoe[2].address = Address::Pppoe {
        username: "isp-user".to_owned(),
        authentication: None,
        entry: "isp".to_owned(),
    };
    assert_eq!(
        profiles(&pppoe, &settings("gw01")),
        Err(Unbound::WirelessPppoe("office".to_owned()))
    );
}

#[test]
fn a_pppoe_session_has_the_network_s_name_and_what_it_runs_over_a_name_of_its_own() {
    // Q-112: the session's device is the network's -- the one with the
    // public address, which every rule names -- and its socket is its port,
    // up and with no address of its own.
    let files = profiles(&uplink(None), &dialled("untagged")).expect("bound");
    assert!(
        file(&files, "etc/systemd/network/10-atomos-external_port.link")
            .contents
            .contains("MACAddress=a4:bb:6d:00:1f:09\n\n[Link]\nName=external_port\n")
    );
    let port = &file(&files, &format!("{KEYFILES}/external_port.nmconnection")).contents;
    for line in [
        "type=ethernet\n",
        "interface-name=external_port\n",
        "[ipv4]\nmethod=disabled\n",
        "[ipv6]\nmethod=disabled\n",
    ] {
        assert!(port.contains(line), "{line:?} in {port}");
    }
    let session = &file(&files, &format!("{KEYFILES}/external.nmconnection")).contents;
    for line in [
        "type=pppoe\ninterface-name=external\nautoconnect-retries=0\n",
        "[pppoe]\nparent=external_port\nusername=isp-user@provider\npassword-flags=1\n",
        // Asked whether its line is there, and negotiated: nothing refused
        // but EAP and MS-CHAPv1, which are refused always.
        "[ppp]\nlcp-echo-interval=10\nlcp-echo-failure=3\nrefuse-eap=true\nrefuse-mschap=true\n\n\
         [ipv4]\nmethod=auto\n",
        "[ipv6]\nmethod=disabled\n",
    ] {
        assert!(session.contains(line), "{line:?} in {session}");
    }
    assert!(!session.contains("never-default"), "the way out: {session}");
    for negotiated in ["refuse-pap", "refuse-chap", "refuse-mschapv2"] {
        assert!(!session.contains(negotiated), "negotiated: {session}");
    }
    assert!(!session.contains("password="), "no secret: {session}");
}

#[test]
fn a_wired_network_that_asks_for_its_address_asks_again_however_long_it_is_not_answered() {
    // Measurement 0059: four tries of 45 seconds, then five minutes of
    // nothing -- for a router's uplink, minutes offline after its
    // provider's DHCP server is back. A written address has nothing to ask,
    // and a WLAN's tries are its radio's.
    let mut networks = declared();
    networks[2].wlan = None;
    let files = profiles(&networks, &settings("gw01")).expect("bound");
    let office = &file(&files, &format!("{KEYFILES}/office.nmconnection")).contents;
    assert!(
        office.contains("type=ethernet\ninterface-name=office\nautoconnect-retries=0\n"),
        "{office}"
    );
    let private = &file(&files, &format!("{KEYFILES}/private.nmconnection")).contents;
    assert!(!private.contains("autoconnect-retries"), "{private}");
    let wireless = profiles(&declared(), &settings("gw01")).expect("bound");
    let office = &file(&wireless, &format!("{KEYFILES}/office.nmconnection")).contents;
    assert!(!office.contains("autoconnect-retries"), "{office}");
}

#[test]
fn a_socket_only_pppoe_uses_is_named_after_it_with_the_vlan_device_between() {
    // Q-121: VLAN 7 on the modem's socket, which carries nothing else.
    let settings = dialled("tagged");
    settings
        .check_with(&uplink(None))
        .expect("a socket only PPPoE uses");
    let files = profiles(&uplink(None), &settings).expect("bound");
    assert!(
        file(&files, "etc/systemd/network/10-atomos-external_port.link")
            .contents
            .contains("Name=external_port\n")
    );
    let vlan = &file(&files, &format!("{KEYFILES}/external_vlan.nmconnection")).contents;
    for line in [
        "type=vlan\n",
        "interface-name=external_vlan\n",
        "[vlan]\nid=7\nparent=external_port\n",
        "[ipv4]\nmethod=disabled\n",
    ] {
        assert!(vlan.contains(line), "{line:?} in {vlan}");
    }
    assert!(
        file(&files, &format!("{KEYFILES}/external_port.nmconnection"))
            .contents
            .contains("[ipv4]\nmethod=disabled\n")
    );
    assert!(
        file(&files, &format!("{KEYFILES}/external.nmconnection"))
            .contents
            .contains("[pppoe]\nparent=external_vlan\n")
    );

    // The socket rule stays as it was for every other socket: a network that
    // is no session cannot be the only one there, tagged.
    let mut not_a_session = uplink(None);
    not_a_session[2].address = Address::Dhcp;
    let refused = settings
        .check_with(&not_a_session)
        .expect_err("the socket rule");
    assert!(
        refused.to_string().contains("none untagged"),
        "{}",
        atomos_journal::said(&refused)
    );
    settings.check().expect("which the file alone cannot tell");
}

#[test]
fn a_pppoe_session_over_a_bond_runs_over_the_bond() {
    let settings = dialled("bonded");
    settings.check_with(&uplink(None)).expect("usable");
    let files = profiles(&uplink(None), &settings).expect("bound");
    let bond = &file(&files, &format!("{KEYFILES}/external_port.nmconnection")).contents;
    assert!(
        bond.contains("type=bond\n") && bond.contains("mode=active-backup\n"),
        "{bond}"
    );
    assert!(
        file(
            &files,
            &format!("{KEYFILES}/external_port-port-a4bb6d001f08.nmconnection")
        )
        .contents
        .contains("controller=external_port\n")
    );
    assert!(
        file(&files, &format!("{KEYFILES}/external_vlan.nmconnection"))
            .contents
            .contains("parent=external_port\n")
    );
}

#[test]
fn a_pppoe_session_on_an_untagged_bond_runs_over_the_bond_itself() {
    let settings = dialled("bonded untagged");
    settings.check_with(&uplink(None)).expect("usable");
    let files = profiles(&uplink(None), &settings).expect("bound");
    let bond = &file(&files, &format!("{KEYFILES}/external_port.nmconnection")).contents;
    assert!(
        bond.contains("type=bond\n") && bond.contains("[ipv4]\nmethod=disabled\n"),
        "{bond}"
    );
    let session = &file(&files, &format!("{KEYFILES}/external.nmconnection")).contents;
    assert!(
        session.contains("[pppoe]\nparent=external_port\n"),
        "{session}"
    );
}

#[test]
fn a_chosen_way_of_proving_it_refuses_every_other() {
    for (chosen, refused) in [
        (
            Authentication::Pap,
            "refuse-eap=true\nrefuse-chap=true\nrefuse-mschap=true\nrefuse-mschapv2=true\n",
        ),
        (
            Authentication::Chap,
            "refuse-eap=true\nrefuse-pap=true\nrefuse-mschap=true\nrefuse-mschapv2=true\n",
        ),
    ] {
        let files = profiles(&uplink(Some(chosen)), &dialled("untagged")).expect("bound");
        let session = &file(&files, &format!("{KEYFILES}/external.nmconnection")).contents;
        assert!(session.contains(refused), "{chosen:?}: {session}");
    }
    let files = profiles(
        &uplink(Some(Authentication::MsChapV2)),
        &dialled("untagged"),
    )
    .expect("bound");
    let session = &file(
        &files,
        "etc/NetworkManager/system-connections/external.nmconnection",
    )
    .contents;
    assert!(
        session.ends_with(
            "[ppp]\nlcp-echo-interval=10\nlcp-echo-failure=3\nrefuse-eap=true\nrefuse-pap=true\n\
             refuse-chap=true\nrefuse-mschap=true\n\n[ipv4]\nmethod=auto\n\n[ipv6]\n\
             method=disabled\n"
        ),
        "{session}"
    );
    assert_eq!(
        Authentication::ALL.map(Authentication::word),
        ["pap", "chap", "ms_chap_v2"]
    );
}

#[test]
fn which_vault_entry_each_secret_is_lies_beside_the_profiles_and_no_secret_does() {
    // A wireless passphrase and a PPPoE password, each of which the profile
    // leaves to an agent: the table says which profile, by its uuid, which
    // setting and key, and which entry -- names only, and root's alone.
    let table = |files: &[File]| {
        let table = file(files, "etc/atomos/secrets");
        assert_eq!(table.mode, 0o600);
        table
            .contents
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let uuid_of = |files: &[File], network: &str| {
        file(files, &format!("{KEYFILES}/{network}.nmconnection"))
            .contents
            .lines()
            .find_map(|line| line.strip_prefix("uuid="))
            .unwrap_or_else(|| panic!("{network}'s profile has no uuid"))
            .to_owned()
    };
    let files = profiles(&declared(), &settings("gw01")).expect("bound");
    assert_eq!(
        table(&files),
        [format!(
            "{}\toffice\t802-11-wireless-security\tpsk\toffice-wlan",
            uuid_of(&files, "office")
        )]
    );
    let files = profiles(&uplink(None), &dialled("untagged")).expect("bound");
    assert_eq!(
        table(&files),
        [format!(
            "{}\texternal\tpppoe\tpassword\tisp",
            uuid_of(&files, "external")
        )]
    );

    // A machine whose profiles leave nothing to an agent has no table.
    let mut plain = declared();
    plain[2].wlan = None;
    let files = profiles(&plain, &settings("gw01")).expect("bound");
    assert!(
        files.iter().all(|file| file.path != "etc/atomos/secrets"),
        "a table with nothing in it"
    );
}

#[test]
fn a_derived_name_keeps_its_suffix_and_the_kernel_s_fifteen_characters() {
    assert_eq!(port_of("external"), "external_port");
    assert_eq!(vlan_of("external"), "external_vlan");
    assert_eq!(port_of("a_very_long_net"), "a_very_lon_port");
    assert_eq!(port_of("a_very_long_net").len(), 15);
}

#[test]
fn a_bond_is_the_port_of_the_network_on_it_and_its_sockets_are_its_ports() {
    let files = profiles(&declared(), &bonded("gw01")).expect("bound");
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "etc/NetworkManager/system-connections/guests.nmconnection",
            "etc/NetworkManager/system-connections/office.nmconnection",
            "etc/NetworkManager/system-connections/private-port-a4bb6d001f02.nmconnection",
            "etc/NetworkManager/system-connections/private-port-a4bb6d001f03.nmconnection",
            "etc/NetworkManager/system-connections/private.nmconnection",
            "etc/atomos/secrets",
            "etc/systemd/network/10-atomos-office.link",
        ],
        "no socket of the bond is renamed: the bond's device has the network's name"
    );
    let private = &file(
        &files,
        "etc/NetworkManager/system-connections/private.nmconnection",
    )
    .contents;
    for line in [
        "type=bond\n",
        "interface-name=private\n",
        "[bond]\nmode=802.3ad\nmiimon=100\nlacp_rate=fast\n",
        "method=manual\naddress1=192.168.10.1/24\n",
    ] {
        assert!(private.contains(line), "{line:?} in:\n{private}");
    }
    let port = file(
        &files,
        "etc/NetworkManager/system-connections/private-port-a4bb6d001f03.nmconnection",
    );
    assert_eq!(port.mode, 0o600);
    for line in [
        "type=ethernet\n",
        "controller=private\nport-type=bond\n",
        "[ethernet]\nmac-address=A4:BB:6D:00:1F:03\n",
    ] {
        assert!(
            port.contents.contains(line),
            "{line:?} in:\n{}",
            port.contents
        );
    }
    assert!(
        !port.contents.contains("[ipv4]") && !port.contents.contains("interface-name"),
        "a port has no address and no name of its own:\n{}",
        port.contents
    );
    let guests = &file(
        &files,
        "etc/NetworkManager/system-connections/guests.nmconnection",
    )
    .contents;
    assert!(
        guests.contains("[vlan]\nid=40\nparent=private\n"),
        "a tagged network sits on the bond as on a socket:\n{guests}"
    );

    // Each socket's identity is its own, and the machine's.
    let uuids: Vec<String> = files
        .iter()
        .filter_map(|file| {
            file.contents
                .lines()
                .find_map(|line| line.strip_prefix("uuid="))
                .map(str::to_owned)
        })
        .collect();
    let mut distinct = uuids.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), uuids.len(), "{uuids:?}");
    let again = profiles(&declared(), &bonded("gw01")).expect("bound");
    assert_eq!(files, again, "§13");
    assert_ne!(
        files,
        profiles(&declared(), &bonded("gw02")).expect("bound")
    );
}

#[test]
fn every_mode_is_the_kernel_s_and_a_wireless_network_is_on_no_bond() {
    use atomos_settings::Mode;
    for mode in Mode::ALL {
        let mut settings = bonded("gw01");
        settings.bonds[0].mode = mode;
        let files = profiles(&declared(), &settings).expect("bound");
        let private = &file(
            &files,
            "etc/NetworkManager/system-connections/private.nmconnection",
        )
        .contents;
        assert!(
            private.contains(&format!("[bond]\nmode={}\nmiimon=100\n", mode.kernel())),
            "{private}"
        );
        // LACP's rate is LACP's alone: the other modes have no messages to
        // send faster, and NetworkManager refuses the option beside them.
        assert_eq!(
            private.contains("lacp_rate=fast\n"),
            mode == Mode::Lacp,
            "{private}"
        );
    }
    let mut wireless = declared();
    wireless[0].wlan = Some(wlan("Private"));
    assert_eq!(
        profiles(&wireless, &bonded("gw01")),
        Err(Unbound::BondedWireless("private".to_owned()))
    );
}

#[test]
fn a_socket_named_by_its_slot_is_matched_by_its_slot() {
    // A `.link` file with `Path=` for the card, and the bond's sockets found
    // by `match.path` -- never by a hardware address nobody wrote down.
    let files = profiles(&declared(), &slotted("gw01")).expect("bound");
    let link = &file(&files, "etc/systemd/network/10-atomos-office.link").contents;
    assert!(
        link.contains("[Match]\nPath=pci-0000:04:00.0\n\n[Link]\nName=office\n"),
        "{link}"
    );
    assert!(!link.contains("MACAddress"), "{link}");
    let port = &file(
        &files,
        "etc/NetworkManager/system-connections/private-port-pci-000003000.nmconnection",
    )
    .contents;
    assert!(
        port.contains("controller=private\nport-type=bond\n"),
        "{port}"
    );
    assert!(port.contains("[match]\npath=pci-0000:03:00.0;\n"), "{port}");
    assert!(!port.contains("mac-address"), "{port}");
}

#[test]
fn an_ssid_is_written_as_networkmanager_writes_it() {
    for (ssid, written) in AWKWARD_SSIDS {
        let files = profiles(&joining(ssid), &settings("gw01")).expect("bound");
        let office = &file(
            &files,
            "etc/NetworkManager/system-connections/office.nmconnection",
        )
        .contents;
        assert!(
            office.contains(&format!("\nssid={written}\n")),
            "{ssid:?} in:\n{office}"
        );
    }
}

#[test]
fn a_wireguard_network_of_its_own_is_its_tunnel_and_on_no_socket() {
    let files = profiles(&tunnelled(), &settings("gw01")).expect("bound");
    let tunnel = file(&files, &format!("{KEYFILES}/vpn.nmconnection"));
    assert_eq!(tunnel.mode, 0o600);
    for line in [
        "id=vpn\n",
        "type=wireguard\n",
        "interface-name=vpn\n",
        "[wireguard]\nlisten-port=51821\nprivate-key-flags=1\n",
        &format!("[wireguard-peer.{PHONE}]\nallowed-ips=10.99.0.2/32;\n"),
        &format!("[wireguard-peer.{LAPTOP}]\nallowed-ips=10.99.0.3/32;\n"),
        "[ipv4]\nmethod=manual\naddress1=10.99.0.1/24\n",
        "[ipv6]\nmethod=disabled\n",
    ] {
        assert!(
            tunnel.contents.contains(line),
            "{line:?} in:\n{}",
            tunnel.contents
        );
    }
    assert!(
        !tunnel.contents.contains("private-key="),
        "no key in it: the keyring answers with it"
    );
    // No socket: no name given to any, and nothing in the settings for it.
    assert!(
        !files
            .iter()
            .any(|file| file.path.starts_with("etc/systemd/network")
                && file.contents.contains("vpn")),
        "{files:?}"
    );
    let table = file(&files, "etc/atomos/secrets");
    assert!(
        table
            .contents
            .contains("\tvpn\twireguard\tprivate-key\twireguard_vpn\n"),
        "{}",
        table.contents
    );

    // And bound to a socket, as if a wire carried it: refused.
    let wired = Settings::read(
        "hostname: gw01\nnetworks:\n  - network: private\n    socket: a4:bb:6d:00:1f:02\n    \
         tagged: false\n  - network: guests\n    socket: a4:bb:6d:00:1f:02\n    tagged: true\n  \
         - network: office\n    socket: a4:bb:6d:00:1f:09\n    tagged: false\n  \
         - network: vpn\n    socket: a4:bb:6d:00:1f:0a\n    tagged: false\n",
    )
    .expect("settings");
    assert_eq!(
        profiles(&tunnelled(), &wired),
        Err(Unbound::TunnelBound("vpn".to_owned()))
    );
}

#[test]
fn a_fixed_address_on_the_way_out_leaves_through_the_router_beside_it() {
    let files = profiles(&fixed(), &settings("gw01")).expect("bound");
    let office = &file(&files, &format!("{KEYFILES}/office.nmconnection")).contents;
    assert!(
        office.contains(
            "[ipv4]\nmethod=manual\naddress1=198.51.100.20/24\ngateway=198.51.100.1\n\
             dns=9.9.9.9;149.112.112.112;\n"
        ),
        "{office}"
    );
    assert!(!office.contains("never-default"), "{office}");
    // And only there: a network this machine runs names none.
    let private = &file(&files, &format!("{KEYFILES}/private.nmconnection")).contents;
    assert!(!private.contains("gateway="), "{private}");
    // Nor resolvers: it asks its own, and a network handed an address is
    // told them.
    assert!(!private.contains("dns="), "{private}");
}

#[test]
fn one_of_several_ways_out_routes_by_a_table_of_its_own_in_its_place() {
    // Multi-WAN (Q-272): the second of two ways out, its routes in its own
    // table at 200, asked for its neighbours, for what the firewall marked
    // as its own, and whole in its place; one that is no way out names none.
    let second = Place {
        metric: 200,
        table: 1002,
        neighbours: 33_002,
        marked: 34_002,
        in_its_place: 35_002,
    };
    let mut networks = fixed();
    networks[2].place = Some(second);
    let files = profiles(&networks, &settings("gw01")).expect("bound");
    let office = &file(&files, &format!("{KEYFILES}/office.nmconnection")).contents;
    assert!(
        office.contains(
            "dns=9.9.9.9;149.112.112.112;\nroute-metric=200\nroute-table=1002\n\
             routing-rule1=priority 33002 table 1002 suppress_prefixlength 0\n\
             routing-rule2=priority 34002 fwmark 1002 table 1002\n\
             routing-rule3=priority 35002 table 1002\n\n[ipv6]"
        ),
        "{office}"
    );
    networks[0].place = Some(second);
    let files = profiles(&networks, &settings("gw01")).expect("bound");
    let private = &file(&files, &format!("{KEYFILES}/private.nmconnection")).contents;
    assert!(
        private.contains("never-default=true\n")
            && !private.contains("route-metric")
            && !private.contains("route-table")
            && !private.contains("routing-rule"),
        "{private}"
    );
}

#[test]
fn a_link_between_sites_is_a_tunnel_of_its_own_whose_peer_is_the_other_end() {
    let files = profiles(&linked(), &settings("gw01")).expect("bound");
    let tunnel = file(&files, &format!("{KEYFILES}/ber-ham.nmconnection"));
    assert_eq!(tunnel.mode, 0o600);
    for line in [
        "a WireGuard\n# link between sites, to gw-hamburg (Q-274).\n",
        "interface-name=ber-ham\n",
        "[wireguard]\nlisten-port=51820\nprivate-key-flags=1\n",
        &format!(
            "[wireguard-peer.{LAPTOP}]\nallowed-ips=192.168.20.0/24;192.168.30.0/24;\n\
             endpoint=198.51.100.20:51820\npersistent-keepalive=25\n"
        ),
        "[ipv4]\nmethod=manual\naddress1=192.168.10.1/32\n",
    ] {
        assert!(
            tunnel.contents.contains(line),
            "{line:?} in:\n{}",
            tunnel.contents
        );
    }
    let table = file(&files, "etc/atomos/secrets");
    assert!(
        table
            .contents
            .contains("\tber-ham\twireguard\tprivate-key\twireguard_ber-ham_gw01\n"),
        "{}",
        table.contents
    );
}

#[test]
fn a_network_with_a_wire_is_joined_by_a_tunnel_beside_it() {
    let files = profiles(&joined(), &settings("gw01")).expect("bound");
    // The wire's profile is as it was.
    let wire = file(&files, &format!("{KEYFILES}/private.nmconnection"));
    assert!(wire.contents.contains("address1=192.168.10.1/24\n"));
    let tunnel = file(&files, &format!("{KEYFILES}/private-wg.nmconnection"));
    assert_eq!(tunnel.mode, 0o600);
    for line in [
        "id=private-wg\n",
        "type=wireguard\n",
        "interface-name=private-wg\n",
        "[wireguard]\nlisten-port=51820\nprivate-key-flags=1\n",
        &format!("[wireguard-peer.{LAPTOP}]\nallowed-ips=192.168.10.201/32;\n"),
        // The machine's address alone: the network's prefix is the wire's,
        // and the peers' routes are their own.
        "[ipv4]\nmethod=manual\naddress1=192.168.10.1/32\n",
    ] {
        assert!(
            tunnel.contents.contains(line),
            "{line:?} in:\n{}",
            tunnel.contents
        );
    }
    assert_ne!(uuid_of(tunnel), uuid_of(wire), "two profiles, two uuids");
    // Its key is the vault's, by the profile that asks for it.
    let table = file(&files, "etc/atomos/secrets");
    assert!(
        table.contents.contains(&format!(
            "{}\tprivate-wg\twireguard\tprivate-key\twireguard_private\n",
            uuid_of(tunnel)
        )),
        "{}",
        table.contents
    );
}

/// The uuid a profile says it is.
fn uuid_of(profile: &File) -> &str {
    profile
        .contents
        .lines()
        .find_map(|line| line.strip_prefix("uuid="))
        .expect("a uuid")
}

/// What NetworkManager makes of a keyfile: its own, as `nmcli --offline`
/// writes it back -- every key and value of ours has to be in it, so that a
/// value it dropped or changed is one this test does not let through.
///
/// nmcli is Debian's, as an image installs it, laid over the machine's in
/// namespaces of the test's own (decision 0077): nothing of NetworkManager
/// is installed where the tests run. `--offline` asks no daemon and no bus;
/// the namespaces' run directory and network are the test's all the same.
#[test]
#[ignore = "an oracle: needs the pinned nmcli and unshare, and the mechanism stage runs it"]
fn nmcli_reads_every_profile_as_written() {
    use std::io::Write as _;
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; mount -t tmpfs tmpfs /run || exit 1; exec nmcli \
         --offline connection modify connection.zone ''",
        atomos_testkit::oracle::laid_over()
    );
    // A program the test starts runs through within its category's bound,
    // the namespaces' first process ended with it.
    let bound = atomos_testkit::timeout::Timeout::Start
        .duration()
        .as_secs()
        .to_string();
    let mut files = profiles(&declared(), &settings("gw01")).expect("bound");
    files.extend(profiles(&declared(), &bonded("gw01")).expect("bound"));
    files.extend(profiles(&declared(), &slotted("gw01")).expect("bound"));
    for how in ["untagged", "tagged", "bonded"] {
        files.extend(profiles(&uplink(None), &dialled(how)).expect("bound"));
    }
    files.extend(
        profiles(&uplink(Some(Authentication::Chap)), &dialled("untagged")).expect("bound"),
    );
    for (ssid, _) in AWKWARD_SSIDS {
        files.extend(profiles(&joining(ssid), &settings("gw01")).expect("bound"));
    }
    files.extend(profiles(&tunnelled(), &settings("gw01")).expect("bound"));
    files.extend(profiles(&joined(), &settings("gw01")).expect("bound"));
    files.extend(profiles(&linked(), &settings("gw01")).expect("bound"));
    files.extend(profiles(&fixed(), &settings("gw01")).expect("bound"));
    for profile in files
        .iter()
        .filter(|file| file.path.ends_with(".nmconnection"))
    {
        let mut nmcli = std::process::Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--net",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "timeout",
                &bound,
                "sh",
                "-c",
                &script,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("unshare runs: util-linux's, which every Debian machine has");
        // A script that ended before nmcli read its input -- an overlay
        // refused -- closed the pipe: what it said is the failure, below.
        if let Err(error) = nmcli
            .stdin
            .take()
            .expect("its input")
            .write_all(profile.contents.as_bytes())
        {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe,
                "{}",
                atomos_journal::said(&error)
            );
        }
        let read = nmcli.wait_with_output().expect("it answers");
        let theirs = String::from_utf8_lossy(&read.stdout);
        assert!(
            read.status.success(),
            "{}: {}{theirs}",
            profile.path,
            String::from_utf8_lossy(&read.stderr)
        );
        let pairs = |text: &str| -> Vec<(String, String)> {
            let mut section = String::new();
            text.lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .filter_map(|line| {
                    if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                        section = name.to_owned();
                        return None;
                    }
                    let (key, value) = line.split_once('=')?;
                    Some((format!("{section}.{key}"), value.to_owned()))
                })
                .collect()
        };
        let theirs = pairs(&theirs);
        for pair in pairs(&profile.contents) {
            assert!(
                theirs.contains(&pair),
                "{}: NetworkManager does not keep {pair:?}; it wrote back {theirs:?}",
                profile.path
            );
        }
    }
}
