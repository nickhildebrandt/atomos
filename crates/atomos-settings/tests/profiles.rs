// SPDX-License-Identifier: Apache-2.0

//! The profiles a machine's networks become (Q-052, Q-060): what the image
//! declares, bound by what the settings say, and nothing else.

mod common;

use atomos_desktop_entry::keyfile;
use atomos_network_plan::Authentication;
use atomos_settings::{
    Address, Declared, File, Peer, Place, Settings, Unbound, profiles, with_peer,
};

use common::machines::{
    AWKWARD_SSIDS, LAPTOP, PHONE, bonded, declared, dialled, fixed, joined, joining, linked,
    settings, sided, sided_settings, slotted, tunnelled, uplink, wlan,
};

/// Where the profiles go.
const KEYFILES: &str = "etc/NetworkManager/system-connections";

/// The public half of a device let in after a profile was written: a test's
/// own (Q-251).
const TESTS: &str = "BAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiM=";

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
            "etc/NetworkManager/system-connections/private_port.nmconnection",
            "etc/atomos/secrets",
            "etc/systemd/network/10-atomos-office.link",
            "etc/systemd/network/10-atomos-private_port.link",
        ],
        "a link per socket, by its untagged network -- its port's name where it carries a VLAN \
         as well -- a profile per network and per such port, and which vault entry each secret \
         the profiles leave to an agent is"
    );

    let link = &file(&files, "etc/systemd/network/10-atomos-private_port.link").contents;
    // The card's permanent address, never its current one: a bond member
    // wears its bond's address, and would lose its name at the next udev
    // `add` event.
    assert!(
        link.contains("[Match]\nPermanentMACAddress=a4:bb:6d:00:1f:02\n"),
        "{link}"
    );
    assert!(link.contains("[Link]\nName=private_port\n"), "{link}");
    // The tag left in the frame, for the ingress program to read (decision
    // 0086): this file matches the card before the default its drop-in is
    // beside.
    assert!(
        link.contains("\nReceiveVLANCTAGHardwareAcceleration=false\n"),
        "{link}"
    );
    let office = &file(&files, "etc/systemd/network/10-atomos-office.link").contents;
    assert!(
        office.contains("[Link]\nName=office\n"),
        "a socket of no VLAN is its network:\n{office}"
    );

    let private = file(
        &files,
        "etc/NetworkManager/system-connections/private.nmconnection",
    );
    assert_eq!(
        private.mode, 0o600,
        "NetworkManager refuses one anybody can read"
    );
    // The network a link of its own above the socket, which the kernel
    // hands none of the VLAN's frames (measurement 0487).
    for line in [
        "id=private\n",
        "type=macvlan\n",
        "interface-name=private\n",
        "[macvlan]\nmode=4\nparent=private_port\npromiscuous=false\n",
        "method=manual\naddress1=192.168.10.1/24\nnever-default=true\n",
        "[ipv6]\nmethod=disabled\n",
    ] {
        assert!(
            private.contents.contains(line),
            "{line:?} in:\n{}",
            private.contents
        );
    }
    let port = &file(
        &files,
        "etc/NetworkManager/system-connections/private_port.nmconnection",
    )
    .contents;
    for line in [
        "type=ethernet\n",
        "interface-name=private_port\n",
        "[ipv4]\nmethod=disabled\n",
        "[ipv6]\nmethod=disabled\n",
    ] {
        assert!(port.contains(line), "{line:?} in:\n{port}");
    }

    let guests = &file(
        &files,
        "etc/NetworkManager/system-connections/guests.nmconnection",
    )
    .contents;
    assert!(
        guests.contains("type=vlan\n")
            && guests.contains("[vlan]\nid=40\nparent=private_port\nflags=1\n"),
        "a VLAN device on the socket, named as its untagged network's port:\n{guests}"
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
    // A class's machine's settings name nothing (Q-273): each profile is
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
        wlan: None,
        joined: None,
        range: None,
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
        authentication: Authentication::Chap,
        entry: "isp".to_owned(),
        renewal: atomos_network_plan::Renewal::Learnt,
    };
    assert_eq!(
        profiles(&pppoe, &settings("gw01")),
        Err(Unbound::WirelessPppoe("office".to_owned()))
    );

    // A radio carries no VLAN: a network tagged on a wireless network's
    // socket would leave that network nothing but the socket to be on.
    let radio = Settings::read(
        "hostname: gw01\nnetworks:\n  - network: private\n    socket: a4:bb:6d:00:1f:02\n    \
         tagged: false\n  - network: guests\n    socket: a4:bb:6d:00:1f:09\n    tagged: true\n  \
         - network: office\n    socket: a4:bb:6d:00:1f:09\n    tagged: false\n",
    )
    .expect("settings");
    assert_eq!(
        profiles(&declared(), &radio),
        Err(Unbound::WirelessCarriesVlans("office".to_owned()))
    );
}

#[test]
fn a_pppoe_session_has_the_network_s_name_and_what_it_runs_over_a_name_of_its_own() {
    // Q-112: the session's device is the network's -- the one with the
    // public address, which every rule names -- and its socket is its port,
    // up and with no address of its own.
    let files = profiles(&uplink(Authentication::Chap), &dialled("untagged")).expect("bound");
    assert!(
        file(&files, "etc/systemd/network/10-atomos-external_port.link")
            .contents
            .contains(
                "[Match]\nPermanentMACAddress=a4:bb:6d:00:1f:09\n\n[Link]\nName=external_port\n"
            )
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
        // Not dialled by itself: the keyring lets it dial once its
        // password is there (decision 0032).
        "type=pppoe\ninterface-name=external\nautoconnect=false\nautoconnect-retries=0\n",
        "[pppoe]\nparent=external_port\nusername=isp-user@provider\npassword-flags=1\n",
        // Asked whether its line is there, and proved by CHAP alone, the
        // standard (A-7): every other method refused.
        "[ppp]\nlcp-echo-interval=10\nlcp-echo-failure=3\nrefuse-eap=true\nrefuse-pap=true\n\
         refuse-mschap=true\nrefuse-mschapv2=true\n\n[ipv4]\nmethod=auto\n",
        "[ipv6]\nmethod=disabled\n",
    ] {
        assert!(session.contains(line), "{line:?} in {session}");
    }
    assert!(!session.contains("never-default"), "the way out: {session}");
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
        .check_with(&uplink(Authentication::Chap))
        .expect("a socket only PPPoE uses");
    let files = profiles(&uplink(Authentication::Chap), &settings).expect("bound");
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
    let mut not_a_session = uplink(Authentication::Chap);
    not_a_session[2].address = Address::Dhcp;
    let refused = settings
        .check_with(&not_a_session)
        .expect_err("the socket rule");
    assert!(
        refused.to_string().contains("none untagged"),
        "{}",
        atomos_error::said(&refused)
    );
    settings.check().expect("which the file alone cannot tell");
}

#[test]
fn a_pppoe_session_over_a_bond_runs_over_the_bond() {
    let settings = dialled("bonded");
    settings
        .check_with(&uplink(Authentication::Chap))
        .expect("usable");
    let files = profiles(&uplink(Authentication::Chap), &settings).expect("bound");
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
    settings
        .check_with(&uplink(Authentication::Chap))
        .expect("usable");
    let files = profiles(&uplink(Authentication::Chap), &settings).expect("bound");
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

/// REQ: A-7, M4.29, Q-547's answer -- a session's profile admits CHAP
/// always, PAP only where its set admits it, and never EAP, MS-CHAPv1 or
/// MS-CHAPv2. Technique: partition over the two sets, whole `[ppp]`
/// section. Oracle: the decisions (pppd agrees to every method not
/// refused, pppd(8)), never the writer's current output.
#[test]
fn a_session_s_profile_refuses_every_method_its_set_does_not_admit() {
    for (methods, refused) in [
        (
            Authentication::Chap,
            "refuse-eap=true\nrefuse-pap=true\nrefuse-mschap=true\nrefuse-mschapv2=true\n",
        ),
        (
            Authentication::ChapAndPap,
            "refuse-eap=true\nrefuse-mschap=true\nrefuse-mschapv2=true\n",
        ),
    ] {
        let files = profiles(&uplink(methods), &dialled("untagged")).expect("bound");
        let session = &file(&files, &format!("{KEYFILES}/external.nmconnection")).contents;
        assert!(
            session.ends_with(&format!(
                "[ppp]\nlcp-echo-interval=10\nlcp-echo-failure=3\n{refused}\n[ipv4]\n\
                 method=auto\n\n[ipv6]\nmethod=disabled\n"
            )),
            "{methods}: {session}"
        );
        // CHAP, the standard, is never refused.
        assert!(!session.contains("refuse-chap"), "{methods}: {session}");
    }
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
    let files = profiles(&uplink(Authentication::Chap), &dialled("untagged")).expect("bound");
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
fn a_bond_is_the_port_of_the_network_on_it_and_its_sockets_are_its_ports() {
    let files = profiles(&declared(), &bonded("gw01")).expect("bound");
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "etc/NetworkManager/system-connections/guests.nmconnection",
            "etc/NetworkManager/system-connections/office.nmconnection",
            "etc/NetworkManager/system-connections/private.nmconnection",
            "etc/NetworkManager/system-connections/private_port-port-a4bb6d001f02.nmconnection",
            "etc/NetworkManager/system-connections/private_port-port-a4bb6d001f03.nmconnection",
            "etc/NetworkManager/system-connections/private_port.nmconnection",
            "etc/atomos/secrets",
            "etc/systemd/network/10-atomos-office.link",
        ],
        "no socket of the bond is renamed: the bond's device has the name of its network's \
         port, as it carries a VLAN as well"
    );
    let private = &file(
        &files,
        "etc/NetworkManager/system-connections/private.nmconnection",
    )
    .contents;
    for line in [
        "type=macvlan\n",
        "interface-name=private\n",
        "[macvlan]\nmode=4\nparent=private_port\npromiscuous=false\n",
        "method=manual\naddress1=192.168.10.1/24\n",
    ] {
        assert!(private.contains(line), "{line:?} in:\n{private}");
    }
    let bond = &file(
        &files,
        "etc/NetworkManager/system-connections/private_port.nmconnection",
    )
    .contents;
    for line in [
        "type=bond\n",
        "interface-name=private_port\n",
        "[bond]\nmode=802.3ad\nmiimon=100\nlacp_rate=fast\n",
        "[ipv4]\nmethod=disabled\n",
    ] {
        assert!(bond.contains(line), "{line:?} in:\n{bond}");
    }
    let port = file(
        &files,
        "etc/NetworkManager/system-connections/private_port-port-a4bb6d001f03.nmconnection",
    );
    assert_eq!(port.mode, 0o600);
    for line in [
        "type=ethernet\n",
        "controller=private_port\nport-type=bond\n",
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
        guests.contains("[vlan]\nid=40\nparent=private_port\n"),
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
        // The bond carries `guests` tagged as well: its device is the
        // port of `private`, which is a link above it.
        let private = &file(
            &files,
            "etc/NetworkManager/system-connections/private_port.nmconnection",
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
    // A bond of no VLAN is its network's device, of its name.
    let mut alone = bonded("gw01");
    alone.networks.retain(|wiring| wiring.network != "guests");
    let mut unguested = declared();
    unguested.retain(|network| network.name != "guests");
    let files = profiles(&unguested, &alone).expect("bound");
    let private = &file(
        &files,
        "etc/NetworkManager/system-connections/private.nmconnection",
    )
    .contents;
    assert!(
        private.contains("type=bond\n") && private.contains("[bond]\nmode=802.3ad\n"),
        "{private}"
    );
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
        "etc/NetworkManager/system-connections/private_port-port-pci-000003000.nmconnection",
    )
    .contents;
    assert!(
        port.contains("controller=private_port\nport-type=bond\n"),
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
    // The phone a foreign device, with a preshared key in the vault
    // (decision 0066); the laptop the test's own, with none.
    let mut networks = tunnelled();
    let Address::Tunnel(tunnel) = &mut networks.last_mut().expect("the tunnel").address else {
        panic!("the last network a tunnel");
    };
    tunnel.peers[0] = Peer::foreign(PHONE, "10.99.0.2", "wireguard_preshared_vpn_phone");
    let files = profiles(&networks, &settings("gw01")).expect("bound");
    let tunnel = file(&files, &format!("{KEYFILES}/vpn.nmconnection"));
    assert_eq!(tunnel.mode, 0o600);
    for line in [
        "id=vpn\n",
        "type=wireguard\n",
        "interface-name=vpn\n",
        "[wireguard]\nlisten-port=51821\npeer-routes=false\nprivate-key-flags=1\n",
        // Its preshared key the keyring's, as the private key is.
        &format!("[wireguard-peer.{PHONE}]\nallowed-ips=10.99.0.2/32;\npreshared-key-flags=1\n"),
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
    assert_eq!(
        tunnel.contents.matches("preshared-key-flags=1").count(),
        1,
        "the phone's alone:\n{}",
        tunnel.contents
    );
    assert!(
        !tunnel.contents.contains("private-key=") && !tunnel.contents.contains("preshared-key="),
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
    // The phone's preshared key by the group its peer is written in, as
    // the keyring answers NetworkManager with it; nothing of the laptop's.
    assert!(
        table.contents.contains(&format!(
            "{}\tvpn\twireguard-peer.{PHONE}\tpreshared-key\twireguard_preshared_vpn_phone\n",
            uuid_of(tunnel)
        )),
        "{}",
        table.contents
    );
    assert!(!table.contents.contains(LAPTOP), "{}", table.contents);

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

/// A keyfile's groups, each by its header with its lines: what
/// NetworkManager reads of it, whatever order the groups come in (the
/// keyfile format is GLib's key file, whose groups are named, not placed).
fn groups(keyfile: &str) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut out = std::collections::BTreeMap::new();
    let mut current: Option<String> = None;
    for line in keyfile.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            current = Some(line.to_owned());
            out.entry(line.to_owned()).or_insert_with(Vec::new);
        } else if let Some(group) = &current {
            out.entry(group.clone())
                .or_insert_with(Vec::new)
                .push(line.to_owned());
        }
    }
    out
}

#[test]
fn a_tunnel_s_profile_with_a_peer_more_is_the_profile_written_with_it() {
    // Q-251, by metamorphic relation: the profile as the build wrote it, a
    // device let in after it (`with_peer`), holds the same groups, each with
    // the same lines, as the profile the writer makes where the tunnel names
    // that device among its peers -- and is the written profile byte for byte
    // up to the device's group, at the same place and mode.
    let written = file(
        &profiles(&tunnelled(), &settings("gw01")).expect("bound"),
        &format!("{KEYFILES}/vpn.nmconnection"),
    )
    .clone();
    let device = Peer::device(TESTS, "10.99.0.254");
    let laid = with_peer("vpn", &written.contents, &device).expect("written");
    assert_eq!(
        (laid.path.as_str(), laid.mode),
        (written.path.as_str(), 0o600)
    );
    assert_eq!(
        laid.contents.strip_prefix(written.contents.as_str()),
        Some(format!("\n[wireguard-peer.{TESTS}]\nallowed-ips=10.99.0.254/32;\n").as_str())
    );
    let mut naming = tunnelled();
    if let Some(Declared {
        address: Address::Tunnel(tunnel),
        ..
    }) = naming.iter_mut().find(|network| network.name == "vpn")
    {
        tunnel.peers.push(device.clone());
    }
    let named = file(
        &profiles(&naming, &settings("gw01")).expect("bound"),
        &format!("{KEYFILES}/vpn.nmconnection"),
    )
    .clone();
    assert_eq!(groups(&laid.contents), groups(&named.contents));
    // And a peer of a link, reached and kept open, keeps both in its group.
    let reached = Peer {
        public: TESTS.to_owned(),
        allowed: vec!["10.20.0.0/24".to_owned(), "10.21.0.0/24".to_owned()],
        endpoint: Some("198.51.100.7:51820".to_owned()),
        keepalive: true,
        preshared: None,
    };
    assert_eq!(
        with_peer("vpn", "", &reached).expect("written").contents,
        format!(
            "\n[wireguard-peer.{TESTS}]\nallowed-ips=10.20.0.0/24;10.21.0.0/24;\n\
             endpoint=198.51.100.7:51820\npersistent-keepalive=25\n"
        )
    );
}

/// Every keyfile the profiles are, of every machine the tests bind.
fn every_keyfile() -> Vec<File> {
    every_shape_s_files()
        .into_iter()
        .filter(|file| file.path.ends_with(".nmconnection"))
        .collect()
}

/// Verifies: REQ-SEC-19. Technique: scenario. Oracle: relation.
/// Every profile the tests make: the one reader of the format reads what
/// its writer wrote back to the same lines (decision 0342, amended
/// 2026-12-27).
#[test]
fn every_keyfile_is_written_by_the_one_writer_and_reads_back_whole() {
    let files = every_keyfile();
    assert!(files.len() > 20, "{}", files.len());
    for profile in files {
        let read = keyfile::read(&profile.contents)
            .unwrap_or_else(|refused| panic!("{}: {}", profile.path, atomos_error::said(&refused)));
        assert_eq!(read.to_string(), profile.contents, "{}", profile.path);
    }
    // An SSID reads back as itself, NetworkManager's own escape of `;`
    // aside, or as the list of its bytes.
    for (ssid, _) in AWKWARD_SSIDS {
        let files = profiles(&joining(ssid), &settings("gw01")).expect("bound");
        let office =
            keyfile::read(&file(&files, &format!("{KEYFILES}/office.nmconnection")).contents)
                .expect("read");
        let bytes: Vec<String> = ssid.bytes().map(|byte| byte.to_string()).collect();
        let read = if ssid.is_ascii() {
            office
                .string("wifi", "ssid")
                .map(|read| vec![read.unwrap_or_default().replace("\\;", ";")])
        } else {
            office.list("wifi", "ssid")
        };
        let expected = if ssid.is_ascii() {
            vec![(*ssid).to_owned()]
        } else {
            bytes
        };
        assert_eq!(read, Ok(expected), "{ssid:?}");
    }
}

/// Verifies: REQ-SEC-19. Technique: partition. Oracle: specification.
/// One value of each kind no keyfile holds as it is, refused naming its
/// network; and a line break, which the hand writer let make a line of its
/// own, kept within its value.
#[test]
fn a_value_no_keyfile_holds_as_it_is_is_refused_naming_its_network() {
    // A control character no escape writes, in an account's name.
    let mut bell = uplink(Authentication::Chap);
    for network in &mut bell {
        if let Address::Pppoe { username, .. } = &mut network.address {
            username.push('\u{7}');
        }
    }
    let refused = profiles(&bell, &dialled("untagged")).expect_err("refused");
    let Unbound::Unwritable { network, why } = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(
        (network.as_str(), why),
        ("external", &keyfile::Unwritable::Control('\u{7}'))
    );
    assert_eq!(
        atomos_error::said(&refused),
        "the profile of external cannot be written so that NetworkManager reads it back: the control \
         character '\\u{7}' has no escape in a key file"
    );
    // A line break stays within its value: no key of the account's name
    // comes to stand in a group of its own.
    let mut broken = uplink(Authentication::Chap);
    for network in &mut broken {
        if let Address::Pppoe { username, .. } = &mut network.address {
            username.push_str("\n[connection]\nautoconnect=true");
        }
    }
    let files = profiles(&broken, &dialled("untagged")).expect("bound");
    let session =
        keyfile::read(&file(&files, &format!("{KEYFILES}/external.nmconnection")).contents)
            .expect("read");
    assert_eq!(
        session.string("pppoe", "username"),
        Ok(Some(
            "isp-user@provider\n[connection]\nautoconnect=true".to_owned()
        ))
    );
    assert_eq!(
        session.string("connection", "autoconnect"),
        Ok(Some("false".to_owned()))
    );
    // A peer's key that would close its group's name.
    let closing = Peer::device("a]b", "10.99.0.254");
    assert_eq!(
        with_peer("vpn", "", &closing),
        Err(Unbound::Unwritable {
            network: "vpn".to_owned(),
            why: keyfile::Unwritable::GroupName("wireguard-peer.a]b".to_owned()),
        })
    );
}

#[test]
fn a_fixed_address_on_the_way_out_leaves_through_the_router_beside_it() {
    let files = profiles(&fixed(), &settings("gw01")).expect("bound");
    let office = &file(&files, &format!("{KEYFILES}/office.nmconnection")).contents;
    assert!(
        office.contains("[ipv4]\nmethod=manual\naddress1=198.51.100.20/24\ngateway=198.51.100.1\n"),
        "{office}"
    );
    assert!(!office.contains("never-default"), "{office}");
    // And only there: a network this machine runs names none.
    let private = &file(&files, &format!("{KEYFILES}/private.nmconnection")).contents;
    assert!(!private.contains("gateway="), "{private}");
    // No network names a resolver: the machine asks its own, and a network
    // handed an address is told them.
    for file in &files {
        assert!(!file.contents.contains("dns="), "{}", file.contents);
    }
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
            "gateway=198.51.100.1\nroute-metric=200\nroute-table=1002\n\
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
        "[wireguard]\nlisten-port=51820\npeer-routes=false\nprivate-key-flags=1\n",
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
        "[wireguard]\nlisten-port=51820\npeer-routes=false\nprivate-key-flags=1\n",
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

/// The files of every shape of machine the profiles are made for, each
/// keyfile among them one NetworkManager is to read as written.
fn every_shape_s_files() -> Vec<File> {
    let mut files = profiles(&declared(), &settings("gw01")).expect("bound");
    files.extend(profiles(&declared(), &bonded("gw01")).expect("bound"));
    files.extend(profiles(&declared(), &slotted("gw01")).expect("bound"));
    for how in ["untagged", "tagged", "bonded"] {
        files.extend(profiles(&uplink(Authentication::Chap), &dialled(how)).expect("bound"));
    }
    files.extend(
        profiles(&uplink(Authentication::ChapAndPap), &dialled("untagged")).expect("bound"),
    );
    for (ssid, _) in AWKWARD_SSIDS {
        files.extend(profiles(&joining(ssid), &settings("gw01")).expect("bound"));
    }
    files.extend(profiles(&tunnelled(), &settings("gw01")).expect("bound"));
    files.extend(profiles(&joined(), &settings("gw01")).expect("bound"));
    files.extend(profiles(&linked(), &settings("gw01")).expect("bound"));
    files.extend(profiles(&fixed(), &settings("gw01")).expect("bound"));
    // Side networks learnt by DHCP, their leases' tables and rules (finding
    // acts-r5-1): beside one way out, and beside a way out in its place.
    files.extend(profiles(&sided(), &sided_settings(&[])).expect("bound"));
    let mut placed = sided();
    placed[2].place = Some(Place {
        metric: 100,
        table: 1001,
        neighbours: 33_001,
        marked: 34_001,
        in_its_place: 35_001,
    });
    files.extend(profiles(&placed, &sided_settings(&[])).expect("bound"));
    files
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
    for profile in &every_keyfile() {
        let mut nmcli = atomos_testkit::run::command("unshare")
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
                atomos_error::said(&error)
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
