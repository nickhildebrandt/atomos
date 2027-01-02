// SPDX-License-Identifier: Apache-2.0

//! A service that answers on the network and binds nothing itself: the
//! socket unit systemd binds its sockets by, written beside it and enabled,
//! who may send to them said on both units, and sockets a unit cannot say as
//! given refused.

mod common;

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Framing, Listening, Service, Serving};
use atomos_program_manifest::ProgramManifest;

use common::units::plain;

/// [`plain`], answering on two addresses, on one datagram and one stream
/// port each, to the two networks the addresses are on.
fn answering_on_two_networks() -> Service {
    answering_as(plain())
}

/// `program`'s unit, answering on two addresses as
/// [`answering_on_two_networks`] does.
fn answering_as(program: ProgramManifest) -> Service {
    Service {
        serving: Some(Serving {
            addresses: vec!["192.168.10.1".to_owned(), "10.20.30.1".to_owned()],
            datagrams: vec![123],
            streams: vec![4460],
            from: vec!["192.168.10.0/24".to_owned(), "10.20.16.0/20".to_owned()],
        }),
        ..Service::declared(program)
    }
}

/// The text of the file at `path` in `rootfs`.
fn read(rootfs: &Rootfs, path: &str) -> String {
    String::from_utf8(rootfs.read(path).expect("written").to_vec()).expect("text")
}

#[test]
fn a_service_that_answers_on_the_network_is_handed_sockets_open_to_its_networks_alone() {
    // Each address a socket of each kind for each port, bound before the
    // address is the machine's (FreeBind=yes), the networks on the socket
    // unit, whose control group's filter sees the sockets' packets
    // (systemd.resource-control(5)), and a `%` in the description said as
    // itself.
    let mut rootfs = Rootfs::new();
    let service = answering_as(ProgramManifest {
        description: "A thing that answers 100%".to_owned(),
        ..plain()
    });
    systemd::install(&mut rootfs, atomos_modules::systemd::ID, &service).expect("installed");
    let socket = read(&rootfs, "/etc/systemd/system/thing.socket");
    assert!(
        socket.ends_with(
            "[Unit]\nDescription=The sockets of: A thing that answers 100%%\n\n[Socket]\n\
             ListenDatagram=192.168.10.1:123\nListenStream=192.168.10.1:4460\n\
             ListenDatagram=10.20.30.1:123\nListenStream=10.20.30.1:4460\nFreeBind=yes\n\
             IPAddressAllow=192.168.10.0/24 10.20.16.0/20\nIPAddressDeny=any\nAccept=no\n\n\
             [Install]\nWantedBy=sockets.target\n"
        ),
        "{socket}"
    );
    assert!(
        rootfs
            .entries()
            .contains_key("etc/systemd/system/sockets.target.wants/thing.socket")
    );
    // The service needs its sockets, and says the same networks for
    // whatever it would open itself.
    let unit = read(&rootfs, "/etc/systemd/system/thing.service");
    for line in [
        "Requires=thing.socket\n",
        "After=thing.socket\n",
        "IPAddressAllow=192.168.10.0/24 10.20.16.0/20\nIPAddressDeny=any\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
}

#[test]
fn sockets_on_the_network_a_unit_cannot_say_as_given_are_refused() {
    let with = |change: fn(&mut Serving)| {
        let mut service = answering_on_two_networks();
        if let Some(serving) = service.serving.as_mut() {
            change(serving);
        }
        service
    };
    let beside_records = Service {
        listening: Some(Listening {
            path: "/run/thing/socket".to_owned(),
            framing: Framing::Records,
            mode: 0o666,
            owner: None,
            name: None,
        }),
        ..answering_on_two_networks()
    };
    for (service, said) in [
        (beside_records, "would be one file"),
        (
            with(|serving| serving.addresses.clear()),
            "it serves on no address",
        ),
        (
            with(|serving| serving.addresses.push("fe80::1".to_owned())),
            "\"fe80::1\" is not an IPv4 address a socket is bound to",
        ),
        (
            with(|serving| {
                serving.datagrams.clear();
                serving.streams.clear();
            }),
            "it serves on no port",
        ),
        (
            with(|serving| serving.streams.push(0)),
            "or on port 0, which binds whichever the kernel picks",
        ),
        (
            with(|serving| serving.from.clear()),
            "its sockets take packets from no network",
        ),
        (
            with(|serving| serving.from.push("192.168.10.1".to_owned())),
            "\"192.168.10.1\" is not a network its sockets take packets from",
        ),
    ] {
        let refused = systemd::install(&mut Rootfs::new(), atomos_modules::systemd::ID, &service)
            .expect_err("refused")
            .to_string();
        assert!(refused.contains(said), "{said:?}: {refused}");
    }
}
