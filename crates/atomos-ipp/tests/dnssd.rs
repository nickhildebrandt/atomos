// SPDX-License-Identifier: Apache-2.0

//! The printers DNS-SD answers advertise: answers written as a responder
//! writes them, read by `atomos-mdns` and joined into instances as a browse
//! joins them, and the instances of `_ipps._tcp` and `_ipp._tcp` read as
//! printers -- one device one printer, TLS preferred, its TXT record's keys
//! read, an instance whose resource path is no path passed over, and each
//! reached at the address `atomos-mdns` admits (roadmap M12.75).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use atomos_dns::message::{CLASS_IN, Data, Flag, Flags, Message, Record};
use atomos_dns::name::Name;
use atomos_ipp::dnssd::{self, Advertised, PLAIN, SECURE};
use atomos_mdns::admission;
use atomos_mdns::{browse, message};

/// `text` as a name, which it is.
fn name(text: &str) -> Name {
    text.parse().expect("a name")
}

/// The instance `label` of `service`.
fn instance_of(label: &str, service: &Name) -> Name {
    Name::below(label.as_bytes(), service).expect("an instance")
}

/// A record of `owner` saying `data`.
fn record(owner: &Name, data: Data) -> Record {
    Record {
        name: owner.clone(),
        class: CLASS_IN,
        ttl: 4500,
        data,
    }
}

/// The records of the instance `label` of `service` on `host`, at port
/// 631 and `address`, its TXT record `text`.
fn advertised(
    service: &str,
    label: &str,
    host: &str,
    address: IpAddr,
    text: &[&str],
) -> Vec<Record> {
    let service = name(service);
    let instance = instance_of(label, &service);
    let host = name(host);
    vec![
        record(&service, Data::Pointer(instance.clone())),
        record(
            &instance,
            Data::Service {
                priority: 0,
                weight: 0,
                port: 631,
                target: host.clone(),
            },
        ),
        record(
            &instance,
            Data::Text(text.iter().map(|pair| pair.as_bytes().to_vec()).collect()),
        ),
        record(
            &host,
            match address {
                IpAddr::V4(address) => Data::Address4(address),
                IpAddr::V6(address) => Data::Address6(address),
            },
        ),
    ]
}

/// The printers `answers`, one response's records sent and read back as a
/// browse reads them, advertise at the local network's addresses.
fn found(answers: Vec<Record>) -> Vec<Advertised> {
    let bytes = Message {
        id: 7,
        flags: Flags::default()
            .with(Flag::Response, true)
            .with(Flag::Authoritative, true),
        answers,
        ..Message::default()
    }
    .bytes()
    .expect("an answer");
    let read = message::read(&bytes).expect("read back");
    let instances = browse::instances(&[read], &[name(SECURE), name(PLAIN)]);
    dnssd::printers(&instances, &admission::is_local)
}

/// An office printer's TXT record, as IPP Everywhere asks it.
const OFFICE: [&str; 9] = [
    "txtvers=1",
    "rp=ipp/print",
    "ty=Example Laser 1",
    "note=Room 2.14",
    "pdl=application/pdf,image/pwg-raster, image/jpeg",
    "UUID=4D2A6C4E-1F0B-4C7D-9A51-0E2F3B6D7C81",
    "Color=T",
    "Duplex=F",
    "TLS=1.3",
];

#[test]
fn a_printer_advertised_under_both_services_is_one_printer_reached_over_tls() {
    let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    let mut answers = advertised(PLAIN, "Office", "office.local", address, &OFFICE);
    answers.extend(advertised(
        SECURE,
        "Office",
        "office.local",
        address,
        &OFFICE,
    ));
    let printers = found(answers);
    assert_eq!(printers.len(), 1, "{printers:?}");
    let office = &printers[0];
    assert!(office.secure);
    assert_eq!(office.id, "4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c81");
    assert_eq!(office.uuid.as_deref(), Some(office.id.as_str()));
    assert_eq!(office.instance, "Office");
    assert_eq!(office.model.as_deref(), Some("Example Laser 1"));
    assert_eq!(office.location.as_deref(), Some("Room 2.14"));
    assert_eq!(office.host, "office.local");
    assert_eq!(office.address, SocketAddr::new(address, 631));
    assert_eq!(office.resource, "ipp/print");
    assert_eq!(
        office.formats,
        ["application/pdf", "image/pwg-raster", "image/jpeg"]
    );
    assert_eq!(office.colour, Some(true));
    assert_eq!(office.duplex, Some(false));
    assert_eq!(office.tls.as_deref(), Some("1.3"));
    assert_eq!(office.uri(), "ipps://192.168.1.20:631/ipp/print");
    let six = Advertised {
        address: SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x20)),
            631,
        ),
        ..office.clone()
    };
    assert_eq!(six.uri(), "ipps://[fd00::20]:631/ipp/print");
}

#[test]
fn a_printer_advertised_without_tls_alone_is_listed_as_not_secure() {
    let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 21));
    let printers = found(advertised(
        PLAIN,
        "Old Printer",
        "old.local",
        address,
        &["rp=/printers/old/", "Color=x"],
    ));
    assert_eq!(printers.len(), 1);
    let old = &printers[0];
    assert!(!old.secure);
    assert_eq!(old.id, "old printer");
    assert_eq!(old.uuid, None);
    assert_eq!(old.resource, "printers/old");
    assert_eq!(old.colour, None);
    assert_eq!(old.model, None);
    assert_eq!(old.formats, [] as [String; 0]);
    assert_eq!(old.uri(), "ipp://192.168.1.21:631/printers/old");
}

#[test]
fn devices_are_told_apart_by_their_uuids_and_their_names_and_kept_in_order() {
    let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 22));
    let mut answers = advertised(
        SECURE,
        "B",
        "b.local",
        address,
        &["UUID=00000000-0000-0000-0000-00000000000b"],
    );
    answers.extend(advertised(
        SECURE,
        "A",
        "a.local",
        address,
        &["UUID=00000000-0000-0000-0000-00000000000a", "rp="],
    ));
    // A UUID that reads as none, and a TXT record left out: known by name.
    answers.extend(advertised(
        SECURE,
        "C",
        "c.local",
        address,
        &["UUID=not-a-uuid", "ty= "],
    ));
    answers.extend(advertised(PLAIN, "C", "c.local", address, &[]));
    let printers = found(answers);
    let ids: Vec<&str> = printers.iter().map(|printer| printer.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "00000000-0000-0000-0000-00000000000a",
            "00000000-0000-0000-0000-00000000000b",
            "c",
        ]
    );
    assert_eq!(printers[0].resource, "");
    assert_eq!(printers[0].uri(), "ipps://192.168.1.22:631/");
    assert!(printers[2].secure, "TLS preferred, whichever came first");
    assert_eq!(printers[2].uuid, None);
    assert_eq!(printers[2].model, None, "a model of spaces is none");
}

/// An instance of `service` named `label`, as a browse hands it over,
/// its TXT record `text`.
fn instance(service: &str, label: &str, port: u16, text: &[&str]) -> browse::Instance {
    instance_at(
        service,
        label,
        port,
        &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 24))],
        text,
    )
}

/// An instance as [`instance`] makes one, its host at `addresses`.
fn instance_at(
    service: &str,
    label: &str,
    port: u16,
    addresses: &[IpAddr],
    text: &[&str],
) -> browse::Instance {
    let service = name(service);
    let pairs: Vec<Vec<u8>> = text.iter().map(|pair| pair.as_bytes().to_vec()).collect();
    browse::Instance {
        name: instance_of(label, &service),
        instance: label.to_owned(),
        service,
        host: name("p.local"),
        port,
        addresses: addresses.to_vec(),
        text: atomos_mdns::text::read(&pairs).expect("a TXT record"),
    }
}

#[test]
fn instances_are_taken_in_any_order_and_of_the_printing_services_alone() {
    let printers = dnssd::printers(
        &[
            instance("_uscans._tcp.local", "P", 443, &[]),
            instance(SECURE, "P", 631, &[]),
            // Under `_ipp` after `_ipps`: the instance over TLS stays.
            instance(PLAIN, "P", 632, &[]),
            // The same device under `_ipp` twice: the first stays.
            instance(PLAIN, "Q", 633, &[]),
            instance(PLAIN, "q", 634, &[]),
        ],
        &admission::is_local,
    );
    let kept: Vec<(&str, u16, bool)> = printers
        .iter()
        .map(|printer| (printer.id.as_str(), printer.address.port(), printer.secure))
        .collect();
    assert_eq!(kept, [("p", 631, true), ("q", 633, false)]);
}

#[test]
fn an_instance_whose_resource_path_is_no_path_is_passed_over() {
    let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 23));
    for path in [
        "rp=ipp/../admin",
        "rp=ipp//print",
        "rp=ipp/print?x",
        "rp=./ipp",
        "rp=a b",
        // Percent-encoded, the same.
        "rp=%2e%2E/admin",
        "rp=ipp%2fprint",
        "rp=ipp/%00",
        "rp=ipp/%zz",
        "rp=ipp/%2",
    ] {
        assert_eq!(
            found(advertised(SECURE, "P", "p.local", address, &[path])),
            [],
            "{path}"
        );
    }
    let kept = found(advertised(
        SECURE,
        "P",
        "p.local",
        address,
        &["rp=ipp/print-1~x:y@z;a=b/%2e%2e%2e/a%20b"],
    ));
    assert_eq!(kept[0].resource, "ipp/print-1~x:y@z;a=b/%2e%2e%2e/a%20b");
}

/// Requirement: a printer is reached at the address `atomos-mdns` admits
/// -- the local network's, never this machine's own, IPv4 first, never an
/// IPv6 link-local one (roadmap M12.75). Technique: partitions of one
/// device's addresses -- public, the machine's own loopback, IPv6
/// link-local, private IPv4. Oracle: M12.75's rule.
#[test]
fn of_a_printer_s_addresses_the_private_ipv4_one_is_reached() {
    let private = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 25));
    let printers = dnssd::printers(
        &[instance_at(
            SECURE,
            "P",
            631,
            &[
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x25)),
                private,
            ],
            &["rp=ipp/print"],
        )],
        &admission::admits,
    );
    assert_eq!(printers.len(), 1, "{printers:?}");
    assert_eq!(printers[0].address, SocketAddr::new(private, 631));
    assert_eq!(printers[0].uri(), "ipps://192.168.1.25:631/ipp/print");
}

/// Requirement: a printer advertised at no admitted address is not listed
/// (roadmap M12.75). Technique: partition -- a device whose every address
/// is public, the machine's own or IPv6 link-local. Oracle: M12.75's rule.
#[test]
fn a_printer_with_no_admitted_address_is_passed_over() {
    let printers = dnssd::printers(
        &[instance_at(
            SECURE,
            "Far",
            631,
            &[
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x26)),
            ],
            &[],
        )],
        &admission::admits,
    );
    assert_eq!(printers, []);
}
