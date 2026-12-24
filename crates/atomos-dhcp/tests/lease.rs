// SPDX-License-Identifier: Apache-2.0

//! The option policy: what a network may tell a machine, held rule by rule
//! to what a server's acknowledgement says.

mod common;

use std::net::Ipv4Addr;

use atomos_dhcp::Randomness;
use atomos_dhcp::lease::{self, Lease, Lifetime, Link, Refusal, Route};
use atomos_dhcp::message::{Kind, Message};
use atomos_dhcp::name::DomainName;
use atomos_dhcp::option::{self, CaptivePortal, ClasslessRoute};
use atomos_dhcp::privacy::{Identity, Proof, Standing};
use atomos_dhcp::search;
use atomos_publicsuffix::SuffixList;
use proptest::prelude::{prop_assert, proptest};

use common::{Constant, OFFERED, SERVER, milliseconds, reply, seconds};

/// The project's own network.
fn the_project_s() -> Standing {
    Standing::Own {
        proof: Proof::ServerCertificate([1; 32]),
        identity: Identity {
            association: 1,
            duid: vec![0, 4, 1],
            host_name: "desk".to_owned(),
        },
    }
}

/// A card of Ethernet's MTU on a link that carries IPv6.
const ETHERNET: Link = Link {
    most_mtu: 1500,
    ipv6: true,
    way_out: true,
};

/// The public suffixes the tests refuse.
fn public() -> SuffixList {
    atomos_publicsuffix::read("com\nco.uk\n").expect("a list")
}

/// The lease `message` gives on `standing`, acknowledged at ten seconds.
fn taken(message: &Message, standing: &Standing) -> Result<Lease, Refusal> {
    Lease::of(
        message,
        (standing, ETHERNET, &public()),
        seconds(10),
        &mut Constant(0),
    )
}

/// The lease the tests' acknowledgement with `extra` gives on a foreign
/// network.
fn foreign_lease(extra: &[(u8, &[u8])]) -> Lease {
    taken(&reply(Kind::Ack, 1, extra), &Standing::Foreign).expect("a lease")
}

/// The lease the same gives on the project's own network.
fn own_lease(extra: &[(u8, &[u8])]) -> Lease {
    taken(&reply(Kind::Ack, 1, extra), &the_project_s()).expect("a lease")
}

/// The codes the policy left out of `lease`, in order.
fn codes_left_out(lease: &Lease) -> Vec<u8> {
    lease.left_out.iter().map(|left| left.code).collect()
}

/// Routes as option 121 carries them.
fn classless(routes: &[(Ipv4Addr, u8, Ipv4Addr)]) -> Vec<u8> {
    option::classless_routes_bytes(
        &routes
            .iter()
            .map(|(destination, length, router)| ClasslessRoute {
                destination: *destination,
                length: *length,
                router: *router,
            })
            .collect::<Vec<_>>(),
    )
}

#[test]
fn an_acknowledgement_gives_its_address_mask_router_and_name_servers() {
    let lease = foreign_lease(&[]);
    assert_eq!(lease.address, OFFERED);
    assert_eq!(lease.prefix_length, 24);
    assert_eq!(lease.server, SERVER);
    assert_eq!(lease.router, Some(SERVER));
    assert_eq!(lease.routes, []);
    assert_eq!(lease.name_servers, [SERVER]);
    assert_eq!(lease.acquired, seconds(10));
    assert_eq!(lease.left_out, []);
    assert_eq!(lease.mtu, None);
    assert_eq!(lease.domain, None);
    assert_eq!(lease.search, Vec::<DomainName>::new());
    assert!(!lease.metered);
}

#[test]
fn an_address_no_host_may_hold_refuses_the_lease() {
    for address in [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "169.254.10.1",
        "224.0.0.1",
        "239.1.1.1",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        let address: Ipv4Addr = address.parse().expect("an address");
        let mut message = reply(Kind::Ack, 1, &[]);
        message.your_address = address;
        let refusal = taken(&message, &Standing::Foreign).expect_err("refused");
        assert_eq!(refusal, Refusal::Address(address));
        assert_eq!(
            refusal.to_string(),
            format!("{address} is no unicast address a host may hold")
        );
        assert!(!lease::is_unicast(address));
    }
    for address in ["10.0.0.1", "192.168.1.2", "8.8.8.8", "223.255.255.254"] {
        assert!(lease::is_unicast(address.parse().expect("an address")));
    }
}

#[test]
fn a_missing_or_malformed_server_identifier_or_time_refuses_the_lease() {
    let mut message = reply(Kind::Ack, 1, &[]);
    message.options.remove(option::SERVER_IDENTIFIER);
    assert_eq!(taken(&message, &Standing::Foreign), Err(Refusal::Server));
    message
        .options
        .insert(option::SERVER_IDENTIFIER, vec![1, 2, 3]);
    assert_eq!(taken(&message, &Standing::Foreign), Err(Refusal::Server));
    assert_eq!(
        Refusal::Server.to_string(),
        "the server's identifier (option 54) is missing or malformed"
    );
    // One that is no host's unicast address: renewals and the release
    // would go to this machine itself, or nowhere.
    for server in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(169, 254, 1, 1),
    ] {
        message
            .options
            .insert(option::SERVER_IDENTIFIER, server.octets().to_vec());
        assert_eq!(
            taken(&message, &Standing::Foreign),
            Err(Refusal::ServerAddress(server))
        );
    }
    assert_eq!(
        Refusal::ServerAddress(Ipv4Addr::LOCALHOST).to_string(),
        "the server's identifier 127.0.0.1 (option 54) is no host's unicast address"
    );

    let mut message = reply(Kind::Ack, 1, &[]);
    message.options.remove(option::LEASE_TIME);
    assert_eq!(taken(&message, &Standing::Foreign), Err(Refusal::Time));
    message.options.insert(option::LEASE_TIME, vec![0, 0, 1]);
    assert_eq!(taken(&message, &Standing::Foreign), Err(Refusal::Time));
    assert_eq!(
        Refusal::Time.to_string(),
        "the lease's time (option 51) is missing or malformed"
    );
}

#[test]
fn a_mask_malformed_or_wider_than_a_slash_eight_refuses_the_lease() {
    for mask in [
        &[255, 255, 0, 255][..],
        &[255, 255, 255][..],
        &[254, 0, 0, 0][..],
        &[0, 0, 0, 0][..],
    ] {
        let message = reply(Kind::Ack, 1, &[(option::SUBNET_MASK, mask)]);
        assert_eq!(
            taken(&message, &Standing::Foreign),
            Err(Refusal::Mask),
            "{mask:?}"
        );
    }
    assert_eq!(
        Refusal::Mask.to_string(),
        "the subnet mask (option 1) is malformed or outside /8 to /32"
    );
    for (mask, length) in [([255, 0, 0, 0], 8), ([255, 255, 255, 255], 32)] {
        let lease = foreign_lease(&[(option::SUBNET_MASK, &mask)]);
        assert_eq!(lease.prefix_length, length);
    }
}

#[test]
fn without_a_mask_the_prefix_is_the_address_s_classful_network() {
    for (address, length) in [
        ("10.1.2.3", 8),
        ("126.0.0.1", 8),
        ("128.0.0.1", 16),
        ("172.16.5.4", 16),
        ("191.255.0.1", 16),
        ("192.168.1.10", 24),
        ("223.1.1.1", 24),
    ] {
        let mut message = reply(Kind::Ack, 1, &[]);
        message.options.remove(option::SUBNET_MASK);
        message.your_address = address.parse().expect("an address");
        let lease = taken(&message, &Standing::Foreign).expect("a lease");
        assert_eq!(lease.prefix_length, length, "{address}");
    }
}

#[test]
fn classless_routes_are_taken_alone_and_the_router_option_is_said_ignored() {
    // RFC 3442: with 121, option 3 is ignored; 121's default route names
    // the router, the rest are the lease's routes.
    let routes = classless(&[
        (Ipv4Addr::new(10, 0, 0, 0), 8, Ipv4Addr::new(192, 0, 2, 2)),
        (Ipv4Addr::UNSPECIFIED, 0, Ipv4Addr::new(192, 0, 2, 3)),
        (Ipv4Addr::new(198, 51, 100, 0), 24, Ipv4Addr::UNSPECIFIED),
    ]);
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    assert_eq!(lease.router, Some(Ipv4Addr::new(192, 0, 2, 3)));
    assert_eq!(
        lease.routes,
        [
            Route {
                destination: Ipv4Addr::new(10, 0, 0, 0),
                length: 8,
                router: Some(Ipv4Addr::new(192, 0, 2, 2)),
            },
            Route {
                destination: Ipv4Addr::new(198, 51, 100, 0),
                length: 24,
                router: None,
            },
        ]
    );
    assert_eq!(codes_left_out(&lease), [option::ROUTER]);
    assert_eq!(
        lease.left_out[0].why,
        "classless routes are given, which a client takes alone (RFC 3442)"
    );
    // Without option 3 beside them, nothing is said ignored.
    let mut message = reply(Kind::Ack, 1, &[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    message.options.remove(option::ROUTER);
    let lease = taken(&message, &Standing::Foreign).expect("a lease");
    assert_eq!(lease.router, Some(Ipv4Addr::new(192, 0, 2, 3)));
    assert_eq!(lease.left_out, []);
    // Without a default among them: no router at all, option 3 or not.
    let routes = classless(&[(Ipv4Addr::new(10, 0, 0, 0), 8, SERVER)]);
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    assert_eq!(lease.router, None);
}

#[test]
fn a_default_route_no_lease_may_make_is_left_out_and_said() {
    let routes = classless(&[
        // On the link itself; through a multicast group; through the
        // machine's own address; then a good one, and a second.
        (Ipv4Addr::UNSPECIFIED, 0, Ipv4Addr::UNSPECIFIED),
        (Ipv4Addr::UNSPECIFIED, 0, Ipv4Addr::new(224, 0, 0, 1)),
        (Ipv4Addr::UNSPECIFIED, 0, OFFERED),
        (Ipv4Addr::UNSPECIFIED, 0, SERVER),
        (Ipv4Addr::UNSPECIFIED, 0, Ipv4Addr::new(192, 0, 2, 9)),
    ]);
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    assert_eq!(lease.router, Some(SERVER));
    let said: Vec<&str> = lease
        .left_out
        .iter()
        .map(|left| left.why.as_str())
        .collect();
    assert_eq!(
        said,
        [
            "classless routes are given, which a client takes alone (RFC 3442)",
            "the default route through 0.0.0.0 is none a lease may make",
            "the default route through 224.0.0.1 is none a lease may make",
            "the default route through 192.0.2.100 is none a lease may make",
            "the default route through 192.0.2.9 is none a lease may make",
        ]
    );
}

#[test]
fn routes_to_no_routable_destination_or_through_no_host_are_left_out() {
    let routes = classless(&[
        (Ipv4Addr::new(127, 0, 0, 0), 8, SERVER),
        (Ipv4Addr::new(224, 0, 0, 0), 4, SERVER),
        (Ipv4Addr::new(240, 0, 0, 0), 4, SERVER),
        (Ipv4Addr::new(0, 1, 0, 0), 16, SERVER),
        (Ipv4Addr::new(10, 0, 0, 0), 8, Ipv4Addr::BROADCAST),
        (Ipv4Addr::new(10, 0, 0, 0), 8, OFFERED),
        (Ipv4Addr::new(172, 16, 0, 0), 12, SERVER),
    ]);
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    assert_eq!(
        lease.routes,
        [Route {
            destination: Ipv4Addr::new(172, 16, 0, 0),
            length: 12,
            router: Some(SERVER),
        }]
    );
    assert_eq!(
        lease.left_out[1].why,
        "the route to 127.0.0.0/8 through 192.0.2.1 is none a lease may make"
    );
    assert_eq!(lease.left_out.len(), 1 + 6);
    assert!(
        lease.left_out[1..]
            .iter()
            .all(|left| left.code == option::CLASSLESS_STATIC_ROUTE)
    );
}

#[test]
fn a_lease_keeps_sixteen_routes_at_most() {
    let many: Vec<(Ipv4Addr, u8, Ipv4Addr)> = (0..20u8)
        .map(|third| (Ipv4Addr::new(10, 0, third, 0), 24, SERVER))
        .collect();
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &classless(&many))]);
    assert_eq!(lease.routes.len(), lease::MOST);
    assert_eq!(lease.left_out.len(), 1 + 20 - lease::MOST);
    assert_eq!(lease.routes[15].destination, Ipv4Addr::new(10, 0, 15, 0));
}

#[test]
fn malformed_classless_routes_are_discarded_whole_and_the_router_option_taken() {
    // A prefix longer than 32: the whole option goes (RFC 3442), and the
    // router of option 3 is the default's.
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &[33, 10, 0, 0, 0, 0])]);
    assert_eq!(lease.router, Some(SERVER));
    assert_eq!(lease.routes, []);
    assert_eq!(codes_left_out(&lease), [option::CLASSLESS_STATIC_ROUTE]);
}

#[test]
fn microsoft_s_routes_are_taken_on_the_own_network_without_121_alone() {
    let routes = classless(&[
        (Ipv4Addr::new(10, 0, 0, 0), 8, SERVER),
        (Ipv4Addr::UNSPECIFIED, 0, Ipv4Addr::new(192, 0, 2, 7)),
    ]);
    let own = own_lease(&[(option::MICROSOFT_CLASSLESS_STATIC_ROUTE, &routes)]);
    assert_eq!(own.router, Some(Ipv4Addr::new(192, 0, 2, 7)));
    assert_eq!(own.routes.len(), 1);
    // What 249 gives and the policy leaves out is said under 249.
    let loopback = classless(&[(Ipv4Addr::new(127, 0, 0, 0), 8, SERVER)]);
    let refused = own_lease(&[(option::MICROSOFT_CLASSLESS_STATIC_ROUTE, &loopback)]);
    assert_eq!(
        codes_left_out(&refused),
        [option::ROUTER, option::MICROSOFT_CLASSLESS_STATIC_ROUTE]
    );

    let foreign = foreign_lease(&[(option::MICROSOFT_CLASSLESS_STATIC_ROUTE, &routes)]);
    assert_eq!(foreign.router, Some(SERVER));
    assert_eq!(foreign.routes, []);
    assert_eq!(
        codes_left_out(&foreign),
        [option::MICROSOFT_CLASSLESS_STATIC_ROUTE]
    );
    assert_eq!(foreign.left_out[0].why, "not taken on a foreign network");

    // With 121 beside it, 121 is taken and 249 not read.
    let given = classless(&[(Ipv4Addr::new(172, 16, 0, 0), 12, SERVER)]);
    let both = own_lease(&[
        (option::CLASSLESS_STATIC_ROUTE, &given),
        (option::MICROSOFT_CLASSLESS_STATIC_ROUTE, &routes),
    ]);
    assert_eq!(both.routes[0].destination, Ipv4Addr::new(172, 16, 0, 0));
    assert_eq!(both.router, None);
}

#[test]
fn the_router_option_s_first_router_that_is_not_the_lease_s_own_is_taken() {
    let routers = [OFFERED.octets(), [224, 0, 0, 1], [192, 0, 2, 5]].concat();
    let lease = foreign_lease(&[(option::ROUTER, &routers)]);
    assert_eq!(lease.router, Some(Ipv4Addr::new(192, 0, 2, 5)));
    // Only the lease's own address: no router.
    let lease = foreign_lease(&[(option::ROUTER, &OFFERED.octets())]);
    assert_eq!(lease.router, None);
    // No unicast router: said.
    let lease = foreign_lease(&[(option::ROUTER, &[224, 0, 0, 1])]);
    assert_eq!(lease.router, None);
    assert_eq!(lease.left_out[0].why, "no unicast address a host may hold");
    // Malformed: said.
    let lease = foreign_lease(&[(option::ROUTER, &[192, 0, 2])]);
    assert_eq!(codes_left_out(&lease), [option::ROUTER]);
    // None at all.
    let mut message = reply(Kind::Ack, 1, &[]);
    message.options.remove(option::ROUTER);
    let lease = taken(&message, &Standing::Foreign).expect("a lease");
    assert_eq!(lease.router, None);
    assert_eq!(lease.left_out, []);
}

#[test]
fn the_mtu_is_taken_within_its_bounds_alone() {
    let mtu = |value: u16, link: Link| {
        let message = reply(
            Kind::Ack,
            1,
            &[(option::INTERFACE_MTU, &value.to_be_bytes())],
        );
        Lease::of(
            &message,
            (&Standing::Foreign, link, &public()),
            seconds(10),
            &mut Constant(0),
        )
        .expect("a lease")
    };
    let ipv4_only = Link {
        most_mtu: 9000,
        ipv6: false,
        way_out: true,
    };
    assert_eq!(mtu(576, ipv4_only).mtu, Some(576));
    assert_eq!(mtu(575, ipv4_only).mtu, None);
    assert_eq!(mtu(9000, ipv4_only).mtu, Some(9000));
    assert_eq!(mtu(9001, ipv4_only).mtu, None);
    assert_eq!(mtu(1279, ETHERNET).mtu, None);
    assert_eq!(mtu(1280, ETHERNET).mtu, Some(1280));
    assert_eq!(mtu(1500, ETHERNET).mtu, Some(1500));
    let refused = mtu(1501, ETHERNET);
    assert_eq!(refused.mtu, None);
    assert_eq!(
        refused.left_out[0].why,
        "1501 is outside 1280 to the card's 1500"
    );
    let malformed = foreign_lease(&[(option::INTERFACE_MTU, &[5])]);
    assert_eq!(malformed.mtu, None);
    assert_eq!(codes_left_out(&malformed), [option::INTERFACE_MTU]);
}

#[test]
fn name_servers_are_unicast_hosts_sixteen_at_most() {
    let servers = [
        [127, 0, 0, 1],
        [0, 0, 0, 0],
        [9, 9, 9, 9],
        [255, 255, 255, 255],
        [149, 112, 112, 112],
    ]
    .concat();
    let lease = foreign_lease(&[(option::DOMAIN_NAME_SERVER, &servers)]);
    assert_eq!(
        lease.name_servers,
        [Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)]
    );
    let many: Vec<u8> = (1..=20u8).flat_map(|last| [10, 0, 0, last]).collect();
    let lease = foreign_lease(&[(option::DOMAIN_NAME_SERVER, &many)]);
    assert_eq!(lease.name_servers.len(), lease::MOST);
    let lease = foreign_lease(&[(option::DOMAIN_NAME_SERVER, &[127, 0, 0, 1])]);
    assert_eq!(lease.name_servers, Vec::<Ipv4Addr>::new());
    assert_eq!(codes_left_out(&lease), [option::DOMAIN_NAME_SERVER]);
}

#[test]
fn a_domain_or_search_domain_that_is_a_public_suffix_is_refused() {
    let lease = foreign_lease(&[(option::DOMAIN_NAME, b"lan.example.org")]);
    assert_eq!(
        lease.domain,
        Some("lan.example.org".parse::<DomainName>().expect("a name"))
    );
    let lease = foreign_lease(&[(option::DOMAIN_NAME, b"co.uk")]);
    assert_eq!(lease.domain, None);
    assert_eq!(lease.left_out[0].why, "co.uk is a public suffix");
    let lease = foreign_lease(&[(option::DOMAIN_NAME, b"semi;colon")]);
    assert_eq!(lease.domain, None);
    assert_eq!(codes_left_out(&lease), [option::DOMAIN_NAME]);

    let names = |text: &[&str]| {
        search::bytes(
            &text
                .iter()
                .map(|name| name.parse::<DomainName>().expect("a name"))
                .collect::<Vec<_>>(),
        )
    };
    let lease = foreign_lease(&[(option::DOMAIN_SEARCH, &names(&["lan", "corp.example.org"]))]);
    assert_eq!(
        lease
            .search
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["lan", "corp.example.org"]
    );
    // One public suffix among them refuses the list whole.
    let lease = foreign_lease(&[(option::DOMAIN_SEARCH, &names(&["lan", "com"]))]);
    assert_eq!(lease.search, Vec::<DomainName>::new());
    assert_eq!(lease.left_out[0].why, "com is a public suffix");
    // So does a malformed list.
    let lease = foreign_lease(&[(option::DOMAIN_SEARCH, &[3, b'l', b'a'])]);
    assert_eq!(lease.search, Vec::<DomainName>::new());
    assert_eq!(codes_left_out(&lease), [option::DOMAIN_SEARCH]);
}

#[test]
fn ntp_servers_are_kept_on_the_own_network_and_said_ignored_on_a_foreign_one() {
    let ntp = [192, 0, 2, 123];
    let own = own_lease(&[(option::NTP_SERVERS, &ntp)]);
    assert_eq!(own.ntp_servers, [Ipv4Addr::new(192, 0, 2, 123)]);
    assert_eq!(own.left_out, []);
    let foreign = foreign_lease(&[(option::NTP_SERVERS, &ntp)]);
    assert_eq!(foreign.ntp_servers, Vec::<Ipv4Addr>::new());
    assert_eq!(codes_left_out(&foreign), [option::NTP_SERVERS]);
    assert_eq!(foreign.left_out[0].why, "not taken on a foreign network");
    // Nothing said where nothing was sent.
    assert_eq!(foreign_lease(&[]).left_out, []);
}

#[test]
fn a_captive_portal_is_taken_on_a_foreign_network_alone_and_over_https() {
    let lease = foreign_lease(&[(option::CAPTIVE_PORTAL, b"https://portal.example.net/api")]);
    assert_eq!(
        lease.captive_portal,
        Some(CaptivePortal::Api(
            "https://portal.example.net/api".to_owned()
        ))
    );
    let lease = foreign_lease(&[(
        option::CAPTIVE_PORTAL,
        b"urn:ietf:params:capport:unrestricted",
    )]);
    assert_eq!(lease.captive_portal, Some(CaptivePortal::Unrestricted));
    let lease = foreign_lease(&[(option::CAPTIVE_PORTAL, b"http://portal.example.net/")]);
    assert_eq!(lease.captive_portal, None);
    assert_eq!(codes_left_out(&lease), [option::CAPTIVE_PORTAL]);
    let own = own_lease(&[(option::CAPTIVE_PORTAL, b"https://portal.example.net/")]);
    assert_eq!(own.captive_portal, None);
    assert_eq!(
        own.left_out[0].why,
        "the project's own network has no captive portal"
    );
}

#[test]
fn an_android_hotspot_says_it_is_metered() {
    assert!(foreign_lease(&[(option::VENDOR_SPECIFIC, b"xxANDROID_METEREDyy")]).metered);
    assert!(!foreign_lease(&[(option::VENDOR_SPECIFIC, b"ANDROID")]).metered);
}

#[test]
fn wpad_and_classful_routes_are_never_taken_and_said() {
    let lease = foreign_lease(&[
        (option::WEB_PROXY_AUTO_DISCOVERY, b"http://wpad/wpad.dat"),
        (option::STATIC_ROUTE, &[10, 0, 0, 0, 192, 0, 2, 1]),
    ]);
    assert_eq!(
        codes_left_out(&lease),
        [option::WEB_PROXY_AUTO_DISCOVERY, option::STATIC_ROUTE]
    );
    assert_eq!(
        lease.left_out[0].why,
        "a proxy a network names is never taken"
    );
    assert_eq!(
        lease.left_out[1].why,
        "classful static routes are never applied"
    );
    assert_eq!(lease.routes, []);
}

/// The lifetime of a lease of `time` seconds with `extra`, drawn by
/// `random`, acknowledged at ten seconds.
fn lifetime_of(
    time: u32,
    extra: &[(u8, &[u8])],
    random: &mut dyn Randomness,
) -> (Lifetime, Vec<u8>) {
    let mut message = reply(Kind::Ack, 1, extra);
    message
        .options
        .insert(option::LEASE_TIME, time.to_be_bytes().to_vec());
    let lease = Lease::of(
        &message,
        (&Standing::Foreign, ETHERNET, &public()),
        seconds(10),
        random,
    )
    .expect("a lease");
    (lease.lifetime, codes_left_out(&lease))
}

#[test]
fn a_lease_without_end_is_infinite() {
    assert_eq!(
        lifetime_of(u32::MAX, &[], &mut Constant(0)).0,
        Lifetime::Infinite
    );
}

#[test]
fn the_default_times_are_half_and_seven_eighths_brought_forward_by_one_share() {
    // Nought: exactly as RFC 2131 says.
    assert_eq!(
        lifetime_of(3600, &[], &mut Constant(0)),
        (
            Lifetime::Finite {
                renew: seconds(10 + 1800),
                rebind: seconds(10 + 3150),
                expire: seconds(10 + 3600),
            },
            vec![]
        )
    );
    // All ones: a twentieth earlier each, the end where it is.
    assert_eq!(
        lifetime_of(3600, &[], &mut Constant(0xff)).0,
        Lifetime::Finite {
            renew: seconds(10 + 1800 - 90),
            rebind: milliseconds(3_002_500),
            expire: seconds(10 + 3600),
        }
    );
}

#[test]
fn a_lease_shorter_than_twenty_seconds_is_taken_as_twenty() {
    assert_eq!(
        lifetime_of(1, &[], &mut Constant(0)).0,
        Lifetime::Finite {
            renew: seconds(10 + 10),
            rebind: milliseconds(27_500),
            expire: seconds(10) + lease::SHORTEST,
        }
    );
    assert_eq!(
        lifetime_of(0, &[], &mut Constant(0)).0,
        lifetime_of(1, &[], &mut Constant(0)).0
    );
}

#[test]
fn the_server_s_times_are_taken_where_they_are_in_order_before_the_end() {
    let time = |seconds: u32| seconds.to_be_bytes();
    let (t1, t2) = (time(600), time(900));
    assert_eq!(
        lifetime_of(
            3600,
            &[(option::RENEWAL_TIME, &t1), (option::REBINDING_TIME, &t2)],
            &mut Constant(0)
        ),
        (
            Lifetime::Finite {
                renew: seconds(610),
                rebind: seconds(910),
                expire: seconds(3610),
            },
            vec![]
        )
    );
    // Each time on its own, the other its default (RFC 2131, section
    // 4.4.5), where the two keep T1 < T2 < the end; what does not, its
    // default, and said under its own code.
    let (zero, late, early, past) = (time(0), time(4000), time(3000), time(3500));
    let malformed = [1, 2];
    for (times, renew, rebind, left) in [
        (vec![(option::RENEWAL_TIME, &t1[..])], 610, 3160, vec![]),
        (
            vec![(option::REBINDING_TIME, &early[..])],
            1810,
            3010,
            vec![],
        ),
        (
            vec![(option::REBINDING_TIME, &t2[..])],
            1810,
            3160,
            vec![option::REBINDING_TIME],
        ),
        (
            vec![(option::RENEWAL_TIME, &past[..])],
            1810,
            3160,
            vec![option::RENEWAL_TIME],
        ),
        (
            vec![
                (option::RENEWAL_TIME, &t2[..]),
                (option::REBINDING_TIME, &t1[..]),
            ],
            1810,
            3160,
            vec![option::RENEWAL_TIME, option::REBINDING_TIME],
        ),
        (
            vec![
                (option::RENEWAL_TIME, &zero[..]),
                (option::REBINDING_TIME, &early[..]),
            ],
            1810,
            3010,
            vec![option::RENEWAL_TIME],
        ),
        (
            vec![
                (option::RENEWAL_TIME, &t1[..]),
                (option::REBINDING_TIME, &late[..]),
            ],
            610,
            3160,
            vec![option::REBINDING_TIME],
        ),
        (
            vec![
                (option::RENEWAL_TIME, &malformed[..]),
                (option::REBINDING_TIME, &early[..]),
            ],
            1810,
            3010,
            vec![option::RENEWAL_TIME],
        ),
    ] {
        let (lifetime, said) = lifetime_of(3600, &times, &mut Constant(0));
        assert_eq!(
            lifetime,
            Lifetime::Finite {
                renew: seconds(renew),
                rebind: seconds(rebind),
                expire: seconds(3610),
            },
            "{times:?}"
        );
        assert_eq!(said, left, "{times:?}");
    }
}

#[test]
fn each_time_left_out_is_said_under_its_own_code_and_why() {
    let time = |seconds: u32| seconds.to_be_bytes();
    let (t1, t2, zero, late, past) = (time(600), time(900), time(0), time(4000), time(3500));
    let malformed = [1, 2];
    let why = |times: &[(u8, &[u8])]| {
        let mut message = reply(Kind::Ack, 1, times);
        message.your_address = OFFERED;
        let lease = taken(&message, &Standing::Foreign).expect("a lease");
        lease
            .left_out
            .iter()
            .map(|left| left.why.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        why(&[(option::RENEWAL_TIME, &t2), (option::REBINDING_TIME, &t1)]),
        ["T1 is not before T2", "T2 is not after T1"]
    );
    assert_eq!(
        why(&[
            (option::RENEWAL_TIME, &zero),
            (option::REBINDING_TIME, &late)
        ]),
        ["T1 is not within the lease", "T2 is not within the lease"]
    );
    assert_eq!(
        why(&[(option::RENEWAL_TIME, &past)]),
        ["T1 is not before T2's default"]
    );
    assert_eq!(
        why(&[(option::REBINDING_TIME, &t2)]),
        ["T2 is not after T1's default"]
    );
    assert_eq!(
        why(&[(option::RENEWAL_TIME, &malformed)]),
        ["not a number of four bytes"]
    );
}

#[test]
fn routes_wider_than_the_lease_s_network_are_taken() {
    let routes = classless(&[
        (Ipv4Addr::new(10, 0, 0, 0), 8, SERVER),
        (Ipv4Addr::new(198, 51, 0, 0), 16, SERVER),
        (Ipv4Addr::new(198, 51, 100, 0), 24, SERVER),
        (Ipv4Addr::new(198, 51, 100, 128), 25, SERVER),
    ]);
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    // Wider than the link's /24 and a /8 at most: taken into the link's
    // table, where the Network Manager weighs them against every other
    // table's routes.
    let destinations: Vec<Ipv4Addr> = lease.routes.iter().map(|route| route.destination).collect();
    assert_eq!(
        destinations,
        [
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(198, 51, 0, 0),
            Ipv4Addr::new(198, 51, 100, 0),
            Ipv4Addr::new(198, 51, 100, 128),
        ]
    );
    assert_eq!(codes_left_out(&lease), [option::ROUTER]);
}

#[test]
fn a_route_into_this_network_loopback_or_multicast_leads_nowhere() {
    let routes = classless(&[
        (Ipv4Addr::UNSPECIFIED, 8, SERVER),
        (Ipv4Addr::new(0, 1, 0, 0), 16, SERVER),
        (Ipv4Addr::new(127, 0, 0, 0), 8, SERVER),
        (Ipv4Addr::new(224, 0, 0, 0), 8, SERVER),
        (Ipv4Addr::new(240, 0, 0, 0), 8, SERVER),
        (Ipv4Addr::BROADCAST, 32, SERVER),
        // Beside each: somewhere.
        (Ipv4Addr::new(1, 0, 0, 0), 8, SERVER),
        (Ipv4Addr::new(126, 0, 0, 0), 8, SERVER),
        (Ipv4Addr::new(223, 0, 0, 0), 8, SERVER),
    ]);
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    let kept: Vec<(Ipv4Addr, u8)> = lease
        .routes
        .iter()
        .map(|route| (route.destination, route.length))
        .collect();
    assert_eq!(
        kept,
        [
            (Ipv4Addr::new(1, 0, 0, 0), 8),
            (Ipv4Addr::new(126, 0, 0, 0), 8),
            (Ipv4Addr::new(223, 0, 0, 0), 8),
        ]
    );
    assert_eq!(lease.left_out.len(), 1 + 6);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_lease_s_times_are_in_order_whatever_the_server_and_the_draw(
        time in 0u32..u32::MAX,
        renewal in proptest::option::of(proptest::num::u32::ANY),
        rebinding in proptest::option::of(proptest::num::u32::ANY),
        drawn in proptest::num::u8::ANY,
    ) {
        let mut extra: Vec<(u8, Vec<u8>)> = Vec::new();
        if let Some(renewal) = renewal {
            extra.push((option::RENEWAL_TIME, renewal.to_be_bytes().to_vec()));
        }
        if let Some(rebinding) = rebinding {
            extra.push((option::REBINDING_TIME, rebinding.to_be_bytes().to_vec()));
        }
        let borrowed: Vec<(u8, &[u8])> =
            extra.iter().map(|(code, value)| (*code, value.as_slice())).collect();
        let (lifetime, _) = lifetime_of(time, &borrowed, &mut Constant(drawn));
        let Lifetime::Finite { renew, rebind, expire } = lifetime else {
            panic!("a finite lease is finite");
        };
        prop_assert!(seconds(10) < renew && renew < rebind && rebind < expire);
        prop_assert!(expire >= seconds(10) + lease::SHORTEST);
    }
}

#[test]
fn a_route_wider_than_a_slash_eight_is_a_default_in_disguise_and_left_out() {
    // TunnelVision's pair (CVE-2024-3661), and a /8 beside them.
    let routes = classless(&[
        (Ipv4Addr::UNSPECIFIED, 1, SERVER),
        (Ipv4Addr::new(128, 0, 0, 0), 1, SERVER),
        (Ipv4Addr::new(10, 0, 0, 0), 8, SERVER),
    ]);
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    assert_eq!(
        lease.routes,
        [Route {
            destination: Ipv4Addr::new(10, 0, 0, 0),
            length: 8,
            router: Some(SERVER),
        }]
    );
    let said: Vec<&str> = lease
        .left_out
        .iter()
        .map(|left| left.why.as_str())
        .collect();
    assert_eq!(
        said,
        [
            "classless routes are given, which a client takes alone (RFC 3442)",
            "the route to 0.0.0.0/1 is wider than a /8, a default in disguise, which the plan's \
             ways out decide",
            "the route to 128.0.0.0/1 is wider than a /8, a default in disguise, which the \
             plan's ways out decide",
        ]
    );
}

#[test]
fn a_network_that_is_no_way_out_routes_to_the_private_ranges_alone() {
    let routes = classless(&[
        (Ipv4Addr::new(10, 20, 0, 0), 16, SERVER),
        (Ipv4Addr::new(172, 16, 0, 0), 12, SERVER),
        (Ipv4Addr::new(192, 168, 5, 0), 24, SERVER),
        (Ipv4Addr::new(100, 64, 0, 0), 10, SERVER),
        // Public, and just beside the private ranges.
        (Ipv4Addr::new(198, 51, 100, 0), 24, SERVER),
        (Ipv4Addr::new(172, 32, 0, 0), 16, SERVER),
        (Ipv4Addr::new(100, 128, 0, 0), 16, SERVER),
        (Ipv4Addr::new(192, 169, 0, 0), 16, SERVER),
    ]);
    let message = reply(Kind::Ack, 1, &[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    let inside = Link {
        way_out: false,
        ..ETHERNET
    };
    let lease = Lease::of(
        &message,
        (&Standing::Foreign, inside, &public()),
        seconds(10),
        &mut Constant(0),
    )
    .expect("a lease");
    let kept: Vec<(Ipv4Addr, u8)> = lease
        .routes
        .iter()
        .map(|route| (route.destination, route.length))
        .collect();
    assert_eq!(
        kept,
        [
            (Ipv4Addr::new(10, 20, 0, 0), 16),
            (Ipv4Addr::new(172, 16, 0, 0), 12),
            (Ipv4Addr::new(192, 168, 5, 0), 24),
            (Ipv4Addr::new(100, 64, 0, 0), 10),
        ]
    );
    assert_eq!(lease.left_out.len(), 1 + 4);
    assert_eq!(
        lease.left_out[1].why,
        "the route to 198.51.100.0/24 leaves the private ranges, and the network is no way out"
    );
    // A way out's lease takes them all.
    let out = taken(&message, &Standing::Foreign).expect("a lease");
    assert_eq!(out.routes.len(), 8);
}

#[test]
fn a_second_route_to_a_destination_is_left_out() {
    let routes = classless(&[
        (Ipv4Addr::new(10, 0, 0, 0), 8, SERVER),
        (Ipv4Addr::new(10, 0, 0, 0), 8, Ipv4Addr::new(192, 0, 2, 9)),
        (Ipv4Addr::new(10, 0, 0, 0), 16, Ipv4Addr::new(192, 0, 2, 9)),
    ]);
    let lease = foreign_lease(&[(option::CLASSLESS_STATIC_ROUTE, &routes)]);
    assert_eq!(
        lease.routes,
        [
            Route {
                destination: Ipv4Addr::new(10, 0, 0, 0),
                length: 8,
                router: Some(SERVER),
            },
            Route {
                destination: Ipv4Addr::new(10, 0, 0, 0),
                length: 16,
                router: Some(Ipv4Addr::new(192, 0, 2, 9)),
            },
        ]
    );
    assert_eq!(
        lease.left_out[1].why,
        "the route to 10.0.0.0/8 is a second route there"
    );
}

#[test]
fn an_address_that_is_its_network_s_own_or_broadcast_is_refused() {
    let with = |address: [u8; 4], mask: [u8; 4]| {
        let mut message = reply(Kind::Ack, 1, &[(option::SUBNET_MASK, &mask)]);
        message.your_address = Ipv4Addr::from(address);
        taken(&message, &Standing::Foreign)
    };
    for (address, length) in [([192, 0, 2, 0], 24), ([192, 0, 2, 255], 24)] {
        let refused = with(address, [255, 255, 255, 0]).expect_err("refused");
        assert_eq!(
            refused,
            Refusal::Edge {
                address: Ipv4Addr::from(address),
                length,
            }
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "{} is the network's own or its broadcast address on a /24",
                Ipv4Addr::from(address)
            )
        );
    }
    // Inside a wider network it is a host's; a /31 has no network or
    // broadcast address (RFC 3021), a /32 one address alone.
    assert!(with([192, 0, 2, 255], [255, 255, 0, 0]).is_ok());
    assert!(with([192, 0, 2, 100], [255, 255, 255, 254]).is_ok());
    assert!(with([192, 0, 2, 101], [255, 255, 255, 254]).is_ok());
    assert!(with([192, 0, 2, 100], [255, 255, 255, 255]).is_ok());
    assert!(with([192, 0, 2, 103], [255, 255, 255, 252]).is_err());
    // No mask: the classful guess refuses nothing.
    let mut unmasked = reply(Kind::Ack, 1, &[]);
    unmasked.options.remove(option::SUBNET_MASK);
    unmasked.your_address = Ipv4Addr::new(192, 168, 1, 0);
    assert!(taken(&unmasked, &Standing::Foreign).is_ok());
}
