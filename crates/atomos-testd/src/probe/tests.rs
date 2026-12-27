// SPDX-License-Identifier: Apache-2.0

//! The tests of the prober: its round, its layout on its wires and each
//! kind it asks, held without a machine -- and the helpers the probes'
//! own tests share.

#![cfg(test)]

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use atomos_test_world::claim::{Body, Claim, media_type};

use super::layout::{networks, plan};
use super::{Internet, Prober, Wire, asked_round, carried, dhcp, read_handed};
use crate::answer::Answer;
use crate::settling::tests::Moved;
use crate::settling::{Clock, SETTLING};
use crate::tests::claimed;

#[test]
fn a_prober_standing_on_no_wire_asks_nothing_and_fails_each_kind_saying_why() {
    // Partition over the kinds the prober asks by a wire of its own:
    // each finds none where the prober stands nowhere, and is a failure
    // that says it was not asked -- never a pass, never a run on the
    // machine. Oracle: docs/boot/testd.md, a claim not asked fails.
    let prober = standing_nowhere();
    for kind in [
        "echoed",
        "joined",
        "logs-in",
        "tls-audited",
        "answers-for",
        "resolves",
        "clocked",
        "encrypted",
        "latency",
        "audited",
    ] {
        let (_, fields) = crate::tests::SAMPLES
            .iter()
            .find(|(word, _)| *word == kind)
            .unwrap_or_else(|| panic!("a sample of {kind}"));
        let claim = claimed("a:b", kind, fields);
        let Some(Answer::Failed(why)) = prober.answered(&claim, false) else {
            panic!("{kind} is answered by a prober on no wire");
        };
        assert!(why.starts_with("not asked: "), "{kind}: {why}");
    }
}

#[test]
fn a_claim_the_prober_asks_is_asked_on_the_network_its_first_field_names() {
    // Partition over how a kind holds its network: a `from`, an
    // announcer, a server's, a name's, a page's and a certificate's --
    // and kinds asked on no network: a domain or a protocol first, a
    // claim of the machine's own. Oracle: the table of kinds in
    // docs/boot/testd.md, whose prober kinds name the network first.
    for kind in [
        "routes",
        "no-route",
        "forwards-port",
        "echoed",
        "reflected-under-flood",
        "tls-audited",
        "resolves",
        "http",
        "tls",
    ] {
        let (_, fields) = crate::tests::SAMPLES
            .iter()
            .find(|(word, _)| *word == kind)
            .unwrap_or_else(|| panic!("a sample of {kind}"));
        assert_eq!(
            super::asked_on(&crate::tests::sample(kind)),
            fields.first().copied(),
            "{kind}"
        );
    }
    for kind in ["kept", "reflected", "file-equals"] {
        assert_eq!(super::asked_on(&crate::tests::sample(kind)), None, "{kind}");
    }
}

#[test]
fn a_device_is_never_printed_with_its_private_half() {
    // Requirement: a private key is never printed (decision 0156, §5d
    // rule 48). Technique: error guessing on Debug; oracle: everything
    // but the private half is printed.
    let device = super::Device {
        network: "office".to_owned(),
        name: "laptop".to_owned(),
        own: Ipv4Addr::new(10, 9, 0, 2),
        target: Ipv4Addr::new(10, 9, 0, 1),
        private: "cHJpdmF0ZSBoYWxm".to_owned(),
        server: "gw.example.net".to_owned(),
        port: 51820,
        allowed: vec!["10.9.0.0/24".to_owned()],
    };
    let printed = format!("{device:?}");
    assert_eq!(
        printed,
        "Device { network: \"office\", name: \"laptop\", own: 10.9.0.2, target: 10.9.0.1, \
             server: \"gw.example.net\", port: 51820, allowed: [\"10.9.0.0/24\"], .. }"
    );
}

/// A prober standing on no wire, handed no provider: what it answers it
/// answers from what it holds, asking nothing of a network.
pub(super) fn standing_nowhere() -> Prober {
    Prober {
        joined: Err("no device handed".to_owned()),
        provided: Err("no provider handed".to_owned()),
        ..Prober::unstood(Vec::new())
    }
}

/// The machine's address on `lab`, where [`beside_on_lab`] stands.
pub(super) const ON_LAB: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 20);

/// A prober beside the machine on `lab`, a network of fixed addresses,
/// that knows the machine's address there and has started nothing: what
/// it is asked there passes the approach and asks nothing of a wire
/// until it runs a program.
pub(super) fn beside_on_lab() -> Prober {
    let mut prober = standing_nowhere();
    prober.sides.push(side(
        "lab",
        super::Stand::Beside {
            own: Ipv4Addr::new(10, 9, 0, 99),
        },
        super::Address::Static {
            address: ON_LAB,
            prefix: 24,
        },
        Internet::None,
    ));
    prober.targets.insert("lab".to_owned(), ON_LAB);
    prober
}

#[test]
fn a_claim_failing_in_the_probers_round_is_asked_again_for_the_window_after_its_pass() {
    // The provider's record fails on every ask, as no provider was
    // handed: the round asks it again for the whole window, counted from
    // the end of its pass -- the clock moves only by the round's pauses.
    let (claims, _) = atomos_test_world::claim::read(
        "provider:kept/example.org\t4\tprovider:-\tkept\texample.org\n\
             system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n",
    );
    let clock = Moved::new();
    let started = clock.now();
    asked_round(&standing_nowhere(), &claims, &clock, false);
    assert_eq!(clock.now() - started, SETTLING);
}

#[test]
fn a_machine_that_never_arrived_on_a_network_is_asked_nothing_there() {
    // The machine at its fixed address on the lab, beside the prober,
    // never answered for it there (H1): what is asked of it there says
    // so -- that nothing answers, of a machine that is not there, is no
    // answer -- and what is asked of it elsewhere is asked.
    let wire = Wire {
        network: "private".to_owned(),
        mac: "52:54:00:00:00:01".to_owned(),
        tagged: false,
    };
    let sides = plan(&networks(ROUTER).expect("read"), &[wire], &[]).expect("planned");
    let mut prober = standing(sides);
    let machine = Ipv4Addr::new(192, 168, 10, 1);
    prober.targets.insert("private".to_owned(), machine);
    prober
        .targets
        .insert("lab".to_owned(), Ipv4Addr::new(10, 9, 0, 20));
    assert_eq!(
        prober.approach("private", "private").map(|(_, at)| at),
        Ok(machine)
    );
    prober.absent.insert(
        "lab".to_owned(),
        "the machine was not there at 10.9.0.20 on lab".to_owned(),
    );
    assert_eq!(
        prober.approach("private", "lab").map(|(_, at)| at),
        Err("the machine was not there at 10.9.0.20 on lab".to_owned())
    );
    assert_eq!(
        prober.approach("private", "private").map(|(_, at)| at),
        Ok(machine)
    );
}

#[test]
fn a_round_after_the_first_asks_dhcp_afresh() {
    // The machine handed the prober its lease, and the first round
    // answers DHCP from it: held at once. A round after it asks the
    // machine again, which may have been broken since -- here nothing
    // hands an address, as no wire is up, and the claim is asked again
    // for the whole window.
    let wire = Wire {
        network: "private".to_owned(),
        mac: "52:54:00:00:00:01".to_owned(),
        tagged: false,
    };
    let sides = plan(&networks(ROUTER).expect("read"), &[wire], &[]).expect("planned");
    let mut prober = standing(sides);
    let machine = Ipv4Addr::new(192, 168, 10, 1);
    prober.targets.insert("private".to_owned(), machine);
    prober.leased.insert(
        "private".to_owned(),
        dhcp::Lease {
            server: Some(machine),
            domain: None,
        },
    );
    let (claims, _) = atomos_test_world::claim::read(
        "firewall:dhcp\t4\tfirewall:-\tport-open\tprivate\tudp/67\tprivate\n",
    );
    for (afresh, waited) in [(false, std::time::Duration::ZERO), (true, SETTLING)] {
        let clock = Moved::new();
        let started = clock.now();
        asked_round(&prober, &claims, &clock, afresh);
        assert_eq!(clock.now() - started, waited, "afresh: {afresh}");
    }
}

#[test]
fn a_probers_round_with_nothing_failing_is_not_drawn_out() {
    // A claim the prober does not ask, and an operator's own test, which
    // is asked on the line: nothing fails, nothing is waited for.
    let (claims, _) = atomos_test_world::claim::read(
        "system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n\
             tests:reach\t4\ttests:1\tkept\texample.org\n",
    );
    let clock = Moved::new();
    let started = clock.now();
    asked_round(&standing_nowhere(), &claims, &clock, true);
    assert_eq!(clock.now(), started);
}

/// The networks of a router that joins the world by DHCP and runs one
/// network, as its test image carries them.
pub(super) const ROUTER: &str = "uplink\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:30:01\tuntagged\t-\t-\n\
        private\tprovider\t192.168.10.1/24\t10\t-\t192.168.10.100-192.168.10.200\ttrunk\ttagged\t-\t-\n\
        dmz\tprovider\t172.16.0.1/28\t20\t-\t-\tpci-0000:00:12.0\tuntagged\t-\t-\n\
        office\tconsumer\t10.20.0.5/16\t-\t-\t-\t-\t-\t-\t-\n\
        isp\tconsumer\tpppoe\t7\t-\t-\t-\t-\t-\t-\n";

#[test]
fn what_each_network_asks_is_asked_beside_the_others_and_said_in_order() {
    // Ports and echoes of the machine itself, asked as a client on a
    // wire asks them, each wire's one at a time, and the scans one
    // network at a time beside them; the names asked for, each beside
    // all the others, and the client a flood is sent beside made known
    // beside them; routes, whose limits are shared,
    // DHCP, whose client takes the wire's address, and everything else
    // after, one by one -- and every answer in its claim's place, as one
    // by one would have put it.
    use super::Asker::{Client, Scanner};
    let prober = standing(Vec::new());
    let claim = |kind: &str, fields: &[&str]| {
        claimed(&format!("{kind}/{}", fields.join("/")), kind, fields)
    };
    let claims = [
        (
            claim("port-closed", &["office", "tcp/22", "office"]),
            Some(Client("office")),
        ),
        (
            claim("port-open", &["lab", "udp/123", "office"]),
            Some(Client("lab")),
        ),
        (claim("port-open", &["office", "udp/67", "office"]), None),
        (
            claim("port-open", &["lab", "udp/67", "office"]),
            Some(Client("lab")),
        ),
        (
            claim("echo-unanswered", &["external"]),
            Some(Client("external")),
        ),
        (claim("no-route", &["lab", "external"]), None),
        (claim("routes", &["office", "external"]), None),
        (claim("no-route", &["office", "lab", "tcp/80"]), None),
        (claim("forwards-port", &["office", "lab", "tcp/80"]), None),
        (
            claim("exposed", &["lab", "office", "tcp/22"]),
            Some(Scanner),
        ),
        (claim("exposed", &["office", "office", "-"]), Some(Scanner)),
        (claim("ssh-audited", &["office", "office"]), None),
        (claim("synproxied", &["office", "tcp/443", "7"]), None),
        (claim("window-scaled", &["office", "tcp/443", "7"]), None),
        (claim("unspoofed", &["office", "lab", "tcp/443"]), None),
        (claim("bogon-refused", &["office", "tcp/443"]), None),
        (claim("answered-afar", &["office", "tcp/443"]), None),
        (claim("reached-apart", &["office", "tcp/22"]), None),
        (
            claim(
                "name-refused",
                &["office", "wpad.example.org", "02:00:00:00:4e:02"],
            ),
            None,
        ),
        (
            claim(
                "name-held",
                &[
                    "lab",
                    "atomos-prober.example.org",
                    "02:00:00:00:4e:01",
                    "02:00:00:00:4e:02",
                ],
            ),
            None,
        ),
        (
            claim(
                "name-refused",
                &["office", "mail.example.org", "02:00:00:00:4e:03"],
            ),
            None,
        ),
        (claim("dhcp-flood-withstood", &["office", "made-up"]), None),
    ];
    for (claim, asker) in &claims {
        assert_eq!(super::asker(claim), *asker, "{}", claim.id);
    }
    let asked: Vec<&Claim> = claims.iter().map(|(claim, _)| claim).collect();
    // Each asker's a lane; each name a lane of its own, two of one
    // network's too (stage 3 at c4329a0a: a network's names one after
    // another, fifteen seconds each); the network a flood is sent on,
    // whose client is made known beside them; and the rest.
    assert_eq!(
        super::Lanes::of(&asked),
        super::Lanes {
            askers: vec![vec![4], vec![1, 3], vec![0], vec![9, 10]],
            names: vec![vec![18], vec![19], vec![20]],
            flooded: std::collections::BTreeSet::from(["office"]),
            rest: vec![2, 5, 6, 7, 8, 11, 12, 13, 14, 15, 16, 17, 21],
        }
    );
    for afresh in [false, true] {
        let one_by_one: Vec<_> = asked
            .iter()
            .map(|claim| prober.answered(claim, afresh))
            .collect();
        let beside: Vec<_> = super::answered_beside_each_other(&prober, &asked, afresh)
            .into_iter()
            .map(|timed| timed.map(|(answer, _)| answer))
            .collect();
        assert_eq!(beside, one_by_one);
    }
}

/// A prober on `sides` that has started nothing.
pub(super) fn standing(sides: Vec<super::Side>) -> super::Prober {
    super::Prober {
        provided: Err("none".to_owned()),
        ..super::Prober::unstood(sides)
    }
}

#[test]
fn a_name_asked_for_is_asked_on_the_network_the_claim_names_from_its_addresses() {
    // Both kinds read as the prober's: the name refused from the one
    // address it names, the name held from the first of two -- asked on
    // the network named, where no wire is, and so not asked.
    let prober = standing(Vec::new());
    for (kind, fields) in [
        (
            "name-refused",
            &["lan", "wpad.example.org", "02:00:00:00:4e:02"][..],
        ),
        (
            "name-held",
            &[
                "lan",
                "atomos-prober.example.org",
                "02:00:00:00:4e:01",
                "02:00:00:00:4e:02",
            ][..],
        ),
    ] {
        assert_eq!(
            prober.answered(&claimed(kind, kind, fields), false),
            Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
            "{kind}"
        );
    }
}

#[test]
fn a_clock_served_over_nts_is_asked_on_the_network_its_claim_names() {
    // time:nts_served/lan, as atomos-config writes it, asked on the
    // network named, where no wire is: not asked.
    let claim = claimed(
        "time:nts_served/lan",
        "nts-time",
        &["lan", "gw.home.arpa", "4460"],
    );
    assert_eq!(
        standing(Vec::new()).answered(&claim, false),
        Some(Answer::Failed("not asked: no wire is on lan".to_owned()))
    );
}

#[test]
fn a_lease_and_clients_kept_apart_are_asked_on_the_network_their_claims_name() {
    // Technique: equivalence partitioning of the DHCP claims that name
    // a network -- a lease within a range, none, and the clients kept
    // apart -- each asked on the network named, where no wire is.
    // Oracle: the claim catalogue as atomos-config writes it; not asked.
    let prober = standing(Vec::new());
    for (kind, fields) in [
        ("leased", &["lan", "192.168.10.100-192.168.10.200"][..]),
        ("not-leased", &["lan", "192.168.10.100-192.168.10.200"][..]),
        ("apart", &["lan"][..]),
    ] {
        assert_eq!(
            prober.answered(&claimed(kind, kind, fields), false),
            Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
            "{kind}"
        );
    }
}

#[test]
fn a_flood_is_asked_in_the_manner_its_claim_writes() {
    // Asked on a network where no wire is, a flood in each manner is not
    // asked for want of the wire; a manner there is none of is no claim
    // the prober is handed (`atomos_test_world::claim::read` refuses it).
    let prober = standing(Vec::new());
    let flood = |manner: &str| {
        claimed(
            "ingress:dhcp_flood/lan",
            "dhcp-flood-withstood",
            &["lan", manner],
        )
    };
    for manner in ["made-up", "spoofed-source", "double-tagged"] {
        assert_eq!(
            prober.answered(&flood(manner), false),
            Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
            "{manner}"
        );
    }
}

#[test]
fn a_reflection_is_asked_from_the_network_its_claim_names_as_the_announcer() {
    // Technique: equivalence partitioning of the reflector's two kinds
    // of claim, each asked between two networks where no wire is.
    // Oracle: the claim catalogue of decision 0284 -- the prober stands
    // as a device on the announcer first, and says it cannot there.
    let prober = standing(Vec::new());
    for (kind, fields) in [
        ("reflected", &["mdns", "dmz", "private", "tcp/80", "-"][..]),
        ("reflected-under-flood", &["dmz", "private", "tcp/80"][..]),
    ] {
        assert_eq!(
            prober.answered(&claimed(kind, kind, fields), false),
            Some(Answer::Failed("not asked: no wire is on dmz".to_owned())),
            "{kind}"
        );
    }
}

#[test]
fn a_server_a_disturbance_takes_away_is_stopped_and_started_again_as_it_was() {
    // `sleep` standing in for a server: taken away, it is not left
    // running; given back, it is started again with what it was started
    // with -- a DHCP server's leases among it. The other service's are
    // another disturbance's.
    use crate::asked::Service;
    let mut prober = standing(Vec::new());
    prober
        .serving(Service::Dhcp, &["sleep", "60"])
        .expect("started");
    prober
        .serving(Service::Dns, &["sleep", "61"])
        .expect("started");
    let first = prober.served[0].running.as_ref().expect("running").id();
    assert_eq!(prober.served(Service::Dhcp, false), Ok(1));
    assert!(prober.served[0].running.is_none());
    assert!(
        !std::path::Path::new(&format!("/proc/{first}")).exists(),
        "the server is gone, not left running"
    );
    assert!(prober.served[1].running.is_some());
    assert_eq!(prober.served(Service::Dhcp, true), Ok(1));
    let again = prober.served[0].running.as_ref().expect("running").id();
    assert_ne!(again, first);
    assert_eq!(prober.served[0].argv, ["sleep", "60"]);
    // Given back while there, it is left as it is.
    assert_eq!(prober.served(Service::Dhcp, true), Ok(1));
    assert_eq!(
        prober.served[0].running.as_ref().expect("running").id(),
        again
    );
}

#[test]
fn a_session_dialled_again_moves_the_machine_where_the_world_asks_it() {
    // A provider hands a session dialled again the next address: the
    // world asks the machine there from then on, and on the public
    // network the provider's record is held to it. Only an address a
    // provider hands out moves; the world's own DHCP server hands the
    // same one again.
    let networks = networks(ROUTER).expect("read");
    let wire = |network: &str| Wire {
        network: network.to_owned(),
        mac: "52:54:00:00:00:01".to_owned(),
        tagged: false,
    };
    let mut sides = plan(&networks, &[wire("uplink"), wire("isp")], &[]).expect("planned");
    sides[1].network.internet = Internet::Exposed;
    let dialled = Ipv4Addr::new(203, 0, 113, 2);
    let mut prober = standing(sides);
    prober.targets.insert("isp".to_owned(), dialled);
    prober.provided = Ok((std::path::PathBuf::from("/nonexistent"), dialled));
    let next = Ipv4Addr::new(203, 0, 113, 3);
    prober.moved("isp", next).expect("moved");
    assert_eq!(prober.sides[1].target(), Some(next));
    assert_eq!(prober.targets.get("isp"), Some(&next));
    assert!(
        matches!(&prober.provided, Ok((_, at)) if *at == next),
        "the provider's record is held to the new address"
    );
    let why = prober.moved("uplink", next).expect_err("refused");
    assert!(why.contains("not one a provider hands it"), "{why}");
    assert_eq!(
        prober.sides[0].target(),
        Some(Ipv4Addr::new(198, 18, 0, 10))
    );
    assert!(prober.moved("nowhere", next).is_err());
}

#[test]
fn what_was_handed_is_read_and_the_dhcp_client_s_scripts_written_only_then() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-handed-")
        .tempdir()
        .expect("a directory of the test's own");
    let (from, run, packing) = (
        temporary.path().join("handed"),
        temporary.path().join("run"),
        temporary.path().join("packing"),
    );
    std::fs::create_dir(&packing).expect("a directory to pack in");
    // As QEMU shows what `atomos test` hands: the packed file, as the
    // entry's `raw`.
    let hand = |name: &str, contents: &str| {
        let packed = atomos_test_image::handed::written(&packing, name, contents).expect("packed");
        std::fs::create_dir_all(from.join(name)).expect("an entry");
        std::fs::copy(packed, from.join(name).join("raw")).expect("handed");
    };
    hand("claims", "the claims");
    hand("networks", "the networks");
    // Without its wires nothing was handed, and nothing is written.
    assert!(read_handed(&from, &run).expect("read").is_none());
    assert!(!run.exists(), "no scripts for a machine handed nothing");
    hand("wires", "the wires");
    hand("logins", "a login");
    hand("unasked", "");
    hand("zone", "the zone");
    let handed = read_handed(&from, &run).expect("read").expect("handed");
    assert_eq!(
        (
            handed.claims.as_str(),
            handed.networks.as_str(),
            handed.wires.as_str()
        ),
        ("the claims", "the networks", "the wires")
    );
    assert_eq!(handed.logins, "a login");
    assert_eq!((handed.world.as_str(), handed.unasked), ("", true));
    // A login's key is never printed with the rest (§5d rule 48).
    let printed = format!("{handed:?}");
    assert!(
        printed.contains("\"the claims\"") && !printed.contains("a login"),
        "{printed}"
    );
    assert_eq!(handed.written, Ok(()));
    assert!(run.join("bound").is_file() && run.join("handed.sh").is_file());
    // The zone unpacked where the resolvers serve it from.
    assert_eq!(
        std::fs::read_to_string(run.join(super::world::ZONE)).expect("the zone"),
        "the zone"
    );
    // And where it cannot be written, said by its path.
    std::fs::remove_file(run.join(super::world::ZONE)).expect("removed");
    std::fs::create_dir(run.join(super::world::ZONE)).expect("in the way");
    let handed = read_handed(&from, &run).expect("read").expect("handed");
    let Err(why) = handed.written else {
        panic!("a zone written over a directory");
    };
    assert!(
        why.starts_with(&format!("{}: ", run.join("zone").display())),
        "{why}"
    );
}

#[test]
fn a_prober_asks_what_it_was_handed_and_fails_where_it_does_not_unpack() {
    // Decision table: handed nothing -- no prober, nothing failed --,
    // handed what it asks and what that asking came to, and handed what
    // does not unpack, which fails without asking anything.
    use super::probed;
    let temporary = tempfile::Builder::new()
        .prefix("atomos-probed-")
        .tempdir()
        .expect("a directory of the test's own");
    let (from, run, packing) = (
        temporary.path().join("handed"),
        temporary.path().join("run"),
        temporary.path().join("packing"),
    );
    std::fs::create_dir(&packing).expect("a directory to pack in");
    for name in ["claims", "networks", "wires"] {
        let packed = atomos_test_image::handed::written(&packing, name, name).expect("packed");
        std::fs::create_dir_all(from.join(name)).expect("an entry");
        std::fs::copy(packed, from.join(name).join("raw")).expect("handed");
    }
    let asked = std::cell::Cell::new(0);
    let asking = |came: bool| {
        let asked = &asked;
        move |handed: &super::Handed| {
            assert_eq!(handed.claims, "claims");
            asked.set(asked.get() + 1);
            came
        }
    };
    assert!(probed(Ok(None), asking(false)));
    for came in [true, false] {
        let handed = read_handed(&from, &run).expect("read").expect("handed");
        assert_eq!(probed(Ok(Some(handed)), asking(came)), came);
    }
    std::fs::write(from.join("claims").join("raw"), b"claims").expect("unpacked");
    assert!(!probed(read_handed(&from, &run), asking(true)));
    assert_eq!(
        asked.get(),
        2,
        "asked only where it was handed what it reads"
    );
}

#[test]
fn a_file_handed_that_does_not_unpack_is_said_by_its_name_and_read_as_nothing() {
    // Requirement: a handed file cut short or not packed is no fewer
    // claims, it is the prober's failure, naming the file. Technique:
    // one fault each, in a required file and in one that may be left
    // out. Oracle: the error's words.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-unhanded-")
        .tempdir()
        .expect("a directory of the test's own");
    let (from, run, packing) = (
        temporary.path().join("handed"),
        temporary.path().join("run"),
        temporary.path().join("packing"),
    );
    std::fs::create_dir(&packing).expect("a directory to pack in");
    let raw = |name: &str, bytes: &[u8]| {
        std::fs::create_dir_all(from.join(name)).expect("an entry");
        std::fs::write(from.join(name).join("raw"), bytes).expect("handed");
    };
    let packed = |name: &str, contents: &str| {
        std::fs::read(atomos_test_image::handed::written(&packing, name, contents).expect("packed"))
            .expect("read")
    };
    let claims = packed(
        "claims",
        &"a:b\t4\ta:-\tfile-equals\t/etc/x\ty\n".repeat(400),
    );
    raw("claims", &claims[..claims.len() - 4]);
    raw("networks", &packed("networks", "the networks"));
    raw("wires", &packed("wires", "the wires"));
    let why = read_handed(&from, &run)
        .map(|handed| handed.is_some())
        .expect_err("half the claims were read");
    assert!(
        why.to_string()
            .starts_with("claims was handed as no whole Zstandard frame"),
        "{why}"
    );
    raw("claims", &claims);
    raw("world", b"a world handed unpacked\n");
    let why = read_handed(&from, &run)
        .map(|handed| handed.is_some())
        .expect_err("a world not packed was read");
    assert!(
        why.to_string()
            .starts_with("world was handed as no whole Zstandard frame"),
        "{why}"
    );
    assert!(!run.exists(), "no scripts for what was not read");
}

/// The line format of docs/boot/testd.md (`http`'s media type, file
/// and content, each `-` where none) as the oracle, by equivalence
/// partition: none carried is none; bytes in base64 are written whole
/// to the file curl reads; a body whose bytes the claims were handed
/// without is not asked; what is no base64, or cannot be written, is
/// refused, saying why. A media type with no file, or a file with no
/// media type, is no claim at all: the reader refuses its line.
#[test]
fn a_request_s_content_is_written_whole_or_refused_as_the_line_says() {
    use super::Carried;

    let temporary = tempfile::tempdir().expect("a directory");
    let file = temporary.path().join("body");
    let body = |from: &str, content: Option<&str>| Body {
        from: from.to_owned(),
        media_type: media_type(from),
        content: content.map(str::to_owned),
    };
    assert_eq!(carried(None, &file), Ok(Carried::Nothing));
    let encoded = atomos_cryptography::base64::encode(b"{\"offset\": 0.25}\n\xff");
    let json = body("a.json", Some(&encoded));
    assert_eq!(
        carried(Some(&json), &file),
        Ok(Carried::Body("application/json", file.as_path()))
    );
    assert_eq!(
        std::fs::read(&file).expect("written"),
        b"{\"offset\": 0.25}\n\xff"
    );
    assert_eq!(
        carried(Some(&body("a.json", None)), &file),
        Ok(Carried::Uncarried)
    );
    assert!(
        carried(Some(&body("a.txt", Some("*"))), &file).is_err_and(|why| why.contains("no base64"))
    );
    let nowhere = temporary.path().join("missing").join("body");
    assert!(
        carried(Some(&body("a.txt", Some(&encoded))), &nowhere)
            .is_err_and(|why| why.starts_with("writing "))
    );
}

/// Requirement M3.150 and Q-230, by equivalence partition of a claim
/// asked again on the prober's line, the oracle docs/boot/testd.md's
/// "Asked on its line": `ask <id>` asks it as the first round did, and
/// `beyond <id>` asks a certificate's horizon past it -- each said as a
/// line of its own, with the claim's declaration; a claim with no
/// horizon is not asked beyond it, and one the prober was not handed is
/// said so.
#[test]
fn a_claim_asked_again_on_the_line_is_said_by_its_id_now_or_beyond_its_horizon() {
    use super::tls::When;

    let prober = standing_nowhere();
    let claim = claimed;
    let claims = [
        claim(
            "tests:a-day",
            "tls",
            &["lan", "lan", "x.example.org", "443", "86400"],
        ),
        claim(
            "tests:trusted",
            "tls",
            &["lan", "lan", "x.example.org", "443"],
        ),
        claim(
            "system:hostname/live",
            "file-contains",
            &["/etc/hostname", "gw"],
        ),
    ];
    // How long asking took is measured, and so left out of the line
    // compared: the oracle is the line format of docs/boot/testd.md.
    let said = |id: &str, when| {
        let line = super::said_again(&prober, &claims, id, when);
        let mut answer = atomos_test_world::answer::Answer::read(&line).expect("an answer");
        answer.took = None;
        answer.written()
    };
    for when in [When::Now, When::Beyond] {
        assert_eq!(
            said("tests:a-day", when),
            "TESTD probed failed tests:a-day [tests:1]\tnot asked: no wire is on lan"
        );
    }
    assert_eq!(
        said("tests:trusted", When::Beyond),
        "TESTD probed failed tests:trusted [tests:1]\tnot asked: no horizon of a \
             certificate to ask beyond"
    );
    for (id, when) in [
        ("system:hostname/live", When::Now),
        ("tests:none", When::Now),
        ("tests:none", When::Beyond),
    ] {
        assert_eq!(
            said(id, when),
            format!("TESTD probed failed {id} [-]\tnot asked: no claim of the prober's")
        );
    }
}

/// The `http`, `http-node` and `tls` lines a prober on no wire is
/// handed, each as the line format reads it: asked, and not asked for
/// want of a wire; a query that is no JSONPath not asked, saying so; a
/// content the claims were handed without not asked at all.
#[test]
fn the_lines_of_a_page_and_a_certificate_are_asked_as_their_fields_say() {
    let prober = standing_nowhere();
    let answered =
        |kind: &str, fields: &[&str]| prober.answered(&claimed("tests:page", kind, fields), false);
    let page = ["lan", "lan", "http://x/", "200", "10", "GET", "-", "-", "-"];
    let with =
        |held: &[&'static str]| -> Vec<&'static str> { page.iter().chain(held).copied().collect() };
    for (kind, held) in [
        ("http", &[][..]),
        ("http", &["ok"][..]),
        ("http-node", &["$.a"][..]),
        ("http-node-not", &["$.a", "1"][..]),
    ] {
        let fields = with(held);
        assert!(
            matches!(answered(kind, &fields), Some(Answer::Failed(why)) if why.starts_with("not asked: no wire")),
            "{kind} {fields:?}"
        );
    }
    assert!(matches!(
        answered("http-node", &with(&["a"])),
        Some(Answer::Failed(why)) if why.contains("is no JSONPath query")
    ));
    let mut uncarried = page.to_vec();
    uncarried[6] = "text/plain; charset=utf-8";
    uncarried[7] = "a.txt";
    assert_eq!(answered("http", &uncarried), None);
    for fields in [
        &["lan", "lan", "x.example", "443"][..],
        &["lan", "lan", "x.example", "443", "86400"][..],
    ] {
        assert!(
            matches!(answered("tls", fields), Some(Answer::Failed(_))),
            "{fields:?}"
        );
    }
}

/// Technique: partition. Oracle: specification.
///
/// A request's content travels in the claims in base64, as `atomos test` fills it in from
/// the file the test names; content that is no base64 cannot be sent.
///
/// The cases: the invalid class, a `PUT` whose content is no base64.
///
/// Decided by: the claim is not asked, and says why, before any wire is looked for.
#[test]
fn a_page_whose_content_is_no_base64_is_not_asked() {
    let fields = [
        "lan",
        "lan",
        "http://x/readings/today.txt",
        "201",
        "10",
        "PUT",
        "text/plain; charset=utf-8",
        "a.txt",
        "*",
    ];
    assert_eq!(
        standing_nowhere().answered(&claimed("tests:a-reading-is-put", "http", &fields), false),
        Some(Answer::Failed(
            "not asked: the request's content is no base64".to_owned()
        ))
    );
}

/// Technique: partition. Oracle: specification.
///
/// Q-230, `beyond <id>` asks a certificate's horizon one second past it (docs/boot/testd.md,
/// "Asked on its line"): only a `tls` claim that is to hold has a horizon to be asked
/// beyond.
///
/// The cases: a `tls-not` claim with a horizon, a claim of another kind.
///
/// Decided by: the claim is not asked beyond, and says why.
#[test]
fn only_a_certificate_that_is_to_hold_is_asked_beyond_its_horizon() {
    let prober = standing_nowhere();
    for claim in [
        claimed(
            "tests:not-a-day",
            "tls-not",
            &["lan", "lan", "x.example.org", "443", "86400"],
        ),
        claimed(
            "system:hostname/live",
            "file-contains",
            &["/etc/hostname", "gw"],
        ),
    ] {
        assert_eq!(
            prober.asked_beyond(&claim),
            Answer::Failed("not asked: no horizon of a certificate to ask beyond".to_owned()),
            "{}",
            claim.id
        );
    }
}

#[test]
fn a_silent_descriptor_is_heard_as_timed_out_and_one_that_answers_as_what_it_sent() {
    // Requirement: a probe's wait for one message ends at its bound and
    // says so, or with the message (roadmap M21.7). Technique:
    // partition -- a socket that stays silent, asked with no wait, one
    // that answers. Oracle: the bytes written, and TIMEDOUT.
    use std::io::Write as _;
    use std::time::Duration;

    let (silent, _kept) = std::os::unix::net::UnixStream::pair().expect("a pair");
    assert_eq!(
        super::heard_within(&silent, Duration::ZERO),
        Err(atomos_syscall_process::Errno::TIMEDOUT)
    );
    let (heard, mut sending) = std::os::unix::net::UnixStream::pair().expect("a pair");
    sending.write_all(b"frame").expect("written");
    assert_eq!(
        super::heard_within(&heard, atomos_testkit::timeout::Timeout::Answer.duration()),
        Ok(b"frame".to_vec())
    );
}

/// Technique: partition. Oracle: specification.
///
/// The prober runs itself again in a namespace (Q-144), and a refusal says what was refused
/// (§6).
///
/// The cases: the kernel's answer, one whose bytes are no UTF-8, and its refusal.
///
/// Decided by: the path as the kernel gives it, byte for byte; the refusal after what was
/// asked.
#[test]
fn this_daemon_is_found_where_the_kernel_says_it_is_or_why_not_is_said() {
    use std::os::unix::ffi::OsStrExt as _;

    assert_eq!(
        super::this_program(Ok(PathBuf::from("/usr/lib/atomos/atomos-testd"))),
        Ok(PathBuf::from("/usr/lib/atomos/atomos-testd"))
    );
    let unworded = std::ffi::OsStr::from_bytes(b"/usr/lib/atomos-\xff/atomos-testd");
    assert_eq!(
        super::this_program(Ok(PathBuf::from(unworded)))
            .expect("found")
            .as_os_str()
            .as_bytes(),
        b"/usr/lib/atomos-\xff/atomos-testd"
    );
    assert_eq!(
        super::this_program(Err(std::io::Error::from(std::io::ErrorKind::NotFound))),
        Err("where this daemon is: entity not found".to_owned())
    );
}

/// Technique: fault-injection. Oracle: specification.
///
/// A prober that cannot stand on its wires says so and is no pass: `run_handed` is false,
/// which the daemon's exit says, and it stands on no wire.
///
/// The cases: a prober handed networks and wires whose DHCP client's scripts could not be
/// written, a file where their directory is to be.
///
/// Decided by: the path, and the system's own refusal of the same call, said whole.
#[test]
fn a_prober_that_cannot_stand_on_its_wires_is_false() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let in_the_way = scratch.path().join("run");
    std::fs::write(&in_the_way, "").expect("a file where the scripts' directory is to be");
    let refused = std::fs::create_dir_all(&in_the_way).expect_err("a file in the way");
    let mut unwritten = handed(ROUTER, "private\t52:54:00:00:00:01\tuntagged\n", "");
    unwritten.written = super::written_into(&in_the_way, None);
    assert_eq!(
        unwritten.written,
        Err(format!(
            "{}: {}",
            in_the_way.display(),
            atomos_error::said(&refused)
        ))
    );
    assert!(!super::run_handed(&unwritten));
}

/// Technique: partition. Oracle: specification.
///
/// A program is given its path exactly, or not at all: a byte that is no UTF-8 is never
/// replaced, which would name another program.
///
/// The cases: a path whose bytes are UTF-8, and one whose bytes are not.
///
/// Decided by: the same bytes as text, or a refusal that names the path.
#[test]
fn a_path_is_an_argument_byte_for_byte_or_is_refused() {
    use std::os::unix::ffi::OsStrExt as _;

    assert_eq!(
        super::as_argument(Path::new("/usr/lib/atomos/atomos-testd")),
        Ok("/usr/lib/atomos/atomos-testd".to_owned())
    );
    let unworded = Path::new(std::ffi::OsStr::from_bytes(
        b"/usr/lib/atomos-\xff/atomos-testd",
    ));
    assert_eq!(
        super::as_argument(unworded),
        Err(format!(
            "{}: the path is not UTF-8, so no command can be given it",
            unworded.display()
        ))
    );
}

/// Technique: partition. Oracle: specification.
///
/// The prober stands on the card its wire names by its hardware address
/// (docs/boot/testd.md, the wires).
///
/// The cases: the card there in another case, a card with no address, no such card, no
/// listing.
///
/// Decided by: sysfs's layout, a directory a card with its `address` file.
#[test]
fn a_card_is_named_by_its_hardware_address_in_either_case() {
    let cards = tempfile::tempdir().expect("a directory of the test's own");
    let card = |name: &str, address: Option<&str>| {
        std::fs::create_dir_all(cards.path().join(name)).expect("a card");
        if let Some(address) = address {
            std::fs::write(cards.path().join(name).join("address"), address).expect("its address");
        }
    };
    card("lo", Some("00:00:00:00:00:00\n"));
    card("enp0s4", Some("52:54:00:aa:00:01\n"));
    card("bonding_masters", None);
    assert_eq!(
        super::card_in(cards.path(), "52:54:00:AA:00:01"),
        Ok("enp0s4".to_owned())
    );
    assert_eq!(
        super::card_in(cards.path(), "52:54:00:aa:00:02"),
        Err("no card has the hardware address 52:54:00:aa:00:02".to_owned())
    );
    let why =
        super::card_in(&cards.path().join("absent"), "52:54:00:aa:00:01").expect_err("no listing");
    assert!(why.ends_with("(os error 2)"), "{why}");
}

/// The prober's side on `name`, on no card, in a namespace of its own
/// named for it: how it stands there, how the machine is addressed and
/// what the internet is to the network -- the one side the tests build,
/// a card, a VLAN or another namespace put on it where a test needs one.
pub(super) fn side(
    name: &str,
    stand: super::Stand,
    address: super::Address,
    internet: Internet,
) -> super::Side {
    super::Side {
        network: super::Network {
            name: name.to_owned(),
            provider: false,
            address,
            vlan: None,
            internet,
            range: None,
            subnet: None,
        },
        wire: None,
        namespace: format!("ns-{name}"),
        stand,
        named: None,
        another: None,
    }
}

/// Technique: decision-table. Oracle: specification.
///
/// A network the prober does not stand on is asked nothing (docs/planning/the-prober.md).
///
/// The cases: the stand and the machine's address.
///
/// Decided by: a static address is known before anything runs, and its network routed; one
/// not stood on and one handed out by another are neither.
#[test]
fn a_side_not_stood_on_has_no_target_and_no_network_to_route() {
    let fixed = super::Address::Static {
        address: Ipv4Addr::new(10, 20, 0, 5),
        prefix: 16,
    };
    let not = side(
        "lab",
        super::Stand::Not("no wire is on it"),
        fixed,
        Internet::None,
    );
    assert_eq!((not.target(), not.subnet()), (None, None));
    let client = side("lab", super::Stand::Client, fixed, Internet::None);
    assert_eq!(
        (client.target(), client.subnet()),
        (
            Some(Ipv4Addr::new(10, 20, 0, 5)),
            Some("10.20.0.0/16".to_owned())
        )
    );
    let leased = side(
        "lab",
        super::Stand::Client,
        super::Address::Dhcp,
        Internet::None,
    );
    assert_eq!((leased.target(), leased.subnet()), (None, None));
}

/// Technique: specification-based. Oracle: specification.
///
/// A claim asked from a network the prober cannot stand on answers why (§6).
///
/// The cases: the side not stood on.
///
/// Decided by: the network's name and the reason the plan gave.
#[test]
fn a_network_not_stood_on_says_why_before_anything_is_asked_there() {
    let mut prober = standing(vec![side(
        "lab",
        super::Stand::Not("its card is tagged and no VLAN is named"),
        super::Address::Dhcp,
        Internet::None,
    )]);
    prober
        .targets
        .insert("lab".to_owned(), Ipv4Addr::new(10, 9, 0, 20));
    assert_eq!(
        prober.approach("lab", "lab").map(|(_, at)| at),
        Err("lab: its card is tagged and no VLAN is named".to_owned())
    );
}

/// Technique: decision-table. Oracle: specification.
///
/// A provider's next address moves the machine where the world asks it, and the provider's
/// record and the devices' tunnels only where the internet reaches in (Q-135, Q-159).
///
/// The cases: inward or exposed; a provider kept or none; a device joined.
///
/// Decided by: what each moved holds after.
#[test]
fn a_session_dialled_again_on_an_inward_network_moves_only_the_machine() {
    let beyond = super::Stand::Beyond {
        own: Ipv4Addr::new(203, 0, 113, 254),
        target: Ipv4Addr::new(203, 0, 113, 2),
    };
    let next = Ipv4Addr::new(203, 0, 113, 3);
    let mut inward = standing(vec![side(
        "isp",
        beyond,
        super::Address::Pppoe,
        Internet::Outbound,
    )]);
    let kept = std::path::PathBuf::from("/nonexistent");
    inward.provided = Ok((kept.clone(), Ipv4Addr::new(203, 0, 113, 2)));
    assert_eq!(inward.moved("isp", next), Ok(()));
    assert_eq!(inward.sides[0].target(), Some(next));
    assert_eq!(
        inward.provided,
        Ok((kept, Ipv4Addr::new(203, 0, 113, 2))),
        "the record is not the inward network's"
    );
    // Exposed, with no provider kept: nothing to hold to it.
    let mut exposed = standing(vec![side(
        "isp",
        beyond,
        super::Address::Pppoe,
        Internet::Exposed,
    )]);
    assert_eq!(exposed.moved("isp", next), Ok(()));
    assert_eq!(exposed.provided, Err("none".to_owned()));
    // And with no device joined as, for want of its file: no tunnel
    // to tell.
    let mut alone = standing(vec![side(
        "isp",
        beyond,
        super::Address::Pppoe,
        Internet::Exposed,
    )]);
    alone.joined = Err("no device handed".to_owned());
    assert_eq!(alone.moved("isp", next), Ok(()));
    assert_eq!(alone.targets.get("isp"), Some(&next));
    // A device joined from the internet sends to the new address: its
    // endpoint moves, and its tunnel is told -- here in a namespace
    // that is not there, which says so.
    exposed.joined = Ok(vec![super::Joined {
        namespace: "atomos-no-such-device".to_owned(),
        interface: "wg0".to_owned(),
        endpoint: "203.0.113.3:51820".to_owned(),
        device: super::Device {
            network: "isp".to_owned(),
            name: "laptop".to_owned(),
            own: Ipv4Addr::new(10, 99, 0, 2),
            target: Ipv4Addr::new(10, 99, 0, 1),
            private: "cHJpdmF0ZSBoYWxm".to_owned(),
            server: "c2VydmVyIGhhbGY=".to_owned(),
            port: 51820,
            allowed: vec!["10.99.0.0/24".to_owned()],
        },
    }]);
    let further = Ipv4Addr::new(203, 0, 113, 4);
    let why = exposed.moved("isp", further).expect_err("no namespace");
    assert!(why.starts_with("ip "), "{why}");
    assert!(
        matches!(&exposed.joined, Ok(joined) if joined[0].endpoint == "203.0.113.4:51820"),
        "{:?}",
        exposed.joined
    );
}

/// Technique: fault-injection. Oracle: specification.
///
/// A lane that panicked is a panic of the round's, as when the round asked on one thread.
///
/// The cases: one lane of two panics.
///
/// Decided by: the panic comes back with its payload; lanes that end put each answer at its
/// claim's index.
#[test]
fn a_lane_that_panics_is_a_panic_of_the_round_with_what_it_said() {
    let asked = |index: usize| {
        Some((
            Answer::Failed(format!("asked {index}")),
            std::time::Duration::ZERO,
        ))
    };
    let mut answers = vec![None, None, None];
    super::asked_in_lanes(&asked, &[vec![2, 0], vec![1]], &mut answers);
    assert_eq!(answers, [0, 1, 2].map(asked));
    let panicked = std::panic::catch_unwind(|| {
        let mut answers = vec![None, None];
        super::asked_in_lanes(
            &|index| {
                assert!(index == 0, "the lane of claim {index} broke");
                None
            },
            &[vec![0], vec![1]],
            &mut answers,
        );
    })
    .expect_err("the round panics");
    assert_eq!(
        panicked.downcast_ref::<String>().map(String::as_str),
        Some("the lane of claim 1 broke")
    );
}

/// Technique: partition. Oracle: specification.
///
/// What a disturbance did is said on the line (docs/boot/testd.md, "Asked on its line").
///
/// The cases: none served, some, a refusal.
///
/// Decided by: the document's words.
#[test]
fn a_disturbance_s_servers_are_said_gone_or_back_or_why_not() {
    use crate::asked::Service;
    assert_eq!(
        super::said_served("gone", Service::Dhcp, Ok(0)),
        "TESTD probed gone dhcp\tthe prober serves none"
    );
    assert_eq!(
        super::said_served("back", Service::Dns, Ok(2)),
        "TESTD probed back dns"
    );
    assert_eq!(
        super::said_served("back", Service::Dhcp, Err("refused".to_owned())),
        "TESTD probed back dhcp\trefused"
    );
}

/// What a prober is handed with `networks`, `wires` and `world` and
/// nothing else -- no claims and no secrets -- all of it written.
fn handed(networks: &str, wires: &str, world: &str) -> super::Handed {
    super::Handed {
        claims: String::new(),
        networks: networks.to_owned(),
        world: world.to_owned(),
        wires: wires.to_owned(),
        clock: String::new(),
        authority: String::new(),
        devices: String::new(),
        provider: String::new(),
        logins: String::new(),
        left_out: String::new(),
        provided: String::new(),
        unasked: false,
        written: Ok(()),
    }
}

/// Technique: partition. Oracle: relation.
///
/// A prober that cannot stand on its wires says why and asks nothing (docs/boot/testd.md).
///
/// The cases: each part of what was handed unread in turn, and all of it read.
///
/// Decided by: the plan of the networks' own reader.
#[test]
fn what_was_handed_lays_out_the_sides_or_says_the_first_thing_unread() {
    let wire = "private\t52:54:00:00:00:01\tuntagged\n";
    let (sides, beyond, devices) =
        super::laid_out(&handed(ROUTER, wire, "clock\t10.0.0.123\n")).expect("laid out");
    assert_eq!(
        sides,
        plan(
            &networks(ROUTER).expect("read"),
            &[Wire {
                network: "private".to_owned(),
                mac: "52:54:00:00:00:01".to_owned(),
                tagged: false,
            }],
            &[]
        )
        .expect("planned")
    );
    assert_eq!(beyond.clocks, ["10.0.0.123"]);
    assert_eq!(devices, Vec::new(), "no device handed");
    let mut unwritten = handed(ROUTER, wire, "");
    unwritten.written = Err("the scripts were not written".to_owned());
    assert_eq!(
        super::laid_out(&unwritten).map(drop),
        Err("the scripts were not written".to_owned())
    );
    for (networks, wires, world, why) in [
        (
            "uplink\tconsumer\n",
            wire,
            "",
            "networks, line 1: 2 field(s), and a network is ten".to_owned(),
        ),
        (
            ROUTER,
            "private\t52:54:00:00:00:01\n",
            "",
            "wires, line 1: 2 field(s), and a wire is a network, a hardware address and \
                 whether it is tagged"
                .to_owned(),
        ),
        (
            ROUTER,
            wire,
            "time\t10.0.0.1\n",
            format!(
                "world, line 1: \"time\" is no kind of line -- a line is {}, and its fields",
                atomos_test_world::Kind::listed()
            ),
        ),
    ] {
        assert_eq!(
            super::laid_out(&handed(networks, wires, world)).map(drop),
            Err(why),
            "{networks:?} {wires:?} {world:?}"
        );
    }
}

/// Technique: partition. Oracle: specification.
///
/// The prober asked on its line asks a round, moves the machine, takes a disturbance's
/// servers away and back, and asks one claim again, afresh or beyond its certificate's
/// horizon, each said on the line (docs/boot/testd.md, "Asked on its line").
///
/// The cases: one command of each kind, a claim that is not the prober's, and one that is
/// the daemon's own.
///
/// Decided by: the document's words, and the line format of docs/boot/testd.md, read back
/// with how long asking took left out.
#[test]
fn what_the_prober_hears_on_its_line_is_done_and_said_as_the_document_has_it() {
    use crate::asked::{Command, Service};

    let mut prober = standing_nowhere();
    let claims = [claimed(
        "tests:a-day",
        "tls",
        &["lan", "lan", "x.example.org", "443", "86400"],
    )];
    let clock = Moved::new();
    let mut rounds = 1;
    let mut heard = |command| super::heard(&mut prober, (&claims, &mut rounds), command, &clock);
    assert_eq!(heard(Command::Round), None);
    assert_eq!(
        heard(Command::At("isp".to_owned(), Ipv4Addr::new(203, 0, 113, 3))),
        Some("TESTD probed at isp 203.0.113.3\tthe prober stands on no network isp".to_owned())
    );
    assert_eq!(
        heard(Command::Gone(Service::Dns)),
        Some("TESTD probed gone dns\tthe prober serves none".to_owned())
    );
    assert_eq!(
        heard(Command::Back(Service::Dhcp)),
        Some("TESTD probed back dhcp\tthe prober serves none".to_owned())
    );
    let untimed = |said: Option<String>| {
        let mut answer =
            atomos_test_world::answer::Answer::read(&said.expect("said")).expect("an answer");
        answer.took = None;
        answer.written()
    };
    for asked in [
        Command::Ask("tests:a-day".to_owned()),
        Command::Beyond("tests:a-day".to_owned()),
    ] {
        assert_eq!(
            untimed(heard(asked)),
            "TESTD probed failed tests:a-day [tests:1]\tnot asked: no wire is on lan"
        );
    }
    assert_eq!(
        heard(Command::Ask("system:hostname".to_owned())),
        Some(
            "TESTD probed failed system:hostname [-]\tnot asked: no claim of the prober's"
                .to_owned()
        )
    );
    assert_eq!(heard(Command::Full), None);
    assert_eq!(rounds, 2, "the round was counted");
}

/// Technique: state-transition. Oracle: specification.
///
/// A session dialled again is said on the line at its new address (docs/boot/testd.md).
///
/// The cases: a provider's network the prober stands beyond.
///
/// Decided by: the document's words.
#[test]
fn a_moved_machine_is_said_at_its_new_address_on_the_line() {
    let beyond = super::Stand::Beyond {
        own: Ipv4Addr::new(203, 0, 113, 254),
        target: Ipv4Addr::new(203, 0, 113, 2),
    };
    let mut prober = standing(vec![side(
        "isp",
        beyond,
        super::Address::Pppoe,
        Internet::None,
    )]);
    let mut rounds = 1;
    assert_eq!(
        super::heard(
            &mut prober,
            (&[], &mut rounds),
            crate::asked::Command::At("isp".to_owned(), Ipv4Addr::new(203, 0, 113, 3)),
            &Moved::new(),
        ),
        Some("TESTD probed at isp 203.0.113.3".to_owned())
    );
}
