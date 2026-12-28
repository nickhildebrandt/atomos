// SPDX-License-Identifier: Apache-2.0

//! What a router builds of each service it serves on a network, and of each
//! one the project leaves out (roadmap M3.172): the resolver's file of the
//! network, Kea's options and what names the leases follow the one service
//! set, `Network::served`; and the resolver's front of DNS over TLS, under
//! its own profile, enforced, where the DNS is served.

use atomos_modulekit::rootfs::Rootfs;

use crate::common::files::text;
use crate::common::sandboxes::Nothing;
use crate::common::units::values_of;
use crate::{GATEWAY, POOL, PROJECT, SERVED};

/// The gateway of [`PROJECT`], its network `private` saying `without`.
fn without_on_private(without: &str) -> Rootfs {
    let mut project = PROJECT.replace(
        "    subdomain: lan\n",
        if without.contains("dns") {
            ""
        } else {
            "    subdomain: lan\n"
        },
    );
    // A router that serves no time keeps no vault for the clock's
    // certificate (NTS, Q-263); one that serves names over TLS serves the
    // clock on a network, whose intermediate its front's certificate is
    // issued from (decision 0392 point 2, as amended 2027-01-01) -- here
    // `voice`, every service served on it.
    let gateway = if without.contains("dns") {
        GATEWAY.replace("vault:\n  unlock: passphrase\n", "")
    } else if without.contains("ntp") {
        project.push_str("  - name: voice\n    range: 10.20.0.0/24\n    vlan: 20\n");
        GATEWAY.replace(
            "  - network: external\n",
            "  - network: voice\n    role: provider\n  - network: external\n",
        )
    } else {
        GATEWAY.to_owned()
    };
    crate::gateway(
        &project.replace(
            "    dhcp: 192.168.10.100-192.168.10.200\n",
            &format!("    dhcp: 192.168.10.100-192.168.10.200\n{without}"),
        ),
        &gateway,
    )
}

/// One of Kea's options, as its file writes it.
fn option(name: &str, data: &str) -> String {
    format!("{{ \"name\": \"{name}\", \"data\": \"{data}\" }}")
}

/// Verifies: REQ-RESOURCE-67. Technique: combinatorial -- the pooled
/// network with every `without` the rules admit (none, `[ntp]`, `[dns,
/// ntp]`). Oracle: specification (R18-15: lease names (0076) leave with
/// Unbound; a client is told of what is served, never of what is left out;
/// RFC 2132's options 3, 6, 15 and 42) -- the router is always told; the
/// resolver, the domain and the lease names exactly where the DNS is
/// served; the clock exactly where the time is.
#[test]
fn a_client_is_told_of_what_its_network_serves_and_nothing_left_out() {
    for (without, dns, ntp) in [
        ("", true, true),
        ("    without: [ntp]\n", true, false),
        ("    without: [dns, ntp]\n", false, false),
    ] {
        let image = without_on_private(without);
        let pooled = text(&image, POOL);
        assert!(
            pooled.contains(&option("routers", "192.168.10.1")),
            "{without}{pooled}"
        );
        assert_eq!(
            pooled.contains(&option("domain-name-servers", "192.168.10.1")),
            dns,
            "{without}{pooled}"
        );
        assert_eq!(
            pooled.contains(&option("ntp-servers", "192.168.10.1")),
            ntp,
            "{without}{pooled}"
        );
        assert_eq!(
            pooled.contains("domain-name\"") && pooled.contains("ddns-qualifying-suffix"),
            dns,
            "{without}{pooled}"
        );
        for path in [
            SERVED,
            atomos_config::expectations::lease_names_file("private").as_str(),
            "/etc/systemd/system/atomos-lease-names.service",
        ] {
            assert_eq!(image.exists(path), dns, "{without}{path}");
        }
        // Kea serves, whatever else is left out.
        assert!(
            image.exists("/etc/systemd/system/atomos-kea@private.service"),
            "{without}"
        );
    }
}

/// The project of a router, `gw`, that provides `lan` without its DNS and
/// time, and a file server on it whose own service speaks `spoken` there;
/// the router with `own`, services of its own.
fn left_to_the_project(spoken: &str, own: &str) -> Rootfs {
    let project = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                   timezone: Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: \
                   exposed\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
                   192.168.10.100-192.168.10.200\n    without: [dns, ntp]\nmachines:\n  - name: \
                   gw\n    instances: one\n  - name: files\n    instances: one\n";
    let gw = GATEWAY
        .replace("private", "lan")
        .replace("external", "uplink")
        .replace("vault:\n  unlock: passphrase\n", "")
        + own;
    let files = format!(
        "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\nservices:\n  \
         - name: own\n    command: [/usr/sbin/own]\n    speaks: [{spoken}]\n    reachable_from: \
         [lan]\n"
    );
    let machines = atomos_config::recommended::by_name(project, &[("gw", &gw), ("files", &files)])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let gw = machines
        .iter()
        .find(|config| config.name.value == "gw")
        .expect("the router");
    crate::common::build_config(gw, &Nothing)
}

/// Verifies: REQ-RESOURCE-67. Technique: partition -- a machine of the
/// project on the network whose service speaks DNS there, and one whose
/// service speaks another protocol. Oracle: specification (R18-15: DHCP
/// without atomos's DNS hands out the resolver the project declares) --
/// the first's address is told as the resolver, and where there is none,
/// none is told.
#[test]
fn without_atomos_s_resolver_a_client_is_told_the_project_s_own() {
    for (spoken, told) in [("dns", true), ("smb", false)] {
        let pooled = text(
            &left_to_the_project(spoken, ""),
            "/etc/kea/subnets/lan.json",
        );
        assert_eq!(
            pooled.contains(&option("domain-name-servers", "192.168.10.5")),
            told,
            "{spoken}: {pooled}"
        );
        assert_eq!(
            pooled.contains("domain-name-servers"),
            told,
            "{spoken}: {pooled}"
        );
    }
}

/// Verifies: REQ-RESOURCE-67. Technique: scenario -- the router's own
/// service speaks DNS on the network whose DNS atomos leaves out, beside the
/// file server's. Oracle: specification (R18-15: the resolver the project
/// declares; a part left out is the person's own business) -- the router's
/// own address is told first, then the file server's.
#[test]
fn a_router_s_own_resolver_is_told_before_its_neighbours() {
    let own = "services:\n  - name: names\n    command: [/usr/sbin/names]\n    speaks: [dns]\n    \
               reachable_from: [lan]\n";
    let pooled = text(
        &left_to_the_project("dns", own),
        "/etc/kea/subnets/lan.json",
    );
    assert!(
        pooled.contains(&option("domain-name-servers", "192.168.10.1, 192.168.10.5")),
        "{pooled}"
    );
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9, Q-634. Technique: partition --
/// the gateway, which serves its network's DNS over TLS, and a router whose
/// network leaves its DNS out, each built. Oracle: the enforced unit's form
/// (docs/modules/hardening.md, "Enforced profiles"; D-20270101-0213: a
/// profile built before 2027-01-01 stays), and what the front reads: the account
/// database it finds Unbound's uid in
/// (`atomos_resolver_tls::serve::owned_by`) and OpenSSL's configuration,
/// which Debian's libssl reads.
///
/// The resolver's front of DNS over TLS runs under its own profile,
/// enforced: compiled from its manifest -- its program, its credentials,
/// the two files it reads, its sockets and netlink -- with no capability
/// and nothing written beyond the pseudo devices and its own temporary
/// file systems; its unit attached to it without `-`, wanting and ordered
/// after the one loader, which loads it. A router that serves no DNS lays
/// neither the front nor its profile, and loads none of it.
#[test]
fn the_resolver_s_front_runs_under_its_own_profile_enforced_where_it_is_served() {
    use atomos_modules::unbound::FRONT_UNIT;
    let name = FRONT_UNIT.trim_end_matches(".service");
    let laid = format!("/etc/apparmor.d/{name}");
    let loader_unit = atomos_config::expectations::profiles_loader_unit();
    let loader = format!("/etc/systemd/system/{loader_unit}");
    let image = crate::gateway(PROJECT, GATEWAY);
    let profile = text(&image, &laid);
    for rule in [
        format!("profile \"{name}\" {{"),
        format!("  {} mr,", atomos_programs::RESOLVER_TLS.path),
        format!("  /run/credentials/{FRONT_UNIT}/* r,"),
        "  /etc/passwd r,".to_owned(),
        "  /etc/ssl/openssl.cnf r,".to_owned(),
        "  network inet stream,".to_owned(),
        "  network netlink raw,".to_owned(),
    ] {
        assert!(
            profile.lines().any(|line| line == rule),
            "{rule} in:\n{profile}"
        );
    }
    assert!(
        !profile
            .lines()
            .any(|line| line.trim_start().starts_with("capability")),
        "{profile}"
    );
    let written: Vec<&str> = profile
        .lines()
        .filter(|line| {
            let rule = line.trim_start().trim_start_matches("owner ");
            rule.starts_with('/')
                && rule
                    .rsplit_once(' ')
                    .is_some_and(|(_, access)| access.contains('w'))
        })
        .collect();
    assert_eq!(
        written,
        [
            "  /dev/null rw,",
            "  /dev/full rw,",
            // Its word to systemd that it is ready and alive (sd_notify).
            "  /run/systemd/notify w,",
            "  owner /tmp/** rwkl,",
            "  owner /var/tmp/** rwkl,",
            "  owner /dev/shm/** rwkl,",
        ],
        "{profile}"
    );
    let unit = text(&image, &format!("/etc/systemd/system/{FRONT_UNIT}"));
    assert_eq!(values_of(&unit, "AppArmorProfile"), [name], "{unit}");
    let loading = text(&image, &loader);
    for directive in ["Wants", "After"] {
        assert!(
            values_of(&unit, directive)
                .iter()
                .any(|units| units.split_whitespace().any(|named| named == loader_unit)),
            "{directive}={loader_unit} in:\n{unit}"
        );
    }
    assert!(
        values_of(&loading, "ExecStart")
            .iter()
            .any(|command| command.split_whitespace().any(|word| word == laid)),
        "{loading}"
    );
    // A router whose network leaves its DNS out serves none over TLS.
    let unserved = left_to_the_project("smb", "");
    assert!(!unserved.exists(&format!("/etc/systemd/system/{FRONT_UNIT}")));
    assert!(!unserved.exists(&laid));
    assert!(
        !unserved.exists(&loader) || !text(&unserved, &loader).contains(laid.as_str()),
        "the front's profile loaded where it is not served"
    );
}
