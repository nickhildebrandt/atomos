// SPDX-License-Identifier: Apache-2.0

//! The reflector's cases (roadmap M5.68), which its tests and its golden
//! copies share: a router whose route between two networks it provides
//! makes a pair, and one whose network's clients are kept apart beside a
//! server of the project's.

/// A project of a router's: `lan`, its clients' network, `printers`, and
/// the uplink the internet reaches into.
pub(crate) const ROUTED_PROJECT: &str = "\
domain: office.example.com
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
  - name: printers
    range: 192.168.20.0/24
    vlan: 20
  - name: uplink
    internet: exposed
";

/// The router of [`ROUTED_PROJECT`]: `lan` reaches the printers on what
/// printing carries alone -- IPP and `AppSocket` --, and the internet;
/// nothing reaches `lan`.
pub(crate) const ROUTER: &str = "\
networks:
  - network: lan
    role: provider
  - network: printers
    role: provider
  - network: uplink
    role: consumer
firewall:
  routes:
    - from: lan
      to: printers
      carries: [printing]
    - from: lan
      to: uplink
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// A project of a router and a file server, `files`, on the router's `lan`,
/// whose clients the router keeps apart (the default).
pub(crate) const ISOLATED_PROJECT: &str = "\
name: office
domain: office.example.com
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
machines:
  - name: gw
    instances: one
  - name: files
    instances: one
";

/// [`ISOLATED_PROJECT`]'s machines' files: the router, and `files` at an
/// address of its own, answering on `tcp/7000` from `lan`.
pub(crate) const ISOLATED_MACHINES: [&str; 2] = [
    "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
    "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\nservices:\n  - \
     name: echo\n    command: [/usr/bin/socat, \"TCP-LISTEN:7000,fork\", \"EXEC:/usr/bin/cat\"]\n    \
     speaks: [tcp/7000]\n    reachable_from: [lan]\n",
];

/// [`ISOLATED_PROJECT`]'s router, assembled with `files`.
pub(crate) fn isolated_router() -> atomos_config::schema::Config {
    super::projects::every(ISOLATED_PROJECT, &ISOLATED_MACHINES)
        .expect("assembled")
        .swap_remove(0)
}
