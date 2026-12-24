// SPDX-License-Identifier: Apache-2.0

//! Properties, as opposed to examples.
//!
//! The tests beside this one are cases somebody thought of. These are the
//! statements that have to hold for inputs nobody thought of — which is the
//! only kind the configuration file actually gets, since it is written by
//! hand and is the one surface that takes input from outside.
//!
//! §7 pairs this with the fuzz targets under `fuzz/`: the same surface,
//! reached two ways. Proptest shrinks a counterexample to something readable
//! and runs in the ordinary test suite; AFL goes deeper and runs on the merge
//! tier. Neither replaces the other.

mod common;

use std::fmt::Write as _;

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::{Config, parse_mode};
use proptest::prelude::*;

use common::projects::{alone, machine, on};

// --- modes -------------------------------------------------------------

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Every set of bits a file can carry survives being written octally.
    #[test]
    fn octal_notation_round_trips(bits in 0u32..=0o7777) {
        prop_assert_eq!(parse_mode(&format!("{bits:04o}")), Some(bits));
    }

    /// The way `ls` prints a mode is not read: one spelling, octal.
    #[test]
    fn symbolic_notation_is_never_read(text in "[-rwxsStT]{9}") {
        prop_assert_eq!(parse_mode(&text), None);
    }

    /// Anything the parser accepts is a mode a file can actually have. A
    /// parser that returned bits above 0o7777 would hand them to chmod.
    #[test]
    fn nothing_parses_to_bits_a_file_cannot_hold(text in ".{0,12}") {
        if let Some(bits) = parse_mode(&text) {
            prop_assert!(bits <= 0o7777, "{text:?} parsed to {bits:o}");
        }
    }
}

// --- the files as a whole -----------------------------------------------

/// Up to three networks, and which of them the internet reaches into.
fn networks() -> impl Strategy<Value = (Vec<(String, &'static str, Address, u16)>, usize)> {
    proptest::collection::vec(
        (
            "[a-z]([a-z0-9-]{0,7}[a-z0-9])?",
            prop_oneof![Just("provider"), Just("consumer")],
            prop_oneof![
                Just(None),
                // Every prefix length the format allows, the edges included:
                // a /0 once panicked the coherence checks.
                (1u8..=250, 0u8..=32).prop_map(Some),
            ],
            // A provider needs one, and one without it stops at level one:
            // the coherence checks would never see a generated provider.
            2u16..=4094,
        ),
        0..3,
    )
    // At most one network is one the internet reaches into, and a network
    // we provide is never it. Both are coherence rules; generating files that break them
    // only exercises the rejection path, which the example tests already own.
    .prop_flat_map(|networks| {
        let len = networks.len();
        (Just(networks), 0..=len)
    })
}

/// A machine's address on a network: by DHCP, or fixed, `192.168.<o>.1`,
/// in a range of prefix length `p`.
type Address = Option<(u8, u8)>;

/// The project's file and its machine's: what a person writes, and the
/// machine's name, its one entry.
#[derive(Debug, Clone)]
struct Sources {
    /// The machine's name.
    name: String,
    /// `atomos.project.yaml`.
    project: String,
    /// The machine's file.
    machine: String,
}

impl Sources {
    /// The machine, assembled as `atomos validate` assembles it.
    fn read_whole(&self) -> Result<Config, Error> {
        machine(&self.project, &self.name, &self.machine)
    }
}

/// A fixed address's range, `192.168.<o>.1` in it, and whether the address
/// is the range's first host.
fn range_of((octet, prefix): (u8, u8)) -> (String, bool) {
    let own = u32::from(std::net::Ipv4Addr::new(192, 168, octet, 1));
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    let network = own & mask;
    (
        format!("{}/{prefix}", std::net::Ipv4Addr::from(network)),
        network.wrapping_add(1) == own,
    )
}

/// The networks generated, written: each the project's, the internet
/// exposed on `public_one` where the machine is a consumer there, and the
/// machine's attachment to it.
fn write_networks(
    project: &mut String,
    machine: &mut String,
    (networks, public_one): (Vec<(String, &'static str, Address, u16)>, usize),
) {
    if networks.is_empty() {
        return;
    }
    project.push_str("networks:\n");
    machine.push_str("networks:\n");
    for (index, (network, role, address, vlan)) in networks.into_iter().enumerate() {
        let public = index == public_one && role == "consumer";
        let _ = write!(
            project,
            "  - name: {network}\n    internet: {}\n",
            if public { "exposed" } else { "none" }
        );
        let _ = writeln!(machine, "  - network: {network}\n    role: {role}");
        if role == "provider" {
            let _ = writeln!(project, "    vlan: {vlan}");
        }
        let Some(fixed) = address else {
            machine.push_str("    address: dhcp\n");
            continue;
        };
        let (range, first) = range_of(fixed);
        let _ = writeln!(project, "    range: {range}");
        if role != "provider" || !first {
            let _ = writeln!(machine, "    address: 192.168.{}.1", fixed.0);
        }
        // A fixed address on the exposed network names its router (Q-275):
        // one beside it, in its network.
        if let Some(gateway) = public.then(|| router_beside(fixed)).flatten() {
            let _ = writeln!(machine, "    gateway: {gateway}");
        }
    }
}

/// Projects of one machine that are *nearly always* valid: a well-formed
/// skeleton of each file with optional blocks, each at most once and in
/// order, and messy values inside them.
///
/// The shape is fixed deliberately. A generator that shuffles lines produces
/// files that fail at the first key, and then every property below it is
/// vacuously true — which is worse than no property, because it reads like
/// coverage. What is generated here reaches the derivation.
fn plausible_sources() -> impl Strategy<Value = Sources> {
    let system = proptest::option::of((
        proptest::option::of(prop_oneof![
            Just("Europe/Berlin"),
            Just("UTC"),
            Just("America/New_York")
        ]),
        proptest::option::of(prop_oneof![Just("de_DE.UTF-8"), Just("C.UTF-8")]),
    ));

    let networks = networks();

    let users = proptest::collection::vec(
        (
            "[a-z]([a-z0-9-]{0,11}[a-z0-9])?",
            any::<bool>(),
            proptest::option::of("[a-z/]{0,12}"),
        ),
        0..3,
    );

    let files = proptest::collection::vec(
        (
            "[a-z][a-z0-9.]{0,10}",
            "[a-z][a-z0-9]{0,6}(/[a-z][a-z0-9]{0,6}){0,2}",
            proptest::option::of("[0-7]{3,4}"),
        ),
        0..3,
    );

    (
        // A name by the one grammar, which is a host name's too.
        "[a-z]([a-z0-9-]{0,11}[a-z0-9])?",
        proptest::option::of("[a-z][a-z0-9]{0,8}(\\.[a-z][a-z0-9]{0,8}){1,2}"),
        system,
        networks,
        users,
        files,
    )
        .prop_map(|(name, domain, system, networks, users, files)| {
            let mut project = String::from("name: office\n");
            let mut machine = String::new();
            // A machine that serves a network has the instance's domain
            // (Q-278), and the vault its CA's root is in: a generated
            // provider without them would only ever reach that refusal.
            let serves = networks.0.iter().any(|network| network.1 == "provider");
            if let Some(domain) = domain.or_else(|| serves.then(|| "home.arpa".to_owned())) {
                let _ = writeln!(project, "domain: {domain}");
            }
            if serves {
                machine.push_str("vault:\n  unlock: passphrase\n");
            }
            if let Some((timezone, locale)) = system {
                if let Some(timezone) = timezone {
                    let _ = write!(
                        project,
                        "sites:\n  - name: here\n    timezone: {timezone}\n"
                    );
                }
                if let Some(locale) = locale {
                    let _ = writeln!(machine, "locale: {locale}");
                }
            }
            write_networks(&mut project, &mut machine, networks);
            if !users.is_empty() {
                machine.push_str("users:\n");
                for (user, service, shell) in users {
                    let _ = writeln!(machine, "  - name: {user}\n    service: {service}");
                    // A program's account logs nobody in: a shell is a
                    // person's.
                    if let Some(shell) = shell.filter(|_| !service) {
                        let _ = writeln!(machine, "    shell: /bin/{shell}");
                    }
                }
            }
            if !files.is_empty() {
                machine.push_str("files:\n");
                for (from, to, mode) in files {
                    let _ = writeln!(machine, "  - from: {from}\n    to: /{to}");
                    if let Some(mode) = mode {
                        let _ = writeln!(machine, "    mode: \"{mode}\"");
                    }
                }
            }
            let _ = write!(project, "machines:\n  - name: {name}\n    instances: one\n");
            Sources {
                name,
                project,
                machine,
            }
        })
}

proptest! {
    // More than the tier's count: the files are the one surface that takes
    // input from outside the project, and a case is read in memory.
    #![proptest_config(atomos_testkit::properties::with_cases(512))]

    /// The files are the only surface that takes input from outside the
    /// project, and a panic there is a stack trace where an error message
    /// belongs.
    #[test]
    fn no_input_makes_the_reader_panic(sources in plausible_sources()) {
        let _ = sources.read_whole();
    }

    /// Nor does arbitrary text, which is what a truncated or pasted file is:
    /// as a machine's file, or as the project's.
    #[test]
    fn no_text_at_all_makes_the_reader_panic(source in ".{0,300}") {
        let _ = alone(&source);
        let _ = project::read(project::FILE, &source);
    }

    /// §13 as a property rather than as one example: reading is a function.
    /// The same bytes give the same answer, success or failure, including the
    /// message — a hash order or an address leaking into a report would show
    /// up here and nowhere else.
    #[test]
    fn reading_the_same_bytes_twice_gives_the_same_answer(sources in plausible_sources()) {
        let first = sources.read_whole();
        let second = sources.read_whole();
        match (first, second) {
            (Ok(a), Ok(b)) => {
                let (a, b) = (atomos_config::expectations::derive(&a),
                              atomos_config::expectations::derive(&b));
                prop_assert_eq!(format!("{a:?}"), format!("{b:?}"));
            }
            (Err(a), Err(b)) => prop_assert_eq!(a.to_string(), b.to_string()),
            (a, b) => prop_assert!(false, "one read succeeded and the other did not: {a:?} / {b:?}"),
        }
    }

    /// Every claim must be nameable, whatever the files say. Two claims under
    /// one identifier means one of them cannot be reported or skipped.
    #[test]
    fn claims_are_uniquely_identified_whatever_the_file_says(sources in plausible_sources()) {
        let Ok(config) = sources.read_whole() else { return Ok(()); };
        let expectations = atomos_config::expectations::derive(&config);
        let mut ids: Vec<&str> = expectations.iter().map(|expectation| expectation.id.as_str()).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        prop_assert_eq!(before, ids.len(), "duplicate claim identifier");
    }
}

/// The generator above is worth exactly as much as the fraction of its output
/// that gets past the reader, and that fraction is invisible: every property
/// below a generator that always fails passes, reads like coverage, and proves
/// nothing. The first version of this file scored zero.
///
/// So the floor is asserted. A schema change that starts rejecting everything
/// fails here, where it says what happened, rather than silently emptying five
/// properties.
#[test]
fn the_generator_actually_reaches_the_derivation() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::TestRunner;

    let strategy = plausible_sources();
    // A fixed seed: with a fresh seed each run a floor near the generator's
    // rate fails a few times in a hundred for nothing but the dice -- a test
    // that fails sometimes is worse than none (§7). What it guards is the
    // generator, and the generator is deterministic.
    let mut runner = TestRunner::deterministic();
    let mut accepted = 0;
    let rounds = 400;
    for _ in 0..rounds {
        let sources = strategy
            .new_tree(&mut runner)
            .expect("the strategy must produce a value")
            .current();
        if sources.read_whole().is_ok() {
            accepted += 1;
        }
    }
    assert!(
        accepted * 2 > rounds,
        "only {accepted} of {rounds} generated projects assemble; the properties below are \
         mostly running on rejected input"
    );
}

/// A router for a fixed address, `192.168.<o>.1` in a range of prefix length
/// `p`: the network's first host, or its second where the first is the
/// address itself. None for a network with no room for a second host.
fn router_beside((octet, prefix): (u8, u8)) -> Option<String> {
    let own = u32::from(std::net::Ipv4Addr::new(192, 168, octet, 1));
    let prefix = u32::from(prefix);
    if prefix == 0 || prefix > 30 {
        return None;
    }
    let first = (own & (u32::MAX << (32 - prefix))) + 1;
    let router = if first == own { first + 1 } else { first };
    Some(std::net::Ipv4Addr::from(router).to_string())
}

// --- a network's subdomain ----------------------------------------------

/// A project whose router, `gw`, goes out by `uplink` and hands addresses
/// out on a network named `network` under `office.example.com`.
fn office_under(network: &str) -> String {
    format!(
        "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n  - \
         name: {network}\n    range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
         192.168.10.100-192.168.10.200\n"
    )
}

/// The router `gw` of [`office_under`], with one test of its own asked from
/// `network`.
fn router_testing(network: &str, test: &str) -> Result<Config, Error> {
    on(
        &office_under(network),
        &format!(
            "networks:\n  - network: uplink\n  - network: {network}\n    role: provider\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\ntests:\n  - \
             name: named\n    {test}\n    from: {network}\n"
        ),
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Decision 0076: a name the router reaches is refused exactly where it
    /// is the network's own subdomain -- one below it is a client's lease --
    /// and a name it serves below it is refused unless it is its own there.
    #[test]
    fn a_subdomain_hides_exactly_the_names_at_it_and_those_served_below_it(
        network in "[a-z][a-z0-9]{0,5}",
        label in "[a-z][a-z0-9]{0,5}",
    ) {
        prop_assume!(network != "uplink" && network != "gw" && label != "gw");
        let asked = router_testing(&network, &format!("resolves: {label}.office.example.com"));
        prop_assert_eq!(asked.is_err(), label == network, "{:?}", asked.err());
        let below = format!("resolves: {label}.{network}.office.example.com");
        prop_assert!(router_testing(&network, &below).is_ok());
        let served = format!("tls: {label}.{network}.office.example.com");
        prop_assert!(router_testing(&network, &served).is_err());
        let own = format!("tls: gw.{network}.office.example.com");
        prop_assert!(router_testing(&network, &own).is_ok());
    }
}
