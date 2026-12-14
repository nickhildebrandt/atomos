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

use std::fmt::Write as _;

use atomos_config::read;
use atomos_config::schema::parse_mode;
use proptest::prelude::*;

// --- modes -------------------------------------------------------------

/// Render permission bits the way `ls` does. An independent implementation on
/// purpose: a round-trip against the parser's own inverse would prove only
/// that a function agrees with itself.
fn render_symbolic(bits: u32) -> String {
    let mut out = String::with_capacity(9);
    for (index, shift) in [6, 3, 0].into_iter().enumerate() {
        let triple = (bits >> shift) & 0o7;
        out.push(if triple & 0o4 != 0 { 'r' } else { '-' });
        out.push(if triple & 0o2 != 0 { 'w' } else { '-' });

        let special = match index {
            0 => 0o4000,
            1 => 0o2000,
            _ => 0o1000,
        };
        let (set, set_no_exec) = if index == 2 { ('t', 'T') } else { ('s', 'S') };
        out.push(match (bits & special != 0, triple & 0o1 != 0) {
            (true, true) => set,
            (true, false) => set_no_exec,
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    out
}

proptest! {
    /// Every set of bits a file can carry survives being written octally.
    #[test]
    fn octal_notation_round_trips(bits in 0u32..=0o7777) {
        prop_assert_eq!(parse_mode(&format!("{bits:04o}")), Some(bits));
    }

    /// And so does every set written the way `ls` prints it, including the
    /// three special bits and their uppercase forms.
    #[test]
    fn symbolic_notation_round_trips(bits in 0u32..=0o7777) {
        let rendered = render_symbolic(bits);
        prop_assert_eq!(parse_mode(&rendered), Some(bits), "rendered as {}", rendered);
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

// --- the file as a whole -----------------------------------------------

/// Up to three networks, and which of them the internet reaches into.
fn networks() -> impl Strategy<Value = (Vec<(String, &'static str, String, u16)>, usize)> {
    proptest::collection::vec(
        (
            "[a-z]([a-z0-9-]{0,7}[a-z0-9])?",
            prop_oneof![Just("provider"), Just("consumer")],
            prop_oneof![
                Just("dhcp".to_owned()),
                // Every prefix length the format allows, the edges included:
                // a /0 once panicked the coherence checks.
                (1u8..=250, 0u8..=32).prop_map(|(o, p)| format!("192.168.{o}.1/{p}")),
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

/// Configurations that are *nearly always* valid: a well-formed skeleton with
/// optional blocks, each at most once and in order, and messy values inside
/// them.
///
/// The shape is fixed deliberately. A generator that shuffles lines produces
/// files that fail at the first key, and then every property below it is
/// vacuously true — which is worse than no property, because it reads like
/// coverage. What is generated here reaches the derivation.
fn plausible_source() -> impl Strategy<Value = String> {
    let system = proptest::option::of((
        proptest::option::of("[a-z][a-z0-9]{0,12}"),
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
            let mut out = format!("name: {name}\n");
            // A machine that serves a network has the instance's domain
            // (Q-278), and the vault its CA's root is in: a generated
            // provider without them would only ever reach that refusal.
            let serves = networks.0.iter().any(|network| network.1 == "provider");
            if let Some(domain) = domain.or_else(|| serves.then(|| "home.arpa".to_owned())) {
                let _ = writeln!(out, "domain: {domain}");
            }
            if serves {
                out.push_str("vault:\n  unlock: passphrase\n");
            }
            if let Some((hostname, timezone, locale)) = system {
                out.push_str("system:\n");
                for (key, value) in [
                    ("hostname", hostname.as_deref()),
                    ("timezone", timezone),
                    ("locale", locale),
                ] {
                    if let Some(value) = value {
                        let _ = writeln!(out, "  {key}: {value}");
                    }
                }
                // An empty map is not what `system:` with nothing under it
                // means to YAML, so give it something when all three are gone.
                if hostname.is_none() && timezone.is_none() && locale.is_none() {
                    out.push_str("  keyboard: us\n");
                }
            }
            let (networks, public_one) = networks;
            if !networks.is_empty() {
                out.push_str("networks:\n");
                for (index, (name, role, address, vlan)) in networks.into_iter().enumerate() {
                    let public = index == public_one && role == "consumer";
                    let _ = write!(
                        out,
                        "  - name: {name}\n    role: {role}\n    address: {address}\n    \
                         internet: {}\n",
                        if public { "exposed" } else { "none" }
                    );
                    if role == "provider" {
                        let _ = writeln!(out, "    vlan: {vlan}");
                    }
                    // A fixed address on the exposed network names its
                    // router (Q-275): one beside it, in its network.
                    if let Some(gateway) = public.then(|| router_beside(&address)).flatten() {
                        let _ = writeln!(out, "    gateway: {gateway}");
                    }
                }
            }
            if !users.is_empty() {
                out.push_str("users:\n");
                for (name, shell) in users {
                    let _ = writeln!(out, "  - name: {name}");
                    if let Some(shell) = shell {
                        let _ = writeln!(out, "    shell: /bin/{shell}");
                    }
                }
            }
            if !files.is_empty() {
                out.push_str("files:\n");
                for (from, to, mode) in files {
                    let _ = writeln!(out, "  - from: {from}\n    to: /{to}");
                    if let Some(mode) = mode {
                        let _ = writeln!(out, "    mode: \"{mode}\"");
                    }
                }
            }
            out
        })
}

proptest! {
    // More than the tier's count: the configuration is the one surface that
    // takes input from outside the project, and a case is parsed in memory.
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// The configuration is the only surface that takes input from outside the
    /// project, and a panic there is a stack trace where an error message
    /// belongs.
    #[test]
    fn no_input_makes_the_parser_panic(source in plausible_source()) {
        let _ = read("fuzz.yaml", &source);
    }

    /// Nor does arbitrary text, which is what a truncated or pasted file is.
    #[test]
    fn no_text_at_all_makes_the_parser_panic(source in ".{0,300}") {
        let _ = read("fuzz.yaml", &source);
    }

    /// §13 as a property rather than as one example: parsing is a function.
    /// The same bytes give the same answer, success or failure, including the
    /// message — a hash order or an address leaking into a report would show
    /// up here and nowhere else.
    #[test]
    fn parsing_the_same_bytes_twice_gives_the_same_answer(source in plausible_source()) {
        let first = read("fuzz.yaml", &source);
        let second = read("fuzz.yaml", &source);
        match (first, second) {
            (Ok(a), Ok(b)) => {
                let (a, b) = (atomos_config::expectations::derive(&a),
                              atomos_config::expectations::derive(&b));
                prop_assert_eq!(format!("{a:?}"), format!("{b:?}"));
            }
            (Err(a), Err(b)) => prop_assert_eq!(a.to_string(), b.to_string()),
            (a, b) => prop_assert!(false, "one parse succeeded and the other did not: {a:?} / {b:?}"),
        }
    }

    /// Every claim must be nameable, whatever the file says. Two claims under
    /// one identifier means one of them cannot be reported or skipped.
    #[test]
    fn claims_are_uniquely_identified_whatever_the_file_says(source in plausible_source()) {
        let Ok(config) = read("fuzz.yaml", &source) else { return Ok(()); };
        let expectations = atomos_config::expectations::derive(&config);
        let mut ids: Vec<&str> = expectations.iter().map(|expectation| expectation.id.as_str()).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        prop_assert_eq!(before, ids.len(), "duplicate claim identifier");
    }
}

/// The generator above is worth exactly as much as the fraction of its output
/// that gets past the parser, and that fraction is invisible: every property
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

    let strategy = plausible_source();
    // A fixed seed. The generator lands between 50 and 61 per cent accepted, and
    // with a fresh seed each run this test failed a few times in a hundred for
    // nothing but the dice -- a test that fails sometimes is worse than none
    // (§7). What it guards is the generator, and the generator is deterministic.
    let mut runner = TestRunner::deterministic();
    let mut accepted = 0;
    let rounds = 400;
    for _ in 0..rounds {
        let source = strategy
            .new_tree(&mut runner)
            .expect("the strategy must produce a value")
            .current();
        if read("fuzz.yaml", &source).is_ok() {
            accepted += 1;
        }
    }
    assert!(
        accepted * 2 > rounds,
        "only {accepted} of {rounds} generated files parse; the properties below are \
         mostly running on rejected input"
    );
}

/// A router for a fixed `address` with its prefix: the network's first host,
/// or its second where the first is the address itself. None for no fixed
/// address, or a network with no room for a second host.
fn router_beside(address: &str) -> Option<String> {
    let (own, prefix) = address.split_once('/')?;
    let own = u32::from(own.parse::<std::net::Ipv4Addr>().ok()?);
    let prefix: u32 = prefix.parse().ok()?;
    if prefix == 0 || prefix > 30 {
        return None;
    }
    let first = (own & (u32::MAX << (32 - prefix))) + 1;
    let router = if first == own { first + 1 } else { first };
    Some(std::net::Ipv4Addr::from(router).to_string())
}

// --- a network's subdomain ----------------------------------------------

/// A router under `office.example.com` that hands addresses out on a network
/// named `network`, with one test of its own asked from it.
fn router_testing(network: &str, test: &str) -> String {
    format!(
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
         consumer\n    address: dhcp\n    internet: exposed\n  - name: {network}\n    role: \
         provider\n    vlan: 10\n    address: 192.168.10.1/24\n    dhcp:\n      range: \
         192.168.10.100-192.168.10.200\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
         unlock: passphrase\ntests:\n  - name: named\n    {test}\n    from: {network}\n"
    )
}

proptest! {
    /// Decision 0076: a name the router reaches is refused exactly where it
    /// is the network's own subdomain -- one below it is a client's lease --
    /// and a name it serves below it is refused unless it is its own there.
    #[test]
    fn a_subdomain_hides_exactly_the_names_at_it_and_those_served_below_it(
        network in "[a-z][a-z0-9]{0,5}",
        label in "[a-z][a-z0-9]{0,5}",
    ) {
        prop_assume!(network != "uplink" && network != "gw" && label != "gw");
        let asked = read(
            "gw.yaml",
            &router_testing(&network, &format!("resolves: {label}.office.example.com")),
        );
        prop_assert_eq!(asked.is_err(), label == network, "{:?}", asked.err());
        let below = format!("resolves: {label}.{network}.office.example.com");
        prop_assert!(read("gw.yaml", &router_testing(&network, &below)).is_ok());
        let served = format!("tls: {label}.{network}.office.example.com");
        prop_assert!(read("gw.yaml", &router_testing(&network, &served)).is_err());
        let own = format!("tls: gw.{network}.office.example.com");
        prop_assert!(read("gw.yaml", &router_testing(&network, &own)).is_ok());
    }
}
