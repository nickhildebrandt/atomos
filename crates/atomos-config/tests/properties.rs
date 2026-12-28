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
use std::ops::RangeInclusive;

use atomos_backup_moment::Moment;
use atomos_config::error::{Error, Invalid};
use atomos_config::project;
use atomos_config::schema::backup::{List, Listed, Mislisted, Order, Request, Scope, Sender};
use atomos_config::schema::registry::{File, Shape};
use atomos_config::schema::{Config, parse_mode};
use atomos_replication::generation;
use proptest::prelude::*;

use common::addresses::url_fields;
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

/// A static address's range, `192.168.<o>.1` in it, and whether the address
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
        // A static address on the exposed network names its router (Q-275):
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

/// A router for a static address, `192.168.<o>.1` in a range of prefix length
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
        // `all` is the name of every interface's settings, no network's.
        prop_assume!(network != "uplink" && network != "gw" && network != "all" && label != "gw");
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

// --- the backup's request and list --------------------------------------

/// A name by the one grammar, `longest` characters at most: a lowercase
/// letter, then lowercase letters, digits and hyphens, no hyphen last.
fn backup_name(longest: usize) -> impl Strategy<Value = String> {
    proptest::string::string_regex(&format!("[a-z]([a-z0-9-]{{0,{}}}[a-z0-9])?", longest - 2))
        .expect("a name's expression")
}

/// A dataset as the machine names it, `<pool>/<dataset>`, from the grammar
/// docs/modules/backup.md states: a pool's name of 32 characters at most and
/// a dataset's of 63.
fn backup_dataset() -> impl Strategy<Value = String> {
    (backup_name(32), backup_name(63)).prop_map(|(pool, name)| format!("{pool}/{name}"))
}

/// A moment, `YYYYMMDDTHHMMSSZ`, of a second every month has, from 1970:
/// the 1st to the 28th day, hours 00 to 23, minutes and seconds 00 to 59.
const BACKUP_MOMENT: &str = "(19[7-9][0-9]|[2-9][0-9]{3})(0[1-9]|1[0-2])(0[1-9]|1[0-9]|2[0-8])T([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]Z";

/// A signature as the snapshots' program joins it: base64 of some bytes.
fn backup_signature() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<u8>(), 1..=96)
        .prop_map(|bytes| atomos_cryptography::base64::encode(&bytes))
}

/// A deposit's line, from the grammar docs/modules/backup.md states:
/// `deposit`, a pool or `<pool>/<dataset>`, then the fingerprint
/// (`SHA256:` and its digest), the share and the key, each the one unpadded
/// base64 of its bytes, as its reader takes it -- of 32 bytes, 43 characters
/// whose last carries 4 bits and leaves its lowest two zero; of 48 bytes, 64
/// characters, the last any of the alphabet -- and the machine's signature,
/// never `-`. Drawn from the grammar, not wrapped: a key wrapped per case
/// would cost a key made and an X25519 agreement each.
fn backup_deposit() -> impl Strategy<Value = String> {
    const OF_32_BYTES: &str = "[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]";
    (
        prop_oneof![backup_name(32), backup_dataset()],
        OF_32_BYTES,
        OF_32_BYTES,
        "[A-Za-z0-9+/]{64}",
        backup_signature(),
    )
        .prop_map(|(opens, fingerprint, share, key, signature)| {
            format!("deposit {opens} SHA256:{fingerprint} {share} {key} {signature}")
        })
}

/// `lines` but for each deposit of a pool or dataset deposited on a line
/// before: a list holds one deposit of each.
fn one_deposit_each(lines: Vec<String>) -> Vec<String> {
    let mut deposited = Vec::new();
    lines
        .into_iter()
        .filter(|line| match line.split(' ').collect::<Vec<_>>()[..] {
            ["deposit", opens, ..] if deposited.contains(&opens.to_owned()) => false,
            ["deposit", opens, ..] => {
                deposited.push(opens.to_owned());
                true
            }
            _ => true,
        })
        .collect()
}

/// The lines of a list, from the grammar, as many as `lines` says: a
/// deposit of each pool and dataset at most, and bookmarks where `bookmarks`
/// says so ([`backup_listed`]).
fn backup_lines(
    bookmarks: bool,
    lines: std::ops::Range<usize>,
) -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec(backup_listed(bookmarks), lines).prop_map(one_deposit_each)
}

/// A line of a list, from the grammar: a snapshot signed or not, a deposit,
/// or -- from a machine alone -- a bookmark.
fn backup_listed(bookmarks: bool) -> BoxedStrategy<String> {
    let snapshot = (
        backup_dataset(),
        BACKUP_MOMENT,
        1..=u64::MAX,
        proptest::option::of(backup_signature()),
    )
        .prop_map(|(dataset, moment, guid, signature)| {
            format!(
                "{dataset}@atomos-{moment} {guid} {}",
                signature.as_deref().unwrap_or("-")
            )
        });
    let bookmark = (backup_dataset(), BACKUP_MOMENT, 1..=u64::MAX)
        .prop_map(|(dataset, moment, guid)| format!("{dataset}#atomos-{moment} {guid}"));
    if bookmarks {
        prop_oneof![snapshot, backup_deposit(), bookmark].boxed()
    } else {
        prop_oneof![snapshot, backup_deposit()].boxed()
    }
}

/// The in-site parts a generation is drawn from: every count of homes a
/// site holds, up to its most (decision 0127 rule 2, as amended
/// 2026-12-30: atomos's own bound, no longer Kubernetes' `int32`).
const IN_SITE: RangeInclusive<u32> = 0..=generation::MOST_IN_SITE;

/// A generation as decision 0127 rule 2 writes it: the site's token and the
/// one in the site, canonical decimal, the latter within [`IN_SITE`].
fn backup_generation() -> impl Strategy<Value = String> {
    (any::<u32>(), IN_SITE).prop_map(|(site, in_site)| format!("{site}.{in_site}"))
}

/// Verifies: REQ-REPLICATION-11, REQ-BACKUP-7. Technique: boundary.
/// Oracle: specification -- decision 0127 rule 2 as amended 2026-12-30:
/// the lists' generations are drawn over every in-site part a site counts,
/// from nought to its most, so that the half above Kubernetes' former
/// `int32` is read too.
#[test]
fn the_drawn_generations_reach_the_most_a_site_counts() {
    assert_eq!(
        (*IN_SITE.start(), *IN_SITE.end()),
        (0, generation::MOST_IN_SITE)
    );
}

/// A line of a home's list of `volume`, from the grammar: a snapshot with
/// its generation and signature, or a bookmark.
fn backup_volume_listed(volume: &str) -> BoxedStrategy<String> {
    let snapshot = (
        Just(volume.to_owned()),
        BACKUP_MOMENT,
        1..=u64::MAX,
        backup_generation(),
        backup_signature(),
    )
        .prop_map(|(volume, moment, guid, generation, signature)| {
            format!("{volume}@atomos-{moment} {guid} {generation} {signature}")
        });
    let bookmark = (Just(volume.to_owned()), BACKUP_MOMENT, 1..=u64::MAX)
        .prop_map(|(volume, moment, guid)| format!("{volume}#atomos-{moment} {guid}"));
    prop_oneof![snapshot, bookmark].boxed()
}

/// A request, from the grammar: `list`, `send` of a dataset's or a
/// volume's snapshot, whole or from a GUID, or `resume` of the remainder
/// of a send, whole or from a GUID.
fn backup_request() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("list".to_owned()),
        (
            prop_oneof![backup_dataset(), backup_name(63)],
            BACKUP_MOMENT,
            proptest::option::of(1..=u64::MAX)
        )
            .prop_map(|(named, moment, from)| match from {
                Some(from) => format!("send {named} atomos-{moment} {from}"),
                None => format!("send {named} atomos-{moment}"),
            }),
        (
            backup_dataset(),
            BACKUP_MOMENT,
            1..=u64::MAX,
            proptest::option::of(1..=u64::MAX),
            any::<u64>(),
            any::<u64>()
        )
            .prop_map(|(dataset, moment, to, from, object, offset)| {
                let from = from.map_or_else(|| "-".to_owned(), |from| from.to_string());
                format!("resume {dataset}@atomos-{moment} {to} {from} {object} {offset}")
            }),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BACKUP-1, REQ-BACKUP-7, REQ-BACKUP-184, REQ-BACKUP-188.
    /// Technique: property. Oracle: relation -- a request generated from the
    /// grammar docs/modules/backup.md states reads, and is written again as
    /// the very line.
    #[test]
    fn every_request_the_grammar_allows_reads_and_is_written_as_it_was(
        line in backup_request(),
    ) {
        let request = Request::read(&line);
        prop_assert!(request.is_ok(), "{line:?}: {request:?}");
        prop_assert_eq!(request.map(|request| request.line()), Ok(line));
    }

    /// Verifies: REQ-BACKUP-6, REQ-BACKUP-7. Technique: property. Oracle:
    /// relation -- a list of up to eight lines generated from the grammar,
    /// a bookmark in a machine's alone and a deposit of each pool and dataset
    /// at most in either, reads for its sender and is written again as the
    /// very text, each line as its own line.
    #[test]
    fn every_list_the_grammar_allows_reads_and_is_written_as_it_was(
        (sender, lines) in prop_oneof![
            backup_lines(true, 0..8).prop_map(|lines| (Sender::Machine, lines)),
            backup_lines(false, 0..8).prop_map(|lines| (Sender::Hub, lines)),
            proptest::collection::vec(backup_volume_listed("forgejo"), 0..8)
                .prop_map(|lines| (Sender::Home("forgejo".parse().expect("a volume")), lines)),
        ],
    ) {
        let text: String = lines.iter().flat_map(|line| [line.as_str(), "\n"]).collect();
        let list = List::read(&text, &sender);
        prop_assert!(list.is_ok(), "{text:?}: {list:?}");
        let list = list.map_err(|refusal| TestCaseError::fail(atomos_error::said(&refusal)))?;
        prop_assert_eq!(list.entries.len(), lines.len());
        for (listed, line) in list.entries.iter().zip(&lines) {
            prop_assert_eq!(&listed.line(), line);
            prop_assert_eq!(&Listed::read(line), &Ok(listed.clone()));
        }
        prop_assert_eq!(list.text(), text);
    }

    /// Verifies: REQ-BACKUP-182, REQ-BACKUP-7. Technique: property. Oracle:
    /// relation -- a scope generated from the grammar docs/modules/backup.md
    /// states (`own`, `returned <machine>`, `copy <volume> [other-site]`,
    /// `hub <volume>`) reads, and is written again as the very words.
    #[test]
    fn every_scope_the_grammar_allows_reads_and_is_written_as_it_was(
        line in prop_oneof![
            Just("own".to_owned()),
            backup_name(63).prop_map(|machine| format!("returned {machine}")),
            (backup_name(63), any::<bool>()).prop_map(|(volume, other)| {
                if other { format!("copy {volume} other-site") } else { format!("copy {volume}") }
            }),
            backup_name(63).prop_map(|volume| format!("hub {volume}")),
        ],
    ) {
        let scope = Scope::read(&line);
        prop_assert!(scope.is_ok(), "{line:?}: {scope:?}");
        prop_assert_eq!(scope.map(|scope| scope.line()), Ok(line));
    }

    /// Verifies: REQ-BACKUP-6. Technique: property. Oracle: invariant -- a
    /// prefix of a list generated from the grammar that ends between two
    /// lines is the list of the lines before it, and every other prefix is
    /// refused as unended.
    #[test]
    fn a_list_cut_short_is_refused_unless_it_ends_between_two_lines(
        lines in backup_lines(true, 1..4),
        cut in any::<prop::sample::Index>(),
    ) {
        let text: String = lines.iter().flat_map(|line| [line.as_str(), "\n"]).collect();
        let at = cut.index(text.len());
        let prefix = &text[..at];
        let read = List::read(prefix, &Sender::Machine);
        if prefix.is_empty() || prefix.ends_with('\n') {
            let whole = prefix.matches('\n').count();
            prop_assert_eq!(read.map(|list| list.entries.len()), Ok(whole));
        } else {
            prop_assert_eq!(read, Err(Mislisted::Unended));
        }
    }

    /// Verifies: REQ-BACKUP-1, REQ-BACKUP-6. Technique: property, syntax.
    /// Oracle: invariant -- a character of none of the grammar's alphabets
    /// (no `!`, quote, semicolon, dollar, control character or character past
    /// ASCII), put anywhere in a request or a list's line generated from the
    /// grammar, makes it refused.
    #[test]
    fn a_line_with_a_byte_of_no_field_s_alphabet_is_refused_wherever_it_stands(
        request in backup_request(),
        listed in prop_oneof![backup_listed(true), backup_volume_listed("forgejo")],
        foreign in prop::sample::select(vec!["!", "'", ";", "\t", "\0", "\u{e9}", "$"]),
        at in any::<prop::sample::Index>(),
    ) {
        let mut request = request;
        request.insert_str(at.index(request.len() + 1), foreign);
        prop_assert!(Request::read(&request).is_err(), "{request:?}");
        let mut listed = listed;
        listed.insert_str(at.index(listed.len() + 1), foreign);
        prop_assert!(Listed::read(&listed).is_err(), "{listed:?}");
    }

    /// Verifies: REQ-BACKUP-9. Technique: metamorphic. Oracle: relation --
    /// two moments compare as their year, month, day, hour, minute and second
    /// do, in that order, so that the newest is the greatest.
    #[test]
    fn a_moment_sorts_as_the_time_it_names(
        one in (1970u32..10_000, 1u32..13, 1u32..29, 0u32..24, 0u32..60, 0u32..60),
        other in (1970u32..10_000, 1u32..13, 1u32..29, 0u32..24, 0u32..60, 0u32..60),
    ) {
        let written = |(year, month, day, hour, minute, second): (u32, u32, u32, u32, u32, u32)| {
            format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
                .parse::<Moment>()
        };
        let (first, second) = (written(one).ok(), written(other).ok());
        prop_assert!(first.is_some() && second.is_some());
        prop_assert_eq!(first.cmp(&second), one.cmp(&other));
    }

    /// Verifies: REQ-BACKUP-8, REQ-BACKUP-7. Technique: property. Oracle:
    /// relation -- an order generated from the grammar `Order`'s
    /// documentation states, its pool and moments by the backup's rules,
    /// reads and is written again as the very line.
    #[test]
    fn every_restore_order_the_grammar_allows_reads_and_is_written_as_it_was(
        pool in backup_name(32),
        order in BACKUP_MOMENT,
        moment in proptest::option::of(BACKUP_MOMENT),
        confirm in any::<bool>(),
    ) {
        let line = if confirm {
            format!("confirm {pool} {order}")
        } else {
            format!("restore {pool} {order} {}", moment.as_deref().unwrap_or("newest"))
        };
        let read = Order::read(&line);
        prop_assert!(read.is_ok(), "{line:?}: {read:?}");
        prop_assert_eq!(read.map(|order| order.line()), Ok(line));
    }
}

/// The office's project and its files, `gw01`'s line `line` written as
/// `written`, read and assembled as `validate` reads them: every refusal,
/// each shown as a person sees it, its lines read from the files' texts.
/// `secret` with each of its letters and digits the next of its kind, so
/// that each of its bytes differs: what does not depend on its bytes is
/// the same of both.
fn rotated(secret: &str) -> String {
    secret
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Y' | b'0'..=b'8' => char::from(byte + 1),
            b'Z' => 'A',
            b'9' => '0',
            other => char::from(other),
        })
        .collect()
}

fn the_office_refused(line: &str, written: &str) -> Option<String> {
    let office = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office");
    let text = |file: &str| std::fs::read_to_string(office.join(file)).expect("the office");
    let gw01 = text("gw01.atomos.yaml");
    assert_eq!(gw01.matches(line).count(), 1, "{line:?}");
    let gw01 = gw01.replacen(line, written, 1);
    let files = text("files.atomos.yaml");
    let texts = [
        ("atomos.project.yaml", text("atomos.project.yaml")),
        ("gw01.atomos.yaml", gw01),
        ("files.atomos.yaml", files),
    ];
    let source = |file: &str| {
        texts
            .iter()
            .find(|(name, _)| *name == file)
            .map(|(_, text)| text.clone())
    };
    let refused = (|| {
        let read = project::read("atomos.project.yaml", &texts[0].1)?;
        let mut machines = Vec::new();
        for entry in &read.machines {
            let file = entry.file();
            let text = source(&file).expect("a file of the office");
            machines.push((entry, file.clone(), project::image(&file, &text)?));
        }
        project::assemble_every(&read, "atomos.project.yaml", machines).map(|_| ())
    })()
    .err()?;
    let mut said = refused.to_string();
    for diagnostic in refused.diagnostics() {
        let shown = diagnostic.rendered(&source);
        writeln!(said, "{shown}").expect("written");
    }
    Some(said)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CONFIG-708. Technique: property. Oracle: invariant.
    ///
    /// The invariant's ground is the schema's marking of the fields a
    /// secret is referred to in (`diagnostic::SECRET_FIELDS`, held to the
    /// registry in `tests/registry`).
    ///
    /// A secret written where its reference belongs -- as it is, after
    /// `vault:` as no name, in a list, in a table, as a table's key, in a
    /// table on the lines below, quoted across two lines, beside a key
    /// nobody knows, or under the key mistyped -- is refused, and no part
    /// of it is in what the refusal says: not in its words, not in its
    /// line. The oracle: the refusal of another secret, each of whose
    /// bytes differs, says the same bytes.
    #[test]
    fn no_byte_of_a_secret_is_in_what_its_refusal_says(
        secret in "ZQX[A-Z0-9]{5,20}",
        longer in "[A-Z0-9]{1,8}",
        place in 0..14_usize,
    ) {
        let written = |secret: &str| match place {
            0 => format!("      password: {secret}\n"),
            1 => format!("      password: vault:isp {secret}\n"),
            2 => format!("      password: [{secret}]\n"),
            3 => format!("      password: {{a: {secret}}}\n"),
            4 => format!("      pasword: {secret}\n"),
            // Where the grammar stops inside the line: a bad escape, a
            // refused character, a colon it does not take.
            5 => format!("      password: \"{secret}\\q\"\n"),
            6 => format!("      password: {secret}\r\n"),
            7 => format!("      password: {{{secret}:}}\n"),
            8 => format!("      password: \"vault:{secret}\"\n"),
            // A table where the secret's text belongs, its keys and values
            // the secret's.
            9 => format!("      password:\n        user: {secret}\n        {secret}: a\n"),
            10 => format!("      password: {{{secret}: a}}\n"),
            // A secret broken over two lines.
            11 => format!("      password: \"vault:a\n        {secret}\"\n"),
            // A key nobody knows beside a secret's field, on its line and
            // on the next.
            12 => format!("      password: {{ref: vault:a, typo: {secret}}}\n"),
            _ => format!("      password: vault:pppoe-isp\n      pasword: {secret}\n"),
        };
        let refused = |secret: &str| {
            let written = written(secret);
            the_office_refused("      password: vault:pppoe-isp\n", &written)
                .unwrap_or_else(|| panic!("{written:?} read"))
        };
        let said = refused(&secret);
        prop_assert!(!said.contains(&secret[3..]), "{:?}:\n{said}", written(&secret));
        let other = rotated(&secret);
        prop_assert_eq!(&said, &refused(&other), "{:?}", written(&secret));
        // Nor its length: a longer secret written the same way is said in
        // as many characters.
        let other = refused(&format!("{secret}{longer}"));
        prop_assert_eq!(said.len(), other.len(), "{}\n{}", said, other);
    }

    /// Verifies: REQ-CONFIG-708. Technique: property. Oracle: invariant.
    ///
    /// Under every field a secret is referred to in
    /// (`diagnostic::SECRET_FIELDS`), a value written as it is, quoted, in
    /// a list, in a table in brackets or on the lines below -- its keys the
    /// secret's too --, across two lines, beside a key nobody knows or a
    /// comment is drawn as the same asterisks whatever it is: no byte of
    /// it, and not its length, is in the line a refusal shows, wherever on
    /// any line the refusal points. The oracle: another secret, each of
    /// whose bytes differs, draws the same lines.
    #[test]
    fn no_byte_of_a_secret_under_any_secret_s_field_is_in_its_line(
        secret in "ZQX[A-Z0-9]{5,20}",
        field in 0..atomos_config::diagnostic::SECRET_FIELDS.len(),
        form in 0..9_usize,
    ) {
        use atomos_config::diagnostic::{Diagnostic, Place, SECRET_FIELDS};
        let path: Vec<&str> = SECRET_FIELDS[field].split('.').collect();
        let (last, tables) = path.split_last().expect("a field");
        let written = |secret: &str| {
            let mut text = String::new();
            for (depth, key) in tables.iter().enumerate() {
                writeln!(text, "{}{key}:", "  ".repeat(depth)).expect("written");
            }
            let indent = "  ".repeat(tables.len());
            let value = match form {
                0 => secret.to_owned(),
                1 => format!("\"{secret}\""),
                2 => format!("[{secret}, {secret}]"),
                3 => format!("{{a: {secret}}}"),
                4 => format!("\n{indent}  a: {secret}\n{indent}  {secret}: b"),
                5 => format!("\"vault:a\n{indent}  {secret}\""),
                6 => format!("vault:a\n{indent}  {secret}"),
                7 => format!("{{ref: vault:a, typo: {secret}}}"),
                _ => format!("vault:a  # {secret}"),
            };
            writeln!(text, "{indent}{last}: {value}\n{indent}after: 1").expect("written");
            text
        };
        let refused_at = |text: &str, (line, column): (u64, u64)| {
            let mut said = Diagnostic::new(
                &atomos_config::warnings::VALUE_REFUSED,
                "refused".to_owned(),
            );
            said.primary = Some(Place {
                path: "f.yaml".to_owned(),
                location: Some(atomos_config::error::Location { line, column }),
                note: None,
            });
            said.rendered(&|_: &str| Some(text.to_owned()))
                .laid_out(None)
                .join("\n")
        };
        let text = written(&secret);
        let other = written(&rotated(&secret));
        for (index, written_line) in text.lines().enumerate() {
            let line = u64::try_from(index + 1).expect("a line");
            for column in 1..=written_line.chars().count() + 1 {
                let place = (line, u64::try_from(column).expect("a column"));
                let body = refused_at(&text, place);
                prop_assert!(!body.contains(&secret[3..]), "{text}\n{body}");
                prop_assert_eq!(&body, &refused_at(&other, place), "{}", text);
            }
        }
        // A secret of another length draws its line as long: its length is
        // not shown.
        let line = u64::try_from(path.len()).expect("a line");
        let column = u64::try_from(2 * tables.len() + last.len() + 3).expect("a column");
        let short = written("ZQXA");
        prop_assert_eq!(
            refused_at(&text, (line, column)).len(),
            refused_at(&short, (line, column)).len(),
            "{}\n{}",
            text,
            short
        );
    }
}

/// The project's blocks and the machine's file in which `line` -- a field
/// that holds a URL, `key: value` -- is the field of the block `block`
/// names, written in `file`; each a block as its own tests write it, so that
/// the field is read and checked. None for a block no context is written for.
fn context_of(file: File, block: &str, key: &str, line: &str) -> Option<(String, String)> {
    let tests = |indent: &str| format!("tests:\n  - name: page\n{indent}{line}\n    from: lan\n");
    let (blocks, machine) = match (file, block) {
        (File::Project, "Telemetry") => (
            format!("domain: office.example.com\ntelemetry:\n  {line}\n"),
            String::new(),
        ),
        // The security receiver's (84acd88f20f), under the journal's own.
        (File::Project, "Receiver") => (
            format!(
                "domain: office.example.com\ntelemetry:\n  \
                 to: https://telemetry.office.example.com/\n  security:\n    {line}\n"
            ),
            String::new(),
        ),
        (File::Project, "Threat") => (
            format!("threats:\n  - {line}\n    key: vault:cti\n"),
            String::new(),
        ),
        (File::Project, "Test") => (tests("    "), String::new()),
        (File::Project, "Step") => (
            format!("tests:\n  - name: page\n    steps:\n      - {line}\n    from: lan\n"),
            String::new(),
        ),
        (File::Image, "Dyndns") => {
            let update = if key == "dyndns2" {
                String::new()
            } else {
                "  dyndns2: https://dyndns.example.net/nic/update\n".to_owned()
            };
            (
                "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n"
                    .to_owned(),
                format!(
                    "networks:\n  - network: uplink\nvault:\n  unlock: passphrase\ndyndns:\n\
                     {update}  {line}\n  username: office\n  password: vault:dyndns\n"
                ),
            )
        }
        (File::Image, "Kiosk") => {
            let page = if key == "url" {
                String::new()
            } else {
                "  url: https://intranet.example.com/\n".to_owned()
            };
            (
                String::new(),
                format!(
                    "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n\
                     {page}  {line}\n"
                ),
            )
        }
        (File::Image, "Test") => (String::new(), tests("    ")),
        (File::Image, "Step") => (
            String::new(),
            format!("tests:\n  - name: page\n    steps:\n      - {line}\n    from: lan\n"),
        ),
        _ => return None,
    };
    Some((blocks, machine))
}

/// An address with a user and a password, a token in its query and a
/// fragment, each there or not, as a URL field's YAML writes it.
fn an_address(
    (user, password): (Option<&str>, &str),
    token: Option<&str>,
    fragment: Option<&str>,
) -> String {
    let mut text = "https://".to_owned();
    if let Some(user) = user {
        write!(text, "{user}:{password}@").expect("written");
    }
    text.push_str("example.com:8443/a");
    if let Some(token) = token {
        write!(text, "?token={token}").expect("written");
    }
    if let Some(fragment) = fragment {
        write!(text, "#{fragment}").expect("written");
    }
    text
}

/// A secret of RFC 3986's general delimiters and capital letters, or of
/// digits alone.
fn secret() -> impl Strategy<Value = String> {
    prop_oneof!["[A-Z:/?#\\[\\]@]{3,10}", "[0-9]{3,8}"]
}

/// A URL's user, a secret, and the token in its query: one of them at the
/// least, as a URL without either holds no secret of its own -- drawn so,
/// never drawn and then refused, in the shares the two independent draws
/// give where the case of neither is left out: a token alone one case in
/// three, a user, with a token or without, two in three.
fn a_user_or_a_token() -> impl Strategy<Value = (Option<String>, Option<String>)> {
    prop_oneof![
        1 => TOKEN.prop_map(|token| (None, Some(token))),
        2 => (secret().prop_map(Some), proptest::option::of(TOKEN)),
    ]
}

/// A token in a URL's query.
const TOKEN: &str = "[A-Z0-9]{3,10}";

/// `secret` with each letter and digit another of its kind, and each
/// delimiter as it is: a secret of the same shape, which the reader reads
/// alike, none of whose letters or digits but `V` stands where `secret`'s
/// does. A digit is five on; a hexadecimal letter, which an IPv6 host holds,
/// three on among `A` to `F`; `V`, which opens a future IP's host, itself;
/// and every other letter seven on among the rest.
fn turned(secret: &str) -> String {
    const OTHER_LETTERS: &[u8] = b"GHIJKLMNOPQRSTUWXYZ";
    secret
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'F' => char::from(b'A' + (byte - b'A' + 3) % 6),
            b'0'..=b'9' => char::from(b'0' + (byte - b'0' + 5) % 10),
            other => OTHER_LETTERS
                .iter()
                .position(|&letter| letter == other)
                .and_then(|at| OTHER_LETTERS.get((at + 7) % OTHER_LETTERS.len()))
                .map_or(char::from(other), |&letter| char::from(letter)),
        })
        .collect()
}

/// Three characters in a row of `secret`, one of them a letter or a digit,
/// that `said` -- what a person reads of `secret`'s case -- holds more often
/// than `turned_said`, the same case of the [`turned`] secret: the secret's
/// own text, rather than words or numbers of a refusal it happens to share.
fn betrayed(secret: &str, said: &str, turned_said: &str) -> Option<String> {
    (0..secret.len().saturating_sub(2)).find_map(|at| {
        let three = &secret[at..at + 3];
        (three.bytes().any(|byte| byte.is_ascii_alphanumeric())
            && said.matches(three).count() > turned_said.matches(three).count())
        .then(|| three.to_owned())
    })
}

/// What a person reads of the refusal of `blocks` and `machine`, where they
/// are refused: its words said whole, and each diagnostic as rendered with
/// its line; and the refusal at `path`'s field, where it is one.
fn refusal_read(blocks: &str, machine: &str, path: &str) -> Option<(String, Option<Box<Invalid>>)> {
    let refused = on(blocks, machine).err()?;
    let project = common::projects::project_of(blocks);
    let source = |name: &str| {
        if name.ends_with("project.yaml") {
            Some(project.clone())
        } else {
            Some(machine.to_owned())
        }
    };
    let mut said = atomos_error::said(&refused);
    for diagnostic in refused.diagnostics() {
        said.push('\n');
        said.push_str(&diagnostic.rendered(&source).laid_out(None).join("\n"));
    }
    let at_the_field = match refused {
        Error::Invalid(invalid) if invalid.field == path => Some(invalid),
        _ => None,
    };
    Some((said, at_the_field))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CONFIG-727. Technique: property, every field the
    /// registry finds holds a URL, written with a user and a password of
    /// RFC 3986's general delimiters or of digits alone, or a token in its
    /// query, and a fragment or not. Oracle: relation -- what a person reads
    /// of the refusal, its words said whole and its rendered lines, holds no
    /// three characters in a row of a secret more often than the same
    /// refusal of the turned secret does; and where the field itself is refused,
    /// `found:` is the same text as the refusal of the turned secret's -- equal
    /// texts of two secrets show nothing of either --, names the part refused
    /// as the one reader read it, and is no `expected:`'s example. At least one
    /// field is refused at itself. Escape: ESC-76.
    #[test]
    fn no_refusal_of_a_url_shows_three_characters_of_its_secrets(
        (user, token) in a_user_or_a_token(),
        password in secret(),
        fragment in proptest::option::of("[A-Z0-9]{3,10}"),
    ) {
        let text = an_address(
            (user.as_deref(), &password),
            token.as_deref(),
            fragment.as_deref(),
        );
        let (turned_user, turned_password) = (user.as_deref().map(turned), turned(&password));
        let (turned_token, turned_fragment) =
            (token.as_deref().map(turned), fragment.as_deref().map(turned));
        let other = an_address(
            (turned_user.as_deref(), &turned_password),
            turned_token.as_deref(),
            turned_fragment.as_deref(),
        );
        let secrets: Vec<&str> = [
            user.as_deref().map(|_| password.as_str()),
            user.as_deref(),
            token.as_deref(),
            fragment.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        let fields = url_fields();
        prop_assert!(!fields.is_empty());
        let mut at_themselves = 0;
        for (file, path, block, field) in fields {
            let line = |text: &str| {
                let quoted = format!("'{}'", text.replace('\'', "''"));
                match field.shape {
                    Shape::List(_) => format!("{}: [{quoted}]", field.key),
                    _ => format!("{}: {quoted}", field.key),
                }
            };
            let (Some((blocks, machine)), Some((other_blocks, other_machine))) = (
                context_of(file, block.name, field.key, &line(&text)),
                context_of(file, block.name, field.key, &line(&other)),
            ) else {
                return Err(TestCaseError::fail(format!(
                    "{path}: no context written for the block {}",
                    block.name
                )));
            };
            let Some((said, at_the_field)) = refusal_read(&blocks, &machine, &path) else {
                continue;
            };
            let (other_said, other_at_the_field) =
                refusal_read(&other_blocks, &other_machine, &path).unwrap_or_default();
            for secret in &secrets {
                let three = betrayed(secret, &said, &other_said);
                prop_assert!(three.is_none(), "{path}: {text:?} shows {three:?}:\n{said}");
            }
            if let Some(invalid) = at_the_field {
                at_themselves += 1;
                let written = atomos_uri::Written::read(text.as_str());
                prop_assert!(!invalid.expected.contains(&invalid.found), "{path}: {invalid:?}");
                // The turned secret's address is refused alike, and its
                // `found:` is the same text: nothing of either secret in it.
                prop_assert_eq!(
                    Some(&invalid.found),
                    other_at_the_field.as_ref().map(|turned| &turned.found),
                    "{}: {:?} and its turned secret's {:?}",
                    path,
                    text,
                    other
                );
                let userinfo = written
                    .reference()
                    .and_then(atomos_uri::Reference::authority)
                    .and_then(atomos_uri::Authority::userinfo);
                match (written.reference(), written.refusal()) {
                    // User information, of a user, a password or neither
                    // (an `@` alone before the host): named by what it holds.
                    (Some(_), _) if userinfo.is_some() => {
                        prop_assert!(invalid.found.contains("user"), "{path}: {invalid:?}");
                    }
                    (Some(reference), _) if reference.query().is_some() && !text.contains('@') => {
                        prop_assert!(
                            invalid.found.contains("with a query (not shown)"),
                            "{path}: {invalid:?}"
                        );
                    }
                    (None, Some(refusal)) => {
                        prop_assert!(
                            invalid.found.starts_with(&refusal.to_string()),
                            "{path}: {invalid:?}"
                        );
                    }
                    _ => {}
                }
            }
        }
        prop_assert!(at_themselves > 0, "{text:?}: no field refused at itself");
    }

    /// Verifies: REQ-CONFIG-727. Technique: property, every URL field of the
    /// keeper's block the registry finds, written with a token in its
    /// query, and each that takes one (`address_from`) read. Oracle:
    /// relation -- what the machine's claims say, every word of every
    /// expectation derived, holds no three characters in a row of the token
    /// more often than the claims of the turned token do; and at least one
    /// field takes a token.
    #[test]
    fn no_claim_shows_three_characters_of_a_token_in_an_address(
        token in "[A-Z0-9]{3,10}",
    ) {
        let mut taken = 0;
        for (file, path, block, field) in url_fields() {
            if file != File::Image || block.name != "Dyndns" {
                continue;
            }
            let claims = |token: &str| {
                let line = format!("{}: https://checkip.example.net/?token={token}", field.key);
                let (blocks, machine) =
                    context_of(file, block.name, field.key, &line).expect("a context");
                on(&blocks, &machine)
                    .ok()
                    .map(|config| format!("{:?}", atomos_config::expectations::derive(&config)))
            };
            let (Some(said), Some(other)) = (claims(&token), claims(&turned(&token))) else {
                continue;
            };
            taken += 1;
            let three = betrayed(&token, &said, &other);
            prop_assert!(three.is_none(), "{path}: {three:?}:\n{said}");
        }
        prop_assert!(taken > 0, "no URL field of the keeper takes a token");
    }
}
