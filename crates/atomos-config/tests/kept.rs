// SPDX-License-Identifier: Apache-2.0

//! The units that hold a protection, kept on while the machine runs
//! (D-20261224-1421, decision 0086 as amended 2026-12-24): derived from the
//! configuration, never listed by hand, and each claimed twice -- its stop
//! by hand refused, and an isolation leaving it running -- each read of
//! systemd, never tried, with a breaker that makes it untrue; and no claim
//! an image carries takes a protection away to see whether it may.

mod common;

use std::collections::BTreeSet;

use atomos_config::expectations::kept::STOP_REFUSED;
use atomos_config::expectations::{Breaker, derive, wire};
use atomos_config::protection::{Held, Layer, Taken, held};
use atomos_config::schema::firewall::RULESET_UNIT;
use atomos_test_world::claim::{Argv, Check, Level};

use common::claims::claim;

/// What a breaker breaks with and mends with.
fn commands(breaker: &Breaker) -> (&str, &str) {
    match breaker {
        Breaker::Commands { breaks, mends, .. } => (breaks, mends),
        other => panic!("not the module's own breaker: {other:?}"),
    }
}

/// Verifies: REQ-FIREWALL-196, REQ-FIREWALL-197. Technique: exhaustive
/// over every configuration there is. Oracle: specification (decision 0086
/// as amended 2026-12-24).
#[test]
fn every_machine_keeps_its_firewall_on_and_where_the_program_is_attached_the_program() {
    for (name, config) in common::configurations() {
        let units = held(&config);
        let mut sorted = units.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted, units, "{name}: sorted, each once");
        assert!(
            units.contains(&Held {
                unit: RULESET_UNIT.to_owned(),
                named: RULESET_UNIT.to_owned(),
                layer: Layer::Firewall,
                taken: Taken::Ruleset,
            }),
            "{name}: the firewall on every machine"
        );
        let attachments = atomos_config::ingress::attachments(&config);
        let ingress: Vec<&str> = units
            .iter()
            .filter(|held| held.taken == Taken::Ingress)
            .inspect(|held| {
                assert_eq!(held.layer, Layer::RateLimit);
                assert!(held.claim("kept_on").starts_with("ingress:kept_on/"));
                // A mount named by the path it mounts, which systemctl
                // takes for it: no backslash in a claim's id.
                let named = if held.unit == atomos_ingress_definition::layout::PINS_MOUNT {
                    "/run/atomos-ingress/bpf"
                } else {
                    held.unit.as_str()
                };
                assert_eq!(held.named, named);
                assert!(!held.claim("kept_on").contains('\\'), "{held:?}");
            })
            .map(|held| held.unit.as_str())
            .collect();
        let mut wanted: Vec<String> = if attachments.is_empty() {
            Vec::new()
        } else {
            [
                "atomos-ingress.service".to_owned(),
                "run-atomos\\x2dingress-bpf.mount".to_owned(),
            ]
            .into_iter()
            .chain(
                attachments
                    .iter()
                    .map(|attachment| format!("atomos-ingress@{}.service", attachment.interface)),
            )
            .collect()
        };
        wanted.sort();
        assert_eq!(ingress, wanted, "{name}: the program's units");
        assert_eq!(units.len(), 1 + ingress.len(), "{name}: nothing else");
    }
}

/// Verifies: REQ-FIREWALL-196, REQ-FIREWALL-197. Technique: exhaustive
/// over every configuration there is, each unit's two claims. Oracle:
/// specification (systemd 257's refusal, `bus_unit_queue_job`).
#[test]
fn each_unit_that_holds_a_protection_claims_its_stop_refused_and_its_isolation_survived() {
    for (name, config) in common::configurations() {
        let claims = derive(&config);
        let units = held(&config);
        for held in &units {
            let stop = claim(&claims, &held.claim("kept_on"));
            assert_eq!(
                stop.check,
                Check::CommandOutputContains {
                    argv: Argv::new(
                        "systemctl".to_owned(),
                        vec![
                            "show".to_owned(),
                            "--property=CanStop".to_owned(),
                            held.unit.clone()
                        ]
                    ),
                    needle: STOP_REFUSED.to_owned(),
                },
                "{name}"
            );
            assert_eq!(stop.level, Level::Two);
            let (breaks, mends) = commands(&stop.breaker);
            assert!(
                breaks.contains("RefuseManualStop=no") && breaks.contains("/run/systemd/system/"),
                "{breaks}"
            );
            assert!(mends.starts_with("rm "), "{mends}");
            assert_eq!(Layer::of(&stop.id), Some(held.layer), "{}", stop.id);
            let isolated = claim(&claims, &held.claim("kept_through_isolation"));
            assert_eq!(
                isolated.check,
                Check::CommandOutputContains {
                    argv: Argv::new(
                        "systemctl".to_owned(),
                        vec![
                            "show".to_owned(),
                            "--property=IgnoreOnIsolate".to_owned(),
                            held.unit.clone()
                        ]
                    ),
                    needle: "IgnoreOnIsolate=yes".to_owned(),
                },
                "{name}"
            );
            assert_eq!(isolated.level, Level::Two);
            assert_eq!(Layer::of(&isolated.id), Some(held.layer), "{}", isolated.id);
            let (breaks, mends) = commands(&isolated.breaker);
            assert!(breaks.contains("IgnoreOnIsolate=no"), "{breaks}");
            assert!(mends.starts_with("rm "), "{mends}");
            // Where it comes from: a network's unit from the network's
            // name, the firewall from no field.
            match held.taken {
                Taken::Ruleset => assert_eq!(stop.origin.field(), "firewall"),
                Taken::Ingress => {
                    assert!(stop.origin.field().starts_with("networks."), "{name}");
                    assert!(stop.origin.line().is_some(), "{name}");
                }
            }
        }
        let kept = claims
            .iter()
            .filter(|claim| claim.id.contains(":kept_on/"))
            .count();
        assert_eq!(kept, units.len(), "{name}: one stop claim a unit");
    }
}

/// What `systemctl` takes away from the units it names: their stop, or
/// what stops them first.
const STOPPING: [&str; 7] = [
    "stop",
    "restart",
    "try-restart",
    "reload-or-restart",
    "try-reload-or-restart",
    "mask",
    "kill",
];

/// What `systemctl` takes away from every unit an isolation does not keep:
/// asked of anything, a protection's unit among what it stops.
const ISOLATING: [&str; 3] = ["isolate", "rescue", "emergency"];

/// What `nft` takes away from the ruleset, whatever it is asked of.
const UNLOADING: [&str; 3] = ["flush", "delete", "destroy"];

/// Each word of `text` as a shell reads it -- its quotes taken off -- and
/// each of the shell's separators between commands a word of its own, a
/// line's end read as `;`, so that what a command is asked of ends where
/// the command does.
fn shell_words(text: &str) -> Vec<String> {
    let mut spaced = String::new();
    for letter in text.chars() {
        match letter {
            ';' | '&' | '|' | '(' | ')' | '{' | '}' => {
                spaced.push(' ');
                spaced.push(letter);
                spaced.push(' ');
            }
            // A line ends a command as `;` does.
            '\n' => spaced.push_str(" ; "),
            '\'' | '"' => {}
            other => spaced.push(other),
        }
    }
    spaced.split_whitespace().map(str::to_owned).collect()
}

/// Whether `word` ends a command.
fn separates(word: &str) -> bool {
    matches!(word, ";" | "&" | "|" | "(" | ")" | "{" | "}")
}

/// Each command of `said`, a claim's words, that `systemctl` or `nft` is
/// asked: the program, and what it is asked -- the words up to the
/// command's end, but its options.
fn requests(said: &[String]) -> impl Iterator<Item = (&str, Vec<&str>)> {
    said.iter().enumerate().filter_map(move |(at, word)| {
        let program = word.rsplit('/').next().unwrap_or_default();
        (program == "systemctl" || program == "nft").then(|| {
            let asked = said[at + 1..]
                .iter()
                .map(String::as_str)
                .take_while(|word| !separates(word))
                .filter(|word| !word.starts_with('-'))
                .collect();
            (program, asked)
        })
    })
}

/// The tables of nftables' that `said`, a claim's words, adds as its own,
/// each by the words that name it -- its family, where given, and its name
/// -- whose name no other claim of the image says, as `shared`, the words
/// more than one claim says, holds. A table another claim names may be a
/// protection's, which `nft add` leaves as it stands; one the claim alone
/// names holds nothing but what the claim put in it.
fn own_tables<'a>(said: &'a [String], shared: &BTreeSet<String>) -> Vec<Vec<&'a str>> {
    requests(said)
        .filter_map(|(program, asked)| match (program, asked.as_slice()) {
            ("nft", ["add" | "create", "table", table @ ..]) => table
                .last()
                .filter(|name| !shared.contains(**name))
                .map(|_| table.to_vec()),
            _ => None,
        })
        .collect()
}

/// What of `said`, a claim's words, takes a protection of `protective`'s
/// away: a stop of one of those units, an isolation, a ruleset's flush, a
/// table taken away or emptied -- but a table the claim adds as its own
/// ([`own_tables`], by `shared`), which holds no protection. None where
/// nothing does.
fn taking_away(
    said: &[String],
    protective: &[String],
    shared: &BTreeSet<String>,
) -> Option<String> {
    let own = own_tables(said, shared);
    for (program, asked) in requests(said) {
        let Some((verb, objects)) = asked.split_first() else {
            continue;
        };
        let taken = match program {
            // What is taken away: its kind, then its table's words.
            "nft" => {
                UNLOADING.contains(verb)
                    && !own
                        .iter()
                        .any(|table| objects.get(1..).is_some_and(|of| of.starts_with(table)))
            }
            _ if ISOLATING.contains(verb) => true,
            _ => {
                STOPPING.contains(verb)
                    && objects
                        .iter()
                        .any(|object| protective.iter().any(|unit| unit == object))
            }
        };
        if taken {
            return Some(format!("{program} {}", asked.join(" ")));
        }
    }
    None
}

/// Verifies: REQ-FIREWALL-196. Technique: exhaustive over every
/// configuration there is and every claim its image carries, as the
/// daemon reads them. Oracle: specification (D-20261224-1421 as the
/// coordinator ruled on the review, 2026-12-25: atomos never takes a
/// protection away to see whether it may).
#[test]
fn no_claim_an_image_carries_stops_restarts_or_flushes_anything() {
    let mut asked = 0;
    for (name, config) in common::configurations() {
        // Each unit that holds a protection, by both names `systemctl`
        // takes for it.
        let protective: Vec<String> = held(&config)
            .into_iter()
            .flat_map(|held| [held.unit, held.named])
            .collect();
        let written = wire::write(&derive(&config));
        let claims: Vec<(&str, &str, Vec<String>)> = written
            .lines()
            .filter_map(|line| {
                let mut fields = line.split('\t');
                let id = fields.next().unwrap_or_default();
                // A test the operator wrote asks what the operator says;
                // atomos's own claims are what this holds.
                if id.starts_with("tests:") {
                    return None;
                }
                // The id, the level and the origin, then what is asked.
                let asked_for: Vec<String> =
                    fields.skip(2).map(atomos_test_answer::unescape).collect();
                Some((id, line, shell_words(&asked_for.join(" "))))
            })
            .collect();
        // The words more than one claim says: a table one of them names is
        // no claim's own.
        let mut seen = BTreeSet::new();
        let mut shared = BTreeSet::new();
        for (_, _, said) in &claims {
            for word in said.iter().collect::<BTreeSet<_>>() {
                if !seen.insert(word) {
                    shared.insert(word.clone());
                }
            }
        }
        for (id, line, said) in &claims {
            assert_eq!(
                taking_away(said, &protective, &shared),
                None,
                "{name}: {id} takes a protection away: {line}"
            );
            asked += 1;
        }
    }
    assert!(asked > 0, "no claim was read");
}

/// The words the scan above reads a claim by, and what it finds in them:
/// a protection's unit stopped, restarted, masked or killed, however it is
/// asked; any isolation; any flush of the ruleset; a table taken away, the
/// claim's own too where another claim names it; and not a stop of a unit
/// that holds none, nor a protection's unit read, nor a table the claim adds
/// and alone names taken away again.
#[test]
fn a_claim_s_words_are_read_as_a_shell_reads_them_and_its_stops_found() {
    let script = atomos_test_answer::unescape(
        "a && { /usr/sbin/nft flush ruleset; }\\nsystemctl show 'nftables.service'",
    );
    assert_eq!(
        shell_words(&script),
        [
            "a",
            "&",
            "&",
            "{",
            "/usr/sbin/nft",
            "flush",
            "ruleset",
            ";",
            "}",
            ";",
            "systemctl",
            "show",
            "nftables.service"
        ]
    );
    let protective = ["nftables.service".to_owned(), "/run/x".to_owned()];
    // The firewall's table, which another claim names.
    let shared = BTreeSet::from(["atomos".to_owned()]);
    let found = |text: &str| taking_away(&shell_words(text), &protective, &shared);
    assert_eq!(found(&script), Some("nft flush ruleset".to_owned()));
    for (text, taken) in [
        (
            "systemctl --no-block restart 'nftables.service'",
            "systemctl restart nftables.service",
        ),
        (
            "systemctl stop a.service \"/run/x\"",
            "systemctl stop a.service /run/x",
        ),
        (
            "timeout 9 systemctl kill -s KILL nftables.service",
            "systemctl kill KILL nftables.service",
        ),
        (
            "systemctl mask --runtime nftables.service",
            "systemctl mask nftables.service",
        ),
        (
            "systemctl isolate rescue.target",
            "systemctl isolate rescue.target",
        ),
        (
            "nft delete table inet filter",
            "nft delete table inet filter",
        ),
        (
            "nft add table inet atomos && nft delete table inet atomos",
            "nft delete table inet atomos",
        ),
        (
            "nft add table inet own; nft flush ruleset",
            "nft flush ruleset",
        ),
        (
            "nft add table inet own; nft flush table inet other",
            "nft flush table inet other",
        ),
    ] {
        assert_eq!(found(text), Some(taken.to_owned()), "{text}");
    }
    for text in [
        "systemctl stop atomos-update-push-a@claim.service; systemctl show nftables.service",
        "systemctl show --property=CanStop nftables.service",
        "systemctl start nftables.service && nft list ruleset",
        "printf stop nftables.service",
        // A table the claim adds, alone, taken away by a trap written
        // before it, and emptied of a chain it holds.
        "trap 'nft delete table inet own' EXIT; nft add table inet own && nft add chain inet \
         own out",
        "nft create table own && nft flush chain own out && nft delete table own",
    ] {
        assert_eq!(found(text), None, "{text}");
    }
}
