// SPDX-License-Identifier: Apache-2.0

//! The network scanners a test stands behind a machine (roadmap M22.96,
//! decision 0224), as `serve-scanners`, and the app that asks the
//! machine's scan service about them, as `ask-scanner` ([`asking`]).
//!
//! `serve-scanners <card> <scanner>...` runs in a network namespace of the
//! test's, on the far end of a virtual wire whose near end is the
//! machine's: `<card>` is its end there. Each `<scanner>` is an address and
//! its prefix on the card, `10.231.0.11/24`, and `:held` after it for one
//! whose pages are held in flight after their first [`HELD_AFTER`] bytes --
//! a page to cancel, or to lose the network under. The scanners are
//! numbered from one, in the order they are named: each puts its address
//! on the card, speaks eSCL over TLS at port 443 there, under a key of its
//! own (`atomos-escl-simulator`, the scanner the scan service's own tests
//! are held to), with a UUID, a name and a page of its own, and is
//! published by the [`responder`] of multicast DNS, as `_uscans._tcp`.
//!
//! What it says is one JSON object a line on its standard output, each with
//! `at`, the microseconds of the machine's monotonic clock (`null` where it
//! could not be read) -- the clock systemd says its units' moments in, so
//! that every program of the test reads one clock: each scanner as it
//! stands (its address, UUID, name, key fingerprints as a person compares
//! them, and its page's length and SHA-256), every request each scanner
//! hears, every query the responder hears and how it answered, and each
//! order done. It takes orders a line at a time on its standard input:
//!
//! - `move <scanner> <address>/<prefix>`: the scanner at another address,
//!   as a device that took another lease -- the new address put on the
//!   card, the scanner moved there with its key, its jobs and its page,
//!   the old address taken off, and the responder saying the new one;
//! - `link down` and `link up`: the card set down and up, the network lost
//!   under every scanner and found again; `asked` is the moment before.
//!
//! It ends at the end of its input, or at an order it cannot read or do.

use std::net::{Ipv4Addr, SocketAddr};

use atomos_cryptography::tls::Fingerprint;
use atomos_escl_simulator::Faults;
use atomos_json::{Value, json};
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_uuid::Uuid;

pub(crate) use self::standing::serve;

pub(crate) mod asking;
mod responder;
mod standing;

/// How long each scanner's page is: long enough that its pipe is filled
/// and emptied many times over.
const PAGE: usize = 512 * 1024;

/// After how many bytes of its page a held scanner holds it in flight.
pub(crate) const HELD_AFTER: usize = 64 * 1024;

/// A scanner as the test names it: its address and prefix on the card, and
/// whether its pages are held in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Named {
    /// Its address.
    pub(crate) address: Ipv4Addr,
    /// The length of its network's prefix.
    pub(crate) prefix: u8,
    /// Whether its pages are held after [`HELD_AFTER`] bytes.
    pub(crate) held: bool,
}

impl Named {
    /// The scanner `word` names: `<address>/<prefix>`, and `:held` after it
    /// for one whose pages are held -- none for anything else, a prefix
    /// longer than an IPv4 address's among it.
    pub(crate) fn read(word: &str) -> Option<Self> {
        let (place, held) = match word.strip_suffix(":held") {
            Some(place) => (place, true),
            None => (word, false),
        };
        let (address, prefix) = place.split_once('/')?;
        let prefix: u8 = prefix.parse().ok().filter(|prefix| *prefix <= 32)?;
        Some(Self {
            address: address.parse().ok()?,
            prefix,
            held,
        })
    }

    /// Its address as `ip` takes it: `<address>/<prefix>`.
    pub(crate) fn on_card(self) -> String {
        format!("{}/{}", self.address, self.prefix)
    }
}

/// An order the test gives on the standard input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Order {
    /// The scanner of this number, from one, moved to this address.
    Move(usize, Ipv4Addr, u8),
    /// The card set up (`true`) or down.
    Link(bool),
}

impl Order {
    /// The order `line` gives, of the `scanners` standing: none for a line
    /// of blanks alone, which is passed over.
    ///
    /// # Errors
    ///
    /// Why `line` is none: a word it does not know, a scanner's number that
    /// does not read or names none of the `scanners`, or an address that
    /// does not read.
    pub(crate) fn read(line: &str, scanners: usize) -> Result<Option<Self>, String> {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            [] => Ok(None),
            ["move", number, to] => {
                let number: usize = number
                    .parse()
                    .ok()
                    .filter(|number| *number > 0)
                    .ok_or_else(|| format!("{line:?}: no scanner's number"))?;
                if number > scanners {
                    return Err(format!(
                        "{line:?}: there is no scanner {number}, of {scanners}"
                    ));
                }
                let to = Named::read(to)
                    .filter(|to| !to.held)
                    .ok_or_else(|| format!("{line:?}: no address and prefix"))?;
                Ok(Some(Self::Move(number, to.address, to.prefix)))
            }
            ["link", "up"] => Ok(Some(Self::Link(true))),
            ["link", "down"] => Ok(Some(Self::Link(false))),
            _ => Err(format!(
                "{line:?} is no order: move <scanner> <address>/<prefix>, link up, or link down"
            )),
        }
    }
}

/// What `ip`, run as `argv`, did to the card -- whether it `worked`, and
/// what it `said`: nothing to say where it worked, and else the command
/// with what it complained of.
///
/// # Errors
///
/// Where it did not work.
pub(crate) fn changed(argv: &[&str], worked: bool, said: &str) -> Result<(), String> {
    if worked {
        Ok(())
    } else {
        Err(format!("{}: {}", argv.join(" "), said.trim()))
    }
}

/// What a step of `serve-scanners`, `what`, failed with, said with every
/// cause under it (§5d rule 39): the refusal it ends with. One place for
/// every such refusal, so that the program's own steps say none of their
/// own -- what runs only on a machine decides nothing.
pub(crate) fn failed<E: std::error::Error>(
    what: impl std::fmt::Display,
) -> impl FnOnce(E) -> String {
    move |error| format!("{what}: {}", atomos_error::said(&error))
}

/// `error` said with every cause under it, where a line says it alone.
pub(crate) fn said_of<E: std::error::Error>(error: E) -> String {
    atomos_error::said(&error)
}

/// The multicast DNS group over IPv4, which the responder joins on its
/// card: [`atomos_mdns::browse::MULTICAST`]'s address.
///
/// # Errors
///
/// Where that is no IPv4 address.
pub(crate) fn group_v4() -> Result<Ipv4Addr, String> {
    group_of(atomos_mdns::browse::MULTICAST)
}

/// The IPv4 address of `group`, as [`group_v4`] reads it.
fn group_of(group: SocketAddr) -> Result<Ipv4Addr, String> {
    match group {
        SocketAddr::V4(group) => Ok(*group.ip()),
        SocketAddr::V6(group) => Err(format!("the mDNS group {group} is no IPv4 group")),
    }
}

/// The UUID of the scanner numbered `index`, as its TXT record says it: a
/// version 4 UUID whose last bytes are the number, so that each scanner's is
/// its own and the same at every run.
pub(crate) fn uuid(index: usize) -> String {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&u64::try_from(index).unwrap_or(u64::MAX).to_be_bytes());
    Uuid::new_v4(bytes).to_string()
}

/// The name of the scanner numbered `index`: its model, as its TXT record
/// says it, and its instance's name.
pub(crate) fn model(index: usize) -> String {
    format!("Simulated scanner {index}")
}

/// The host the scanner numbered `index` is on, and its certificate's name.
pub(crate) fn host(index: usize) -> String {
    format!("scanner-{index}.local")
}

/// The page the scanner numbered `index` scans: [`PAGE`] bytes, a pattern
/// of its own, so that a page read is known to be its scanner's whole.
pub(crate) fn page(index: usize) -> Vec<u8> {
    (0..PAGE)
        .map(|offset| {
            u8::try_from((offset.wrapping_mul(31).wrapping_add(index)) % 251).unwrap_or_default()
        })
        .collect()
}

/// The microseconds of the machine's monotonic clock, where it can be read.
pub(crate) fn monotonic() -> Option<u64> {
    let now = clock_gettime(ClockId::Monotonic).ok()?;
    let seconds = u64::try_from(now.tv_sec).ok()?;
    let micros = u64::try_from(now.tv_nsec / 1_000).ok()?;
    Some(seconds * 1_000_000 + micros)
}

/// `fields`, `at` beside them.
pub(crate) fn stamped(fields: &Value, at: Option<u64>) -> Value {
    let mut stamped = fields.clone();
    if let Some(object) = stamped.as_object_mut() {
        object.insert("at".to_owned(), json!(at));
    }
    stamped
}

/// What the scanner `scanner` names gets wrong: its pages held in flight
/// where it is held, and -- as every device -- one job at a time, so that
/// one whose job was never cancelled stays busy (SC-8).
pub(crate) fn faults(scanner: Named) -> Faults {
    Faults {
        page_pause: scanner.held.then_some(HELD_AFTER),
        one_job_at_a_time: true,
        ..Faults::default()
    }
}

/// What is said of the scanner numbered `index`, as `scanner` names it,
/// once it stands at `serving` under the key `fingerprint`, scanning
/// `page`: its address, UUID, name, key as a person compares it, and its
/// page's length and SHA-256.
pub(crate) fn standing(
    index: usize,
    scanner: Named,
    serving: SocketAddr,
    fingerprint: Option<Fingerprint>,
    page: &[u8],
) -> Value {
    json!({
        "scanner": index,
        "serving": serving.to_string(),
        "uuid": uuid(index),
        "name": model(index),
        "fingerprint": fingerprint.map(|key| key.to_string()),
        "keySha256": fingerprint.map(|key| key.hex()),
        "held": scanner.held,
        "page": {
            "bytes": page.len(),
            "sha256": atomos_hexadecimal::encode(atomos_cryptography::digest::content(page)),
        },
    })
}

/// What `serve-scanners` is told: the card, and each scanner.
///
/// # Errors
///
/// How it is called, where `arguments` are not that.
pub(crate) fn told(arguments: &[String]) -> Result<(&str, Vec<Named>), String> {
    let usage = || "serve-scanners <card> <address>/<prefix>[:held]...".to_owned();
    let (card, scanners) = arguments.split_first().ok_or_else(usage)?;
    let named: Option<Vec<Named>> = scanners.iter().map(|word| Named::read(word)).collect();
    match named {
        Some(named) if !named.is_empty() => Ok((card.as_str(), named)),
        _ => Err(usage()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_json::json;
    use proptest::prelude::*;

    use super::{HELD_AFTER, Named, Order, faults, model, page, stamped, standing, told, uuid};

    // Requirement: `serve-scanners` reads each scanner as
    // `<address>/<prefix>`, `:held` after it for one whose pages are held,
    // an IPv4 address and a prefix of 32 at most, and nothing else (its
    // usage, roadmap M22.96). Technique: partition -- a scanner plain and
    // one held; and each invalid class: no prefix, a prefix past 32, one
    // that is no number, no address, another word after it, an IPv6
    // address, nothing. Oracle: specification, the usage.
    #[test]
    fn a_scanner_is_named_by_its_address_and_prefix_and_held_after_them() {
        assert_eq!(
            Named::read("10.231.0.11/24"),
            Some(Named {
                address: Ipv4Addr::new(10, 231, 0, 11),
                prefix: 24,
                held: false
            })
        );
        assert_eq!(
            Named::read("10.231.0.12/24:held"),
            Some(Named {
                address: Ipv4Addr::new(10, 231, 0, 12),
                prefix: 24,
                held: true
            })
        );
        // Its address as `ip` takes it, the mark of a held one left out.
        assert_eq!(
            Named::read("10.231.0.12/24:held").map(Named::on_card),
            Some("10.231.0.12/24".to_owned())
        );
        for not_one in [
            "10.231.0.11",
            "10.231.0.11/33",
            "10.231.0.11/x",
            "scanner/24",
            "10.231.0.11/24:kept",
            "fd00::1/64",
            "",
        ] {
            assert_eq!(Named::read(not_one), None, "{not_one}");
        }
    }

    // Requirement: `serve-scanners` is told a card and at least one
    // scanner, and says its usage otherwise. Technique: partition -- a
    // card and two scanners; nothing; a card alone; a scanner that does not
    // read. Oracle: specification, the usage line.
    #[test]
    fn the_card_and_at_least_one_scanner_are_told() {
        let words = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        let arguments = words(&["scan0", "10.231.0.11/24", "10.231.0.12/24:held"]);
        let (card, named) = told(&arguments).expect("told");
        assert_eq!(card, "scan0");
        assert_eq!(named.len(), 2);
        assert!(named[1].held);
        for not_told in [&[][..], &["scan0"], &["scan0", "10.231.0.11/24", "nowhere"]] {
            assert_eq!(
                told(&words(not_told)).err().as_deref(),
                Some("serve-scanners <card> <address>/<prefix>[:held]..."),
                "{not_told:?}"
            );
        }
    }

    // Requirement: the orders `serve-scanners` takes are `move <scanner>
    // <address>/<prefix>`, `link up` and `link down`, and any other line
    // is refused, saying why. Technique: syntax -- each production, and
    // each mutated once: a scanner numbered 0 or not numbered, no prefix,
    // `:held` where it moves, another word, a word missing. Oracle:
    // specification, the grammar of orders the module states.
    #[test]
    fn an_order_moves_a_scanner_or_sets_the_link_and_nothing_else_is_one() {
        assert_eq!(
            Order::read("move 3 10.231.0.23/24", 10),
            Ok(Some(Order::Move(3, Ipv4Addr::new(10, 231, 0, 23), 24)))
        );
        assert_eq!(
            Order::read(" link  down ", 10),
            Ok(Some(Order::Link(false)))
        );
        assert_eq!(Order::read("link up", 10), Ok(Some(Order::Link(true))));
        // A line of blanks, or none, is passed over: no order, no refusal.
        assert_eq!(Order::read("", 10), Ok(None));
        assert_eq!(Order::read(" \t ", 10), Ok(None));
        // Boundary: the last scanner standing moves; one past it is none.
        assert_eq!(
            Order::read("move 10 10.231.0.30/24", 10),
            Ok(Some(Order::Move(10, Ipv4Addr::new(10, 231, 0, 30), 24)))
        );
        for (line, expected) in [
            ("move 0 10.231.0.23/24", "no scanner's number"),
            ("move x 10.231.0.23/24", "no scanner's number"),
            ("move 11 10.231.0.23/24", "there is no scanner 11, of 10"),
            ("move 3 10.231.0.23", "no address and prefix"),
            ("move 3 10.231.0.23/24:held", "no address and prefix"),
            ("link sideways", "is no order"),
            ("move 3", "is no order"),
            ("stop", "is no order"),
        ] {
            let why = Order::read(line, 10).expect_err(line);
            assert!(why.contains(expected), "{line}: {why}");
        }
    }

    // Requirement: `ip` that did not change the card ends `serve-scanners`,
    // saying the command and what it complained of; one that did says
    // nothing. Technique: partition -- it worked, it did not. Oracle:
    // specification, the module's "a card that could not be changed".
    #[test]
    fn a_card_ip_could_not_change_is_said_with_the_command_and_its_complaint() {
        let argv = ["ip", "link", "set", "dev", "scan0", "up"];
        assert_eq!(super::changed(&argv, true, ""), Ok(()));
        assert_eq!(
            super::changed(&argv, false, "Cannot find device \"scan0\"\n"),
            Err("ip link set dev scan0 up: Cannot find device \"scan0\"".to_owned())
        );
    }

    // Requirement: every refusal of `serve-scanners` names the step that
    // failed and says the error with every cause under it (§5d rule 39).
    // Technique: partition -- an error with no cause, one with a cause
    // under it. Oracle: specification, atomos_error::said's form.
    #[test]
    fn a_step_that_failed_is_said_with_every_cause_under_it() {
        let bare = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(
            super::failed("the queries' socket")(bare),
            "the queries' socket: connection refused"
        );
        let under = std::io::Error::other(std::io::Error::from(std::io::ErrorKind::NotFound));
        let said = super::failed(format!("scanner {}", 3))(under);
        assert!(said.starts_with("scanner 3: "), "{said}");
        assert!(said.contains("entity not found"), "{said}");
        assert_eq!(
            super::said_of(std::io::Error::from(std::io::ErrorKind::TimedOut)),
            "timed out"
        );
    }

    // Requirement: the responder joins multicast DNS's IPv4 group,
    // 224.0.0.251 (RFC 6762 section 3), and a group of another family is
    // refused rather than joined. Technique: partition -- the group as
    // atomos-mdns names it, an IPv6 one. Oracle: specification, RFC 6762.
    #[test]
    fn the_group_joined_is_multicast_dns_s_over_ipv4_and_no_other_family_s() {
        assert_eq!(super::group_v4(), Ok(Ipv4Addr::new(224, 0, 0, 251)));
        let why = super::group_of(atomos_mdns::browse::MULTICAST_V6).expect_err("IPv6's");
        assert!(why.contains("no IPv4 group"), "{why}");
    }

    // Requirement: each scanner has a UUID, a name, a host and a page of
    // its own, so that a page read is known to be its scanner's whole.
    // Technique: partition -- the first, the second and the tenth scanner.
    // Oracle: specification -- a UUID of RFC 9562's form, the scanner's
    // number in its node; the page's length, and its first bytes as its
    // pattern gives them.
    #[test]
    fn each_scanner_has_a_uuid_a_name_and_a_page_of_its_own() {
        assert_eq!(uuid(1), "00000000-0000-4000-8000-000000000001");
        assert_eq!(uuid(10), "00000000-0000-4000-8000-00000000000a");
        assert_eq!(model(2), "Simulated scanner 2");
        assert_eq!(super::host(2), "scanner-2.local");
        assert_eq!(page(1).len(), 512 * 1024);
        assert_ne!(page(1), page(2));
        assert_eq!(page(1)[..4], [1, 32, 63, 94]);
    }

    // Requirement: every line says `at`, the monotonic clock's
    // microseconds, or `null` where it could not be read, so that every
    // program of the test reads one clock; what is no object has no field
    // to put it in, and is said as it is. Technique: partition -- a moment
    // and none, an object and a value that is none. Oracle: specification,
    // and clock_gettime(2) read.
    #[test]
    fn a_line_is_said_with_its_moment_beside_it() {
        assert_eq!(
            stamped(&json!({ "link": "down" }), Some(7)),
            json!({ "link": "down", "at": 7 })
        );
        assert_eq!(
            stamped(&json!({ "link": "up" }), None),
            json!({ "link": "up", "at": null })
        );
        assert_eq!(stamped(&json!("a line"), Some(7)), json!("a line"));
        assert!(super::monotonic().is_some(), "the monotonic clock reads");
    }

    // Requirement: a scanner named held holds its pages after
    // `HELD_AFTER` bytes, and every scanner scans one job at a time, as a
    // device left busy by a job nobody cancelled does (SC-8). Technique:
    // partition -- a scanner held and one not. Oracle: specification, the
    // usage and SC-8.
    #[test]
    fn a_held_scanner_holds_its_pages_and_every_one_scans_one_job_at_a_time() {
        let at = Ipv4Addr::new(10, 231, 0, 11);
        for held in [true, false] {
            let made = faults(Named {
                address: at,
                prefix: 24,
                held,
            });
            assert_eq!(made.page_pause, held.then_some(HELD_AFTER), "held: {held}");
            assert!(made.one_job_at_a_time);
            assert_eq!(
                atomos_escl_simulator::Faults {
                    page_pause: None,
                    one_job_at_a_time: false,
                    ..made
                },
                atomos_escl_simulator::Faults::default(),
                "nothing else wrong"
            );
        }
    }

    // Requirement: each scanner standing is said with its address, UUID,
    // name, key -- in the forms a person compares -- whether it is held,
    // and its page's length and SHA-256, so that the test knows each
    // scanner and its page. Technique: partition -- a scanner with a key
    // and one without. Oracle: specification -- FIPS 180-2's digest of
    // "abc" (B.1; 180-4 prints none), and the forms atomos-cryptography writes
    // a key in.
    #[test]
    fn a_scanner_standing_is_said_with_its_key_and_its_page_s_digest() {
        let named = Named {
            address: Ipv4Addr::new(10, 231, 0, 12),
            prefix: 24,
            held: true,
        };
        let serving: std::net::SocketAddr = "10.231.0.12:443".parse().expect("an address");
        let key = atomos_cryptography::tls::Fingerprint::of(b"a key");
        assert_eq!(
            standing(2, named, serving, Some(key), b"abc"),
            json!({
                "scanner": 2,
                "serving": "10.231.0.12:443",
                "uuid": "00000000-0000-4000-8000-000000000002",
                "name": "Simulated scanner 2",
                "fingerprint": key.to_string(),
                "keySha256": key.hex(),
                "held": true,
                "page": {
                    "bytes": 3,
                    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                },
            })
        );
        let plain = standing(2, named, serving, None, b"abc");
        assert_eq!(plain["fingerprint"], json!(null));
        assert_eq!(plain["keySha256"], json!(null));
    }

    // Requirement: every scanner the test names is read as it was written.
    // Technique: property -- any IPv4 address, any prefix of 32 at most,
    // held or not. Oracle: relation, the round trip through its writing.
    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_scanner_named_as_the_test_writes_it_is_read_back(
            octets in any::<[u8; 4]>(),
            prefix in 0_u8..=32,
            held in any::<bool>(),
        ) {
            let address = Ipv4Addr::from(octets);
            let word = format!("{address}/{prefix}{}", if held { ":held" } else { "" });
            prop_assert_eq!(Named::read(&word), Some(Named { address, prefix, held }));
            prop_assert_eq!(Named::read(&word).map(Named::on_card), Some(format!("{address}/{prefix}")));
        }
    }
}
