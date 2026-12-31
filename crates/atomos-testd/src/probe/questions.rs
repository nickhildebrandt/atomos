// SPDX-License-Identifier: Apache-2.0

//! Whether the questions the machine's resolver asks in the clear are ones
//! a forger cannot guess (RFC 5452): the prober asks the resolver for names
//! nobody asked before, beneath the world's delegation that is not signed,
//! which the resolver can answer only by asking the world in turn -- no
//! denial it validated covers them -- and the world's resolver notes the
//! source port and the ID each of those questions came with
//! ([`crate::dns::noted`]). What it noted is judged by
//! [`atomos_dns::forgery::judged`], TR-03148-P's procedure for unpredictable
//! questions.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;
use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_dns::forgery::{self, Seen};

use super::Prober;
use crate::answer::{Answer, value};

/// How many names one `dig` asks, one after the other, before the prober
/// pauses: half the burst the machine's firewall allows one client's
/// questions to its resolver (`atomos_config::openings::RESOLVER`, a burst
/// of 100 at 200 a second, which a test holds it to), so that no question
/// is dropped before the resolver sees it.
const BURST: usize = 50;

/// The pause after each burst: the time the firewall's bucket takes to
/// fill again by what a burst took from it, at its rate -- a quarter of a
/// second, which the same test holds to the limit.
const BETWEEN: Duration = Duration::from_millis(250);

/// A label no name was asked under before, from the time `now`: its
/// [`label`], of the nanoseconds since 1970 -- none before.
pub(super) fn nonce(now: SystemTime) -> String {
    label(
        now.duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    )
}

/// The label of an instant `nanos` nanoseconds after 1970: the number in
/// hexadecimal after an `n`.
fn label(nanos: u128) -> String {
    format!("n{nanos:x}")
}

/// The `asked` names the prober asks beneath `zone`: `q0`, `q1` and so on
/// beneath the `nonce`.
fn names(nonce: &str, zone: &str, asked: u16) -> Vec<String> {
    (0..asked)
        .map(|at| format!("q{at}.{nonce}.{zone}"))
        .collect()
}

/// The questions the world's resolver `noted` -- a line each, the
/// transport, the source port, the ID and the name -- that came by UDP for
/// a name beneath the `nonce`, its letters in either case.
fn seen(noted: &str, nonce: &str) -> Vec<Seen> {
    let beneath = format!(".{nonce}.").to_ascii_lowercase();
    noted
        .lines()
        .filter_map(|line| match line.split('\t').collect::<Vec<_>>()[..] {
            ["udp", port, id, name]
                if format!(".{name}").to_ascii_lowercase().contains(&beneath) =>
            {
                Some(Seen {
                    port: port.parse().ok()?,
                    id: id.parse().ok()?,
                })
            }
            _ => None,
        })
        .collect()
}

/// What every resolver of the world noted in `directory`, each in its file
/// beside the zone (`crate::dns::noted_beside`), one after the other in
/// their names' order; or why it could not be read.
fn noted_in(directory: &Path) -> Result<String, String> {
    let unread = |at: &Path, error: &std::io::Error| {
        format!("reading {}: {}", at.display(), atomos_error::said(error))
    };
    let begun = format!("{}-", crate::dns::QUESTIONS);
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(directory)
        .map_err(|error| unread(directory, &error))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&begun))
        })
        .collect();
    files.sort();
    let mut out = String::new();
    for file in files {
        out.push_str(&std::fs::read_to_string(&file).map_err(|error| unread(&file, &error))?);
    }
    Ok(out)
}

/// A claim's range of ports, `<low>-<high>`.
fn ports_of(written: &str) -> Option<RangeInclusive<u16>> {
    let (low, high) = written.split_once('-')?;
    Some(low.parse().ok()?..=high.parse().ok()?)
}

/// The answer to whether the questions `seen` after `asked` names were
/// asked of the machine's resolver are ones a forger cannot guess, their
/// source ports within `ports`; where not, every way they fell short, and
/// why the last `dig` that failed did, if one did.
fn verdict(
    seen: &[Seen],
    (asked, ports): (u16, &RangeInclusive<u16>),
    failed: Option<&str>,
) -> Answer {
    let shortfalls = forgery::judged(seen, usize::from(asked), ports);
    if shortfalls.is_empty() {
        let distinct = |of: fn(&Seen) -> u16| seen.iter().map(of).collect::<BTreeSet<_>>();
        let used = distinct(|one| one.port);
        return Answer::Ok(value(format!(
            "{} questions heard: {} source ports from {} to {}, {} IDs",
            seen.len(),
            used.len(),
            used.first().copied().unwrap_or_default(),
            used.last().copied().unwrap_or_default(),
            distinct(|one| one.id).len()
        )));
    }
    let said: Vec<String> = shortfalls.iter().map(ToString::to_string).collect();
    Answer::Failed(format!(
        "{} questions heard after {asked} names were asked: {}{}",
        seen.len(),
        said.join("; "),
        failed.map_or_else(String::new, |why| format!("; dig: {why}"))
    ))
}

impl Prober {
    /// Whether the machine's resolver on `on`, asked from `network` by
    /// `ask` -- [`super::run`] -- for `asked` names beneath `zone` it never
    /// heard, [`BURST`] at a time with a `pause` after each, asks the world
    /// for them as RFC 5452 says it is to: what the world's resolvers noted
    /// in the directory `noted` of the names beneath the `nonce`
    /// ([`noted_in`]), judged as [`verdict`] judges it.
    pub(super) fn unpredictable(
        &self,
        (network, on): (&str, &str),
        (zone, asked, ports): (&str, &str, &str),
        (ask, pause): (
            &impl Fn(&[&str]) -> Result<String, String>,
            &dyn Fn(Duration),
        ),
        (nonce, noted): (&str, &Path),
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (from, resolver) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let (Ok(asked), Some(ports)) = (asked.parse::<u16>(), ports_of(ports)) else {
            return unasked(format!(
                "{asked:?} is no count, or {ports:?} no range of ports"
            ));
        };
        let at = format!("@{resolver}");
        let mut failed = None;
        let names = names(nonce, zone, asked);
        for (index, burst) in names.chunks(BURST).enumerate() {
            if index > 0 {
                pause(BETWEEN);
            }
            let mut argv = vec![
                "ip",
                "netns",
                "exec",
                &from.namespace,
                "dig",
                "+time=2",
                "+tries=1",
                &at,
            ];
            for name in burst {
                argv.extend([name.as_str(), "A"]);
            }
            if let Err(why) = ask(&argv) {
                failed = Some(why);
            }
        }
        match noted_in(noted) {
            Ok(noted) => verdict(&seen(&noted, nonce), (asked, &ports), failed.as_deref()),
            Err(why) => Answer::Failed(format!("not judged: {why}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fmt::Write as _;
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use atomos_dns::forgery::Seen;

    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Side, Stand};
    use super::{BETWEEN, BURST, label, names, nonce, ports_of, seen, verdict};
    use crate::answer::{Answer, value};

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn the_resolver_s_and_the_ip_layer_s_claims_are_the_prober_s_and_the_scan_the_scanner_s() {
        // The scan of every protocol is the scanner's, one network at a
        // time beside the scans of the ports; a signed name and the
        // unpredictable questions are asked one by one -- each read as the
        // prober's, asked from a network where no wire is, and so not
        // asked.
        use super::super::Asker::Scanner;
        let prober = standing(Vec::new());
        for (kind, fields, asker) in [
            ("protocols", &["lab", "1"][..], Some(Scanner)),
            ("authenticated", &["lab", "lab", "dane.example", "A"], None),
            (
                "unpredictable",
                &["lab", "lab", "unsigned.example", "200", "1025-65535"],
                None,
            ),
        ] {
            let claim = crate::claim::Claim {
                id: format!("{kind}/lab"),
                live: true,
                origin: "-".to_owned(),
                kind: kind.to_owned(),
                fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            };
            assert_eq!(super::super::asker(&claim), asker, "{kind}");
            assert_eq!(
                prober.answered(&claim, false),
                Some(Answer::Failed("not asked: no wire is on lab".to_owned())),
                "{kind}"
            );
        }
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn every_asking_is_beneath_a_label_of_its_own_and_its_names_are_fresh() {
        // Technique: example-based. Oracle: the label is the instant's
        // nanoseconds, and each name its index beneath it.
        assert_eq!(label(0x1234_abcd), "n1234abcd");
        assert_eq!(nonce(SystemTime::UNIX_EPOCH), "n0");
        assert!(
            nonce(SystemTime::now()).len() > 10,
            "now, to the nanosecond"
        );
        assert_eq!(
            names("n1", "unsigned.example", 3),
            [
                "q0.n1.unsigned.example",
                "q1.n1.unsigned.example",
                "q2.n1.unsigned.example"
            ]
        );
        assert_eq!(ports_of("1025-65535"), Some(1025..=65535));
        assert_eq!(ports_of("1025"), None);
        assert_eq!(ports_of("x-65535"), None);
        assert_eq!(ports_of("1025-x"), None);
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn only_the_questions_by_udp_beneath_the_asking_s_label_are_judged() {
        // Technique: partition of the noted lines -- another transport,
        // another asking's label, a label that merely ends like it, a
        // name in other letters, the label itself asked (a resolver that
        // minimises its questions), and a line that is none. Oracle: the
        // world's lines, as crate::dns::noted writes them.
        let noted = "udp\t40000\t1\tq0.n1.unsigned.example\n\
                     tcp\t40001\t2\tq1.n1.unsigned.example\n\
                     udp\t40002\t3\tq0.n2.unsigned.example\n\
                     udp\t40003\t4\tq0.xn1.unsigned.example\n\
                     udp\t40004\t5\tQ2.N1.Unsigned.Example\n\
                     udp\t40005\t6\tn1.unsigned.example\n\
                     udp\tport\t7\tq3.n1.unsigned.example\n\
                     udp\t40007\tid\tq3.n1.unsigned.example\n\
                     udp\t40008\n";
        assert_eq!(
            seen(noted, "n1"),
            [
                Seen { port: 40000, id: 1 },
                Seen { port: 40004, id: 5 },
                Seen { port: 40005, id: 6 }
            ]
        );
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn questions_a_forger_cannot_guess_are_said_and_others_named_with_how_they_fell_short() {
        // Technique: one sample that holds, one that falls short, with and
        // without a dig that failed. Oracle: atomos_dns::forgery's own
        // examples; the claim's row in docs/boot/testd.md.
        let drawn: Vec<Seen> = (0..200u32)
            .map(|at| Seen {
                port: u16::try_from(1025 + at * 317 + at * at % 97).expect("a port"),
                id: u16::try_from(at * at * 40_503 % 65_536).expect("an ID"),
            })
            .collect();
        assert_eq!(
            verdict(&drawn, (200, &(1025..=65535)), None),
            Answer::Ok(value(
                "200 questions heard: 200 source ports from 1025 to 64133, 200 IDs"
            ))
        );
        let pinned: Vec<Seen> = (0..200u16).map(|at| Seen { port: 1025, id: at }).collect();
        assert_eq!(
            verdict(&pinned, (200, &(1025..=65535)), Some("timed out")),
            Answer::Failed(
                "200 questions heard after 200 names were asked: 199 of the 199 steps \
                 between consecutive IDs are 1, more than 9; 1 distinct source ports among \
                 the 200 questions asked, fewer than 190; 199 of the 199 steps between \
                 consecutive source ports are 0, more than 9; the source ports reach from 1025 \
                 to 1025, over less than half of the 1025 to 65535 the resolver may use; dig: \
                 timed out"
                    .to_owned()
            )
        );
    }

    /// A prober standing on `private` as a client, the machine's resolver
    /// there at 192.168.10.1.
    fn on_private() -> crate::probe::Prober {
        let mut prober = standing(vec![Side {
            network: Network {
                name: "private".to_owned(),
                provider: false,
                address: Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "probe1".to_owned(),
            stand: Stand::Client,
            named: None,
            another: None,
        }]);
        prober
            .targets
            .insert("private".to_owned(), Ipv4Addr::new(192, 168, 10, 1));
        prober
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn the_bursts_keep_below_the_firewall_s_limit_on_one_client_s_questions() {
        // Technique: example-based. Oracle: the firewall's limit
        // (atomos_config::openings::RESOLVER): half a burst, and the time
        // its rate refills that in.
        let limit = atomos_config::openings::RESOLVER;
        assert_eq!(
            BURST,
            usize::try_from(limit.burst.get() / 2).expect("a count")
        );
        assert_eq!(
            BETWEEN,
            Duration::from_secs(u64::from(limit.per.seconds()))
                * u32::try_from(BURST).expect("a count")
                / limit.rate.get()
        );
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn the_names_are_asked_in_bursts_from_the_network_named_and_every_resolver_s_notes_judged() {
        // Technique: example-based -- a wire the prober stands on, asked in
        // bursts with a pause between, two resolvers' notes beside the
        // zone, one with nothing. Oracle: dig's documented options, which
        // ask each name and kind after the server in turn.
        let prober = on_private();
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("zone"), "udp\t1\t1\tq0.n7.zone\n").expect("the zone");
        std::fs::write(directory.path().join("questions-149.112.112.112"), "")
            .expect("the other resolver's notes");
        let questions = directory.path().join("questions-9.9.9.9");
        let asked = RefCell::new(Vec::new());
        let paused = RefCell::new(Vec::new());
        let ask = |argv: &[&str]| -> Result<String, String> {
            asked.borrow_mut().push(argv.len());
            assert_eq!(
                argv[..8],
                [
                    "ip",
                    "netns",
                    "exec",
                    "probe1",
                    "dig",
                    "+time=2",
                    "+tries=1",
                    "@192.168.10.1"
                ]
            );
            let mut noted = std::fs::read_to_string(&questions).unwrap_or_default();
            for (at, name) in argv[8..].iter().step_by(2).enumerate() {
                let index = asked.borrow().len() * 1000 + at;
                writeln!(
                    noted,
                    "udp\t{}\t{}\t{name}",
                    1025 + index * 13,
                    index * 7919 % 65_536
                )
                .expect("a string takes it");
            }
            std::fs::write(&questions, noted).map_err(|error| atomos_error::said(&error))?;
            Err("one name timed out".to_owned())
        };
        let pause = |pausing: Duration| paused.borrow_mut().push(pausing);
        let answer = prober.unpredictable(
            ("private", "private"),
            ("unsigned.example", "120", "1025-65535"),
            (&ask, &pause),
            ("n7", directory.path()),
        );
        // 120 names: bursts of 50, 50 and 20, a pause between.
        assert_eq!(*asked.borrow(), [8 + 2 * BURST, 8 + 2 * BURST, 8 + 2 * 20]);
        assert_eq!(*paused.borrow(), [BETWEEN, BETWEEN]);
        // Every name heard, from ports in steps of 13 -- and the zone's
        // file, no resolver's notes, not read as one.
        assert!(
            matches!(&answer, Answer::Failed(why)
                if why.starts_with("120 questions heard after 120 names were asked: ")
                    && why.contains("consecutive source ports are 13")
                    && why.ends_with("; dig: one name timed out")),
            "{answer:?}"
        );
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn what_cannot_be_asked_or_judged_is_said_so() {
        // Technique: equivalence partitions of what is not asked -- a
        // network the prober stands on nowhere, a claim's fields that are
        // none -- and of what is not judged: no notes' directory, notes
        // that are no file. Oracle: docs/boot/testd.md's `unpredictable`
        // row.
        let prober = on_private();
        let directory = tempfile::tempdir().expect("a directory");
        // Never asked to pause: nothing here asks more than one burst.
        let pause = drop::<Duration>;
        let ask = |_: &[&str]| -> Result<String, String> { Ok(String::new()) };
        let fields = ("unsigned.example", "1", "1025-65535");
        let asked = |network: &str, fields, noted: &std::path::Path| {
            prober.unpredictable((network, "private"), fields, (&ask, &pause), ("n8", noted))
        };
        assert_eq!(
            asked("guest", fields, directory.path()),
            Answer::Failed("not asked: no wire is on guest".to_owned())
        );
        assert_eq!(
            asked(
                "private",
                ("unsigned.example", "many", "1025-65535"),
                directory.path()
            ),
            Answer::Failed(
                "not asked: \"many\" is no count, or \"1025-65535\" no range of ports".to_owned()
            )
        );
        let nowhere = directory.path().join("absent");
        let answer = asked("private", fields, &nowhere);
        let reading = format!("not judged: reading {}: ", nowhere.display());
        assert!(
            matches!(&answer, Answer::Failed(why) if why.starts_with(&reading)),
            "{answer:?}"
        );
        let unfiled = directory.path().join("questions-9.9.9.9");
        std::fs::create_dir(&unfiled).expect("a directory where notes are");
        let answer = asked("private", fields, directory.path());
        let reading = format!("not judged: reading {}: ", unfiled.display());
        assert!(
            matches!(&answer, Answer::Failed(why) if why.starts_with(&reading)),
            "{answer:?}"
        );
    }
}
