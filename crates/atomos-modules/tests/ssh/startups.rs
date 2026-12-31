// SPDX-License-Identifier: Apache-2.0

//! What a neighbour's silent connections leave of the main `sshd`'s
//! connections that have not logged in -- `MaxStartups`, `LoginGraceTime`
//! and the per-source penalties as the ssh module writes them -- measured
//! against Debian's own `sshd` in a network of the test's own (decision
//! 0077): the measurement the module's text and the manual's page on SSH
//! say (acts-r7's addendum to the router's SSH, attack-r11-3), and the
//! one from many addresses that a QEMU machine, reached from one address,
//! cannot make (TR-03148-P's TP.D.11.2: that another address still gets
//! in).

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::NonZeroU32;
use std::ops::RangeBounds;
use std::path::Path;
use std::time::Duration;

use atomos_testkit::timeout::Timeout;
use atomos_testkit_network::network_namespace::isolated;
use atomos_testkit_network::silent::{self, Held, Neighbour};

use super::{CONFIGURATION, GRANTED, OpensshPackaging, PROJECT, common, included_from, text};

/// What `sshd` says first to a connection it took: its banner.
const BANNER: &[u8] = b"SSH-2.0-";

/// What `sshd` says to a connection it refuses before it is taken, and
/// closes it (OpenSSH's sshd.c, `drop_connection`).
const NOT_ALLOWED: &[u8] = b"Not allowed at this time";

/// What `sshd` says last of a connection its `MaxStartups` refused, on the
/// line that begins `drop connection #` and the number of connections that
/// had not logged in then (OpenSSH's sshd.c, `drop_connection`).
const DROPPED: &str = " Maxstartups";

/// How many addresses the neighbour has: more than any `MaxStartups` of
/// the module's lets it hold at once, each holding one connection at a
/// time -- what a neighbour on the same network has, a /24's worth.
const ADDRESSES: u8 = 254;

/// The rate of new silent connections a second about which the neighbour
/// comes to hold all of `MaxStartups`' last number at once, as measured on
/// 2026-12-30 and 2026-12-31: six a second held 48, ten 57 to 60 in three
/// runs, and fifteen, twenty and thirty all sixty.
const NEARLY_ALL: u32 = 10;

/// The value of the main part's `keyword` as the ssh module writes it.
fn as_the_module_writes(keyword: &str) -> &'static str {
    atomos_config::expectations::SSH_POLICY
        .iter()
        .find(|directive| directive.keyword == keyword)
        .map_or_else(
            || panic!("the policy writes no {keyword}"),
            |directive| directive.value,
        )
}

/// `MaxStartups`' three numbers as written: from how many connections that
/// have not logged in it refuses some, which share then, and from how many
/// it refuses all.
fn max_startups() -> (u32, u32, u32) {
    let numbers: Vec<u32> = as_the_module_writes("MaxStartups")
        .split(':')
        .map(|number| number.parse().expect("a number"))
        .collect();
    let [start, rate, full] = numbers.as_slice() else {
        panic!("MaxStartups is no start:rate:full: {numbers:?}");
    };
    (*start, *rate, *full)
}

/// The pinned `sshd` on `configuration` at `at`, with a host key of the
/// test's own and listening on a port of 127.0.0.1 proven its own -- its
/// `MaxStartups` the number `unlimited` names, where it names one -- held by the
/// neighbour `load` makes of its port; what was held, and what `sshd`
/// said.
fn held_against(
    at: &Path,
    configuration: &str,
    unlimited: Option<u32>,
    load: impl Fn(u16) -> Neighbour,
) -> (Held, String) {
    use atomos_testkit_network::listening::{self, Transport};
    let key = at.join("host_key");
    if !key.exists() {
        let made = atomos_testkit_oracles::oracle::pinned("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
            .arg(&key)
            .output()
            .expect("unshare runs");
        assert!(
            made.status.success(),
            "a host key for the occasion: {made:?}"
        );
    }
    let file = at.join("sshd_config");
    let log = at.join("sshd.log");
    // MaxStartups replaced where it is written: sshd keeps the last value
    // it reads of it, where it keeps the first of most keywords (measured:
    // a first `MaxStartups 600` left 10:30:60 in force).
    let configuration = unlimited.map_or_else(
        || configuration.to_owned(),
        |full| {
            let replaced: Vec<String> = configuration
                .lines()
                .map(|line| {
                    if line.starts_with("MaxStartups ") {
                        format!("MaxStartups {full}")
                    } else {
                        line.to_owned()
                    }
                })
                .collect();
            assert_eq!(
                replaced
                    .iter()
                    .filter(|line| line.starts_with("MaxStartups "))
                    .count(),
                1,
                "{configuration}"
            );
            replaced.join("\n") + "\n"
        },
    );
    let sshd = listening::started(
        Transport::Tcp,
        |port| {
            std::fs::write(
                &file,
                format!(
                    "Port {port}\nListenAddress 127.0.0.1\nPidFile {}\nHostKey {}\n{configuration}",
                    at.join("sshd.pid").display(),
                    key.display()
                ),
            )?;
            atomos_testkit_oracles::oracle::pinned_orphanless("/usr/sbin/sshd")
                .args(["-D", "-e", "-f"])
                .arg(&file)
                .stderr(std::fs::File::create(&log)?)
                .spawn()
        },
        std::process::Child::id,
    );
    let (mut sshd, port) = match sshd {
        Ok(started) => started,
        Err(error) => panic!(
            "{}\n{}",
            atomos_error::said(&error),
            std::fs::read_to_string(&log).unwrap_or_default()
        ),
    };
    let held = silent::held(&load(port));
    let _ = sshd.kill();
    let _ = sshd.wait();
    let said = std::fs::read_to_string(&log).unwrap_or_default();
    let held = held.unwrap_or_else(|error| panic!("{}\n{said}", atomos_error::said(&error)));
    (held, said)
}

/// What one load came to, from the time the neighbour's first connections
/// would have been ended by the grace time on: the most of the
/// neighbour's connections `sshd` held at once, and of the client's
/// connections, how many it took and how many it refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Came {
    most_held: usize,
    taken: usize,
    refused: usize,
}

/// [`Came`] of `held` after `grace`, each connection judged by what
/// `sshd` said first: every client's connection taken or refused, and
/// never anything else.
fn came(held: &Held, grace: Duration, said: &str) -> Came {
    let after: Vec<&silent::Connection> = held
        .client()
        .filter(|connection| connection.opened >= grace)
        .collect();
    let taken = after
        .iter()
        .filter(|connection| connection.said.starts_with(BANNER))
        .count();
    let refused = after
        .iter()
        .filter(|connection| connection.said.starts_with(NOT_ALLOWED))
        .count();
    assert_eq!(
        taken + refused,
        after.len(),
        "a client's connection neither taken nor refused: {after:?}\n{said}"
    );
    let most_held = held
        .connections
        .iter()
        .filter(|connection| connection.opened >= grace)
        .map(|connection| held.held_at(connection.opened, |first| first.starts_with(BANNER)))
        .max()
        .unwrap_or(0);
    Came {
        most_held,
        taken,
        refused,
    }
}

/// `sshd`'s lines of the connections it refused before they were
/// sessions, by the reason it gave each -- what follows the address it was
/// reached at -- with the numbers it gave them: how many connections had
/// not logged in then (OpenSSH's sshd.c, `drop_connection`).
fn refusals(said: &str) -> BTreeMap<String, Vec<u32>> {
    let mut refusals: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for line in said.lines() {
        let Some((_, rest)) = line.split_once("drop connection #") else {
            continue;
        };
        let words: Vec<&str> = rest.split_whitespace().collect();
        let (Some(count), Some(reason)) = (
            words.first().and_then(|count| count.parse().ok()),
            words.get(5..).map(|reason| reason.join(" ")),
        ) else {
            continue;
        };
        refusals.entry(reason).or_default().push(count);
    }
    refusals
}

/// One load as it went: what it came to, how many of the neighbour's
/// connections `sshd` refused, how many connections were opened in all,
/// `sshd`'s refusals by their reason, and what it said.
struct Measured {
    came: Came,
    neighbour_refused: usize,
    opened: usize,
    refusals: BTreeMap<String, Vec<u32>>,
    said: String,
}

impl Measured {
    /// What `held` came to, `said` by `sshd` with a grace time of `grace`.
    fn as_it_went(held: &Held, grace: Duration, said: String) -> Self {
        Self {
            came: came(held, grace, &said),
            neighbour_refused: held
                .connections
                .iter()
                .filter(|connection| {
                    connection.of == silent::Of::Neighbour
                        && connection.said.starts_with(NOT_ALLOWED)
                })
                .count(),
            opened: held.connections.len(),
            refusals: refusals(&said),
            said,
        }
    }

    /// The figures, in a line: the measurement's record.
    fn summary(&self) -> String {
        let refusals: Vec<String> = self
            .refusals
            .iter()
            .map(|(reason, counts)| {
                let mut counts = counts.clone();
                counts.sort_unstable();
                format!(
                    "{reason:?} {} times, at {:?} to {:?} not logged in, median {:?}",
                    counts.len(),
                    counts.first(),
                    counts.last(),
                    counts.get(counts.len() / 2)
                )
            })
            .collect();
        // What sshd said, by kind: each line, its numbers left out.
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        for line in self.said.lines() {
            let kind: String = line
                .chars()
                .map(|character| {
                    if character.is_ascii_digit() {
                        '#'
                    } else {
                        character
                    }
                })
                .collect();
            *kinds.entry(kind).or_default() += 1;
        }
        let mut kinds: Vec<(usize, String)> = kinds
            .into_iter()
            .map(|(kind, count)| (count, kind))
            .collect();
        kinds.sort_unstable_by(|left, right| right.cmp(left));
        let kinds: Vec<String> = kinds
            .iter()
            .map(|(count, kind)| format!("{count} x {kind}"))
            .collect();
        format!(
            "{:?}; the neighbour's {} opened, {} of them refused; sshd's refusals: {}; sshd \
             said:\n  {}",
            self.came,
            self.opened - self.came.taken - self.came.refused,
            self.neighbour_refused,
            refusals.join("; "),
            kinds.join("\n  ")
        )
    }
}

/// One load against the settings as written, `as_written`, at `rate`
/// connections a second, judged: `sshd` refused some of the administrator's
/// connections; said that its `MaxStartups` refused, each time it said it,
/// with a count of connections not logged in from `start` to `full`;
/// penalised the neighbour's addresses for their grace times and none above
/// the minimum; and held, of the neighbour's connections, at most a number
/// within `held` at once.
fn judged_as_written(
    as_written: &Measured,
    rate: NonZeroU32,
    start: u32,
    full: u32,
    held: impl RangeBounds<usize> + Debug,
) {
    let came = as_written.came;
    assert!(
        came.refused > 0,
        "at {rate} a second, sshd refused none of the administrator's connections: \
         {came:?}\n{}",
        as_written.said
    );
    let dropped = as_written
        .refusals
        .get(DROPPED.trim())
        .cloned()
        .unwrap_or_default();
    assert!(
        !dropped.is_empty() && dropped.iter().all(|count| (start..=full).contains(count)),
        "sshd's counts as it refused: {dropped:?}\n{}",
        as_written.said
    );
    assert!(
        as_written.said.lines().any(|line| {
            line.contains("srclimit_penalise: ipv4: new 127.1.0.")
                && line.contains(" deferred penalty of ")
                && line.ends_with("for penalty: exceeded LoginGraceTime")
        }) && !as_written.said.contains("activating ipv4 penalty"),
        "the neighbour's addresses were not penalised for their grace times alone:\n{}",
        as_written.said
    );
    assert!(
        held.contains(&came.most_held),
        "at {rate} a second, the neighbour held at most {} of {full} at once, not within \
         {held:?}: {}",
        came.most_held,
        as_written.summary()
    );
}

/// Verifies: REQ-LOGIN-94. Technique: scenario with a breaker. Oracle:
/// reference (Debian's `sshd`: its banner or its refusal to each
/// connection, and its own lines of the penalties and of the refusals).
///
/// A neighbour holding the main `sshd`'s connections that have not logged
/// in -- silent ones, each from an address of its own, each address
/// holding one at a time, a /24's worth of them -- against the settings
/// the ssh module writes, in a network of the test's own. The arithmetic
/// of attack-r11-3: sixty connections held each `LoginGraceTime` are
/// three new ones a second, and the per-source penalties, a /32 each, do
/// not see them. Measured at that rate, at [`NEARLY_ALL`] and at ten times
/// the arithmetic's, each load for two and a half grace times and judged
/// from the first grace time on, with an administrator's connection from
/// an address of its own twenty times a grace time:
///
/// - `sshd` refuses some of the administrator's connections, says that
///   its `MaxStartups` refused, each time it says it, with a count of
///   connections that had not logged in from the first number to the
///   third, and penalises every address of the neighbour's for its
///   connection's grace time and none above the minimum: no address of
///   the neighbour's is refused for a penalty;
/// - the arithmetic's rate leaves the neighbour short of the sixty -- the
///   early drop refuses its own connections as well --, [`NEARLY_ALL`]
///   holds at least nine tenths of them at once, and ten times the
///   arithmetic's all sixty;
/// - and its breaker, the same load with `MaxStartups` beyond what the
///   neighbour holds -- replaced where it is written: `sshd` keeps the
///   last value it reads of it -- refuses none of the administrator's
///   connections, while the neighbour holds at least nine tenths of the
///   sixty of the arithmetic at once.
///
/// What else it measured is said by the run (`--nocapture`) -- how many
/// the neighbour held at once, how many of its own and of the
/// administrator's connections were refused, and what `sshd` said, by
/// kind -- and recorded in the module's text and the manual's page on SSH,
/// with what holds the rest: the firewall's count of new connections by
/// sender, and the administrators' WireGuard network.
#[test]
#[ignore = "an oracle: needs the pinned /usr/sbin/sshd and ssh-keygen, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_neighbour_s_silent_connections_from_many_addresses_make_sshd_refuse_an_administrator() {
    isolated(Timeout::Scenario, || {
        let grace: u64 = as_the_module_writes("LoginGraceTime")
            .parse()
            .expect("seconds");
        let grace = Duration::from_secs(grace);
        let (start, _, full) = max_startups();
        let seconds = u32::try_from(grace.as_secs()).expect("a grace time in seconds");
        let arithmetic = NonZeroU32::new(full / seconds).expect("a rate of the arithmetic");
        let temporary = tempfile::Builder::new()
            .prefix("atomos-sshd-startups-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let at = temporary.path();
        let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
        let configuration = included_from(&text(&image, CONFIGURATION), at);
        let load = |per_second: NonZeroU32| {
            move |port: u16| Neighbour {
                server: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
                addresses: (1..=ADDRESSES)
                    .map(|host| Ipv4Addr::new(127, 1, 0, host))
                    .collect(),
                per_second,
                client: Ipv4Addr::new(127, 2, 0, 1),
                asked_at: (20..50).map(|twentieth| grace * twentieth / 20).collect(),
                lasting: grace * 5 / 2,
            }
        };
        let tenfold = arithmetic.saturating_mul(NonZeroU32::new(10).expect("ten"));
        let nearly_all = NonZeroU32::new(NEARLY_ALL).expect("a rate");
        // Every load measured and said first, then judged.
        let beyond = full * 10;
        let loads = [
            (None, arithmetic),
            (None, nearly_all),
            (None, tenfold),
            (Some(beyond), arithmetic),
        ];
        let measured: Vec<Measured> = loads
            .into_iter()
            .map(|(unlimited, rate)| {
                let (held, said) = held_against(at, &configuration, unlimited, load(rate));
                let measured = Measured::as_it_went(&held, grace, said);
                eprintln!(
                    "MaxStartups {}, {rate} new connections a second: {}",
                    unlimited.map_or_else(
                        || as_the_module_writes("MaxStartups").to_owned(),
                        |full| full.to_string()
                    ),
                    measured.summary()
                );
                measured
            })
            .collect();
        let [arithmetic_s, nearly_all_s, tenfold_s, unchecked] = measured.as_slice() else {
            panic!("four loads");
        };
        let count = |number: u32| usize::try_from(number).expect("a count");
        let (nine_tenths, all) = (count(full * 9 / 10), count(full));
        judged_as_written(arithmetic_s, arithmetic, start, full, 0..all);
        judged_as_written(nearly_all_s, nearly_all, start, full, nine_tenths..=all);
        judged_as_written(tenfold_s, tenfold, start, full, all..=all);
        // The breaker: MaxStartups beyond any number the neighbour holds.
        assert_eq!(unchecked.came.refused, 0, "{}", unchecked.summary());
        assert!(
            unchecked.came.most_held >= nine_tenths,
            "the neighbour held only {} unchecked",
            unchecked.summary()
        );
    });
}
