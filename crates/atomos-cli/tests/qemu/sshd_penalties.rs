// SPDX-License-Identifier: Apache-2.0

//! sshd's penalties of an address whose keys it refused, as the test of a
//! right held on a machine reads them after the refusals ([`super`]); and
//! guessing penalised, TR-03148-P's procedure TP.D.11.1, on a machine
//! whose SSH is the router's -- one policy, the ssh module's, for every
//! machine.

#![expect(
    clippy::print_stderr,
    clippy::disallowed_macros,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_config::expectations::{Breaker, sshd_told_first};
use atomos_testkit::timeout::Timeout;

use super::{Machine, logged_in_as, plain, refused_by_key, tail};
use sshd_records::told_and_restarted;

// sshd's record of the logins it refused and admitted.
#[path = "sshd_records.rs"]
mod sshd_records;
use crate::acceptance::rights::offered_through_a_relay;

/// sshd's penalties as `sshd -T` says them, in seconds: what a failed
/// authentication costs its address, above what an address is refused,
/// and the most an address is held to.
#[derive(Debug, Clone, Copy)]
struct Penalties {
    failed: u64,
    refused_above: u64,
    most: u64,
}

impl Penalties {
    /// The penalties `read`, `sshd -T`'s words, says; and its line.
    fn of(read: &str) -> (Self, &str) {
        let penalties = read
            .lines()
            .find_map(|line| line.strip_prefix("persourcepenalties "))
            .unwrap_or_else(|| panic!("sshd did not say its penalties: {read}"));
        let penalty = |name: &str| -> u64 {
            penalties
                .split_whitespace()
                .find_map(|field| field.strip_prefix(name)?.strip_prefix(':')?.parse().ok())
                .unwrap_or_else(|| panic!("sshd's penalties say no {name}: {penalties}"))
        };
        (
            Self {
                failed: penalty("authfail"),
                refused_above: penalty("min"),
                most: penalty("max"),
            },
            penalties,
        )
    }
}

/// sshd's words as it starts to refuse 10.0.2.2, the address every
/// connection of QEMU's user network comes from: the seconds it is
/// refused for follow (OpenSSH's srclimit.c, `srclimit_penalise`).
const ACTIVATED: &str = "srclimit_penalise: 10.0.2.2/32: activating ipv4 penalty of ";

/// ada, by her key `ada`, let in through `port` at her one ask, after
/// `refusals` refused keys from the address every connection of QEMU's
/// user network comes from, 10.0.2.2 -- `read` what `sshd -T` said of its
/// configuration before them, `before` what the machine had said.
///
/// No wait: whether sshd refuses ada follows from its configuration
/// (`PerSourcePenalties`, the ssh module's, as `sshd -T` says it). A
/// failed authentication costs its address `authfail` seconds of penalty,
/// and sshd refuses the address only while more than `min` seconds of it
/// are outstanding: OpenSSH's srclimit.c, `srclimit_penalise`, makes a new
/// penalty active only above the minimum, and activates one it adds to
/// only once what is left of it is above the minimum. A penalty the
/// refusals opened holds at most their seconds; where those are not above
/// the minimum it is never activated, and ada meets none. What the
/// configuration cannot say is whether a penalty was still outstanding
/// from before them, which they would have added to: sshd's own line that
/// one of them opened a penalty anew says there was none. That line is
/// read on the serial console, to which journald forwards every line of
/// the journal (the test images' command line), and not in the journal,
/// which is read over SSH -- from 10.0.2.2 as well.
///
/// Answers sshd's penalties as it read them, and its lines of the
/// penalties of 10.0.2.2 this boot.
pub(super) fn let_in_past_the_refusals(
    machine: &Machine,
    port: u16,
    ada: &Path,
    read: &str,
    before: &str,
    refusals: usize,
) -> String {
    let (
        Penalties {
            failed,
            refused_above,
            ..
        },
        penalties,
    ) = Penalties::of(read);
    // A refused key costs its address: the penalty the refusals are to open.
    assert!(
        failed > 0,
        "sshd puts no penalty on a failed authentication: {penalties}"
    );
    let refusals = u64::try_from(refusals).expect("a count of refusals");
    assert!(
        refusals * failed <= refused_above,
        "{refusals} refusals of {failed} seconds each are more than the {refused_above} \
         seconds above which sshd refuses their address: {penalties}"
    );
    // sshd's words, as it opens a penalty of the address for a failed
    // authentication, and as it starts to refuse the address.
    let opened = format!(
        "srclimit_penalise: ipv4: new 10.0.2.2/32 deferred penalty of {failed} seconds \
         for penalty: failed authentication"
    );
    let anew = |said: &str| {
        plain(said).matches(opened.as_str()).count() > before.matches(opened.as_str()).count()
    };
    let said = machine.waiting_for(
        &format!("{opened:?} after the refusals"),
        Timeout::Start.duration(),
        |said| anew(said),
    );
    assert!(
        anew(&said),
        "sshd opened no penalty of 10.0.2.2 anew as it refused the keys: {opened:?} is not \
         said after the refusals\n{}",
        tail(&plain(&said))
    );
    let (ended, said) = logged_in_as("ada", port, ada, "id -un");
    let console = plain(&machine.said());
    let penalised: Vec<&str> = console
        .lines()
        .filter(|line| line.contains("srclimit_penalise") && line.contains("10.0.2.2/32"))
        .collect();
    assert!(
        ended,
        "ada was not let in after the refusals: {said}\n{}",
        tail(&console)
    );
    assert_eq!(said.trim(), "ada");
    assert_eq!(
        console.matches(ACTIVATED).count(),
        before.matches(ACTIVATED).count(),
        "sshd activated a penalty of 10.0.2.2 with the refusals:\n{}",
        penalised.join("\n")
    );
    format!(
        "sshd -T persourcepenalties: {penalties}\nsshd's penalties of 10.0.2.2 this boot:\n{}",
        penalised.join("\n")
    )
}

/// sshd's words as it refuses a connection of 10.0.2.2's for its
/// penalty, before the connection is a session: OpenSSH's sshd.c,
/// `drop_connection`, the reason following `penalty: `.
fn dropped_for_its_penalty(line: &str) -> bool {
    line.contains("drop connection #")
        && line.contains("from [10.0.2.2]:")
        && line.contains(" penalty: ")
}

/// What sshd did instead of penalising the guesses: let ada's next
/// connection in, or anything else, said.
#[derive(Debug)]
enum Unpenalised {
    /// ada's next connection was let in.
    LetIn(String),
    /// Neither penalised nor let in.
    Otherwise(String),
}

impl Unpenalised {
    /// What sshd did instead, said.
    fn instead(&self) -> String {
        match self {
            Self::LetIn(said) => format!("let in: {said}"),
            Self::Otherwise(said) => format!("neither penalised nor let in: {said}"),
        }
    }
}

/// Keys `guessing` offered as ada through `port`, one connection after
/// another, until sshd says it penalises 10.0.2.2 -- at most `at_most` --
/// and then ada's own key, `ada`: ada's connection refused, sshd's line
/// that it penalises the address, with seconds above its minimum, within
/// its most and within what the refusals cost, and its line that it
/// refused ada's connection for the penalty; or what sshd did instead.
fn guessed(
    machine: &Machine,
    port: u16,
    guessing: &Path,
    ada: &Path,
    penalties: Penalties,
    at_most: u64,
) -> Result<String, Unpenalised> {
    let before = plain(&machine.said());
    let anew = |said: &str, what: &dyn Fn(&str) -> bool| {
        plain(said).lines().filter(|line| what(line)).count()
            > before.lines().filter(|line| what(line)).count()
    };
    let activated = |line: &str| line.contains(ACTIVATED);
    let mut refusals = 0;
    while refusals < at_most && !anew(&machine.said(), &activated) {
        // A guess sshd refuses for its penalty -- begun before its line
        // reached the console -- hears no `Permission denied`: the next
        // connection is asked at once.
        if !refused_by_key("ada", port, guessing) {
            break;
        }
        refusals += 1;
    }
    // The next connection, ada's own key: refused before it is a session.
    let (out, source) = offered_through_a_relay("ada", port, ada);
    let client_said = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if out.status.success() {
        return Err(Unpenalised::LetIn(format!(
            "after {refusals} refusals ada was let in by the next connection: {client_said}"
        )));
    }
    let dropped = |line: &str| {
        dropped_for_its_penalty(line) && line.contains(&format!("from [10.0.2.2]:{source} "))
    };
    let said = machine
        .try_waiting_for(Timeout::Start.duration(), |said| {
            anew(said, &activated) && anew(said, &dropped)
        })
        .map_err(|unheard| {
            Unpenalised::Otherwise(format!(
                "after {refusals} refusals sshd did not say that it penalised 10.0.2.2 and \
                 refused ada's next connection, from port {source}, for it; ssh ended {}: \
                 {client_said}\n{}",
                out.status,
                tail(&plain(&unheard.said))
            ))
        })?;
    let console = plain(&said);
    let last = |what: &dyn Fn(&str) -> bool| {
        console
            .lines()
            .rev()
            .find(|line| what(line))
            .unwrap_or_default()
            .to_owned()
    };
    let (line, refused) = (last(&activated), last(&dropped));
    let seconds: u64 = line
        .split_once(ACTIVATED)
        .and_then(|(_, rest)| rest.split_whitespace().next()?.parse().ok())
        .ok_or_else(|| Unpenalised::Otherwise(format!("no seconds in {line:?}")))?;
    if !(penalties.refused_above < seconds
        && seconds <= penalties.most
        && seconds <= refusals * penalties.failed)
    {
        return Err(Unpenalised::Otherwise(format!(
            "{line:?}: not above {} seconds, within {} and within {refusals} refusals of {} \
             seconds each",
            penalties.refused_above, penalties.most, penalties.failed
        )));
    }
    Ok(format!(
        "after {refusals} refusals:\n{line}\n{refused}\nssh: {client_said}"
    ))
}

/// Requirement: REQ-LOGIN-178 (TR-03148-P's procedure TP.D.11.1:
/// authentication resists guessing). Technique: scenario with a breaker.
/// Oracle: sshd's own lines on the console -- that it penalises the
/// address, and that it refuses the next connection for it -- against
/// the penalties `sshd -T` read (`read`).
///
/// Keys the machine does not hold, `guessing`, offered as ada from the
/// host, one connection after another, until sshd penalises 10.0.2.2: it
/// says so, for seconds above its minimum, within its most and within
/// what the refusals cost; and the next connection from the address,
/// ada's own key, `ada`, is refused before it is a session, by sshd's own
/// line of it. Judged by sshd's words, never by the time refusals take: a
/// time judged in QEMU is liveness alone, and each refused connection
/// lengthens the penalty. At most four times as many guesses as the
/// minimum takes: the firewall's ceiling for SSH -- 30 new connections a
/// minute from an address, a burst of 5 (docs/modules/firewall.md) --
/// drops a SYN past it, which slirp sends again six seconds later
/// (`acceptance::login`'s `SYN_AGAIN`): it slows a guess and refuses
/// none, so every refusal here is sshd's, and sshd's penalty grows by
/// what a refusal costs less the seconds between two, at the firewall's
/// steadiest two seconds a refusal still three. That another address
/// still gets in (TP.D.11.2) QEMU's one host address cannot ask: the
/// measurement from many addresses is atomos-modules' oracle
/// `a_neighbour_s_silent_connections_from_many_addresses_make_sshd_refuse_an_administrator`,
/// and the accounting by address is held by the firewall's
/// `firewall:limit/*` claims.
///
/// Its breaker, `PerSourcePenalties no` read first and the running sshd
/// told (`sshd_told_first`, the claims' own): the same guesses penalise
/// nothing, and ada's next connection is let in. Asked last of the
/// machine: it leaves the host's address refused.
fn guessing_is_penalised(
    machine: &Machine,
    port: u16,
    root: &Path,
    guessing: &Path,
    ada: &Path,
    read: &str,
) {
    let (penalties, said) = Penalties::of(read);
    let guesses = 4 * penalties.refused_above.div_ceil(penalties.failed);
    let Breaker::Commands { breaks, mends } = sshd_told_first("PerSourcePenalties no\n") else {
        panic!("sshd's breaker is a breaker of commands");
    };
    told_and_restarted(machine, port, root, &breaks);
    let broken = guessed(machine, port, guessing, ada, penalties, guesses);
    let Err(Unpenalised::LetIn(let_in)) = &broken else {
        panic!(
            "with PerSourcePenalties no, the guesses are to be penalised nothing and ada let \
             in: {}",
            broken
                .as_ref()
                .map_or_else(Unpenalised::instead, String::clone)
        );
    };
    eprintln!("with PerSourcePenalties no: {let_in}");
    told_and_restarted(machine, port, root, &mends);
    let held = guessed(machine, port, guessing, ada, penalties, guesses)
        .unwrap_or_else(|why| panic!("guessing was not penalised ({said}): {}", why.instead()));
    eprintln!("sshd's penalty of the guesses ({said}):\n{held}");
}

/// The router's SSH as TR-03148-P's tester asks it, on `machine`, whose
/// sshd -- reached at `port` -- has every machine's policy, the ssh
/// module's: a refused and an admitted login on record (TP.D.28.1), and
/// then guessing penalised (TP.D.11.1), last, as it leaves the host's
/// address refused; `root`'s key reads the machine, `dora`'s is refused,
/// `ada`'s admitted, and `read` is what `sshd -T` said.
pub(super) fn asked_as_tr_03148_s_tester(
    machine: Machine,
    port: u16,
    (root, dora, ada): (&Path, &Path, &Path),
    read: &str,
) {
    sshd_records::a_refused_and_an_admitted_login_are_on_record(&machine, port, root, dora, ada);
    guessing_is_penalised(&machine, port, root, dora, ada, read);
    drop(machine);
}
