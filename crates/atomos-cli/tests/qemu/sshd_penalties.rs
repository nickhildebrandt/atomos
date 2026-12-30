// SPDX-License-Identifier: Apache-2.0

//! sshd's penalties of an address whose keys it refused, as the test of a
//! right held on a machine reads them after the refusals ([`super`]).

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use super::{Machine, logged_in_as, plain, tail};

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
    let (failed, refused_above) = (penalty("authfail"), penalty("min"));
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
    let activated = "srclimit_penalise: 10.0.2.2/32: activating ipv4 penalty of";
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
        console.matches(activated).count(),
        before.matches(activated).count(),
        "sshd activated a penalty of 10.0.2.2 with the refusals:\n{}",
        penalised.join("\n")
    );
    format!(
        "sshd -T persourcepenalties: {penalties}\nsshd's penalties of 10.0.2.2 this boot:\n{}",
        penalised.join("\n")
    )
}
