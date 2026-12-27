// SPDX-License-Identifier: Apache-2.0

//! Audits of what the machine serves: the SSH auditor of its SSH server
//! (roadmap M4.182), paced to what its firewall lets one client start, and
//! the TLS checker of a server by its name (Q-249) -- each this daemon run
//! again inside the namespace it asks from, `audit-ssh` and `audit-tls`,
//! and each finding something weak, nothing, or no audit at all.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use atomos_test_world::claim::Speaks;

use super::{PATIENCE, Prober, as_argument, itself};
use crate::answer::{Answer, Ran, output_within};

/// A TLS server an audit names, as `tls` writes one: its name, its port --
/// 443 where none is written -- and how it is met, by the server of the
/// machine's that port is: as a page on 443, with its headers asked; as the
/// clock's key exchange on 4460, `ntske/1` offered by ALPN as its clients
/// offer it (RFC 8915 section 4); bare on any other.
fn tls_target(target: &str) -> Option<(&str, u16, &'static str)> {
    let (name, port) = match target.rsplit_once(':') {
        Some((name, port)) => (name, port.parse::<u16>().ok().filter(|port| *port > 0)?),
        None => (target, 443),
    };
    let how = match port {
        443 => "page",
        4460 => "nts",
        _ => "bare",
    };
    Some((name, port, how))
}

/// What an audit answers, from whether it `should` find nothing and what it
/// found -- nothing, what it counts weak, or why it could not audit, which
/// fails either way -- of what was `asked`.
fn audit_answer(should: bool, found: Result<Option<String>, String>, asked: &str) -> Answer {
    match (should, found) {
        (true, Ok(None)) | (false, Ok(Some(_))) => Answer::Ok,
        (true, Ok(Some(found))) => Answer::Failed(found),
        (false, Ok(None)) => Answer::Failed(format!("the audit of {asked} found nothing")),
        (_, Err(why)) => Answer::Failed(why),
    }
}

impl Prober {
    /// Whether an auditor run from `network` against the machine's address
    /// on `on` -- the SSH auditor for `ssh`, the TLS checker for a site by
    /// its name, on 443, trusting the roots the prober has (Q-249) -- finds
    /// nothing weak, or, where not `should`, finds something. One that could
    /// not audit is neither.
    pub(super) fn audited_by(
        &self,
        (network, on): (&str, &str),
        target: &str,
        should: bool,
    ) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let found = match (target, tls_target(target)) {
            ("ssh", _) => ssh_found(&from.namespace, address),
            (_, Some((name, port, how))) => tls_found(
                &from.namespace,
                (address, port),
                name,
                self.roots().ok().as_deref().map(Path::new),
                how,
            )
            .map(|counted| (!counted.is_empty()).then(|| counted.join("; "))),
            (_, None) => Err(format!("not asked: {target:?} is no TLS server's name")),
        };
        audit_answer(
            should,
            found,
            &format!("{target} at {address} from {network}"),
        )
    }

    /// The TLS server for `name` on `port` at the machine's address on `on`,
    /// audited from `network` by the instance's root, met as what it
    /// `speaks` asks.
    /// Without the root it is audited all the same, but for its chain.
    pub(super) fn as_an_auditor(
        &self,
        (network, on): (&str, &str),
        name: &str,
        port: u16,
        speaks: Speaks,
    ) -> Answer {
        match self.approach(network, on) {
            Ok((from, address)) => tls_audited(
                &from.namespace,
                (address, port),
                name,
                self.instance_root().ok(),
                speaks.written(),
            ),
            Err(why) => Answer::Failed(format!("not asked: {why}")),
        }
    }
}

/// How many new SSH connections the machine's firewall lets one client start
/// a minute, and how many at once: the rate and burst of atomos-config's
/// `openings::SSH`, which the firewall's rule says as `30/minute burst 5
/// packets`. The prober may not depend on the build's crates (CONTRIBUTING
/// §5), so the two are data of its own, `data/ssh-per-minute` and
/// `data/ssh-burst`, compiled in; atomos-cli's `ssh_limit` test holds them
/// to that limit's (§5d rule 7).
const SSH_PER_MINUTE: u32 =
    match u32::from_str_radix(include_str!("../../data/ssh-per-minute").trim_ascii(), 10) {
        Ok(number) => number,
        Err(_) => panic!("data/ssh-per-minute holds no number"),
    };
/// See [`SSH_PER_MINUTE`].
const SSH_BURST: u32 =
    match u32::from_str_radix(include_str!("../../data/ssh-burst").trim_ascii(), 10) {
        Ok(number) => number,
        Err(_) => panic!("data/ssh-burst holds no number"),
    };

/// How long a client waits after an audit before it asks port 22 again: until
/// its bucket is full again, and two seconds more. A client's own claims are
/// asked one after another, but they all draw on its one bucket -- an audit
/// of `ssh-audit`'s, which opened four connections, and the claim after it
/// were six within two seconds from one address, and the sixth was dropped,
/// read as a port that does not answer (QA, 2026-12-09). The auditor opens
/// one; the claims before it may have taken the rest.
const AUDIT_REFILL: Duration =
    Duration::from_secs((SSH_BURST * 60).div_ceil(SSH_PER_MINUTE) as u64 + 2);

/// What the SSH auditor makes of the SSH server at `address`, asked from
/// inside `namespace` as a client meets it: held where it finds nothing.
pub(super) fn audited(namespace: &str, address: Ipv4Addr) -> Answer {
    match ssh_found(namespace, address) {
        Ok(None) => Answer::Ok,
        Ok(Some(found)) => Answer::Failed(found),
        Err(why) => Answer::Failed(why),
    }
}

/// `value`, once `pause` has passed: what a probe that must not be followed
/// at once hands on.
fn after_a_pause<T>(value: T, pause: Duration) -> T {
    #[expect(
        clippy::disallowed_methods,
        reason = "the client's share of the SSH server's connection limit let refill after an \
                  audit: the server's limiter says nothing of its state"
    )]
    std::thread::sleep(pause);
    value
}

/// What the SSH auditor finds of the SSH server at `address`, run inside
/// `namespace` as this daemon again (`audit-ssh`): nothing, or each
/// finding -- or why it could not audit. It then waits out
/// [`AUDIT_REFILL`], so that the client's next claim on port 22 finds the
/// connection the audit took given back.
fn ssh_found(namespace: &str, address: Ipv4Addr) -> Result<Option<String>, String> {
    let program = as_argument(&itself()?)?;
    let address = address.to_string();
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        &program,
        "audit-ssh",
        &address,
        "22",
    ];
    let ran = after_a_pause(output_within(&argv, PATIENCE), AUDIT_REFILL)?;
    checked_run(&ran, SSH_AUDITOR).map(|found| (!found.is_empty()).then(|| found.join("; ")))
}

/// How long the TLS checker is given for one server: a handful of
/// handshakes, each given ten seconds a step where the server keeps it
/// waiting -- well under a second where it answers.
const AUDITING: Duration = Duration::from_mins(3);

/// What the TLS checker finds of the server for `name` at `at`, asked from
/// inside `namespace` as a client meets it -- trusting `root`, the
/// instance's, where the prober holds it; met as `how` says, `page`,
/// `bare` or `nts` (Q-249): held where it found nothing.
fn tls_audited(
    namespace: &str,
    at: (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    how: &str,
) -> Answer {
    tls_answer(tls_found(namespace, at, name, root, how))
}

/// What the TLS checker's `found` answers: held where it found nothing,
/// failed with each finding, or with why it did not finish.
fn tls_answer(found: Result<Vec<String>, String>) -> Answer {
    match found {
        Ok(found) if found.is_empty() => Answer::Ok,
        Ok(found) => Answer::Failed(found.join("; ")),
        Err(why) => Answer::Failed(why),
    }
}

/// What the TLS checker finds of the server for `name` at `at`, run inside
/// `namespace` as this daemon again (`audit-tls`): each finding -- none
/// where it found none -- or why it did not finish.
fn tls_found(
    namespace: &str,
    (address, port): (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    how: &str,
) -> Result<Vec<String>, String> {
    let mut argv = vec![
        "ip".to_owned(),
        "netns".to_owned(),
        "exec".to_owned(),
        namespace.to_owned(),
        as_argument(&itself()?)?,
    ];
    argv.extend(audit_tls((address, port), name, root, how));
    let ran = output_within(
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
        AUDITING,
    )?;
    checked_run(&ran, TLS_CHECKER)
}

/// `audit-tls` and its arguments, as this daemon reads them
/// (`crate::tls::audit`): the address, the port, the name, the root to
/// trust -- `-` where none is held -- and how the server is met.
fn audit_tls(
    (address, port): (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    how: &str,
) -> [String; 6] {
    [
        "audit-tls".to_owned(),
        address.to_string(),
        port.to_string(),
        name.to_owned(),
        root.map_or_else(|| "-".to_owned(), |root| root.display().to_string()),
        how.to_owned(),
    ]
}

/// What the TLS checker is called where it says nothing it should.
const TLS_CHECKER: &str = "the TLS checker";

/// What the SSH auditor is called where it says nothing it should.
const SSH_AUDITOR: &str = "the SSH auditor";

/// What the auditor `called` said in its run `ran`, as findings
/// ([`checked`]): what it printed, and what it complained of as the run
/// says it ([`Ran::complained`]).
fn checked_run(ran: &Ran, called: &str) -> Result<Vec<String>, String> {
    checked(&ran.printed, ran.complained(), ran.worked, called)
}

/// What the auditor `called` so said, as findings: none where it `worked`.
/// Where it did not, each line it `printed` -- its findings, on its
/// standard output -- unless it `complained` of anything beside them, on
/// its standard error: why it did not audit, or that it could not even be
/// run, which fails a claim either way. Where it said nothing at all, that.
fn checked(
    printed: &str,
    complained: &str,
    worked: bool,
    called: &str,
) -> Result<Vec<String>, String> {
    let lines = |text: &str| -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    };
    if worked {
        return Ok(Vec::new());
    }
    if let Some(why) = lines(complained).into_iter().next() {
        return Err(why);
    }
    let found = lines(printed);
    if found.is_empty() {
        Err(format!("{called} found something and said nothing"))
    } else {
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::super::tests::{ON_LAB, beside_on_lab, standing_nowhere};
    use super::{
        SSH_AUDITOR, TLS_CHECKER, audit_answer, audit_tls, checked, checked_run, tls_answer,
        tls_target,
    };
    use crate::answer::{Answer, PATIENCE, output_within};

    /// Verifies: REQ-TEST-849. Technique: boundary. Oracle: specification.
    #[test]
    fn an_audit_waits_until_the_connections_it_took_are_given_back() {
        // One audit opens one connection, counted against a server; the
        // firewall gives one back every 60 / SSH_PER_MINUTE seconds. The
        // wait must outlast giving back the burst whole, whatever the
        // client's claims before the audit took of it.
        const AUDIT_CONNECTIONS: u32 = 1;
        const BACK_EVERY: u32 = 60 / super::SSH_PER_MINUTE;
        const {
            assert!(
                AUDIT_CONNECTIONS < super::SSH_BURST,
                "an audit fits the burst"
            );
        };
        const {
            assert!(
                super::AUDIT_REFILL.as_secs() > (super::SSH_BURST * BACK_EVERY) as u64,
                "the wait outlasts giving back the burst"
            );
        };
    }

    #[test]
    fn what_waits_is_handed_on_once_the_pause_has_passed() {
        let started = std::time::Instant::now();
        let pause = std::time::Duration::from_millis(20);
        assert_eq!(super::after_a_pause("answer", pause), "answer");
        assert!(started.elapsed() >= pause);
    }

    #[test]
    fn an_audited_tls_server_is_met_as_its_port_says() {
        assert_eq!(
            tls_target("gw.example.org"),
            Some(("gw.example.org", 443, "page"))
        );
        assert_eq!(
            tls_target("gw.example.org:4460"),
            Some(("gw.example.org", 4460, "nts"))
        );
        assert_eq!(
            tls_target("db.example.org:5432"),
            Some(("db.example.org", 5432, "bare"))
        );
        assert_eq!(
            tls_target("gw.example.org:8443"),
            Some(("gw.example.org", 8443, "bare"))
        );
        for none in [
            "gw.example.org:0",
            "gw.example.org:ntske",
            "gw.example.org:70000",
        ] {
            assert_eq!(tls_target(none), None, "{none}");
        }
    }

    #[test]
    fn an_audit_holds_where_it_finds_what_it_should_and_fails_where_it_cannot_audit() {
        let asked = "gw:4460 at 10.0.0.1 from office";
        let weak = || Ok(Some("TLS 1.2 is agreed".to_owned()));
        assert_eq!(audit_answer(true, Ok(None), asked), Answer::Ok);
        assert_eq!(audit_answer(false, weak(), asked), Answer::Ok);
        assert_eq!(
            audit_answer(true, weak(), asked),
            Answer::Failed("TLS 1.2 is agreed".to_owned())
        );
        assert_eq!(
            audit_answer(false, Ok(None), asked),
            Answer::Failed(format!("the audit of {asked} found nothing"))
        );
        for should in [true, false] {
            assert_eq!(
                audit_answer(should, Err("not asked: no route".to_owned()), asked),
                Answer::Failed("not asked: no route".to_owned())
            );
        }
    }

    /// Verifies: REQ-TEST-849. Technique: decision-table, fault-injection. Oracle: specification.
    #[test]
    fn what_an_auditor_prints_is_a_finding_a_line_unless_it_complained() {
        for called in [TLS_CHECKER, SSH_AUDITOR] {
            assert_eq!(checked("", "", true, called), Ok(Vec::new()));
        }
        let printed = "TLS 1.2 is agreed\n\nthe group ffdhe2048 is agreed\n";
        assert_eq!(
            checked(printed, "", false, TLS_CHECKER),
            Ok(vec![
                "TLS 1.2 is agreed".to_owned(),
                "the group ffdhe2048 is agreed".to_owned()
            ])
        );
        let printed = "(kex) curve25519-sha256: outside the cut, mlkem768x25519-sha256\n";
        assert_eq!(
            checked(printed, "", false, SSH_AUDITOR),
            Ok(vec![
                "(kex) curve25519-sha256: outside the cut, mlkem768x25519-sha256".to_owned()
            ])
        );
        assert_eq!(
            checked("", "", false, TLS_CHECKER),
            Err("the TLS checker found something and said nothing".to_owned())
        );
        assert_eq!(
            checked("", "\n", false, SSH_AUDITOR),
            Err("the SSH auditor found something and said nothing".to_owned())
        );
        // Why it did not audit, on its standard error.
        assert_eq!(
            checked(
                "",
                "audit-ssh: 10.0.0.1:22: the connection ended before its first packet\n",
                false,
                SSH_AUDITOR
            ),
            Err("audit-ssh: 10.0.0.1:22: the connection ended before its first packet".to_owned())
        );
        // A program that could not be run, or that broke off after a
        // finding, did not audit: no claim holds by it.
        assert_eq!(
            checked(
                "",
                "exec of \"/usr/bin/atomos-testd\" failed: No such file or directory\n",
                false,
                SSH_AUDITOR
            ),
            Err("exec of \"/usr/bin/atomos-testd\" failed: No such file or directory".to_owned())
        );
        let printed = "TLS 1.2 is agreed\n";
        assert_eq!(
            checked(
                printed,
                "thread 'main' panicked at src/tls.rs:1:1\n",
                false,
                TLS_CHECKER
            ),
            Err("thread 'main' panicked at src/tls.rs:1:1".to_owned())
        );
    }

    /// Verifies: REQ-TEST-849. Technique: partition. Oracle: observation.
    #[test]
    fn a_run_is_judged_by_what_it_printed_apart_from_what_it_complained_of() {
        let ran = |argv: &[&str]| output_within(argv, PATIENCE).expect("it ran");
        // It passed: nothing is found, whatever it printed.
        assert_eq!(
            checked_run(&ran(&["ls", "-d", "/"]), SSH_AUDITOR),
            Ok(Vec::new())
        );
        // It failed and printed alone: what it printed is the finding.
        assert_eq!(
            checked_run(&ran(&["grep", "-c", "x", "/dev/null"]), SSH_AUDITOR),
            Ok(vec!["0".to_owned()])
        );
        // It printed and complained: the complaint, never a finding.
        let why = checked_run(&ran(&["ls", "-d", "/", "/atomos-nowhere"]), TLS_CHECKER)
            .expect_err("it complained");
        assert!(
            why.starts_with("ls: ") && why.contains("/atomos-nowhere"),
            "{why}"
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-249, an audit is asked from a network the prober stands on, of an SSH server or a TLS
    /// server by its name.
    ///
    /// The cases: no wire on the network, a target that is neither.
    ///
    /// Decided by: the claim is not asked, and says why.
    #[test]
    fn an_audit_that_cannot_be_asked_says_why_whatever_it_should_find() {
        for should in [true, false] {
            assert_eq!(
                standing_nowhere().audited_by(("lab", "lab"), "ssh", should),
                Answer::Failed("not asked: no wire is on lab".to_owned())
            );
            assert_eq!(
                beside_on_lab().audited_by(("lab", "lab"), "gw.example.org:0", should),
                Answer::Failed(
                    "not asked: \"gw.example.org:0\" is no TLS server's name".to_owned()
                )
            );
        }
    }

    /// Verifies: REQ-TEST-849. Technique: partition. Oracle: specification.
    ///
    /// Q-249, the TLS checker passes a server where it found nothing.
    ///
    /// The cases: nothing found, findings, no audit.
    ///
    /// Decided by: the claim's verdict.
    #[test]
    fn the_tls_checker_holds_where_it_found_nothing_and_fails_with_each_finding() {
        assert_eq!(tls_answer(Ok(Vec::new())), Answer::Ok);
        assert_eq!(
            tls_answer(Ok(vec![
                "TLS 1.2 is agreed".to_owned(),
                "the group ffdhe2048 is agreed".to_owned()
            ])),
            Answer::Failed("TLS 1.2 is agreed; the group ffdhe2048 is agreed".to_owned())
        );
        assert_eq!(
            tls_answer(Err(
                "audit-tls: 10.9.0.20:x is no address and port".to_owned()
            )),
            Answer::Failed("audit-tls: 10.9.0.20:x is no address and port".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-249, the TLS checker trusts the instance's root where the prober holds it, and audits
    /// without one otherwise.
    ///
    /// The cases: a root, none.
    ///
    /// Decided by: what `audit-tls` reads (src/tls.rs, `audit`): address, port, name, root or
    /// `-`, and how the server is met.
    #[test]
    fn the_tls_checker_is_told_the_root_it_trusts_or_none() {
        let at = (ON_LAB, 4460);
        assert_eq!(
            audit_tls(at, "gw.example.org", None, "nts"),
            [
                "audit-tls",
                "10.9.0.20",
                "4460",
                "gw.example.org",
                "-",
                "nts"
            ]
            .map(str::to_owned)
        );
        assert_eq!(
            audit_tls(
                at,
                "gw.example.org",
                Some(Path::new("/run/atomos-probe/root.pem")),
                "page"
            ),
            [
                "audit-tls",
                "10.9.0.20",
                "4460",
                "gw.example.org",
                "/run/atomos-probe/root.pem",
                "page"
            ]
            .map(str::to_owned)
        );
    }
}
