// SPDX-License-Identifier: Apache-2.0

//! Audits of what the machine serves: the SSH auditor of its SSH server
//! (roadmap M4.182), paced to what its firewall lets one client start, and
//! the TLS checker of a server by its name (Q-249) -- each this daemon run
//! again inside the namespace it asks from, `audit-ssh` and `audit-tls`,
//! and each finding something weak, nothing, or no audit at all.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use atomos_uri::{Authority, Host};

use super::{PATIENCE, Prober, again, itself};
use crate::answer::{Answer, Ran, Said, content, output_within};

/// A TLS server an audit names, as `tls` writes one, read by atomos-uri's
/// one reader of an authority: its name -- or an IPv4 address; never an
/// IPv6 one -- its port, 443 where none is written and never 0, and how it
/// is met, by the server of the machine's that port is: as a page on 443,
/// with its headers asked; as the clock's key exchange on 4460, `ntske/1`
/// offered by ALPN as its clients offer it (RFC 8915 section 4); bare on
/// any other.
fn tls_target(target: &str) -> Option<(String, u16, &'static str)> {
    let authority = Authority::read(target)
        .ok()
        .filter(|authority| authority.userinfo().is_none())?;
    let name = match authority.host()? {
        Host::Name(name) => name.to_string(),
        Host::V4(address) => address.to_string(),
        Host::V6(_) => return None,
    };
    let port = authority.port().unwrap_or(443);
    let how = match port {
        0 => return None,
        443 => "page",
        4460 => "nts",
        _ => "bare",
    };
    Some((name, port, how))
}

/// What an audit that finished came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Audit {
    /// Nothing weak: all the auditor said of the server, by its digest.
    Clean(Said),
    /// Something weak: what it found, a finding a line, `; ` between them.
    Weak(String),
}

/// What an audit answers, from whether it `should` find nothing and what it
/// came to -- nothing, what it counts weak, or why it could not audit, which
/// fails either way -- of what was `asked`. Where it held, its raw answer is
/// what the auditor said: all of it where it found nothing, its findings
/// where it found something; both by their digest, as content.
fn audit_answer(should: bool, found: Result<Audit, String>, asked: &str) -> Answer {
    match (should, found) {
        (true, found) => clean_held(found),
        (false, Ok(Audit::Weak(found))) => Answer::Ok(content(found)),
        (false, Ok(Audit::Clean(_))) => {
            Answer::Failed(format!("the audit of {asked} found nothing"))
        }
        (false, Err(why)) => Answer::Failed(why),
    }
}

/// What an audit that should find nothing answers, from what it `found`:
/// held where it found nothing, its raw answer all the auditor said; failed
/// with what it counts weak, or why it could not audit.
fn clean_held(found: Result<Audit, String>) -> Answer {
    match found {
        Ok(Audit::Clean(said)) => Answer::Ok(said),
        Ok(Audit::Weak(found)) => Answer::Failed(found),
        Err(why) => Answer::Failed(why),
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
            // A site of the machine's reads no declared exception.
            (_, Some((name, port, how))) => tls_found(
                &from.namespace,
                (address, port),
                &name,
                self.roots().ok().as_deref().map(Path::new),
                (how, "strict"),
            ),
            (_, None) => Err(format!("not asked: {target:?} is no TLS server's name")),
        };
        audit_answer(
            should,
            found,
            &format!("{target} at {address} from {network}"),
        )
    }

    /// The TLS server for `name` on `port` at the machine's address on `on`,
    /// audited from `network` by the instance's root, met as `how` says.
    /// Without the root it is audited all the same, but for its chain.
    pub(super) fn as_an_auditor(
        &self,
        (network, on): (&str, &str),
        name: &str,
        port: &str,
        how: (&str, &str),
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let Ok(port) = port.parse::<u16>() else {
            return unasked(format!("{port:?} is no port"));
        };
        match self.approach(network, on) {
            Ok((from, address)) => tls_audited(
                &from.namespace,
                (address, port),
                name,
                self.instance_root().ok(),
                how,
            ),
            Err(why) => unasked(why),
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
/// inside `namespace` as a client meets it: held where it finds nothing,
/// its raw answer all the auditor said, by its digest.
pub(super) fn audited(namespace: &str, address: Ipv4Addr) -> Answer {
    clean_held(ssh_found(namespace, address))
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
/// `namespace` as this daemon again (`audit-ssh`): its findings, or all it
/// said where it found none -- or why it could not audit. It then waits out
/// [`AUDIT_REFILL`], so that the client's next claim on port 22 finds the
/// connection the audit took given back.
fn ssh_found(namespace: &str, address: Ipv4Addr) -> Result<Audit, String> {
    let argv = again(
        namespace,
        &itself()?,
        ("audit-ssh", &[&address.to_string(), "22"]),
    );
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let ran = after_a_pause(output_within(&argv, PATIENCE), AUDIT_REFILL)?;
    checked_run(&ran, SSH_AUDITOR)
}

/// How long the TLS checker is given for one server: a handful of
/// handshakes, each given ten seconds a step where the server keeps it
/// waiting -- well under a second where it answers.
const AUDITING: Duration = Duration::from_mins(3);

/// What the TLS checker finds of the server for `name` at `at`, asked from
/// inside `namespace` as a client meets it -- trusting `root`, the
/// instance's, where the prober holds it; met as `how` says, `page`,
/// `bare` or `nts`, and `excepted` or `strict` as the project's declared
/// exception for the name says (Q-249, D-20261227-2253-12): held where it
/// found nothing.
fn tls_audited(
    namespace: &str,
    at: (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    how: (&str, &str),
) -> Answer {
    clean_held(tls_found(namespace, at, name, root, how))
}

/// What the TLS checker finds of the server for `name` at `at`, run inside
/// `namespace` as this daemon again (`audit-tls`): its findings, or all it
/// said where it found none -- or why it did not finish.
fn tls_found(
    namespace: &str,
    (address, port): (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    (how, excepted): (&str, &str),
) -> Result<Audit, String> {
    let (address, port) = (address.to_string(), port.to_string());
    let root = root.map_or_else(|| "-".to_owned(), |root| root.display().to_string());
    let argv = again(
        namespace,
        &itself()?,
        ("audit-tls", &[&address, &port, name, &root, how, excepted]),
    );
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let ran = output_within(&argv, AUDITING)?;
    checked_run(&ran, TLS_CHECKER)
}

/// What the TLS checker is called where it says nothing it should.
const TLS_CHECKER: &str = "the TLS checker";

/// What the SSH auditor is called where it says nothing it should.
const SSH_AUDITOR: &str = "the SSH auditor";

/// What the auditor `called` said in its run `ran`, as what its audit came
/// to ([`checked`]): what it printed, and what it complained of as the run
/// says it ([`Ran::complained`]).
fn checked_run(ran: &Ran, called: &str) -> Result<Audit, String> {
    checked(&ran.printed, ran.complained(), ran.worked, called)
}

/// What the auditor `called` so said, as what its audit came to: nothing
/// weak where it `worked`, all it `printed`, by its digest, the raw answer.
/// Where it did not, each line it printed -- its findings, on its standard
/// output, `; ` between them -- unless it `complained` of anything beside
/// them, on its standard error: why it did not audit, or that it could not
/// even be run, which fails a claim either way. Where it said nothing at
/// all, that.
fn checked(printed: &str, complained: &str, worked: bool, called: &str) -> Result<Audit, String> {
    let lines = |text: &str| -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    };
    if worked {
        return Ok(Audit::Clean(content(printed)));
    }
    if let Some(why) = lines(complained).into_iter().next() {
        return Err(why);
    }
    let found = lines(printed);
    if found.is_empty() {
        Err(format!("{called} found something and said nothing"))
    } else {
        Ok(Audit::Weak(found.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Audit, SSH_AUDITOR, TLS_CHECKER, audit_answer, checked, checked_run, clean_held, tls_target,
    };
    use crate::answer::{Answer, PATIENCE, content, output_within};

    /// Verifies: M0.268 (a passing claim keeps its evidence), `tls-audited`
    /// (Q-249). Technique: equivalence partitions of what the TLS checker
    /// came to -- nothing weak, something, no audit. Oracle:
    /// docs/boot/testd.md ("What it says") -- a held audit carries all the
    /// checker said, by its digest; a failed one its findings or why it did
    /// not finish.
    #[test]
    fn a_tls_audit_that_finds_nothing_holds_with_all_the_checker_said() {
        let said = content("gw.example.org:443 met as a page: nothing weak\n");
        assert_eq!(clean_held(Ok(Audit::Clean(said.clone()))), Answer::Ok(said));
        assert_eq!(
            clean_held(Ok(Audit::Weak("TLS 1.2 is agreed".to_owned()))),
            Answer::Failed("TLS 1.2 is agreed".to_owned())
        );
        assert_eq!(
            clean_held(Err(
                "audit-tls: 10.0.0.1:x is no address and port".to_owned()
            )),
            Answer::Failed("audit-tls: 10.0.0.1:x is no address and port".to_owned())
        );
    }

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
        for (target, name, port, how) in [
            ("gw.example.org", "gw.example.org", 443, "page"),
            ("GW.example.org.:", "gw.example.org", 443, "page"),
            ("gw.example.org:4460", "gw.example.org", 4460, "nts"),
            ("db.example.org:5432", "db.example.org", 5432, "bare"),
            ("gw.example.org:8443", "gw.example.org", 8443, "bare"),
            ("192.0.2.7:8443", "192.0.2.7", 8443, "bare"),
        ] {
            assert_eq!(
                tls_target(target),
                Some((name.to_owned(), port, how)),
                "{target}"
            );
        }
        for none in [
            "gw.example.org:0",
            "gw.example.org:ntske",
            "gw.example.org:70000",
            "",
            "user@gw.example.org",
            // An IPv6 literal, read as one whatever its port: no name.
            "[2001:db8::1]:8443",
            "2001:db8::1",
        ] {
            assert_eq!(tls_target(none), None, "{none}");
        }
    }

    #[test]
    fn an_audit_holds_where_it_finds_what_it_should_and_fails_where_it_cannot_audit() {
        let asked = "gw:4460 at 10.0.0.1 from office";
        let weak = || Ok(Audit::Weak("TLS 1.2 is agreed".to_owned()));
        // What the auditor said where it found nothing is the raw answer
        // as it came.
        let printed = content("gw.example.org:443 met as a page: nothing weak\n");
        let clean = || Ok(Audit::Clean(printed.clone()));
        assert_eq!(
            audit_answer(true, clean(), asked),
            Answer::Ok(printed.clone())
        );
        assert_eq!(
            audit_answer(false, weak(), asked),
            Answer::Ok(content("TLS 1.2 is agreed"))
        );
        assert_eq!(
            audit_answer(true, weak(), asked),
            Answer::Failed("TLS 1.2 is agreed".to_owned())
        );
        assert_eq!(
            audit_answer(false, clean(), asked),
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
        // Where it passed, all it printed is the raw answer, by its digest.
        for called in [TLS_CHECKER, SSH_AUDITOR] {
            assert_eq!(checked("", "", true, called), Ok(Audit::Clean(content(""))));
        }
        assert_eq!(
            checked(
                "gw.example.org:443 met as a page: nothing weak\n",
                "",
                true,
                TLS_CHECKER
            ),
            Ok(Audit::Clean(content(
                "gw.example.org:443 met as a page: nothing weak\n"
            )))
        );
        let printed = "TLS 1.2 is agreed\n\nthe group ffdhe2048 is agreed\n";
        assert_eq!(
            checked(printed, "", false, TLS_CHECKER),
            Ok(Audit::Weak(
                "TLS 1.2 is agreed; the group ffdhe2048 is agreed".to_owned()
            ))
        );
        let printed = "(kex) curve25519-sha256: outside the cut, mlkem768x25519-sha256\n";
        assert_eq!(
            checked(printed, "", false, SSH_AUDITOR),
            Ok(Audit::Weak(
                "(kex) curve25519-sha256: outside the cut, mlkem768x25519-sha256".to_owned()
            ))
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
        // It passed: nothing is found, whatever it printed, which is its
        // raw answer.
        assert_eq!(
            checked_run(&ran(&["ls", "-d", "/"]), SSH_AUDITOR),
            Ok(Audit::Clean(content("/\n")))
        );
        // It failed and printed alone: what it printed is the finding.
        assert_eq!(
            checked_run(&ran(&["grep", "-c", "x", "/dev/null"]), SSH_AUDITOR),
            Ok(Audit::Weak("0".to_owned()))
        );
        // It printed and complained: the complaint, never a finding.
        let why = checked_run(&ran(&["ls", "-d", "/", "/atomos-nowhere"]), TLS_CHECKER)
            .expect_err("it complained");
        assert!(
            why.starts_with("ls: ") && why.contains("/atomos-nowhere"),
            "{why}"
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (each auditor, a root
    /// trusted and none, the classical key agreement excepted and not).
    /// Oracle: specification (the daemon's tree reads
    /// each as the auditor meant).
    #[test]
    fn each_auditor_is_started_as_the_daemon_s_tree_reads_it() {
        for (command, words) in [
            ("audit-ssh", &["10.0.0.1", "22"][..]),
            (
                "audit-tls",
                &["10.0.0.1", "443", "site.test", "-", "page", "strict"],
            ),
            (
                "audit-tls",
                &["10.0.0.1", "4460", "time.test", "/r.pem", "nts", "excepted"],
            ),
        ] {
            let argv = crate::probe::again("probe0", "/testd", (command, words));
            assert_eq!(crate::program::tests::reached(&argv, "/testd"), [command]);
        }
    }
}
