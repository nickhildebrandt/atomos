// SPDX-License-Identifier: Apache-2.0

//! Audits of what the machine serves (Q-249): `ssh-audit` of its SSH server,
//! paced to what its firewall lets one client start, and the TLS checker of a
//! server by its name -- each finding something weak, nothing, or no audit at
//! all.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use super::{PATIENCE, Prober, itself};
use crate::answer::{Answer, Said, content, output_within};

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
    /// on `on` -- `ssh-audit` for `ssh`, the TLS checker for a site by its
    /// name, on 443, trusting the roots the prober has (Q-249) -- finds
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
            ("ssh", _) => ssh_found(audited(&from.namespace, address)),
            (_, Some((name, port, how))) => tls_found(
                &from.namespace,
                (address, port),
                name,
                self.roots().ok().as_deref().map(Path::new),
                how,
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
        how: &str,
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
/// asked one after another, but they all draw on its one bucket -- an audit,
/// which opens four connections, and the claim after it were six within two
/// seconds from one address, and the sixth was dropped, read as a port that
/// does not answer (QA, 2026-12-09).
const AUDIT_REFILL: Duration =
    Duration::from_secs((SSH_BURST * 60).div_ceil(SSH_PER_MINUTE) as u64 + 2);

/// What `ssh-audit` makes of the SSH server at `address`, asked from inside
/// `namespace` as a client meets it: held when it fails and warns about
/// nothing, which it says by its exit status. It then waits out
/// [`AUDIT_REFILL`], so that the client's next claim on port 22 finds the
/// connections the audit took given back.
pub(super) fn audited(namespace: &str, address: Ipv4Addr) -> Answer {
    let target = address.to_string();
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        "ssh-audit",
        "--no-colors",
        "--batch",
        "--timeout=20",
        "--port=22",
        &target,
    ];
    let ran = after_a_pause(output_within(&argv, PATIENCE), AUDIT_REFILL);
    let ran = ran
        .as_ref()
        .map(|ran| (ran.worked, ran.printed.as_str(), ran.said.as_str()))
        .map_err(String::as_str);
    ssh_audit_answer(ran)
}

/// What `ssh-audit` answers, by what it did: whether it `worked` -- passed,
/// warning about nothing -- what it `printed`, which is the raw answer where
/// it passed, by its digest, and all it `said`, whose findings are the
/// failure where it did not ([`findings`]); or why it could not be run.
fn ssh_audit_answer(ran: Result<(bool, &str, &str), &str>) -> Answer {
    match ran {
        Ok((true, printed, _)) => Answer::Ok(content(printed)),
        Ok((false, _, said)) => Answer::Failed(findings(said)),
        Err(why) => Answer::Failed(why.to_owned()),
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

/// What `ssh-audit` found of an SSH server, by what it answered
/// ([`audited`]): nothing, or what it marked -- or, where it marked nothing
/// and did not pass either, why it could not audit.
fn ssh_found(answered: Answer) -> Result<Audit, String> {
    match answered {
        Answer::Ok(printed) => Ok(Audit::Clean(printed)),
        Answer::Failed(found) if found.contains("[fail]") || found.contains("[warn]") => {
            Ok(Audit::Weak(found))
        }
        Answer::Failed(why) => Err(why),
        other => Err(format!("ssh-audit: {}", other.detail())),
    }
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
    how: &str,
) -> Result<Audit, String> {
    let program = itself()?;
    let (address, port) = (address.to_string(), port.to_string());
    let root = root.map_or_else(|| "-".to_owned(), |root| root.display().to_string());
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        &program,
        "audit-tls",
        &address,
        &port,
        name,
        &root,
        how,
    ];
    let ran = output_within(&argv, AUDITING)?;
    checked(&ran.said, ran.worked)
}

/// What the TLS checker came to, by all it `said`: nothing where it
/// `worked`, all it said, by its digest, the raw answer; its findings where
/// it did not, a line each, `; ` between them -- and where it said nothing,
/// or not a finding, why it did not finish.
fn checked(said: &str, worked: bool) -> Result<Audit, String> {
    let lines: Vec<String> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    match lines.first() {
        _ if worked => Ok(Audit::Clean(content(said))),
        None => Err("the TLS checker found something and said nothing".to_owned()),
        Some(line) if line.starts_with("audit-tls: ") => Err(line.clone()),
        Some(_) => Ok(Audit::Weak(lines.join("; "))),
    }
}

/// What an audit found, from what `ssh-audit --batch` said: every line it
/// marks as failed or warned about -- or, where it marked none, as when it
/// could not connect, the last thing it said.
pub(crate) fn findings(said: &str) -> String {
    let mut lines = said.lines().map(str::trim).filter(|line| !line.is_empty());
    let marked: Vec<&str> = lines
        .clone()
        .filter(|line| line.contains("[fail]") || line.contains("[warn]"))
        .collect();
    if marked.is_empty() {
        lines.next_back().map_or_else(
            || "ssh-audit found something and said nothing".to_owned(),
            |last| format!("ssh-audit: {last}"),
        )
    } else {
        marked.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Audit, audit_answer, checked, clean_held, findings, ssh_audit_answer, ssh_found, tls_target,
    };
    use crate::answer::{Answer, content};

    /// Verifies: M0.268 (a passing claim keeps its evidence), `ssh-audited`
    /// and `audited` of `ssh` (Q-249). Technique: equivalence partitions of
    /// what `ssh-audit --batch` did -- passed, marked something, marked
    /// nothing and failed, could not be run -- and of what its answer comes
    /// to as an audit. Oracle: docs/boot/testd.md ("What it says") -- a
    /// passed audit carries all it printed, by its digest; a failed one its
    /// findings; ssh-audit's exit status, 0 where it warns about nothing.
    #[test]
    fn an_ssh_audit_that_passed_keeps_what_it_printed_and_one_that_did_not_its_findings() {
        let printed = "(gen) banner: SSH-2.0-OpenSSH_10.0p2\n";
        let marked = "(gen) banner: SSH-2.0-OpenSSH_10.0p2\n\
                      (kex) curve25519-sha256 -- [warn] does not provide protection against \
                      post-quantum attacks\n";
        assert_eq!(
            ssh_audit_answer(Ok((true, printed, printed))),
            Answer::Ok(content(printed))
        );
        let weak = ssh_audit_answer(Ok((false, marked, marked)));
        assert_eq!(
            weak,
            Answer::Failed(
                "(kex) curve25519-sha256 -- [warn] does not provide protection against \
                 post-quantum attacks"
                    .to_owned()
            )
        );
        let unconnected = ssh_audit_answer(Ok((false, "", "cannot connect to 10.0.0.1 port 22\n")));
        assert_eq!(
            unconnected,
            Answer::Failed("ssh-audit: cannot connect to 10.0.0.1 port 22".to_owned())
        );
        let unrun = ssh_audit_answer(Err("ip could not be run: No such file or directory"));
        assert_eq!(
            unrun,
            Answer::Failed("ip could not be run: No such file or directory".to_owned())
        );

        // As an audit: clean where it passed, weak where it marked
        // something, and otherwise why it could not audit.
        assert_eq!(
            ssh_found(ssh_audit_answer(Ok((true, printed, printed)))),
            Ok(Audit::Clean(content(printed)))
        );
        assert_eq!(
            ssh_found(weak),
            Ok(Audit::Weak(
                "(kex) curve25519-sha256 -- [warn] does not provide protection against \
                 post-quantum attacks"
                    .to_owned()
            ))
        );
        assert_eq!(
            ssh_found(Answer::Failed(
                "(key) ssh-rsa -- [fail] using SHA-1".to_owned()
            )),
            Ok(Audit::Weak(
                "(key) ssh-rsa -- [fail] using SHA-1".to_owned()
            ))
        );
        assert_eq!(
            ssh_found(unconnected),
            Err("ssh-audit: cannot connect to 10.0.0.1 port 22".to_owned())
        );
        assert_eq!(
            ssh_found(Answer::Elsewhere("asked from a network")),
            Err("ssh-audit: asked from a network".to_owned())
        );
    }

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

    #[test]
    fn an_audit_waits_until_the_connections_it_took_are_given_back() {
        // One `ssh-audit --batch` run opens four connections, counted against
        // a server; the firewall gives one back every 60 / SSH_PER_MINUTE
        // seconds. The wait must outlast giving all of them back.
        const AUDIT_CONNECTIONS: u32 = 4;
        const BACK_EVERY: u32 = 60 / super::SSH_PER_MINUTE;
        const {
            assert!(
                AUDIT_CONNECTIONS < super::SSH_BURST,
                "an audit fits the burst"
            );
        };
        const {
            assert!(
                super::AUDIT_REFILL.as_secs() > (AUDIT_CONNECTIONS * BACK_EVERY) as u64,
                "the wait outlasts giving back what the audit took"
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
        let weak = || Ok(Audit::Weak("TLS 1.2 is agreed".to_owned()));
        // What the auditor said where it found nothing is the raw answer
        // as it came.
        let printed = content("(gen) banner: SSH-2.0-OpenSSH_10.0p2\n");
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

    #[test]
    fn an_audit_says_what_it_warned_about_and_nothing_it_only_noted() {
        // As ssh-audit printed it, --batch --no-colors, for an sshd before
        // the cut: two key exchanges it warns about among what it notes.
        let said = "(gen) banner: SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4\n\
            (kex) sntrup761x25519-sha512@openssh.com -- [info] available since OpenSSH 8.5\n\
            (kex) curve25519-sha256 -- [warn] does not provide protection against \
            post-quantum attacks\n\
            \x20                       `- [info] available since OpenSSH 7.4, Dropbear SSH 2018.76\n\
            (kex) curve25519-sha256@libssh.org -- [warn] does not provide protection against \
            post-quantum attacks\n\
            (key) ssh-ed25519 -- [info] available since OpenSSH 6.5, Dropbear SSH 2020.79\n\
            (rec) -curve25519-sha256-- kex algorithm to remove \n";
        assert_eq!(
            findings(said),
            "(kex) curve25519-sha256 -- [warn] does not provide protection against post-quantum \
             attacks; (kex) curve25519-sha256@libssh.org -- [warn] does not provide protection \
             against post-quantum attacks"
        );
        assert!(
            findings("(key) ssh-rsa -- [fail] using broken SHA-1 hash algorithm\n")
                .contains("[fail]")
        );
        // One that marked nothing, as when it could not connect, says its last.
        assert_eq!(
            findings("\n(gen) banner: x\ncannot connect to 10.0.0.1 port 22\n\n"),
            "ssh-audit: cannot connect to 10.0.0.1 port 22"
        );
        assert_eq!(findings(""), "ssh-audit found something and said nothing");
    }

    #[test]
    fn what_the_tls_checker_says_is_a_finding_a_line_unless_it_could_not_ask() {
        // Where it passed, all it said is the raw answer, by its digest.
        assert_eq!(checked("", true), Ok(Audit::Clean(content(""))));
        assert_eq!(
            checked("gw.example.org:443 met as a page: nothing weak\n", true),
            Ok(Audit::Clean(content(
                "gw.example.org:443 met as a page: nothing weak\n"
            )))
        );
        assert_eq!(
            checked(
                "TLS 1.2 is agreed\n\nthe group ffdhe2048 is agreed\n",
                false
            ),
            Ok(Audit::Weak(
                "TLS 1.2 is agreed; the group ffdhe2048 is agreed".to_owned()
            ))
        );
        assert_eq!(
            checked("", false),
            Err("the TLS checker found something and said nothing".to_owned())
        );
        assert_eq!(
            checked("audit-tls: 10.0.0.1:x is no address and port\n", false),
            Err("audit-tls: 10.0.0.1:x is no address and port".to_owned())
        );
    }
}
