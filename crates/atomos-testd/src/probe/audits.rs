// SPDX-License-Identifier: Apache-2.0

//! Audits of what the machine serves (Q-249): `ssh-audit` of its SSH server,
//! paced to what its firewall lets one client start, and the TLS checker of a
//! server by its name -- each finding something weak, nothing, or no audit at
//! all.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use atomos_test_world::answer::{Answer, Verdict as _};
use atomos_test_world::claim::Speaks;

use super::{PATIENCE, Prober, as_argument, itself};
use crate::answer::output_within;

/// A TLS server an audit names, as `tls` writes one: its name, its port --
/// 443 where none is written -- and how it is met, by the server of the
/// machine's that port is: as a page on 443, with its headers asked; as the
/// clock's key exchange on 4460, its key held to X25519 (decision 0066);
/// bare on any other.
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
    /// audited from `network` by the instance's root, met as `how` says.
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
                speaks.word(),
            ),
            Err(why) => Answer::Failed(format!("not asked: {why}")),
        }
    }
}

/// How many new SSH connections the machine's firewall lets one client start
/// a minute, and how many at once: the firewall module's `SSH_PER_MINUTE` and
/// `SSH_BURST`, which its rule says as `30/minute burst 5 packets`. The prober
/// may not depend on the firewall module (CONTRIBUTING §5), so the two are
/// data of its own, `data/ssh-per-minute` and `data/ssh-burst`, compiled in;
/// atomos-cli's `ssh_limit` test holds them to that module's (§5d rule 7).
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
    match after_a_pause(output_within(&argv, PATIENCE), AUDIT_REFILL) {
        Ok(ran) => ssh_audited(ran.worked, &ran.said),
        Err(why) => Answer::Failed(why),
    }
}

/// What `ssh-audit --batch` made of a server, from whether it `worked` --
/// it exits 0 where it marked nothing failed or warned about -- and what it
/// `said`: held, or what it found ([`findings`]).
fn ssh_audited(worked: bool, said: &str) -> Answer {
    if worked {
        Answer::Ok
    } else {
        Answer::Failed(findings(said))
    }
}

/// `value`, once `pause` has passed: what a probe that must not be followed
/// at once hands on.
fn after_a_pause<T>(value: T, pause: Duration) -> T {
    std::thread::sleep(pause);
    value
}

/// What `ssh-audit` finds of the SSH server at `address`, asked from inside
/// `namespace`: nothing, or what it marked -- or, where it marked nothing
/// and did not pass either, why it could not audit.
fn ssh_found(namespace: &str, address: Ipv4Addr) -> Result<Option<String>, String> {
    ssh_verdict(audited(namespace, address))
}

/// What an audit's `answer` ([`audited`]) found: nothing where it held,
/// what `ssh-audit` marked failed or warned about, or -- where it marked
/// nothing and failed all the same, or answered otherwise -- why it could
/// not audit.
fn ssh_verdict(answer: Answer) -> Result<Option<String>, String> {
    match answer {
        Answer::Ok => Ok(None),
        Answer::Failed(found) if found.contains("[fail]") || found.contains("[warn]") => {
            Ok(Some(found))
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
    checked(&ran.said, ran.worked)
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

/// What the TLS checker said, as findings: none where it `worked`, a line
/// each where it did not -- and where it said nothing, or not a finding,
/// why it did not finish.
fn checked(said: &str, worked: bool) -> Result<Vec<String>, String> {
    let lines: Vec<String> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    match lines.first() {
        _ if worked => Ok(Vec::new()),
        None => Err("the TLS checker found something and said nothing".to_owned()),
        Some(line) if line.starts_with("audit-tls: ") => Err(line.clone()),
        Some(_) => Ok(lines),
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
    use std::path::Path;

    use atomos_test_world::answer::Answer;

    use super::super::ssh::tests::{ON_LAB, beside_on_lab};
    use super::super::tests::standing_nowhere;
    use super::{
        audit_answer, audit_tls, checked, findings, ssh_audited, ssh_verdict, tls_answer,
        tls_target,
    };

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
        assert_eq!(checked("", true), Ok(Vec::new()));
        assert_eq!(
            checked(
                "TLS 1.2 is agreed\n\nthe group ffdhe2048 is agreed\n",
                false
            ),
            Ok(vec![
                "TLS 1.2 is agreed".to_owned(),
                "the group ffdhe2048 is agreed".to_owned()
            ])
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

    /// Technique: decision-table. Oracle: specification.
    ///
    /// Q-249, `ssh-audit --batch` passes a server where it exits 0, having marked nothing
    /// failed or warned about (ssh-audit's README, "exit codes").
    ///
    /// The cases: its status, what it said.
    ///
    /// Decided by: its exit status, and what `findings` reads of it.
    #[test]
    fn ssh_audit_holds_where_it_exits_well_and_says_its_marks_where_not() {
        assert_eq!(
            ssh_audited(true, "(gen) banner: SSH-2.0-OpenSSH_10.0\n"),
            Answer::Ok
        );
        let warned = "(kex) curve25519-sha256 -- [warn] does not provide protection against \
                      post-quantum attacks\n";
        assert_eq!(
            ssh_audited(false, warned),
            Answer::Failed(
                "(kex) curve25519-sha256 -- [warn] does not provide protection against \
                 post-quantum attacks"
                    .to_owned()
            )
        );
        assert_eq!(
            ssh_audited(false, "cannot connect to 10.9.0.20 port 22\n"),
            Answer::Failed("ssh-audit: cannot connect to 10.9.0.20 port 22".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-249, an audit finds something weak, nothing, or could not audit -- the last never a
    /// pass whatever the claim wants.
    ///
    /// The cases: of the audit's answer (held, failed with a mark of each kind, failed without
    /// one, any other answer).
    ///
    /// Decided by: ssh-audit's marks `[fail]` and `[warn]`.
    #[test]
    fn what_ssh_audit_marked_is_found_and_anything_else_is_no_audit() {
        assert_eq!(ssh_verdict(Answer::Ok), Ok(None));
        for marked in [
            "(key) ssh-rsa -- [fail] using broken SHA-1 hash algorithm",
            "(kex) curve25519-sha256 -- [warn] does not provide protection",
        ] {
            assert_eq!(
                ssh_verdict(Answer::Failed(marked.to_owned())),
                Ok(Some(marked.to_owned()))
            );
        }
        assert_eq!(
            ssh_verdict(Answer::Failed("ssh-audit: cannot connect".to_owned())),
            Err("ssh-audit: cannot connect".to_owned())
        );
        assert_eq!(
            ssh_verdict(Answer::Elsewhere("the gateway's".to_owned())),
            Err("ssh-audit: the gateway's".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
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
