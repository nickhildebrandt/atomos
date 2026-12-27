// SPDX-License-Identifier: Apache-2.0

//! TLS spoken and certificates asked: OpenSSL's client asked whether a port
//! speaks TLS at all, and for a server's certificate, trusted by the roots the
//! prober has.

use std::net::Ipv4Addr;
use std::path::Path;

use atomos_cryptography::tls::GROUPS;
use atomos_error::said;
use atomos_port::{Port, Protocol};

use super::{PATIENCE, Prober, RUN};
use crate::answer::{Answer, content, output_within, value};

/// How OpenSSL's client is asked whether a port speaks TLS at all: its
/// handshake, whatever the certificate -- naming a site nobody serves, so
/// that a server that serves sites by their names answers with its alert,
/// which is TLS all the same, rather than with nothing -- offering the
/// groups every client of atomos's offers (decision 0066).
fn s_client_speaking(connect: &str) -> [&str; 9] {
    [
        "openssl",
        "s_client",
        "-groups",
        GROUPS,
        "-connect",
        connect,
        "-servername",
        "atomos.invalid",
        "-brief",
    ]
}

/// What a port said to OpenSSL's client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spoke {
    /// A handshake: it speaks TLS.
    Tls,
    /// A connection, and no handshake: it answers in the clear.
    Clear,
    /// A connection closed or reset before a word was said back: neither a
    /// handshake nor the clear, so evidence of neither.
    Closed,
    /// No connection at all.
    Nothing,
}

/// What a port spoke, from whether OpenSSL's client `worked` and what it
/// `said`: a handshake, or a TLS alert in place of one -- a server refusing
/// the name it was asked for -- or a connection it could not make, which it
/// says so, or one closed before anything came back, which OpenSSL calls an
/// end of file where it waited for a record, or reset, which it says as the
/// error its write met; or else the clear.
///
/// A handshake is what OpenSSL says it established, whatever came after: a
/// server may close a connection as soon as its handshake is through --
/// `atomos-time serve`'s key exchange does, with `close_notify`, to a client
/// that offers no `ntske/1`, which OpenSSL's client met on 2026-12-22 as
/// `CONNECTION ESTABLISHED` and exit 0 -- and one that closes without
/// `close_notify` leaves its client an end of file that it sees before it
/// quits on its own or not, a race it reports by its exit code.
fn spoke(worked: bool, said: &str) -> Spoke {
    let established = said.contains("CONNECTION ESTABLISHED");
    let alerted = said.contains("SSL alert number");
    let unanswered = [
        "connect:errno",
        "Connection refused",
        "No route to host",
        "timed out",
    ]
    .iter()
    .any(|word| said.contains(word));
    let closed = [
        "unexpected eof while reading",
        "write:errno=104",
        "Connection reset by peer",
    ]
    .iter()
    .any(|word| said.contains(word));
    match (worked || established || alerted, unanswered, closed) {
        (true, _, _) => Spoke::Tls,
        (false, true, _) => Spoke::Nothing,
        (false, false, true) => Spoke::Closed,
        (false, false, false) => Spoke::Clear,
    }
}

impl Prober {
    /// The instance's root, which a server of the internal CA's is trusted
    /// by -- or why the prober has none.
    pub(super) fn instance_root(&self) -> Result<&Path, String> {
        self.instance_root.as_deref().ok_or_else(|| {
            "the test was handed no root of the instance's CA: `atomos test` hands the one in \
             the configuration's keys directory, and an image's with `--keys` (Q-198)"
                .to_owned()
        })
    }

    /// The certificate of `name` on `port` at the machine's address on
    /// `on`, asked from `network` as a client asks: trusted by the world's
    /// root or the instance's, for the name -- and, where the claim holds
    /// it to a `horizon` in seconds, valid that long from now, as this
    /// daemon asked again inside the namespace reads its end
    /// ([`crate::horizon`]) -- or, where not `should`, served and trusted
    /// by neither. One not served at all is neither.
    pub(super) fn certified(
        &self,
        (network, on): (&str, &str),
        (name, port): (&str, u16),
        horizon: Option<(u64, When)>,
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let roots = match self.roots() {
            Ok(roots) => roots,
            Err(why) => return unasked(why),
        };
        let run = |argv: &[&str]| output_within(argv, PATIENCE).map(|ran| (ran.worked, ran.said));
        certificate_asked(
            (&run, &super::itself),
            (&from.namespace, network),
            (address, name, port),
            (&roots, horizon),
            should,
        )
    }

    /// Whether the TCP port `port` at the machine's address on `on`, asked
    /// from `network`, speaks TLS -- whatever its certificate -- or, where
    /// not `should`, answers in the clear. One that does not answer at all
    /// is neither.
    pub(super) fn spoken(&self, (network, on): (&str, &str), port: Port, should: bool) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        if port.protocol != Protocol::Tcp {
            return Answer::Failed(format!("not asked: {} is no TCP port", port.written()));
        }
        let connect = format!("{address}:{}", port.number);
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(s_client_speaking(&connect));
        let ran = match output_within(&argv, PATIENCE) {
            Ok(ran) => ran,
            Err(why) => return Answer::Failed(why),
        };
        let asked = format!("{} at {address} from {network}", port.written());
        spoken_answer(should, (ran.worked, &ran.said), &asked)
    }

    /// The roots a page over TLS is trusted by, in one file: the instance's,
    /// where the prober has it.
    pub(super) fn roots(&self) -> Result<String, String> {
        self.roots_in(Path::new(RUN))
    }

    /// [`Prober::roots`], its file written in the directory `run`.
    fn roots_in(&self, run: &Path) -> Result<String, String> {
        let root = self
            .instance_root()
            .map_err(|why| format!("the prober has no root to trust a page over TLS by: {why}"))?;
        let bundle = std::fs::read_to_string(root)
            .map_err(|error| format!("reading {}: {}", root.display(), said(&error)))?;
        let file = run.join("page-roots.pem");
        std::fs::write(&file, bundle)
            .map_err(|error| format!("writing {}: {}", file.display(), said(&error)))?;
        Ok(file.display().to_string())
    }
}

/// From when a certificate's horizon is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum When {
    /// From now, as a claim is asked.
    Now,
    /// One second past the last instant it lasts, `notAfter - valid_for +
    /// 1`, as the breaking run asks it (`beyond <id>`): where it must fail,
    /// by the verb's own judgment, at the instant it is told.
    Beyond,
}

/// What runs a command for [`certificate_asked`]: whether it worked and
/// what it said -- or why it could not be run.
type Running<'a> = dyn Fn(&[&str]) -> Result<(bool, String), String> + 'a;

/// Where [`certificate_asked`] finds this daemon, to ask it again inside the
/// namespace: [`super::itself`], or a test's stand-in.
type Found<'a> = dyn Fn() -> Result<std::path::PathBuf, String> + 'a;

/// [`Prober::certified`] once it is approached: the certificate of `name`
/// on `port` at `address`, asked inside `namespace` from `network` by
/// `run` -- which says whether a command worked and what it said -- as
/// OpenSSL's client meets it, trusted by `roots`; and, where a `horizon`
/// in seconds is asked of one that holds, valid that long from now -- or
/// from one second past the last instant it lasts, [`When::Beyond`] --
/// as this daemon, where `found` finds it, asked again inside the
/// namespace reads its end ([`crate::horizon`]).
fn certificate_asked(
    (run, found): (&Running<'_>, &Found<'_>),
    (namespace, network): (&str, &str),
    (address, name, port): (Ipv4Addr, &str, u16),
    (roots, horizon): (&str, Option<(u64, When)>),
    should: bool,
) -> Answer {
    let port = port.to_string();
    let connect = format!("{address}:{port}");
    let mut argv = vec!["ip", "netns", "exec", namespace];
    argv.extend(s_client_asking(&connect, name, roots));
    let asked = format!("{name} on {connect} from {network}");
    let trusted = match run(&argv) {
        Ok((_, said)) => certificate_answer(should, &said, &asked),
        Err(why) => Answer::Failed(why),
    };
    let (Answer::Ok(_), Some((seconds, when)), true) = (&trusted, horizon, should) else {
        return trusted;
    };
    let program = match found().and_then(|path| super::as_argument(&path)) {
        Ok(program) => program,
        Err(why) => return Answer::Failed(format!("not asked: {why}")),
    };
    let lasts = i64::try_from(seconds).ok();
    let (address, seconds) = (address.to_string(), seconds.to_string());
    let lasting = |at: Option<&str>| {
        let mut argv = vec![
            "ip", "netns", "exec", namespace, &program, "horizon", &address, &port, name, roots,
            &seconds,
        ];
        argv.extend(at.map(|at| ["--at", at]).into_iter().flatten());
        match run(&argv) {
            Ok((true, said)) => Ok(said),
            Ok((false, said)) => Err(Answer::Failed(format!("{asked}: {}", said.trim()))),
            Err(why) => Err(Answer::Failed(why)),
        }
    };
    let ends = match lasting(None) {
        Ok(said) if when == When::Now => return Answer::Ok(value(said.trim())),
        Ok(said) => said,
        Err(failed) => return failed,
    };
    // One second past the last instant it lasts, as the breaking run asks
    // it: the verb must say it does not.
    let beyond = ends
        .trim()
        .parse::<i64>()
        .ok()
        .zip(lasts)
        .map(|(ends, seconds)| (ends - seconds + 1).to_string());
    let Some(beyond) = beyond else {
        return Answer::Failed(format!("{asked}: the horizon said no end: {}", ends.trim()));
    };
    match lasting(Some(&beyond)) {
        Ok(said) => Answer::Ok(value(said.trim())),
        Err(failed) => failed,
    }
}

/// What `asked`, a TCP port, answers where it `should` speak TLS or, where
/// not, the clear, from whether OpenSSL's client, asked as
/// [`s_client_speaking`] asks it, `worked`, and what it `said` ([`spoke`]).
fn spoken_answer(should: bool, (worked, said): (bool, &str), asked: &str) -> Answer {
    // What OpenSSL's client said last, for whoever reads a failure: the
    // line that tells a plaintext reply from a closed connection.
    let heard = said
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .unwrap_or("nothing")
        .chars()
        .take(160)
        .collect::<String>();
    match (should, spoke(worked, said)) {
        // All OpenSSL's client said: content, by its digest.
        (true, Spoke::Tls) | (false, Spoke::Clear) => Answer::Ok(content(said)),
        (_, Spoke::Nothing) => Answer::Failed(format!("{asked} does not answer")),
        (_, Spoke::Closed) => Answer::Failed(format!(
            "{asked} closes or resets the connection before any handshake, with no alert: \
             what it speaks is not seen (OpenSSL: {heard})"
        )),
        (true, Spoke::Clear) => {
            Answer::Failed(format!("{asked} answers in the clear (OpenSSL: {heard})"))
        }
        (false, Spoke::Tls) => Answer::Failed(format!("{asked} speaks TLS")),
    }
}

/// How OpenSSL's client is asked for a certificate: connected at `connect`,
/// offering atomos's groups (decision 0066), naming `name` as a browser
/// does, held to that name and to `roots` -- and to nothing the machine
/// trusts besides, so that a certificate of a public authority is not taken
/// for one of the instance's (§12f) -- and failing where it does not hold --
/// saying, briefly, the handshake it established, which
/// [`certificate_answer`] reads.
pub(super) fn s_client_asking<'a>(connect: &'a str, name: &'a str, roots: &'a str) -> Vec<&'a str> {
    vec![
        "openssl",
        "s_client",
        "-groups",
        GROUPS,
        "-connect",
        connect,
        "-servername",
        name,
        "-verify_hostname",
        name,
        "-verify_return_error",
        "-CAfile",
        roots,
        "-no-CApath",
        "-no-CAstore",
        "-brief",
    ]
}

/// What a certificate `asked` answers, from whether OpenSSL's client, asked
/// as [`s_client_asking`] asks it, `said`: trusted by
/// the roots for the name -- or, where not `should`, served and refused for
/// one of them, as its verify error says. One not served at all is neither.
///
/// Trusted is a handshake OpenSSL says it established, whatever came after:
/// held to the roots and the name, its client completes no handshake with a
/// certificate they refuse. A server that closes at once after the
/// handshake -- as `atomos-time serve`'s key exchange closes on a client
/// that offers no `ntske/1` -- and without `close_notify` leaves its client
/// an end of file it sees before it quits on its own or not, a race it
/// reports by its exit code, as [`spoke`] meets it too -- so the exit code
/// says nothing either way: `-brief` prints the line on every handshake it
/// completes, and a client that exits well without it completed none.
fn certificate_answer(should: bool, said: &str, asked: &str) -> Answer {
    // Read by whole lines, a refusal first: a server's certificate is
    // printed into the same output where it fails to verify (its subject on
    // OpenSSL's `depth=` line), so a subject that says CONNECTION
    // ESTABLISHED must not pass for the line OpenSSL writes itself.
    let refused = said
        .lines()
        .find(|line| line.starts_with("verify error:"))
        .map(str::trim);
    let trusted = refused.is_none() && said.lines().any(|line| line == "CONNECTION ESTABLISHED");
    match (should, trusted, refused) {
        // All the client said, by its digest; or the one verify error it
        // was refused by, a value.
        (true, true, _) => Answer::Ok(content(said)),
        (false, false, Some(why)) => Answer::Ok(value(why)),
        (true, false, Some(why)) => Answer::Failed(format!("{asked}: {why}")),
        (false, true, _) => Answer::Failed(format!(
            "{asked} is served with a certificate the roots trust for the name"
        )),
        (_, false, None) => Answer::Failed(format!(
            "{asked} serves no certificate: {}",
            said.lines()
                .find(|line| line.contains("error") || line.contains("errno"))
                .unwrap_or("openssl's client failed")
                .trim()
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    use atomos_port::Port;
    use atomos_testkit::listening::{self, Transport};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Spoke, certificate_answer, s_client_asking, s_client_speaking, spoke, spoken_answer,
    };
    use crate::answer::{Answer, content, value};
    use crate::probe::ports::{open_in, reaching};
    use crate::probe::tests::{side, standing};
    use crate::probe::{Address, Internet, Prober, Stand};

    /// Requirement M3.150 (`tls` with `valid_for`), by a stand-in for what
    /// the prober runs, the oracle docs/boot/testd.md's horizon: a
    /// certificate trusted is held to its horizon by this daemon's
    /// `horizon`, asked inside the same namespace of the same address,
    /// port, name and roots -- holding where it lasts, failing with what
    /// the verb said where it does not, and with why where it could not be
    /// run. One not trusted, one turned round and one of no horizon are
    /// never asked it; a client that could not be run fails the claim.
    #[test]
    fn a_trusted_certificate_is_held_to_its_horizon_by_the_daemon_inside_the_namespace() {
        type Said = Result<(bool, &'static str), &'static str>;
        let established: Said = Ok((true, "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\n"));
        let expired: Said = Ok((false, "verify error:num=10:certificate has expired\n"));
        let asked = |s_client: Said, verb: Said, horizon: Option<u64>, should: bool| {
            let commands = std::cell::RefCell::new(Vec::new());
            let run = |argv: &[&str]| {
                commands.borrow_mut().push(argv.join(" "));
                let said = if argv.contains(&"horizon") {
                    verb
                } else {
                    s_client
                };
                said.map(|(worked, said)| (worked, said.to_owned()))
                    .map_err(str::to_owned)
            };
            let answer = super::certificate_asked(
                (&run, &crate::probe::itself),
                ("probe0", "lan"),
                (Ipv4Addr::new(192, 0, 2, 1), "site.test", 443),
                (
                    "/run/roots.pem",
                    horizon.map(|seconds| (seconds, super::When::Now)),
                ),
                should,
            );
            (answer, commands.into_inner())
        };
        let program = crate::probe::itself().expect("this program");
        let program = program.display();
        let (answer, commands) = asked(established, Ok((true, "")), Some(86_400), true);
        assert_eq!(answer, Answer::Ok(value("")));
        assert!(
            commands[0].starts_with("ip netns exec probe0 ")
                && commands[0].contains("192.0.2.1:443"),
            "{commands:?}"
        );
        assert_eq!(
            commands[1],
            format!(
                "ip netns exec probe0 {program} horizon 192.0.2.1 443 site.test /run/roots.pem 86400"
            )
        );
        let short = Ok((
            false,
            "horizon: the certificate ends in 1d, within its horizon of 3d\n",
        ));
        assert_eq!(
            asked(established, short, Some(259_200), true).0,
            Answer::Failed(
                "site.test on 192.0.2.1:443 from lan: horizon: the certificate ends in 1d, within \
                 its horizon of 3d"
                    .to_owned()
            )
        );
        assert_eq!(
            asked(established, Err("ip: no such namespace"), Some(60), true).0,
            Answer::Failed("ip: no such namespace".to_owned())
        );
        for (s_client, horizon, should, holds) in [
            (expired, Some(60), true, false),
            (established, None, true, true),
            (expired, Some(60), false, true),
        ] {
            let (answer, commands) = asked(s_client, Err("never asked"), horizon, should);
            assert_eq!(matches!(answer, Answer::Ok(_)), holds, "{answer:?}");
            assert_eq!(commands.len(), 1, "{commands:?}");
        }
        assert_eq!(
            asked(
                Err("openssl: timed out"),
                Err("never asked"),
                Some(60),
                true
            )
            .0,
            Answer::Failed("openssl: timed out".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A horizon is asked of this daemon inside the namespace; where the
    /// daemon cannot say where it is, or its path is no text a command is
    /// given, the claim is not asked, and says why -- never held, and the
    /// verb never run.
    ///
    /// The cases: the daemon's path unknown; its path not UTF-8.
    ///
    /// Decided by: `super::as_argument`'s refusal and the finder's, after
    /// "not asked: ".
    #[test]
    fn a_horizon_is_not_asked_where_the_daemon_cannot_name_itself() {
        use std::os::unix::ffi::OsStrExt as _;
        let asked = |found: &dyn Fn() -> Result<PathBuf, String>| {
            let commands = std::cell::RefCell::new(Vec::new());
            let run = |argv: &[&str]| {
                commands.borrow_mut().push(argv.join(" "));
                Ok((true, "CONNECTION ESTABLISHED\n".to_owned()))
            };
            let answer = super::certificate_asked(
                (&run, found),
                ("probe0", "lan"),
                (Ipv4Addr::new(192, 0, 2, 1), "site.test", 443),
                ("/run/roots.pem", Some((86_400, super::When::Now))),
                true,
            );
            (answer, commands.into_inner().len())
        };
        assert_eq!(
            asked(&|| Err("where this daemon is: No such file or directory".to_owned())),
            (
                Answer::Failed(
                    "not asked: where this daemon is: No such file or directory".to_owned()
                ),
                1
            )
        );
        let unnamed = PathBuf::from(std::ffi::OsStr::from_bytes(b"/usr/bin/atomos-\xfftestd"));
        let (answer, commands) = asked(&|| Ok(unnamed.clone()));
        assert!(
            matches!(&answer, Answer::Failed(why)
                if why.starts_with("not asked: ") && why.ends_with("the path is not UTF-8, so no command can be given it")),
            "{answer:?}"
        );
        assert_eq!(commands, 1, "the client alone was run");
    }

    /// Requirement M3.150 and Q-230 (a horizon shown able to fail), by a
    /// stand-in for what the prober runs, the oracle docs/boot/testd.md's
    /// `beyond <id>`: a trusted certificate's horizon is asked from now,
    /// which says its end, and again at one second past the last instant
    /// it lasts, `--at` that end less the horizon plus one -- where the
    /// verb's verdict is the claim's: failed as it must, held where the
    /// verb holds; a verb that says no end, or fails from now, fails it.
    #[test]
    fn a_horizon_asked_beyond_it_is_judged_by_the_verb_at_one_second_past_its_last() {
        let asked = |now: (bool, &'static str), at: (bool, &'static str)| {
            let commands = std::cell::RefCell::new(Vec::new());
            let run = |argv: &[&str]| {
                commands.borrow_mut().push(argv.join(" "));
                let (worked, said) = if argv.contains(&"--at") {
                    at
                } else if argv.contains(&"horizon") {
                    now
                } else {
                    (true, "CONNECTION ESTABLISHED\n")
                };
                Ok((worked, said.to_owned()))
            };
            let answer = super::certificate_asked(
                (&run, &crate::probe::itself),
                ("probe0", "lan"),
                (Ipv4Addr::new(192, 0, 2, 1), "site.test", 443),
                ("/run/roots.pem", Some((86_400, super::When::Beyond))),
                true,
            );
            (answer, commands.into_inner())
        };
        let program = crate::probe::itself().expect("this program");
        let program = program.display();
        let past = "horizon: the certificate ends in 23h 59min 59s, within its horizon of 1d\n";
        let (answer, commands) = asked((true, "1000000\n"), (false, past));
        assert_eq!(
            answer,
            Answer::Failed(format!(
                "site.test on 192.0.2.1:443 from lan: {}",
                past.trim()
            ))
        );
        assert_eq!(
            commands[2],
            format!(
                "ip netns exec probe0 {program} horizon 192.0.2.1 443 site.test /run/roots.pem \
                 86400 --at 913601"
            )
        );
        for line in &commands[1..=2] {
            let words: Vec<&str> = line.split(' ').collect();
            assert_eq!(
                crate::program::tests::reached(&words, &program.to_string()),
                ["horizon"]
            );
        }
        assert_eq!(
            asked((true, "1000000\n"), (true, "1000000\n")).0,
            Answer::Ok(value("1000000"))
        );
        assert_eq!(
            asked((true, "soon\n"), (false, past)).0,
            Answer::Failed(
                "site.test on 192.0.2.1:443 from lan: the horizon said no end: soon".to_owned()
            )
        );
        let (answer, commands) = asked((false, past), (false, past));
        assert!(matches!(answer, Answer::Failed(_)), "{answer:?}");
        assert_eq!(commands.len(), 2, "{commands:?}");
    }

    #[test]
    fn openssl_s_client_offers_the_groups_every_client_of_atomos_s_offers() {
        // Told the one list (decision 0066), never left to its default.
        let speaking = s_client_speaking("10.0.0.1:443");
        assert_eq!(
            speaking[..6],
            [
                "openssl",
                "s_client",
                "-groups",
                atomos_cryptography::tls::GROUPS,
                "-connect",
                "10.0.0.1:443"
            ]
        );
        let asking = s_client_asking("10.0.0.1:443", "site.example", "/roots.pem");
        assert_eq!(
            asking[..6],
            [
                "openssl",
                "s_client",
                "-groups",
                atomos_cryptography::tls::GROUPS,
                "-connect",
                "10.0.0.1:443"
            ]
        );
        assert_eq!(
            asking[6..],
            [
                "-servername",
                "site.example",
                "-verify_hostname",
                "site.example",
                "-verify_return_error",
                "-CAfile",
                "/roots.pem",
                "-no-CApath",
                "-no-CAstore",
                "-brief"
            ]
        );
        assert_eq!(speaking[6..], ["-servername", "atomos.invalid", "-brief"]);
    }

    #[test]
    #[ignore = "an oracle: needs nmap, openssl and busybox, and the mechanism stage runs it"]
    fn the_ports_are_asked_as_nmap_and_openssl_answer() {
        // The prober's own arguments: nmap finds the port a server answers
        // on and not the one nothing does; OpenSSL's client tells TLS from
        // the clear, and both from nothing at all.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-spoken-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        // Held for the whole test: nothing listens, and nothing takes it
        // before nmap's look.
        let (_held, nothing) = listening::refusing();
        let nothing = nothing.port();
        let (certificate, key) = self_signed(at);
        // Each on a port proven its own before anything is asked there: a
        // port found free and taken in between had a parallel test's clear
        // text answer for OpenSSL's server, which had ended (QA,
        // 2026-12-14).
        let on = |argv: &dyn Fn(u16) -> std::process::Command| {
            listening::started(
                Transport::Tcp,
                |port| {
                    argv(port)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                },
                std::process::Child::id,
            )
            .expect("the server listens on a port of its own")
        };
        let (busybox, clear) = on(&|port| {
            let mut httpd = atomos_testkit::run::command("busybox");
            httpd
                .args(["httpd", "-f", "-p", &format!("127.0.0.1:{port}"), "-h"])
                .arg(at);
            httpd
        });
        let (openssl, tls) = on(&|port| {
            let mut server = atomos_testkit::run::command("openssl");
            server
                .args(["s_server", "-www", "-accept", &format!("127.0.0.1:{port}")])
                .arg("-cert")
                .arg(&certificate)
                .arg("-key")
                .arg(&key);
            server
        });
        // One that serves a site by its name and refuses any other, with an
        // alert.
        let (by_name, named) = on(&|port| {
            let mut server = atomos_testkit::run::command("openssl");
            server
                .args(["s_server", "-www", "-accept", &format!("127.0.0.1:{port}")])
                .args(["-servername", "site.example", "-servername_fatal", "-cert"])
                .arg(&certificate)
                .arg("-key")
                .arg(&key)
                .arg("-cert2")
                .arg(&certificate)
                .arg("-key2")
                .arg(&key);
            server
        });
        let mut servers = [busybox, openssl, by_name];
        // Each port as the prober reaches one, by connecting: the scan of
        // every port sends SYNs of its own, which only a privileged nmap
        // may, and is held to its options by its own unit test.
        let open = |port: u16| {
            let argv = reaching(Port::tcp(port), std::net::Ipv4Addr::LOCALHOST, false);
            let reached = atomos_testkit::run::command(&argv[0])
                .args(&argv[1..])
                .output()
                .expect("nmap runs");
            open_in(&String::from_utf8_lossy(&reached.stdout), Port::tcp(port))
        };
        let found = [open(clear), open(nothing)];
        let heard = [
            spoken_on(tls),
            spoken_on(named),
            spoken_on(clear),
            spoken_on(nothing),
        ];
        for server in &mut servers {
            let _ = server.kill();
            let _ = server.wait();
        }
        assert_eq!(found, [Ok(true), Ok(false)]);
        assert_eq!(
            heard,
            [Spoke::Tls, Spoke::Tls, Spoke::Clear, Spoke::Nothing]
        );
    }

    /// A certificate for `site.example`, signed by its own key, in `at`: the
    /// certificate's file and the key's.
    fn self_signed(at: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let (certificate, key) = (at.join("site.pem"), at.join("site.key"));
        let made = atomos_testkit::run::command("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ])
            .args(["-nodes", "-days", "1", "-subj", "/CN=site.example"])
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&certificate)
            .output()
            .expect("openssl runs");
        assert!(made.status.success());
        (certificate, key)
    }

    /// What the prober's client hears on a port of this machine's loopback.
    fn spoken_on(port: u16) -> Spoke {
        let connect = format!("127.0.0.1:{port}");
        let argv = s_client_speaking(&connect);
        let out = atomos_testkit::run::command(argv[0])
            .args(&argv[1..])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("openssl's client runs");
        let said = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        spoke(out.status.success(), &said)
    }

    #[test]
    #[ignore = "an oracle: needs openssl's command, and the mechanism stage runs it"]
    fn a_server_that_closes_or_resets_the_hello_shows_nothing_of_what_it_speaks() {
        // Neither is the clear: a TLS server that will not go on may do
        // either, and so may one that speaks something else.
        let (port, server) = closing_after_the_hello();
        let after_the_hello = spoken_on(port);
        server.join().expect("the closing server ends");
        let (port, server) = resetting_the_hello();
        let with_it_unread = spoken_on(port);
        server.join().expect("the resetting server ends");
        assert_eq!(
            (after_the_hello, with_it_unread),
            (Spoke::Closed, Spoke::Closed)
        );
    }

    /// A server that takes one client and drops it with its hello unread,
    /// which the kernel answers with a reset: no evidence of either. Its
    /// port, and the thread it ends in.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn resetting_the_hello() -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            use std::io::Read as _;
            let (mut stream, _) = listener.accept().expect("a client");
            // Some of it, never all: what is left unread at the close is
            // what makes it a reset.
            let mut some = [0; 16];
            stream.read_exact(&mut some).expect("the hello begins");
        });
        (port, thread)
    }

    /// A server that reads one client's hello and closes, saying nothing, as
    /// a TLS server that will not go on may: no evidence of either. Its port,
    /// and the thread it ends in.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn closing_after_the_hello() -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            use std::io::Read as _;
            let (mut stream, _) = listener.accept().expect("a client");
            // The whole record, its length in its header: what is left unread
            // at the close is answered with a reset, which is another thing.
            let mut header = [0; 5];
            stream.read_exact(&mut header).expect("a record's header");
            let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            stream.read_exact(&mut hello).expect("the client's hello");
        });
        (port, thread)
    }

    #[test]
    fn a_handshake_established_is_tls_however_the_connection_ends() {
        // What OpenSSL's client printed when a server completed TLS 1.3 and
        // closed at once without close_notify, before the client quit on its
        // own (a key exchange's, QA 2026-12-10).
        let established_then_closed = "CONNECTION ESTABLISHED\n\
             Protocol version: TLSv1.3\n\
             Ciphersuite: TLS_AES_256_GCM_SHA384\n\
             40A7:error:0A000126:SSL routines::unexpected eof while reading:ssl/record/rec_layer_s3.c:692:\n";
        assert_eq!(spoke(false, established_then_closed), Spoke::Tls);
        // The same end of file with no handshake before it: no evidence.
        let closed = "40A7:error:0A000126:SSL routines::unexpected eof while reading:ssl/record/rec_layer_s3.c:692:\n";
        assert_eq!(spoke(false, closed), Spoke::Closed);
        // Nor a reset: a server that drops the hello unread is not the clear.
        assert_eq!(
            spoke(false, "Connecting to 127.0.0.1\nwrite:errno=104\n"),
            Spoke::Closed
        );
    }

    #[test]
    fn a_client_that_reached_nothing_is_nothing_and_one_answered_otherwise_the_clear() {
        // Partition of a client that did not finish a handshake: nothing
        // answered it -- refused, or no route -- or something answered in
        // no TLS; oracle: the lines OpenSSL's client prints for each.
        assert_eq!(
            spoke(
                false,
                "40C7:error:8000006F:system library:BIO_connect:Connection refused\nconnect:errno=111\n"
            ),
            Spoke::Nothing
        );
        assert_eq!(spoke(false, "No route to host\n"), Spoke::Nothing);
        assert_eq!(
            spoke(
                false,
                "CONNECTED(00000003)\n40C7:error:0A00010B:SSL routines::wrong version number\n"
            ),
            Spoke::Clear
        );
    }

    #[test]
    #[ignore = "an oracle: needs openssl's command, and the mechanism stage runs it"]
    fn the_certificate_is_asked_as_openssl_s_client_meets_it() {
        // The prober's own arguments, against OpenSSL's server: trusted by
        // the root that issued it, for its name -- and refused by another
        // root, and for another name, each saying why.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-certified-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let made = |name: &str| {
            let (certificate, key) = (
                at.join(format!("{name}.pem")),
                at.join(format!("{name}.key")),
            );
            let status = atomos_testkit::run::command("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                ])
                .args(["-nodes", "-days", "1", "-subj", &format!("/CN={name}")])
                .args(["-addext", &format!("subjectAltName=DNS:{name}")])
                .arg("-keyout")
                .arg(&key)
                .arg("-out")
                .arg(&certificate)
                .output()
                .expect("openssl runs")
                .status;
            assert!(status.success(), "{name}'s certificate");
            (certificate, key)
        };
        let (certificate, key) = made("wiki.example");
        let (other, _) = made("other.example");
        let (mut server, port) = listening::started(
            Transport::Tcp,
            |port| {
                atomos_testkit::run::command("openssl")
                    .args([
                        "s_server",
                        "-www",
                        "-accept",
                        &format!("127.0.0.1:{port}"),
                        "-cert",
                    ])
                    .arg(&certificate)
                    .arg("-key")
                    .arg(&key)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            },
            std::process::Child::id,
        )
        .expect("openssl's server listens on a port of its own");
        let connect = format!("127.0.0.1:{port}");
        let asked = |name: &str, roots: &std::path::Path| {
            let roots = roots.display().to_string();
            let argv = s_client_asking(&connect, name, &roots);
            let out = atomos_testkit::run::command(argv[0])
                .args(&argv[1..])
                .stdin(std::process::Stdio::null())
                .output()
                .expect("openssl's client runs");
            let said = String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr);
            (out.status.success(), said)
        };
        let trusted = asked("wiki.example", &certificate);
        let by_another = asked("wiki.example", &other);
        let for_another = asked("other.example", &certificate);
        let _ = server.kill();
        let _ = server.wait();
        assert!(trusted.0, "{}", trusted.1);
        for (worked, said) in [by_another, for_another] {
            assert!(!worked && said.contains("verify error:"), "{said}");
        }
    }

    #[test]
    fn a_certificate_verified_in_a_handshake_holds_however_the_server_ends_the_connection() {
        // What OpenSSL's client said when a key exchange's server completed
        // TLS 1.3 with it, the certificate verified for the name, and closed
        // at once without close_notify, as it closed on a client that
        // offered no `ntske/1`, before the client quit on its own: an end of
        // file, and exit status 1 (QA, 2026-12-10: `time:nts/lab` after a
        // reboot).
        let asked = "clock.example on 10.88.0.1:4460 from lab";
        let established_then_closed = "Connecting to 10.88.0.1\n\
             CONNECTION ESTABLISHED\n\
             Protocol version: TLSv1.3\n\
             Ciphersuite: TLS_AES_256_GCM_SHA384\n\
             Peer certificate: CN=clock\n\
             Hash used: SHA256\n\
             Signature type: ecdsa_secp256r1_sha256\n\
             Verification: OK\n\
             Verified peername: clock.example\n\
             Peer Temp Key: X25519, 253 bits\n\
             40E7:error:0A000126:SSL routines::unexpected eof while reading:../ssl/record/rec_layer_s3.c:698:\n";
        assert_eq!(
            certificate_answer(true, established_then_closed, asked),
            Answer::Ok(content(established_then_closed))
        );
        assert_eq!(
            certificate_answer(false, established_then_closed, asked),
            Answer::Failed(format!(
                "{asked} is served with a certificate the roots trust for the name"
            ))
        );
        // A certificate that fails to verify is printed where it fails, its
        // subject on OpenSSL's depth line: a subject that says CONNECTION
        // ESTABLISHED is not the line OpenSSL writes once a handshake is
        // through, and the refusal decides.
        let forged = "Connecting to 10.88.0.1\n\
             depth=0 CN=CONNECTION ESTABLISHED\n\
             verify error:num=20:unable to get local issuer certificate\n\
             40E7:error:0A000086:SSL routines::certificate verify failed:../ssl/statem/statem_clnt.c:2124:\n";
        assert_eq!(
            certificate_answer(true, forged, asked),
            Answer::Failed(format!(
                "{asked}: verify error:num=20:unable to get local issuer certificate"
            ))
        );
        assert_eq!(
            certificate_answer(false, forged, asked),
            Answer::Ok(value(
                "verify error:num=20:unable to get local issuer certificate"
            ))
        );
        // The same end of file with no handshake before it: no certificate.
        let closed = "Connecting to 10.88.0.1\n\
             40E7:error:0A000126:SSL routines::unexpected eof while reading:../ssl/record/rec_layer_s3.c:698:\n";
        for should in [true, false] {
            assert_eq!(
                certificate_answer(should, closed, asked),
                Answer::Failed(format!(
                    "{asked} serves no certificate: 40E7:error:0A000126:SSL routines::unexpected \
                     eof while reading:../ssl/record/rec_layer_s3.c:698:"
                ))
            );
        }
        // Refused for its root: the verify error says why.
        let refused = "Connecting to 10.88.0.1\n\
             verify error:num=20:unable to get local issuer certificate\n\
             40F7:error:0A000086:SSL routines:tls_post_process_server_certificate:certificate \
             verify failed:../ssl/statem/statem_clnt.c:2124:\n";
        assert_eq!(
            certificate_answer(false, refused, asked),
            Answer::Ok(value(
                "verify error:num=20:unable to get local issuer certificate"
            ))
        );
        assert_eq!(
            certificate_answer(true, refused, asked),
            Answer::Failed(format!(
                "{asked}: verify error:num=20:unable to get local issuer certificate"
            ))
        );
        // The client that quit first, as it did most of the time, said the
        // same line; one that ended well without it completed no handshake.
        assert_eq!(
            certificate_answer(
                true,
                "Connecting to 10.88.0.1\nCONNECTION ESTABLISHED\n",
                asked
            ),
            Answer::Ok(content("Connecting to 10.88.0.1\nCONNECTION ESTABLISHED\n"))
        );
        assert!(matches!(
            certificate_answer(true, "", asked),
            Answer::Failed(_)
        ));
    }

    #[test]
    #[ignore = "an oracle: needs openssl's command, and the mechanism stage runs it"]
    fn the_certificate_is_asked_and_trusted_however_soon_the_server_closes_after_the_handshake() {
        // The prober's own arguments and verdict, against a server that
        // completes TLS 1.3 and closes the connection at once, without
        // close_notify -- the harshest end a client offering no `ntske/1`
        // may be given. Whether OpenSSL's client sees that end of
        // file before it quits on its own is a race; asked this often, it
        // is lost at least once, and the certificate holds every time.
        const ASKED: usize = 20;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-closing-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let server = atomos_cryptography::tls::Server::self_certified("site.example")
            .expect("a server for site.example");
        let certificate = at.join("site.pem");
        std::fs::write(&certificate, server.certificate()).expect("its certificate written");
        let (port, closing) = closing_after_the_handshake(server, ASKED);
        let (connect, roots) = (
            format!("127.0.0.1:{port}"),
            certificate.display().to_string(),
        );
        let answers: Vec<Answer> = (0..ASKED)
            .map(|_| {
                let argv = s_client_asking(&connect, "site.example", &roots);
                match crate::answer::output_within(&argv, Timeout::Start.duration()) {
                    Ok(ran) => certificate_answer(true, &ran.said, "site.example"),
                    Err(why) => Answer::Failed(why),
                }
            })
            .collect();
        closing.join().expect("the closing server ends");
        let failed: Vec<&Answer> = answers
            .iter()
            .filter(|answer| !matches!(answer, Answer::Ok(_)))
            .collect();
        assert!(failed.is_empty(), "{} of {ASKED}: {failed:?}", failed.len());
    }

    /// A TLS server that completes the handshake with each of `clients` as
    /// `server`, the policy's, and drops the connection at once: no ticket
    /// after it and no `close_notify`: the harshest end a key exchange's
    /// server may give a client that offers no `ntske/1`. Its port, and the
    /// thread it ends in.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn closing_after_the_handshake(
        server: atomos_cryptography::tls::Server,
        clients: usize,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            for _ in 0..clients {
                let (stream, _) = listener.accept().expect("a client");
                // Dropped as soon as the client's Finished is read: the
                // stream is freed, never shut down.
                drop(server.accept(stream));
            }
        });
        (port, thread)
    }

    /// The machine's address on `lan`, where the prober stands as its
    /// client.
    const MACHINE: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);

    /// A prober standing on `lan` as the machine's client, the machine's
    /// address there known, and trusting `root`, where it was handed one:
    /// one a claim asked from `lan` of `lan` is approached on.
    fn on_the_lan(root: Option<PathBuf>) -> Prober {
        let mut prober = standing(vec![side(
            "lan",
            Stand::Client,
            Address::Dhcp,
            Internet::None,
        )]);
        prober.targets.insert("lan".to_owned(), MACHINE);
        prober.instance_root = root;
        prober
    }

    /// Why a prober handed no root of the instance's has none.
    const NO_ROOT: &str = "the test was handed no root of the instance's CA: `atomos test` \
                           hands the one in the configuration's keys directory, and an \
                           image's with `--keys` (Q-198)";

    /// Technique: partition. Oracle: specification.
    ///
    /// A server of the internal CA's is trusted by the instance's root, which `atomos test`
    /// hands from the keys directory (Q-198).
    ///
    /// The cases: a prober handed a root and one handed none.
    ///
    /// Decided by: the path handed; for none, the reason naming where a root comes from.
    #[test]
    fn the_instance_s_root_is_the_one_handed_and_none_is_said_with_where_it_comes_from() {
        let root = PathBuf::from("/run/atomos-probe/instance-root.pem");
        assert_eq!(
            on_the_lan(Some(root.clone())).instance_root(),
            Ok(root.as_path())
        );
        assert_eq!(on_the_lan(None).instance_root(), Err(NO_ROOT.to_owned()));
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A page over TLS is trusted by the instance's root alone, handed to `OpenSSL's` client as
    /// one file of the prober's run (§12f, Q-198).
    ///
    /// The cases: a root handed and read, none handed, one that cannot be read, a run's
    /// directory that cannot be written.
    ///
    /// Decided by: the file holds the root byte for byte and its path is said; each refusal
    /// names the file it met and why.
    #[test]
    fn the_roots_a_page_is_trusted_by_are_the_instance_s_written_into_one_file() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let root = temporary.path().join("root.pem");
        std::fs::write(&root, "-----BEGIN CERTIFICATE-----\nroot\n").expect("the root");
        let run = temporary.path().join("run");
        std::fs::create_dir(&run).expect("the run's directory");
        let written = on_the_lan(Some(root.clone()))
            .roots_in(&run)
            .expect("the roots written");
        assert_eq!(written, run.join("page-roots.pem").display().to_string());
        assert_eq!(
            std::fs::read_to_string(&written).expect("the roots' file"),
            "-----BEGIN CERTIFICATE-----\nroot\n"
        );
        assert_eq!(
            on_the_lan(None).roots(),
            Err(format!(
                "the prober has no root to trust a page over TLS by: {NO_ROOT}"
            ))
        );
        let gone = temporary.path().join("gone.pem");
        let why = on_the_lan(Some(gone.clone()))
            .roots_in(&run)
            .expect_err("no root to read");
        assert!(
            why.starts_with(&format!("reading {}: ", gone.display())),
            "{why}"
        );
        let nowhere = temporary.path().join("no-run");
        let why = on_the_lan(Some(root))
            .roots_in(&nowhere)
            .expect_err("no directory to write in");
        assert!(
            why.starts_with(&format!(
                "writing {}: ",
                nowhere.join("page-roots.pem").display()
            )),
            "{why}"
        );
    }

    /// Technique: specification-based. Oracle: specification.
    ///
    /// A certificate is judged trusted by the instance's root alone (§12f): with none, nothing
    /// is asked.
    ///
    /// The cases: a prober that approaches the machine but was handed no root.
    ///
    /// Decided by: not asked, and why, before OpenSSL is run.
    #[test]
    fn a_certificate_is_not_asked_by_a_prober_with_no_root_to_trust_it_by() {
        assert_eq!(
            on_the_lan(None).certified(("lan", "lan"), ("wiki.example", 443), None, true),
            Answer::Failed(format!(
                "not asked: the prober has no root to trust a page over TLS by: {NO_ROOT}"
            ))
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Whether a port speaks TLS is asked of a TCP port (`encrypted`).
    ///
    /// The cases: a UDP port on a network the prober approaches.
    ///
    /// Decided by: not asked, and why, before OpenSSL is run.
    #[test]
    fn whether_tls_is_spoken_is_asked_of_a_tcp_port_alone() {
        assert_eq!(
            on_the_lan(None).spoken(("lan", "lan"), Port::udp(443), true),
            Answer::Failed("not asked: udp/443 is no TCP port".to_owned())
        );
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// An `encrypted` claim holds where the port speaks TLS, and one that it is not holds where
    /// it answers in the clear; a port that does not answer, or closes before a word, is
    /// evidence of neither (`spoke`).
    ///
    /// The cases: each of what a port spoke against each way the claim may say.
    ///
    /// Decided by: the claim's meaning; a failure names the port and `OpenSSL's` last line, cut
    /// to 160 characters.
    #[test]
    fn what_a_port_spoke_answers_the_claim_and_a_failure_says_what_openssl_said_last() {
        let asked = "tcp/8443 at 10.1.0.1 from lan";
        let tls = (true, "CONNECTION ESTABLISHED\n");
        let clear = (
            false,
            "40E7:error:0A00010B:SSL routines::wrong version number\n\n",
        );
        let nothing = (false, "connect:errno=111\n");
        let closed = (false, "unexpected eof while reading\n");
        assert_eq!(spoken_answer(true, tls, asked), Answer::Ok(content(tls.1)));
        assert_eq!(
            spoken_answer(false, clear, asked),
            Answer::Ok(content(clear.1))
        );
        assert_eq!(
            spoken_answer(false, tls, asked),
            Answer::Failed(format!("{asked} speaks TLS"))
        );
        assert_eq!(
            spoken_answer(true, clear, asked),
            Answer::Failed(format!(
                "{asked} answers in the clear (OpenSSL: \
                 40E7:error:0A00010B:SSL routines::wrong version number)"
            ))
        );
        for should in [true, false] {
            assert_eq!(
                spoken_answer(should, nothing, asked),
                Answer::Failed(format!("{asked} does not answer"))
            );
            assert_eq!(
                spoken_answer(should, closed, asked),
                Answer::Failed(format!(
                    "{asked} closes or resets the connection before any handshake, with no \
                     alert: what it speaks is not seen (OpenSSL: unexpected eof while reading)"
                ))
            );
        }
        // Nothing said at all, and a last line longer than a reader needs.
        assert_eq!(
            spoken_answer(true, (false, ""), asked),
            Answer::Failed(format!("{asked} answers in the clear (OpenSSL: nothing)"))
        );
        let long = "x".repeat(200);
        assert_eq!(
            spoken_answer(true, (false, &long), asked),
            Answer::Failed(format!(
                "{asked} answers in the clear (OpenSSL: {})",
                "x".repeat(160)
            ))
        );
    }
}
