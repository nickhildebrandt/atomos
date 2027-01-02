// SPDX-License-Identifier: Apache-2.0

//! TLS spoken and certificates asked: OpenSSL's client asked whether a port
//! speaks TLS at all, and for a server's certificate, trusted by the roots the
//! prober has.

use std::path::Path;

use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::tls::GROUPS;
use atomos_error::said;
use atomos_port::{Port, Protocol};

use super::{PATIENCE, Prober, RUN};
use crate::answer::{Answer, Ran, Unran, content, output_within, value};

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
    /// No handshake, and nothing of the clear either: how it was met
    /// instead, which is evidence of neither.
    Unmet(Unmet),
}

/// How OpenSSL's client met no server to speak with, as it says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unmet {
    /// Its connection refused, or no route to it: the kernel's answer to a
    /// reset or to an ICMP unreachable, which turned it away.
    Refused,
    /// Its connection timed out: nothing came back.
    Unanswered,
    /// It could not connect, for another reason it names.
    Unconnected,
    /// A connection closed or reset before a word was said back, which
    /// OpenSSL calls an end of file where it waited for a record, or a reset,
    /// which it says as the error its write or its read met: turned away.
    Closed,
}

/// How OpenSSL's client met no server to speak with, from what it `said` --
/// the system's words for why its connect failed, which it prints beside
/// `connect:errno`, or its end of file or reset -- or `None` where it says
/// none of them.
fn unmet(said: &str) -> Option<Unmet> {
    let says = |words: &[&str]| words.iter().any(|word| said.contains(word));
    if says(&[
        "Connection refused",
        "No route to host",
        "Network is unreachable",
    ]) {
        Some(Unmet::Refused)
    } else if says(&["timed out"]) {
        Some(Unmet::Unanswered)
    } else if says(&["connect:errno"]) {
        Some(Unmet::Unconnected)
    } else if says(&[
        "unexpected eof while reading",
        "write:errno=104",
        "Connection reset by peer",
    ]) {
        Some(Unmet::Closed)
    } else {
        None
    }
}

/// What a port spoke, from whether OpenSSL's client `worked` and what it
/// `said`: a handshake, or a TLS alert in place of one -- a server refusing
/// the name it was asked for -- or how it met no server to speak with
/// ([`unmet`]); or else the clear.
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
    if worked || established || alerted {
        Spoke::Tls
    } else {
        unmet(said).map_or(Spoke::Clear, Spoke::Unmet)
    }
}

/// The answer of a claim about `asked` whose server OpenSSL's client met as
/// `unmet`, beside the last line it `heard`: turned away where it was
/// refused or closed on, unanswered where its connection timed out, and
/// failed otherwise.
fn unmet_answer(unmet: Unmet, asked: &str, heard: &str) -> Answer {
    match unmet {
        Unmet::Refused => Answer::Refused(format!(
            "{asked} refuses the connection, or nothing routes to it (OpenSSL: {heard})"
        )),
        Unmet::Unanswered => Answer::Silent(format!(
            "{asked} does not answer: the connection timed out (OpenSSL: {heard})"
        )),
        Unmet::Unconnected => {
            Answer::Failed(format!("{asked} is not connected to (OpenSSL: {heard})"))
        }
        Unmet::Closed => Answer::Refused(format!(
            "{asked} closes or resets the connection before any handshake, with no alert: \
             what it speaks is not seen (OpenSSL: {heard})"
        )),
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
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let roots = match self.roots() {
            Ok(roots) => roots,
            Err(why) => return unasked(why),
        };
        let run = |argv: &[&str]| output_within(argv, PATIENCE).map(told);
        certificate_asked(
            (&run, &super::itself),
            Whence::Inside(&from.namespace, network),
            (&address.to_string(), name, port),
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
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        if port.protocol != Protocol::Tcp {
            return Answer::Unasked(format!("not asked: {} is no TCP port", port.written()));
        }
        let connect = format!("{address}:{}", port.number);
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(s_client_speaking(&connect));
        let ran = match output_within(&argv, PATIENCE) {
            Ok(ran) => ran,
            Err(why) => return why.into(),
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

/// What runs a command for [`certificate_asked`]: whether it worked, what
/// it printed and what it complained of beside it -- or why it said
/// nothing, not started or not ended within its patience.
type Running<'a> = dyn Fn(&[&str]) -> Result<(bool, String, String), Unran> + 'a;

/// What a command did, as [`Running`] says it: whether it worked, what it
/// printed and what it complained of beside it.
fn told(ran: Ran) -> (bool, String, String) {
    let complained = ran.complained().to_owned();
    (ran.worked, ran.printed, complained)
}

/// Where [`certificate_asked`] finds this daemon, to ask it again from
/// where the certificate was asked: [`super::itself`], or a test's
/// stand-in.
type Found<'a> = dyn Fn() -> Result<std::path::PathBuf, String> + 'a;

/// Where a certificate is asked from: inside a network's namespace, as the
/// prober asks it, or from the machine itself, as a machine that asks
/// another asks it ([`asked_here`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Whence<'a> {
    /// Inside the namespace, standing for the network.
    Inside(&'a str, &'a str),
    /// From the machine itself, by the name its resolver answers.
    Here,
}

impl<'a> Whence<'a> {
    /// `command`, run from here: inside the namespace by `ip netns exec`,
    /// or as it is.
    fn argv<'b>(self, command: impl IntoIterator<Item = &'b str>) -> Vec<&'b str>
    where
        'a: 'b,
    {
        let mut argv = match self {
            Whence::Inside(namespace, _) => vec!["ip", "netns", "exec", namespace],
            Whence::Here => Vec::new(),
        };
        argv.extend(command);
        argv
    }

    /// What was asked at `connect` for `name`, said from here.
    fn asked(self, name: &str, connect: &str) -> String {
        match self {
            Whence::Inside(_, network) => format!("{name} on {connect} from {network}"),
            Whence::Here => format!("{name} on {connect}"),
        }
    }
}

/// [`Prober::certified`] once it is approached, and [`asked_here`]: the
/// certificate of `name` on `port` at `host`, asked from `whence` by `run`
/// -- which says whether a command worked, what it printed and what it
/// complained of -- as OpenSSL's client meets it, trusted by `roots`; and,
/// where a `horizon` in seconds is asked of one that holds, valid that long
/// from now -- or from one second past the last instant it lasts,
/// [`When::Beyond`] -- as this daemon, where `found` finds it, asked again
/// from the same place reads its end ([`crate::horizon`]).
fn certificate_asked(
    (run, found): (&Running<'_>, &Found<'_>),
    whence: Whence<'_>,
    (host, name, port): (&str, &str, u16),
    (roots, horizon): (&str, Option<(u64, When)>),
    should: bool,
) -> Answer {
    let port = port.to_string();
    let connect = format!("{host}:{port}");
    let asked = whence.asked(name, &connect);
    let trusted = match run(&whence.argv(s_client_asking(&connect, name, roots))) {
        Ok((_, trace, said)) => certificate_answer(should, (&trace, &said), &asked),
        Err(why) => why.into(),
    };
    let (Answer::Ok(_), Some((seconds, when)), true) = (&trusted, horizon, should) else {
        return trusted;
    };
    let program = match found().and_then(|path| super::as_argument(&path)) {
        Ok(program) => program,
        Err(why) => return Answer::Unasked(format!("not asked: {why}")),
    };
    let lasts = i64::try_from(seconds).ok();
    let seconds = seconds.to_string();
    let lasting = |at: Option<&str>| {
        let mut argv = whence.argv([
            program.as_str(),
            "horizon",
            host,
            &port,
            name,
            roots,
            &seconds,
        ]);
        argv.extend(at.map(|at| ["--at", at]).into_iter().flatten());
        match run(&argv) {
            Ok((true, printed, complained)) => Ok(printed + &complained),
            Ok((false, printed, complained)) => Err(Answer::Failed(format!(
                "{asked}: {}",
                (printed + &complained).trim()
            ))),
            Err(why) => Err(Answer::from(why)),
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

/// `ask-certificate [--horizon=SECONDS] [--untrusted] HOST PORT SECONDS
/// ROOTS`: the certificate a project's test has this machine ask of
/// another (a test's `tls` with `by`), asked from the machine itself as any
/// client of it asks, by the name its resolver answers: `host` on `port`,
/// named `host`, trusted by `roots` for that name -- by its subject
/// alternative names alone, as the prober judges its own `tls`
/// ([`certificate_answer`]) -- and, where a horizon is given, valid that
/// many seconds from now at least, as this daemon's `horizon` reads its
/// end; or, `untrusted`, served and not trusted. One not served at all is
/// neither. Each command it runs is given the test's `seconds`. Where it
/// does not hold, why, on standard error; the verb's exit says whether it
/// holds -- the claim's command holds as it does -- by the daemon's one
/// writer of a command's failure.
pub(crate) fn asked_here(
    (host, port): (&str, u16),
    (roots, seconds): (&str, std::num::NonZeroU64),
    horizon: Option<std::num::NonZeroU64>,
    untrusted: bool,
) -> std::process::ExitCode {
    let patience = std::time::Duration::from_secs(seconds.get());
    let run = |argv: &[&str]| output_within(argv, patience).map(told);
    let answer = certificate_asked(
        (&run, &super::itself),
        Whence::Here,
        (host, host, port),
        (roots, horizon.map(|seconds| (seconds.get(), When::Now))),
        !untrusted,
    );
    crate::program::exited(
        "ask-certificate",
        if answer.holds() {
            Ok(())
        } else {
            Err(format!("{}: {}", answer.word(), answer.detail()))
        },
    )
}

/// What `asked`, a TCP port, answers where it `should` speak TLS or, where
/// not, the clear, from whether OpenSSL's client, asked as
/// [`s_client_speaking`] asks it, `worked`, and what it `said` ([`spoke`]):
/// a port it met no server on answers as [`unmet_answer`] says.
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
        (_, Spoke::Unmet(unmet)) => unmet_answer(unmet, asked, &heard),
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
/// saying, briefly, the handshake it established, and printing its trace
/// (`-trace`), where the certificate the server sent is: both of which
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
        "-trace",
    ]
}

/// What a certificate `asked` answers, from what OpenSSL's client, asked
/// as [`s_client_asking`] asks it, `said` and printed in its `trace`:
/// trusted by the roots for the name, which its subject alternative names
/// carry -- or, where not `should`, served and refused for one of them, as
/// its verify error says, or for naming no host there. One not served at
/// all is neither: turned away where the server answered the hello with an
/// alert, refused the connection or closed it ([`unmet`]), unanswered where
/// it timed out.
///
/// A name is a subject alternative name's alone (RFC 9525, section 2): its
/// subject's common name names nothing. OpenSSL's client, asked for a name,
/// matches the common name where the certificate has no DNS name among its
/// alternative names, and has no option to keep it from that; so the
/// certificate it verified is read from its trace ([`served_names`]), and
/// one with no DNS name there is refused for its name however the
/// handshake went.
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
fn certificate_answer(should: bool, (trace, said): (&str, &str), asked: &str) -> Answer {
    // Read by whole lines, a refusal first: a server's certificate is
    // printed into the same output where it fails to verify (its subject on
    // OpenSSL's `depth=` line), so a subject that says CONNECTION
    // ESTABLISHED must not pass for the line OpenSSL writes itself.
    let refused = said
        .lines()
        .find(|line| line.starts_with("verify error:"))
        .map(str::trim);
    let established =
        refused.is_none() && said.lines().any(|line| line == "CONNECTION ESTABLISHED");
    // Whether the certificate names a host among its alternative names:
    // the common name OpenSSL matched where it names none is no name.
    let named = served_names(trace).map(|names| !names.is_empty());
    match (should, established, named, refused) {
        // All the client said, by its digest; or the one verify error it
        // was refused by, or that it names no host where a name is, a value.
        (true, true, Some(true), _) => Answer::Ok(content(said)),
        (false, false, _, Some(why)) => Answer::Ok(value(why)),
        (false, true, Some(false), _) => Answer::Ok(value(UNNAMED)),
        (true, true, Some(false), _) => Answer::Failed(format!("{asked}: {UNNAMED}")),
        (_, true, None, _) => Answer::Failed(format!(
            "{asked}: no certificate the server sent is read from OpenSSL's trace"
        )),
        (true, false, _, Some(why)) => Answer::Failed(format!("{asked}: {why}")),
        (false, true, Some(true), _) => Answer::Failed(format!(
            "{asked} is served with a certificate the roots trust for the name"
        )),
        (_, false, _, None) => {
            let why = format!(
                "{asked} serves no certificate: {}",
                said.lines()
                    .find(|line| line.contains("error") || line.contains("errno"))
                    .unwrap_or("openssl's client failed")
                    .trim()
            );
            if said.contains("SSL alert number") {
                return Answer::Refused(why);
            }
            match unmet(said) {
                Some(Unmet::Refused | Unmet::Closed) => Answer::Refused(why),
                Some(Unmet::Unanswered) => Answer::Silent(why),
                Some(Unmet::Unconnected) | None => Answer::Failed(why),
            }
        }
    }
}

/// Why a certificate that verified for a name by its common name alone is
/// not trusted for it.
pub(super) const UNNAMED: &str = "the certificate names no host among its subject alternative names, \
                       and its common name names none (RFC 9525, section 2)";

/// The DNS names among the subject alternative names of the certificate
/// OpenSSL's client was sent first -- the server's own -- as its `trace`
/// prints it: `ASN.1Cert, length=<n>`, the certificate in words, and its
/// PEM. None where no such certificate is read, or where one of its DNS
/// names holds what no DNS name does, which is read as no name at all.
///
/// The certificate's words carry what its server wrote into it, a PEM
/// among them; one written into a certificate is shorter than the
/// certificate it is part of, so the PEM read is the first whose DER is
/// the length OpenSSL counted -- and none past the next certificate's
/// line, the server's own certificate printed whole before it.
fn served_names(trace: &str) -> Option<Vec<String>> {
    const SENT: &str = "ASN.1Cert, length=";
    let mut lines = trace.lines();
    let length: usize = lines
        .by_ref()
        .find_map(|line| line.trim_start().strip_prefix(SENT)?.parse().ok())?;
    let leaf = certificates(lines.take_while(|line| !line.trim_start().starts_with(SENT)))
        .into_iter()
        .find(|read| read.der().is_ok_and(|der| der.len() == length))?;
    leaf.dns_names().ok()
}

/// The DNS names among the subject alternative names of the certificate
/// curl was sent first -- the server's own -- as its write-out `said` it
/// ([`CURL_CERTIFICATES`]): how many certificates the server sent, on a
/// line of its own, then each in words and as PEM, the server's own first.
/// None where no such certificate is read, or where one of its DNS names
/// holds what no DNS name does.
///
/// The words carry what the server wrote into its certificates, a PEM
/// among them, which curl prints before the PEM of the certificate that
/// carries it; so a certificate is read only where the PEMs are exactly as
/// many as the certificates curl counted, none of them written into
/// another.
pub(super) fn curl_served_names(said: &str) -> Option<Vec<String>> {
    let mut lines = said.lines();
    let sent: usize = lines.next()?.parse().ok()?;
    let read = certificates(lines);
    (read.len() == sent).then_some(read.first()?.dns_names().ok()?)
}

/// What curl writes out, beside the page, of the certificates a server
/// sent it: on its standard error, apart from the page, how many, then
/// each in words and as PEM (`%{num_certs}`, `%{certs}`, curl(1)), which
/// [`curl_served_names`] reads.
pub(super) const CURL_CERTIFICATES: &str = "%{stderr}%{num_certs}\\n%{certs}";

/// Every certificate written as PEM among `lines`, in their order: each
/// from a line that begins one to the line that ends it.
fn certificates<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<Certificate> {
    const BEGINS: &str = "-----BEGIN CERTIFICATE-----";
    const ENDS: &str = "-----END CERTIFICATE-----";
    let mut read = Vec::new();
    let mut pem: Option<String> = None;
    for line in lines {
        if line == BEGINS {
            pem = Some(String::new());
        }
        let Some(text) = pem.as_mut() else {
            continue;
        };
        text.push_str(line);
        text.push('\n');
        if line == ENDS {
            read.extend(Certificate::read_pem(text.as_bytes()).ok());
            pem = None;
        }
    }
    read
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
pub(super) mod tests {
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    use atomos_port::Port;
    use atomos_testkit::listening::{self, Transport};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Spoke, Unmet, certificate_answer, s_client_asking, s_client_speaking, spoke, spoken_answer,
    };
    use crate::answer::{Answer, Unran, content, value};
    use crate::probe::ports::{Reached, open_in, reaching};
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
        type Said = Result<(bool, &'static str), Unran>;
        let established: Said = Ok((true, "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\n"));
        let expired: Said = Ok((false, "verify error:num=10:certificate has expired\n"));
        let unstarted = |why: &str| Said::Err(Unran::Unstarted(why.to_owned()));
        let trace = traced(&[&["site.test"]]);
        let asked = |s_client: &Said, verb: &Said, horizon: Option<u64>, should: bool| {
            let commands = std::cell::RefCell::new(Vec::new());
            let run = |argv: &[&str]| {
                commands.borrow_mut().push(argv.join(" "));
                // The verb prints its end; OpenSSL's client its trace, and
                // what it says of the handshake beside it.
                if argv.contains(&"horizon") {
                    verb.clone()
                        .map(|(worked, printed)| (worked, printed.to_owned(), String::new()))
                } else {
                    s_client
                        .clone()
                        .map(|(worked, said)| (worked, trace.clone(), said.to_owned()))
                }
            };
            let answer = super::certificate_asked(
                (&run, &crate::probe::itself),
                super::Whence::Inside("probe0", "lan"),
                ("192.0.2.1", "site.test", 443),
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
        let (answer, commands) = asked(&established, &Ok((true, "")), Some(86_400), true);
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
            asked(&established, &short, Some(259_200), true).0,
            Answer::Failed(
                "site.test on 192.0.2.1:443 from lan: horizon: the certificate ends in 1d, within \
                 its horizon of 3d"
                    .to_owned()
            )
        );
        assert_eq!(
            asked(
                &established,
                &unstarted("ip: no such namespace"),
                Some(60),
                true
            )
            .0,
            Answer::Failed("ip: no such namespace".to_owned())
        );
        for (s_client, horizon, should, holds) in [
            (&expired, Some(60), true, false),
            (&established, None, true, true),
            (&expired, Some(60), false, true),
        ] {
            let (answer, commands) = asked(s_client, &unstarted("never asked"), horizon, should);
            assert_eq!(matches!(answer, Answer::Ok(_)), holds, "{answer:?}");
            assert_eq!(commands.len(), 1, "{commands:?}");
        }
        // A client killed at its patience is no answer, and the verb the
        // same.
        let unanswered = |why: &str| Said::Err(Unran::Unanswered(why.to_owned()));
        assert_eq!(
            asked(
                &unanswered("openssl did not answer within 30 seconds"),
                &unstarted("never asked"),
                Some(60),
                true
            )
            .0,
            Answer::Silent("openssl did not answer within 30 seconds".to_owned())
        );
        assert_eq!(
            asked(
                &established,
                &unanswered("horizon did not answer within 30 seconds"),
                Some(60),
                true
            )
            .0,
            Answer::Silent("horizon did not answer within 30 seconds".to_owned())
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
        let trace = traced(&[&["site.test"]]);
        let asked = |found: &dyn Fn() -> Result<PathBuf, String>| {
            let commands = std::cell::RefCell::new(Vec::new());
            let run = |argv: &[&str]| {
                commands.borrow_mut().push(argv.join(" "));
                Ok((true, trace.clone(), "CONNECTION ESTABLISHED\n".to_owned()))
            };
            let answer = super::certificate_asked(
                (&run, found),
                super::Whence::Inside("probe0", "lan"),
                ("192.0.2.1", "site.test", 443),
                ("/run/roots.pem", Some((86_400, super::When::Now))),
                true,
            );
            (answer, commands.into_inner().len())
        };
        assert_eq!(
            asked(&|| Err("where this daemon is: No such file or directory".to_owned())),
            (
                Answer::Unasked(
                    "not asked: where this daemon is: No such file or directory".to_owned()
                ),
                1
            )
        );
        let unnamed = PathBuf::from(std::ffi::OsStr::from_bytes(b"/usr/bin/atomos-\xfftestd"));
        let (answer, commands) = asked(&|| Ok(unnamed.clone()));
        assert!(
            matches!(&answer, Answer::Unasked(why)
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
        let trace = traced(&[&["site.test"]]);
        let asked = |now: (bool, &'static str), at: (bool, &'static str)| {
            let commands = std::cell::RefCell::new(Vec::new());
            let run = |argv: &[&str]| {
                commands.borrow_mut().push(argv.join(" "));
                let (worked, said) = if argv.contains(&"--at") {
                    at
                } else if argv.contains(&"horizon") {
                    now
                } else {
                    return Ok((true, trace.clone(), "CONNECTION ESTABLISHED\n".to_owned()));
                };
                Ok((worked, said.to_owned(), String::new()))
            };
            let answer = super::certificate_asked(
                (&run, &crate::probe::itself),
                super::Whence::Inside("probe0", "lan"),
                ("192.0.2.1", "site.test", 443),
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

    /// Requirement M3.150 and REQ-CRYPTO-278 (`tls` with `by`, asked on the
    /// machine that asks another: `ask-certificate`), by a stand-in for what
    /// the verb runs, the oracle docs/boot/testd.md's `ask-certificate`:
    /// OpenSSL's client and this daemon's `horizon` are run on the machine
    /// itself, no namespace entered, at the name as its resolver answers it
    /// and for that name -- judged as the prober judges its own `tls`, said
    /// of the name and its port alone.
    #[test]
    fn a_certificate_asked_here_is_asked_by_its_name_from_the_machine_itself() {
        let trace = traced(&[&["db.example"]]);
        let asked = |verb: (bool, &'static str), should: bool| {
            let commands = std::cell::RefCell::new(Vec::new());
            let run = |argv: &[&str]| {
                commands.borrow_mut().push(argv.join(" "));
                if argv.contains(&"horizon") {
                    Ok((verb.0, verb.1.to_owned(), String::new()))
                } else {
                    Ok((true, trace.clone(), "CONNECTION ESTABLISHED\n".to_owned()))
                }
            };
            let answer = super::certificate_asked(
                (&run, &crate::probe::itself),
                super::Whence::Here,
                ("db.example", "db.example", 4460),
                ("/roots.pem", Some((86_400, super::When::Now))),
                should,
            );
            (answer, commands.into_inner())
        };
        let program = crate::probe::itself().expect("this program");
        let program = program.display();
        let (answer, commands) = asked((true, "1000000\n"), true);
        assert_eq!(answer, Answer::Ok(value("1000000")));
        assert_eq!(
            commands[0],
            s_client_asking("db.example:4460", "db.example", "/roots.pem").join(" ")
        );
        assert_eq!(
            commands[1],
            format!("{program} horizon db.example 4460 db.example /roots.pem 86400")
        );
        let words: Vec<&str> = commands[1].split(' ').collect();
        assert_eq!(
            crate::program::tests::reached(&words, &program.to_string()),
            ["horizon"]
        );
        let short = "horizon: the certificate ends in 1d, within its horizon of 3d\n";
        assert_eq!(
            asked((false, short), true).0,
            Answer::Failed(format!("db.example on db.example:4460: {}", short.trim()))
        );
        // Trusted, and to be untrusted: no horizon asked of it.
        let (answer, commands) = asked((true, "1000000\n"), false);
        assert!(matches!(answer, Answer::Failed(_)), "{answer:?}");
        assert_eq!(commands.len(), 1, "{commands:?}");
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
                "-brief",
                "-trace"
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
        assert_eq!(found, [Ok(Reached::Answered), Ok(Reached::TurnedAway)]);
        assert_eq!(
            heard,
            [
                Spoke::Tls,
                Spoke::Tls,
                Spoke::Clear,
                Spoke::Unmet(Unmet::Refused)
            ]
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
            (Spoke::Unmet(Unmet::Closed), Spoke::Unmet(Unmet::Closed))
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
        assert_eq!(spoke(false, closed), Spoke::Unmet(Unmet::Closed));
        // Nor a reset: a server that drops the hello unread is not the clear.
        assert_eq!(
            spoke(false, "Connecting to 127.0.0.1\nwrite:errno=104\n"),
            Spoke::Unmet(Unmet::Closed)
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: equivalence partitioning.
    /// Oracle: reference, OpenSSL's `s_server`. The prober's own arguments
    /// and verdict against OpenSSL's server: trusted by the root that issued
    /// it, for its name -- and refused by another root, and for another
    /// name, each saying why; and a certificate that names its host in its
    /// common name alone, with which OpenSSL's client completes the
    /// handshake, refused for the name.
    #[test]
    fn a_port_that_turns_the_client_away_is_refused_and_one_that_never_answers_is_silent() {
        // Technique: partition -- each way OpenSSL's client meets no server
        // to speak with, as OpenSSL 3 prints its connect failing, and the
        // claim either way. Oracle: the outcome rules (M3.226): a
        // reset, a refusal or an ICMP unreachable turns the asker away, a
        // connection timed out is no answer.
        let failed_to = |why: &str, errno: u8| {
            format!(
                "40F7:error:8000006F:system library:BIO_connect:{why}:../crypto/bio/bio_sock2.c:\
                 125:calling connect()\n40F7:error:10000067:BIO routines:BIO_connect:connect \
                 error:../crypto/bio/bio_sock2.c:127:\nconnect:errno={errno}\n"
            )
        };
        let asked = "tcp/443 at 192.0.2.1 from lan";
        for (said, unmet) in [
            (failed_to("Connection refused", 111), Unmet::Refused),
            (failed_to("No route to host", 113), Unmet::Refused),
            (failed_to("Network is unreachable", 101), Unmet::Refused),
            (failed_to("Connection timed out", 110), Unmet::Unanswered),
            (
                "Connecting to 127.0.0.1\nwrite:errno=104\n".to_owned(),
                Unmet::Closed,
            ),
        ] {
            assert_eq!(spoke(false, &said), Spoke::Unmet(unmet), "{said}");
        }
        assert!(matches!(
            super::unmet_answer(Unmet::Refused, asked, "connect:errno=111"),
            Answer::Refused(why) if why.starts_with(asked)
        ));
        assert!(matches!(
            super::unmet_answer(Unmet::Closed, asked, "write:errno=104"),
            Answer::Refused(why) if why.contains("closes or resets")
        ));
        assert!(matches!(
            super::unmet_answer(Unmet::Unanswered, asked, "connect:errno=110"),
            Answer::Silent(why) if why.contains("timed out")
        ));
        assert!(matches!(
            super::unmet_answer(Unmet::Unconnected, asked, "connect:errno=99"),
            Answer::Failed(why) if why.starts_with(asked)
        ));
        // A certificate asked of the same, with no trace of a certificate
        // sent: an alert in place of the handshake turns it away too.
        let alerted = "Connecting to 10.88.0.1\n40F7:error:0A000458:SSL routines:\
                       ssl3_read_bytes:tlsv1 unrecognized name:../ssl/record/rec_layer_s3.c:\
                       1584:SSL alert number 112\n";
        for should in [true, false] {
            assert!(matches!(
                certificate_answer(should, ("", alerted), asked),
                Answer::Refused(why) if why.contains("SSL alert number 112")
            ));
            assert!(matches!(
                certificate_answer(should, ("", &failed_to("Connection refused", 111)), asked),
                Answer::Refused(why) if why.contains("Connection refused")
            ));
            assert!(matches!(
                certificate_answer(should, ("", &failed_to("Connection timed out", 110)), asked),
                Answer::Silent(why) if why.contains("Connection timed out")
            ));
        }
        // In the clear: another answer, which says something.
        assert!(matches!(
            certificate_answer(
                true,
                (
                    "",
                    "40F7:error:0A00010B:SSL routines:ssl3_get_record:wrong version number:\
                     ../ssl/record/ssl3_record.c:354:\n"
                ),
                asked
            ),
            Answer::Failed(why) if why.contains("wrong version number")
        ));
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
            Spoke::Unmet(Unmet::Refused)
        );
        assert_eq!(
            spoke(false, "No route to host\n"),
            Spoke::Unmet(Unmet::Refused)
        );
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
        let temporary = tempfile::Builder::new()
            .prefix("atomos-certified-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let wiki = openssl_certified(at, "wiki", "wiki.example", true);
        let (other, _) = openssl_certified(at, "other", "other.example", true);
        let common = openssl_certified(at, "common", "wiki.example", false);
        let asked = |port: u16, name: &str, roots: &std::path::Path| {
            let (connect, roots) = (format!("127.0.0.1:{port}"), roots.display().to_string());
            let argv = s_client_asking(&connect, name, &roots);
            let out = atomos_testkit::run::command(argv[0])
                .args(&argv[1..])
                .stdin(std::process::Stdio::null())
                .output()
                .expect("openssl's client runs");
            let (trace, said) = (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            );
            let answers =
                [true, false].map(|should| certificate_answer(should, (&trace, &said), name));
            (said, answers)
        };
        let (mut server, port) = openssl_serving(&wiki);
        let trusted = asked(port, "wiki.example", &wiki.0);
        let by_another = asked(port, "wiki.example", &other);
        let for_another = asked(port, "other.example", &wiki.0);
        let _ = server.kill();
        let _ = server.wait();
        let (mut server, port) = openssl_serving(&common);
        let by_common_name = asked(port, "wiki.example", &common.0);
        let _ = server.kill();
        let _ = server.wait();
        assert!(
            matches!(trusted.1, [Answer::Ok(_), Answer::Failed(_)]),
            "{trusted:?}"
        );
        for (said, answers) in [by_another, for_another] {
            assert!(said.contains("verify error:"), "{said}");
            assert!(
                matches!(answers, [Answer::Failed(_), Answer::Ok(_)]),
                "{said}"
            );
        }
        // OpenSSL's client takes the common name where no alternative name
        // is; the prober does not.
        let (said, answers) = by_common_name;
        assert!(
            said.lines().any(|line| line == "CONNECTION ESTABLISHED"),
            "{said}"
        );
        assert_eq!(
            answers,
            [
                Answer::Failed(format!("wiki.example: {}", super::UNNAMED)),
                Answer::Ok(value(super::UNNAMED))
            ]
        );
    }

    /// A certificate of its own key for `name`, made by OpenSSL's command
    /// into `at` as `file`: its subject's common name the name, and the name
    /// among its subject alternative names where `named`. Its file, and its
    /// key's.
    pub(in crate::probe) fn openssl_certified(
        at: &std::path::Path,
        file: &str,
        name: &str,
        named: bool,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let (certificate, key) = (
            at.join(format!("{file}.pem")),
            at.join(format!("{file}.key")),
        );
        let alternative = format!("subjectAltName=DNS:{name}");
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
            .args(
                named
                    .then_some(["-addext", alternative.as_str()])
                    .into_iter()
                    .flatten(),
            )
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&certificate)
            .output()
            .expect("openssl runs")
            .status;
        assert!(status.success(), "{file}'s certificate");
        (certificate, key)
    }

    /// OpenSSL's server, serving a certificate and its key: the server, and
    /// the port it listens on.
    pub(in crate::probe) fn openssl_serving(
        (certificate, key): &(std::path::PathBuf, std::path::PathBuf),
    ) -> (std::process::Child, u16) {
        listening::started(
            Transport::Tcp,
            |port| {
                atomos_testkit::run::command("openssl")
                    .args(["s_server", "-www", "-accept", &format!("127.0.0.1:{port}")])
                    .arg("-cert")
                    .arg(certificate)
                    .arg("-key")
                    .arg(key)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            },
            std::process::Child::id,
        )
        .expect("openssl's server listens on a port of its own")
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
        // Its trace: the certificate it was sent, which names the clock.
        let trace = traced(&[&["clock.example"]]);
        let answer = |should: bool, said: &str| certificate_answer(should, (&trace, said), asked);
        assert_eq!(
            answer(true, established_then_closed),
            Answer::Ok(content(established_then_closed))
        );
        assert_eq!(
            answer(false, established_then_closed),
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
            answer(true, forged),
            Answer::Failed(format!(
                "{asked}: verify error:num=20:unable to get local issuer certificate"
            ))
        );
        assert_eq!(
            answer(false, forged),
            Answer::Ok(value(
                "verify error:num=20:unable to get local issuer certificate"
            ))
        );
        // The same end of file with no handshake before it: no certificate,
        // the server having turned the client away.
        let closed = "Connecting to 10.88.0.1\n\
             40E7:error:0A000126:SSL routines::unexpected eof while reading:../ssl/record/rec_layer_s3.c:698:\n";
        for should in [true, false] {
            assert_eq!(
                answer(should, closed),
                Answer::Refused(format!(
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
            answer(false, refused),
            Answer::Ok(value(
                "verify error:num=20:unable to get local issuer certificate"
            ))
        );
        assert_eq!(
            answer(true, refused),
            Answer::Failed(format!(
                "{asked}: verify error:num=20:unable to get local issuer certificate"
            ))
        );
        // The client that quit first, as it did most of the time, said the
        // same line; one that ended well without it completed no handshake.
        assert_eq!(
            answer(true, "Connecting to 10.88.0.1\nCONNECTION ESTABLISHED\n"),
            Answer::Ok(content("Connecting to 10.88.0.1\nCONNECTION ESTABLISHED\n"))
        );
        assert!(matches!(
            certificate_answer(true, ("", ""), asked),
            Answer::Failed(_)
        ));
    }

    /// Verifies: REQ-CRYPTO-278. Technique: decision table. Oracle:
    /// specification, RFC 9525 section 2. A handshake OpenSSL's client
    /// established for a name holds a `tls` claim where the certificate it
    /// traced names a host among its subject alternative names, and fails it
    /// -- holding `tls-not` -- where that certificate names none, whatever
    /// its common name: OpenSSL's client matched the common name; no client
    /// of atomos does. An established handshake whose certificate is not
    /// read from the trace fails either.
    #[test]
    fn a_certificate_naming_its_host_in_its_common_name_alone_is_refused_for_the_name() {
        let asked = "clock.example on 10.88.0.1:4460 from lab";
        let said = "CONNECTION ESTABLISHED\nVerified peername: clock.example\n";
        let unnamed = format!("{asked}: {}", super::UNNAMED);
        for (names, holds) in [
            (&["clock.example"][..], true),
            (&["other.example", "clock.example"][..], true),
            (&[][..], false),
            (&["192.0.2.1"][..], false),
        ] {
            let trace = traced(&[names]);
            let answers =
                [true, false].map(|should| certificate_answer(should, (&trace, said), asked));
            if holds {
                assert_eq!(answers[0], Answer::Ok(content(said)), "{names:?}");
                assert!(matches!(answers[1], Answer::Failed(_)), "{names:?}");
            } else {
                assert_eq!(answers[0], Answer::Failed(unnamed.clone()), "{names:?}");
                assert_eq!(answers[1], Answer::Ok(value(super::UNNAMED)), "{names:?}");
            }
        }
        // The server's own certificate is the first it sent: an authority
        // after it that names a host names nothing of the server's.
        let chained = traced(&[&[], &["clock.example"]]);
        assert_eq!(
            certificate_answer(true, (&chained, said), asked),
            Answer::Failed(unnamed)
        );
        for should in [true, false] {
            assert_eq!(
                certificate_answer(should, ("", said), asked),
                Answer::Failed(format!(
                    "{asked}: no certificate the server sent is read from OpenSSL's trace"
                ))
            );
        }
    }

    /// Verifies: REQ-CRYPTO-278. Technique: error guessing. Oracle:
    /// relation. The certificate read from OpenSSL's trace is the one it
    /// counted the length of: a PEM its server wrote into the certificate's
    /// words is shorter than the certificate, and names nothing of it; a
    /// certificate cut short, or not there at all, is no certificate read.
    #[test]
    fn the_certificate_read_from_the_trace_is_the_one_openssl_counted() {
        let (unnamed, unnamed_pem) = issued(&[]);
        let (named, named_pem) = issued(&["clock.example"]);
        let sent = |length: usize, words: &str, pem: &str| {
            format!(
                "      certificate_list, length=900\n        ASN.1Cert, length={length}\n\
                 ------details-----\nCertificate:\n{words}{pem}------------------\n"
            )
        };
        // Words that carry a PEM which names the host: the certificate's own
        // PEM after them is the one read.
        let carrying = sent(unnamed.len(), &named_pem, &unnamed_pem);
        assert_eq!(super::served_names(&carrying), Some(Vec::new()));
        assert_eq!(
            super::served_names(&sent(named.len(), "", &named_pem)),
            Some(vec!["clock.example".to_owned()])
        );
        // A length that is none of the PEMs', and a PEM cut before its end.
        assert_eq!(super::served_names(&sent(7, "", &named_pem)), None);
        let cut = named_pem.replace("-----END CERTIFICATE-----\n", "");
        assert_eq!(super::served_names(&sent(named.len(), "", &cut)), None);
        assert_eq!(super::served_names("no trace\n"), None);
    }

    /// Verifies: REQ-CRYPTO-278. Technique: error guessing. Oracle:
    /// relation. The certificate read from what curl wrote out is the first
    /// of as many PEMs as curl counted certificates, the server's own: one
    /// PEM more -- written into a certificate's words, before its own -- or
    /// one fewer, and none is read.
    #[test]
    fn the_certificate_read_from_curl_s_write_out_is_the_first_of_those_it_counted() {
        let (_, unnamed) = issued(&[]);
        let (_, named) = issued(&["clock.example"]);
        let words = "Subject:CN = clock.example\nIssuer:CN = clock.example\n";
        let written = |sent: usize, certificates: &[&str]| {
            let each: String = certificates.iter().flat_map(|pem| [words, *pem]).collect();
            format!("{sent}\n{each}")
        };
        assert_eq!(
            super::curl_served_names(&written(1, &[&named])),
            Some(vec!["clock.example".to_owned()])
        );
        assert_eq!(
            super::curl_served_names(&written(2, &[&unnamed, &named])),
            Some(Vec::new())
        );
        let carrying = format!("1\n{words}{named}{unnamed}");
        assert_eq!(super::curl_served_names(&carrying), None);
        assert_eq!(super::curl_served_names(&written(2, &[&named])), None);
        assert_eq!(super::curl_served_names("0\n"), None);
        assert_eq!(super::curl_served_names(""), None);
    }

    /// Requirement: a certificate's client is read apart -- what it
    /// printed, its trace, and what it complained of, its verdict
    /// (REQ-CRYPTO-278). Technique: partition, a command that prints and
    /// one that fails. Oracle: specification, `Ran`'s own parts.
    #[test]
    fn what_a_command_did_is_told_apart_as_printed_and_complained() {
        let patience = Timeout::Start.duration();
        let printing = crate::answer::ran_once(&["printf", "%s", "a trace"], patience);
        assert_eq!(
            printing.map(super::told),
            Ok((true, "a trace".to_owned(), String::new()))
        );
        let (worked, printed, complained) =
            super::told(crate::answer::ran_once(&["printf"], patience).expect("printf runs"));
        assert_eq!((worked, printed.as_str()), (false, ""));
        assert_ne!(complained, "");
    }

    /// A certificate for `names` among its subject alternative names, its
    /// common name `clock.example`, as the test world issues a server's
    /// (`atomos_pki::profile`'s `WorldServer`, under an authority of the
    /// same key): its DER, and its PEM. Its serial is random, so its length
    /// is read from the one certificate, never from another issued alike.
    pub(in crate::probe) fn issued(names: &[&str]) -> (Vec<u8>, String) {
        use atomos_cryptography::certificate::Issuer;
        use atomos_cryptography::key::PrivateKey;
        use atomos_pki::profile::{self, Profile};
        const UNTIL: i64 = 4_102_444_800;
        let key = PrivateKey::ed25519_from_seed(&[7; 32]).expect("a key");
        let public = key.public().expect("its public half");
        let authority = profile::issue(
            &Profile::WorldAuthority {
                name: "the clock's authority",
            },
            &public,
            Issuer::Itself(&key),
            0,
            UNTIL,
        )
        .expect("an authority");
        let certificate = profile::issue(
            &Profile::WorldServer {
                name: "clock.example",
                names,
            },
            &public,
            Issuer::Authority(&authority, &key),
            0,
            UNTIL,
        )
        .expect("a certificate");
        (
            certificate.der().expect("its DER"),
            certificate.pem().expect("its PEM"),
        )
    }

    /// What OpenSSL's client traces (`-trace`) of a server's Certificate
    /// message that sends a certificate for each of `chain`'s names, all
    /// with the common name `clock.example`, in its order: each counted,
    /// in words, and as PEM (OpenSSL 3, `ssl/t1_trce.c`).
    fn traced(chain: &[&[&str]]) -> String {
        use std::fmt::Write as _;
        let mut trace = "Received Record\n  Certificate, Length=900\n".to_owned();
        for names in chain {
            let (der, pem) = issued(names);
            let _ = write!(
                trace,
                "        ASN.1Cert, length={}\n------details-----\nCertificate:\n    \
                 Subject: CN=clock.example\n{pem}------------------\n",
                der.len()
            );
        }
        trace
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
                    Ok(ran) => {
                        certificate_answer(true, (&ran.printed, ran.complained()), "site.example")
                    }
                    Err(why) => why.into(),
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
            Answer::Unasked(format!(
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
            Answer::Unasked("not asked: udp/443 is no TCP port".to_owned())
        );
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// An `encrypted` claim holds where the port speaks TLS, and one that it is not holds where
    /// it answers in the clear; a port that could not be connected to, or closes before a
    /// word, is evidence of neither (`spoke`, `unmet_answer`).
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
                Answer::Failed(format!(
                    "{asked} is not connected to (OpenSSL: connect:errno=111)"
                ))
            );
            assert_eq!(
                spoken_answer(should, closed, asked),
                Answer::Refused(format!(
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
