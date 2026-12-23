// SPDX-License-Identifier: Apache-2.0

//! TLS spoken and certificates asked: OpenSSL's client asked whether a port
//! speaks TLS at all, and for a server's certificate, trusted by the roots the
//! prober has.

use std::path::Path;

use atomos_cryptography::tls::GROUPS;
use atomos_error::said;
use atomos_port::{Port, Protocol};
use atomos_test_world::answer::Answer;

use super::{PATIENCE, Prober, RUN};
use crate::answer::output_within;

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
/// A handshake is what OpenSSL says it established, whatever came after:
/// chrony's key exchange completes TLS 1.3 with a client that offers no
/// `ntske/1` and closes at once, and whether the client sees that end of file
/// before it quits on its own is a race it reports by its exit code.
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
    /// root or the instance's, for the name -- or, where not `should`,
    /// served and trusted by neither. One not served at all is neither.
    pub(super) fn certified(
        &self,
        (network, on): (&str, &str),
        name: &str,
        port: u16,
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
        let connect = format!("{address}:{port}");
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(s_client_asking(&connect, name, &roots));
        let asked = format!("{name} on {connect} from {network}");
        match output_within(&argv, PATIENCE) {
            Ok(ran) => certificate_answer(should, &ran.said, &asked),
            Err(why) => Answer::Failed(why),
        }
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
        // What OpenSSL's client said last, for whoever reads a failure: the
        // line that tells a plaintext reply from a closed connection.
        let heard = ran
            .said
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
            .unwrap_or("nothing")
            .chars()
            .take(160)
            .collect::<String>();
        match (should, spoke(ran.worked, &ran.said)) {
            (true, Spoke::Tls) | (false, Spoke::Clear) => Answer::Ok,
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

    /// The roots a page over TLS is trusted by, in one file: the instance's,
    /// where the prober has it.
    pub(super) fn roots(&self) -> Result<String, String> {
        let root = self
            .instance_root()
            .map_err(|why| format!("the prober has no root to trust a page over TLS by: {why}"))?;
        let bundle = std::fs::read_to_string(root)
            .map_err(|error| format!("reading {}: {}", root.display(), said(&error)))?;
        let file = Path::new(RUN).join("page-roots.pem");
        std::fs::write(&file, bundle)
            .map_err(|error| format!("writing {}: {}", file.display(), said(&error)))?;
        Ok(file.display().to_string())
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
/// certificate they refuse. chrony's key exchange completes TLS 1.3 with a
/// client that offers no `ntske/1` and closes at once, without `close_notify`,
/// and whether the client sees that end of file before it quits on its own
/// is a race it reports by its exit code, as [`spoke`] meets it too -- so
/// the exit code says nothing either way: `-brief` prints the line on every
/// handshake it completes, and a client that exits well without it
/// completed none.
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
        (true, true, _) | (false, false, Some(_)) => Answer::Ok,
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
    use std::path::Path;

    use atomos_test_world::answer::Answer;
    use atomos_testkit::listening::{self, Transport};
    use atomos_testkit::timeout::Timeout;

    use super::{Spoke, certificate_answer, s_client_asking, s_client_speaking, spoke};
    use crate::probe::ports::{nmap_scanning, open_ports};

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
            let mut httpd = std::process::Command::new("busybox");
            httpd
                .args(["httpd", "-f", "-p", &format!("127.0.0.1:{port}"), "-h"])
                .arg(at);
            httpd
        });
        let (openssl, tls) = on(&|port| {
            let mut server = std::process::Command::new("openssl");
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
            let mut server = std::process::Command::new("openssl");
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
        let spec = format!("T:{clear},{nothing}");
        let argv = nmap_scanning(false, &spec, "127.0.0.1", false);
        let scanned = std::process::Command::new(argv[0])
            .args(&argv[1..])
            .output()
            .expect("nmap runs");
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
        assert_eq!(
            open_ports(&String::from_utf8_lossy(&scanned.stdout)),
            [format!("tcp/{clear}")]
        );
        assert_eq!(
            heard,
            [Spoke::Tls, Spoke::Tls, Spoke::Clear, Spoke::Nothing]
        );
    }

    /// A certificate for `site.example`, signed by its own key, in `at`: the
    /// certificate's file and the key's.
    fn self_signed(at: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let (certificate, key) = (at.join("site.pem"), at.join("site.key"));
        let made = std::process::Command::new("openssl")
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
        let out = std::process::Command::new(argv[0])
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
        // What OpenSSL's client printed when chrony's key exchange completed
        // TLS 1.3 and closed at once, before the client quit on its own.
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
            let status = std::process::Command::new("openssl")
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
                std::process::Command::new("openssl")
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
            let out = std::process::Command::new(argv[0])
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
        // What OpenSSL's client said when chrony's key exchange completed
        // TLS 1.3 with it, the certificate verified for the name, and closed
        // at once without close_notify -- as it closes on a client that
        // offers no `ntske/1` -- before the client quit on its own: an end
        // of file, and exit status 1 (QA, 2026-12-10: `time:nts/lab` after a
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
            Answer::Ok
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
        assert_eq!(certificate_answer(false, forged, asked), Answer::Ok);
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
        assert_eq!(certificate_answer(false, refused, asked), Answer::Ok);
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
            Answer::Ok
        );
        assert!(matches!(
            certificate_answer(true, "", asked),
            Answer::Failed(_)
        ));
    }

    #[test]
    #[ignore = "an oracle: needs openssl's command, and the mechanism stage runs it"]
    fn the_certificate_is_asked_and_trusted_however_soon_the_server_closes_after_the_handshake() {
        // The prober's own arguments and verdict, against a server that does
        // what chrony's key exchange does to a client that offers no
        // `ntske/1`: TLS 1.3 completed and the connection closed at once,
        // without close_notify. Whether OpenSSL's client sees that end of
        // file before it quits on its own is a race; asked this often, it
        // is lost at least once, and the certificate holds every time.
        const ASKED: usize = 20;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-closing-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let (certificate, key) = self_signed(at);
        let (port, server) = closing_after_the_handshake(&certificate, &key, ASKED);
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
        server.join().expect("the closing server ends");
        let failed: Vec<&Answer> = answers
            .iter()
            .filter(|answer| **answer != Answer::Ok)
            .collect();
        assert!(failed.is_empty(), "{} of {ASKED}: {failed:?}", failed.len());
    }

    /// A TLS server that completes the handshake with each of `clients`,
    /// with `certificate` and `key`, and drops the connection at once: no
    /// ticket after it and no `close_notify`, as chrony's key exchange ends a
    /// connection with a client that offers no `ntske/1`. Its port, and the
    /// thread it ends in.
    fn closing_after_the_handshake(
        certificate: &Path,
        key: &Path,
        clients: usize,
    ) -> (u16, std::thread::JoinHandle<()>) {
        use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};
        let mut acceptor =
            SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("a TLS 1.3 server");
        acceptor
            .set_certificate_chain_file(certificate)
            .expect("its certificate");
        acceptor
            .set_private_key_file(key, SslFiletype::PEM)
            .expect("its key");
        acceptor.set_num_tickets(0).expect("no tickets");
        let acceptor = acceptor.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            for _ in 0..clients {
                let (stream, _) = listener.accept().expect("a client");
                // Dropped as soon as the client's Finished is read: the
                // stream is freed, never shut down.
                drop(acceptor.accept(stream));
            }
        });
        (port, thread)
    }
}
