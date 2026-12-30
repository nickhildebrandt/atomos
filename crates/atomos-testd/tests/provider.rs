// SPDX-License-Identifier: Apache-2.0

//! The provider the prober stands for (Q-135), asked as the tools that ask
//! one ask and as the machine asks it: BIND's `nsupdate` and `dig`, and
//! atomos-dyndns's own client, of the daemon's zone server over DNS over TLS
//! (RFC 7858) with the world's certificate, with the terms `atomos test`
//! hands it; and atomos-dyndns's dyndns2 update and its question for the
//! address, of the daemon's HTTPS with the world's certificate, which it
//! holds as a server of the outside speaks TLS.
//!
//! §7: what stands for the world is held to what the world's own tools say
//! of it, or a provider that took anything would pass every claim.
//!
//! The test of BIND's tools is marked `#[ignore]`, and run by the
//! `mechanism` stage, which lays out Debian's `nsupdate` and `dig`, pinned
//! (decision 0077).

use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Child, Stdio};

use atomos_config::expectations::wire::Keeper;
use atomos_config::schema::dyndns::Protocol;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_dyndns::dyndns2::{self, Outcome};
use atomos_dyndns::{service, tsig, update};
use atomos_testkit::listening::{self, Transport};
use atomos_testkit::timeout::Timeout;

/// The daemon, as cargo built it for this test.
const DAEMON: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// The domain kept, and the key it is kept with: 32 bytes, base64, as
/// `tsig-keygen` prints one.
const DOMAIN: &str = "office.example.com";
const KEY_NAME: &str = "office-update.example.net";
const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const OTHER: &str = "HxwdGxoZGBcWFRQTEhEQDw4NDAsKCQgHBgUEAwIBAAA=";

/// The zone's primary, by its name -- the loopback's, which the program
/// asks it by and the world certifies it for, as it does the provider's
/// name where the prober stands for it.
const PRIMARY: &str = "localhost";

/// The daemon's words that serve the provider in `at` over its own HTTPS
/// on the loopback's `port`, its answers with the address a request came
/// from: those the world's provider is served by (`probe::provider`).
fn served(at: &Path, port: u16) -> Vec<String> {
    vec![
        DAEMON.to_owned(),
        "serve-provider".to_owned(),
        "--address".to_owned(),
        format!("127.0.0.1:{port}"),
        at.display().to_string(),
    ]
}

/// A directory of this test's own, only this user reads.
fn workspace(name: &str) -> tempfile::TempDir {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-provider-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the directory it just made its mode"
    )]
    std::fs::set_permissions(at, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .expect("its mode");
    temporary
}

/// What runs for the test, stopped when it is dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `argv` started on a port of the loopback's, once one of its own sockets
/// listens there (`atomos_testkit::listening`): the port, and what runs.
fn serving(argv: impl Fn(u16) -> Vec<String>) -> (u16, Running) {
    let (running, port) = listening::started(
        Transport::Tcp,
        |port| {
            let argv = argv(port);
            atomos_testkit::run::command(&argv[0])
                .args(&argv[1..])
                .stdin(Stdio::null())
                .spawn()
                .map(Running)
        },
        |running| running.0.id(),
    )
    .expect("it listens on a port of its own");
    (port, running)
}

/// The terms `atomos test` hands the prober for `keeper`, with `secret`,
/// written where the daemon reads them.
fn terms(at: &Path, keeper: &Keeper, secret: &str) {
    let provided =
        atomos_test_image::world::provided(keeper, secret.as_bytes()).expect("stood for");
    std::fs::write(at.join("terms"), provided.terms).expect("written");
}

/// What the provider holds the domain at.
fn record(at: &Path) -> String {
    std::fs::read_to_string(at.join("record")).unwrap_or_default()
}

/// The world's certificate for `host`, and its key, written apart into
/// `at` under the names the prober writes them under for the provider's
/// servers, which read them there.
fn certified(at: &Path, host: &str) {
    let certified =
        atomos_test_image::world::signed(std::time::SystemTime::now(), &[host.to_owned()])
            .expect("the world, signed")
            .certified
            .expect("its certificate");
    std::fs::write(at.join("certificate.pem"), &certified.certificate).expect("written");
    std::fs::write(at.join("key.pem"), certified.key.expose_secret()).expect("written");
}

/// The world's authority, written into `at` for a tool to trust alone.
fn authority(at: &Path) -> std::path::PathBuf {
    let path = at.join("authority.pem");
    std::fs::write(
        &path,
        atomos_test_image::world::authority().expect("the world's authority"),
    )
    .expect("written");
    path
}

/// `nsupdate`, over DNS over TLS to the primary by its name, the world's
/// authority its one root, with the key `secret`, sending `commands`.
fn nsupdate(port: u16, root: &Path, secret: &str, commands: &str) -> std::process::Output {
    let mut child = atomos_testkit::run::pinned("nsupdate")
        .args([
            "-v",
            "-S",
            "-A",
            &root.to_string_lossy(),
            "-H",
            PRIMARY,
            "-y",
            &format!("hmac-sha256:{KEY_NAME}:{secret}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("nsupdate runs; the mechanism stage checks it is there");
    std::io::Write::write_all(
        child.stdin.as_mut().expect("its input"),
        format!("server 127.0.0.1 {port}\n{commands}send\n").as_bytes(),
    )
    .expect("written");
    child.wait_with_output().expect("nsupdate ends")
}

/// The daemon's zone server for the terms of the program keeping [`DOMAIN`]
/// with [`PRIMARY`], over DNS over TLS under the world's certificate, its
/// directory `at`: its port, what runs, and the world's authority, written
/// for a tool to trust alone.
fn zone_server(at: &Path) -> (u16, Running, std::path::PathBuf) {
    // Beside the terms, as the prober writes them for its zone server.
    certified(at, PRIMARY);
    let root = authority(at);
    let (port, running) = serving(|port| {
        terms(
            at,
            &Keeper {
                protocol: Protocol::Rfc2136,
                server: format!("{PRIMARY}:{port}"),
                domain: DOMAIN.to_owned(),
                account: KEY_NAME.to_owned(),
                entry: "tsig".to_owned(),
                address_from: None,
            },
            SECRET,
        );
        vec![
            DAEMON.to_owned(),
            "serve-update".to_owned(),
            format!("127.0.0.1:{port}"),
            at.to_string_lossy().into_owned(),
        ]
    });
    (port, running, root)
}

#[test]
#[ignore = "an oracle: needs the pinned nsupdate and dig, and unshare, and the mechanism stage runs it"]
fn the_provider_takes_what_nsupdate_and_the_program_sign_and_signs_its_answers() {
    let temporary = workspace("rfc2136");
    let at = temporary.path();
    let (port, _serving, root) = zone_server(at);

    // nsupdate finds the zone as it does when it is not told -- the SOA it
    // is answered with -- and believes the answer only where it is signed.
    let added = format!("update delete {DOMAIN} A\nupdate add {DOMAIN} 60 A 203.0.113.7\n");
    let said = nsupdate(port, &root, SECRET, &added);
    assert!(
        said.status.success(),
        "nsupdate: {}",
        String::from_utf8_lossy(&said.stderr)
    );
    assert_eq!(record(at), "203.0.113.7\n");
    // And asked by dig over TLS, the address it now holds.
    let asked = atomos_testkit::run::pinned("dig")
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "+tls",
            &format!("+tls-ca={}", root.display()),
            &format!("+tls-hostname={PRIMARY}"),
            "+short",
            DOMAIN,
            "A",
        ])
        .output()
        .expect("dig runs");
    assert_eq!(String::from_utf8_lossy(&asked.stdout), "203.0.113.7\n");

    // Another key's signature changes nothing, and nsupdate says why.
    let forged = nsupdate(
        port,
        &root,
        OTHER,
        &added.replace("203.0.113.7", "192.0.2.9"),
    );
    assert!(!forged.status.success());
    assert!(
        String::from_utf8_lossy(&forged.stderr).contains("BADSIG"),
        "{}",
        String::from_utf8_lossy(&forged.stderr)
    );
    assert_eq!(record(at), "203.0.113.7\n");

    // The program's own client: the zone found, the update taken, the
    // answer believed -- and a name the key does not keep refused.
    let server = update::Server {
        host: PRIMARY.to_owned(),
        port,
    };
    let client = atomos_cryptography::tls::Client::trusting_only(
        atomos_test_image::world::authority()
            .expect("the world's authority")
            .as_bytes(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a client");
    // SECRET's bytes: 0 to 31.
    let secret = atomos_secret::bytes(&(0u8..32).collect::<Vec<u8>>());
    let key = tsig::Key::new(KEY_NAME, &secret).expect("a key");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    // The zone's question signed with the key, and its answer believed
    // only signed: the provider signs what a signed question asks.
    let zone = update::zone_of(&server, &client, &key, DOMAIN, (0x0102, now)).expect("a zone");
    assert_eq!(zone, "example.com");
    update::send(
        &server,
        &client,
        &key,
        (&zone, DOMAIN),
        Ipv4Addr::new(198, 51, 100, 9),
        (0x0304, now),
    )
    .expect("kept");
    assert_eq!(record(at), "198.51.100.9\n");
    assert!(matches!(
        update::send(
            &server,
            &client,
            &key,
            (&zone, "shop.example.com"),
            Ipv4Addr::new(192, 0, 2, 1),
            (0x0506, now),
        ),
        Err(update::Error::Refused(_))
    ));
    // Signed outside the fudge of the provider's clock: refused, and said so
    // in a way the program reads as the clocks.
    assert!(matches!(
        update::send(
            &server,
            &client,
            &key,
            (&zone, DOMAIN),
            Ipv4Addr::new(192, 0, 2, 1),
            (0x0708, now - 3600),
        ),
        Err(update::Error::Unbelieved(tsig::Unbelieved::Clocks { .. }))
    ));
    assert_eq!(record(at), "198.51.100.9\n");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the program's request given the harness's bound (CONTRIBUTING.md §5d rule 38)"
)]
fn the_provider_takes_the_update_the_program_sends_over_its_https() {
    let temporary = workspace("dyndns2");
    let at = temporary.path();
    // The world's certificate for the loopback's address, as the world
    // serves its provider with one for the provider's name.
    certified(at, "127.0.0.1");
    let (port, _serving) = serving(|port| {
        terms(
            at,
            &Keeper {
                protocol: Protocol::Dyndns2,
                server: format!("https://127.0.0.1:{port}/nic/update"),
                domain: DOMAIN.to_owned(),
                account: "office".to_owned(),
                entry: "dyndns".to_owned(),
                address_from: Some(format!("https://127.0.0.1:{port}/")),
            },
            "pass:word\n",
        );
        served(at, port)
    });
    let authority = atomos_test_image::world::authority().expect("the world's authority");
    let server = format!("https://127.0.0.1:{port}/nic/update");
    // The provider is a server of the world's, which speaks TLS as a server
    // of the outside does: the program asks it as the world's servers are
    // asked, by the authority the world names, for the highest key exchange
    // or the middle one, and no exception (D-20261227-1555-8). Its
    // certificate, which nothing here asks for, is the client's of that one
    // constructor.
    let (shown, key) =
        atomos_cryptography::tls::NtsServer::self_certified("office.test").expect("credentials");
    let certified = atomos_cryptography::tls::Certified::read(
        shown.as_bytes(),
        &atomos_secret::bytes(key.expose_secret().as_bytes()),
    )
    .expect("read");
    let client = atomos_https::Client::trusting_authority_presenting(
        atomos_http_agent::policy::DYNDNS.within(Timeout::Answer.duration()),
        &authority,
        &certified,
        &atomos_cryptography::tls::Exceptions::default(),
        atomos_cryptography::tls::revocation::Authority::Project,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("the world's authority trusted")
    .reaching(&server);
    let kept = |password: &str, domain: &str, address: Ipv4Addr| {
        dyndns2::send(&client, &server, ("office", password), domain, address)
    };
    assert_eq!(
        kept("pass:word", DOMAIN, Ipv4Addr::new(203, 0, 113, 7)).map_err(|error| error.to_string()),
        Ok(Outcome::Kept)
    );
    assert_eq!(record(at), "203.0.113.7\n");
    // The same again is no change, which a provider counts.
    assert_eq!(
        kept("pass:word", DOMAIN, Ipv4Addr::new(203, 0, 113, 7)).map_err(|error| error.to_string()),
        Ok(Outcome::Unchanged)
    );
    // Another password, and another name, change nothing.
    assert!(matches!(
        kept("hunter2", DOMAIN, Ipv4Addr::new(192, 0, 2, 9)),
        Ok(Outcome::Stop(why)) if why.contains("401")
    ));
    assert!(matches!(
        kept("pass:word", "shop.example.com", Ipv4Addr::new(192, 0, 2, 9)),
        Ok(Outcome::Stop(why)) if why.starts_with("nohost")
    ));
    assert_eq!(record(at), "203.0.113.7\n");
    // And where the machine asks for its address: the one it asked from.
    assert_eq!(
        service::asked(&client, &format!("https://127.0.0.1:{port}/"))
            .map_err(|error| error.to_string()),
        Ok(Ipv4Addr::LOCALHOST)
    );
}

/// Verifies: REQ-ARG-17. Technique: partition -- the provider that says
/// where a machine asks from. Oracle: specification (atomos-testd's tree,
/// `atomos_testd::command_line::COMMAND_LINE`).
#[test]
fn the_provider_is_started_as_the_daemon_s_tree_reads_it() {
    let words = served(Path::new("/at"), 443);
    let invocation = atomos_testkit::command_line::started(
        &atomos_testd::command_line::COMMAND_LINE,
        words.get(1..).expect("the daemon's own words"),
    )
    .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(invocation.command().name, "serve-provider");
    assert_eq!(invocation.operands, ["127.0.0.1:443", "/at"]);
    assert_eq!(invocation.given.len(), 1, "--address");
}
