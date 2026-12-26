// SPDX-License-Identifier: Apache-2.0

//! The server end to end, under a chain the project's profiles make
//! (decision 0346): its credentials read, a socket served on a port of the
//! loopback's, and authenticators asking it over RADIUS/TLS 1.3 with
//! RADIUS/1.1 (decision 0390) -- atomos's own client, and OpenSSL's
//! `s_client` as the reference client (the oracle tests) -- with every
//! refusal it makes said in its journal. And the program as systemd starts
//! it: its version, an argument, no socket.

use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::time::SystemTime;

use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::INTERNAL_CERTIFICATES;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::tls::{Certified, Client, RADIUS_PROTOCOL, Uninterrupted};
use atomos_pki::domain::ProjectDomain;
use atomos_pki::profile::{self, BACKDATING, DAY, Profile, Usage};
use atomos_radius::attribute::{Attribute, ErrorCause, Octets};
use atomos_radius::framing;
use atomos_radius::packet::{Code, Packet, Token};
use atomos_radiusd::answering::Refusing;
use atomos_radiusd::journal::{Journal, PROGRAM};
use atomos_radiusd::program::{
    self, AUTHENTICATORS, CERTIFICATE, FAILED, KEY, Listeners, ROOT, credentialed, handed, run,
};
use atomos_radiusd::serving::{Accepted, Shared, Work, listening};
use atomos_syscall_process::Errno;
use atomos_testkit::port::Port;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The project domain of these tests.
const DOMAIN: &str = "office.example.com";

/// The RADIUS server's name.
const SERVER: &str = "radius.office.example.com";

/// An authenticator's name.
const SWITCH: &str = "switch-1.office.example.com";

/// A certificate of the project's and its key.
struct Issued {
    certificate: Certificate,
    key: PrivateKey,
}

impl Issued {
    /// Its certificate as PEM, and every certificate of `above` after it.
    fn chain(&self, above: &[&Self]) -> Vec<u8> {
        let mut pem = self.certificate.pem().expect("its PEM").into_bytes();
        for issued in above {
            pem.extend(issued.certificate.pem().expect("its PEM").into_bytes());
        }
        pem
    }

    /// Its key as PEM.
    fn key_pem(&self) -> Vec<u8> {
        self.key
            .pem()
            .expect("its PEM")
            .expose_secret()
            .as_bytes()
            .to_vec()
    }

    /// Its chain up to `above`, presented by atomos's client.
    fn certified(&self, above: &Self) -> Certified {
        Certified::read(
            &self.chain(&[above]),
            &atomos_secret::bytes(&self.key_pem()),
        )
        .expect("its certificate")
    }
}

/// A test's directory (§5d rule 31).
fn directory() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory")
}

/// Now, seconds since 1970.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|since| i64::try_from(since.as_secs()).expect("a time"))
        .expect("after 1970")
}

/// A certificate of `profile` issued by `issuer`, or by its own key where
/// there is none, valid from now for `days`.
fn issued(profile: &Profile<'_>, issuer: Option<&Issued>, days: i64) -> Issued {
    let key = profile::key(KeyKind::probe(INTERNAL_CERTIFICATES.key)).expect("a key");
    let from = now() - BACKDATING;
    let until = match profile {
        Profile::Root { .. } => profile::root_until(from),
        _ => from + days * DAY,
    };
    let certificate = profile::issue(
        profile,
        &key.public().expect("its public half"),
        issuer.map_or(Issuer::Itself(&key), |above| {
            Issuer::Authority(&above.certificate, &above.key)
        }),
        from,
        until,
    )
    .expect("a certificate");
    Issued { certificate, key }
}

/// The project's chain as its RADIUS server sees it.
struct Project {
    root: Issued,
    /// The authority for authenticators.
    authenticators: Issued,
    /// The authority for machines as clients.
    clients: Issued,
    /// The authority for servers.
    servers: Issued,
    /// The RADIUS server's own certificate.
    server: Issued,
}

/// A project of its own: a root, an intermediate for each kind of
/// certificate a RADIUS server meets, and the server's certificate.
fn project() -> Project {
    let domain = ProjectDomain::read(DOMAIN).expect("a domain");
    let root = issued(
        &Profile::Root {
            domain: &domain,
            name: "atomos office root",
        },
        None,
        0,
    );
    let intermediate = |name, usage| {
        issued(
            &Profile::Intermediate {
                domain: &domain,
                name,
                usage,
            },
            Some(&root),
            INTERNAL_CERTIFICATES.intermediate_days,
        )
    };
    let authenticators = intermediate("atomos office authenticators", Usage::Client);
    let clients = intermediate("atomos office clients", Usage::Client);
    let servers = intermediate("atomos office servers", Usage::Serving);
    let server = leaf(&domain, Usage::Serving, SERVER, &servers);
    Project {
        root,
        authenticators,
        clients,
        servers,
        server,
    }
}

/// A leaf of `usage` for `name` under `domain`, issued by `issuer`.
fn leaf(domain: &ProjectDomain, usage: Usage, name: &str, issuer: &Issued) -> Issued {
    issued(
        &Profile::Leaf {
            domain,
            usage,
            names: &[name],
        },
        Some(issuer),
        1,
    )
}

/// A client certificate for `name` issued by `issuer`.
fn client(name: &str, issuer: &Issued) -> Issued {
    let domain = ProjectDomain::read(DOMAIN).expect("a domain");
    leaf(&domain, Usage::Client, name, issuer)
}

impl Project {
    /// The server's credentials, written into `directory` as systemd hands
    /// them.
    fn credentials(&self, directory: &Path) {
        let written = [
            (CERTIFICATE, self.server.chain(&[&self.servers])),
            (KEY, self.server.key_pem()),
            (ROOT, self.root.chain(&[])),
            (AUTHENTICATORS, self.authenticators.chain(&[])),
        ];
        for (name, bytes) in written {
            std::fs::write(directory.join(name), bytes).expect("a credential");
        }
    }
}

/// The journal's lines as a test hears them, and a wait for the next.
#[derive(Clone, Default)]
struct Heard(Arc<(Mutex<Vec<u8>>, Condvar)>);

impl Write for Heard {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let (lines, told) = &*self.0;
        lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        told.notify_all();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Heard {
    /// Everything said, once something said holds `wanted`; everything
    /// said where nothing did within the answer's time.
    fn once(&self, wanted: &str) -> String {
        let (lines, told) = &*self.0;
        let unsaid = |said: &mut Vec<u8>| !String::from_utf8_lossy(said).contains(wanted);
        let (said, _waited) = atomos_testkit::waited::notified(
            told,
            lines.lock().unwrap_or_else(PoisonError::into_inner),
            Timeout::Answer,
            unsaid,
        )
        .unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&said).into_owned()
    }
}

/// A server of `project`'s, as `run` makes it of the credentials, on a
/// port of the loopback's it binds itself (§5d rule 37), saying to `heard`:
/// its port, and the directory of its credentials, which the test holds
/// until it ends -- the server serves until then.
fn serving(project: &Project, heard: &Heard) -> (u16, tempfile::TempDir) {
    let directory = directory();
    project.credentials(directory.path());
    let credentials = directory.path().to_owned();
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
    let port = Port::of_listener(&listener)
        .expect("its port")
        .address()
        .port();
    let listeners = Listeners::sorted(vec![OwnedFd::from(listener)]).expect("a TCP socket");
    let journal = Journal::new(PROGRAM, heard.clone());
    std::thread::spawn(move || {
        run(
            Ok(listeners),
            Some(&credentials),
            Arc::new(Refusing),
            &journal,
        )
    });
    (port, directory)
}

/// The connection's stream to `port`, as an authenticator makes it, each
/// read and write bounded (§5d rule 38).
fn stream(port: u16) -> Uninterrupted<TcpStream> {
    let stream = TcpStream::connect(("127.0.0.1", port)).expect("connected");
    Uninterrupted::new(stream, Timeout::Answer.duration())
}

/// A packet of `code` with the token `token` and `attributes`, as bytes.
fn packet(code: Code, token: u8, attributes: Vec<Attribute>) -> Vec<u8> {
    Packet::new(code, Token([0, 0, 0, token]), attributes)
        .expect("a packet")
        .bytes()
}

/// Verifies: decision 0390 (an authenticator of the project completes
/// RADIUS/TLS 1.3 with radius/1.1, its Status-Server is answered
/// Access-Accept, its Access-Request answered as the authentication
/// judges it, its accounting answered Protocol-Error 406, each with its own
/// token, in order). Technique: a scenario through the server's states;
/// oracle: RFC 5997 section 3, RFC 9765 sections 3.3 and 4.2, bis-18
/// section 3.7.
#[test]
fn an_authenticator_s_status_server_and_requests_are_answered_over_radius_1_1() {
    let project = project();
    let heard = Heard::default();
    let (port, _credentials) = serving(&project, &heard);
    let switch = client(SWITCH, &project.authenticators);
    let client = Client::trusting_only_presenting_speaking(
        &project.root.chain(&[]),
        &switch.certified(&project.authenticators),
        RADIUS_PROTOCOL,
    )
    .expect("a client");
    let mut tls = client.connect(SERVER, stream(port)).expect("admitted");
    assert_eq!(tls.protocol(), Some(RADIUS_PROTOCOL));
    let name = Attribute::UserName(Octets::new(b"anonymous".to_vec()).expect("a name"));
    let asked = [
        packet(Code::StatusServer, 1, Vec::new()),
        packet(Code::AccessRequest, 2, vec![name]),
        packet(Code::AccountingRequest, 3, Vec::new()),
    ]
    .concat();
    tls.write_all(&asked).expect("written");
    let answers: Vec<Packet> = (0..3)
        .map(|_| {
            let bytes = framing::next(&mut tls).expect("framed").expect("an answer");
            Packet::read(&bytes).expect("a packet")
        })
        .collect();
    let codes: Vec<(Code, Token)> = answers
        .iter()
        .map(|answer| (answer.code(), answer.token()))
        .collect();
    assert_eq!(
        codes,
        [
            (Code::AccessAccept, Token([0, 0, 0, 1])),
            (Code::AccessReject, Token([0, 0, 0, 2])),
            (Code::ProtocolError, Token([0, 0, 0, 3])),
        ]
    );
    assert_eq!(
        answers[2].attributes(),
        [Attribute::ErrorCause(ErrorCause::UNSUPPORTED_EXTENSION)]
    );
    tls.close();
}

/// What an authenticator holding `presented`, offering ALPN's
/// `protocol`, got from `project`'s server for a Status-Server: an answer,
/// or none.
fn refused(
    project: &Project,
    heard: &Heard,
    presented: &Issued,
    issuer: &Issued,
    protocol: &[u8],
) -> bool {
    let (port, _credentials) = serving(project, heard);
    let client = Client::trusting_only_presenting_speaking(
        &project.root.chain(&[]),
        &presented.certified(issuer),
        protocol,
    )
    .expect("a client");
    // TLS 1.3 completes the client's handshake before the server judges
    // its certificate: the refusal comes as the first read's.
    let Ok(mut tls) = client.connect(SERVER, stream(port)) else {
        return true;
    };
    let answered = tls
        .write_all(&packet(Code::StatusServer, 1, Vec::new()))
        .ok()
        .and_then(|()| framing::next(&mut tls).ok())
        .flatten();
    answered.is_none()
}

/// Verifies: decision 0390 (a machine's client certificate of the same
/// root is no authenticator's: refused in the handshake, said with the
/// authority that issued it). Technique: partition of the client's
/// certificates; oracle: RFC 6614 section 2.3 and the profiles' usages.
#[test]
fn a_machine_s_client_certificate_is_refused_and_said_with_its_issuer() {
    let project = project();
    let heard = Heard::default();
    let laptop = client("laptop.office.example.com", &project.clients);
    assert!(refused(
        &project,
        &heard,
        &laptop,
        &project.clients,
        RADIUS_PROTOCOL
    ));
    let said = heard.once("closed:");
    assert!(
        said.contains(
            "closed: TLS with a client: its certificate is no authenticator's: it is issued by \
             atomos office clients, where an authenticator's is issued by atomos office \
             authenticators (decision 0390)\n"
        ),
        "{said}"
    );
}

/// Verifies: RFC 9765 section 3.3 (an authenticator offering another
/// protocol than radius/1.1 is refused, said). Technique: partition of
/// ALPN's offers; oracle: RFC 9765's table 2.
#[test]
fn an_authenticator_offering_historic_radius_alone_is_refused_and_said() {
    let project = project();
    let heard = Heard::default();
    let switch = client(SWITCH, &project.authenticators);
    assert!(refused(
        &project,
        &heard,
        &switch,
        &project.authenticators,
        b"radius/1.0"
    ));
    let said = heard.once("closed:");
    assert!(said.contains("no application protocol"), "{said}");
}

/// A listener's shared parts over `project`'s server, saying to `heard`.
fn shared(project: &Project, heard: &Heard) -> Shared {
    let directory = directory();
    project.credentials(directory.path());
    Shared {
        server: Arc::new(credentialed(Some(directory.path())).expect("a server")),
        authentication: Arc::new(Refusing),
        journal: Journal::new(PROGRAM, heard.clone()),
        active: Arc::default(),
    }
}

/// Connections from 192.0.2.1, `count` of them, each over a stream of the
/// loopback's that `kept` holds open, then the socket's end.
fn connections(count: usize, kept: &mut Vec<TcpStream>) -> Vec<Accepted> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
    let port = Port::of_listener(&listener)
        .expect("its port")
        .address()
        .port();
    let mut accepted = Vec::new();
    for _ in 0..count {
        kept.push(TcpStream::connect(("127.0.0.1", port)).expect("connected"));
        let (stream, _) = listener.accept().expect("accepted");
        accepted.push(Ok((stream, SocketAddr::from(([192, 0, 2, 1], 50_000)))));
    }
    accepted.push(Err(std::io::Error::from(Errno::INVAL)));
    accepted
}

/// Verifies: accept(2)'s "Error handling" and bis-18 section 3.10 (a
/// failed accept is said and waited out, and said again once one is
/// accepted; a connection past its address's bound, or one that finds no
/// thread, is closed at once, said; a socket that is none ends the
/// thread). Technique: a scenario of accepts; oracle: accept(2).
#[test]
fn accepts_are_waited_out_bounded_and_ended_by_a_socket_that_is_none() {
    let project = project();
    let heard = Heard::default();
    let shared = shared(&project, &heard);
    let mut kept = Vec::new();
    let mut accepts = vec![Err(std::io::Error::from(Errno::MFILE))];
    accepts.extend(connections(
        atomos_radiusd::serving::PER_PEER + 1,
        &mut kept,
    ));
    let mut accepts = accepts.into_iter();
    let held = Mutex::new(Vec::new());
    let ended = listening(
        &mut || accepts.next().expect("an accept"),
        // Each connection's work held, not run: its slot stays taken.
        &|work: Work| {
            held.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(work);
            Ok(())
        },
        &shared,
    );
    assert_eq!(
        atomos_error::said(&ended),
        "a connection could not be accepted: Invalid argument (os error 22)"
    );
    assert_eq!(
        held.lock().expect("held").len(),
        atomos_radiusd::serving::PER_PEER
    );
    assert_eq!(
        heard.once("closed at once"),
        "<3>atomos-radiusd: RADIUS/TLS's socket: a connection could not be accepted, 1 time(s) in \
         a row: Too many open files (os error 24); asked again in 10 ms\n\
         <6>atomos-radiusd: RADIUS/TLS's socket: accepting again, after 1 failure(s) in a row\n\
         <5>atomos-radiusd: a connection from 192.0.2.1:50000 closed at once: 32 from 192.0.2.1 \
         run already\n"
    );
    let threadless = Heard::default();
    let shared = Shared {
        journal: Journal::new(PROGRAM, threadless.clone()),
        active: Arc::default(),
        ..shared
    };
    let mut accepts = connections(1, &mut kept).into_iter();
    listening(
        &mut || accepts.next().expect("an accept"),
        &|_| Err(std::io::Error::from(Errno::AGAIN)),
        &shared,
    );
    assert_eq!(
        threadless.once("closed at once"),
        "<5>atomos-radiusd: a connection from 192.0.2.1:50000 closed at once: no thread could \
         be made: Resource temporarily unavailable (os error 11)\n"
    );
}

/// Verifies: bis-18 section 3.12 and RFC 8446 section 6.1 (a connection
/// its authenticator closes between packets is closed in turn, its slot
/// given back and nothing said). Technique: state transition; oracle:
/// TLS's closure answered.
#[test]
fn a_connection_its_authenticator_closes_between_packets_is_closed_in_turn() {
    let project = project();
    let heard = Heard::default();
    let shared = shared(&project, &heard);
    assert_eq!(
        format!("{shared:?}"),
        "Shared { server: RadiusServer { issuer: \"atomos office authenticators\", .. }, .. }"
    );
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
    let port = Port::of_listener(&listener)
        .expect("its port")
        .address()
        .port();
    let (ended, done) = mpsc::channel();
    let serving = shared.clone();
    std::thread::spawn(move || {
        listening(
            &mut || listener.accept(),
            // Each connection's end told to the test.
            &|work: Work| {
                let ended = ended.clone();
                std::thread::spawn(move || {
                    work();
                    let _ = ended.send(());
                });
                Ok(())
            },
            &serving,
        )
    });
    let switch = client(SWITCH, &project.authenticators);
    let mut tls = Client::trusting_only_presenting_speaking(
        &project.root.chain(&[]),
        &switch.certified(&project.authenticators),
        RADIUS_PROTOCOL,
    )
    .expect("a client")
    .connect(SERVER, stream(port))
    .expect("admitted");
    tls.write_all(&packet(Code::StatusServer, 4, Vec::new()))
        .expect("written");
    let answer = framing::next(&mut tls).expect("framed").expect("an answer");
    assert_eq!(answer, packet(Code::AccessAccept, 4, Vec::new()));
    tls.close();
    atomos_testkit::waited::received(&done, Timeout::Answer).expect("the connection ended");
    assert_eq!(
        shared.active.lock().expect("those running").running(),
        (0, 0)
    );
    assert_eq!(heard.once(""), "");
}

/// Verifies: decision 0390 (the server reads its credentials alone, and
/// says why it cannot start: none handed, a missing one, an authority
/// that is no certificate, a key not the certificate's). Technique:
/// partition of the credentials.
#[test]
fn the_server_cannot_start_without_its_credentials_and_says_why() {
    let project = project();
    let directory = directory();
    let said = |directory: Option<&Path>| {
        atomos_error::said(&credentialed(directory).expect_err("refused"))
    };
    assert_eq!(
        said(None),
        "no credentials directory was handed over ($CREDENTIALS_DIRECTORY is not set)"
    );
    assert_eq!(
        said(Some(directory.path())),
        "the credential `radius.pem` was not handed over"
    );
    project.credentials(directory.path());
    std::fs::write(directory.path().join(ROOT), "no certificate").expect("written");
    assert!(
        said(Some(directory.path())).starts_with("the credential root.pem holds no certificate"),
        "{}",
        said(Some(directory.path()))
    );
    project.credentials(directory.path());
    std::fs::write(directory.path().join(KEY), project.root.key_pem()).expect("written");
    assert!(
        said(Some(directory.path())).contains("key values mismatch"),
        "{}",
        said(Some(directory.path()))
    );
}

/// Verifies: decision 0390 (the server serves TCP sockets alone: a datagram socket, a local one, a file are refused; and what
/// systemd handed another process is none of its). Technique: partition
/// of descriptors; oracle: socket(7).
#[test]
fn only_stream_sockets_of_ip_are_served() {
    let udp = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("a datagram socket");
    let (local, _) = std::os::unix::net::UnixStream::pair().expect("a local pair");
    let directory = directory();
    let file = std::fs::File::create(directory.path().join("file")).expect("a file");
    let kind = "systemd handed it a descriptor that is no TCP socket, where it serves \
                RADIUS/TLS alone and never RADIUS over UDP (decision 0390)";
    for refused in [OwnedFd::from(udp), OwnedFd::from(local)] {
        let error = Listeners::sorted(vec![refused]).expect_err("refused");
        assert_eq!(atomos_error::said(&error), kind);
    }
    let error = Listeners::sorted(vec![OwnedFd::from(file)]).expect_err("refused");
    assert!(
        matches!(error, program::Error::Socket(errno) if errno == Errno::NOTSOCK),
        "{}",
        atomos_error::said(&error)
    );
    let ipv6 = TcpListener::bind(("::1", 0)).or_else(|_| TcpListener::bind(("127.0.0.1", 0)));
    let listeners = Listeners::sorted(vec![OwnedFd::from(ipv6.expect("a TCP socket"))]);
    assert_eq!(listeners.expect("served").into_inner().len(), 1);
    for (pid, count) in [
        (None, Some("1")),
        (Some("8"), Some("1")),
        (Some("7"), None),
        (Some("7"), Some("one")),
        (Some("7"), Some("0")),
    ] {
        let error = handed(pid, count, 7).expect_err("nothing handed");
        assert_eq!(
            atomos_error::said(&error),
            "it is started by its sockets alone, and systemd handed it none"
        );
    }
}

/// Verifies: decision 0390 (what cannot start is said and ends the
/// process with a failure; a socket that is none ends it alike; a process
/// handed none ends at once). Technique: partition of the ends.
#[test]
fn the_server_ends_with_a_failure_and_says_why() {
    let project = project();
    let directory = directory();
    project.credentials(directory.path());
    let ended = |listeners, credentials: Option<&Path>| {
        let heard = Heard::default();
        let status = run(
            listeners,
            credentials,
            Arc::new(Refusing),
            &Journal::new(PROGRAM, heard.clone()),
        );
        (status, heard.once(""))
    };
    assert_eq!(
        ended(Err(program::Error::Unhanded), Some(directory.path())),
        (
            FAILED,
            "<3>atomos-radiusd: it cannot start: it is started by its sockets alone, and systemd \
             handed it none\n"
                .to_owned()
        )
    );
    assert_eq!(
        ended(Ok(Listeners::default()), Some(directory.path())),
        (
            FAILED,
            "<3>atomos-radiusd: it ends: systemd handed it no socket\n".to_owned()
        )
    );
    // A stream socket that does not listen: accept(2) says EINVAL.
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
    let unlistening = TcpStream::connect(Port::of_listener(&listener).expect("its port").address())
        .expect("connected");
    let listeners = Listeners::sorted(vec![OwnedFd::from(unlistening)]).expect("a TCP socket");
    assert_eq!(
        ended(Ok(listeners), Some(directory.path())),
        (
            FAILED,
            "<3>atomos-radiusd: it ends: a connection could not be accepted: Invalid argument \
             (os error 22)\n"
                .to_owned()
        )
    );
}

/// The program run with `arguments` and nothing handed: its status, what
/// it wrote to its standard output and what it said.
fn started(arguments: &[&str]) -> (Option<i32>, String, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-radiusd"))
        .args(arguments)
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Verifies: decision 0068 (the one line every atomos program says to
/// `--version`), and the program's start as systemd makes it: an argument
/// refused, a start without its sockets ended at once, each said on its
/// standard error, which is the journal's. Technique: partition of the
/// arguments.
#[test]
fn the_program_says_its_version_and_refuses_a_start_it_cannot_serve() {
    assert_eq!(
        started(&["--version"]),
        (
            Some(0),
            format!("{}\n", atomos_version::Identity::of("atomos-radiusd")),
            String::new()
        )
    );
    assert_eq!(
        started(&["--port", "1812"]),
        (
            Some(i32::from(FAILED)),
            String::new(),
            "<3>atomos-radiusd: it takes no argument but --version, and was given --port 1812\n"
                .to_owned()
        )
    );
    assert_eq!(
        started(&[]),
        (
            Some(i32::from(FAILED)),
            String::new(),
            "<3>atomos-radiusd: it cannot start: it is started by its sockets alone, and systemd \
             handed it none\n"
                .to_owned()
        )
    );
}

/// What OpenSSL's `s_client`, holding `presented` under `issuer` and
/// trusting `project`'s root, wrote out of what `project`'s server at
/// `port` answered, with `arguments` besides: a Status-Server sent, then a
/// header of a Length no packet has, which ends the connection (bis-18
/// section 3.12), and with it the client.
fn s_client(
    project: &Project,
    port: u16,
    presented: &Issued,
    issuer: &Issued,
    arguments: &[&str],
) -> Vec<u8> {
    let directory = directory();
    let files = [
        ("root.pem", project.root.chain(&[])),
        ("leaf.pem", presented.chain(&[])),
        ("chain.pem", issuer.chain(&[])),
        ("leaf.key", presented.key_pem()),
    ];
    for (name, bytes) in files {
        std::fs::write(directory.path().join(name), bytes).expect("written");
    }
    let connect = format!("127.0.0.1:{port}");
    let mut asked = packet(Code::StatusServer, 1, Vec::new());
    asked.extend_from_slice(&[12, 0, 0, 0]);
    let out = Run::new("openssl")
        .args([
            "s_client",
            "-connect",
            &connect,
            "-servername",
            SERVER,
            "-verify_hostname",
            SERVER,
            "-CAfile",
            "root.pem",
            "-verify_return_error",
            "-cert",
            "leaf.pem",
            "-key",
            "leaf.key",
            "-cert_chain",
            "chain.pem",
            "-alpn",
            "radius/1.1",
            "-nocommands",
            "-quiet",
        ])
        .args(arguments)
        .current_dir(directory.path())
        .stdin(asked)
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    out.stdout
}

/// Verifies: decision 0390 and the brief's integration (a RADIUS/TLS
/// client of the reference's, OpenSSL's `s_client`, completes Status-Server
/// over TLS 1.3 with ALPN radius/1.1; and is refused for TLS 1.2, a
/// certificate of a foreign authority and one that is no authenticator's,
/// each said). Technique: a scenario and its breakers; oracle: OpenSSL's
/// own client, RFC 5997 section 3 and RFC 9765 section 3.3.
#[test]
#[ignore = "an oracle: needs openssl, and the mechanism stage runs it"]
fn openssl_s_client_completes_status_server_and_is_refused_where_it_breaks_a_rule() {
    let project = project();
    let switch = client(SWITCH, &project.authenticators);
    let heard = Heard::default();
    let (port, _credentials) = serving(&project, &heard);
    assert_eq!(
        s_client(
            &project,
            port,
            &switch,
            &project.authenticators,
            &["-tls1_3"]
        ),
        packet(Code::AccessAccept, 1, Vec::new())
    );
    let tls12 = s_client(
        &project,
        port,
        &switch,
        &project.authenticators,
        &["-tls1_2"],
    );
    assert_eq!(tls12, b"");
    let said = heard.once("unsupported protocol");
    assert!(said.contains("unsupported protocol"), "{said}");
    let foreign = self::project();
    let stranger = client(SWITCH, &foreign.authenticators);
    let heard = Heard::default();
    let (port, _credentials) = serving(&project, &heard);
    assert_eq!(
        s_client(&project, port, &stranger, &foreign.authenticators, &[]),
        b""
    );
    let said = heard.once("certificate verify failed");
    assert!(said.contains("certificate verify failed"), "{said}");
    let laptop = client("laptop.office.example.com", &project.clients);
    let heard = Heard::default();
    let (port, _credentials) = serving(&project, &heard);
    assert_eq!(
        s_client(&project, port, &laptop, &project.clients, &[]),
        b""
    );
    let said = heard.once("no authenticator's");
    assert!(said.contains("no authenticator's"), "{said}");
}
