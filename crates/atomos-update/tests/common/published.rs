// SPDX-License-Identifier: Apache-2.0

//! An address versions are fetched from, served over HTTPS to the fetcher
//! under test (decision 0067) -- a Management Server's, once there is one
//! (decision 0098): the tree of a directory, each machine's files under its
//! own name, on the loopback.
//!
//! `openssl s_server -WWW`, as the kiosk's secure origin is served: no TLS
//! of a test's own, for atomos's own code chooses cryptography in one crate
//! alone (decision 0074), and that crate holds a client. A `GET` of a file
//! below the directory is answered with it, one request per connection; a
//! path with `..` in it, a directory, or a file that is not there is
//! answered with OpenSSL's line saying so and no file -- under a status of
//! 200, as `s_server` answers every request, so what the fetcher fetched is
//! held by its signature and its hash, never by the status. The file is
//! opened when a request comes, so one the test changes between two
//! requests -- a part tampered with after it was signed -- is served as it
//! is then. Each file opened is counted ([`Published::fetched`]), as the
//! server says it opened it. It stops when it is dropped.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use atomos_testkit::listening::{self, Transport};

/// What the server says on its standard error before a file it opened.
const OPENED: &str = "FILE:";

/// A directory's tree served over HTTPS, until this is dropped.
#[derive(Debug)]
pub(crate) struct Published {
    server: Child,
    address: SocketAddr,
    /// Beside the directory: the identity, and what the server said.
    beside: PathBuf,
}

impl Published {
    /// Serve the tree of `directory` on the loopback under the certificate
    /// and key `identity` holds, PEM, kept beside it -- in
    /// `<directory>.server`, never among what is served.
    ///
    /// # Panics
    ///
    /// Where nothing can be written beside `directory`, or `openssl
    /// s_server` does not come to listen on a port of its own.
    pub(crate) fn start(directory: &Path, identity: &str) -> Self {
        let mut beside = directory.as_os_str().to_owned();
        beside.push(".server");
        let beside = PathBuf::from(beside);
        std::fs::create_dir_all(&beside).expect("a directory beside the one served");
        let identity_at = beside.join("identity.pem");
        std::fs::write(&identity_at, identity).expect("the identity written");
        let said = beside.join("said");
        // On a port proven its own before anything asks it
        // (`atomos_testkit::listening`).
        let (server, port) = listening::started(
            Transport::Tcp,
            |port| {
                Command::new("openssl")
                    .args(["s_server", "-WWW", "-accept"])
                    .arg(format!("127.0.0.1:{port}"))
                    .arg("-cert")
                    .arg(&identity_at)
                    .arg("-key")
                    .arg(&identity_at)
                    .current_dir(directory)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(std::fs::File::create(&said).expect("its log"))
                    .spawn()
                    .expect("openssl runs")
            },
            Child::id,
        )
        .expect("openssl s_server listens on a port of its own");
        Self {
            server,
            address: SocketAddr::from(([127, 0, 0, 1], port)),
            beside,
        }
    }

    /// Where it is served on the loopback: `https://127.0.0.1:<port>/`.
    #[must_use]
    pub(crate) fn url(&self) -> String {
        format!("https://{}/", self.address)
    }

    /// How many times the file at `path` below the directory was opened to
    /// be served.
    #[must_use]
    pub(crate) fn fetched(&self, path: &str) -> usize {
        std::fs::read_to_string(self.beside.join("said")).map_or(0, |said| {
            said.lines()
                .filter(|line| line.strip_prefix(OPENED) == Some(path))
                .count()
        })
    }
}

impl Drop for Published {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = std::fs::remove_dir_all(&self.beside);
    }
}

/// A certificate for the loopback's address, `127.0.0.1` by name and by
/// address, signed by its own Ed25519 key for a day, and the key: PEM, the
/// certificate first -- an identity for [`Published::start`], which a
/// client given the same text trusts alone. Made by `openssl req`, as an
/// operator makes one.
///
/// # Panics
///
/// Where `openssl` does not run or make one.
#[must_use]
pub(crate) fn identity() -> String {
    let made = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1"])
        .args(["-subj", "/CN=127.0.0.1"])
        .args(["-addext", "subjectAltName=IP:127.0.0.1"])
        .args(["-keyout", "/dev/stdout", "-out", "/dev/stdout"])
        .stdin(Stdio::null())
        .output()
        .expect("openssl runs");
    assert!(
        made.status.success(),
        "a certificate: {}",
        String::from_utf8_lossy(&made.stderr)
    );
    let both = String::from_utf8(made.stdout).expect("PEM is text");
    let end = "-----END CERTIFICATE-----\n";
    let certificate = both
        .find("-----BEGIN CERTIFICATE-----")
        .and_then(|from| Some(&both[from..from + both[from..].find(end)? + end.len()]))
        .expect("a certificate among what openssl wrote");
    let key = both.replace(certificate, "");
    format!("{certificate}{}", key.trim_start())
}
