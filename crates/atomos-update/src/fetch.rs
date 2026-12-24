// SPDX-License-Identifier: Apache-2.0

//! The fetcher: one file of the machine's, asked for by the writer, fetched
//! over HTTPS from the project's update address and handed on as it comes
//! (decision 0067).
//!
//! It runs once for each question, a user systemd makes for the run, with
//! the network and nothing else: no device, no capability, nothing on the
//! machine it may write. It believes nothing either -- it is the writer that
//! checks what it hands on -- so all it decides is what it may be asked:
//! the manifest, one of a version's three files, or the approval of a
//! manifest the velocity brake blocked (decision 0097), by names of a fixed
//! shape, and nothing else at the machine's address.

use std::io::Write;
use std::time::Duration;

use crate::manifest::Part;
use crate::settings::Settings;
use crate::source::Handing;

/// How long a server may take to be reached.
pub const CONNECTING: Duration = Duration::from_secs(30);

/// How long it may take to begin to answer.
pub const ANSWERING: Duration = Duration::from_secs(60);

/// What the writer may ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The manifest of the newest version.
    Manifest,
    /// A part of a version.
    Part {
        /// The version.
        version: String,
        /// Which part.
        part: Part,
    },
    /// The approval of the manifest whose SHA-256 this is
    /// ([`atomos_brake::approval`]).
    Approval {
        /// The manifest's SHA-256.
        statement: [u8; 32],
    },
}

impl Request {
    /// The file's name under the machine's address: what is asked, and what
    /// is fetched.
    #[must_use]
    pub fn file(&self) -> String {
        match self {
            Self::Manifest => "manifest".to_owned(),
            Self::Part { version, part } => part.file(version),
            Self::Approval { statement } => {
                format!("approval.{}", atomos_hexadecimal::encode(statement))
            }
        }
    }

    /// The request a line of the writer's says: the manifest, a part of a
    /// version or an approval, by its file's name.
    ///
    /// # Errors
    ///
    /// [`Error::Request`] for anything else.
    pub fn read(line: &str) -> Result<Self, Error> {
        let asked = line.strip_suffix('\n').unwrap_or(line);
        if asked == "manifest" {
            return Ok(Self::Manifest);
        }
        if let Some(statement) = asked
            .strip_prefix("approval.")
            .and_then(|digest| atomos_hexadecimal::decode(digest).ok())
        {
            return Ok(Self::Approval { statement });
        }
        asked
            .split_once('.')
            .filter(|(version, _)| {
                version.len() == 14 && version.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
            .and_then(|(version, _)| {
                Part::ALL
                    .into_iter()
                    .find(|part| part.file(version) == asked)
                    .map(|part| Self::Part {
                        version: version.to_owned(),
                        part,
                    })
            })
            .ok_or_else(|| Error::Request {
                asked: asked.to_owned(),
            })
    }
}

/// What the fetcher could not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Asked for something it does not fetch.
    #[error(
        "asked for {asked:?}, and the fetcher fetches the manifest, a version's three files and \
         a manifest's approval alone"
    )]
    Request {
        /// What was asked.
        asked: String,
    },
    /// The machine's settings do not read.
    #[error("the fetcher's settings")]
    Machine(#[from] crate::machine::Error),
    /// No address to fetch from: the machine is fed by no Management Server,
    /// and takes what an administrator pushes (decision 0098).
    #[error(
        "the machine has no update address to fetch from -- it is fed by no Management \
         Server, and takes the versions an administrator pushes (`atomos publish`)"
    )]
    Unaddressed,
    /// The question could not be read.
    #[error("reading what the writer asks")]
    Asked(#[source] std::io::Error),
    /// The server could not be asked, or did not answer with the file.
    #[error("fetching {url}")]
    Fetch {
        /// What was asked for.
        url: String,
        /// What the client said, without what the request carried (§6).
        #[source]
        source: atomos_https::Error,
    },
    /// The file could not be fetched to its end, or handed on.
    #[error("handing {url} on to the writer")]
    Handed {
        /// What was fetched.
        url: String,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// The client the fetcher asks with: HTTPS alone, over OpenSSL with the
/// machine's trust store (Q-237), patient with a server's first answer and
/// with none on a file of gigabytes -- the writer gives up on a fetcher that
/// says nothing ([`crate::source::IDLE`]), and systemd on a run that takes
/// longer than its unit allows.
#[must_use]
pub fn client() -> atomos_https::Client {
    atomos_https::Client::new(atomos_https::Configuration {
        https_only: true,
        timeouts: atomos_https::Timeouts {
            connect: Some(CONNECTING),
            receive_response: Some(ANSWERING),
            ..atomos_https::Timeouts::default()
        },
        ..atomos_https::Configuration::default()
    })
}

/// The file `request` names, fetched with `client` from the address
/// `settings` give, handed on to `out` in pieces as it comes ([`Handing`]),
/// and the last piece, which says it is whole, once it all came -- the
/// client's reader fails a body that ends before the length the server said,
/// or before its last chunk: how many bytes. Where anything fails, the last
/// piece is not handed on, and the writer reads the file as cut short.
///
/// # Errors
///
/// [`Error::Unaddressed`] where the machine has no address to fetch from,
/// [`Error::Fetch`] where the server could not be asked or answered with
/// anything but the file, [`Error::Handed`] where the body broke off or
/// `out` took no more.
pub fn fetched(
    client: &atomos_https::Client,
    settings: &Settings,
    request: &Request,
    out: &mut dyn Write,
) -> Result<u64, Error> {
    let url = settings.url(&request.file()).ok_or(Error::Unaddressed)?;
    let mut response = client.get(&url).call().map_err(|source| Error::Fetch {
        url: url.clone(),
        source,
    })?;
    let mut body = response.reader(u64::MAX);
    let mut handing = Handing::onto(out);
    let copied = std::io::copy(&mut body, &mut handing).map_err(|source| Error::Handed {
        url: url.clone(),
        source,
    })?;
    handing
        .finished()
        .map_err(|source| Error::Handed { url, source })?;
    Ok(copied)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, TcpListener};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_testkit::timeout::Timeout;

    use super::{Error, Request, client, fetched};
    use crate::manifest::Part;
    use crate::settings::Settings;
    use crate::source::Handed;

    #[test]
    fn the_writer_may_ask_for_the_manifest_and_a_version_s_three_files_alone() {
        assert_eq!(
            Request::read("manifest\n").expect("read"),
            Request::Manifest
        );
        for part in Part::ALL {
            let file = part.file("20261213T1200Z");
            let request = Request::read(&format!("{file}\n")).expect("read");
            assert_eq!(
                request,
                Request::Part {
                    version: "20261213T1200Z".to_owned(),
                    part
                }
            );
            assert_eq!(request.file(), file);
        }
        let approval = format!("approval.{}", "ab".repeat(32));
        assert_eq!(
            Request::read(&format!("{approval}\n")).expect("read"),
            Request::Approval {
                statement: [0xab; 32]
            }
        );
        assert_eq!(
            Request::Approval {
                statement: [0xab; 32]
            }
            .file(),
            approval
        );
        for asked in [
            "approval.",
            &format!("approval.{}", "AB".repeat(32)),
            &format!("approval.{}", "ab".repeat(31)),
            &format!("approval.{}/../x", "ab".repeat(32)),
            "../../etc/shadow",
            "20261213T1200Z.root.raw/../x",
            "2026121/T1200Z.efi",
            "20261213T1200.efi",
            "20261213T1200Z.tar",
            "manifest.sig",
            "",
        ] {
            let refused = Request::read(asked).expect_err("refused");
            assert!(
                refused.to_string().contains("a manifest's approval alone"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// A server on the loopback that answers one request with `status` and
    /// `body`, and hands back the request's first line.
    fn served(
        status: &'static str,
        body: &'static [u8],
    ) -> (Settings, std::thread::JoinHandle<String>) {
        served_saying(status, body.len(), body)
    }

    /// [`served`], the length said `said`.
    fn served_saying(
        status: &'static str,
        said: usize,
        body: &'static [u8],
    ) -> (Settings, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a client");
            let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("the request");
                head.push(byte[0]);
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {said}\r\nConnection: close\r\n\r\n"
            )
            .and_then(|()| stream.write_all(body))
            .expect("answered");
            String::from_utf8(head)
                .expect("text")
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned()
        });
        // Plain HTTP on the loopback: the settings' reader and the client
        // refuse it on a machine, and the TLS is atomos-https's, tested
        // there.
        let settings = Settings {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            from: Some(format!("http://{}:{port}/office/", Ipv4Addr::LOCALHOST)),
        };
        (settings, handle)
    }

    /// The machine's client but for HTTPS alone: what a fetch of plain HTTP
    /// from the loopback is made with.
    fn plain() -> atomos_https::Client {
        atomos_https::Client::new(atomos_https::Configuration {
            timeouts: atomos_https::Timeouts {
                whole: Some(Timeout::Answer.duration()),
                ..atomos_https::Timeouts::default()
            },
            ..atomos_https::Configuration::default()
        })
    }

    #[test]
    fn the_file_asked_for_is_fetched_from_the_machine_s_address_and_handed_on() {
        let (settings, asked) = served("200 OK", b"atomos-update 1\n");
        let mut out = Vec::new();
        let copied = fetched(&plain(), &settings, &Request::Manifest, &mut out).expect("fetched");
        assert_eq!(copied, 16);
        let mut read = Vec::new();
        Handed::from(&out[..])
            .read_to_end(&mut read)
            .expect("handed over whole");
        assert_eq!(read, b"atomos-update 1\n");
        assert_eq!(
            asked.join().expect("served"),
            "GET /office/gw/manifest HTTP/1.1"
        );
    }

    /// A writer that takes nothing: one that went away.
    struct Gone;

    impl std::io::Write for Gone {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What a fetch handed on to the writer, read as the writer reads it.
    fn read_as_the_writer_does(out: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut read = Vec::new();
        Handed::from(out).read_to_end(&mut read).map(|_| read)
    }

    #[test]
    fn a_file_cut_short_is_handed_on_as_cut_short() {
        // Fewer bytes than the server said, and the connection closed: the
        // client's reader fails, and the last piece is not handed on.
        let (settings, _asked) = served_saying("200 OK", 32, b"atomos-update 1\n");
        let mut out = Vec::new();
        let cut = fetched(&plain(), &settings, &Request::Manifest, &mut out).expect_err("short");
        assert!(matches!(cut, Error::Handed { .. }), "{cut:?}");
        let read = read_as_the_writer_does(&out).expect_err("cut short");
        assert_eq!(read.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_file_the_server_does_not_have_or_the_writer_does_not_take_is_said() {
        let (settings, _asked) = served("404 Not Found", b"");
        let mut out = Vec::new();
        let refused =
            fetched(&plain(), &settings, &Request::Manifest, &mut out).expect_err("not there");
        assert!(
            matches!(refused, Error::Fetch { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        // Nothing handed on, not even the last piece: cut short, to the
        // writer.
        assert_eq!(out, Vec::<u8>::new());
        assert!(
            refused.to_string().ends_with("/office/gw/manifest"),
            "{}",
            atomos_error::said(&refused)
        );

        let (settings, _asked) = served("200 OK", b"atomos-update 1\n");
        let refused =
            fetched(&plain(), &settings, &Request::Manifest, &mut Gone).expect_err("gone");
        assert!(
            refused.to_string().starts_with("handing"),
            "{}",
            atomos_error::said(&refused)
        );
        // An empty file, its last piece not taken.
        let (settings, _asked) = served("200 OK", b"");
        let refused =
            fetched(&plain(), &settings, &Request::Manifest, &mut Gone).expect_err("gone");
        assert!(
            matches!(refused, Error::Handed { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        // The machine's client asks over HTTPS alone.
        let unaddressed = Settings {
            from: None,
            ..settings.clone()
        };
        let nowhere = fetched(&client(), &unaddressed, &Request::Manifest, &mut Vec::new())
            .expect_err("no address");
        assert!(matches!(nowhere, Error::Unaddressed), "{nowhere:?}");
        let said = atomos_error::said(&nowhere);
        assert!(said.contains("`atomos publish`"), "{said}");
        let settings = Settings {
            from: Some("http://127.0.0.1:9/office/".to_owned()),
            ..settings
        };
        let insecure = fetched(&client(), &settings, &Request::Manifest, &mut Vec::new())
            .expect_err("plain HTTP");
        assert!(
            matches!(insecure, Error::Fetch { .. }),
            "{}",
            atomos_error::said(&insecure)
        );
        assert!(
            Error::Asked(std::io::ErrorKind::UnexpectedEof.into())
                .to_string()
                .contains("what the writer asks")
        );
    }
}
