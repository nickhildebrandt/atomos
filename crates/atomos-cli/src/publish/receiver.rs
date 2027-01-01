// SPDX-License-Identifier: Apache-2.0

//! How `atomos publish` reaches a machine (decision 0098): mutual TLS to
//! its receiver, as [`atomos_cryptography::tls`] speaks it -- TLS 1.3 alone,
//! the key agreed in the policy's hybrid groups, under its 256-bit suites.
//!
//! The machine is taken by the key its project made for it and by nothing
//! else ([`Pin`]): the public half the build wrote beside the project's
//! keys, never a key met first and trusted, so that one that answers in its
//! place -- another machine of the project, or anybody at its address -- is
//! refused before anything is shown or said to it, and a reboot changes
//! nothing. The administrator is shown by a certificate their key issues
//! for each connection, here, in this process
//! ([`atomos_vault::administrator::admission`]): over a key of the moment,
//! for the one principal the connection is for, valid for minutes.

use std::io::Write as _;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::admission::Asked;
use atomos_cryptography::tls::{self, Pin, Pinned, Stream, Uninterrupted};
use atomos_error::{Context as _, Error};
use atomos_syscall_process::bounded;
use atomos_terminal_text::Foreign;
use atomos_update::push::{self, Conversation, Files, Verdict};
use atomos_vault::administrator::PrivateKey;

use super::link::Link;

/// How long a certificate is valid from now: the connection is made within
/// it, and lasts as long as it needs to. A machine whose clock is ahead of
/// this one's by more refuses it.
pub(crate) const VALID_SECONDS: i64 = 600;

/// How far back a certificate is valid from: a machine whose clock is
/// behind this one's by up to five minutes -- one just started, whose
/// its keeper has not set it yet, or an administrator's computer that keeps no
/// time of its own -- still takes it, and one behind by more refuses it.
/// What the machine writes is judged by its writer only once the clock's keeper set its
/// clock (decision 0098), so the bound is on when a connection may begin,
/// not on what it may do.
pub(crate) const SKEW_SECONDS: i64 = 300;

/// How long the machine's name may take to look up, and the connection and
/// its handshake each: a machine on a network the administrator sits on
/// answers within seconds.
const REACHED_WITHIN: Duration = Duration::from_secs(30);

/// A machine's receiver, as `atomos publish` reaches it.
pub(crate) struct Receiver<'a> {
    /// Where it is reached: a name or an address, and the port -- the
    /// receiver's own, but where something between forwards another.
    pub(crate) at: (&'a str, u16),
    /// Its name in the project: what its principals name.
    pub(crate) machine: &'a str,
    /// The administrator, as the certificate's issuer names them.
    pub(crate) administrator: &'a str,
    /// The administrator's key, which issues each connection's certificate.
    pub(crate) key: &'a PrivateKey,
    /// The key its project made for it, the one it is taken by.
    pub(crate) pin: &'a Pin,
}

/// The seconds since 1970 now, by this computer's clock.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

impl Receiver<'_> {
    /// A connection for `principal`, made: the administrator's certificate
    /// for it issued, the machine reached and taken by its key. Each read
    /// and write after waits as long as the machine's writer may be silent.
    fn connected(&self, principal: &str) -> Result<Stream<Uninterrupted<TcpStream>>, Error> {
        let (host, port) = self.at;
        let now = now();
        let credential = atomos_vault::administrator::admission::issued(
            self.key,
            &Asked {
                administrator: self.administrator,
                principal,
                from: now - SKEW_SECONDS,
                until: now + VALID_SECONDS,
            },
        )
        .context("issuing the connection's certificate")?;
        let client = Pinned::new(self.pin, &credential, crate::revocation::checked()?)
            .context("making the TLS client")?;
        let reached = || -> Result<TcpStream, std::io::Error> {
            let mut last = None;
            for address in atomos_https::socket_addresses(host, port, Some(REACHED_WITHIN))? {
                match TcpStream::connect_timeout(&address, REACHED_WITHIN) {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last = Some(error),
                }
            }
            Err(last.unwrap_or_else(|| std::io::ErrorKind::NotFound.into()))
        };
        let stream = reached()
            .with_context(|| format!("reaching {} at {host}, port {port}", self.machine))?;
        let mut stream = Uninterrupted::new(stream, push::WRITER_SILENT);
        stream.set_deadline(Some(Instant::now() + REACHED_WITHIN));
        let mut tls = client.connect(self.machine, stream).map_err(|error| {
            let said = self.unanswered(principal, &error);
            Error::new(error).context(said)
        })?;
        tls.get_mut().set_deadline(None);
        Ok(tls)
    }

    /// What is said of `error`, a handshake for `principal` that came to no
    /// connection: a connection the machine took and ended -- or reset --
    /// before it answered as one nothing on it took up, its receiver not
    /// started or its vault shut, which the receiver needs to answer with
    /// the machine's key; else the place it was reached at. What the stream
    /// said stays the cause beneath. An end after the handshake is a cut
    /// read's ([`Receiver::unread`]).
    fn unanswered(&self, principal: &str, error: &tls::Error) -> String {
        let (host, port) = self.at;
        match error {
            tls::Error::Transport { source, .. }
                if matches!(
                    source.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                format!(
                    "{machine} took the connection for {principal} at {host}, port {port}, and \
                     closed it before it answered: its update service may not be running there, \
                     or its vault may be shut; on {machine}, `journalctl --boot \
                     --unit=atomos-vault-opened.service --unit='atomos-update-receive@*'` says \
                     why",
                    machine = self.machine
                )
            }
            _ => format!("reaching {} at {host}, port {port}", self.machine),
        }
    }

    /// What is said of `error`, a failed read of a connection made for
    /// `principal`: a connection the machine ended without TLS's closure
    /// (`UnexpectedEof`) as cut short, never as complete (decision 0261,
    /// amended 2026-12-23); else the machine's refusal of the certificate,
    /// which is read on the first read after the handshake (TLS 1.3), as
    /// what it most likely is.
    fn unread(&self, principal: &str, error: &std::io::Error) -> String {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            format!(
                "{} ended the connection for {principal} before it said all it had to, without \
                 TLS's close_notify: nothing it said is taken; its journal says why",
                self.machine
            )
        } else {
            format!(
                "{} took no certificate of yours for {principal} -- it does not admit your key, \
                 or its clock is more than five minutes behind this computer's or ten ahead of \
                 it; its journal says which",
                self.machine
            )
        }
    }
}

impl Link for Receiver<'_> {
    fn report(&self) -> Result<Vec<u8>, Error> {
        let principal = push::report_principal(self.machine);
        let mut tls = self.connected(&principal)?;
        let largest = atomos_update::report::LARGEST;
        let said = bounded::read(&mut tls, largest).map_err(|error| match error {
            bounded::Error::Unread { source, .. } => {
                let said = self.unread(&principal, &source);
                Error::new(source).context(said)
            }
            error @ bounded::Error::Longer { .. } => {
                Error::new(error).context(format!("{} said more than a report", self.machine))
            }
        })?;
        tls.close();
        if said.is_empty() {
            return Err(Error::message(format!("{} said no report", self.machine)));
        }
        // A machine that carries another's publication refuses this one at
        // once, in the one line a refusal is said in (decision 0098,
        // amended 2026-12-26): its words shown as every text of another is
        // (§6b), never read as a report.
        if let Some(Verdict::Refused { said }) =
            std::str::from_utf8(&said).ok().and_then(Verdict::read)
        {
            return Err(Error::message(format!(
                "{} refused {principal}: {}",
                self.machine,
                Foreign::new(said.as_bytes()).quoted()
            )));
        }
        Ok(said)
    }

    fn push(&self, files: &dyn Files) -> Result<Verdict, Error> {
        let principal = push::update_principal(self.machine);
        let tls = self.connected(&principal)?;
        let mut conversation = Conversation::new(tls);
        let verdict = push::answered(&mut conversation, files).map_err(|error| match error {
            push::Error::Asked(ref asked) => {
                let said = self.unread(&principal, asked);
                atomos_error::Error::new(error).context(said)
            }
            error => atomos_error::Error::new(error),
        })?;
        let mut tls = conversation.into_inner();
        let _ = tls.flush();
        tls.close();
        Ok(verdict)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, Write as _};
    use std::net::{TcpListener, TcpStream};

    use atomos_cryptography::tls::admission::Admitted;
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_cryptography::tls::{self, Identity, Pin};
    use atomos_update::manifest::Part;
    use atomos_update::push::{Files, OnQuorum, Verdict};
    use atomos_vault::administrator::PrivateKey;

    use super::super::link::Link as _;
    use super::Receiver;

    /// A version of nothing, which the tests' machines never ask a file of.
    struct Nothing;

    impl Files for Nothing {
        fn version(&self) -> &'static str {
            "20261213t1200z"
        }

        fn manifest(&self) -> &[u8] {
            b"atomos-update\n"
        }

        fn part(&self, _: Part, _: u64) -> std::io::Result<Box<dyn std::io::Read>> {
            Ok(Box::new(std::io::empty()))
        }

        fn approval(&self, _: &[u8; 32]) -> Option<Vec<u8>> {
            None
        }

        fn on_quorum(&self) -> OnQuorum {
            OnQuorum::Kept
        }
    }

    /// A machine's receiver on a port of the loopback, `gw`, admitting
    /// `admitted` as `ada`, which serves its one connection with `serve`:
    /// the port, and the pin it is taken by.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn machine(
        admitted: &PrivateKey,
        serve: impl FnOnce(tls::Stream<TcpStream>) + Send + 'static,
    ) -> (u16, Pin) {
        let (key, _) = Identity::generated().expect("a key");
        let certificate =
            atomos_pki::profile::pinned("gw", key.expose_secret().as_bytes(), super::now())
                .expect("a certificate");
        let receiver = tls::Receiver::new(
            &certificate,
            &key,
            vec![Admitted {
                name: "ada".to_owned(),
                key: *admitted.public().expect("its public half").raw(),
                until: super::now() + 86_400,
            }],
            vec!["update:gw".to_owned(), "report:gw".to_owned()],
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a receiver");
        let pin = receiver.pin().clone();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let port = listener.local_addr().expect("an address").port();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("reached");
            if let Ok((tls, _)) = receiver.accept(stream) {
                serve(tls);
            }
        });
        (port, pin)
    }

    /// What `atomos publish` asks of the machine at `port`, taken by `pin`,
    /// as `ada` with `key`.
    fn asking<T>(
        port: u16,
        pin: &Pin,
        key: &PrivateKey,
        ask: impl FnOnce(&Receiver<'_>) -> T,
    ) -> T {
        ask(&Receiver {
            at: ("127.0.0.1", port),
            machine: "gw",
            administrator: "ada",
            key,
            pin,
        })
    }

    #[test]
    fn the_report_is_read_whole_and_none_is_none() {
        let key = PrivateKey::generate().expect("a key");
        let (port, pin) = machine(&key, |mut tls| {
            tls.write_all(b"atomos-report\n").expect("said");
            tls.close();
        });
        let report = asking(port, &pin, &key, |receiver| receiver.report());
        assert_eq!(report.expect("read"), b"atomos-report\n");
        let (port, pin) = machine(&key, tls::Stream::close);
        let none = asking(port, &pin, &key, |receiver| receiver.report());
        assert_eq!(
            none.map_err(|error| error.to_string()),
            Err("gw said no report".to_owned())
        );
    }

    /// Verifies: REQ-UPDATE-229. Technique: partition. Oracle:
    /// specification.
    ///
    /// A report asked while the machine carries another's publication: the
    /// refusal it answers with said as it is, and never read as a report;
    /// a report whose first line merely begins so is a report.
    #[test]
    fn a_report_refused_for_a_publication_under_way_is_said_as_the_machine_said_it() {
        let key = PrivateKey::generate().expect("a key");
        let line = Verdict::Refused {
            said: atomos_update::receive::under_way("gw", Some("ada")),
        }
        .line();
        let (port, pin) = machine(&key, move |mut tls| {
            tls.write_all(line.as_bytes()).expect("said");
            tls.close();
        });
        let refused = asking(port, &pin, &key, |receiver| receiver.report());
        assert_eq!(
            refused.map_err(|error| error.to_string()),
            Err(
                "gw refused report:gw: \"a publication ada began is under way on gw, which takes \
                 one at a time: ask again once it has ended\""
                    .to_owned()
            )
        );
        let (port, pin) = machine(&key, |mut tls| {
            tls.write_all(b"atomos-report\nrefused nothing\n")
                .expect("said");
            tls.close();
        });
        let report = asking(port, &pin, &key, |receiver| receiver.report());
        assert_eq!(report.expect("read"), b"atomos-report\nrefused nothing\n");
    }

    #[test]
    fn a_push_is_answered_until_the_verdict_and_a_line_of_nothing_asked_is_said() {
        let key = PrivateKey::generate().expect("a key");
        let (port, pin) = machine(&key, |mut tls| {
            tls.write_all(b"refused \"on trial\"\n").expect("said");
            let _ = tls.flush();
            tls.close();
        });
        let verdict = asking(port, &pin, &key, |receiver| receiver.push(&Nothing));
        assert_eq!(
            verdict.expect("a verdict"),
            Verdict::Refused {
                said: "on trial".to_owned()
            }
        );
        let (port, pin) = machine(&key, |mut tls| {
            tls.write_all(b"../etc/shadow\n").expect("said");
            let _ = tls.flush();
            let mut rest = String::new();
            let _ = std::io::BufReader::new(tls).read_line(&mut rest);
        });
        let refused = asking(port, &pin, &key, |receiver| receiver.push(&Nothing))
            .expect_err("nothing it can hand over");
        assert!(
            !atomos_error::said(refused.as_ref()).contains("took no certificate"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    /// State transition at the end of the connection (decision 0261,
    /// amended 2026-12-23): a machine that ends it without TLS's closure,
    /// midway through its report or its question, is said to have cut it
    /// short, and nothing it said is taken -- the report's beginning is no
    /// report.
    #[test]
    fn a_machine_that_ends_without_the_closure_is_said_to_have_cut_it_short() {
        let key = PrivateKey::generate().expect("a key");
        for push in [false, true] {
            let (port, pin) = machine(&key, |mut tls| {
                tls.write_all(b"atomos-rep").expect("said");
                let _ = tls.flush();
                drop(tls);
            });
            let cut = asking(port, &pin, &key, |receiver| {
                if push {
                    receiver.push(&Nothing).map(|_| ())
                } else {
                    receiver.report().map(|_| ())
                }
            })
            .expect_err("cut short");
            let principal = if push { "update:gw" } else { "report:gw" };
            assert!(
                atomos_error::said(cut.as_ref()).starts_with(&format!(
                    "gw ended the connection for {principal} before it said all it had to, \
                     without TLS's close_notify: nothing it said is taken"
                )),
                "{}",
                atomos_error::said(cut.as_ref())
            );
        }
    }

    /// State transition at the handshake (equivalence classes: an end
    /// before the TLS session stands; one after it): a machine that takes
    /// the connection and ends it before it answers -- its socket taken by
    /// systemd, its receiver never started, as where its vault is shut --
    /// is said to have closed it unanswered, with where its journal says
    /// why, and the stream's end beneath; one that ends it after the
    /// handshake stays a read cut short.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_machine_that_closes_before_it_answers_is_told_from_one_that_cuts_short() {
        use std::io::Read as _;
        let key = PrivateKey::generate().expect("a key");
        // Whatever key it would answer with: it answers with none.
        let (_, public) = Identity::generated().expect("a key");
        let pin = Pin::read(&public).expect("a pin");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let port = listener.local_addr().expect("an address").port();
        let taking = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().expect("reached");
                // The hello's record read whole (RFC 9846 section 5.1), so
                // that the close is an end and not a reset.
                let mut header = [0u8; 5];
                socket.read_exact(&mut header).expect("the record's header");
                let [_, _, _, high, low] = header;
                socket
                    .read_exact(&mut vec![0u8; usize::from(u16::from_be_bytes([high, low]))])
                    .expect("the hello whole");
                socket.shutdown(std::net::Shutdown::Write).expect("its end");
                let _ = socket.read_to_end(&mut Vec::new());
            }
        });
        for push in [false, true] {
            let closed = asking(port, &pin, &key, |receiver| {
                if push {
                    receiver.push(&Nothing).map(|_| ())
                } else {
                    receiver.report().map(|_| ())
                }
            })
            .expect_err("closed");
            let principal = if push { "update:gw" } else { "report:gw" };
            let said = atomos_error::said(closed.as_ref());
            assert!(
                said.starts_with(&format!(
                    "gw took the connection for {principal} at 127.0.0.1, port {port}, and \
                     closed it before it answered: its update service may not be running \
                     there, or its vault may be shut; on gw, `journalctl --boot \
                     --unit=atomos-vault-opened.service --unit='atomos-update-receive@*'` says \
                     why: TLS with gw: the connection failed inside the handshake: the stream \
                     of the TLS session ended without the peer's close_notify"
                )),
                "{said}"
            );
        }
        taking.join().expect("both taken");
        let (port, pin) = machine(&key, drop);
        let cut = asking(port, &pin, &key, |receiver| receiver.report()).expect_err("cut short");
        assert!(
            atomos_error::said(cut.as_ref())
                .starts_with("gw ended the connection for report:gw before it said all it had to"),
            "{}",
            atomos_error::said(cut.as_ref())
        );
    }

    /// Verifies: a report is read through the one bounded read
    /// (`atomos_syscall_process::bounded`), refused past
    /// `atomos_update::report::LARGEST` and never cut. Technique: boundary
    /// value analysis, one byte past the bound. Oracle: the bound.
    #[test]
    fn a_report_one_byte_past_its_bound_is_refused() {
        let key = PrivateKey::generate().expect("a key");
        let largest = usize::try_from(atomos_update::report::LARGEST).expect("a length");
        let (port, pin) = machine(&key, move |mut tls| {
            let _ = tls.write_all(&vec![b'x'; largest + 1]);
            let _ = tls.flush();
            tls.close();
        });
        let refused = asking(port, &pin, &key, |receiver| receiver.report())
            .expect_err("longer than a report");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!(
                "gw said more than a report: the source holds more than the {largest} \
                 bytes it is read to"
            )
        );
    }

    #[test]
    fn a_key_the_machine_does_not_admit_is_said_refused_on_the_first_read() {
        let admitted = PrivateKey::generate().expect("a key");
        let stranger = PrivateKey::generate().expect("a key");
        for push in [false, true] {
            let (port, pin) = machine(&admitted, |_| panic!("admitted"));
            let refused = asking(port, &pin, &stranger, |receiver| {
                if push {
                    receiver.push(&Nothing).map(|_| ())
                } else {
                    receiver.report().map(|_| ())
                }
            })
            .expect_err("refused");
            let principal = if push { "update:gw" } else { "report:gw" };
            assert!(
                atomos_error::said(refused.as_ref()).starts_with(&format!(
                    "gw took no certificate of yours for {principal} -- "
                )),
                "{}",
                atomos_error::said(refused.as_ref())
            );
        }
    }

    #[test]
    fn a_machine_that_answers_with_another_key_or_not_at_all_is_not_reached() {
        let key = PrivateKey::generate().expect("a key");
        let (port, _) = machine(&key, |_| panic!("taken"));
        let (_, other) = Identity::generated().expect("a key");
        let impostor = asking(port, &Pin::read(&other).expect("a pin"), &key, |receiver| {
            receiver.report()
        })
        .expect_err("an impostor");
        assert!(
            atomos_error::said(impostor.as_ref()).contains("where the project made"),
            "{}",
            atomos_error::said(impostor.as_ref())
        );
        // Port 0, which nothing listens on: refused at once.
        let gone = 0;
        let unreached = asking(gone, &Pin::read(&other).expect("a pin"), &key, |receiver| {
            receiver.report()
        })
        .expect_err("nothing there");
        assert!(
            atomos_error::said(unreached.as_ref())
                .starts_with(&format!("reaching gw at 127.0.0.1, port {gone}")),
            "{}",
            atomos_error::said(unreached.as_ref())
        );
    }
}
