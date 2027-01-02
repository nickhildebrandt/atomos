// SPDX-License-Identifier: Apache-2.0

//! What the program runs beside the keyring (the coordinator's ruling on
//! speed-r15 D-1 (a), 2026-12-31): `ended`, the unit the keyring's unit
//! starts as it fails, which says the keyring's end
//! ([`atomos_keyring::ended`]); and the SSH host key agent's main process,
//! `host-key`, with the word its unit says once its `ssh-agent` listens,
//! `host-key-added` ([`atomos_keyring::host_key`]); and, where no vault
//! keeps the key and the agent's unit is given it as its credential,
//! `host-key-public`, which writes its public half as `host-key` writes it
//! ([`public_written`]): one writer of it, and no shell.
//!
//! The agent's unit runs `host-key` as its main process -- the one its
//! descriptor store is told by (`NotifyAccess=main`) -- and starts
//! OpenSSH's `ssh-agent` itself, once `host-key` said it is ready, as its
//! first command after the start (`ExecStartPost=`): a program of atomos's
//! starts no program (CONTRIBUTING §3). Its second, `host-key-added`, asks
//! `host-key` over a socket of the unit's own runtime directory to add the
//! key to the agent, and ends once it is added: the unit is up -- and
//! `sshd`, which starts after it, finds the key -- only then. `host-key`
//! then keeps a connection to the agent, whose end is the agent's: it ends
//! with it, and systemd starts the unit again.

use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::ExitCode;

use atomos_event_loop::EventLoop;
use atomos_journal::message::keyring::{
    KEYRING_ENDED, KEYRING_HOST_KEY_HELD, KEYRING_HOST_KEY_NOT_HELD,
    KEYRING_HOST_KEY_RECORD_OF_ANOTHER_BOOT,
};
use atomos_journal::{Journal, Priority};
use atomos_keyring::command_line::Role;
use atomos_keyring::ended::{End, Named};
use atomos_keyring::host_key::{self, Key, Recorded};
use atomos_secret::handover::{Handing, read_kept};
use atomos_serving::accepting::{Accepted, Accepting, Listener};

/// What the program runs for `role`, where it is one of the words beside
/// the keyring -- `ended`, `host-key`, `host-key-added` and
/// `host-key-public`, as its command
/// line reads them ([`atomos_keyring::command_line`]) --, said in
/// `journal`; none for any other.
pub(crate) fn answered(role: &Role, journal: &mut dyn Journal) -> Option<ExitCode> {
    match role {
        Role::Ended { words } => Some(ended(words, journal)),
        Role::HostKey {
            unit,
            credential,
            agent,
            public,
            adding,
        } => Some(host_key(
            &Places {
                unit,
                credential,
                give: Path::new(atomos_keyring::give::SOCKET),
                agent,
                public,
                adding,
            },
            journal,
        )),
        Role::HostKeyAdded { adding } => Some(host_key_added(adding, journal)),
        Role::HostKeyPublic { credential, public } => Some(host_key_public(
            atomos_secret::credential::directory().as_deref(),
            credential,
            public,
            journal,
        )),
        _ => None,
    }
}

/// What `atomos-keyring ended <words>` runs: the end systemd told it of,
/// naming the units the build named in `words` ([`end_said`]).
fn ended(words: &[String], journal: &mut dyn Journal) -> ExitCode {
    end_said(
        End::told(|name| std::env::var(name).ok()),
        Named::of(words),
        journal,
    )
}

/// The keyring's end `told` said, once, at the critical priority -- the
/// unit hands it to the console too -- where the keyring did not say it
/// itself, naming the units the build `named`, read off the keyring's
/// tables as it wrote them: the unit reads nothing of the machine's (the
/// coordinator's decision on the review of keyringend, 2026-12-31).
/// Nothing where the keyring said its end. Started by hand, with no end
/// told, or with words that name no units as the build writes them, it
/// says nothing -- there is no end to say -- and ends with [`USAGE`].
fn end_said(told: Option<End>, named: Option<Named>, journal: &mut dyn Journal) -> ExitCode {
    let (Some(end), Some(named)) = (told, named) else {
        return ExitCode::from(USAGE);
    };
    if !end.said_by_the_keyring() {
        journal.say(Priority::Critical, &KEYRING_ENDED, end.line(&named));
    }
    ExitCode::SUCCESS
}

/// `EX_USAGE` of `sysexits.h`: the program was started as nothing starts
/// it.
const USAGE: u8 = 64;

/// Where the SSH host key agent's main process takes the key from and
/// serves it: its unit and the credential its table names, the agent's
/// socket, the file its public half is written to beside the name `sshd`
/// is told, and the socket the word after the agent's start asks at.
struct Places<'a> {
    /// The agent's unit, as the keyring's table names it.
    unit: &'a str,
    /// The credential the table gives it.
    credential: &'a str,
    /// The keyring's socket that gives secrets.
    give: &'a Path,
    /// The agent's socket (`ssh-agent -a`).
    agent: &'a Path,
    /// The public half's file.
    public: &'a Path,
    /// The socket `host-key-added` asks at.
    adding: &'a Path,
}

/// Why the agent holds no key: said, and the unit fails.
#[derive(Debug, thiserror::Error)]
enum Unheld {
    /// The keyring gave nothing, and no record of this boot was handed back.
    #[error(
        "the keyring gave no host key at {give} and systemd handed back no record of this boot"
    )]
    Ungiven {
        /// The keyring's socket.
        give: String,
        /// What asking said, where it failed.
        #[source]
        why: Option<std::io::Error>,
    },
    /// What the keyring gave, or the unit's credential holds, is no key.
    #[error("what was given is no host key")]
    NoKey(#[source] atomos_cryptography::ssh::key_file::Error),
    /// The unit's credential could not be read.
    #[error("the host key's credential could not be read")]
    Uncredited(#[source] atomos_secret::credential::Error),
    /// The record was refused: no other key is served.
    #[error("the record systemd handed back was refused, and no other key is served")]
    Refused(#[source] host_key::Refused),
    /// The boot's identifier was not handed in.
    #[error("the unit handed in no boot identifier (${})", host_key::BOOT)]
    Unbooted,
    /// The descriptors systemd handed in could not be taken.
    #[error(transparent)]
    Untaken(#[from] atomos_journal::notify::NotTaken),
    /// The unit's own socket, or the agent's, could not be had.
    #[error("{what} at {path}")]
    Socket {
        /// What it is.
        what: &'static str,
        /// Where.
        path: String,
        /// What the system said.
        #[source]
        why: std::io::Error,
    },
    /// The agent did not take the key.
    #[error(transparent)]
    Unadded(#[from] host_key::Unadded),
    /// The public half was not written.
    #[error("the public half was not written at {path}")]
    Unwritten {
        /// Where.
        path: String,
        /// What the system said.
        #[source]
        why: std::io::Error,
    },
    /// The record could not be handed to the store.
    #[error("the record could not be handed to systemd's store")]
    Unstored(#[source] std::io::Error),
}

/// Where the key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The keyring, at the unit's first start of the boot.
    Keyring,
    /// The record systemd handed back.
    Record,
}

/// What `atomos-keyring host-key` runs, the SSH host key agent's main
/// process, as its unit starts it: what systemd handed in -- the
/// descriptors its store kept, taken once, on the process's one thread --,
/// the boot's identifier, and systemd's socket ([`held`]).
fn host_key(places: &Places<'_>, journal: &mut dyn Journal) -> ExitCode {
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let started = Started {
        inherited: atomos_journal::notify::inherited(
            atomos_syscall::io::take_inherited(&[]).map(|mut taken| taken.listening()),
            names.as_deref(),
        ),
        boot: std::env::var(host_key::BOOT).ok(),
        notify: atomos_journal::notify::Systemd::of_the_process().socket,
    };
    held(places, started, journal)
}

/// What systemd hands the agent's main process as it starts it.
struct Started {
    /// The descriptors its store kept, each by its name.
    inherited: Result<Vec<(String, OwnedFd)>, atomos_journal::notify::NotTaken>,
    /// The boot's identifier, as systemd says it ([`host_key::BOOT`]).
    boot: Option<String>,
    /// Its socket (`NOTIFY_SOCKET`).
    notify: Option<String>,
}

/// The key taken -- from the record systemd handed back, else from the
/// keyring --, ready told, the key added once `host-key-added` asks -- its
/// public half written and its record stored where the keyring gave it --
/// and then held until the agent ends; what came of it said in `journal`.
fn held(places: &Places<'_>, started: Started, journal: &mut dyn Journal) -> ExitCode {
    let Started {
        inherited,
        boot,
        notify,
    } = started;
    let held = inherited
        .map_err(Unheld::from)
        .and_then(|inherited| keyed(places, inherited, boot.as_deref(), journal))
        .and_then(|(key, source, boot)| {
            served(places, &key, source, &boot, notify.as_deref(), journal)
                .map(|agent| (agent, source))
        });
    match held {
        Ok((agent, source)) => {
            journal.say(
                Priority::Info,
                &KEYRING_HOST_KEY_HELD,
                format_args!(
                    "the SSH host key agent holds the host key, from {}",
                    match source {
                        Source::Keyring => "the keyring, at the agent's first start of this boot",
                        Source::Record => "the record kept in systemd's store across its restarts",
                    }
                ),
            );
            held_until_the_agent_ends(agent)
        }
        Err(unheld) => not_held(journal, atomos_error::said(&unheld)),
    }
}

/// Says the host key is not held, and why, as the unit's start's failure:
/// the one place the message is raised, whether the agent could not take
/// the key or its main process did not answer.
fn not_held(journal: &mut dyn Journal, why: impl std::fmt::Display) -> ExitCode {
    journal.say(Priority::Error, &KEYRING_HOST_KEY_NOT_HELD, why);
    ExitCode::FAILURE
}

/// The key, where it came from, and the boot `boot` says: from the record
/// among `inherited` where it is this boot's -- refused where it cannot be read
/// or names another key than the public half written --, else from the
/// keyring, a record of another boot said and let go of.
fn keyed(
    places: &Places<'_>,
    inherited: Vec<(String, OwnedFd)>,
    boot: Option<&str>,
    journal: &mut dyn Journal,
) -> Result<(Key, Source, [u8; host_key::BOOT_LENGTH]), Unheld> {
    let boot = boot.and_then(host_key::boot).ok_or(Unheld::Unbooted)?;
    let record = inherited
        .into_iter()
        .find_map(|(name, descriptor)| (name == host_key::RECORD).then_some(descriptor));
    if let Some(record) = record {
        let bytes = read_kept::<{ host_key::LENGTH }>(record)
            .map_err(|why| Unheld::Refused(host_key::Refused::Unread(why)))?;
        // Another boot's counts as none, whatever was written beside it.
        let written = if host_key::of_the_boot(bytes.expose_secret(), &boot) {
            std::fs::read_to_string(places.public).map_err(|why| {
                Unheld::Refused(host_key::Refused::Unwritten {
                    path: places.public.display().to_string(),
                    why,
                })
            })?
        } else {
            String::new()
        };
        match host_key::read(bytes.expose_secret(), &boot, &written) {
            Ok(Recorded::This(key)) => return Ok((key, Source::Record, boot)),
            Ok(Recorded::AnotherBoot) => journal.say(
                Priority::Notice,
                &KEYRING_HOST_KEY_RECORD_OF_ANOTHER_BOOT,
                "the host key's record is of another boot and counts as none: the key is taken \
                 from the keyring",
            ),
            Err(refused) => return Err(Unheld::Refused(refused)),
        }
    }
    let give = || places.give.display().to_string();
    let given = host_key::taken(places.give, places.unit, places.credential).map_err(|why| {
        Unheld::Ungiven {
            give: give(),
            why: Some(why),
        }
    })?;
    if given.expose_secret().is_empty() {
        return Err(Unheld::Ungiven {
            give: give(),
            why: None,
        });
    }
    Ok((key_of(given.expose_secret())?, Source::Keyring, boot))
}

/// The key of the OpenSSH private key file `given` holds: what the keyring
/// gave, or the unit's credential.
fn key_of(given: &[u8]) -> Result<Key, Unheld> {
    let text = std::str::from_utf8(given)
        .map_err(|_| Unheld::NoKey(atomos_cryptography::ssh::key_file::Error::NotAKeyFile))?;
    Key::of_file(text).map_err(Unheld::NoKey)
}

/// `key`'s public half written at `public`, as `sshd` reads it beside the
/// name it is told: its line, and the line's end. The one writer of it,
/// whether the keyring gave the key ([`added`]) or the unit's credential
/// holds it ([`host_key_public`]).
fn public_written(public: &Path, key: &Key) -> Result<(), Unheld> {
    std::fs::write(public, format!("{}\n", key.line())).map_err(|why| Unheld::Unwritten {
        path: public.display().to_string(),
        why,
    })
}

/// `key` served: the unit told it is ready, so that it starts the agent;
/// once `host-key-added` asks, the key added to the agent -- and, where the
/// keyring gave it, its public half written and its record handed to the
/// store of the unit told at `notify` -- and `host-key-added` answered. The
/// connection to the agent, kept.
fn served(
    places: &Places<'_>,
    key: &Key,
    source: Source,
    boot: &[u8; host_key::BOOT_LENGTH],
    notify: Option<&str>,
    journal: &mut dyn Journal,
) -> Result<UnixStream, Unheld> {
    let socket = |what: &'static str, path: &Path| {
        let path = path.display().to_string();
        move |why| Unheld::Socket { what, path, why }
    };
    // The run before left its sockets: the unit's runtime directory outlives
    // a restart, and `ssh-agent` binds no socket that is there.
    for left in [places.adding, places.agent] {
        match std::fs::remove_file(left) {
            Err(why) if why.kind() != std::io::ErrorKind::NotFound => {
                return Err(socket("a socket left by the run before", left)(why));
            }
            _ => {}
        }
    }
    let listener = UnixListener::bind(places.adding)
        .and_then(|listener| listener.set_nonblocking(true).map(|()| listener))
        .map_err(socket(
            "the socket the agent's start asks at",
            places.adding,
        ))?;
    atomos_journal::notify::notify(notify, "READY=1").map_err(socket(
        "systemd's socket",
        Path::new(notify.unwrap_or_default()),
    ))?;
    let mut asked = asked_once(listener, &places.adding.display().to_string(), journal).map_err(
        socket("the socket the agent's start asks at", places.adding),
    )?;
    let added = added(places, key, source, boot, notify);
    // The word after the agent's start ends with the start's verdict.
    let _ = asked.write_all(&[u8::from(added.is_err())]);
    added
}

/// The one connection `listener` -- made not to wait -- is asked at, called
/// `name`, accepted as a source of a loop of its own ([`Accepting`],
/// decision 0381): one that could not be accepted pauses the socket for a
/// timer of the loop and is said in `journal`; nothing sleeps. A socket
/// shut for reading, said, or a loop the kernel refuses, is the error.
fn asked_once<L: Listener + 'static>(
    listener: L,
    name: &str,
    journal: &mut dyn Journal,
) -> Result<L::Stream, std::io::Error> {
    let mut event_loop = accepting(listener, name).map_err(std::io::Error::other)?;
    loop {
        let mut taken = Vec::new();
        event_loop
            .dispatch(None, &mut taken)
            .map_err(std::io::Error::other)?;
        let (mut asked, mut shut) = (None, false);
        for accepted in taken {
            let said = match accepted {
                Accepted::Connection(stream) => {
                    asked.get_or_insert(stream);
                    None
                }
                Accepted::Resumed(said) => Some(said),
                Accepted::Refused { said, .. } => said,
                Accepted::Shut(said) => {
                    shut = true;
                    Some(said)
                }
            };
            if let Some((priority, message, line)) = said {
                journal.say(priority, message, line);
            }
        }
        match (asked, shut) {
            (Some(stream), _) => return Ok(stream),
            (None, true) => return Err(std::io::ErrorKind::BrokenPipe.into()),
            (None, false) => {}
        }
    }
}

/// [`asked_once`]'s loop, `listener` called `name` its one source, each
/// readiness's connections and lines handed to its turn.
fn accepting<L: Listener + 'static>(
    listener: L,
    name: &str,
) -> Result<EventLoop<Vec<Accepted<L::Stream>>>, atomos_event_loop::Error> {
    let event_loop = EventLoop::new()?;
    let taken = |accepted, taken: &mut Vec<Accepted<L::Stream>>| taken.push(accepted);
    event_loop
        .handle()
        .insert_source(Accepting::new(listener, name), taken)?;
    Ok(event_loop)
}

/// [`served`]'s part once `host-key-added` asked: the key added to the
/// agent, and where the keyring gave it, its public half written and its
/// record stored.
fn added(
    places: &Places<'_>,
    key: &Key,
    source: Source,
    boot: &[u8; host_key::BOOT_LENGTH],
    notify: Option<&str>,
) -> Result<UnixStream, Unheld> {
    let mut agent = UnixStream::connect(places.agent).map_err(|why| Unheld::Socket {
        what: "the agent's socket",
        path: places.agent.display().to_string(),
        why,
    })?;
    host_key::add(&mut agent, key)?;
    if source == Source::Keyring {
        public_written(places.public, key)?;
        let handing = Handing::of(&key.record(boot));
        // A record of another boot the store holds goes first: the store
        // keeps one.
        atomos_journal::notify::notify(
            notify,
            &format!("FDSTOREREMOVE=1\nFDNAME={}", host_key::RECORD),
        )
        .map_err(Unheld::Unstored)?;
        atomos_journal::notify::notify_with(
            notify,
            &format!("FDSTORE=1\nFDNAME={}", host_key::RECORD),
            &[handing.descriptor()],
        )
        .map_err(Unheld::Unstored)?;
    }
    Ok(agent)
}

/// Held until the agent at the other end of `agent` ends -- the connection
/// ends with it -- and then ended, so that systemd, which says it, starts
/// the unit again.
fn held_until_the_agent_ends(mut agent: UnixStream) -> ExitCode {
    let mut nothing = [0_u8; 1];
    // The agent says nothing unasked: a read ends with the agent.
    let _ = agent.read(&mut nothing);
    ExitCode::FAILURE
}

/// What `atomos-keyring host-key-added` runs, once the unit's `ssh-agent`
/// listens: `host-key` at `adding` asked to add the key, and its answer
/// the unit's start's verdict.
fn host_key_added(adding: &Path, journal: &mut dyn Journal) -> ExitCode {
    let answered = UnixStream::connect(adding).and_then(|mut asked| {
        let mut answer = [1_u8; 1];
        asked.read_exact(&mut answer).map(|()| answer[0])
    });
    match answered {
        Ok(0) => ExitCode::SUCCESS,
        // The main process said why.
        Ok(_) => ExitCode::FAILURE,
        Err(why) => not_held(
            journal,
            format_args!(
                "the agent's main process at {} did not answer: {}",
                adding.display(),
                atomos_error::said(&why)
            ),
        ),
    }
}

/// What `atomos-keyring host-key-public` runs, where the agent's unit is
/// given the key as its credential `credential` in `directory` -- once the
/// agent holds it, after `ssh-add`: its public half written at `public`
/// ([`public_written`]), and where the credential holds no key or the
/// half is not written, that said and the unit's start failed.
fn host_key_public(
    directory: Option<&Path>,
    credential: &str,
    public: &Path,
    journal: &mut dyn Journal,
) -> ExitCode {
    let written = atomos_secret::credential::bytes(directory, credential)
        .map_err(Unheld::Uncredited)
        .and_then(|given| key_of(given.expose_secret()))
        .and_then(|key| public_written(public, &key));
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(unwritten) => not_held(journal, atomos_error::said(&unwritten)),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::mpsc;
    use std::thread::JoinHandle;

    use atomos_cryptography::ssh::key_file;
    use atomos_journal::Priority;
    use atomos_journal::Recording;
    use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED, SOCKET_SHUT};
    use atomos_journal::message::keyring::{
        KEYRING_ENDED, KEYRING_HOST_KEY_HELD, KEYRING_HOST_KEY_NOT_HELD,
        KEYRING_HOST_KEY_RECORD_OF_ANOTHER_BOOT,
    };
    use atomos_keyring::command_line::Role;
    use atomos_keyring::ended::{End, Named, STOPPED};
    use atomos_keyring::host_key::{self, Key};
    use atomos_secret::handover::{Handing, read_kept};
    use atomos_serving::accepting::Listener;

    use super::{
        Places, Started, USAGE, answered, asked_once, end_said, held, host_key_added,
        host_key_public,
    };

    /// This boot's identifier, as systemd says it.
    const BOOT: &str = "0123456789abcdef0123456789abcdef";

    /// Another boot's.
    const ANOTHER_BOOT: &str = "fedcba9876543210fedcba9876543210";

    /// What a test's main process sends systemd's socket as it ends, so
    /// that the test reads to its end.
    const ENDED: &str = "test: ended";

    /// A new key's OpenSSH private key file, as `ssh-keygen` writes one.
    #[expect(
        clippy::disallowed_types,
        reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
    )]
    fn made() -> String {
        // A seed from the machine's randomness, as a key made at random
        // has one.
        let mut seed = [0_u8; atomos_cryptography::key::SEED];
        atomos_syscall_process::random::fill(&mut seed).expect("randomness");
        let key = atomos_cryptography::key::PrivateKey::ed25519_from_seed(&seed).expect("a key");
        let seed = key.ed25519_seed().expect("its seed");
        let public: [u8; 32] = key
            .public()
            .and_then(|public| public.raw())
            .expect("its point")
            .try_into()
            .expect("32 bytes");
        key_file::written(seed.expose_secret(), &public, "root@gw01", [9; 4])
            .expect("written")
            .expose_secret()
            .to_owned()
    }

    /// The places of a test's agent unit, in its own directory, and the
    /// socket systemd is told at.
    struct Unit {
        _directory: atomos_testkit::shallow::Directory,
        give: PathBuf,
        agent: PathBuf,
        public: PathBuf,
        adding: PathBuf,
        notify: PathBuf,
        /// What systemd's socket was told, each text and the descriptors
        /// beside it, read on a thread of its own so that the test waits
        /// for it within a deadline: a test that hangs fails.
        heard: mpsc::Receiver<(String, Vec<OwnedFd>)>,
    }

    impl Unit {
        fn new() -> Self {
            let directory = atomos_testkit::shallow::directory("host-key").expect("a directory");
            let at = |name| directory.path().join(name);
            let notify = at("notify");
            let systemd = UnixDatagram::bind(&notify).expect("systemd's socket");
            let (telling, heard) = mpsc::channel();
            // Where the test ends first, the thread stays in its read and
            // ends with the test's process.
            std::thread::spawn(move || {
                loop {
                    let mut buffer = [0_u8; 512];
                    let received = atomos_syscall::net::recvmsg(
                        &systemd,
                        &mut buffer,
                        atomos_syscall::net::RecvFlags::empty(),
                    )
                    .expect("told");
                    let text = String::from_utf8_lossy(&buffer[..received.length]).into_owned();
                    if telling.send((text, received.descriptors)).is_err() {
                        return;
                    }
                }
            });
            Self {
                give: at("give"),
                agent: at("socket"),
                public: at("ssh_host_ed25519_key.pub"),
                adding: at("adding"),
                heard,
                notify,
                _directory: directory,
            }
        }

        /// What systemd was told, each text and the descriptors beside
        /// it, up to `READY=1` or the main process's end, whichever is
        /// first, that one included -- each within a minute.
        fn told(&self) -> Vec<(String, Vec<OwnedFd>)> {
            let mut heard = Vec::new();
            loop {
                let (text, descriptors) = self
                    .heard
                    .recv_timeout(atomos_testkit::timeout::Timeout::Start.duration())
                    .expect("told within a minute");
                let last = text == "READY=1" || text == ENDED;
                heard.push((text, descriptors));
                if last {
                    return heard;
                }
            }
        }
    }

    /// The one connection to `listener`, accepted as the agent's main
    /// process accepts its own ([`asked_once`]).
    fn accepted(listener: UnixListener) -> UnixStream {
        listener.set_nonblocking(true).expect("not waiting");
        asked_once(listener, "a test's socket", &mut Recording::default()).expect("asked")
    }

    /// The keyring at `give`, giving `text` to the one that asks.
    struct Keyring {
        give: PathBuf,
        giving: JoinHandle<String>,
    }

    impl Keyring {
        fn giving(give: &Path, given: impl Into<Vec<u8>>) -> Self {
            let given = given.into();
            let _ = std::fs::remove_file(give);
            let listener = UnixListener::bind(give).expect("the keyring's socket");
            let giving = std::thread::spawn(move || {
                let mut asker = accepted(listener);
                let address = asker.peer_addr().expect("the asker's name");
                let name = std::os::linux::net::SocketAddrExt::as_abstract_name(&address)
                    .map_or_else(String::new, |name| {
                        String::from_utf8_lossy(name).into_owned()
                    });
                let _ = asker.write_all(&given);
                name
            });
            Self {
                give: give.to_owned(),
                giving,
            }
        }

        /// The name the one that asked bound, none where nobody asked.
        fn asked(self) -> Option<String> {
            // Where nobody asked, the keyring is asked by nobody in
            // particular, so that it ends.
            let nobody = UnixStream::connect(&self.give);
            let name = self.giving.join().expect("the keyring");
            drop(nobody);
            let _ = std::fs::remove_file(&self.give);
            Some(name).filter(|name| !name.is_empty())
        }
    }

    /// An agent at `socket` as a test plays it: it takes the one key it is
    /// asked to add, and ends once `end` is sent, or dropped.
    fn agent_at(socket: &Path) -> (JoinHandle<Vec<u8>>, mpsc::Sender<()>) {
        let listener = UnixListener::bind(socket).expect("the agent's socket");
        let (end, ended) = mpsc::channel::<()>();
        let serving = std::thread::spawn(move || {
            let mut asker = accepted(listener);
            let mut length = [0_u8; 4];
            asker.read_exact(&mut length).expect("its length");
            let mut request =
                vec![0; usize::try_from(u32::from_be_bytes(length)).expect("a length")];
            asker.read_exact(&mut request).expect("its request");
            asker.write_all(&[0, 0, 0, 1, 6]).expect("answered");
            let _ = ended.recv();
            request
        });
        (serving, end)
    }

    /// The agent's main process started in `unit` with `record` handed
    /// back at `boot`, on a thread of its own: its exit and what it said.
    fn started(
        unit: &Unit,
        record: Option<OwnedFd>,
        boot: &str,
    ) -> JoinHandle<(ExitCode, Recording)> {
        let give = unit.give.clone();
        let agent = unit.agent.clone();
        let public = unit.public.clone();
        let adding = unit.adding.clone();
        let notify = unit.notify.clone();
        let boot = boot.to_owned();
        std::thread::spawn(move || {
            let mut journal = Recording::default();
            let places = Places {
                unit: "atomos-ssh-host-key-agent.service",
                credential: "ssh_host_ed25519_key",
                give: &give,
                agent: &agent,
                public: &public,
                adding: &adding,
            };
            let inherited = record.map_or_else(Vec::new, |record| {
                vec![(host_key::RECORD.to_owned(), record)]
            });
            let exit = held(
                &places,
                Started {
                    inherited: Ok(inherited),
                    boot: Some(boot),
                    notify: Some(notify.display().to_string()),
                },
                &mut journal,
            );
            // Told as the notify module tells the service manager, the
            // one sender of a datagram to a named socket.
            atomos_journal::notify::notify(Some(&notify.display().to_string()), ENDED)
                .expect("its end told");
            (exit, journal)
        })
    }

    /// One start of the agent's main process in `unit`, with `record`
    /// handed back at `boot`, the keyring giving `given` where it is
    /// there; where it is ready, an agent started and the key asked to be
    /// added, and the agent then ended.
    struct Start {
        /// How the main process ended, and what it said.
        exit: ExitCode,
        journal: Recording,
        /// What the word after the agent's start ended with, where the
        /// unit was ready.
        added: Option<ExitCode>,
        /// What the agent was asked, where it was started.
        request: Option<Vec<u8>>,
        /// What systemd was told after `READY=1`, the main process's end
        /// left out.
        stored: Vec<(String, Vec<OwnedFd>)>,
        /// The name the keyring was asked by, where it was.
        asked: Option<String>,
    }

    fn one_start(unit: &Unit, record: Option<OwnedFd>, boot: &str, given: Option<&[u8]>) -> Start {
        let keyring = given.map(|given| Keyring::giving(&unit.give, given));
        let main = started(unit, record, boot);
        let ready = unit.told();
        let ready = ready.last().is_some_and(|(text, _)| text == "READY=1");
        let (mut added, mut request, mut stored) = (None, None, Vec::new());
        if ready {
            let (agent, end) = agent_at(&unit.agent);
            let mut journal = Recording::default();
            added = Some(host_key_added(&unit.adding, &mut journal));
            assert!(journal.entries.is_empty(), "{:?}", journal.said());
            drop(end);
            request = Some(agent.join().expect("the agent"));
            stored = unit.told();
            let end = stored.pop();
            assert_eq!(end.map(|(text, _)| text).as_deref(), Some(ENDED));
        }
        let (exit, journal) = main.join().expect("the main process");
        Start {
            exit,
            journal,
            added,
            request,
            stored,
            asked: keyring.and_then(Keyring::asked),
        }
    }

    /// Verifies: the keyring's end said once, at the critical priority,
    /// where the keyring did not say it, and nothing where it did or where
    /// no end was told (the coordinator's ruling on speed-r15 D-1 (a),
    /// 2026-12-31). Technique: partition. Oracle: the ruling, and
    /// systemd.exec(5)'s `$MONITOR_*`.
    #[test]
    fn the_keyring_s_end_is_said_once_where_it_did_not_say_it() {
        let end = |result: &str, code: &str, status: &str| {
            End::told(|name| match name {
                "MONITOR_SERVICE_RESULT" => Some(result.to_owned()),
                "MONITOR_EXIT_CODE" => Some(code.to_owned()),
                "MONITOR_EXIT_STATUS" => Some(status.to_owned()),
                _ => None,
            })
        };
        let named = || {
            Named::of(&[
                atomos_keyring::ended::GIVEN.to_owned(),
                "atomos-time-serve.service".to_owned(),
            ])
        };
        let mut journal = Recording::default();
        assert_eq!(
            end_said(end("signal", "killed", "KILL"), named(), &mut journal),
            ExitCode::SUCCESS
        );
        let said = journal.of(&KEYRING_ENDED);
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].priority, Priority::Critical);
        assert_eq!(
            said[0].text,
            end("signal", "killed", "KILL")
                .expect("an end")
                .line(&named().expect("named"))
        );
        assert!(said[0].text.contains("(atomos-time-serve.service)"));
        // Words that name no units as the build writes them: nothing said.
        let mut journal = Recording::default();
        assert_eq!(
            end_said(end("oom-kill", "killed", "KILL"), None, &mut journal),
            ExitCode::from(USAGE)
        );
        assert!(journal.entries.is_empty(), "words that name nothing");
        let mut journal = Recording::default();
        assert_eq!(
            end_said(
                end("exit-code", "exited", &STOPPED.to_string()),
                named(),
                &mut journal
            ),
            ExitCode::SUCCESS
        );
        assert!(journal.entries.is_empty(), "the keyring said its own end");
        assert_eq!(end_said(None, named(), &mut journal), ExitCode::from(USAGE));
        assert!(journal.entries.is_empty(), "no end was told");
        // As the program is started: no end told in a test's environment.
        assert_eq!(
            answered(&Role::Ended { words: Vec::new() }, &mut journal),
            Some(ExitCode::from(USAGE))
        );
        assert_eq!(answered(&Role::Opened, &mut journal), None);
        assert!(
            journal.entries.is_empty(),
            "nothing is said of another word"
        );
    }

    /// Verifies: at the agent's first start of a boot the key is taken from
    /// the keyring under the unit's name and its credential's, the sockets
    /// the run before left removed, the unit told ready before the agent
    /// starts, the key added once asked, its public half written and its
    /// record -- the boot and the key -- handed to the unit's store under
    /// its name, an old one let go of first; the word after the agent's
    /// start ends once that is done, and the agent's end ends the main
    /// process (the coordinator's ruling on speed-r15 D-1 (a), 2026-12-31).
    /// Technique: scenario. Oracle: `sd_notify(3)` (`READY=1`,
    /// `FDSTOREREMOVE=1`, `FDSTORE=1`, `FDNAME=`), the agent protocol's
    /// draft (`SSH_AGENTC_ADD_ID_CONSTRAINED` 25).
    #[test]
    fn the_first_start_takes_the_key_from_the_keyring_and_stores_its_record() {
        let unit = Unit::new();
        let text = made();
        let key = Key::of_file(&text).expect("the key");
        // The sockets the run before left.
        drop(UnixListener::bind(&unit.agent).expect("left"));
        drop(UnixListener::bind(&unit.adding).expect("left"));
        let start = one_start(&unit, None, BOOT, Some(text.as_bytes()));
        assert_eq!(start.exit, ExitCode::FAILURE, "the agent's end ends it");
        assert_eq!(start.added, Some(ExitCode::SUCCESS));
        assert_eq!(
            start.request.as_ref().and_then(|request| request.first()),
            Some(&25)
        );
        let asked = start.asked.expect("the keyring asked");
        assert!(
            asked.ends_with("/unit/atomos-ssh-host-key-agent.service/ssh_host_ed25519_key"),
            "{asked}"
        );
        assert_eq!(
            std::fs::read_to_string(&unit.public).expect("written"),
            format!("{}\n", key.line())
        );
        let [(remove, none), (store, mut descriptors)] =
            <[(String, Vec<OwnedFd>); 2]>::try_from(start.stored).expect("two told");
        assert_eq!(
            (remove.as_str(), none.len()),
            ("FDSTOREREMOVE=1\nFDNAME=host-key", 0)
        );
        assert_eq!(
            (store.as_str(), descriptors.len()),
            ("FDSTORE=1\nFDNAME=host-key", 1)
        );
        let record = read_kept::<{ host_key::LENGTH }>(descriptors.remove(0)).expect("a record");
        let boot = host_key::boot(BOOT).expect("a boot");
        assert_eq!(record.expose_secret(), key.record(&boot).expose_secret());
        assert_eq!(start.journal.said(), ["keyring-host-key-held"]);
        assert!(
            start.journal.of(&KEYRING_HOST_KEY_HELD)[0]
                .text
                .ends_with("first start of this boot")
        );
    }

    /// Verifies: a restart serves the record's key with no keyring there,
    /// and stores nothing again; a record whose key is not the public half
    /// written, or with no public half written, is refused and nothing is
    /// served; a record of another boot counts as none, said, and the
    /// keyring is asked; no record and no keyring -- or a keyring that
    /// gives nothing, or what is no key -- serves nothing, said (the
    /// coordinator's ruling on speed-r15 D-1 (a), 2026-12-31). Technique:
    /// partition over what a start is handed. Oracle: the ruling.
    #[test]
    fn a_restart_serves_the_record_s_key_and_refuses_another() {
        let unit = Unit::new();
        let text = made();
        let key = Key::of_file(&text).expect("the key");
        let boot = host_key::boot(BOOT).expect("a boot");
        std::fs::write(&unit.public, format!("{} root@gw01\n", key.line())).expect("written");
        let handing = Handing::of(&key.record(&boot));
        let record = || Some(handing.descriptor().try_clone_to_owned().expect("again"));

        // The keyring has ended: the record alone.
        let start = one_start(&unit, record(), BOOT, None);
        assert_eq!(
            (start.exit, start.added, start.stored.len()),
            (ExitCode::FAILURE, Some(ExitCode::SUCCESS), 0)
        );
        assert!(
            start.journal.of(&KEYRING_HOST_KEY_HELD)[0]
                .text
                .ends_with("across its restarts")
        );
        // A keyring there is not asked.
        let start = one_start(&unit, record(), BOOT, Some(made().as_bytes()));
        assert_eq!((start.added, start.asked), (Some(ExitCode::SUCCESS), None));

        let not_held = |start: &Start, says: &str| {
            assert_eq!(
                (start.exit, start.added),
                (ExitCode::FAILURE, None),
                "nothing served"
            );
            let said = start.journal.of(&KEYRING_HOST_KEY_NOT_HELD);
            assert_eq!(said.len(), 1, "{:?}", start.journal.said());
            assert!(said[0].text.contains(says), "{}", said[0].text);
            assert_eq!(said[0].priority, Priority::Error);
        };
        // Another key's public half written: refused, nothing served, and
        // the keyring not asked.
        let other = Key::of_file(&made()).expect("another key");
        std::fs::write(&unit.public, format!("{}\n", other.line())).expect("written");
        let start = one_start(&unit, record(), BOOT, Some(text.as_bytes()));
        not_held(&start, "was refused, and no other key is served");
        assert_eq!(start.asked, None);
        // No public half written at all: refused.
        std::fs::remove_file(&unit.public).expect("removed");
        not_held(
            &one_start(&unit, record(), BOOT, None),
            "no public half was written",
        );
        // A record that cannot be read: refused.
        let short = Handing::of(&atomos_secret::SecretBox::new(Box::new([0_u8; 8])));
        let short = short.descriptor().try_clone_to_owned().expect("again");
        not_held(
            &one_start(&unit, Some(short), BOOT, None),
            "could not be read",
        );

        // Another boot's record and the keyring there: it counts as none,
        // said, and the key is taken from the keyring.
        let start = one_start(&unit, record(), ANOTHER_BOOT, Some(text.as_bytes()));
        assert_eq!(start.added, Some(ExitCode::SUCCESS));
        assert_eq!(
            start.journal.said(),
            [
                "keyring-host-key-record-of-another-boot",
                "keyring-host-key-held"
            ]
        );
        assert_eq!(
            start.journal.of(&KEYRING_HOST_KEY_RECORD_OF_ANOTHER_BOOT)[0].priority,
            Priority::Notice
        );
        assert!(start.asked.is_some());
        // And with no keyring: nothing served.
        let start = one_start(&unit, record(), ANOTHER_BOOT, None);
        not_held(&start, "the keyring gave no host key");
        assert_eq!(
            start.journal.said()[0],
            "keyring-host-key-record-of-another-boot"
        );
        // No record, and no keyring; a keyring that gives nothing, or what
        // is no key, or no text.
        not_held(
            &one_start(&unit, None, BOOT, None),
            "the keyring gave no host key",
        );
        not_held(
            &one_start(&unit, None, BOOT, Some(b"")),
            "the keyring gave no host key",
        );
        not_held(
            &one_start(&unit, None, BOOT, Some(b"no key")),
            "what was given is no host key",
        );
        not_held(
            &one_start(&unit, None, BOOT, Some(&[0xff, 0xfe])),
            "what was given is no host key",
        );
        // No boot told.
        not_held(
            &one_start(&unit, None, "not a boot", None),
            "no boot identifier",
        );
    }

    /// Verifies: an agent that takes no key, or none at its socket, is
    /// said and the unit fails (the coordinator's ruling on speed-r15 D-1
    /// (a), 2026-12-31). Technique: error guessing. Oracle: the ruling, the
    /// agent protocol's draft (`SSH_AGENT_FAILURE` 5).
    #[test]
    fn an_agent_that_takes_no_key_or_is_not_there_is_said() {
        let unit = Unit::new();
        let text = made();
        // An agent that refuses the key.
        let keyring = Keyring::giving(&unit.give, text.clone());
        let main = started(&unit, None, BOOT);
        assert_eq!(
            unit.told().last().map(|(text, _)| text.as_str()),
            Some("READY=1")
        );
        let listener = UnixListener::bind(&unit.agent).expect("the agent's socket");
        let refusing = std::thread::spawn(move || {
            let mut asker = accepted(listener);
            let mut length = [0_u8; 4];
            asker.read_exact(&mut length).expect("its length");
            let mut request =
                vec![0; usize::try_from(u32::from_be_bytes(length)).expect("a length")];
            asker.read_exact(&mut request).expect("its request");
            asker.write_all(&[0, 0, 0, 1, 5]).expect("answered");
        });
        let mut journal = Recording::default();
        assert_eq!(
            host_key_added(&unit.adding, &mut journal),
            ExitCode::FAILURE
        );
        assert!(journal.entries.is_empty(), "the main process says why");
        refusing.join().expect("the agent");
        let (exit, said) = main.join().expect("the main process");
        assert_eq!(exit, ExitCode::FAILURE);
        assert!(
            said.of(&KEYRING_HOST_KEY_NOT_HELD)[0]
                .text
                .contains("the agent refused the key")
        );
        assert!(keyring.asked().is_some());
        assert_eq!(
            unit.told().last().map(|(text, _)| text.as_str()),
            Some(ENDED)
        );
        // No agent at its socket.
        let keyring = Keyring::giving(&unit.give, text.clone());
        let main = started(&unit, None, BOOT);
        unit.told();
        assert_eq!(
            host_key_added(&unit.adding, &mut journal),
            ExitCode::FAILURE
        );
        let (_, said) = main.join().expect("the main process");
        assert!(
            said.of(&KEYRING_HOST_KEY_NOT_HELD)[0]
                .text
                .contains("the agent's socket")
        );
        keyring.asked();
        unit.told();
    }

    /// Verifies: a socket the run before left that cannot be removed,
    /// systemd's socket that cannot be had, and nobody to ask after the
    /// agent's start are each said and the unit fails (the coordinator's
    /// ruling on speed-r15 D-1 (a), 2026-12-31). Technique: error guessing.
    /// Oracle: the ruling.
    #[test]
    fn a_socket_that_cannot_be_had_is_said() {
        let unit = Unit::new();
        let text = made();
        // A socket left that cannot be removed: a directory in its place.
        std::fs::create_dir(&unit.adding).expect("a directory");
        std::fs::write(unit.adding.join("in"), "").expect("written");
        let start = one_start(&unit, None, BOOT, Some(text.as_bytes()));
        assert!(
            start.journal.of(&KEYRING_HOST_KEY_NOT_HELD)[0]
                .text
                .contains("a socket left by the run before")
        );
        std::fs::remove_dir_all(&unit.adding).expect("removed");
        // Systemd's socket gone.
        let mut journal = Recording::default();
        let places = Places {
            unit: "atomos-ssh-host-key-agent.service",
            credential: "ssh_host_ed25519_key",
            give: &unit.give,
            agent: &unit.agent,
            public: &unit.public,
            adding: &unit.adding,
        };
        let keyring = Keyring::giving(&unit.give, text.clone());
        let gone = unit.notify.with_extension("gone");
        let exit = held(
            &places,
            Started {
                inherited: Ok(Vec::new()),
                boot: Some(BOOT.to_owned()),
                notify: Some(gone.display().to_string()),
            },
            &mut journal,
        );
        assert_eq!(exit, ExitCode::FAILURE);
        assert!(
            journal.of(&KEYRING_HOST_KEY_NOT_HELD)[0]
                .text
                .contains("systemd's socket")
        );
        drop(keyring.asked());
        // Nobody to ask after the agent's start: said by the word itself.
        let mut journal = Recording::default();
        assert_eq!(
            host_key_added(&unit.adding, &mut journal),
            ExitCode::FAILURE
        );
        assert_eq!(journal.said(), ["keyring-host-key-not-held"]);
        assert_eq!(
            answered(
                &Role::HostKeyAdded {
                    adding: unit.adding.clone()
                },
                &mut journal
            ),
            Some(ExitCode::FAILURE)
        );
    }

    /// Verifies: the public half that cannot be written, the socket the
    /// agent's start asks at that cannot be bound, and the descriptors
    /// handed in that cannot be taken beside a test's threads are each said,
    /// nothing served, and the unit fails (the coordinator's ruling on
    /// speed-r15 D-1 (a), 2026-12-31). Technique: error guessing. Oracle:
    /// the ruling.
    #[test]
    fn what_cannot_be_written_bound_or_taken_is_said() {
        let unit = Unit::new();
        let text = made();
        // The public half that cannot be written, and the socket the
        // agent's start asks at that cannot be bound: each said, and
        // nothing served.
        for missing in ["public", "adding"] {
            let mut unit = Unit::new();
            let nowhere = unit.give.with_file_name("missing").join(missing);
            if missing == "public" {
                unit.public = nowhere;
            } else {
                unit.adding = nowhere;
            }
            let start = one_start(&unit, None, BOOT, Some(text.as_bytes()));
            assert_eq!(start.exit, ExitCode::FAILURE);
            let said = &start.journal.of(&KEYRING_HOST_KEY_NOT_HELD)[0].text;
            assert!(
                said.contains(if missing == "public" {
                    "the public half was not written"
                } else {
                    "the socket the agent's start asks at"
                }),
                "{said}"
            );
        }
        // As the program is started, on a test's threads: what systemd
        // handed in cannot be taken beside them, said, and nothing served.
        let role = Role::HostKey {
            unit: "atomos-ssh-host-key-agent.service".to_owned(),
            credential: "ssh_host_ed25519_key".to_owned(),
            agent: unit.agent.clone(),
            public: unit.public.clone(),
            adding: unit.adding.clone(),
        };
        let mut journal = Recording::default();
        assert_eq!(answered(&role, &mut journal), Some(ExitCode::FAILURE));
        assert_eq!(journal.said(), ["keyring-host-key-not-held"]);
    }

    /// Verifies: where the agent's unit is given the key as its credential,
    /// `host-key-public` writes its public half as the first start of
    /// `host-key` writes it -- the same line, by the same writer -- and
    /// says nothing; a credential not handed over, none at all, one that
    /// holds no key, and a public half that cannot be written are each
    /// said, nothing written, and the unit's start fails (hostkeyshellfree's
    /// brief, item 1). Technique: partition over the credential and the
    /// place. Oracle: the first start's public half (the test
    /// `the_first_start_takes_the_key_from_the_keyring_and_stores_its_record`),
    /// and OpenSSH's public key line: its type `ssh-ed25519`, then the
    /// key's blob (RFC 8709).
    #[test]
    fn the_credential_s_public_half_is_written_as_the_first_start_writes_it() {
        let unit = Unit::new();
        let credentials = unit.give.with_file_name("credentials");
        std::fs::create_dir(&credentials).expect("a credentials directory");
        let text = made();
        let key = Key::of_file(&text).expect("the key");
        std::fs::write(credentials.join("ssh_host_ed25519_key"), &text).expect("a credential");
        std::fs::write(credentials.join("no_key"), "no key").expect("a credential");
        let written = |directory: Option<&Path>, credential: &str, public: &Path| {
            let mut journal = Recording::default();
            let exit = host_key_public(directory, credential, public, &mut journal);
            let said: Vec<String> = journal
                .of(&KEYRING_HOST_KEY_NOT_HELD)
                .iter()
                .map(|entry| entry.text.clone())
                .collect();
            assert_eq!(journal.entries.len(), said.len(), "{:?}", journal.said());
            (exit, said)
        };
        let (exit, said) = written(Some(&credentials), "ssh_host_ed25519_key", &unit.public);
        assert_eq!((exit, said.len()), (ExitCode::SUCCESS, 0), "{said:?}");
        let line = std::fs::read_to_string(&unit.public).expect("written");
        // The first start of `host-key` given the same key by the keyring
        // writes the same line.
        let first = Unit::new();
        let start = one_start(&first, None, BOOT, Some(text.as_bytes()));
        assert_eq!(start.added, Some(ExitCode::SUCCESS));
        assert_eq!(
            std::fs::read_to_string(&first.public).expect("written by the first start"),
            line
        );
        assert_eq!(line, format!("{}\n", key.line()));
        assert!(
            line.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"),
            "{line}"
        );
        std::fs::remove_file(&unit.public).expect("removed");
        let nowhere = unit.give.with_file_name("missing").join("public");
        for (directory, credential, public, why) in [
            (
                Some(credentials.as_path()),
                "ssh_host_rsa_key",
                unit.public.as_path(),
                "the host key's credential could not be read",
            ),
            (
                None,
                "ssh_host_ed25519_key",
                unit.public.as_path(),
                "no credentials directory",
            ),
            (
                Some(credentials.as_path()),
                "no_key",
                unit.public.as_path(),
                "what was given is no host key",
            ),
            (
                Some(credentials.as_path()),
                "ssh_host_ed25519_key",
                nowhere.as_path(),
                "the public half was not written",
            ),
        ] {
            let (exit, said) = written(directory, credential, public);
            assert_eq!(exit, ExitCode::FAILURE, "{credential}");
            assert!(
                said.len() == 1 && said[0].contains(why),
                "{credential}: {said:?}"
            );
            assert!(!unit.public.exists(), "{credential}");
        }
    }

    /// A listener that fails its first accept as a process out of
    /// descriptors does (`EMFILE`), and then accepts.
    struct FailingOnce {
        socket: UnixListener,
        failed: std::cell::Cell<bool>,
    }

    impl std::os::fd::AsFd for FailingOnce {
        fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            self.socket.as_fd()
        }
    }

    impl Listener for FailingOnce {
        type Stream = UnixStream;

        fn accept_stream(&self) -> Result<Option<UnixStream>, std::io::Error> {
            if self.failed.replace(true) {
                self.socket.accept_stream()
            } else {
                Err(std::io::Error::from_raw_os_error(24))
            }
        }
    }

    /// Verifies: REQ-SERVING-2 -- the one connection the agent's start
    /// asks at: one that could not be accepted waited out and said, the
    /// next accepted and the run's end said; a socket shut for reading ends
    /// the wait, said. Technique: fault-injection. Oracle:
    /// `atomos_serving::accepting`'s word of a failure, a resumption and a
    /// shut socket (`POLLRDHUP` with nothing to accept).
    #[test]
    fn the_one_asking_is_accepted_after_a_failure_and_a_shut_socket_ends_the_wait() {
        let directory = atomos_testkit::shallow::directory("asked-once").expect("a directory");
        let path = directory.path().join("adding");
        let socket = UnixListener::bind(&path).expect("bound");
        socket.set_nonblocking(true).expect("not waiting");
        let _asker = UnixStream::connect(&path).expect("asked");
        let mut journal = Recording::default();
        let failing = FailingOnce {
            socket,
            failed: std::cell::Cell::new(false),
        };
        let asked = asked_once(failing, "adding", &mut journal);
        assert!(asked.is_ok(), "{asked:?}");
        assert_eq!(
            journal.said(),
            [CONNECTION_NOT_ACCEPTED.id, ACCEPTING_AGAIN.id]
        );
        let shut = UnixListener::bind(directory.path().join("shut")).expect("bound");
        shut.set_nonblocking(true).expect("not waiting");
        UnixStream::from(OwnedFd::from(shut.try_clone().expect("a copy")))
            .shutdown(std::net::Shutdown::Read)
            .expect("shut for reading");
        let mut journal = Recording::default();
        let asked = asked_once(shut, "shut", &mut journal);
        assert_eq!(
            asked.map_err(|error| error.kind()).err(),
            Some(std::io::ErrorKind::BrokenPipe)
        );
        assert_eq!(journal.said(), [SOCKET_SHUT.id]);
    }

    /// An event of a boot of the agent's unit, as the property drives it.
    #[derive(Debug, Clone, Copy)]
    enum Event {
        /// The keyring ends.
        KeyringEnds,
        /// The agent is killed, and systemd starts its unit again: its
        /// store and its runtime directory kept.
        AgentRestarts,
        /// The unit is stopped by hand -- its store and its runtime
        /// directory let go of -- and started again.
        StoppedAndStarted,
        /// A record of another key planted where the store has room.
        PlantedAnotherKey,
        /// A record of the key of another boot planted where it has room.
        PlantedAnotherBoot,
    }

    /// What a record in the store is, as the property planted or stored it.
    #[derive(Debug, Clone, Copy)]
    enum Held {
        /// The first start's key, of this boot.
        First,
        /// Another key, of this boot.
        AnotherKey,
        /// The first start's key, of another boot.
        AnotherBoot,
    }

    fn any_event() -> impl proptest::strategy::Strategy<Value = Event> {
        proptest::prop_oneof![
            proptest::strategy::Just(Event::KeyringEnds),
            proptest::strategy::Just(Event::AgentRestarts),
            proptest::strategy::Just(Event::StoppedAndStarted),
            proptest::strategy::Just(Event::PlantedAnotherKey),
            proptest::strategy::Just(Event::PlantedAnotherBoot),
        ]
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: for any sequence, within one boot, of the keyring's
        /// end, the agent's kills and restarts, its stops by hand, and
        /// records planted wherever systemd's store has room, the agent
        /// serves the key of the boot's first start or none, never another
        /// (the coordinator's ruling on speed-r15 D-1 (a), 2026-12-31).
        /// Technique: property, state transition over the events. Oracle:
        /// the ruling; systemd's store keeps one descriptor
        /// (`FileDescriptorStoreMax=1`), which a stop lets go of
        /// (`FileDescriptorStorePreserve=restart`, systemd.service(5)).
        #[test]
        fn the_agent_serves_the_first_start_s_key_or_none(
            events in proptest::collection::vec(any_event(), 1..6),
        ) {
            let unit = Unit::new();
            let text = made();
            // The first start's key, as the agent is asked to add it: its
            // type and its point, the public blob its line names.
            let first = Key::of_file(&text).expect("the key").line();
            let blob = first
                .split_whitespace()
                .nth(1)
                .and_then(|encoded| atomos_cryptography::base64::decode(encoded).ok())
                .expect("its blob");
            let mut alive = true;
            // What systemd's store holds: the descriptor, and what it is.
            let mut store: Option<(OwnedFd, Held)> = None;
            let start = |store: &mut Option<(OwnedFd, Held)>, alive: bool| {
                let handed = store
                    .as_ref()
                    .map(|(record, _)| record.try_clone().expect("again"));
                let mut start = one_start(&unit, handed, BOOT, alive.then_some(text.as_bytes()));
                if let Some(stored) = start.stored.pop().and_then(|(_, kept)| kept.into_iter().next()) {
                    *store = Some((stored, Held::First));
                }
                (start.added == Some(ExitCode::SUCCESS)).then(|| start.request.unwrap_or_default())
            };
            let served = start(&mut store, alive);
            proptest::prop_assert!(served.is_some_and(|request| request.get(1..=blob.len()) == Some(blob.as_slice())));
            let boot = host_key::boot(BOOT).expect("a boot");
            let planted = |key: &Key, boot: &[u8; host_key::BOOT_LENGTH]| {
                Handing::of(&key.record(boot))
                    .descriptor()
                    .try_clone_to_owned()
                    .expect("a record")
            };
            for event in events {
                match event {
                    Event::KeyringEnds => alive = false,
                    Event::PlantedAnotherKey if store.is_none() => {
                        let other = Key::of_file(&made()).expect("a key");
                        store = Some((planted(&other, &boot), Held::AnotherKey));
                    }
                    Event::PlantedAnotherBoot if store.is_none() => {
                        let other = host_key::boot(ANOTHER_BOOT).expect("a boot");
                        let key = Key::of_file(&text).expect("the key");
                        store = Some((planted(&key, &other), Held::AnotherBoot));
                    }
                    Event::PlantedAnotherKey | Event::PlantedAnotherBoot => {}
                    Event::AgentRestarts | Event::StoppedAndStarted => {
                        if matches!(event, Event::StoppedAndStarted) {
                            store = None;
                            let _ = std::fs::remove_file(&unit.public);
                        }
                        // Served from the record of the first start's key;
                        // refused for another key's; from the keyring --
                        // where it runs -- for none, or another boot's.
                        let expected = match store.as_ref().map(|(_, held)| *held) {
                            Some(Held::First) => true,
                            Some(Held::AnotherKey) => false,
                            Some(Held::AnotherBoot) | None => alive,
                        };
                        let served = start(&mut store, alive);
                        proptest::prop_assert_eq!(served.is_some(), expected, "{:?}", event);
                        if let Some(request) = served {
                            proptest::prop_assert_eq!(
                                request.get(1..=blob.len()),
                                Some(blob.as_slice()),
                                "another key served"
                            );
                        }
                    }
                }
            }
        }
    }
}
