// SPDX-License-Identifier: Apache-2.0

//! Every claim shown able to fail (Q-230,
//! [breakers](../../../../docs/planning/breakers.md)): once each claim is
//! answered, a test image booted with `atomos.break` breaks each that held,
//! asks it again -- it must fail -- mends it, and asks a third time -- it must
//! hold again. A claim that holds whatever the machine does proves nothing.
//!
//! How each is broken is the build's to say where only the module that made
//! the claim knows -- a script that breaks it and one that mends it, the
//! units it stops, which the daemon holds stopped while the claim is asked
//! ([`crate::held`]), or why there is none -- in the breakers file the build
//! writes beside the claims;
//! and the daemon's own where the claim's kind says: a file's content, mode or
//! owner, a link, a path, a key or a log file where none may be. What it
//! changes it puts back as it was -- a script that fails partway mended all
//! the same, as it may have changed part of what it changes.
//!
//! Each breaking and each mending begins with systemd's count of every
//! unit's starts forgotten ([`systemd`]): a run that restarts one daemon for
//! claim after claim would otherwise meet the guard against a daemon that
//! fails over and over, and judge the next claim on a unit systemd will not
//! start.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_image_names::BREAK;
use atomos_port::Port;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_test_world::answer::{Speaker, Takes};
use atomos_test_world::broken::Came;
use atomos_test_world::claim::{CertFrom, Check, Claim, NetworkRole, PageFrom, TlsFrom};
use atomos_test_world::refusal::Provoked;
use atomos_test_world::unescape;

use crate::answer::{self, Answer};
use crate::denials::Unexcused;
use crate::held::{self, Held, Stop, Stopped};
use crate::quorum::Kept;
use crate::systemd;
use crate::wireguard::Breaking;
use network::Arriving;

mod network;

/// Where the build puts how each claim is broken, where its kind does not say.
pub(crate) const BREAKERS: &str = "/usr/lib/atomos/breakers";

/// How long a claim is asked again once broken, for a breaker whose effect
/// takes a moment, and once mended, for a service that takes a moment to come
/// back.
#[derive(Debug, Clone, Copy)]
struct Patience {
    breaking: Duration,
    mending: Duration,
}

/// A running machine's: a service comes back within half a minute.
const PATIENCE: Patience = Patience {
    breaking: Duration::from_secs(5),
    mending: Duration::from_secs(30),
};

/// Whether this boot asks for the breaking run.
pub(crate) fn asked() -> bool {
    std::fs::read_to_string("/proc/cmdline")
        .is_ok_and(|line| line.split_whitespace().any(|word| word == BREAK))
}

/// Whether the breaking run is made at once, as the boot's round ends:
/// where this boot `asked` for it and the daemon has no line to be told on
/// (`on_a_line`, [`crate::asked::present`]) -- where it has one, it waits
/// to be told there, so that a prober can finish asking first (Q-230).
pub(crate) const fn at_once(asked: bool, on_a_line: bool) -> bool {
    asked && !on_a_line
}

/// How the build says a claim is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Declared {
    /// As its module says -- the breaking taking this server's voter of its
    /// cluster, where `voter` (decision 0148, amended 2026-12-26), and so
    /// run only once the other voters keep the quorum without it.
    Module { module: Module, voter: bool },
    /// The module's scripts, and the refusal of `AppArmor`'s the break
    /// provokes: excused while it is broken, and wanted then (roadmap
    /// M4.97).
    Refusing {
        breaks: String,
        mends: String,
        provoked: Provoked,
    },
    /// None, and why.
    Unbreakable(String),
}

/// How a module breaks a claim of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Module {
    /// A script that breaks it, and one that mends it.
    Commands { breaks: String, mends: String },
    /// The peer of `key` taken away from the `WireGuard` device `device`, and
    /// put back as the kernel held it.
    WireguardPeer { device: String, key: String },
    /// Units stopped and held so, the module's script run once they are
    /// stopped and its script run before they are started again, where it
    /// has one.
    Stopped {
        stopped: Stopped,
        breaks: Option<String>,
        mends: Option<String>,
    },
}

/// The breakers file, by claim: `<id>\tcommands\t<breaks>\t<mends>`,
/// `<id>\twireguard-peer-removed\t<device>\t<key>`,
/// `<id>\tstopped\t<units>\t<breaks>\t<mends>` -- `stopped-alone` where
/// the units that require them are left running, `stopped-by-script`
/// where the script that breaks stops them; the units a space apart, at
/// least one, a script empty where there is none -- each with `\tvoter`
/// after it where the breaking takes this server's voter, the one word the
/// build writes there, any other a line it does not write; /// `<id>\trefusing\t<breaks>\t<mends>\t<profile>\t<operation>\t<name>`; or
/// `<id>\tunbreakable\t<why>`, a line each.
fn declared(text: &str) -> BTreeMap<String, Declared> {
    text.split('\n')
        .filter_map(|line| {
            let fields: Vec<String> = line.split('\t').map(unescape).collect();
            match &fields[..] {
                [id, kind, why] if kind == "unbreakable" => {
                    Some((id.clone(), Declared::Unbreakable(why.clone())))
                }
                [id, kind, breaks, mends, profile, operation, name] if kind == "refusing" => {
                    Some((
                        id.clone(),
                        Declared::Refusing {
                            breaks: breaks.clone(),
                            mends: mends.clone(),
                            provoked: Provoked::of(profile, operation, name),
                        },
                    ))
                }
                [id, kind, fields @ ..] => {
                    let (module, takes) = if kind == "wireguard-peer-removed" {
                        let [device, key, takes @ ..] = fields else {
                            return None;
                        };
                        let module = Module::WireguardPeer {
                            device: device.clone(),
                            key: key.clone(),
                        };
                        (module, takes)
                    } else if kind == "commands" {
                        let [breaks, mends, takes @ ..] = fields else {
                            return None;
                        };
                        let module = Module::Commands {
                            breaks: breaks.clone(),
                            mends: mends.clone(),
                        };
                        (module, takes)
                    } else {
                        let stop = stop_of(kind)?;
                        let [units, breaks, mends, takes @ ..] = fields else {
                            return None;
                        };
                        let units = distinct(units);
                        if units.is_empty() {
                            return None;
                        }
                        let script = |script: &String| (!script.is_empty()).then(|| script.clone());
                        let module = Module::Stopped {
                            stopped: Stopped { units, stop },
                            breaks: script(breaks),
                            mends: script(mends),
                        };
                        (module, takes)
                    };
                    let voter = match takes {
                        [] => false,
                        [takes] if takes == Takes::Voter.word() => true,
                        _ => return None,
                    };
                    Some((id.clone(), Declared::Module { module, voter }))
                }
                _ => None,
            }
        })
        .collect()
}

/// The units of a breakers line, each once, in the order it names them:
/// none where it names none, a line no breaker is read from.
fn distinct(units: &str) -> Vec<String> {
    let mut each: Vec<String> = Vec::new();
    for unit in units.split_whitespace() {
        if !each.iter().any(|named| named == unit) {
            each.push(unit.to_owned());
        }
    }
    each
}

/// How a breaker's units are stopped, as its kind of line says: none for
/// another kind.
fn stop_of(kind: &str) -> Option<Stop> {
    match kind {
        "stopped" => Some(Stop::WithWhatRequiresThem),
        "stopped-alone" => Some(Stop::Alone),
        "stopped-by-script" => Some(Stop::ByTheScript),
        _ => None,
    }
}

/// What putting a broken thing back takes.
#[derive(Debug)]
enum Undo {
    /// The file's content as it was.
    Write(PathBuf, Vec<u8>),
    /// Each file's content as it was, put back in order: a kernel setting,
    /// and what the kernel derived from its change after it.
    Writes(Vec<(PathBuf, Vec<u8>)>),
    /// A path moved aside, moved back.
    Rename { aside: PathBuf, back: PathBuf },
    /// A link pointed elsewhere, pointed where it did.
    Relink { link: PathBuf, target: PathBuf },
    /// A mode, as it was.
    Chmod(PathBuf, u32),
    /// An owner and a group, as they were.
    Chown(PathBuf, u32, u32),
    /// An access control list, as it was.
    Acl(PathBuf, Vec<u8>),
    /// A file put where none may be, taken away.
    Remove(PathBuf),
    /// A script that mends it.
    Run(String),
    /// Units held stopped, released and started again -- after the script
    /// that mends the rest, where there is one.
    Release { held: Held, mends: Option<String> },
    /// Commands that mend it, each its program and arguments, run in turn.
    Commands(Vec<Vec<String>>),
    /// What a `WireGuard` device was taken, put back as the kernel held it.
    Wireguard(crate::wireguard::Taken),
}

impl Undo {
    /// Put it back, the units held stopped released by `units`.
    fn apply(self, units: held::Units<'_>) -> Result<(), String> {
        match self {
            Self::Write(path, content) => std::fs::write(&path, content).map_err(|error| {
                format!(
                    "{} could not be written back: {}",
                    path.display(),
                    said(&error)
                )
            }),
            Self::Writes(contents) => contents
                .into_iter()
                .try_for_each(|(path, content)| Self::Write(path, content).apply(units)),
            // Over what may have been made there since: the path is put back
            // as it was, as a directory copied aside is filled again.
            Self::Rename { aside, back } => {
                moved(Name::path(&aside), Name::path(&back), Existing::Replaced).map_err(|errno| {
                    format!(
                        "{} could not be moved back: {}",
                        back.display(),
                        said(&errno)
                    )
                })
            }
            Self::Relink { link, target } => std::fs::remove_file(&link)
                .and_then(|()| std::os::unix::fs::symlink(&target, &link))
                .map_err(|error| {
                    format!(
                        "{} could not be linked back: {}",
                        link.display(),
                        said(&error)
                    )
                }),
            #[expect(
                clippy::disallowed_methods,
                reason = "a path's mode is put back as it was before its claim was broken"
            )]
            Self::Chmod(path, mode) => {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).map_err(
                    |error| {
                        format!(
                            "{}'s mode could not be put back: {}",
                            path.display(),
                            said(&error)
                        )
                    },
                )
            }
            Self::Chown(path, uid, gid) => std::os::unix::fs::chown(&path, Some(uid), Some(gid))
                .map_err(|error| {
                    format!(
                        "{}'s owner could not be put back: {}",
                        path.display(),
                        said(&error)
                    )
                }),
            Self::Acl(path, value) => {
                atomos_syscall::fs::setxattr(&path, crate::answer::ACL, &value).map_err(|error| {
                    format!(
                        "{}'s access control list could not be put back: {}",
                        path.display(),
                        said(&error)
                    )
                })
            }
            Self::Remove(path) => std::fs::remove_file(&path).map_err(|error| {
                format!(
                    "{} could not be taken away: {}",
                    path.display(),
                    said(&error)
                )
            }),
            Self::Run(script) => run(&script),
            Self::Wireguard(taken) => taken.put_back(),
            Self::Release { held, mends } => {
                let mended = mends.as_deref().map_or(Ok(()), run);
                let released = held.released(units);
                let why: Vec<String> = mended.err().into_iter().chain(released.err()).collect();
                if why.is_empty() {
                    Ok(())
                } else {
                    Err(why.join("; "))
                }
            }
            Self::Commands(commands) => commands.iter().try_for_each(|argv| commanded(argv)),
        }
    }
}

/// A claim broken by the script `breaks`, and mended by `mends`. Where
/// `breaks` fails -- partway, as a script may, having changed some of what
/// it changes -- `mends` is run all the same, and what it came to is said
/// beside why: a thing left half broken would break the claims asked after
/// it.
fn scripted(breaks: &str, mends: String) -> Result<Undo, String> {
    let Err(why) = run(breaks) else {
        return Ok(Undo::Run(mends));
    };
    let mended = run(&mends).map_or_else(
        |why| format!("and mending what it did: {why}"),
        |()| "what it did is mended".to_owned(),
    );
    Err(format!("{why}; {mended}"))
}

/// Whether a breaker may break now: where it takes this server's voter
/// (`voter`), once `kept` says the other voters keep the quorum without it
/// -- why not, where they do not; at once otherwise.
fn taken(voter: bool, kept: Kept) -> Result<(), String> {
    if voter { kept() } else { Ok(()) }
}

/// A claim broken by `stopped`'s units held stopped ([`held::held`]), and
/// then by the script `breaks`, where there is one -- mended by `mends`,
/// where there is one, and the units released and started again. A hold
/// that fails is released by itself before `breaks` ran ([`held::held`]);
/// where `breaks` fails, everything is mended all the same, and what that
/// came to said beside why, as [`scripted`] does.
fn stopped_and(
    stopped: &Stopped,
    (breaks, mends): (Option<&str>, Option<String>),
    units: held::Units<'_>,
) -> Result<Undo, String> {
    let held = held::held(stopped, units)?;
    let undo = Undo::Release { held, mends };
    let Some(Err(why)) = breaks.map(run) else {
        return Ok(undo);
    };
    let mended = undo.apply(units).map_or_else(
        |why| format!("and mending what it did: {why}"),
        |()| "what it did is mended".to_owned(),
    );
    Err(format!("{why}; {mended}"))
}

/// A directory the image itself holds, which the overlay over it does not
/// move, moved aside from `back` to `aside` all the same: copied aside and
/// taken away, and copied back -- its own mode and owner with it. Each step
/// mended as far as it went: a copy cut short taken away, the directory
/// untouched; a directory taken away in part filled again from the copy,
/// which is kept whole until it is.
fn copied_aside(back: &Path, aside: &Path) -> Result<Undo, String> {
    let [(copies, uncopies), (takes, puts_back)] = copied_aside_s(back, aside);
    scripted(&copies, uncopies)?;
    scripted(&takes, puts_back)
}

/// Where a path is moved aside to: beside it, its name marked.
fn aside_of(path: &Path) -> PathBuf {
    let mut aside = path.as_os_str().to_owned();
    aside.push(".atomos-broken");
    PathBuf::from(aside)
}

/// The scripts [`copied_aside`] runs, each with what mends it: the copy
/// aside, and the directory taken away.
fn copied_aside_s(back: &Path, aside: &Path) -> [(String, String); 2] {
    let (back, aside) = (quoted(back), quoted(aside));
    [
        (format!("cp -a {back} {aside}"), format!("rm -rf {aside}")),
        (
            format!("rm -rf {back}"),
            format!(
                "if [ -e {back} ]; then cp -a {aside}/. {back}/; else cp -a {aside} {back}; fi \
                 && rm -rf {aside}"
            ),
        ),
    ]
}

/// Run `script` with `sh -c`, as root, as the daemon is.
fn run(script: &str) -> Result<(), String> {
    match answer::output_within(&["sh", "-c", script], PATIENCE.mending) {
        Ok(ran) if ran.worked => Ok(()),
        Ok(ran) => Err(format!("{script:?} failed: {}", ran.said.trim())),
        Err(why) => Err(format!("{script:?} could not be run: {why}")),
    }
}

/// What a file is changed to, to break what is claimed of it: a line no
/// claim asks for.
const BROKEN: &[u8] = b"broken by a test\n";

/// How a claim's kind breaks it: what is changed, said before anything is.
#[derive(Debug, PartialEq, Eq)]
enum ByItsKind {
    /// The file's content replaced by this.
    Replaced(PathBuf, &'static [u8]),
    /// The path moved aside.
    MovedAside(PathBuf),
    /// The link pointed here instead.
    Relinked(PathBuf, PathBuf),
    /// Others' execute flipped: a mode no claim asks for and nobody is harmed
    /// by for a moment.
    Flipped(PathBuf),
    /// Made nobody's, or root's where it was nobody's.
    Reowned(PathBuf),
    /// Its access control list taken away.
    Unlisted(PathBuf),
    /// A file of this name and content put under the directory.
    Planted(PathBuf, &'static str, &'static [u8]),
    /// One key of the console's keymap bound to another character, and the
    /// keymap the build compiled loaded back.
    Keymap,
    /// What the network meets changed by a script, and changed back by
    /// another: the prober's kinds, which a firewall and the kernel's tables
    /// decide.
    Scripted { breaks: String, mends: String },
    /// What the machine holds changed by commands, and changed back by
    /// others, each a program and its arguments: the kinds of the machine's
    /// sockets.
    Commanded {
        breaks: Vec<Vec<String>>,
        mends: Vec<Vec<String>>,
    },
    /// A `WireGuard` device's port moved, its key or a peer taken away
    /// ([`crate::wireguard::broken`]).
    Wireguard(Breaking),
    /// The kernel settings a name matches under a root -- `/proc/sys` --,
    /// held to a value -- or, not `held`, to another -- the last of them
    /// given another value, or that one, and the value it held given back.
    Set {
        root: PathBuf,
        name: String,
        value: String,
        held: bool,
    },
}

/// How `check`'s kind breaks it -- the table of
/// [the specification](../../../../docs/boot/testd.md#how-each-claim-is-broken)
/// -- or why it says nothing.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per kind of claim, exhaustive, so that a kind added is a compile error \
              until the breaker says how it is broken or that it is not"
)]
fn by_its_kind(check: &Check) -> Result<ByItsKind, String> {
    Ok(match check {
        // Not built yet, and holding all the same: as the claim inside it.
        Check::Unbuilt { claim, .. } => return by_its_kind(claim),
        Check::FileEquals { path, .. } | Check::FileContains { path, .. } => {
            ByItsKind::Replaced(PathBuf::from(path), BROKEN)
        }
        Check::PathIs { path, .. } => ByItsKind::MovedAside(PathBuf::from(path)),
        Check::SymlinkTargetEndsWith { path, .. } => {
            ByItsKind::Relinked(PathBuf::from(path), PathBuf::from("/atomos-broken"))
        }
        Check::FileMode { path, .. } => ByItsKind::Flipped(PathBuf::from(path)),
        Check::FileOwner { path, .. } | Check::FileGroup { path, .. } => {
            ByItsKind::Reowned(PathBuf::from(path))
        }
        Check::FileAcl { path, .. } => ByItsKind::Unlisted(PathBuf::from(path)),
        Check::NoPrivateKeyMaterial { root, .. } => ByItsKind::Planted(
            PathBuf::from(root),
            "atomos-broken.key",
            b"-----BEGIN PRIVATE KEY-----\nbroken by a test\n-----END PRIVATE KEY-----\n",
        ),
        Check::NoLogFiles { root, .. } => {
            ByItsKind::Planted(PathBuf::from(root), "atomos-broken.log", BROKEN)
        }
        Check::TimeZoneIs { zone } => {
            // A zone whose offset is no other zone's: Chatham, or Kathmandu
            // where Chatham is the zone claimed.
            let other = if zone.ends_with("Chatham") {
                "Asia/Kathmandu"
            } else {
                "Pacific/Chatham"
            };
            ByItsKind::Relinked(
                PathBuf::from("/etc/localtime"),
                Path::new("/usr/share/zoneinfo").join(other),
            )
        }
        Check::ConsoleKeymapIs { .. } => ByItsKind::Keymap,
        Check::KernelSetting { name, value, held } => ByItsKind::Set {
            root: PathBuf::from(atomos_testd::setting::ROOT),
            name: name.clone(),
            value: value.clone(),
            held: *held,
        },
        // What the start wrote, as recorded when the daemon started,
        // given a path no model declares.
        Check::WritesDeclared { .. } => ByItsKind::Replaced(
            PathBuf::from(crate::written::RECORD),
            b"/etc/atomos-broken\n",
        ),
        Check::ListenersDeclared { networks } => undeclared_listener(networks)?,
        Check::SocketsAttributed { tunnels } => unowned_socket(tunnels)?,
        Check::WireguardListens {
            device, another, ..
        } => ByItsKind::Wireguard(Breaking::Listens {
            device: device.clone(),
            another: *another,
        }),
        Check::WireguardKeyed { device } => ByItsKind::Wireguard(Breaking::Keyed {
            device: device.clone(),
        }),
        Check::WireguardPeer {
            device,
            key,
            exactly,
            allowed,
        } => ByItsKind::Wireguard(Breaking::Peer {
            device: device.clone(),
            key: key.clone(),
            exactly: *exactly,
            allowed: allowed.clone(),
        }),
        Check::MachineIdKept => ByItsKind::Replaced(
            PathBuf::from("/etc/machine-id"),
            b"0123456789abcdef0123456789abcdef\n",
        ),
        // What the prober asks of a network, broken as it meets it
        // ([`network`]).
        Check::PortReachableFrom { network, on, port } => {
            // DHCP on the network it serves, which the prober asks as a
            // client asks: Kea hears that client on a packet socket, before
            // any rule on the way in does (measurement 0095), so its answers
            // are dropped on their way out, as an address is.
            if *port == network::DHCP_SERVER && network == on {
                network::answers_dropped(network)?
            } else {
                network::dropped_on_arrival(network, Arriving::Port(*port))?
            }
        }
        // A connection timed, dropped as it arrives: none is made in time.
        Check::Latency {
            network,
            port,
            answered: true,
            ..
        } => network::dropped_on_arrival(network, Arriving::Port(*port))?,
        // An echo, broken as a port is (Q-255): dropped on its way in where
        // it is answered, and let in ahead of atomos's rules, for the kernel
        // to answer, where it is not.
        Check::EchoAnswered {
            network,
            answered: true,
        } => network::dropped_on_arrival(network, Arriving::Echo)?,
        Check::EchoAnswered {
            network,
            answered: false,
        } => network::answered_after_all(network, Arriving::Echo)?,
        // A port that is to be closed, or to speak TLS, answered in the
        // clear by the breaker's own.
        Check::PortNotReachableFrom { network, port, .. }
        | Check::Encrypted {
            network,
            port,
            answered: true,
            ..
        } => network::answered_after_all(network, Arriving::Port(*port))?,
        // What answers: one port more than the test names, answered by the
        // breaker's own -- or, turned round, the first it names.
        Check::Exposed {
            network,
            answered: true,
            ..
        } => network::answered_after_all(network, Arriving::Port(Port::tcp(network::ANSWERING)))?,
        Check::Exposed {
            network,
            ports,
            answered: false,
            ..
        } => {
            let first = ports.first().ok_or("no port is named")?;
            network::answered_after_all(network, Arriving::Port(*first))?
        }
        Check::RoutesFrom { from, to } | Check::ForwardsPort { from, to, .. } => {
            network::dropped_crossing(from, to, false)?
        }
        // A page and a certificate: what asks for them refused on its way
        // in, at the port each answers on -- where nothing gets through,
        // nothing is answered. A node of a page's answer is asked of the
        // page.
        Check::Page(PageFrom {
            network,
            url,
            answered: true,
            ..
        }) => {
            let port = crate::page::Page::of(url)
                .map(|page| page.port)
                .ok_or_else(|| format!("{url:?} is no page"))?;
            network::refused(network, port)?
        }
        Check::Certified(CertFrom {
            network,
            port,
            answered: true,
            ..
        })
        | Check::TlsAudited(TlsFrom { network, port, .. }) => {
            network::refused(network, port.get())?
        }
        // A clock: what asks for it dropped on its way in, at the port it
        // answers on.
        Check::Clocked {
            network,
            answered: true,
            ..
        } => network::dropped_at_input(network, Port::udp(answer::NTP))?,
        // An address: what the server answers dropped as it leaves.
        Check::Leased {
            network,
            answered: true,
            ..
        } => network::answers_dropped(network)?,
        Check::Echoed {
            from,
            to,
            answered: true,
        } => network::dropped_crossing(from, to, true)?,
        Check::Echoed {
            from,
            to,
            answered: false,
        } => network::echo_let_through(from, to)?,
        Check::DoesNotRouteFrom { from, to, .. } => network::let_through(from, to)?,
        Check::AnswersFor {
            network,
            address,
            answered: false,
        } => network::answered_for(network, address)?,
        Check::Latency {
            answered: false, ..
        }
        | Check::Encrypted {
            answered: false, ..
        }
        | Check::Page(PageFrom {
            answered: false, ..
        })
        | Check::Certified(CertFrom {
            answered: false, ..
        })
        | Check::Clocked {
            answered: false, ..
        }
        | Check::Leased {
            answered: false, ..
        }
        | Check::AnswersFor { answered: true, .. }
        | Check::MemoryAvailable { .. }
        | Check::SpaceAvailable { .. }
        | Check::ArcLimits { .. }
        | Check::MemoryShare { .. }
        | Check::UnitCapabilities { .. }
        | Check::FullyNamed { .. }
        | Check::SshdReads { .. }
        | Check::TimeSourceAnswers { .. }
        | Check::KeaServesNot { .. }
        | Check::CommandOutputContains { .. }
        | Check::CommandOutputExcludes { .. }
        | Check::CommandSucceeds { .. }
        | Check::Attack { .. }
        | Check::CommandReports { .. }
        | Check::CommandRefused { .. }
        | Check::NothingDenied
        | Check::FileModeFromSource { .. }
        | Check::PasswordLocked { .. }
        | Check::TreeMatchesSource { .. }
        | Check::FileMatchesSource { .. }
        | Check::ClockAnswers { .. }
        | Check::NtsServed { .. }
        | Check::Synproxied { .. }
        | Check::WindowScaled { .. }
        | Check::Unspoofed { .. }
        | Check::BogonRefused { .. }
        | Check::IngressVerdicts
        | Check::IngressAttached { .. }
        | Check::IngressJudged { .. }
        | Check::IngressServed { .. }
        | Check::DhcpRestarted { .. }
        | Check::IngressLatePort { .. }
        | Check::IngressVlanRemade { .. }
        | Check::IngressPrivilegeUnheld
        | Check::LinkHeld { .. }
        | Check::RouteTaken { .. }
        | Check::HardwareSeen { .. }
        | Check::MemoryPeak { .. }
        | Check::DhcpFloodWithstood { .. }
        | Check::Reflected { .. }
        | Check::ReflectedUnderFlood { .. }
        | Check::AnsweredAfar { .. }
        | Check::Resolves(_)
        | Check::Logged(_)
        | Check::Steps(_)
        | Check::Act(_)
        | Check::Apart { .. }
        | Check::NeighbourTold { .. }
        | Check::NameRefused { .. }
        | Check::NamesReloaded { .. }
        | Check::Audited { .. }
        | Check::SshAudited { .. }
        | Check::JoinedAs { .. }
        | Check::LogsIn { .. }
        | Check::Kept { .. }
        | Check::ReachedApart { .. }
        | Check::ArtefactExists { .. }
        | Check::UdfMountedReadOnly { .. }
        | Check::WiresEncrypted(_)
        | Check::DefaultApplication { .. }
        | Check::ManualPage { .. }
        | Check::FontScripts { .. } => return Err(unbroken_by_its_kind(check)),
    })
}

/// Why a claim of `check`'s kind is broken by no breaker of its kind's.
fn unbroken_by_its_kind(check: &Check) -> String {
    format!(
        "no breaker for a {} claim: its module says how to break it, or why it cannot",
        check.word()
    )
}

/// A claim that the settings `name` matches under `root` hold `value` --
/// or, not `held`, hold another -- broken: the last of them, in the order
/// of their paths -- an interface's where the name matches every
/// interface's, `all` and `default` sorting first -- given another value
/// ([`atomos_testd::setting::another`]), or the value itself; and what it
/// held, to give it back -- with what the kernel derives from its change
/// ([`atomos_testd::setting::derived`]) as it was, given back after it.
fn set_otherwise(root: &Path, name: &str, value: &str, held: bool) -> Result<Undo, String> {
    let last = atomos_testd::setting::settings(name, root)
        .map_err(|error| said(&error))?
        .last;
    let value = if held {
        atomos_testd::setting::another(value)
    } else {
        atomos_testd::setting::words(value)
    };
    let was = std::fs::read(&last)
        .map_err(|error| format!("reading {}: {}", last.display(), said(&error)))?;
    let mut held = vec![(last.clone(), was)];
    for derived in atomos_testd::setting::derived(root, &last) {
        let was = std::fs::read(&derived)
            .map_err(|error| format!("reading {}: {}", derived.display(), said(&error)))?;
        held.push((derived, was));
    }
    atomos_testd::setting::write(&last, &value).map_err(|error| said(&error))?;
    Ok(Undo::Writes(held))
}

/// Break a claim as its kind says to, and how to put it back.
fn applied(planned: ByItsKind) -> Result<Undo, String> {
    let failed = |what: &str, path: &Path, error: std::io::Error| {
        format!("{what} {}: {}", path.display(), said(&error))
    };
    match planned {
        ByItsKind::Replaced(path, content) => {
            let was = std::fs::read(&path).map_err(|error| failed("reading", &path, error))?;
            std::fs::write(&path, content).map_err(|error| failed("writing", &path, error))?;
            Ok(Undo::Write(path, was))
        }
        ByItsKind::MovedAside(path) => {
            let aside = aside_of(&path);
            match moved(Name::path(&path), Name::path(&aside), Existing::Replaced) {
                Ok(()) => Ok(Undo::Rename { aside, back: path }),
                // A directory the image itself holds, which the overlay over
                // it does not move: copied aside and taken away, and copied
                // back -- its modes and its owners with it.
                Err(error) if error.kind() == std::io::ErrorKind::CrossesDevices => {
                    copied_aside(&path, &aside)
                }
                Err(error) => Err(failed("moving", &path, error)),
            }
        }
        ByItsKind::Relinked(link, elsewhere) => relinked(&link, &elsewhere),
        #[expect(
            clippy::disallowed_methods,
            reason = "a claim of a path's mode is broken by flipping the others' execute bit, and \
                      put back afterwards: the breaker's change on the machine under test"
        )]
        ByItsKind::Flipped(path) => {
            let mode = std::fs::metadata(&path)
                .map_err(|error| failed("reading", &path, error))?
                .permissions()
                .mode()
                & 0o7777;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode ^ 0o001))
                .map_err(|error| failed("changing the mode of", &path, error))?;
            Ok(Undo::Chmod(path, mode))
        }
        ByItsKind::Reowned(path) => {
            let found =
                std::fs::metadata(&path).map_err(|error| failed("reading", &path, error))?;
            let (uid, gid) = (found.uid(), found.gid());
            let other = |id: u32| if id == NOBODY { 0 } else { NOBODY };
            std::os::unix::fs::chown(&path, Some(other(uid)), Some(other(gid)))
                .map_err(|error| failed("changing the owner of", &path, error))?;
            Ok(Undo::Chown(path, uid, gid))
        }
        ByItsKind::Unlisted(path) => {
            let value =
                atomos_syscall::fs::getxattr(&path, crate::answer::ACL).map_err(|error| {
                    failed("reading the access control list of", &path, error.into())
                })?;
            atomos_syscall::fs::removexattr(&path, crate::answer::ACL).map_err(|error| {
                failed(
                    "taking away the access control list of",
                    &path,
                    error.into(),
                )
            })?;
            Ok(Undo::Acl(path, value))
        }
        ByItsKind::Planted(root, name, content) => planted(&root, name, content),
        ByItsKind::Keymap => keymap_broken(Path::new(answer::CONSOLE_SETUP), KEYMAP_BROKEN),
        ByItsKind::Scripted { breaks, mends } => scripted(&breaks, mends),
        ByItsKind::Commanded { breaks, mends } => {
            match breaks.iter().try_for_each(|argv| commanded(argv)) {
                Ok(()) => Ok(Undo::Commands(mends)),
                // Mended all the same, as far as the breaker went.
                Err(why) => {
                    let mended = Undo::Commands(mends).apply(held::MACHINE).map_or_else(
                        |why| format!("and mending what it did: {why}"),
                        |()| "what it did is mended".to_owned(),
                    );
                    Err(format!("{why}; {mended}"))
                }
            }
        }
        ByItsKind::Wireguard(breaking) => crate::wireguard::broken(&breaking).map(Undo::Wireguard),
        ByItsKind::Set {
            root,
            name,
            value,
            held,
        } => set_otherwise(&root, &name, &value, held),
    }
}

/// Run `argv` -- a program and its arguments, no shell -- as root, as the
/// daemon is.
fn commanded(argv: &[String]) -> Result<(), String> {
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    match answer::output_within(&argv, PATIENCE.mending) {
        Ok(ran) if ran.worked => Ok(()),
        Ok(ran) => Err(format!("{} failed: {}", argv.join(" "), ran.said.trim())),
        Err(why) => Err(format!("{} could not be run: {why}", argv.join(" "))),
    }
}

/// The unit a breaker of the machine's sockets runs what it makes in:
/// outside the test's slice, which is no unit of the image's either.
const BROKEN_UNIT: &str = "atomos-broken-sockets";

/// A TCP listener at the wildcard on a port no network of the claim's
/// declares, served or not -- the first from 9 up, compared as TCP's, the
/// one protocol a listener of the claim's is --, the daemon's own `listen`
/// run as a service of the system's slice, which no rule counts as the
/// harness's: what `listeners-declared` refuses. Stopped to mend it.
fn undeclared_listener(networks: &[(String, NetworkRole, Vec<Port>)]) -> Result<ByItsKind, String> {
    let declared = crate::sockets::networks(networks);
    let number = (9..=u16::MAX)
        .find(|number| {
            !declared
                .served
                .values()
                .chain(declared.joined.values())
                .any(|ports| ports.contains(&Port::tcp(*number)))
        })
        .ok_or("every port is declared")?;
    let unit = format!("--unit={BROKEN_UNIT}");
    let listened = Port::tcp(number).written();
    Ok(ByItsKind::Commanded {
        breaks: vec![owned(&[
            "systemd-run",
            "--quiet",
            "--collect",
            &unit,
            "/usr/lib/atomos/atomos-testd",
            "listen",
            "0.0.0.0",
            &listened,
        ])],
        mends: vec![owned(&[
            "systemctl",
            "stop",
            &format!("{BROKEN_UNIT}.service"),
        ])],
    })
}

/// A socket the kernel holds for an interface and no process holds, made
/// in a control group that is gone: a VXLAN device brought up by a service
/// that then ended (`systemd-run --wait`), whose UDP socket the kernel
/// keeps -- what `sockets-attributed` names no owner of. The service is the
/// daemon's own `vxlan`, which asks the kernel over route netlink, so that
/// every image that carries the claim can be broken: an image need carry no
/// `ip`. Its port is the first from 4799 up at which no tunnel of the
/// claim's is, compared as UDP's, the protocol of the VXLAN's socket: a
/// tunnel's port would count the VXLAN's socket as that interface's, and
/// the claim would hold while broken. The device taken away by the
/// daemon's own `unlink` to mend it.
fn unowned_socket(tunnels: &[(String, Port)]) -> Result<ByItsKind, String> {
    let tunnels = crate::sockets::tunnels(tunnels);
    let port = (4799..=u16::MAX)
        .find(|number| !tunnels.contains_key(&Port::udp(*number)))
        .ok_or("every UDP port from 4799 up is a tunnel's")?;
    let unit = format!("--unit={BROKEN_UNIT}");
    let dstport = port.to_string();
    Ok(ByItsKind::Commanded {
        breaks: vec![owned(&[
            "systemd-run",
            "--quiet",
            "--collect",
            "--wait",
            &unit,
            "/usr/lib/atomos/atomos-testd",
            "vxlan",
            "atomos-broken",
            "4242",
            &dstport,
        ])],
        mends: vec![owned(&[
            "/usr/lib/atomos/atomos-testd",
            "unlink",
            "atomos-broken",
        ])],
    })
}

/// A command's words, owned.
fn owned(argv: &[&str]) -> Vec<String> {
    argv.iter().map(|word| (*word).to_owned()).collect()
}

/// The key of `q` on a US keyboard, and of `a` on a French one, made `@`:
/// no layout puts that there, and the keymap claim compares it.
const KEYMAP_BROKEN: &str = "printf 'keycode 16 = U+0040\\n' | loadkeys -q";

/// The console's keymap broken by `breaks`, and mended by loading back the
/// keymap the build compiled into `directory` as Unicode (`-u`), as it was
/// loaded at boot, onto a console `setupcon` had put in Unicode mode first.
/// `loadkeys` otherwise takes the mode from the console in front, which a
/// desktop's compositor holds with its keyboard off: read as Latin-1, a
/// layout's Unicode-only symbols -- the German one's `trademark` -- are
/// unknown, and nothing is loaded.
fn keymap_broken(directory: &Path, breaks: &str) -> Result<Undo, String> {
    let cache = answer::compiled_keymap(directory).ok_or_else(|| {
        format!(
            "{} holds no one keymap the build compiled to load back",
            directory.display()
        )
    })?;
    run(breaks)?;
    Ok(Undo::Run(loaded_back(&cache)))
}

/// The script that loads the keymap the build compiled to `cache` back.
fn loaded_back(cache: &Path) -> String {
    format!("loadkeys -q -u {}", quoted(cache))
}

/// A path as a shell takes it, whatever it holds.
fn quoted(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

/// The id nobody has.
const NOBODY: u32 = 65534;

/// `link` pointed at `elsewhere`, and how to point it back.
fn relinked(link: &Path, elsewhere: &Path) -> Result<Undo, String> {
    let target = std::fs::read_link(link)
        .map_err(|error| format!("reading the link {}: {}", link.display(), said(&error)))?;
    std::fs::remove_file(link)
        .and_then(|()| std::os::unix::fs::symlink(elsewhere, link))
        .map_err(|error| format!("pointing {} elsewhere: {}", link.display(), said(&error)))?;
    Ok(Undo::Relink {
        link: link.to_owned(),
        target,
    })
}

/// A file `name` with `content` put under `root`, and how to take it away.
fn planted(root: &Path, name: &str, content: &[u8]) -> Result<Undo, String> {
    let path = root.join(name);
    std::fs::write(&path, content)
        .map_err(|error| format!("writing {}: {}", path.display(), said(&error)))?;
    Ok(Undo::Remove(path))
}

/// Claims broken one at a time, as whoever runs the machine says on its line
/// (docs/boot/testd.md, "Asked on its line"), each with what mends it, until
/// it is told to.
pub(crate) struct OneByOne<'a> {
    declared: BTreeMap<String, Declared>,
    /// What mends each claim broken, and the refusal its break provokes
    /// with the serial its window opened after, where it declares one.
    mending: BTreeMap<String, (Undo, Option<(u64, Provoked)>)>,
    /// Whether this server's voter may be taken now.
    kept: Kept,
    /// The manager it asks.
    machine: systemd::Machine<'a>,
}

impl<'a> OneByOne<'a> {
    /// With the breakers file the build wrote, and the manager it asks,
    /// `machine`: a voter taken once its cluster's etcd says the others
    /// keep the quorum ([`crate::quorum::kept`]).
    pub(crate) fn new(breakers: &str, machine: systemd::Machine<'a>) -> Self {
        Self::keeping(breakers, machine, crate::quorum::kept)
    }

    /// [`OneByOne::new`], a voter taken once `kept` says so.
    fn keeping(breakers: &str, machine: systemd::Machine<'a>, kept: Kept) -> Self {
        Self {
            declared: declared(breakers),
            mending: BTreeMap::new(),
            kept,
            machine,
        }
    }

    /// Break the claim `id` of `claims`, as its module says or its kind is:
    /// why not, where it was not -- none of the machine's among them.
    pub(crate) fn broke(&mut self, claims: &[Claim], id: &str) -> Result<(), String> {
        let claim = atomos_test_world::claim::by_id(claims, id).ok_or("no such claim")?;
        if self.mending.contains_key(&claim.id) {
            return Err("it is broken already".to_owned());
        }
        let declared = self.declared.get(&claim.id);
        let window = match declared {
            Some(Declared::Refusing { provoked, .. }) => Some((
                crate::denials::highest_serial(self.machine.journal)
                    .map_err(|why| format!("the refusals before it could not be read: {why}"))?,
                provoked.clone(),
            )),
            _ => None,
        };
        let undo = match declared {
            Some(Declared::Unbreakable(why)) => return Err(why.clone()),
            Some(Declared::Module { module, voter }) => taken(*voter, self.kept)
                .and_then(|()| systemd::forget_starts(self.machine.forget))
                .and_then(|()| by_its_module(module, self.machine.units))
                .map_err(|why| format!("it could not be broken: {why}"))?,
            Some(Declared::Refusing { breaks, mends, .. }) => {
                systemd::forget_starts(self.machine.forget)
                    .and_then(|()| scripted(breaks, mends.clone()))
                    .map_err(|why| format!("it could not be broken: {why}"))?
            }
            None => {
                let planned = by_its_kind(&claim.check)?;
                systemd::forget_starts(self.machine.forget)
                    .and_then(|()| applied(planned))
                    .map_err(|why| format!("it could not be broken: {why}"))?
            }
        };
        self.mending.insert(claim.id.clone(), (undo, window));
        Ok(())
    }

    /// Mend the claim `id` broke: why not, where it was not broken. Mended
    /// even where systemd did not forget first, which is then said: a thing
    /// left broken would break what is asked after it.
    pub(crate) fn mended(&mut self, id: &str) -> Result<(), String> {
        let (undo, window) = self
            .mending
            .remove(id)
            .ok_or_else(|| "it is not broken".to_owned())?;
        // The refusal the break declares, wanted while it is broken -- before
        // the mend, which may provoke refusals of its own. Said as the
        // daemon's line says it, beginning with what it is
        // (`denials::Unexcused`), which the command line tells apart.
        let refused = window.map_or(Ok(()), |(after, provoked)| {
            crate::denials::excuse(self.machine.journal, after, &provoked).map_err(Unexcused::said)
        });
        mend(undo, self.machine)?;
        refused
    }
}

/// Break a claim as its module says, `module`: its scripts, or its units
/// held stopped by `units` and its scripts -- what mends it, or why not.
fn by_its_module(module: &Module, units: held::Units<'_>) -> Result<Undo, String> {
    match module {
        Module::Commands { breaks, mends } => scripted(breaks, mends.clone()),
        Module::WireguardPeer { device, key } => {
            crate::wireguard::peer_removed(device, key).map(Undo::Wireguard)
        }
        Module::Stopped {
            stopped,
            breaks,
            mends,
        } => stopped_and(stopped, (breaks.as_deref(), mends.clone()), units),
    }
}

/// How one claim came out of being broken.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Broken {
    /// It failed while broken, for this reason, and held again once mended:
    /// as it should.
    Failed(String),
    /// It held while broken: it proves nothing.
    Held(String),
    /// It did not hold again once mended, or could not be broken: the
    /// breaker is wrong.
    Unmended(String),
    /// No breaker, and why.
    None(String),
}

impl Broken {
    /// How it came out, as the breaking run's line says it.
    const fn came(&self) -> Came {
        match self {
            Self::Failed(_) => Came::Failed,
            Self::Held(_) => Came::Held,
            Self::Unmended(_) => Came::Unmended,
            Self::None(_) => Came::None,
        }
    }

    /// The record of how `claim` came out, `asked` as it was answered,
    /// breaking it having taken `took` milliseconds: written, its why is
    /// escaped as a field is, so that every line of it reaches the run (a
    /// command's why is a script and what it said, over many lines), on the
    /// one line of the claim.
    fn record(self, claim: &Claim, asked: Asked, took: u64) -> atomos_test_world::broken::Broken {
        let came = self.came();
        let (Self::Failed(why) | Self::Held(why) | Self::Unmended(why) | Self::None(why)) = self;
        atomos_test_world::broken::Broken {
            came,
            id: claim.id.clone(),
            origin: claim.origin.clone(),
            why,
            asked: asked.asked,
            mended: asked.mended,
            took: Some(took),
        }
    }

    /// The line the breaking run says of `claim`: its record ([`record`]),
    /// having taken `took` milliseconds, and after a tab `at=` and when, in
    /// milliseconds since the Unix epoch, so that the run's record of the
    /// claim says when its breaking was judged (roadmap M0.268).
    ///
    /// [`record`]: Self::record
    fn line(self, claim: &Claim, asked: Asked, (took, at): (u64, u64)) -> String {
        format!("{}\tat={at}", self.record(claim, asked, took).written())
    }
}

/// Break `claim`, ask it, mend it and ask it again -- each of the breaking
/// and the mending begun with the starts of every unit forgotten, as
/// `machine` asks systemd's manager to, the mending ended as what it started
/// finished starting ([`mend`]), and each time asked as `ask` asks:
/// on the machine, with the files its test places placed just before and
/// removed after each ask (roadmap M3.151), so that an ask that uses its
/// file up leaves the next its own -- and broken, where its breaking takes
/// this server's voter, only once `kept` says the other voters keep the
/// quorum without it, else said unmended with why: never passed.
fn broken(
    (claim, declared): (&Claim, Option<&Declared>),
    patience: Patience,
    (machine, kept): (systemd::Machine<'_>, Kept),
    ask: &dyn Fn(&Claim) -> Answer,
) -> (Broken, Asked) {
    let manager = machine.forget;
    let unasked = |came| (came, Asked::default());
    let window = match declared {
        Some(Declared::Refusing { provoked, .. }) => {
            match crate::denials::highest_serial(machine.journal) {
                Ok(after) => Some((after, provoked)),
                Err(why) => {
                    return unasked(Broken::Unmended(format!(
                        "the refusals before it could not be read: {why}"
                    )));
                }
            }
        }
        _ => None,
    };
    let undo = match declared {
        Some(Declared::Unbreakable(why)) => return unasked(Broken::None(why.clone())),
        Some(Declared::Module { module, voter }) => {
            match taken(*voter, kept)
                .and_then(|()| systemd::forget_starts(manager))
                .and_then(|()| by_its_module(module, machine.units))
            {
                Ok(undo) => undo,
                Err(why) => {
                    return unasked(Broken::Unmended(format!("it could not be broken: {why}")));
                }
            }
        }
        Some(Declared::Refusing { breaks, mends, .. }) => {
            match systemd::forget_starts(manager).and_then(|()| scripted(breaks, mends.clone())) {
                Ok(undo) => undo,
                Err(why) => {
                    return unasked(Broken::Unmended(format!("it could not be broken: {why}")));
                }
            }
        }
        // A kind that says how and a breaking that does not work is a
        // breaker that is wrong, as a module's script that fails is.
        None => {
            match by_its_kind(&claim.check)
                .map(|planned| systemd::forget_starts(manager).and_then(|()| applied(planned)))
            {
                Ok(Ok(undo)) => undo,
                Ok(Err(why)) => {
                    return unasked(Broken::Unmended(format!("it could not be broken: {why}")));
                }
                Err(why) => return unasked(Broken::None(why)),
            }
        }
    };
    let (while_broken, took) =
        asked_until((claim, ask), patience.breaking, |answer| !answer.holds());
    let mut asked = Asked {
        asked: while_broken
            .lines(Speaker::Machine, claim, (None, took, crate::answer::now()))
            .into_iter()
            .next(),
        mended: None,
    };
    let failed = why_failed(while_broken);
    // What the manager said of the units held stopped, read before the mend
    // starts them: what started one again, or asked to, where something did.
    let said = match (&failed, &undo) {
        (None, Undo::Release { held, .. }) => format!("; {}", held.said(machine.units)),
        _ => String::new(),
    };
    // The refusal the break declares, wanted while it is broken -- before
    // the mend, which may provoke refusals of its own: excused where it
    // came, the breaker wrong where it did not.
    let refused = window.map_or(Ok(()), |(after, provoked)| {
        crate::denials::excuse(machine.journal, after, provoked)
    });
    let mended = mend(undo, machine);
    let (again, took) = asked_until((claim, ask), patience.mending, Answer::holds);
    asked.mended = again
        .lines(Speaker::Machine, claim, (None, took, crate::answer::now()))
        .into_iter()
        .next();
    let came = match (failed, mended, again, refused) {
        // Not mended, or what the breaker did is unknown: no verdict on it.
        (_, Err(why), _, _) | (_, Ok(()), _, Err(Unexcused::Unread(why))) => Broken::Unmended(why),
        (_, Ok(()), Answer::Elsewhere(whose), _) => {
            Broken::Unmended(format!("it is asked elsewhere now: {whose}"))
        }
        (_, Ok(()), again, _) if !again.holds() => {
            Broken::Unmended(format!("it does not hold again: {}", again.detail()))
        }
        (None, Ok(()), _, _) => Broken::Held(format!("it held while it was broken{said}")),
        (Some(why), Ok(()), _, Ok(())) => Broken::Failed(why),
        (Some(_), Ok(()), _, Err(Unexcused::Never(why))) => Broken::Held(why),
    };
    (came, asked)
}

/// What a claim was answered as the breaking run asked it, each the
/// answer's line: while it was broken, and once it was mended -- none
/// where it was not asked, as a claim nothing broke.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Asked {
    asked: Option<String>,
    mended: Option<String>,
}

/// Mend what `undo` puts back, begun with systemd's count of every unit's
/// starts forgotten as `machine` asks, and done as what it started again
/// finished starting ([`systemd::finished_starting`]) -- the one place every
/// mend ends, so that no breaker after it meets a service still starting.
/// Mended even where systemd did not forget first, which makes the breaker
/// wrong all the same: a thing left broken would break the claims after it.
fn mend(undo: Undo, machine: systemd::Machine<'_>) -> Result<(), String> {
    let forgotten = systemd::forget_starts(machine.forget);
    undo.apply(machine.units)
        .and(forgotten)
        .and_then(|()| systemd::finished_starting(machine.startup))
}

/// Why `answer` says a claim failed: what it found instead, or whose
/// question it is -- none where it holds.
fn why_failed(answer: Answer) -> Option<String> {
    match answer {
        held if held.holds() => None,
        Answer::Elsewhere(whose) => Some(format!("asked elsewhere: {whose}")),
        failed => Some(failed.detail().to_owned()),
    }
}

/// Ask `claim` as `ask` asks until `enough` is true of the answer, or
/// `patience` is over: the last answer, and how long asking it took.
fn asked_until(
    (claim, ask): (&Claim, &dyn Fn(&Claim) -> Answer),
    patience: Duration,
    enough: impl Fn(&Answer) -> bool,
) -> (Answer, Duration) {
    let started = Instant::now();
    loop {
        let asking = Instant::now();
        let answer = ask(claim);
        let took = asking.elapsed();
        if enough(&answer) || started.elapsed() >= patience {
            return (answer, took);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the claim asked again half a second later: its answer is the machine's \
                      state as a probe reads it, and nothing says when that changes"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The breaking run over `claims`, each beside whether it held, by the
/// breakers `breakers` declares -- but the ones `unbroken` names, an id a
/// line, answered and not broken here: a line each, with what it was
/// answered and how long breaking, asking, mending and asking it again
/// took, and a summary, `manager` asking systemd's manager -- each
/// operator's test asked with the files it places placed just before each
/// ask and removed after it (roadmap M3.151). True when no claim held while
/// broken and every breaker mended what it broke.
pub(crate) fn run_over(
    claims: &[Claim],
    held: &[bool],
    (breakers, unbroken): (&str, &str),
    machine: systemd::Machine<'_>,
) -> bool {
    let declared = declared(breakers);
    // Answered, and not broken in this run, where it is told so: another
    // run shows they can fail.
    let unbroken: std::collections::BTreeSet<&str> = unbroken.lines().collect();
    let (mut failed, mut wrong, mut none) = (0usize, 0usize, 0usize);
    for (claim, _) in claims.iter().zip(held).filter(|(_, held)| **held) {
        let began = Instant::now();
        let (came, asked) = if unbroken.contains(claim.id.as_str()) {
            (
                Broken::None("answered, and not broken in this run: --unbroken".to_owned()),
                Asked::default(),
            )
        } else {
            broken(
                (claim, declared.get(&claim.id)),
                PATIENCE,
                (machine, crate::quorum::kept),
                &crate::fixtures::ask,
            )
        };
        let took = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
        match &came {
            Broken::Failed(_) => failed += 1,
            Broken::Held(_) | Broken::Unmended(_) => wrong += 1,
            Broken::None(_) => none += 1,
        }
        crate::said::line(&came.line(claim, asked, (took, crate::answer::now())));
    }
    crate::said::line(&format!(
        "TESTD broken summary {failed} failed as they should, {wrong} did not, {none} without a \
         breaker"
    ));
    crate::evidence::said("the breaking run");
    crate::sockets::said("the breaking run", claims);
    wrong == 0
}

#[cfg(test)]
mod tests;
