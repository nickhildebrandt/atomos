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
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_test_world::answer::{Judged, Takes, astray};
use atomos_test_world::refusal::Provoked;

use crate::answer::{self, Answer, Asking, Outcome};
use crate::claim::{Claim, unescape};
use crate::held::{self, Held, Stop, Stopped};
use crate::quorum::Kept;
use crate::refusals::{Mark, Unexcused};
use crate::systemd;
use crate::taken::{Hosted, timed};

mod copies;
mod ended;
mod network;
mod setting;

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

/// How the build says a claim is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Declared {
    /// As its module says, and the outcome the fault it plants makes of the
    /// claim (M3.226) -- the breaking taking this server's voter of its
    /// cluster, where `voter` (decision 0148, amended 2026-12-26), and so
    /// run only once the other voters keep the quorum without it.
    Module {
        module: Module,
        outcome: Outcome,
        voter: bool,
    },
    /// The module's scripts, the outcome the fault they plant makes of the
    /// claim (M3.226), and the refusal of `AppArmor`'s the break provokes:
    /// excused while it is broken, and wanted then (roadmap M4.97).
    Refusing {
        breaks: String,
        mends: String,
        outcome: Outcome,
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
    /// The preshared key of the peer of `key` of the `WireGuard` device
    /// `device` changed to one nobody holds, and put back as the kernel
    /// held it.
    WireguardPreshared { device: String, key: String },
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
/// `<id>\twireguard-preshared-changed\t<device>\t<key>`,
/// `<id>\tstopped\t<units>\t<breaks>\t<mends>` -- `stopped-alone` where
/// the units that require them are left running; the units a space apart,
/// at least one, a script empty where there is none -- each with the
/// outcome's word after it ([`Outcome::word`], M3.226), a line with any
/// other or none a line the build does not write, and `\tvoter` after that
/// where the breaking takes this server's voter, the one word the build
/// writes there, any other a line it does not write;
/// `<id>\trefusing\t<breaks>\t<mends>\t<outcome>\t<enforcer>\t<wall>\t<object>`;
/// or `<id>\tunbreakable\t<why>`, a line each.
fn declared(text: &str) -> BTreeMap<String, Declared> {
    text.split('\n')
        .filter_map(|line| {
            let fields: Vec<String> = line.split('\t').map(unescape).collect();
            match &fields[..] {
                [id, kind, why] if kind == "unbreakable" => {
                    Some((id.clone(), Declared::Unbreakable(why.clone())))
                }
                [id, kind, breaks, mends, outcome, enforcer, wall, object]
                    if kind == "refusing" =>
                {
                    Some((
                        id.clone(),
                        Declared::Refusing {
                            breaks: breaks.clone(),
                            mends: mends.clone(),
                            outcome: Outcome::read(outcome)?,
                            provoked: Provoked::of(enforcer, wall, object)?,
                        },
                    ))
                }
                [id, kind, fields @ ..] => {
                    let (module, outcome, takes) = if kind == "wireguard-peer-removed" {
                        let [device, key, outcome, takes @ ..] = fields else {
                            return None;
                        };
                        let module = Module::WireguardPeer {
                            device: device.clone(),
                            key: key.clone(),
                        };
                        (module, outcome, takes)
                    } else if kind == "wireguard-preshared-changed" {
                        let [device, key, outcome, takes @ ..] = fields else {
                            return None;
                        };
                        let module = Module::WireguardPreshared {
                            device: device.clone(),
                            key: key.clone(),
                        };
                        (module, outcome, takes)
                    } else if kind == "commands" {
                        let [breaks, mends, outcome, takes @ ..] = fields else {
                            return None;
                        };
                        let module = Module::Commands {
                            breaks: breaks.clone(),
                            mends: mends.clone(),
                        };
                        (module, outcome, takes)
                    } else {
                        let stop = stop_of(kind)?;
                        let [units, breaks, mends, outcome, takes @ ..] = fields else {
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
                        (module, outcome, takes)
                    };
                    let outcome = Outcome::read(outcome)?;
                    let voter = match takes {
                        [] => false,
                        [takes] if takes == Takes::Voter.word() => true,
                        _ => return None,
                    };
                    Some((
                        id.clone(),
                        Declared::Module {
                            module,
                            outcome,
                            voter,
                        },
                    ))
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
    /// A service's drop-in that ends each of its runs, taken away
    /// ([`ended::Ended::mend`]).
    Ended(ended::Ended),
    /// What a `WireGuard` device was taken, put back as the kernel held it.
    Wireguard(crate::wireguard::Taken),
    /// A mount given set-ID files and device nodes, given back its flags.
    Remount(crate::mount_table::Remounted),
}

impl Undo {
    /// Put it back, the units held stopped released by `units`.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's breaker: testd puts back the mode, owner or list it broke for a test"
    )]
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
            Self::Remount(remounted) => remounted.put_back(),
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
            Self::Ended(ended) => ended.mend(units),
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
    run_argv(&["sh", "-c", script])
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
    /// The mount the place is on given set-ID files and device nodes again
    /// ([`crate::mount_table::unconfined`]).
    Unconfined(PathBuf),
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
    /// The kernel settings a name matches under a root -- `/proc/sys` --,
    /// held to a value -- or, not `held`, to another -- the last of them
    /// given another value, or that one, and the value it held given back.
    Set {
        root: PathBuf,
        name: String,
        value: String,
        held: bool,
    },
    /// What the machine holds changed by commands, and changed back by
    /// others, each a program and its arguments: the kinds of the machine's
    /// sockets.
    Commanded {
        breaks: Vec<Vec<String>>,
        mends: Vec<Vec<String>>,
    },
    /// A `WireGuard` device's port moved, its key or a peer taken away
    /// ([`crate::wireguard::broken`]).
    Wireguard { kind: String, fields: Vec<String> },
    /// Each run of the service ended a moment after it starts, by a copy
    /// of the test image's drop-in ([`ended::ENDED_AFTER`]), and the
    /// service started again over it: its `Restart=` starts it again each
    /// time, and its manager counts each start.
    Ended(String),
}

/// How `kind` breaks a claim with `fields`, and the outcome that fault makes
/// of it -- the table of
/// [the specification](../../../../docs/boot/testd.md#how-each-claim-is-broken)
/// -- or why it says nothing. What changes a file, a link, a record or a
/// setting the claim reads makes another answer; what drops a question on
/// its way, no answer; what refuses it with a reset, a refusal; what lets in
/// or answers what is to be turned away, another answer.
fn by_its_kind(kind: &str, fields: &[&str]) -> Result<(ByItsKind, Outcome), String> {
    let fault = match (kind, fields) {
        // Not built yet, and holding all the same: as the claim inside it.
        ("unbuilt", [_, inner, rest @ ..]) => return by_its_kind(inner, rest),
        // A probe refused on purpose, or a claim asked once its unit's start
        // is over: as the claim inside it.
        (crate::refusals::PROVOKING, [_, _, _, inner, rest @ ..])
        | (atomos_test_world::patience::ONCE_STARTED, [_, _, inner, rest @ ..]) => {
            return by_its_kind(inner, rest);
        }
        ("file-equals" | "file-contains", [path, _]) => {
            ByItsKind::Replaced(PathBuf::from(path), BROKEN)
        }
        // A copied tree (roadmap M3.227) as well: moved aside, since a tree
        // may hold more than its source and every entry of it is the
        // source's to say.
        ("path-is", [path, _]) | ("tree-matches-source", [path, _, _]) => {
            ByItsKind::MovedAside(PathBuf::from(path))
        }
        ("symlink-ends-with", [path, _]) => {
            ByItsKind::Relinked(PathBuf::from(path), PathBuf::from("/atomos-broken"))
        }
        ("file-mode", [path, _]) => ByItsKind::Flipped(PathBuf::from(path)),
        (crate::mount_table::HELD, _) => {
            ByItsKind::Unconfined(PathBuf::from(crate::mount_table::HOMES))
        }
        (crate::mount_table::RAISED, [place]) => ByItsKind::Unconfined(PathBuf::from(place)),
        ("file-matches-source" | "mode-from-source", [path, _]) => copies::by_kind(kind, path),
        ("file-owner" | "file-group", [path, _]) => ByItsKind::Reowned(PathBuf::from(path)),
        ("file-acl", [path, _]) => ByItsKind::Unlisted(PathBuf::from(path)),
        ("no-private-keys", [root, ..]) => ByItsKind::Planted(
            PathBuf::from(root),
            "atomos-broken.key",
            b"-----BEGIN PRIVATE KEY-----\nbroken by a test\n-----END PRIVATE KEY-----\n",
        ),
        ("no-log-files", [root, ..]) => {
            ByItsKind::Planted(PathBuf::from(root), "atomos-broken.log", BROKEN)
        }
        ("timezone", [zone]) => {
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
        ("keymap", [_]) => ByItsKind::Keymap,
        (kind @ ("kernel-setting" | "kernel-setting-not"), [name, value]) => ByItsKind::Set {
            root: PathBuf::from(atomos_testd::setting::ROOT),
            name: (*name).to_owned(),
            value: (*value).to_owned(),
            held: kind == "kernel-setting",
        },
        // What the start wrote, as recorded when the daemon started,
        // given a path no model declares.
        (crate::written::KIND, _) => ByItsKind::Replaced(
            PathBuf::from(crate::written::RECORD),
            b"/etc/atomos-broken\n",
        ),
        ("listeners-declared", _) => undeclared_listener(fields)?,
        ("unit-steady", [unit]) => ByItsKind::Ended((*unit).to_owned()),
        ("sockets-attributed", _) => unowned_socket(fields)?,
        (kind @ ("wireguard-listens" | "wireguard-keyed" | "wireguard-peer"), _) => {
            ByItsKind::Wireguard {
                kind: kind.to_owned(),
                fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            }
        }
        ("machine-id-kept", []) => ByItsKind::Replaced(
            PathBuf::from("/etc/machine-id"),
            b"0123456789abcdef0123456789abcdef\n",
        ),
        // The kinds the prober asks: what their fault makes of them is
        // the network's to say.
        (
            kind @ ("port-open" | "port-closed" | "routes" | "forwards-port" | "no-route"
            | "echoed" | "not-echoed" | "http" | "http-node" | "tls" | "tls-audited"
            | "clocked" | "leased" | "exposed" | "exposed-not" | "encrypted"
            | "answers-not-for" | "latency"),
            _,
        ) => return network::by_kind(kind, fields),
        // An echo, broken as a port is, by the prober's word for it (Q-255):
        // dropped on its way in where it is answered, and let in ahead of
        // atomos's rules, for the kernel to answer, where it is not.
        (kind @ ("echo-answered" | "echo-unanswered"), [network]) => {
            let open = if kind == "echo-answered" {
                "port-open"
            } else {
                "port-closed"
            };
            return network::by_kind(open, &[network, "icmp", network]);
        }
        (kind, _) => {
            return Err(format!(
                "no breaker for a {kind} claim: its module says how to break it, or why it \
                 cannot"
            ));
        }
    };
    Ok((fault, Outcome::Otherwise))
}

/// Break a claim as its kind says to, and how to put it back: a unit's
/// drop-in laid and the unit asked of its manager as `units` says.
fn applied(planned: ByItsKind, units: held::Units<'_>) -> Result<Undo, String> {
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
        ByItsKind::Unconfined(place) => crate::mount_table::unconfined(&place).map(Undo::Remount),
        ByItsKind::Flipped(path) => {
            let mode = std::fs::metadata(&path)
                .map_err(|error| failed("reading", &path, error))?
                .permissions()
                .mode()
                & 0o7777;
            #[expect(
                clippy::disallowed_methods,
                reason = "a test's breaker: testd flips a claimed mode, a test asking it to"
            )]
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode ^ 0o001))
                .map_err(|error| failed("changing the mode of", &path, error))?;
            Ok(Undo::Chmod(path, mode))
        }
        ByItsKind::Reowned(path) => {
            let found =
                std::fs::metadata(&path).map_err(|error| failed("reading", &path, error))?;
            let (uid, gid) = (found.uid(), found.gid());
            let other = |id: u32| if id == NOBODY { 0 } else { NOBODY };
            #[expect(
                clippy::disallowed_methods,
                reason = "a test's breaker: testd gives a claimed path another owner, a test \
                          asking it to"
            )]
            std::os::unix::fs::chown(&path, Some(other(uid)), Some(other(gid)))
                .map_err(|error| failed("changing the owner of", &path, error))?;
            Ok(Undo::Chown(path, uid, gid))
        }
        ByItsKind::Unlisted(path) => {
            let value =
                atomos_syscall::fs::getxattr(&path, crate::answer::ACL).map_err(|error| {
                    failed("reading the access control list of", &path, error.into())
                })?;
            #[expect(
                clippy::disallowed_methods,
                reason = "a test's breaker: testd takes a claimed list away, a test asking it to"
            )]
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
        ByItsKind::Set {
            root,
            name,
            value,
            held,
        } => setting::set_otherwise(&root, &name, &value, held),
        ByItsKind::Commanded { breaks, mends } => {
            match breaks.iter().try_for_each(|argv| commanded(argv)) {
                Ok(()) => Ok(Undo::Commands(mends)),
                // Mended all the same, as far as the breaker went.
                Err(why) => {
                    let mended = Undo::Commands(mends).apply(units).map_or_else(
                        |why| format!("and mending what it did: {why}"),
                        |()| "what it did is mended".to_owned(),
                    );
                    Err(format!("{why}; {mended}"))
                }
            }
        }
        ByItsKind::Wireguard { kind, fields } => {
            let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
            crate::wireguard::broken(&kind, &fields)
                .unwrap_or_else(|| Err(format!("no breaker for a {kind} claim")))
                .map(Undo::Wireguard)
        }
        ByItsKind::Ended(unit) => ended::ended(unit, units, ended::ENDED_AFTER).map(Undo::Ended),
    }
}

/// `systemctl` at `systemctl` run with `arguments`, as root, as the daemon
/// is: why not, where it failed.
fn managed(systemctl: &str, arguments: &[&str]) -> Result<(), String> {
    let argv: Vec<String> = std::iter::once(systemctl)
        .chain(arguments.iter().copied())
        .map(str::to_owned)
        .collect();
    commanded(&argv)
}

/// Run `argv` -- a program and its arguments, no shell -- as root, as the
/// daemon is.
fn commanded(argv: &[String]) -> Result<(), String> {
    run_argv(&argv.iter().map(String::as_str).collect::<Vec<_>>())
}

/// [`commanded`], its failure said as a claim's is (roadmap M0.649).
fn run_argv(argv: &[&str]) -> Result<(), String> {
    let said = match answer::output_within(argv, PATIENCE.mending) {
        Ok(ran) if ran.worked => return Ok(()),
        Ok(ran) => answer::ended("failed", &ran.said),
        Err(why) => format!("could not be run: {why}"),
    };
    Err(answer::with_command(&said, argv))
}

/// The unit a breaker of the machine's sockets runs what it makes in:
/// outside the test's slice, which is no unit of the image's either.
const BROKEN_UNIT: &str = "atomos-broken-sockets";

/// A TCP listener at the wildcard on a port no network of the claim's
/// declares, served or not -- the first from 9 up --, the daemon's own
/// `listen` run as a service of the system's slice, which no rule counts as
/// the harness's: what `listeners-declared` refuses. Stopped to mend it.
fn undeclared_listener(fields: &[&str]) -> Result<ByItsKind, String> {
    let declared = crate::sockets::networks(fields)?;
    let port = (9..=u16::MAX)
        .find(|port| {
            !declared
                .served
                .values()
                .chain(declared.joined.values())
                .any(|ports| ports.contains(port))
        })
        .ok_or("every port is declared")?;
    let unit = format!("--unit={BROKEN_UNIT}");
    let listened = format!("tcp/{port}");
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
/// `ip`. Its port is the first from 4799 up that no tunnel of the claim's
/// is at: a tunnel's port would count the VXLAN's socket as that
/// interface's, and the claim would hold while broken. The device taken
/// away by the daemon's own `unlink` to mend it.
fn unowned_socket(fields: &[&str]) -> Result<ByItsKind, String> {
    let tunnels = crate::sockets::tunnels(fields)?;
    let port = (4799..=u16::MAX)
        .find(|port| !tunnels.contains_key(port))
        .ok_or("every port from 4799 up is a tunnel's")?;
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
    /// with the mark its window opened at -- the kernel's next serial and
    /// the journal's monotonic time --, where it declares one.
    mending: BTreeMap<String, (Undo, Option<(Mark, Provoked)>)>,
    /// Each claim broken by its kind's first fault whose other one
    /// ([`network::another`]) is the next to plant.
    another: std::collections::BTreeSet<String>,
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
            another: std::collections::BTreeSet::new(),
            kept,
            machine,
        }
    }

    /// Whether the claim `id`, just broken, has another fault, which the
    /// next [`OneByOne::broke`] of it plants.
    pub(crate) fn another(&self, id: &str) -> bool {
        self.another.contains(id)
    }

    /// How `claim` is broken by its kind: by the first of its faults, and
    /// after that by the other, where it has one.
    fn by_kind(&self, claim: &Claim) -> Result<(ByItsKind, Outcome), String> {
        let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
        match network::another(&claim.kind, &fields) {
            Some(another) if self.another(&claim.id) => another,
            _ => by_its_kind(&claim.kind, &fields),
        }
    }

    /// `claim` broken by its kind: its other fault the next to plant where
    /// this was the first, and the first again where it was the other.
    fn planted_by_kind(&mut self, claim: &Claim) {
        let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
        if !self.another.remove(&claim.id) && network::another(&claim.kind, &fields).is_some() {
            self.another.insert(claim.id.clone());
        }
    }

    /// Break the claim `id` of `claims`, as its module says or its kind is:
    /// the outcome the fault it planted makes of the claim, which whoever
    /// asks it holds its answer to (M3.226) -- or why not, where it was
    /// not, none of the machine's among them.
    pub(crate) fn broke(&mut self, claims: &[Claim], id: &str) -> Result<Outcome, String> {
        let claim = crate::claim::by_id(claims, id).ok_or("no such claim")?;
        if self.mending.contains_key(&claim.id) {
            return Err("it is broken already".to_owned());
        }
        let declared = self.declared.get(&claim.id);
        let window = match declared {
            Some(Declared::Refusing { provoked, .. }) => Some((
                crate::refusals::mark(self.machine.journal)
                    .map_err(|why| format!("the refusals before it could not be read: {why}"))?,
                provoked.clone(),
            )),
            _ => None,
        };
        let (undo, outcome) = match declared {
            Some(Declared::Unbreakable(why)) => return Err(why.clone()),
            Some(Declared::Module {
                module,
                outcome,
                voter,
            }) => (
                taken(*voter, self.kept)
                    .and_then(|()| systemd::forget(self.machine))
                    .and_then(|()| by_its_module(module, self.machine.units))
                    .map_err(|why| format!("it could not be broken: {why}"))?,
                *outcome,
            ),
            Some(Declared::Refusing {
                breaks,
                mends,
                outcome,
                ..
            }) => (
                systemd::forget(self.machine)
                    .and_then(|()| scripted(breaks, mends.clone()))
                    .map_err(|why| format!("it could not be broken: {why}"))?,
                *outcome,
            ),
            None => {
                let (planned, outcome) = self.by_kind(claim)?;
                let undo = systemd::forget(self.machine)
                    .and_then(|()| applied(planned, self.machine.units))
                    .map_err(|why| format!("it could not be broken: {why}"))?;
                self.planted_by_kind(claim);
                (undo, outcome)
            }
        };
        self.mending.insert(claim.id.clone(), (undo, window));
        Ok(outcome)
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
        // (`refusals::Unexcused`), which the command line tells apart.
        let refused = window.map_or(Ok(()), |(after, provoked)| {
            crate::refusals::excuse(self.machine.journal, after, &provoked)
                .map(drop)
                .map_err(Unexcused::said)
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
        Module::WireguardPreshared { device, key } => {
            crate::wireguard::preshared_changed(device, key).map(Undo::Wireguard)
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
    /// It failed while broken as the fault it planted makes it fail, for
    /// this reason, and held again once mended: as it should.
    Failed(String),
    /// It held while broken: it proves nothing.
    Held(String),
    /// It failed while broken, but not as the fault it planted makes it
    /// fail -- what was seen and why: it shows nothing of its breaker, and
    /// the claim stays unproven (M3.226).
    Unproven(String),
    /// It did not hold again once mended, or could not be broken: the
    /// breaker is wrong.
    Unmended(String),
    /// No breaker, and why.
    None(String),
}

impl Broken {
    fn word(&self) -> &'static str {
        match self {
            Self::Failed(_) => "failed",
            Self::Held(_) => "held",
            Self::Unproven(_) => "unproven",
            Self::Unmended(_) => "unmended",
            Self::None(_) => "none",
        }
    }

    /// The line the breaking run says of `claim` -- its id and its origin
    /// -- as it came out, having taken `took` milliseconds, `at`, in
    /// milliseconds since the Unix epoch: `TESTD broken <word> <id>
    /// [<origin>]`, after a tab why -- empty where there is nothing to say,
    /// escaped as a field is, so that every line of it reaches the run (a
    /// command's why is a script and what it said, over many lines), on the
    /// one line of the claim -- after another `took=` and how long
    /// breaking, asking, mending and asking again took, and after a third
    /// `at=` and when, so that the run's record of the claim says when its
    /// breaking was judged (roadmap M0.268). Held, unproven or unmended,
    /// what the machine's host took meanwhile, `hosted`, stands first in its
    /// why and after `took=`, as a failed answer says it (roadmap M0.649).
    fn line(&self, claim: &Claim, (took, at): (u128, u64), hosted: &Hosted) -> String {
        let (why, taken) = match self {
            Self::Held(why) | Self::Unproven(why) | Self::Unmended(why) => {
                (hosted.before(why), hosted.taken())
            }
            Self::Failed(why) | Self::None(why) => (why.clone(), None),
        };
        let taken = taken.map_or_else(String::new, |taken| format!("\t{}", taken.written()));
        format!(
            "TESTD broken {} {} [{}]\t{}\ttook={took}{taken}\tat={at}",
            self.word(),
            claim.id,
            claim.origin,
            atomos_test_world::escape(&why)
        )
    }
}

/// How a claim is asked: within an asking, which answers a claim that runs
/// a unit from the one run it made (`Asking`).
type Ask<'a> = dyn Fn(&Claim, &Asking) -> Answer + 'a;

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
    ask: &Ask<'_>,
) -> Broken {
    let window = match declared {
        Some(Declared::Refusing { provoked, .. }) => match crate::refusals::mark(machine.journal) {
            Ok(after) => Some((after, provoked)),
            Err(why) => {
                return Broken::Unmended(format!(
                    "the refusals before it could not be read: {why}"
                ));
            }
        },
        _ => None,
    };
    // The kernel's clock as it breaks: a window opens here where the break
    // holds a unit broken under its drop-in ([`crate::windows`]).
    let from = crate::windows::now();
    let (undo, planted) = match declared {
        Some(Declared::Unbreakable(why)) => return Broken::None(why.clone()),
        Some(Declared::Module {
            module,
            outcome,
            voter,
        }) => {
            match taken(*voter, kept)
                .and_then(|()| systemd::forget(machine))
                .and_then(|()| by_its_module(module, machine.units))
            {
                Ok(undo) => (undo, *outcome),
                Err(why) => return Broken::Unmended(format!("it could not be broken: {why}")),
            }
        }
        Some(Declared::Refusing {
            breaks,
            mends,
            outcome,
            ..
        }) => match systemd::forget(machine).and_then(|()| scripted(breaks, mends.clone())) {
            Ok(undo) => (undo, *outcome),
            Err(why) => return Broken::Unmended(format!("it could not be broken: {why}")),
        },
        // A kind that says how and a breaking that does not work is a
        // breaker that is wrong, as a module's script that fails is.
        None => {
            let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
            match by_its_kind(&claim.kind, &fields).map(|(planned, outcome)| {
                systemd::forget(machine)
                    .and_then(|()| applied(planned, machine.units))
                    .map(|undo| (undo, outcome))
            }) {
                Ok(Ok(planned)) => planned,
                Ok(Err(why)) => {
                    return Broken::Unmended(format!("it could not be broken: {why}"));
                }
                Err(why) => return Broken::None(why),
            }
        }
    };
    // The units it holds broken, read as they stand broken.
    let holding = crate::windows::holding(machine.windows);
    // A claim about what is not built is asked as the claim inside it,
    // whose answer says how it failed.
    let asked = inside(claim);
    // Asked until it fails as its fault makes it fail, within the
    // patience: a failure of another kind before -- the first question
    // asked while a service the breaker started again was still starting
    // -- is no answer to the fault yet.
    let while_broken = asked_until((&asked, ask), patience.breaking, |answer| {
        answer.outcome() == Some(planted)
    });
    // What the manager said of the units held stopped, read before the mend
    // starts them: what started one again, or asked to, where something did.
    let said = match (while_broken.holds(), &undo) {
        (true, Undo::Release { held, .. }) => format!("; {}", held.said(machine.units)),
        _ => String::new(),
    };
    // The refusal the break declares, wanted while it is broken -- before
    // the mend, which may provoke refusals of its own: excused where it
    // came, the breaker wrong where it did not.
    let refused = window.map_or(Ok(()), |(after, provoked)| {
        crate::refusals::excuse(machine.journal, after, provoked).map(drop)
    });
    let mended = mend(undo, machine);
    if let Some(holding) = holding {
        crate::windows::closed(&claim.id, from, holding);
    }
    let again = asked_until((&asked, ask), patience.mending, Answer::holds);
    match (mended, again, refused) {
        // Not mended, or what the breaker did is unknown: no verdict on it.
        (Err(why), _, _) | (Ok(()), _, Err(Unexcused::Unread(why))) => Broken::Unmended(why),
        (Ok(()), Answer::Elsewhere(whose), _) => {
            Broken::Unmended(format!("it is asked elsewhere now: {whose}"))
        }
        (Ok(()), again, _) if !again.holds() => {
            Broken::Unmended(format!("it does not hold again: {}", again.detail()))
        }
        // Failed, and the refusal its break declares never came: the
        // breaker is wrong, however it failed.
        (Ok(()), _, Err(Unexcused::Never(why))) if !while_broken.holds() => Broken::Held(why),
        (Ok(()), _, _) => judged(planted, &while_broken, &said),
    }
}

/// The claim `claim` is asked as: the claim inside one about what is not
/// built, which holds where it does -- and the claim itself otherwise.
fn inside(claim: &Claim) -> Claim {
    crate::answer::unbuilt_inside(claim).map_or_else(|| claim.clone(), |(_, inside)| inside)
}

/// What a claim's last answer while it was broken, `answer`, shows of a
/// breaker whose fault makes `planted` of it (M3.226): failed as the
/// fault makes it fail, as it should; held, which proves nothing -- with
/// what the manager `said` of the units held stopped; failed otherwise,
/// asked elsewhere, or not answered as asked -- not asked, or about what is
/// not built -- which shows nothing of the breaker: unproven, with what was
/// seen.
fn judged(planted: Outcome, answer: &Answer, said: &str) -> Broken {
    if let Answer::Elsewhere(whose) = answer {
        return Broken::Unproven(format!(
            "it was asked elsewhere while it was broken: {whose}"
        ));
    }
    if !answer.holds() && answer.outcome().is_none() {
        return Broken::Unproven(format!(
            "it was not answered as asked while it was broken: {}",
            answer.detail()
        ));
    }
    match Judged::of(planted, answer.outcome()) {
        Judged::Shown => Broken::Failed(answer.detail().to_owned()),
        Judged::Held => Broken::Held(format!("it held while it was broken{said}")),
        Judged::Astray(seen) => Broken::Unproven(astray(planted, seen, answer.detail())),
    }
}

/// Mend what `undo` puts back, begun with systemd's count of every unit's
/// starts forgotten as `machine` asks, and done as what it started again
/// finished starting ([`systemd::finished_starting`]) -- the one place every
/// mend ends, so that no breaker after it meets a service still starting.
/// Mended even where systemd did not forget first, which makes the breaker
/// wrong all the same: a thing left broken would break the claims after it.
fn mend(undo: Undo, machine: systemd::Machine<'_>) -> Result<(), String> {
    let forgotten = systemd::forget(machine);
    undo.apply(machine.units)
        .and(forgotten)
        .and_then(|()| systemd::finished_starting(machine.startup))
}

/// Ask `claim` as `ask` asks, in one asking, until `enough` is true of the
/// answer, or `patience` is over: the last answer.
fn asked_until(
    (claim, ask): (&Claim, &Ask<'_>),
    patience: Duration,
    enough: impl Fn(&Answer) -> bool,
) -> Answer {
    let started = Instant::now();
    // One asking: a claim that runs a unit is answered by its one run until
    // the wait ends (roadmap M19.47), never started again at each look.
    let asking = Asking::default();
    loop {
        let answer = ask(claim, &asking);
        if enough(&answer) || started.elapsed() >= patience {
            return answer;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the claim asked again half a second later: its answer is the machine's \
                      state as a probe reads it, and nothing says when that changes"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Whether the refusals' claim reads the journal before `claim` is broken:
/// before an attack's breaking, which may push the journal's oldest entries
/// out -- a flood of lines, a pool filled, a journal rotated -- before the
/// refusals' claim is asked again: what journald then deletes had been
/// read and is judged with the rest (`refusals::Kept`; open-reds
/// bc1cd99fdb, where records 58 to 450 were in no entry once
/// `exhaustion:log_flood` and `exhaustion:disk_fill` were broken). A record
/// never read still fails it.
fn read_first(claim: &Claim) -> bool {
    claim.attack()
}

/// The breaking run over `claims`, each beside whether it held, by the
/// breakers `breakers` declares: a line each into `transcript`, with how
/// long breaking, asking, mending and asking it again took, and a summary,
/// `manager`
/// asking systemd's manager -- each
/// operator's test asked with the files it places placed just before each
/// ask and removed after it (roadmap M3.151). True when no claim held while
/// broken and every breaker mended what it broke.
pub(crate) fn run_over(
    claims: &[Claim],
    held: &[bool],
    breakers: &str,
    machine: systemd::Machine<'_>,
    transcript: &crate::transcript::Transcript,
) -> bool {
    let declared = declared(breakers);
    let (mut failed, mut wrong, mut none) = (0usize, 0usize, 0usize);
    for (claim, _) in claims.iter().zip(held).filter(|(_, held)| **held) {
        if read_first(claim) {
            // Read and kept, so that what the attack pushes out of the
            // journal had been judged; the answer is the claim's own, asked
            // later, and none of this one's: nothing is excused here.
            let _ = crate::refusals::about(&[], None);
        }
        let before = crate::refusals::excused();
        let (came, timed) = timed(|| {
            broken(
                (claim, declared.get(&claim.id)),
                PATIENCE,
                (machine, crate::quorum::kept),
                &|claim: &Claim, asking: &Asking| {
                    let answer = crate::fixtures::asked(claim, asking);
                    for line in asking.told() {
                        transcript.say(&line);
                    }
                    answer
                },
            )
        });
        match &came {
            Broken::Failed(_) => failed += 1,
            Broken::Held(_) | Broken::Unproven(_) | Broken::Unmended(_) => wrong += 1,
            Broken::None(_) => none += 1,
        }
        // The kernel's records of the refusal its breaker declares, which
        // the break excused while it was broken: said, so that the serial
        // line's judge passes over exactly these records and no other.
        if let Some(Declared::Refusing { provoked, .. }) = declared.get(&claim.id) {
            let excused: Vec<_> = crate::refusals::excused()
                .difference(&before)
                .cloned()
                .collect();
            if let Some(line) = crate::refusals::excused_line(&claim.id, provoked, &excused) {
                transcript.say(&line);
            }
        }
        let (took, at) = (timed.took.as_millis(), crate::answer::now());
        transcript.say(&came.line(claim, (took, at), &timed.hosted));
    }
    transcript.say(&format!(
        "TESTD broken summary {failed} failed as they should, {wrong} did not, {none} without a \
         breaker"
    ));
    crate::evidence::said("the breaking run", &|line: &str| transcript.say(line));
    crate::sockets::said("the breaking run", claims);
    wrong == 0
}

#[cfg(test)]
mod tests;
