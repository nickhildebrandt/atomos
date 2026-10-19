// SPDX-License-Identifier: Apache-2.0

//! Every claim shown able to fail (Q-230,
//! [breakers](../../../docs/planning/breakers.md)): once each claim is
//! answered, a test image booted with `atomos.break` breaks each that held,
//! asks it again -- it must fail -- mends it, and asks a third time -- it must
//! hold again. A claim that holds whatever the machine does proves nothing.
//!
//! How each is broken is the build's to say where only the module that made
//! the claim knows -- a script that breaks it and one that mends it, or why
//! there is none -- in the breakers file the build writes beside the claims;
//! and the daemon's own where the claim's kind says: a file's content, mode or
//! owner, a link, a path, a key or a log file where none may be. What it
//! changes it puts back as it was.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::answer::{self, Answer};
use crate::claim::{Claim, unescape};

/// Where the build puts how each claim is broken, where its kind does not say.
pub(crate) const BREAKERS: &str = "/usr/lib/atomos/breakers";

/// What on the kernel's command line asks for the breaking run.
const ASKED: &str = "atomos.break";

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
        .is_ok_and(|line| line.split_whitespace().any(|word| word == ASKED))
}

/// How the build says a claim is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Declared {
    /// A script that breaks it, and one that mends it.
    Commands { breaks: String, mends: String },
    /// None, and why.
    Unbreakable(String),
}

/// The breakers file, by claim: `<id>\tcommands\t<breaks>\t<mends>` or
/// `<id>\tunbreakable\t<why>`, a line each.
fn declared(text: &str) -> BTreeMap<String, Declared> {
    text.split('\n')
        .filter_map(|line| {
            let fields: Vec<String> = line.split('\t').map(unescape).collect();
            match &fields[..] {
                [id, kind, breaks, mends] if kind == "commands" => Some((
                    id.clone(),
                    Declared::Commands {
                        breaks: breaks.clone(),
                        mends: mends.clone(),
                    },
                )),
                [id, kind, why] if kind == "unbreakable" => {
                    Some((id.clone(), Declared::Unbreakable(why.clone())))
                }
                _ => None,
            }
        })
        .collect()
}

/// What putting a broken thing back takes.
#[derive(Debug)]
enum Undo {
    /// The file's content as it was.
    Write(PathBuf, Vec<u8>),
    /// A path moved aside, moved back.
    Rename { aside: PathBuf, back: PathBuf },
    /// A link pointed elsewhere, pointed where it did.
    Relink { link: PathBuf, target: PathBuf },
    /// A mode, as it was.
    Chmod(PathBuf, u32),
    /// An owner and a group, as they were.
    Chown(PathBuf, u32, u32),
    /// A file put where none may be, taken away.
    Remove(PathBuf),
    /// A script that mends it.
    Run(String),
}

impl Undo {
    fn apply(self) -> Result<(), String> {
        match self {
            Self::Write(path, content) => std::fs::write(&path, content)
                .map_err(|error| format!("{} could not be written back: {error}", path.display())),
            Self::Rename { aside, back } => std::fs::rename(&aside, &back)
                .map_err(|error| format!("{} could not be moved back: {error}", back.display())),
            Self::Relink { link, target } => std::fs::remove_file(&link)
                .and_then(|()| std::os::unix::fs::symlink(&target, &link))
                .map_err(|error| format!("{} could not be linked back: {error}", link.display())),
            Self::Chmod(path, mode) => {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).map_err(
                    |error| format!("{}'s mode could not be put back: {error}", path.display()),
                )
            }
            Self::Chown(path, uid, gid) => std::os::unix::fs::chown(&path, Some(uid), Some(gid))
                .map_err(|error| {
                    format!("{}'s owner could not be put back: {error}", path.display())
                }),
            Self::Remove(path) => std::fs::remove_file(&path)
                .map_err(|error| format!("{} could not be taken away: {error}", path.display())),
            Self::Run(script) => run(&script),
        }
    }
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

/// Break `claim` as its kind says, and how to put it back -- or why its kind
/// says nothing.
fn of_its_kind(claim: &Claim) -> Result<Undo, String> {
    let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
    let failed = |what: &str, path: &str, error: std::io::Error| format!("{what} {path}: {error}");
    match (claim.kind.as_str(), &fields[..]) {
        ("file-equals" | "file-contains", [path, ..]) => {
            let was = std::fs::read(path).map_err(|error| failed("reading", path, error))?;
            std::fs::write(path, BROKEN).map_err(|error| failed("writing", path, error))?;
            Ok(Undo::Write(PathBuf::from(path), was))
        }
        ("path-is", [path, _]) => {
            let aside = PathBuf::from(format!("{path}.atomos-broken"));
            std::fs::rename(path, &aside).map_err(|error| failed("moving", path, error))?;
            Ok(Undo::Rename {
                aside,
                back: PathBuf::from(path),
            })
        }
        ("symlink-ends-with", [path, _]) => relinked(Path::new(path), Path::new("/atomos-broken")),
        ("file-mode", [path, _]) => {
            let mode = std::fs::metadata(path)
                .map_err(|error| failed("reading", path, error))?
                .permissions()
                .mode()
                & 0o7777;
            // Others' execute, flipped: a mode no claim asks for and nobody
            // is harmed by for a moment.
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode ^ 0o001))
                .map_err(|error| failed("changing the mode of", path, error))?;
            Ok(Undo::Chmod(PathBuf::from(path), mode))
        }
        ("file-owner" | "file-group", [path, _]) => {
            let found = std::fs::metadata(path).map_err(|error| failed("reading", path, error))?;
            let (uid, gid) = (found.uid(), found.gid());
            // Nobody's, or root's where it was nobody's.
            let other = |id: u32| if id == NOBODY { 0 } else { NOBODY };
            std::os::unix::fs::chown(path, Some(other(uid)), Some(other(gid)))
                .map_err(|error| failed("changing the owner of", path, error))?;
            Ok(Undo::Chown(PathBuf::from(path), uid, gid))
        }
        ("no-private-keys", [root]) => planted(
            Path::new(root),
            "atomos-broken.key",
            b"-----BEGIN PRIVATE KEY-----\nbroken by a test\n-----END PRIVATE KEY-----\n",
        ),
        ("no-log-files", [root, ..]) => planted(Path::new(root), "atomos-broken.log", BROKEN),
        ("timezone", [zone]) => {
            // A zone whose offset is no other zone's: Chatham, or Kathmandu
            // where Chatham is the zone claimed.
            let other = if zone.ends_with("Chatham") {
                "Asia/Kathmandu"
            } else {
                "Pacific/Chatham"
            };
            relinked(
                Path::new("/etc/localtime"),
                &Path::new("/usr/share/zoneinfo").join(other),
            )
        }
        ("keymap", [layout]) => {
            let other = if *layout == "us" { "de" } else { "us" };
            run(&format!("ckbcomp {other} | loadkeys -q"))?;
            Ok(Undo::Run(format!("ckbcomp {layout} | loadkeys -q")))
        }
        ("machine-id-kept", []) => {
            let path = "/etc/machine-id";
            let was = std::fs::read(path).map_err(|error| failed("reading", path, error))?;
            std::fs::write(path, b"0123456789abcdef0123456789abcdef\n")
                .map_err(|error| failed("writing", path, error))?;
            Ok(Undo::Write(PathBuf::from(path), was))
        }
        (kind, _) => Err(format!(
            "no breaker for a {kind} claim: its module says how to break it, or why it cannot"
        )),
    }
}

/// The id nobody has.
const NOBODY: u32 = 65534;

/// `link` pointed at `elsewhere`, and how to point it back.
fn relinked(link: &Path, elsewhere: &Path) -> Result<Undo, String> {
    let target = std::fs::read_link(link)
        .map_err(|error| format!("reading the link {}: {error}", link.display()))?;
    std::fs::remove_file(link)
        .and_then(|()| std::os::unix::fs::symlink(elsewhere, link))
        .map_err(|error| format!("pointing {} elsewhere: {error}", link.display()))?;
    Ok(Undo::Relink {
        link: link.to_owned(),
        target,
    })
}

/// A file `name` with `content` put under `root`, and how to take it away.
fn planted(root: &Path, name: &str, content: &[u8]) -> Result<Undo, String> {
    let path = root.join(name);
    std::fs::write(&path, content)
        .map_err(|error| format!("writing {}: {error}", path.display()))?;
    Ok(Undo::Remove(path))
}

/// How one claim came out of being broken.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Broken {
    /// It failed while broken and held again once mended: as it should.
    Failed,
    /// It held while broken: it proves nothing.
    Held(String),
    /// It did not hold again once mended, or could not be broken: the
    /// breaker is wrong.
    Unmended(String),
    /// No breaker, and why.
    None(String),
}

impl Broken {
    fn word(&self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Held(_) => "held",
            Self::Unmended(_) => "unmended",
            Self::None(_) => "none",
        }
    }
}

/// Break `claim`, ask it, mend it and ask it again.
fn broken(claim: &Claim, declared: Option<&Declared>, patience: Patience) -> Broken {
    let undo = match declared {
        Some(Declared::Unbreakable(why)) => return Broken::None(why.clone()),
        Some(Declared::Commands { breaks, mends }) => match run(breaks) {
            Ok(()) => Undo::Run(mends.clone()),
            Err(why) => return Broken::Unmended(format!("it could not be broken: {why}")),
        },
        None => match of_its_kind(claim) {
            Ok(undo) => undo,
            Err(why) => return Broken::None(why),
        },
    };
    let held = asked_until(claim, patience.breaking, |answer| {
        !matches!(answer, Answer::Ok)
    });
    let mended = undo.apply();
    let again = asked_until(claim, patience.mending, |answer| {
        matches!(answer, Answer::Ok)
    });
    match (held, mended, again) {
        (_, Err(why), _) => Broken::Unmended(why),
        (_, Ok(()), Answer::Failed(why) | Answer::Unbuilt(why)) => {
            Broken::Unmended(format!("it does not hold again: {why}"))
        }
        (_, Ok(()), Answer::Elsewhere(whose)) => {
            Broken::Unmended(format!("it is asked elsewhere now: {whose}"))
        }
        (Answer::Ok, Ok(()), Answer::Ok) => Broken::Held("it held while it was broken".to_owned()),
        (_, Ok(()), Answer::Ok) => Broken::Failed,
    }
}

/// Ask `claim` until `enough` is true of the answer, or `patience` is over:
/// the last answer.
fn asked_until(claim: &Claim, patience: Duration, enough: impl Fn(&Answer) -> bool) -> Answer {
    let started = Instant::now();
    loop {
        let answer = answer::about(claim);
        if enough(&answer) || started.elapsed() >= patience {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The breaking run over `claims`, each beside whether it held: a line each,
/// and a summary. True when no claim held while broken and every breaker
/// mended what it broke.
pub(crate) fn run_over(claims: &[Claim], held: &[bool], breakers: &str) -> bool {
    let declared = declared(breakers);
    let (mut failed, mut wrong, mut none) = (0usize, 0usize, 0usize);
    for (claim, _) in claims.iter().zip(held).filter(|(_, held)| **held) {
        let came = broken(claim, declared.get(&claim.id), PATIENCE);
        match &came {
            Broken::Failed => failed += 1,
            Broken::Held(_) | Broken::Unmended(_) => wrong += 1,
            Broken::None(_) => none += 1,
        }
        let detail = match &came {
            Broken::Failed => "",
            Broken::Held(why) | Broken::Unmended(why) | Broken::None(why) => why,
        };
        let separator = if detail.is_empty() { "" } else { "\t" };
        println!(
            "TESTD broken {} {} [{}]{separator}{detail}",
            came.word(),
            claim.id,
            claim.origin
        );
    }
    println!(
        "TESTD broken summary {failed} failed as they should, {wrong} did not, {none} without a \
         breaker"
    );
    wrong == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(kind: &str, fields: &[&str]) -> Claim {
        Claim {
            id: "a:b".to_owned(),
            origin: "a:1".to_owned(),
            live: false,
            kind: kind.to_owned(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
        }
    }

    /// A test's: what is asked here answers at once.
    const QUICK: Patience = Patience {
        breaking: Duration::from_millis(100),
        mending: Duration::from_millis(100),
    };

    fn scratch(name: &str) -> PathBuf {
        let at =
            std::env::temp_dir().join(format!("atomos-breaking-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(&at).expect("a directory");
        at
    }

    #[test]
    fn the_breakers_file_is_read_as_the_document_writes_it() {
        let read = declared(
            "system:hostname/live\tcommands\thostname broken-by-a-test\thostname 'gw'\n\
             system:locale/live\tunbreakable\tthe daemon's own environment\n\
             not a line the build writes\n",
        );
        assert_eq!(
            read["system:hostname/live"],
            Declared::Commands {
                breaks: "hostname broken-by-a-test".to_owned(),
                mends: "hostname 'gw'".to_owned(),
            }
        );
        assert_eq!(
            read["system:locale/live"],
            Declared::Unbreakable("the daemon's own environment".to_owned())
        );
        assert_eq!(read.len(), 2);
    }

    #[test]
    fn a_file_s_claim_fails_while_its_file_is_broken_and_holds_again_once_mended() {
        let at = scratch("file");
        let path = at.join("hostname");
        std::fs::write(&path, "gw\n").expect("written");
        let path = path.display().to_string();
        for claim in [
            claim("file-equals", &[&path, "gw"]),
            claim("file-contains", &[&path, "gw"]),
            claim("path-is", &[&path, "file"]),
        ] {
            assert_eq!(
                broken(&claim, None, QUICK),
                Broken::Failed,
                "{}",
                claim.kind
            );
            assert_eq!(std::fs::read_to_string(&path).expect("put back"), "gw\n");
        }
        let link = at.join("localtime");
        std::os::unix::fs::symlink("/usr/share/zoneinfo/Europe/Berlin", &link).expect("a link");
        let link = link.display().to_string();
        assert_eq!(
            broken(
                &claim("symlink-ends-with", &[&link, "Europe/Berlin"]),
                None,
                QUICK
            ),
            Broken::Failed
        );
        assert_eq!(
            std::fs::read_link(&link).expect("put back"),
            Path::new("/usr/share/zoneinfo/Europe/Berlin")
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("a mode");
        assert_eq!(
            broken(&claim("file-mode", &[&path, "644"]), None, QUICK),
            Broken::Failed
        );
        assert_eq!(
            std::fs::metadata(&path)
                .expect("there")
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );
        let _ = std::fs::remove_dir_all(&at);
    }

    #[test]
    fn a_key_or_a_log_where_none_may_be_is_planted_and_taken_away() {
        let at = scratch("planted");
        let root = at.display().to_string();
        assert_eq!(
            broken(&claim("no-private-keys", &[&root]), None, QUICK),
            Broken::Failed
        );
        assert_eq!(
            broken(&claim("no-log-files", &[&root]), None, QUICK),
            Broken::Failed
        );
        assert_eq!(std::fs::read_dir(&at).expect("the directory").count(), 0);
        let _ = std::fs::remove_dir_all(&at);
    }

    #[test]
    fn a_claim_its_breaker_does_not_break_is_said_to_have_held() {
        let at = scratch("held");
        let path = at.join("file");
        std::fs::write(&path, "gw\n").expect("written");
        let path = path.display().to_string();
        // A breaker that changes something else: the claim holds through it.
        let elsewhere = Declared::Commands {
            breaks: "true".to_owned(),
            mends: "true".to_owned(),
        };
        assert!(matches!(
            broken(
                &claim("file-equals", &[&path, "gw"]),
                Some(&elsewhere),
                QUICK
            ),
            Broken::Held(_)
        ));
        // One that cannot run is a breaker that is wrong.
        let refused = Declared::Commands {
            breaks: "false".to_owned(),
            mends: "true".to_owned(),
        };
        assert!(matches!(
            broken(&claim("file-equals", &[&path, "gw"]), Some(&refused), QUICK),
            Broken::Unmended(_)
        ));
        // And a command's claim with no breaker of its module's has none.
        assert!(matches!(
            broken(&claim("command-succeeds", &["true"]), None, QUICK),
            Broken::None(_)
        ));
        let _ = std::fs::remove_dir_all(&at);
    }
}
