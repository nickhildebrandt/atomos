// SPDX-License-Identifier: Apache-2.0

//! Answering a claim about the machine this is running on.
//!
//! Every answer is one of three things, and the third is the one that makes
//! the other two worth having:
//!
//! - **ok** — the machine says what the claim said it would.
//! - **failed** — it does not, and the answer says what it found instead.
//! - **elsewhere** — this claim cannot be answered from inside the machine,
//!   and who can answer it is named. Never a pass: a checker that treats what
//!   it cannot see as correct produces a green line and no information.

use std::path::Path;
use std::process::Command;

use atomos_accounts::Database;
use atomos_error::said;

use crate::claim::Claim;

/// What came of asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The machine agrees.
    Ok,
    /// It agrees, and this is what was measured while it was asked: said
    /// beside the answer, which is `ok`.
    Measured(String),
    /// It does not, and this is what it said instead.
    Failed(String),
    /// A value the claim expects held to the one the machine holds: the
    /// answer `ok` or `failed` as they agree, said with both values apart
    /// from why (`docs/boot/testd.md`, "What it says").
    Compared(Box<Comparison>),
    /// Not a question for this machine, and this is whose it is.
    Elsewhere(&'static str),
    /// About something not built yet, which the claim says, and it does not
    /// hold: neither a pass nor a failure.
    Unbuilt(String),
}

/// A value a claim expects, the one the machine was found to hold, and
/// whether the claim holds by them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Comparison {
    /// Whether the claim holds.
    pub(crate) holds: bool,
    /// Why, said as a failure is: what was found, in a sentence.
    pub(crate) why: String,
    /// The value the claim expects, as a person reads it.
    pub(crate) expected: String,
    /// The value found, as a person reads it -- shortened where it is long.
    pub(crate) found: String,
}

impl Answer {
    /// The answer of a comparison: whether it `holds`, `why`, and the
    /// `expected` and `found` values.
    pub(crate) fn compared(holds: bool, why: String, expected: String, found: String) -> Self {
        Self::Compared(Box::new(Comparison {
            holds,
            why,
            expected,
            found,
        }))
    }

    /// The word that goes in the report.
    pub(crate) fn word(&self) -> &'static str {
        match self {
            Self::Ok | Self::Measured(_) => "ok",
            Self::Compared(compared) if compared.holds => "ok",
            Self::Failed(_) | Self::Compared(_) => "failed",
            Self::Elsewhere(_) => "elsewhere",
            Self::Unbuilt(_) => "unbuilt",
        }
    }

    /// Whether the machine agrees.
    pub(crate) fn holds(&self) -> bool {
        match self {
            Self::Ok | Self::Measured(_) => true,
            Self::Compared(compared) => compared.holds,
            Self::Failed(_) | Self::Elsewhere(_) | Self::Unbuilt(_) => false,
        }
    }

    /// Whether the machine disagrees: the answer is `failed`.
    pub(crate) fn fails(&self) -> bool {
        self.word() == "failed"
    }

    /// What is worth saying beside it.
    pub(crate) fn detail(&self) -> &str {
        match self {
            Self::Ok => "",
            Self::Failed(why) | Self::Unbuilt(why) | Self::Measured(why) => why,
            Self::Compared(compared) => &compared.why,
            Self::Elsewhere(why) => why,
        }
    }

    /// The values it was compared by, where it was: expected, then found.
    pub(crate) fn values(&self) -> Option<(&str, &str)> {
        match self {
            Self::Compared(compared) => Some((&compared.expected, &compared.found)),
            Self::Ok
            | Self::Measured(_)
            | Self::Failed(_)
            | Self::Elsewhere(_)
            | Self::Unbuilt(_) => None,
        }
    }

    /// The line that says it of `claim`, `speaker`'s, asked `from` a
    /// network where the prober asked it, asking it having taken `took`: the
    /// daemon's answer line, every value it has in it.
    pub(crate) fn line(
        &self,
        speaker: atomos_test_world::answer::Speaker,
        claim: &Claim,
        (from, took): (Option<&str>, std::time::Duration),
    ) -> String {
        use atomos_test_world::answer;
        let verdict = match self.word() {
            "ok" => answer::Verdict::Ok,
            "failed" => answer::Verdict::Failed,
            "elsewhere" => answer::Verdict::Elsewhere,
            _ => answer::Verdict::Unbuilt,
        };
        let (expected, found) = self.values().unzip();
        answer::Answer {
            reason: self.detail().to_owned(),
            from: from.map(str::to_owned),
            took: Some(u64::try_from(took.as_millis()).unwrap_or(u64::MAX)),
            expected: expected.map(str::to_owned),
            found: found.map(str::to_owned),
            ..answer::Answer::new(speaker, verdict, &claim.id, &claim.origin)
        }
        .written()
    }
}

/// Ask the machine about one claim.
pub(crate) fn about(claim: &Claim) -> Answer {
    let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
    let kind = claim.kind.as_str();

    // A claim about something not built yet is asked all the same: where it
    // holds it holds, and where it does not it is not built, not failed.
    if kind == "unbuilt" {
        let [why, inner, rest @ ..] = &claim.fields[..] else {
            return Answer::Failed("an unbuilt claim with no claim inside it".to_owned());
        };
        let inside = Claim {
            kind: inner.clone(),
            fields: rest.to_vec(),
            ..claim.clone()
        };
        return if about(&inside).holds() {
            Answer::Ok
        } else {
            Answer::Unbuilt(why.clone())
        };
    }

    if let Some(answer) = about_a_file(kind, &fields) {
        return answer;
    }
    if let Some(answer) = about_a_command(kind, &fields) {
        return answer;
    }
    if let Some(answer) = about_the_room(kind, &fields) {
        return answer;
    }
    if let Some(answer) = about_the_clock(kind, &fields) {
        return answer;
    }
    if let Some(answer) = crate::journal::about(kind, &fields) {
        return answer;
    }
    if let Some(answer) = crate::ingress::about(kind, &fields) {
        return answer;
    }
    if let Some(answer) = crate::hardware::about(kind, &fields) {
        return answer;
    }
    if let Some(answer) = crate::desktop::about(kind, &fields) {
        return answer;
    }
    if let Some(answer) = crate::disc::about(kind, &fields) {
        return answer;
    }
    if let Some(answer) = not_from_here(kind) {
        return answer;
    }

    // A kind this daemon has never heard of, or one with the wrong number of
    // fields: both are the two halves disagreeing about the format, and both
    // are worth seeing rather than skipping.
    Answer::Failed(format!(
        "this daemon does not understand a {kind:?} claim with {} field(s)",
        fields.len()
    ))
}

/// The claims that are about something in the filesystem.
fn about_a_file(kind: &str, fields: &[&str]) -> Option<Answer> {
    Some(match (kind, fields) {
        ("file-equals", [path, content]) => {
            let Some(found) = read(path) else {
                return Some(missing(path));
            };
            let found = found.trim();
            if found == *content {
                Answer::Ok
            } else {
                Answer::compared(
                    false,
                    format!("{path} holds {:?}", shorten(found)),
                    (*content).to_owned(),
                    shorten(found),
                )
            }
        }

        ("file-contains", [path, needle]) => {
            let Some(found) = read(path) else {
                return Some(missing(path));
            };
            if found.contains(needle) {
                Answer::Ok
            } else {
                Answer::Failed(format!("nothing in {path} matched {needle:?}"))
            }
        }

        // Asked of the filesystem itself: a link is what it is, not what it
        // points at.
        ("path-is", [path, kind]) => match std::fs::symlink_metadata(path) {
            Err(_) => missing(path),
            Ok(found) => {
                let is = match *kind {
                    "anything" => true,
                    "file" => found.is_file(),
                    "directory" => found.is_dir(),
                    _ => return None,
                };
                if is {
                    Answer::Ok
                } else {
                    Answer::Failed(format!("{path} is there and is not a {kind}"))
                }
            }
        },

        ("symlink-ends-with", [path, suffix]) => match std::fs::read_link(path) {
            Ok(target) => {
                let target = target.to_string_lossy().into_owned();
                if target.ends_with(suffix) {
                    Answer::Ok
                } else {
                    Answer::Failed(format!("{path} points at {target:?}"))
                }
            }
            Err(error) => {
                Answer::Failed(format!("{path} is not a symbolic link: {}", said(&error)))
            }
        },

        ("file-mode", [path, bits]) => match mode(path) {
            None => missing(path),
            Some(found) => {
                if format!("{found:o}") == *bits {
                    Answer::Ok
                } else {
                    Answer::Failed(format!("{path} is {found:o}"))
                }
            }
        },

        ("file-owner", [path, owner]) => match owner_of(path) {
            None => missing(path),
            Some((uid, _)) => named(uid, Database::Passwd, owner, path, "owned by"),
        },

        ("file-acl", [path, entry]) => acl_holds(path, entry),

        ("file-group", [path, group]) => match owner_of(path) {
            None => missing(path),
            Some((_, gid)) => named(gid, Database::Group, group, path, "in group"),
        },

        ("no-private-keys", [root]) => match private_key_under(Path::new(root)) {
            Ok(Some(found)) => Answer::Failed(format!("{found} looks like a private key")),
            Ok(None) => Answer::Ok,
            // What could not be looked at is not something that was seen to
            // hold no key.
            Err(why) => Answer::Failed(why),
        },

        ("no-log-files", [root, excused @ ..]) => match logs_under(Path::new(root), excused) {
            Ok(found) if found.is_empty() => Answer::Ok,
            Ok(found) => {
                let named: Vec<&str> = found.iter().take(3).map(String::as_str).collect();
                let more = match found.len() {
                    0..=3 => String::new(),
                    many => format!(", and {} more", many - 3),
                };
                Answer::Failed(format!(
                    "{}{more}: a file of its own beside the journal",
                    named.join(", ")
                ))
            }
            // What could not be looked at was not seen to hold no log.
            Err(why) => Answer::Failed(why),
        },

        ("timezone", [zone]) => in_this_zone(zone),

        ("keymap", [layout]) => console_holds(layout),

        ("machine-id-kept", []) => id_kept(),

        _ => return None,
    })
}

/// The claims that are about what the machine says when it is asked.
fn about_a_command(kind: &str, fields: &[&str]) -> Option<Answer> {
    if let ("command-succeeds", argv @ [_, ..]) = (kind, fields) {
        return Some(match output_of(argv) {
            Ok(Ran { worked: true, .. }) => Answer::Ok,
            Ok(Ran { status, said, .. }) => Answer::Failed(format!(
                "{} exited with {status}: {}",
                shorten(&argv.join(" ")),
                complaint(said.trim())
            )),
            Err(why) => Answer::Failed(why),
        });
    }
    let (needle, argv) = match (kind, fields) {
        ("command-contains" | "command-excludes", [needle, argv @ ..]) if !argv.is_empty() => {
            (needle, argv)
        }
        _ => return None,
    };

    let ran = match output_of(argv) {
        Ok(ran) => ran,
        Err(why) => return Some(Answer::Failed(why)),
    };
    // Nor is what a journal read that left a file out did not print, read
    // every time: the line may be in the file it skipped.
    if kind == "command-excludes" && !ran.whole {
        return Some(Answer::Failed(format!(
            "{} left a journal file out in each of its {} reads, so what it did not print \
             says nothing: {}",
            argv.join(" "),
            crate::journal::READS,
            shorten(ran.said.trim())
        )));
    }
    // What a command that failed did not print is not something it said: its
    // error has no needle in it either.
    if kind == "command-excludes" && !ran.worked {
        return Some(Answer::Failed(format!(
            "{} exited with {}, so what it did not print says nothing: {}",
            argv.join(" "),
            ran.status,
            shorten(ran.said.trim())
        )));
    }
    // What it printed, and not what it complained of: an error that names
    // the thing asked about -- `no such connection profile office` -- is no
    // answer about it.
    Some(match (kind, ran.printed.contains(needle)) {
        ("command-contains", true) | ("command-excludes", false) => Answer::Ok,
        ("command-contains", _) => Answer::Failed(format!(
            "nothing in the output of {} matched {needle:?}: {}",
            argv.join(" "),
            heard(&ran.said)
        )),
        _ => Answer::Failed(format!(
            "the output of {} contains {needle:?}",
            argv.join(" ")
        )),
    })
}

/// The claims about the room the machine has: memory available, as the
/// kernel estimates it can be given without swapping (`MemAvailable` in
/// `/proc/meminfo`), and space on a file system free to an unprivileged
/// writer (`statvfs(3)`'s `f_bavail` fragments) -- `at-least` the bytes the
/// claim says, or `less-than` them, each compared and said with both values.
fn about_the_room(kind: &str, fields: &[&str]) -> Option<Answer> {
    let (what, bytes, bound, found) = match (kind, fields) {
        ("memory-available", [bytes, bound]) => (
            "the memory available".to_owned(),
            bytes,
            bound,
            available_memory(&read("/proc/meminfo").unwrap_or_default()),
        ),
        ("space-available", [path, bytes, bound]) => (
            format!("the space free at {path}"),
            bytes,
            bound,
            atomos_syscall::fs::statvfs(*path)
                .map(|room| room.f_bavail.saturating_mul(room.f_frsize))
                .map_err(|error| format!("{path}: {}", said(&error))),
        ),
        _ => return None,
    };
    let (Ok(bytes), Some(at_least)) = (bytes.parse::<u64>(), Bound::named(bound)) else {
        return Some(Answer::Failed(format!(
            "{bytes:?} {bound:?} are no bytes and bound"
        )));
    };
    Some(match found {
        Err(why) => Answer::Failed(why),
        Ok(found) if (found >= bytes) == at_least.at_least() => Answer::Ok,
        Ok(found) => {
            let expected = format!("{} {bytes}", at_least.said());
            Answer::compared(
                false,
                format!("{what} is {found} bytes, not {expected}"),
                expected,
                found.to_string(),
            )
        }
    })
}

/// Which side of its bytes a claim about room holds on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    /// `at-least`: as many bytes or more.
    AtLeast,
    /// `less-than`: fewer bytes.
    LessThan,
}

impl Bound {
    /// The bound a claim's word names.
    fn named(word: &str) -> Option<Self> {
        match word {
            "at-least" => Some(Self::AtLeast),
            "less-than" => Some(Self::LessThan),
            _ => None,
        }
    }

    /// Whether it holds at the bytes or more.
    fn at_least(self) -> bool {
        self == Self::AtLeast
    }

    /// How a value says it.
    fn said(self) -> &'static str {
        match self {
            Self::AtLeast => "at least",
            Self::LessThan => "less than",
        }
    }
}

/// The bytes `MemAvailable` says in a `/proc/meminfo`, which counts in
/// kibibytes, or why it says none.
fn available_memory(meminfo: &str) -> Result<u64, String> {
    meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|kibibytes| kibibytes.trim().parse::<u64>().ok())
        .map(|kibibytes| kibibytes.saturating_mul(1024))
        .ok_or_else(|| "/proc/meminfo says no MemAvailable in kB".to_owned())
}

/// The claim about the clock as a server: asked for the time the way a client
/// asks, it answers (Q-091).
fn about_the_clock(kind: &str, fields: &[&str]) -> Option<Answer> {
    let ("ntp-answers", [address]) = (kind, fields) else {
        return None;
    };
    let Ok(address) = address.parse::<std::net::Ipv4Addr>() else {
        return Some(Answer::Failed(format!(
            "{address:?} is not an address to ask for the time"
        )));
    };
    Some(
        asked_for_the_time(std::net::SocketAddrV4::new(address, NTP))
            .map_or_else(Answer::Failed, |()| Answer::Ok),
    )
}

/// The port a clock answers on.
pub(crate) const NTP: u16 = 123;

/// How long an answer may take. A clock on this machine answers in well under
/// a millisecond, and a claim that is asked again while the machine settles
/// needs no long wait each time.
const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Ask, and take only a server's answer to this request: mode 4, with the
/// request's transmit time given back as its origin, which is how a client
/// tells its answer from any other packet (RFC 5905, 8). Whether the clock is
/// synchronised is not asked -- one with nobody to ask yet answers all the
/// same, and says so in its answer.
pub(crate) fn asked_for_the_time(server: std::net::SocketAddrV4) -> Result<(), String> {
    let asking = |what: &str, error: std::io::Error| {
        format!("asking {server} for the time: {what}: {}", said(&error))
    };
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|error| asking("a socket to ask from", error))?;
    socket
        .connect(server)
        .map_err(|error| asking("a way there", error))?;

    // Version 4, mode 3 -- a client -- and as the transmit time this moment,
    // which no other request carries.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut origin = [0_u8; 8];
    origin[..4].copy_from_slice(&now.as_secs().to_be_bytes()[4..]);
    origin[4..].copy_from_slice(&now.subsec_nanos().to_be_bytes());
    let mut request = [0_u8; 48];
    request[0] = 0x23;
    request[40..].copy_from_slice(&origin);
    // A signal is no answer and no refusal: a child of this daemon ending
    // while it waits interrupts the wait, and the wait goes on.
    let again = |error: &std::io::Error| error.kind() == std::io::ErrorKind::Interrupted;
    loop {
        match socket.send(&request) {
            Err(error) if again(&error) => {}
            sent => break sent,
        }
    }
    .map_err(|error| asking("the request", error))?;

    let mut answer = [0_u8; 512];
    let length = atomos_cryptography::tls::Uninterrupted::new(&socket, ANSWER_WITHIN)
        .received(|socket| socket.recv(&mut answer))
        .map_err(|error| asking("no answer", error))?;
    let answer = &answer[..length];
    if answer.len() < request.len() {
        return Err(format!(
            "{server} answered with {length} bytes, which is not a time"
        ));
    }
    if answer[0] & 0b111 != 4 {
        return Err(format!(
            "{server} answered in mode {}, which is not a server's",
            answer[0] & 0b111
        ));
    }
    if answer[24..32] != origin {
        return Err(format!(
            "{server} answered, and not this request: its origin is not the time it was asked at"
        ));
    }
    Ok(())
}

/// What a machine cannot ask about itself.
///
/// Each of these is a real claim and each is checked by something that is not
/// here, so saying so is the answer rather than an apology for one.
pub(crate) fn not_from_here(kind: &str) -> Option<Answer> {
    Some(match kind {
        "port-open" | "port-closed" => Answer::Elsewhere(
            "a port is approached from a network, and asking this machine whether it is \
             listening is a different question",
        ),
        "echo-answered" | "echo-unanswered" => Answer::Elsewhere(
            "an echo is sent from a network, and what the kernel would answer is not what \
             the ruleset lets reach it",
        ),
        "routes" | "no-route" | "forwards-port" | "echoed" | "not-echoed" => Answer::Elsewhere(
            "whether traffic crosses is asked from the two networks, not from the machine \
             between them",
        ),
        "resolves" | "resolves-not" => Answer::Elsewhere(
            "a name is asked of the resolver as a client on a network asks it, of the world \
             the prober serves",
        ),
        "latency" | "latency-not" => Answer::Elsewhere(
            "how long a connection takes is timed as a client waits for it, from a network",
        ),
        "synproxied" | "window-scaled" | "unspoofed" | "bogon-refused" | "answered-afar" => {
            Answer::Elsewhere(
                "a handshake from a forged source, and a flood of them, is sent from a network as \
             an attacker sends it, and an honest one as a client does, and what answers is seen \
             there, not in the machine's ruleset",
            )
        }
        "exposed" | "exposed-not" | "encrypted" | "encrypted-not" => Answer::Elsewhere(
            "what answers is asked as a stranger on a network asks, by scanning and speaking to \
             it, and not of the machine's own tables",
        ),
        "audited" | "audited-not" => Answer::Elsewhere(
            "a server is audited as a client meets it, from a network, and not by reading its \
             configuration",
        ),
        "tls" | "tls-not" => Answer::Elsewhere(
            "a certificate is trusted as a client meets it, from a network, by roots the world \
             and the operator's devices hold and this machine does not",
        ),
        "clocked" | "not-clocked" => {
            Answer::Elsewhere("a clock is asked for the time as a client on a network asks it")
        }
        "leased" | "not-leased" | "dhcp-flood-withstood" => Answer::Elsewhere(
            "an address is handed to a client on a network as it asks for one, and a flood of \
             made-up clients is sent there as an attacker sends it and what it is answered counted",
        ),
        "reflected" | "reflected-under-flood" => Answer::Elsewhere(
            "what the reflector passes is announced by a device on one network and heard by a \
             client on another, as they meet, and not read from the reflector's table",
        ),
        "apart" => Answer::Elsewhere(
            "two devices of a class are told apart by the router of their network, asked from it",
        ),
        "name-refused" | "name-held" => Answer::Elsewhere(
            "a name is asked for as a client on a network asks for one, with an address of its \
             own, and the router's resolver asked what it answers",
        ),
        "http" | "http-not" | "http-node" | "http-node-not" => Answer::Elsewhere(
            "a page is asked as a browser on a network asks it, at the machine's address there",
        ),
        "ssh-audited" => Answer::Elsewhere(
            "an SSH server is audited as a client meets it, from a network, and not by \
             reading its configuration",
        ),
        "tls-audited" => Answer::Elsewhere(
            "a site is audited as a client meets it, from a network, and not by reading its \
             configuration",
        ),
        "joined" | "joined-out" => Answer::Elsewhere(
            "a device joins as it does, from the internet, with the file it was handed",
        ),
        "wires-encrypted" => Answer::Elsewhere(
            "what crossed the wires is read by the run that captured it, once every round is \
             over",
        ),
        "logs-in" => Answer::Elsewhere(
            "an account logs in as the operator does, from a network, with the key the build \
             made it, which the machine holds no private half of",
        ),
        "kept" => Answer::Elsewhere(
            "a record is asked of the provider that keeps it, as the world finds it, and not of \
             the machine that told it",
        ),
        "answers-for" | "answers-not-for" => Answer::Elsewhere(
            "who answers for an address is asked on the wire, as a host there asks for a \
             neighbour, and not of the machine's own tables",
        ),
        "reached-apart" => Answer::Elsewhere(
            "what a client meets reaching the machine is the path its packets take, asked from \
             the network as the client asks, and not of the machine",
        ),
        "file-matches-source" | "mode-from-source" | "tree-matches-source" => Answer::Elsewhere(
            "what the file was copied from is on the machine that built the image, which this \
             is not",
        ),
        "artefact" => Answer::Elsewhere(
            "what the build produced is beside the build, and a running machine cannot see it",
        ),
        _ => return None,
    })
}

/// A file that is not there, which is a failure and not an error: the claim
/// said it would be.
fn missing(path: &str) -> Answer {
    Answer::Failed(format!("{path} is not there"))
}

/// A file's contents, as text, or nothing if it cannot be read.
fn read(path: &str) -> Option<String> {
    std::fs::read(path)
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// The permission bits of a path, without its file type.
fn mode(path: &str) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt as _;
    Some(std::fs::metadata(path).ok()?.permissions().mode() & 0o7777)
}

/// Where the kernel keeps a path's access control list.
pub(crate) const ACL: &str = "system.posix_acl_access";

/// Whether a path's access control list holds this entry.
fn acl_holds(path: &str, entry: &str) -> Answer {
    match acl_of(path) {
        Err(why) => Answer::Failed(why),
        Ok(entries) if entries.iter().any(|held| held == entry) => Answer::Ok,
        Ok(entries) if entries.is_empty() => {
            Answer::Failed(format!("{path} has no access control list"))
        }
        Ok(entries) => Answer::Failed(format!(
            "{path}'s access control list is {}",
            entries.join(",")
        )),
    }
}

/// A path's access control list, an entry each as `getfacl` writes it --
/// none where it has none.
fn acl_of(path: &str) -> Result<Vec<String>, String> {
    match atomos_syscall::fs::getxattr(path, ACL) {
        Ok(value) => entries(&value)
            .ok_or_else(|| format!("{path}'s access control list is not one the kernel writes")),
        Err(atomos_syscall_process::Errno::NODATA) => Ok(Vec::new()),
        Err(atomos_syscall_process::Errno::NOENT) => Err(format!("{path} is not there")),
        Err(error) => Err(format!(
            "{path}'s access control list cannot be read: {}",
            said(&error)
        )),
    }
}

/// The entries of an access control list as the kernel keeps it (a version
/// of 2, then eight bytes an entry: tag, permissions, id), as `getfacl`
/// writes them, named from the account databases where they can be.
fn entries(value: &[u8]) -> Option<Vec<String>> {
    let (whole, rest) = value.strip_prefix(&2u32.to_le_bytes())?.as_chunks::<8>();
    if !rest.is_empty() {
        return None;
    }
    whole
        .iter()
        .map(|entry| {
            let tag = u16::from_le_bytes([entry[0], entry[1]]);
            let bits = u16::from_le_bytes([entry[2], entry[3]]);
            let id = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
            let named = |database| name_in(database, id).unwrap_or_else(|| id.to_string());
            let who = match tag {
                0x01 => "user:".to_owned(),
                0x02 => format!("user:{}", named(Database::Passwd)),
                0x04 => "group:".to_owned(),
                0x08 => format!("group:{}", named(Database::Group)),
                0x10 => "mask:".to_owned(),
                0x20 => "other:".to_owned(),
                _ => return None,
            };
            let may = |bit: u16, letter: char| if bits & bit == 0 { '-' } else { letter };
            Some(format!(
                "{who}:{}{}{}",
                may(4, 'r'),
                may(2, 'w'),
                may(1, 'x')
            ))
        })
        .collect()
}

/// The name an account database gives an id, if it gives one.
fn name_in(database: Database, id: u32) -> Option<String> {
    name_among(database, &read(database.path())?, id)
}

/// The name the database's text `contents` gives an id: that of its first
/// entry with the id.
fn name_among(database: Database, contents: &str, id: u32) -> Option<String> {
    database
        .identities(contents)
        .find(|identity| identity.id == id)
        .map(|identity| identity.name.to_owned())
}

/// The numeric owner and group of a path.
fn owner_of(path: &str) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata(path).ok()?;
    Some((metadata.uid(), metadata.gid()))
}

/// Whether a numeric id is the one the named account or group has.
///
/// The names are looked up in the file that holds them rather than through the
/// C library: this binary is static and has no name service to ask, and the
/// two files are the name service on a machine like this one. A configuration
/// may give an owner as a number, and then the number is the answer: the build
/// took it as it was, whether or not anything names it.
fn named(id: u32, database: Database, wanted: &str, path: &str, relation: &str) -> Answer {
    let owner = Owner { id, path, relation };
    owner.judged(database, read(database.path()).as_deref(), wanted)
}

/// A path's owner or group as the file system gives it: its id, the path
/// and the relation a refusal names (`owned by`, `in group`).
struct Owner<'a> {
    /// The numeric id.
    id: u32,
    /// The path.
    path: &'a str,
    /// The relation, in a refusal's words.
    relation: &'a str,
}

impl Owner<'_> {
    /// Whether the id is `wanted`, a number or a name the database's text
    /// `contents` gives it; no text where the database could not be read.
    fn judged(&self, database: Database, contents: Option<&str>, wanted: &str) -> Answer {
        let Self { id, path, relation } = *self;
        if let Ok(number) = wanted.parse::<u32>() {
            return if number == id {
                Answer::Ok
            } else {
                Answer::Failed(format!("{path} is {relation} {id}, not {number}"))
            };
        }
        let file = database.path();
        let Some(contents) = contents else {
            return Answer::Failed(format!("{file} is not readable, so {wanted:?} is a guess"));
        };
        match name_among(database, contents, id) {
            Some(name) if name == wanted => Answer::Ok,
            Some(name) => Answer::Failed(format!("{path} is {relation} {name:?}")),
            None => Answer::Failed(format!(
                "{path} is {relation} {id}, which {file} does not name"
            )),
        }
    }
}

/// Whether this machine's own idea of local time is that zone's.
///
/// Asked of the C library rather than of a daemon: `timedatectl` answers over
/// D-Bus, which is not installed here, and its answer is what it was *told*
/// rather than what every program on the machine reads.
///
/// The time is asked for twice — once as the machine sees it, once with the
/// zone named in the environment — and the two are compared. That is correct in
/// every season, needs no table of zone abbreviations, and fails when the
/// machine keeps a different time from the zone it was given. Two zones that
/// keep the same time today — Berlin and Paris — are not told apart: what is
/// asked is the time every program reads, and which name the zone has is the
/// `/etc/localtime` claim's to answer.
fn in_this_zone(zone: &str) -> Answer {
    // The offset and the abbreviation, which together identify the zone's
    // answer for this instant.
    let (here, there) = (dated(None).output(), dated(Some(zone)).output());

    let (Ok(here), Ok(there)) = (here, there) else {
        return Answer::Failed("date could not be run, so the zone is a guess".to_owned());
    };
    let said = |produced: &std::process::Output| {
        String::from_utf8_lossy(&produced.stdout).trim().to_owned()
    };
    let (here, there) = (said(&here), said(&there));

    if here.is_empty() {
        return Answer::Failed("date said nothing about the time".to_owned());
    }
    if here == there {
        return Answer::Ok;
    }
    Answer::Failed(format!(
        "this machine says {here:?} and {zone} is {there:?}"
    ))
}

/// `date` asked for the offset and the abbreviation of the zone `zone`
/// names, or of the machine's own: `TZ` taken out of its environment, so
/// that `/etc/localtime` answers whatever zone this program was started in
/// -- a `TZ` of the caller's was taken for the machine's, and the claim
/// failed in a test run under another zone (the flake hunt, 2026-12-21).
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
fn dated(zone: Option<&str>) -> Command {
    // Seconds are deliberately absent: the two runs are not simultaneous.
    let mut date = Command::new("date");
    date.arg("+%z %Z");
    match zone {
        Some(zone) => date.env("TZ", zone),
        None => date.env_remove("TZ"),
    };
    date
}

/// Whether the machine runs with the ID `atomos-init` kept on the ESP it booted
/// from (Q-149): what `atomos-init` said of it, which it says in the kernel's
/// log, against the ID systemd runs with.
///
/// Asked by its identifier: journald takes `atomos-init: ` off the front of a
/// line a program wrote into the kernel's log and keeps it as the line's
/// identifier, so the line it shows is what came after.
fn id_kept() -> Answer {
    let journal = match output_of(&[
        "journalctl",
        "--boot",
        "--identifier",
        "atomos-init",
        "--output",
        "cat",
    ]) {
        Ok(Ran {
            worked: true,
            printed,
            ..
        }) => printed,
        Ok(Ran { said, .. }) => return Answer::Failed(format!("journalctl failed: {said}")),
        Err(why) => return Answer::Failed(why),
    };
    match std::fs::read_to_string("/etc/machine-id") {
        Ok(id) => kept_as_said(&journal, id.trim()),
        Err(error) => Answer::Failed(format!(
            "/etc/machine-id could not be read: {}",
            said(&error)
        )),
    }
}

/// How each of the lines `atomos-init` says of the machine ID begins -- the
/// ID kept, made now, or made for this boot -- and no other line of its: the
/// host ID's line names the machine ID too, as what it is taken from.
const OF_THE_MACHINE_ID: [&str; 2] = ["the machine ID is ", "booted from no disk, "];

/// [`id_kept`]'s answer, from what the kernel's log holds and the ID the
/// machine runs with.
fn kept_as_said(log: &str, id: &str) -> Answer {
    let Some(line) = log
        .lines()
        .rev()
        .map(|line| line.strip_prefix("atomos-init: ").unwrap_or(line))
        .find(|said| {
            OF_THE_MACHINE_ID
                .iter()
                .any(|opening| said.starts_with(opening))
        })
    else {
        return Answer::Failed("atomos-init said nothing of the machine ID".to_owned());
    };
    let Some(rest) = line.strip_prefix("the machine ID is ") else {
        return Answer::Failed(format!("atomos-init: {line}"));
    };
    match rest.split_once(", ") {
        Some((kept, how))
            if how.starts_with("kept on ") || how.starts_with("made now and kept on ") =>
        {
            if kept == id {
                Answer::Ok
            } else {
                Answer::Failed(format!(
                    "atomos-init kept {kept} on the ESP, and the machine runs with {id}"
                ))
            }
        }
        _ => Answer::Failed(format!("atomos-init: {line}")),
    }
}

/// Whether the console's loaded keymap is the one the build compiled for
/// the layout.
///
/// Two questions, and neither of them is "what was this machine told":
/// `dumpkeys` prints the map the **kernel is holding**, and the keymap
/// console-setup compiled from the configured layout at build time -- the
/// one cache in [`CONSOLE_SETUP`], which no boot compiles again (M15.31) --
/// is what the layout is. Comparing them is true whichever service applied
/// it and false when nothing did -- which is the state this image was in
/// until somebody looked. That the cache is of the layout the file names is
/// the build's: console-setup compiled it from the file, whose own claim
/// says the layout.
///
/// Compared on the plain keysym of each keycode both of them define, and only
/// where that keysym is a **character**. The two do not agree about
/// whitespace, about how many columns to print, or about how to spell a key:
/// `dumpkeys` says `one` where the compiled map says `U+0031`, and `Escape`
/// where it says `Escape`. Asking both for numbers and comparing only the ones
/// that produce a character removes every difference that is about spelling
/// -- and the keys that produce characters are exactly the ones a layout is
/// about.
fn console_holds(layout: &str) -> Answer {
    keymap_held(
        layout,
        Path::new(CONSOLE_SETUP),
        &["dumpkeys", "--keys-only", "--numeric"],
    )
}

/// Whether what `console` prints is the keymap the build compiled into
/// `directory` for `layout`, as [`console_holds`] asks it.
fn keymap_held(layout: &str, directory: &Path, console: &[&str]) -> Answer {
    let Some(cache) = compiled_keymap(directory) else {
        return Answer::Failed(format!(
            "{} holds no one keymap the build compiled for {layout}",
            directory.display()
        ));
    };
    // A program that failed printed nothing to compare, and nothing to compare
    // agrees with everything: so a failure is the answer, not an empty map.
    let compiled = match printed(&["zcat", &cache.to_string_lossy()], &cache.display()) {
        Ok(compiled) => compiled,
        Err(failed) => return failed,
    };
    let loaded = match printed(console, &"the console") {
        Ok(loaded) => loaded,
        Err(failed) => return failed,
    };

    let (loaded, compiled) = (characters(&loaded), characters(&compiled));
    if loaded.is_empty() {
        return Answer::Failed("the console has no keymap loaded at all".to_owned());
    }
    if compiled.is_empty() {
        return Answer::Failed(format!("{layout} compiled to no characters at all"));
    }

    let mut differ = Vec::new();
    for (keycode, symbol) in &compiled {
        let Some(there) = loaded.get(keycode) else {
            continue;
        };
        if there != symbol {
            differ.push(format!(
                "keycode {keycode} is {there} and {layout} says {symbol}"
            ));
        }
    }
    if differ.is_empty() {
        return Answer::Ok;
    }
    differ.truncate(3);
    Answer::Failed(format!(
        "the console is holding another layout: {}",
        differ.join(", ")
    ))
}

/// What `argv` printed, or the answer that `what` could not be read.
fn printed(argv: &[&str], what: &dyn std::fmt::Display) -> Result<String, Answer> {
    match output_of(argv) {
        Ok(ran) if ran.worked => Ok(ran.said),
        Ok(ran) => Err(Answer::Failed(format!(
            "{what} could not be read: {}",
            ran.status
        ))),
        Err(why) => Err(Answer::Failed(format!("{what} could not be read: {why}"))),
    }
}

/// Where console-setup keeps what it compiled at build time: the keymap
/// among it, `cached_<charmap>_<backspace>.kmap.gz`.
pub(crate) const CONSOLE_SETUP: &str = "/etc/console-setup";

/// The keymap the build compiled for the console, in `directory`: the one
/// `cached_*.kmap.gz` there -- none where there is none, or more than one to
/// choose between.
pub(crate) fn compiled_keymap(directory: &Path) -> Option<std::path::PathBuf> {
    let mut found = std::fs::read_dir(directory)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| name.starts_with("cached_") && name.ends_with(".kmap.gz"))
        });
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// The kernel's type for a key that is a letter, as `dumpkeys --numeric`
/// writes it above the character.
const KT_LETTER: u32 = 0x0b;

/// The character every keycode plainly makes, for the keycodes that make one.
///
/// Both dialects are read: `0x0031` as `dumpkeys --numeric` writes it, and
/// `U+0031` as `ckbcomp` does. Anything else — a name like `Escape`, a
/// modifier, a keycode that is not a number, a line that binds nothing — is
/// not something a layout disagrees about and is left out.
fn characters(keymap: &str) -> std::collections::BTreeMap<u16, u32> {
    let mut found = std::collections::BTreeMap::new();
    for line in keymap.lines() {
        let Some(rest) = line.trim().strip_prefix("keycode ") else {
            continue;
        };
        let Some((number, bindings)) = rest.split_once('=') else {
            continue;
        };
        let Ok(keycode) = number.trim().parse::<u16>() else {
            continue;
        };
        let Some(plain) = bindings.split_whitespace().next() else {
            continue;
        };
        // A letter is written with a `+` in front, which says Caps Lock applies
        // to it: `+U+0071` from `ckbcomp`, and `+0x0b71` from `dumpkeys`,
        // which keeps the kernel's own encoding -- the key's type, eleven for
        // a letter, above the character. The character is what is compared.
        let (letter, plain) = match plain.strip_prefix('+') {
            Some(rest) => (true, rest),
            None => (false, plain),
        };
        let value = plain
            .strip_prefix("U+")
            .or_else(|| plain.strip_prefix("0x"))
            .and_then(|hexadecimal| u32::from_str_radix(hexadecimal, 16).ok())
            .map(|value| {
                if letter && value >> 8 == KT_LETTER {
                    value & 0xff
                } else {
                    value
                }
            });
        // Above the character range the numbers are function keys and actions,
        // which every layout spells differently and none of them is about.
        if let Some(value) = value.filter(|value| *value < 0xf000) {
            found.insert(keycode, value);
        }
    }
    found
}

/// How long a command a claim runs may take.
///
/// Every claim's command answers in well under a second on a machine that
/// works; one that has not answered in this long is a question that will not
/// be answered, and waiting on it would leave every claim after it unasked and
/// the run without the summary a harness waits for.
pub(crate) const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

/// What a command printed, and what it complained of beside it.
///
/// Kept apart, because a claim about its answer is asked of what it printed:
/// an error names the thing it could not find -- `no such connection profile
/// office` -- and a needle of `office` found there passed a claim about a
/// profile that was not there. What it complained of is what a failure says.
fn output_of(argv: &[&str]) -> Result<Ran, String> {
    output_within(argv, patience_of(argv))
}

/// How long `argv` is given: [`PATIENCE`] -- or, where it runs what it runs
/// under a `timeout` of its own, as an operator's test does for as long as
/// the test says (Q-186, up to ten minutes), that and ten seconds more, for
/// `timeout` to end it and say so.
pub(crate) fn patience_of(argv: &[&str]) -> std::time::Duration {
    argv.windows(2)
        .find_map(|pair| {
            (pair[0] == "timeout")
                .then(|| pair[1].parse::<u64>().ok())
                .flatten()
        })
        .map_or(PATIENCE, |seconds| {
            PATIENCE.max(std::time::Duration::from_secs(seconds + 10))
        })
}

/// A program that runs until it is dropped: what the prober keeps going while
/// it asks -- the DHCP server of a network the machine joins, the listeners a
/// probe reaches -- and a program the daemon talks to ([`talk_to`]).
#[derive(Debug)]
pub(crate) struct Running(std::process::Child);

impl Running {
    /// Its process's id: whether it is still there is the kernel's to say.
    pub(crate) fn id(&self) -> u32 {
        self.0.id()
    }

    /// Its standard input, where [`talk_to`] gave it one that is not taken
    /// yet.
    pub(crate) fn input(&mut self) -> Option<impl std::io::Write + Send + 'static> {
        self.0.stdin.take()
    }

    /// Its standard output, the same.
    pub(crate) fn output(&mut self) -> Option<impl std::io::Read + Send + 'static> {
        self.0.stdout.take()
    }

    /// Its standard error, the same: what it complained of, read once it
    /// ended, since nothing empties it before.
    pub(crate) fn errors(&mut self) -> Option<impl std::io::Read + Send + 'static> {
        self.0.stderr.take()
    }

    /// How it ended, said, where it has: none while it runs.
    pub(crate) fn ended(&mut self) -> Option<String> {
        self.0
            .try_wait()
            .ok()
            .flatten()
            .map(|status| status.to_string())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start `argv`, which runs until what is answered is dropped. Nothing it
/// says is read: a program kept running is asked through what it serves.
pub(crate) fn start(argv: &[&str]) -> Result<Running, String> {
    started(argv, std::process::Stdio::null)
}

/// Start `argv` to be talked to, a line at a time: its standard input,
/// output and error piped to the daemon ([`Running::input`],
/// [`Running::output`], [`Running::errors`]). It runs until what is
/// answered is dropped.
pub(crate) fn talk_to(argv: &[&str]) -> Result<Running, String> {
    started(argv, std::process::Stdio::piped)
}

/// `argv` started, its standard input, output and error each `pipe`.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
fn started(argv: &[&str], pipe: fn() -> std::process::Stdio) -> Result<Running, String> {
    let (program, arguments) = argv.split_first().ok_or("nothing to start")?;
    Command::new(program)
        .args(arguments)
        .stdin(pipe())
        .stdout(pipe())
        .stderr(pipe())
        .spawn()
        .map(Running)
        .map_err(|error| format!("{program} could not be started: {}", said(&error)))
}

/// What a command did: whether it worked, how it ended, and what it said.
#[derive(Debug)]
pub(crate) struct Ran {
    pub(crate) worked: bool,
    status: String,
    /// What it printed: what a claim about its output is asked of.
    pub(crate) printed: String,
    /// That, and what it complained of: what a failure says.
    pub(crate) said: String,
    /// Whether it read all it was asked: not where a journal read left a
    /// file out in each of its reads ([`crate::journal::read_whole`]), so
    /// that what it did not print says nothing.
    pub(crate) whole: bool,
}

impl Ran {
    /// How it ended, as the standard library says it: `exit status: 1`.
    pub(crate) fn status(&self) -> &str {
        &self.status
    }

    /// What it complained of: its standard error, after what it printed.
    pub(crate) fn complained(&self) -> &str {
        self.said.get(self.printed.len()..).unwrap_or_default()
    }
}

/// [`output_of`], with how long it may take as an argument, so that a test
/// of the limit does not wait a minute -- every command the daemon runs, run
/// so: a journal read among them is read whole where it can be
/// ([`crate::journal::read_whole`]).
pub(crate) fn output_within(argv: &[&str], patience: std::time::Duration) -> Result<Ran, String> {
    crate::journal::read_whole(argv, patience, crate::journal::PAUSE)
}

/// `argv` run once, within `patience`: how it ended, and what it said.
#[expect(
    clippy::disallowed_methods,
    reason = "what the in-image daemon asks the machine it answers for, a product's program and no test's: on that machine its buses are the machine's own"
)]
pub(crate) fn ran_once(argv: &[&str], patience: std::time::Duration) -> Result<Ran, String> {
    use std::io::Read as _;
    use std::process::Stdio;

    let (program, arguments) = argv
        .split_first()
        .ok_or("a command with no program in it")?;
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program} could not be run: {}", said(&error)))?;

    // Read while it runs: a program that fills a pipe nobody empties waits
    // for ever, and so would this.
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut said = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut said);
            }
            said
        })
    };
    let out = drain(child.stdout.take().map(|pipe| Box::new(pipe) as Box<_>));
    let stderr = drain(child.stderr.take().map(|pipe| Box::new(pipe) as Box<_>));

    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().ok().flatten() {
            break status;
        }
        if started.elapsed() > patience {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "{} did not answer within {} seconds",
                argv.join(" "),
                patience.as_secs()
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };

    let printed = String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned();
    let mut said = printed.clone();
    said.push_str(&String::from_utf8_lossy(&stderr.join().unwrap_or_default()));
    Ok(Ran {
        worked: status.success(),
        status: status.to_string(),
        printed,
        said,
        whole: true,
    })
}

/// What the beginning of a private key looks like, whoever wrote it.
const PRIVATE_KEY: &str = "PRIVATE KEY-----";

/// How much of a file says whether it is text: a binary has a NUL byte in its
/// beginning, and a key in text form has none anywhere.
const ENOUGH: usize = 256;

/// How much of a text file is read on the machine: more than any bundle of
/// certificates and a key, and a bound on a log that happens to be text.
const TEXT_LIMIT: u64 = 16 * 1024 * 1024;

/// Directories that are the kernel talking rather than the image.
const NOT_THE_IMAGE: &[&str] = &["/proc", "/sys", "/dev", "/run"];

/// What a running machine is *supposed* to have made for itself.
///
/// Master prompt section 25 leaves exactly two things to the first boot, and
/// one of them is this machine's own keys: the image ships none, `sshd` makes a
/// set the first time it starts, and by the time anything asks this question
/// they are there. A claim that failed on them would be a claim that fails on
/// every machine that works.
///
/// Both halves have to match — the directory `sshd` reads them from and the
/// name it gives them — so that neither everything in `/etc/ssh` nor anything
/// called `ssh_host_something` somewhere else is excused.
///
/// ssl-cert's snakeoil key is not among them: no machine makes one (the
/// cryptography standard of 2026-12-13), so one found is a leak like any.
const THE_MACHINES_OWN: &[(&str, &str)] = &[("/etc/ssh", "ssh_host_")];

/// Whether this is a file the machine is supposed to have made for itself:
/// in that directory of the tree being asked about, not in one of the same
/// name further down -- a root filesystem kept inside this one has an
/// `etc/ssh` of its own, and a key there is not this machine's.
fn the_machines_own(root: &Path, path: &Path) -> bool {
    let Some((directory, name)) = path.parent().zip(path.file_name()) else {
        return false;
    };
    THE_MACHINES_OWN.iter().any(|(within, called)| {
        directory == root.join(within.trim_start_matches('/'))
            && name.to_string_lossy().starts_with(called)
    })
}

/// The first file under a directory that looks like private key material,
/// each directory's files looked at in the order of their names and its
/// directories walked after them, in the order of theirs
/// ([`in_walking_order`]): the same file named on every file system.
///
/// A text file is read whole, a binary by its beginning (see
/// [`holds_a_private_key`]). A directory or a file that cannot be read is an
/// answer of its own: what could not be looked at was not seen to hold no
/// key, and a claim about it is not a pass.
fn private_key_under(root: &Path) -> Result<Option<String>, String> {
    let unreadable = |path: &Path, error: std::io::Error| {
        format!(
            "{} could not be looked at: {}",
            path.display(),
            said(&error)
        )
    };
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        if NOT_THE_IMAGE
            .iter()
            .any(|skipped| directory == Path::new(skipped))
        {
            continue;
        }
        let mut listed = Vec::new();
        for entry in std::fs::read_dir(&directory).map_err(|error| unreadable(&directory, error))? {
            let entry = entry.map_err(|error| unreadable(&directory, error))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|error| unreadable(&path, error))?;
            // Regular files alone. A link is followed neither for the walk nor
            // for the read -- one into a directory already being walked is a
            // walk that does not end -- and a pipe, a socket or a device holds
            // no key, and opening a pipe waits for a writer that never comes.
            listed.push((
                entry.file_name(),
                if kind.is_dir() {
                    Listed::Directory
                } else if kind.is_file() {
                    Listed::File
                } else {
                    Listed::Other
                },
            ));
        }
        let (files, directories) = in_walking_order(listed);
        for file in files {
            let path = directory.join(file);
            if the_machines_own(root, &path) {
                continue;
            }
            if holds_a_private_key(&path).map_err(|error| unreadable(&path, error))? {
                return Ok(Some(path.to_string_lossy().into_owned()));
            }
        }
        // The first by name is walked first: the last put on the stack.
        left.extend(
            directories
                .into_iter()
                .rev()
                .map(|walked| directory.join(walked)),
        );
    }
    Ok(None)
}

/// What an entry of a directory is, as the walk for a private key takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Listed {
    /// A directory, walked.
    Directory,
    /// A regular file, looked at.
    File,
    /// Anything else -- a link, a pipe, a socket, a device -- passed over.
    Other,
}

/// A directory's entries, `listed` by name and kind, in the order the walk
/// takes them: its files, to be looked at, and its directories, to be
/// walked after them, each in the order of their names -- the same
/// whatever order the file system listed them in (CONTRIBUTING.md §5d
/// rule 41).
fn in_walking_order(
    listed: Vec<(std::ffi::OsString, Listed)>,
) -> (Vec<std::ffi::OsString>, Vec<std::ffi::OsString>) {
    let mut files = Vec::new();
    let mut directories = Vec::new();
    for (name, kind) in listed {
        match kind {
            Listed::File => files.push(name),
            Listed::Directory => directories.push(name),
            Listed::Other => {}
        }
    }
    files.sort_unstable();
    directories.sort_unstable();
    (files, directories)
}

/// Every regular file under a directory but the `excused` ones and what is
/// under them, in path order: everything a machine runs logs to the journal,
/// so a file anybody keeps a log in is one too many. A directory is no log,
/// and neither is a link -- `README`, which points at systemd's documentation,
/// or a log that is a link to `/dev/null` -- and links are not followed.
fn logs_under(root: &Path, excused: &[&str]) -> Result<Vec<String>, String> {
    let unreadable = |path: &Path, error: std::io::Error| {
        format!(
            "{} could not be looked at: {}",
            path.display(),
            said(&error)
        )
    };
    let excused = |path: &Path| {
        excused
            .iter()
            .any(|excused| path == Path::new(excused) || path.starts_with(excused))
    };
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        let entries =
            std::fs::read_dir(&directory).map_err(|error| unreadable(&directory, error))?;
        for entry in entries {
            let entry = entry.map_err(|error| unreadable(&directory, error))?;
            let path = entry.path();
            if excused(&path) {
                continue;
            }
            let kind = entry
                .file_type()
                .map_err(|error| unreadable(&path, error))?;
            if kind.is_dir() {
                left.push(path);
            } else if kind.is_file() {
                found.push(path.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Whether a file holds a private key in a text form keys are kept in.
///
/// The build's own check, asked again of the running machine: a text file is
/// read whole for a line that opens a key, because in a bundle the key comes
/// after the certificates; a binary is asked about its beginning alone,
/// because a library that reads keys carries the same words as a constant.
fn holds_a_private_key(path: &Path) -> std::io::Result<bool> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut beginning = vec![0u8; ENOUGH];
    let read = file.read(&mut beginning)?;
    beginning.truncate(read);
    if beginning.contains(&0) {
        return Ok(String::from_utf8_lossy(&beginning).contains(PRIVATE_KEY));
    }
    let mut rest = Vec::new();
    file.take(TEXT_LIMIT).read_to_end(&mut rest)?;
    beginning.extend_from_slice(&rest);
    Ok(beginning.split(|byte| *byte == b'\n').any(|line| {
        let line = line.trim_ascii();
        line.starts_with(b"-----BEGIN ") && line.ends_with(PRIVATE_KEY.as_bytes())
    }))
}

/// What a command said, as a failure quotes it: the answer it did give is
/// what tells a wrong needle from a wrong machine.
fn heard(said: &str) -> String {
    match said.trim() {
        "" => "it printed nothing".to_owned(),
        said => shorten(said),
    }
}

/// What a command a claim runs complained of, as its failure says it: the
/// claim's own words -- a script's, written to say why -- kept to a few
/// lines of a report, where the command itself is [`shorten`]ed, since the
/// claims file says it whole; each of its lines after the one before, `; `
/// between them, as the line the daemon says it on is one.
fn complaint(said: &str) -> String {
    let lines: Vec<&str> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    cut(&lines.join("; "), 240)
}

/// A value short enough to put in a line of a report.
pub(crate) fn shorten(value: &str) -> String {
    cut(value, 60)
}

/// `value` to its first `limit` characters, marked as cut where it is.
fn cut(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        return value.to_owned();
    }
    let kept: String = value.chars().take(limit).collect();
    format!("{kept}…")
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_program_talked_to_hears_and_answers_a_line_at_a_time_and_says_how_it_ended() {
        use std::io::{BufRead, Read, Write};
        let mut cat = super::talk_to(&["cat"]).expect("cat started");
        assert!(cat.id() > 0);
        assert_eq!(cat.ended(), None);
        let mut input = cat.input().expect("its standard input");
        let mut output = std::io::BufReader::new(cat.output().expect("its standard output"));
        // Each pipe taken once.
        assert!(cat.input().is_none() && cat.output().is_none());
        let mut errors = cat.errors().expect("its standard error");
        assert!(cat.errors().is_none());
        writeln!(input, "many").expect("told");
        input.flush().expect("told at once");
        let mut line = String::new();
        output.read_line(&mut line).expect("answered");
        assert_eq!(line, "many\n");
        // Its input ended, it ends, and says how.
        drop(input);
        line.clear();
        assert_eq!(output.read_line(&mut line).expect("its end"), 0);
        let until = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
        let ended = loop {
            if let Some(ended) = cat.ended() {
                break ended;
            }
            assert!(std::time::Instant::now() < until, "cat did not end");
            std::thread::yield_now();
        };
        assert_eq!(ended, "exit status: 0");
        let mut complained = String::new();
        errors.read_to_string(&mut complained).expect("read");
        assert_eq!(complained, "");
        // What a program that failed complained of, read once it ended.
        let mut cat = super::talk_to(&["cat", "/nonexistent"]).expect("cat started");
        let mut output = cat.output().expect("its standard output");
        let mut printed = String::new();
        output.read_to_string(&mut printed).expect("its end");
        let mut complained = String::new();
        cat.errors()
            .expect("its standard error")
            .read_to_string(&mut complained)
            .expect("read");
        // Its words are its locale's.
        assert_eq!(printed, "");
        assert!(
            complained.starts_with("cat: /nonexistent: ") && complained.ends_with('\n'),
            "{complained}"
        );
    }

    #[test]
    fn a_list_beneath_a_file_or_a_program_that_is_not_there_says_why() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-answer-unreadable-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join("file");
        std::fs::write(&file, "x").expect("written");
        let beneath = format!("{}/x", file.display());
        let why = super::acl_of(&beneath).expect_err("not a directory");
        assert!(
            why.starts_with(&format!("{beneath}'s access control list cannot be read: "))
                && why.ends_with("(os error 20)"),
            "{why}"
        );
        let nowhere = temporary.path().join("nowhere");
        let program = nowhere.to_str().expect("UTF-8");
        let Err(why) = super::start(&[program]) else {
            panic!("a program that is not there was started");
        };
        assert!(
            why.starts_with(&format!("{program} could not be started: "))
                && why.ends_with("(os error 2)"),
            "{why}"
        );
        let Err(why) = super::talk_to(&[program]) else {
            panic!("a program that is not there was started");
        };
        assert!(
            why.starts_with(&format!("{program} could not be started: "))
                && why.ends_with("(os error 2)"),
            "{why}"
        );
    }

    #[test]
    fn an_access_control_list_is_read_as_getfacl_writes_it() {
        let acl = |entries: &[(u16, u16, u32)]| {
            let mut value = 2u32.to_le_bytes().to_vec();
            for (tag, bits, id) in entries {
                value.extend(tag.to_le_bytes());
                value.extend(bits.to_le_bytes());
                value.extend(id.to_le_bytes());
            }
            value
        };
        let any = u32::MAX;
        assert_eq!(
            super::entries(&acl(&[
                (1, 7, any),
                (2, 6, 4243),
                (4, 5, any),
                (8, 5, 4242),
                (0x10, 5, any),
                (0x20, 0, any)
            ])),
            Some(
                [
                    "user::rwx",
                    "user:4243:rw-",
                    "group::r-x",
                    "group:4242:r-x",
                    "mask::r-x",
                    "other::---"
                ]
                .map(str::to_owned)
                .to_vec()
            )
        );
        assert_eq!(super::entries(b"\x01\0\0\0"), None, "another version");
        assert_eq!(super::entries(&[2, 0, 0, 0, 1]), None, "not whole entries");
        assert_eq!(super::entries(&acl(&[(0x40, 7, any)])), None, "no such tag");
    }

    #[test]
    fn a_path_without_an_access_control_list_holds_no_entry() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-acl-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("file");
        std::fs::write(&path, "x").expect("written");
        let path_said = path.display().to_string();
        let Answer::Failed(why) = about(&claim("file-acl", &[&path_said, "group:adm:r-x"])) else {
            panic!("a file without an access control list holds no entry of one");
        };
        assert!(why.ends_with("has no access control list"), "{why}");
        let _ = std::fs::remove_file(&path);
        let Answer::Failed(why) = about(&claim("file-acl", &[&path_said, "group:adm:r-x"])) else {
            panic!("a path that is not there holds nothing");
        };
        assert!(why.ends_with("is not there"), "{why}");
    }

    use atomos_accounts::Database;
    use proptest::prelude::{Just, Strategy as _, prop_assert_eq, proptest};

    use super::{Answer, Listed, Owner, about, in_walking_order, name_among, shorten};
    use crate::claim::Claim;

    #[test]
    fn an_id_is_named_by_the_first_entry_of_its_database_that_has_it() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\n+::::::\nwww-data:x:33:33::/var/www:/bin/sh\nweb:x:33:33::/:/bin/sh\n";
        assert_eq!(
            name_among(Database::Passwd, passwd, 33).as_deref(),
            Some("www-data")
        );
        assert_eq!(name_among(Database::Passwd, passwd, 34), None);
        let group = "root:x:0:\nwww-data:x:33:\n";
        assert_eq!(
            name_among(Database::Group, group, 33).as_deref(),
            Some("www-data")
        );
        assert_eq!(
            name_among(Database::Group, passwd, 0),
            None,
            "a passwd line is no group"
        );
    }

    #[test]
    fn an_owner_is_judged_by_its_number_or_the_name_the_database_gives_it() {
        let owner = Owner {
            id: 33,
            path: "/srv/www",
            relation: "owned by",
        };
        let passwd =
            "root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n";
        let judged = |contents, wanted| owner.judged(Database::Passwd, contents, wanted);
        assert_eq!(judged(None, "33"), Answer::Ok);
        assert_eq!(
            judged(None, "34"),
            Answer::Failed("/srv/www is owned by 33, not 34".to_owned())
        );
        assert_eq!(judged(Some(passwd), "www-data"), Answer::Ok);
        assert_eq!(
            judged(Some(passwd), "root"),
            Answer::Failed("/srv/www is owned by \"www-data\"".to_owned())
        );
        assert_eq!(
            judged(Some("root:x:0:0:root:/root:/bin/sh\n"), "www-data"),
            Answer::Failed("/srv/www is owned by 33, which /etc/passwd does not name".to_owned())
        );
        assert_eq!(
            judged(None, "www-data"),
            Answer::Failed("/etc/passwd is not readable, so \"www-data\" is a guess".to_owned())
        );
    }

    /// A claim of this kind, with these fields.
    fn claim(kind: &str, fields: &[&str]) -> Claim {
        Claim {
            id: "area:facet".to_owned(),
            live: false,
            origin: "field:1".to_owned(),
            kind: kind.to_owned(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
        }
    }

    /// A directory of one test's own, or a file in one, gone when the test
    /// is.
    struct Scratch {
        directory: tempfile::TempDir,
        path: String,
    }

    impl std::ops::Deref for Scratch {
        type Target = str;

        fn deref(&self) -> &str {
            &self.path
        }
    }

    fn directory(name: &str) -> Scratch {
        let directory = tempfile::Builder::new()
            .prefix(&format!("atomos-testd-{name}-"))
            .tempdir()
            .expect("a directory of the test's own");
        Scratch {
            path: directory.path().to_string_lossy().into_owned(),
            directory,
        }
    }

    /// A file called `name`, with these contents, in a directory of its own.
    fn file(name: &str, contents: &str) -> Scratch {
        let mut scratch = directory(name);
        let path = scratch.directory.path().join(name);
        std::fs::write(&path, contents).expect("a writable temporary directory");
        scratch.path = path.to_string_lossy().into_owned();
        scratch
    }

    #[test]
    fn a_path_is_asked_of_the_filesystem_and_can_fail() {
        // What `test -e` could not do: the claim fails when the path is not
        // there, and when it is there as the wrong kind of thing.
        let path = file("path-is", "x");
        let folder = directory("path-is-a-directory");
        assert_eq!(about(&claim("path-is", &[&path, "anything"])), Answer::Ok);
        assert_eq!(about(&claim("path-is", &[&path, "file"])), Answer::Ok);
        assert_eq!(
            about(&claim("path-is", &[&folder, "directory"])),
            Answer::Ok
        );

        let Answer::Failed(why) = about(&claim("path-is", &[&path, "directory"])) else {
            panic!("a file is not a directory");
        };
        assert!(why.contains("is not a directory"), "{why}");
        let Answer::Failed(why) = about(&claim("path-is", &["/nonexistent/x", "anything"])) else {
            panic!("nothing is not something");
        };
        assert!(why.contains("is not there"), "{why}");
        assert!(
            !matches!(about(&claim("path-is", &[&path, "socket"])), Answer::Ok),
            "a kind this daemon does not know is not a pass"
        );
    }

    #[test]
    fn a_desktop_session_s_claim_is_answered_by_what_the_desktop_reads() {
        // Asked here as every claim is: a page of the manual that is not
        // there fails, said as the desktop's own answer says it.
        assert_eq!(
            about(&claim(
                "manual-page",
                &["/nonexistent/atomos/html/desktop/calculator.html"]
            )),
            Answer::Failed("/nonexistent/atomos/html/desktop/calculator.html is not there".into())
        );
    }

    #[test]
    fn a_disc_claim_is_answered_by_the_disc_s_mount() {
        // Asked here as every claim is: the disc's own answer, never a kind
        // this daemon does not know -- under a directory nothing can be
        // written to, so that nothing is mounted, whoever runs the test.
        let Answer::Failed(why) = about(&claim(crate::disc::KIND, &["/proc/nowhere"])) else {
            panic!("written nowhere");
        };
        assert!(why.contains("disc.iso could not be written"), "{why}");
    }

    /// Requirement M3.150 (`journal`): a journal's claim is asked as every
    /// claim is, by the journal's own answer -- here to fields the line
    /// format does not have (docs/boot/testd.md), so that no journal is
    /// read, whoever runs the test.
    #[test]
    fn a_journal_claim_is_answered_by_the_journal_s_reader() {
        for kind in ["journal", "journal-not"] {
            assert_eq!(
                about(&claim(kind, &["u.service"])),
                Answer::Failed(
                    "a journal claim with 1 field(s): a unit, a severity, an identifier and a \
                     text are asked"
                        .to_owned()
                ),
                "{kind}"
            );
        }
    }

    #[test]
    fn a_file_that_says_what_the_claim_said_it_would() {
        let path = file("contains", "one\ntwo\nthree\n");
        assert_eq!(about(&claim("file-contains", &[&path, "two"])), Answer::Ok);
        assert_eq!(
            about(&claim("file-equals", &[&path, "one\ntwo\nthree"])),
            Answer::Ok
        );
    }

    #[test]
    fn a_file_that_says_something_else_says_what() {
        let path = file("other", "nothing like it\n");
        let Answer::Failed(why) = about(&claim("file-contains", &["/nonexistent", "x"])) else {
            panic!("a file that is not there is a failed claim, not an error");
        };
        assert!(why.contains("is not there"), "{why}");

        // Technique: partition (a file that holds another value). Oracle:
        // the specification's value table -- the contents expected and the
        // contents found, trimmed, apart from why.
        let answer = about(&claim("file-equals", &[&path, "something"]));
        assert_eq!(
            answer,
            Answer::compared(
                false,
                format!("{} holds \"nothing like it\"", &*path),
                "something".to_owned(),
                "nothing like it".to_owned()
            ),
            "and says what it does hold"
        );
        assert_eq!(answer.word(), "failed");
        assert!(answer.fails() && !answer.holds());
        assert_eq!(answer.values(), Some(("something", "nothing like it")));
    }

    #[test]
    fn room_is_compared_with_its_bound_and_said_with_both_values_where_it_fails() {
        // Technique: boundary -- nought and the most bytes there are, on
        // each side of the bound -- and partition of the fields that are no
        // claim. Oracle: the specification: `MemAvailable` in kibibytes,
        // `statvfs(3)`'s available fragments, `at-least` holding at the bytes
        // or more and `less-than` below them; a failure says both values.
        let scratch = directory("room");
        let directory: &str = &scratch;
        let most = u64::MAX.to_string();
        for (kind, fields) in [
            ("memory-available", vec!["0", "at-least"]),
            ("space-available", vec![directory, "0", "at-least"]),
            ("memory-available", vec![most.as_str(), "less-than"]),
        ] {
            assert_eq!(
                about(&claim(kind, &fields)),
                Answer::Ok,
                "{kind} {fields:?}"
            );
        }
        for (kind, fields, expected) in [
            (
                "memory-available",
                vec![most.as_str(), "at-least"],
                format!("at least {most}"),
            ),
            (
                "space-available",
                vec![directory, most.as_str(), "at-least"],
                format!("at least {most}"),
            ),
            (
                "memory-available",
                vec!["0", "less-than"],
                "less than 0".to_owned(),
            ),
        ] {
            let answer = about(&claim(kind, &fields));
            let (said, found) = answer.values().expect("compared");
            assert_eq!(said, expected);
            assert!(found.parse::<u64>().is_ok(), "{found}");
            assert!(answer.fails(), "{answer:?}");
            assert!(answer.detail().ends_with(&format!("bytes, not {expected}")));
        }
        assert_eq!(
            about(&claim("memory-available", &["many", "at-least"])),
            Answer::Failed("\"many\" \"at-least\" are no bytes and bound".to_owned())
        );
        assert_eq!(
            about(&claim("memory-available", &["1", "at-most"])),
            Answer::Failed("\"1\" \"at-most\" are no bytes and bound".to_owned())
        );
        let Answer::Failed(why) = about(&claim(
            "space-available",
            &["/nonexistent/x", "1", "at-least"],
        )) else {
            panic!("a path that is not there is no room");
        };
        assert!(why.starts_with("/nonexistent/x: "), "{why}");
    }

    #[test]
    fn the_memory_available_is_read_in_bytes_from_the_kernel_s_kibibytes() {
        // Technique: partition of what /proc/meminfo may say. Oracle: proc(5):
        // `MemAvailable:` and a number of kibibytes, `kB`.
        assert_eq!(
            super::available_memory("MemTotal:  8 kB\nMemAvailable:    2048 kB\n"),
            Ok(2_097_152)
        );
        for none in [
            "MemTotal: 8 kB\n",
            "MemAvailable: many kB\n",
            "MemAvailable: 2048\n",
        ] {
            assert_eq!(
                super::available_memory(none),
                Err("/proc/meminfo says no MemAvailable in kB".to_owned()),
                "{none}"
            );
        }
    }

    #[test]
    fn each_answer_is_said_on_the_line_the_specification_reads_with_its_values() {
        // Technique: partition -- each speaker, a bare answer and a compared
        // one. Oracle: the specification's answer line, read by its one
        // definition (atomos_test_world::answer).
        use atomos_test_world::answer::{Answer as Line, Speaker, Verdict};
        let claim = claim("file-equals", &["/etc/hostname", "gw01"]);
        let took = std::time::Duration::from_millis(7);
        let compared = Answer::compared(
            false,
            "it holds gw02".to_owned(),
            "gw01".to_owned(),
            "gw02".to_owned(),
        );
        let read = Line::read(&compared.line(Speaker::Machine, &claim, (None, took)))
            .expect("an answer line");
        assert_eq!(
            read,
            Line {
                reason: "it holds gw02".to_owned(),
                took: Some(7),
                expected: Some("gw01".to_owned()),
                found: Some("gw02".to_owned()),
                ..Line::new(Speaker::Machine, Verdict::Failed, "area:facet", "field:1")
            }
        );
        let bare = Line::read(&Answer::Ok.line(Speaker::Prober, &claim, (Some("lan"), took)))
            .expect("an answer line");
        assert_eq!(
            (
                bare.verdict,
                bare.from.as_deref(),
                bare.reason.as_str(),
                bare.found
            ),
            (Verdict::Ok, Some("lan"), "", None)
        );
        for (answer, verdict) in [
            (Answer::Elsewhere("the prober"), Verdict::Elsewhere),
            (Answer::Unbuilt("later".to_owned()), Verdict::Unbuilt),
            (Answer::Measured("3 ms".to_owned()), Verdict::Ok),
            (
                Answer::compared(
                    true,
                    "in 3 ms".to_owned(),
                    "within 5 ms".to_owned(),
                    "3 ms".to_owned(),
                ),
                Verdict::Ok,
            ),
        ] {
            let line = Line::read(&answer.line(Speaker::Machine, &claim, (None, took)))
                .expect("an answer line");
            assert_eq!(line.verdict, verdict, "{answer:?}");
            assert_eq!(line.reason, answer.detail());
        }
    }

    #[test]
    fn a_very_long_value_is_cut_rather_than_printed_whole() {
        let path = file("long", &"x".repeat(500));
        let answer = about(&claim("file-equals", &[&path, "short"]));
        let (why, (_, found)) = (answer.detail(), answer.values().expect("compared"));
        assert!(why.len() < 200, "a report line is a line: {}", why.len());
        assert!(why.contains('…'), "{why}");
        assert_eq!(
            found,
            shorten(&"x".repeat(500)),
            "the value found is cut as well"
        );
        assert_eq!(shorten("short"), "short", "and a short one is untouched");
    }

    #[test]
    fn what_a_command_says_and_what_it_does_not() {
        assert_eq!(
            about(&claim("command-contains", &["atomos", "echo", "atomos"])),
            Answer::Ok
        );
        assert_eq!(
            about(&claim("command-excludes", &["nowhere", "echo", "atomos"])),
            Answer::Ok
        );

        let Answer::Failed(why) = about(&claim("command-contains", &["missing", "echo", "x"]))
        else {
            panic!("the output does not contain it");
        };
        assert!(
            why.contains("echo x"),
            "the command is in the message: {why}"
        );
    }

    #[test]
    fn a_command_that_failed_says_nothing_about_what_it_did_not_print() {
        // `passwd -S` for an account that is not there prints an error, and
        // the error has no `P` in it: excluded, it would have passed.
        let Answer::Failed(why) = about(&claim(
            "command-excludes",
            &["secret", "sh", "-c", "echo boom >&2; exit 3"],
        )) else {
            panic!("a command that failed answered nothing");
        };
        assert!(why.contains("exited with exit status: 3"), "{why}");
        assert_eq!(
            about(&claim(
                "command-excludes",
                &["secret", "echo", "nothing here"]
            )),
            Answer::Ok
        );
    }

    #[test]
    fn a_yes_or_no_is_asked_by_how_the_command_ends() {
        assert_eq!(about(&claim("command-succeeds", &["true"])), Answer::Ok);
        let Answer::Failed(why) =
            about(&claim("command-succeeds", &["sh", "-c", "echo no; exit 1"]))
        else {
            panic!("it did not succeed");
        };
        assert!(why.contains("exited with") && why.contains("no"), "{why}");
        // A long script said by its beginning, and its own words at length:
        // what tells one failure from another.
        let script = format!(
            "{}; echo {} >&2; exit 1",
            ": ".repeat(40),
            "why ".repeat(70)
        );
        let Answer::Failed(why) = about(&claim("command-succeeds", &["sh", "-c", &script])) else {
            panic!("it did not succeed");
        };
        assert!(why.starts_with("sh -c : : "), "{why}");
        let (command, said) = why
            .split_once(" exited with exit status: 1: ")
            .expect("both");
        assert_eq!(command.chars().count(), 61, "{why}");
        assert!(said.starts_with(&"why ".repeat(60)), "{why}");
        assert_eq!(said.chars().count(), 241, "{why}");
        // What it said over several lines, said on the one line of the
        // daemon's answer.
        let Answer::Failed(why) = about(&claim(
            "command-succeeds",
            &[
                "sh",
                "-c",
                "printf 'Job failed.\\n\\n  the fetch was refused\\n' >&2; exit 1",
            ],
        )) else {
            panic!("it did not succeed");
        };
        assert!(
            why.ends_with("exited with exit status: 1: Job failed.; the fetch was refused"),
            "{why}"
        );
        assert!(matches!(
            about(&claim("command-succeeds", &["/nonexistent/program"])),
            Answer::Failed(_)
        ));
    }

    #[test]
    fn a_command_under_a_timeout_of_its_own_is_given_that_long() {
        // An operator's test of five minutes was ended after one: the
        // daemon's own limit came first (Q-186).
        use std::time::Duration;
        assert_eq!(
            super::patience_of(&["timeout", "300", "/bin/bash", "loop.sh"]),
            Duration::from_secs(310)
        );
        assert_eq!(
            super::patience_of(&["sh", "-c", "\"$@\"", "sh", "timeout", "120", "/bin/false"]),
            Duration::from_secs(130),
            "turned round, the timeout inside"
        );
        assert_eq!(
            super::patience_of(&["timeout", "10", "/bin/true"]),
            super::PATIENCE
        );
        assert_eq!(super::patience_of(&["nmcli", "-g", "x"]), super::PATIENCE);
    }

    #[test]
    fn a_command_that_cannot_be_run_is_a_failed_claim_and_says_so() {
        let Answer::Failed(why) = about(&claim("command-contains", &["x", "/nonexistent/program"]))
        else {
            panic!("a claim about a program that is not there is not a pass");
        };
        assert!(why.contains("could not be run"), "{why}");
    }

    #[test]
    fn what_a_command_complained_of_is_no_answer() {
        // An error that names what was asked about -- a profile, an account --
        // is not the answer about it: a needle found there passed a claim
        // about something that was not there.
        let Answer::Failed(why) = about(&claim(
            "command-contains",
            &[
                "office",
                "sh",
                "-c",
                "echo 'no such profile office' >&2; exit 10",
            ],
        )) else {
            panic!("an error naming the needle is not an answer");
        };
        assert!(why.contains("matched"), "{why}");
        assert_eq!(
            about(&claim(
                "command-contains",
                &["system", "sh", "-c", "echo 'id: system-x: no such user' >&2"]
            )),
            Answer::Failed(
                "nothing in the output of sh -c echo 'id: system-x: no such user' >&2 matched \"system\": id: system-x: no such user"
                    .to_owned()
            ),
            "even where the command itself ends well"
        );
    }

    #[test]
    fn a_failure_quotes_the_answer_it_did_get() {
        assert_eq!(
            about(&claim("command-contains", &["na", "echo", "s \"yes\""])),
            Answer::Failed(
                "nothing in the output of echo s \"yes\" matched \"na\": s \"yes\"".to_owned()
            ),
        );
        assert_eq!(
            about(&claim("command-contains", &["na", "true"])),
            Answer::Failed(
                "nothing in the output of true matched \"na\": it printed nothing".to_owned()
            ),
        );
    }

    #[test]
    fn a_link_that_points_where_it_should() {
        let target = file("link-target", "x");
        let path = target.directory.path().join("link");
        std::os::unix::fs::symlink(&*target, &path).expect("a symbolic link");
        let path = path.to_string_lossy().into_owned();

        assert_eq!(
            about(&claim("symlink-ends-with", &[&path, "link-target"])),
            Answer::Ok
        );
        let Answer::Failed(why) = about(&claim("symlink-ends-with", &[&path, "somewhere/else"]))
        else {
            panic!("it does not point there");
        };
        assert!(why.contains("points at"), "{why}");

        let plain = file("not-a-link", "x");
        assert!(matches!(
            about(&claim("symlink-ends-with", &[&plain, "x"])),
            Answer::Failed(_)
        ));
    }

    #[test]
    fn a_mode_that_is_not_the_one_claimed_says_the_one_it_is() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = file("mode", "x");
        std::fs::set_permissions(&*path, std::fs::Permissions::from_mode(0o640))
            .expect("a settable mode");

        assert_eq!(about(&claim("file-mode", &[&path, "640"])), Answer::Ok);
        let Answer::Failed(why) = about(&claim("file-mode", &[&path, "644"])) else {
            panic!("it is not 644");
        };
        assert!(why.ends_with("640"), "{why}");
    }

    #[test]
    fn an_owner_is_looked_up_where_the_names_are() {
        // This test runs as whoever runs it, so what is asserted is the
        // lookup rather than a particular name: the file belongs to somebody,
        // and claiming it belongs to root is wrong unless it does.
        let path = file("owner", "x");
        let Answer::Failed(why) = about(&claim("file-owner", &[&path, "definitely_not_a_user"]))
        else {
            panic!("nobody is called that");
        };
        assert!(
            why.contains("owned by") || why.contains("does not name"),
            "{why}"
        );
    }

    #[test]
    fn an_owner_given_as_a_number_is_compared_as_one() {
        // The build takes a numeric owner as it is, so the claim has to as
        // well: looked up as a name, 33 would be "www-data" and never "33".
        use std::os::unix::fs::MetadataExt as _;
        let path = file("numeric", "x");
        let metadata = std::fs::metadata(&*path).expect("there");
        let (uid, gid) = (metadata.uid().to_string(), metadata.gid().to_string());

        assert_eq!(about(&claim("file-owner", &[&path, &uid])), Answer::Ok);
        assert_eq!(about(&claim("file-group", &[&path, &gid])), Answer::Ok);
        let other = (metadata.uid() + 1).to_string();
        let Answer::Failed(why) = about(&claim("file-owner", &[&path, &other])) else {
            panic!("it is not owned by {other}");
        };
        assert!(why.ends_with(&format!("{uid}, not {other}")), "{why}");
    }

    #[test]
    fn a_private_key_under_the_directory_is_found_and_named() {
        let root = directory("keys");
        let deeper = root.directory.path().join("deeper");
        std::fs::create_dir_all(&deeper).expect("a writable temporary directory");
        let key = deeper.join("id_ed25519");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nnot really\n")
            .expect("a writable file");

        let Answer::Failed(why) = about(&claim("no-private-keys", &[&root])) else {
            panic!("there is one, two directories down");
        };
        assert!(why.contains("id_ed25519"), "and it says which file: {why}");

        std::fs::remove_file(&key).expect("it goes again");
        assert_eq!(about(&claim("no-private-keys", &[&root])), Answer::Ok);

        // Two: the first by name is said ([`in_walking_order`]).
        for name in ["id_b", "id_a"] {
            std::fs::write(deeper.join(name), "-----BEGIN PRIVATE KEY-----\n")
                .expect("a writable file");
        }
        let Answer::Failed(why) = about(&claim("no-private-keys", &[&root])) else {
            panic!("there are two");
        };
        assert!(why.contains("id_a") && !why.contains("id_b"), "{why}");
    }

    proptest! {
        #[test]
        fn a_directory_is_walked_the_same_in_every_order_listed(
            (listed, shuffled) in proptest::collection::btree_map(
                "[a-z_.]{1,6}",
                proptest::sample::select(vec![Listed::Directory, Listed::File, Listed::Other]),
                0..12,
            )
            .prop_flat_map(|listed| {
                let listed: Vec<(std::ffi::OsString, Listed)> =
                    listed.into_iter().map(|(name, kind)| (name.into(), kind)).collect();
                (Just(listed.clone()), Just(listed).prop_shuffle())
            })
        ) {
            let walked = in_walking_order(shuffled);
            // The files by name, then the directories by name; nothing else.
            let of = |wanted: Listed| -> Vec<std::ffi::OsString> {
                listed
                    .iter()
                    .filter(|(_, kind)| *kind == wanted)
                    .map(|(name, _)| name.clone())
                    .collect()
            };
            prop_assert_eq!(walked, (of(Listed::File), of(Listed::Directory)));
        }
    }

    #[test]
    fn a_log_file_of_its_own_is_found_and_named_and_the_journal_is_not_one() {
        // What a machine looks like that keeps to the rule: the journal's
        // files under its own directory, a link to the documentation, a log
        // that is a link to /dev/null, directories a package made and nothing
        // writes into.
        let root = directory("logs");
        let log = |path: &str| root.directory.path().join(path);
        for directory in ["journal/0123", "apt", "runit/ssh"] {
            std::fs::create_dir_all(log(directory)).expect("a writable temporary directory");
        }
        std::fs::write(log("journal/0123/system.journal"), "LPKSHHRH").expect("written");
        std::os::unix::fs::symlink("/dev/null", log("dpkg.log")).expect("linked");
        std::os::unix::fs::symlink("../doc/README.logs", log("README")).expect("linked");
        let journal = log("journal");
        let journal = journal.to_string_lossy();
        assert_eq!(
            about(&claim("no-log-files", &[&root, &journal])),
            Answer::Ok
        );

        // A file of anybody's own, at the top or two directories down, empty
        // or not, is found -- every one of them, in order, three by name.
        for path in ["syslog", "apt/history.log", "runit/ssh/current", "wtmp"] {
            std::fs::write(log(path), "").expect("written");
        }
        let Answer::Failed(why) = about(&claim("no-log-files", &[&root, &journal])) else {
            panic!("four files of their own are four too many");
        };
        assert!(
            why.starts_with(&format!(
                "{0}/apt/history.log, {0}/runit/ssh/current, {0}/syslog, and 1 more",
                root.path
            )),
            "{why}"
        );
        assert!(
            why.ends_with(": a file of its own beside the journal"),
            "{why}"
        );

        // And one excused by name is excused, without the rest going with it.
        let wtmp = log("wtmp");
        let wtmp = wtmp.to_string_lossy();
        let Answer::Failed(why) = about(&claim("no-log-files", &[&root, &journal, &wtmp])) else {
            panic!("three are still three too many");
        };
        assert!(!why.contains("wtmp") && !why.contains("more"), "{why}");
    }

    #[test]
    fn a_log_directory_that_cannot_be_looked_at_is_not_a_pass() {
        let Answer::Failed(why) = about(&claim("no-log-files", &["/nowhere/at/all"])) else {
            panic!("what is not there was not seen to hold no log");
        };
        assert!(why.contains("could not be looked at"), "{why}");
    }

    #[test]
    fn the_host_key_this_machine_made_for_itself_is_not_a_leak() {
        // The claim would otherwise fail on every machine that works: the image
        // ships no host key, `sshd` makes one the first time it starts, and by
        // the time anything asks, it is there (master prompt section 25).
        let scratch = directory("hostkey");
        let root = scratch.directory.path().to_path_buf();
        let ssh = root.join("etc/ssh");
        std::fs::create_dir_all(&ssh).expect("a writable temporary directory");
        let host = ssh.join("ssh_host_ed25519_key");
        std::fs::write(&host, "-----BEGIN OPENSSH PRIVATE KEY-----\nmade here\n")
            .expect("a writable file");

        assert_eq!(
            super::private_key_under(&root),
            Ok(None),
            "a host key in /etc/ssh is what a machine that works looks like"
        );

        // And the same file under another name is still found: what is excused
        // is the host key, not the directory.
        let other = ssh.join("service.key");
        std::fs::write(&other, "-----BEGIN PRIVATE KEY-----\nsomething else\n")
            .expect("a writable file");
        let found = super::private_key_under(&root)
            .expect("readable")
            .expect("the other key is found");
        assert!(found.ends_with("service.key"), "{found}");
    }

    #[test]
    fn a_snakeoil_key_is_a_leak_like_any_other() {
        // No machine makes one (the cryptography standard of 2026-12-13):
        // found where ssl-cert would have put it, it is found, and named.
        let scratch = directory("snakeoil");
        let root = scratch.directory.path().to_path_buf();
        let private = root.join("etc/ssl/private");
        std::fs::create_dir_all(&private).expect("a writable temporary directory");
        std::fs::write(
            private.join("ssl-cert-snakeoil.key"),
            "-----BEGIN PRIVATE KEY-----\nmade here\n",
        )
        .expect("a writable file");
        let found = super::private_key_under(&root)
            .expect("readable")
            .expect("the snakeoil key is found");
        assert!(found.ends_with("ssl-cert-snakeoil.key"), "{found}");
    }

    #[test]
    fn what_cannot_be_looked_at_is_not_a_pass() {
        // A root that is not there, or is a file rather than a directory, was
        // seen to hold no key by nobody.
        for root in ["/nonexistent/root", "/etc/hostname"] {
            let Answer::Failed(why) = about(&claim("no-private-keys", &[root])) else {
                panic!("{root} could not be looked in");
            };
            assert!(why.contains("could not be looked at"), "{why}");
        }
    }

    #[test]
    fn a_host_key_in_a_root_filesystem_kept_inside_this_one_is_not_excused() {
        // The machine's own keys are the ones in its own /etc/ssh; a tree
        // kept inside it has an etc/ssh of its own, and a key there was put
        // there by something.
        let scratch = directory("nested-hostkey");
        let nested = scratch.directory.path().join("var/lib/machines/c/etc/ssh");
        std::fs::create_dir_all(&nested).expect("a writable temporary directory");
        std::fs::write(
            nested.join("ssh_host_ed25519_key"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nshipped\n",
        )
        .expect("a writable file");
        let found = super::private_key_under(scratch.directory.path())
            .expect("readable")
            .expect("a key that is not this machine's");
        assert!(found.contains("var/lib/machines"), "{found}");
    }

    #[test]
    fn a_pipe_in_the_walk_is_passed_rather_than_waited_on() {
        // Opening a pipe waits for a writer; one under the root would have
        // held the daemon until it was killed, with no summary.
        let scratch = directory("pipe");
        let made = atomos_testkit::run::command("mkfifo")
            .arg(scratch.directory.path().join("a-pipe"))
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        assert_eq!(super::private_key_under(scratch.directory.path()), Ok(None));
    }

    #[test]
    fn a_command_that_does_not_answer_is_stopped_and_named() {
        let started = std::time::Instant::now();
        let why = super::output_within(&["sleep", "30"], std::time::Duration::from_secs(1))
            .expect_err("it does not finish in time");
        assert!(
            why.contains("sleep 30 did not answer within 1 seconds"),
            "{why}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn an_absence_is_not_shown_by_a_journal_read_that_left_a_file_out_every_time() {
        // Nothing printed, a file skipped each time: the claim that a line
        // is absent fails, saying why; the claim that one is present holds
        // where the reads found it all the same.
        let (_directory, journalctl) = crate::journal::tests::counting(
            "journalctl",
            "echo 'present'; echo 'An error was encountered while opening journal file or \
             directory /run/log/journal/x, ignoring file: Permission denied' >&2",
        );
        let absent = super::about_a_command("command-excludes", &["absent", &journalctl])
            .expect("a claim about a command");
        let super::Answer::Failed(why) = absent else {
            panic!("an absence held on an incomplete read: {absent:?}")
        };
        assert!(
            why.contains("left a journal file out in each of its 3 reads"),
            "{why}"
        );
        let present = super::about_a_command("command-contains", &["present", &journalctl])
            .expect("a claim about a command");
        assert!(matches!(present, super::Answer::Ok), "{present:?}");
    }

    #[test]
    fn a_key_after_its_certificates_is_found_and_the_words_alone_are_not() {
        // The build's rule, asked again on the machine: a bundle with the key
        // last is a key; a library carrying the words as a constant, and a
        // script that looks for them, are not.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-bundle-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let mut library = b"\x7fELF\x02\x01\x01\x00".to_vec();
        library.extend_from_slice(&[0; 1024]);
        library.extend_from_slice(b"\x00-----BEGIN PRIVATE KEY-----\x00");
        std::fs::write(root.join("libcrypto.so.3"), library).expect("written");
        std::fs::write(
            root.join("check-keys"),
            "#!/bin/sh\ngrep -q -- '-----BEGIN PRIVATE KEY-----' \"$1\"\n",
        )
        .expect("written");
        assert_eq!(super::private_key_under(root), Ok(None));

        let certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        std::fs::write(
            root.join("site.pem"),
            format!(
                "{}-----BEGIN PRIVATE KEY-----\nBBBB\n",
                certificate.repeat(8)
            ),
        )
        .expect("written");
        let found = super::private_key_under(root)
            .expect("readable")
            .expect("the bundle's key is found");
        assert!(found.ends_with("site.pem"), "{found}");
    }

    #[test]
    fn the_machine_s_zone_is_asked_without_the_caller_s() {
        let named = |zone| {
            super::dated(zone)
                .get_envs()
                .map(|(key, value)| (key.to_owned(), value.map(ToOwned::to_owned)))
                .collect::<Vec<_>>()
        };
        assert_eq!(named(None), [("TZ".into(), None)]);
        assert_eq!(
            named(Some("Pacific/Kiritimati")),
            [("TZ".into(), Some("Pacific/Kiritimati".into()))]
        );
    }

    #[test]
    fn the_zone_this_machine_is_in_is_asked_of_the_c_library() {
        // Whatever zone the machine running this test is in, it is in *that*
        // one and not in another: the answer is a comparison rather than a
        // table, so the test needs no fixture and is right in every season.
        let here = std::fs::read_link("/etc/localtime")
            .map_or_default(|target| target.to_string_lossy().into_owned());
        let mine = here.split("zoneinfo/").nth(1).unwrap_or("UTC").to_owned();

        assert_eq!(about(&claim("timezone", &[&mine])), Answer::Ok, "{mine}");

        // And somewhere else is somewhere else. Kiritimati is fourteen hours
        // ahead of UTC, so no machine anywhere agrees with it and with its own
        // zone at once -- unless it is there, which is why the machine's own
        // zone is excluded rather than assumed.
        let elsewhere = if mine == "Pacific/Kiritimati" {
            "Pacific/Niue"
        } else {
            "Pacific/Kiritimati"
        };
        let Answer::Failed(why) = about(&claim("timezone", &[elsewhere])) else {
            panic!("this machine is not in {elsewhere}");
        };
        assert!(why.contains(elsewhere), "{why}");
    }

    #[test]
    fn the_console_holds_the_layout_where_it_holds_the_compiled_keymap() {
        use super::keymap_held;

        let directory = directory("held");
        let at = std::path::Path::new(&*directory);
        let console = at.join("console");
        let console_said = console.to_string_lossy().into_owned();
        let held = |argv: &[&str]| keymap_held("de", at, argv);
        let Answer::Failed(why) = held(&["true"]) else {
            panic!("no compiled keymap to compare with");
        };
        assert!(
            why.ends_with("holds no one keymap the build compiled for de"),
            "{why}"
        );
        // Not a gzip file: zcat fails, and says so.
        let cache = at.join("cached_UTF-8_del.kmap.gz");
        std::fs::write(&cache, "keycode 16 = +U+0071\n").expect("written");
        let Answer::Failed(why) = held(&["true"]) else {
            panic!("a cache that cannot be read compares with nothing");
        };
        assert!(why.contains("could not be read"), "{why}");
        std::fs::write(at.join("cached_UTF-8_del.kmap"), "keycode 16 = +U+0071\n")
            .expect("written");
        let gzipped = atomos_testkit::run::command("gzip")
            .args(["-f", "-n"])
            .arg(at.join("cached_UTF-8_del.kmap"))
            .status()
            .expect("gzip runs");
        assert!(gzipped.success());
        let Answer::Failed(why) = held(&["false"]) else {
            panic!("a console that cannot be read holds nothing");
        };
        assert!(why.starts_with("the console could not be read: "), "{why}");
        let Answer::Failed(why) = held(&["/nonexistent/dumpkeys"]) else {
            panic!("a console that cannot be read holds nothing");
        };
        assert!(why.starts_with("the console could not be read: "), "{why}");
        // The kernel's own encoding of a letter, as `dumpkeys` prints it.
        std::fs::write(&console, "keycode 16 = +0x0b71\n").expect("written");
        assert_eq!(held(&["cat", &console_said]), Answer::Ok);
        std::fs::write(&console, "keycode 16 = +0x0b61\n").expect("written");
        let Answer::Failed(why) = held(&["cat", &console_said]) else {
            panic!("another layout is not this one");
        };
        assert!(
            why.starts_with("the console is holding another layout"),
            "{why}"
        );
    }

    #[test]
    fn the_compiled_keymap_is_the_one_cache_of_a_keymap_there() {
        use super::compiled_keymap;

        let directory = directory("keymap");
        let at = std::path::Path::new(&*directory);
        assert_eq!(compiled_keymap(&at.join("absent")), None, "no directory");
        std::fs::write(at.join("cached_setup_font.sh"), "").expect("written");
        std::fs::write(at.join("remap.kmap.gz"), "").expect("written");
        assert_eq!(compiled_keymap(at), None, "no cache of a keymap");
        std::fs::write(at.join("cached_UTF-8_del.kmap.gz"), "").expect("written");
        assert_eq!(
            compiled_keymap(at),
            Some(at.join("cached_UTF-8_del.kmap.gz"))
        );
        std::fs::write(at.join("cached_ISO-8859-15_del.kmap.gz"), "").expect("written");
        assert_eq!(compiled_keymap(at), None, "two to choose between");
    }

    #[test]
    fn a_keymap_is_read_as_the_character_each_key_plainly_makes() {
        use super::characters;

        // Both dialects, and everything that is not a character.
        // Both dialects, as the two tools print them -- a letter with a `+`
        // in front -- and everything that is not a character.
        let printed = "keymaps 0-127\n\
                       keycode   1 = 0xf01b\n\
                       keycode  21 = +0x0b7a         +0x0b5a\n\
                       keycode  16 = +U+0071 +U+0051 Control_q\n\
                       keycode   2 = 0x0031          0x0021\n\
                       \tkeycode  12 = U+00DF          U+003F\n\
                       keycode  44 = y\n\
                       keycode  nonsense = 0x0078\n\
                       keycode 200 =\n\
                       something else entirely\n";
        let read = characters(printed);

        assert_eq!(read[&21], 0x7a, "a letter, the plain column");
        assert_eq!(read[&16], 0x71, "and a letter as ckbcomp writes it");
        assert_eq!(read[&2], 0x31, "a key that is not a letter");
        assert_eq!(read[&12], 0xdf, "and the other dialect, however indented");
        assert_eq!(
            read.len(),
            4,
            "a function key, a name, a keycode that is not a number and an empty \
             binding are none of them a layout's business: {read:?}"
        );
    }

    #[test]
    fn what_this_machine_cannot_answer_is_named_rather_than_passed() {
        for kind in [
            "port-open",
            "port-closed",
            "echo-answered",
            "echo-unanswered",
            "routes",
            "no-route",
            "forwards-port",
            "echoed",
            "not-echoed",
            "resolves",
            "resolves-not",
            "http",
            "http-not",
            "http-node",
            "http-node-not",
            "tls",
            "tls-not",
            "clocked",
            "not-clocked",
            "leased",
            "not-leased",
            "apart",
            "name-refused",
            "name-held",
            "exposed",
            "exposed-not",
            "encrypted",
            "encrypted-not",
            "latency",
            "latency-not",
            "synproxied",
            "window-scaled",
            "unspoofed",
            "bogon-refused",
            "dhcp-flood-withstood",
            "reflected",
            "reflected-under-flood",
            "answered-afar",
            "audited",
            "audited-not",
            "ssh-audited",
            "tls-audited",
            "joined",
            "joined-out",
            "kept",
            "logs-in",
            "answers-for",
            "answers-not-for",
            "reached-apart",
            "file-matches-source",
            "mode-from-source",
            "tree-matches-source",
            "artefact",
        ] {
            let Answer::Elsewhere(who) = about(&claim(kind, &["a", "b"])) else {
                panic!("{kind} is not a question for the machine itself");
            };
            assert!(!who.is_empty(), "and it says whose question it is");
        }
    }

    #[test]
    fn a_claim_about_what_is_not_built_is_asked_and_is_never_a_failure() {
        // Where it holds, it holds; where it does not, the claim says why.
        let there = file("unbuilt-there", "x");
        let holding = claim("unbuilt", &["the reason", "path-is", &there, "anything"]);
        assert_eq!(about(&holding), Answer::Ok);
        let missing = claim(
            "unbuilt",
            &[
                "the unit is Q-149's to decide",
                "path-is",
                "/nowhere/at/all",
                "file",
            ],
        );
        assert_eq!(
            about(&missing),
            Answer::Unbuilt("the unit is Q-149's to decide".to_owned())
        );
        // A kind that compares, by whether it holds: not built where it
        // does not, its values with it -- never failed.
        let room = claim("unbuilt", &["why", "memory-available", "0", "at-least"]);
        assert_eq!(about(&room), Answer::Ok);
        let cramped = claim("unbuilt", &["why", "memory-available", "1", "less-than"]);
        assert_eq!(about(&cramped), Answer::Unbuilt("why".to_owned()));
        // And one with nothing inside it is a claim the two halves disagree
        // about.
        assert!(matches!(
            about(&claim("unbuilt", &["why"])),
            Answer::Failed(_)
        ));
    }

    #[test]
    fn a_kind_this_daemon_has_never_heard_of_is_not_quietly_ignored() {
        // Which is what the two halves disagreeing about the format looks
        // like, and it is worth seeing.
        let Answer::Failed(why) = about(&claim("something-new", &["a"])) else {
            panic!("an unknown kind is not a pass");
        };
        assert!(why.contains("does not understand"), "{why}");

        // The right kind with the wrong number of fields is the same thing.
        assert!(matches!(
            about(&claim("file-contains", &["only-a-path"])),
            Answer::Failed(_)
        ));
    }

    /// What a clock makes of a request.
    type Answering = fn(&[u8]) -> Vec<u8>;

    /// A clock on this machine that answers one request the way `answer`
    /// makes of it.
    fn a_clock(answer: Answering) -> std::net::SocketAddrV4 {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
        let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
            panic!("bound to an IPv4 address");
        };
        std::thread::spawn(move || {
            let mut request = [0_u8; 512];
            if let Ok((length, from)) = socket.recv_from(&mut request) {
                let _ = socket.send_to(&answer(&request[..length]), from);
            }
        });
        at
    }

    /// A server's answer: mode 4, the request's transmit time as its origin,
    /// and a leap indicator that says it is not synchronised yet.
    fn served(request: &[u8]) -> Vec<u8> {
        let mut answer = vec![0_u8; 48];
        answer[0] = 0xe4;
        answer[24..32].copy_from_slice(&request[40..48]);
        answer
    }

    #[test]
    fn a_clock_answers_when_it_answers_this_request_synchronised_or_not() {
        assert_eq!(super::asked_for_the_time(a_clock(served)), Ok(()));
    }

    #[test]
    fn only_a_server_s_answer_to_this_request_is_an_answer() {
        let answers: [(Answering, &str); 3] = [
            (
                |request| {
                    let mut answer = served(request);
                    answer[0] = 0x23;
                    answer
                },
                "in mode 3",
            ),
            (|request| served(request)[..47].to_vec(), "47 bytes"),
            (
                |request| {
                    let mut answer = served(request);
                    answer[31] ^= 1;
                    answer
                },
                "not this request",
            ),
        ];
        for (answer, why) in answers {
            let refused = super::asked_for_the_time(a_clock(answer)).expect_err(why);
            assert!(refused.contains(why), "{refused:?}");
        }
    }

    #[test]
    fn a_clock_that_is_not_there_does_not_answer() {
        // A port that was bound and given back: nobody listens there.
        let at = {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
            let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
                panic!("bound to an IPv4 address");
            };
            at
        };
        let why = super::asked_for_the_time(at).expect_err("nobody is there");
        assert!(why.contains("no answer"), "{why}");
    }

    #[test]
    fn a_clock_is_asked_at_an_address() {
        let Answer::Failed(why) = about(&claim("ntp-answers", &["clock.example"])) else {
            panic!("a name is not an address");
        };
        assert!(why.contains("not an address"), "{why}");
        // At one, it is asked: whatever this machine's port 123 says, the
        // claim is understood.
        let answer = about(&claim("ntp-answers", &["127.0.0.1"]));
        assert!(
            !answer.detail().contains("does not understand") && answer.word() != "elsewhere",
            "{answer:?}"
        );
    }

    #[test]
    fn the_ingress_program_is_asked_of_the_kernel_through_its_own_module() {
        // On a machine with no image's object, which this is, a failure
        // that names it.
        let Answer::Failed(why) = about(&claim("xdp-verdicts", &[])) else {
            panic!("a failure");
        };
        assert!(why.contains("/usr/lib/atomos/xdp/ingress.o"), "{why}");
    }

    #[test]
    fn the_word_and_the_detail_are_what_the_report_prints() {
        assert_eq!(Answer::Ok.word(), "ok");
        assert_eq!(Answer::Ok.detail(), "");
        let measured = Answer::Measured("38 ns".to_owned());
        assert_eq!((measured.word(), measured.detail()), ("ok", "38 ns"));
        assert!(measured.holds() && Answer::Ok.holds());
        assert!(!Answer::Failed(String::new()).holds());
        assert_eq!(Answer::Failed("why".to_owned()).word(), "failed");
        assert_eq!(Answer::Failed("why".to_owned()).detail(), "why");
        assert_eq!(Answer::Elsewhere("who").word(), "elsewhere");
        assert_eq!(Answer::Elsewhere("who").detail(), "who");
    }

    #[test]
    fn the_machine_id_is_kept_where_atomos_init_said_it_kept_it_and_nowhere_else() {
        use super::kept_as_said;
        let id = "4f1c2b8a9e7d4c3b8a1f2e3d4c5b6a79";
        // As journald shows it, its identifier taken off -- and as the
        // console shows it, with it.
        let kept = format!("the machine ID is {id}, kept on vda1\n");
        assert_eq!(kept_as_said(&kept, id), Answer::Ok);
        let console = format!("atomos-init: the machine ID is {id}, kept on vda1\n");
        assert_eq!(kept_as_said(&console, id), Answer::Ok);
        let made = format!("atomos-init: the machine ID is {id}, made now and kept on vda1\n");
        assert_eq!(kept_as_said(&made, id), Answer::Ok);
        // A class's device says its name after the ID, which is no word of
        // the ID's keeping (Q-273).
        let named = format!(
            "{made}atomos-init: the host name is desk-4f1c2b8a: the class's, with the first \
             digits of its ID\n"
        );
        assert_eq!(kept_as_said(&named, id), Answer::Ok);

        // Its negative counterparts: another ID than the one kept, one made
        // for this boot alone, and nothing said at all.
        let Answer::Failed(why) = kept_as_said(&kept, "0123456789abcdef0123456789abcdef") else {
            panic!("another ID passed");
        };
        assert!(why.contains(id) && why.contains("runs with"), "{why}");
        let this_boot = "atomos-init: the machine ID is made for this boot, because it could not \
                         be kept on the ESP: no partition\n";
        let Answer::Failed(why) = kept_as_said(this_boot, id) else {
            panic!("an ID made for this boot passed");
        };
        assert!(why.contains("could not be kept"), "{why}");
        let no_disk = "atomos-init: booted from no disk, so the machine ID is made for this boot\n";
        assert!(matches!(kept_as_said(no_disk, id), Answer::Failed(_)));
        let Answer::Failed(why) = kept_as_said("", id) else {
            panic!("silence passed");
        };
        assert!(why.contains("said nothing"), "{why}");
    }

    #[test]
    fn the_machine_id_is_read_from_its_own_line_and_never_from_the_host_id_line() {
        use super::kept_as_said;
        let id = "4f1c2b8a9e7d4c3b8a1f2e3d4c5b6a79";
        let kept = format!("atomos-init: the machine ID is {id}, kept on vda1\n");
        // Both lines, in the order atomos-init says them: the host ID's
        // comes last, and names the machine ID as what it is taken from.
        let hostid = "atomos-init: the host ID is 4c5b6a79, of the machine ID\n";
        assert_eq!(kept_as_said(&format!("{kept}{hostid}"), id), Answer::Ok);
        let no_hostid =
            "atomos-init: no host ID, as the machine ID is made by systemd for this boot\n";
        assert_eq!(kept_as_said(&format!("{kept}{no_hostid}"), id), Answer::Ok);
        // Each line alone: the machine ID's is the answer, and the host ID's
        // says nothing of the machine ID's keeping.
        assert_eq!(kept_as_said(&kept, id), Answer::Ok);
        for alone in [hostid, no_hostid] {
            let Answer::Failed(why) = kept_as_said(alone, id) else {
                panic!("the host ID's line alone passed: {alone}");
            };
            assert_eq!(why, "atomos-init said nothing of the machine ID", "{alone}");
        }
    }
}
