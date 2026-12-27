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

use atomos_accounts::Database;
use atomos_error::said;
use atomos_test_world::claim::{Check, Claim, PathKind};

use running::{dated, output_of};

pub(crate) use atomos_test_world::patience::{PATIENCE, patience_of};
pub(crate) use running::{
    Ran, Running, WEIGHED, output_within, ran_once, start, talk_to, weighed_run, weighing,
};

mod attack;
mod command;
mod password;
mod running;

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
    /// Not judged, and why: what it is judged by was not there -- the
    /// machine as an attack needs it, after one whose units outlived their
    /// kill -- so that it neither holds nor fails. Never a pass.
    Unjudged(String),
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
            Self::Unjudged(_) => "unjudged",
        }
    }

    /// Whether the machine agrees.
    pub(crate) fn holds(&self) -> bool {
        match self {
            Self::Ok | Self::Measured(_) => true,
            Self::Compared(compared) => compared.holds,
            Self::Failed(_) | Self::Elsewhere(_) | Self::Unbuilt(_) | Self::Unjudged(_) => false,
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
            Self::Failed(why) | Self::Unbuilt(why) | Self::Unjudged(why) | Self::Measured(why) => {
                why
            }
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
            | Self::Unbuilt(_)
            | Self::Unjudged(_) => None,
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
            "unjudged" => answer::Verdict::Unjudged,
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

/// Ask the machine about one claim: every kind matched, so that one this
/// daemon does not answer cannot be forgotten -- it answers it, or says
/// whose it is.
pub(crate) fn about(claim: &Claim) -> Answer {
    about_check(&claim.check)
}

/// Ask the machine about `check`.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per kind, exhaustive, so that a kind added and not answered here is a \
              compile error"
)]
pub(crate) fn about_check(check: &Check) -> Answer {
    match check {
        // A claim about something not built yet is asked all the same: where
        // it holds it holds, and where it does not it is not built, not
        // failed.
        Check::Unbuilt { why, claim } => {
            if about_check(claim).holds() {
                Answer::Ok
            } else {
                Answer::Unbuilt(why.clone())
            }
        }
        Check::Attack { takes, argv } => attack::attacked(*takes, argv, crate::quorum::kept),
        Check::FileEquals { path, content } => file_equals(path, content),
        Check::FileContains { path, needle } => file_contains(path, needle),
        Check::PathIs { path, kind } => path_is(path, *kind),
        Check::SymlinkTargetEndsWith { path, suffix } => symlink_ends_with(path, suffix),
        Check::FileMode { path, bits } => match mode(path) {
            None => missing(path),
            Some(found) if found == *bits => Answer::Ok,
            Some(found) => Answer::Failed(format!("{path} is {found:o}")),
        },
        Check::FileOwner { path, owner } => match owner_of(path) {
            None => missing(path),
            Some((uid, _)) => named(uid, Database::Passwd, owner, path, "owned by"),
        },
        Check::FileAcl { path, entry } => acl_holds(path, entry),
        Check::PasswordLocked { account } => password::locked(Path::new(password::SHADOW), account),
        Check::FileGroup { path, group } => match owner_of(path) {
            None => missing(path),
            Some((_, gid)) => named(gid, Database::Group, group, path, "in group"),
        },
        Check::NoPrivateKeyMaterial { root, own } => {
            match private_key_under(Path::new(root), &words(own)) {
                Ok(Some(found)) => Answer::Failed(format!("{found} looks like a private key")),
                Ok(None) => Answer::Ok,
                // What could not be looked at is not something that was seen
                // to hold no key.
                Err(why) => Answer::Failed(why),
            }
        }
        Check::NoLogFiles { root, excused } => no_log_files(root, &words(excused)),
        Check::TimeZoneIs { zone } => in_this_zone(zone),
        Check::ConsoleKeymapIs { layout } => console_holds(layout),
        Check::MachineIdKept => id_kept(),
        Check::CommandSucceeds { argv } => command::succeeded(argv),
        Check::CommandRefused { argv, needle } => refused(needle, &words(argv)),
        Check::CommandOutputContains { argv, needle } => command_says(&words(argv), needle, true),
        Check::CommandOutputExcludes { argv, needle } => command_says(&words(argv), needle, false),
        Check::MemoryAvailable { bytes, at_least } => room(
            "the memory available",
            (*bytes, *at_least),
            memory_said(&read("/proc/meminfo").unwrap_or_default(), "MemAvailable"),
        ),
        Check::SpaceAvailable {
            path,
            bytes,
            at_least,
        } => room(
            &format!("the space free at {path}"),
            (*bytes, *at_least),
            atomos_syscall::fs::statvfs(path.as_str())
                .map(|room| room.f_bavail.saturating_mul(room.f_frsize))
                .map_err(|error| format!("{path}: {}", said(&error))),
        ),
        Check::ArcLimits { share } => crate::arc::about(*share),
        Check::ClockAnswers { address } => clock_answers(address),
        Check::Logged(asked) => crate::journal::about(asked),
        Check::IngressVerdicts => crate::ingress::xdp_verdicts(),
        Check::IngressAttached { interface } => crate::ingress::xdp_attached(interface),
        Check::IngressJudged {
            interface,
            number,
            vlan,
        } => crate::ingress::xdp_judged(interface, *number, *vlan),
        Check::IngressServed { interface } => crate::ingress::xdp_served(interface),
        Check::DhcpHeldBack {
            interface,
            holding,
            releasing,
        } => crate::ingress::dhcp_held_back(interface, holding, releasing),
        Check::IngressLatePort {
            interface,
            networks,
        } => crate::ingress::xdp_late_port(interface, networks),
        Check::IngressVlanRemade {
            interface,
            remaking,
        } => crate::ingress::xdp_vlan_remade(interface, remaking),
        Check::IngressPrivilegeUnheld => crate::ingress::bpf_unheld(),
        Check::HardwareSeen { unit, record } => crate::hardware::about(unit, record),
        Check::MemoryPeak { unit, most } => crate::memory::about(unit, *most),
        Check::DefaultApplication { media_type, entry } => {
            crate::desktop::default_application(media_type, entry.as_deref())
        }
        Check::ManualPage { path } => crate::desktop::manual_page(path),
        Check::FontScripts { directory } => crate::desktop::font_scripts(directory),
        Check::UdfMountedReadOnly { directory } => crate::disc::about(directory),
        // What a machine cannot ask about itself: each a real claim, checked
        // by something that is not here, so saying so is the answer rather
        // than an apology for one.
        Check::PortReachableFrom { .. } | Check::PortNotReachableFrom { .. } => Answer::Elsewhere(
            "a port is approached from a network, and asking this machine whether it is \
             listening is a different question",
        ),
        Check::EchoAnswered { .. } => Answer::Elsewhere(
            "an echo is sent from a network, and what the kernel would answer is not what \
             the ruleset lets reach it",
        ),
        Check::RoutesFrom { .. }
        | Check::DoesNotRouteFrom { .. }
        | Check::ForwardsPort { .. }
        | Check::Echoed { .. } => Answer::Elsewhere(
            "whether traffic crosses is asked from the two networks, not from the machine \
             between them",
        ),
        Check::Resolves(_) => Answer::Elsewhere(
            "a name is asked of the resolver as a client on a network asks it, of the world \
             the prober serves",
        ),
        Check::Latency { .. } => Answer::Elsewhere(
            "how long a connection takes is timed as a client waits for it, from a network",
        ),
        Check::Synproxied { .. }
        | Check::WindowScaled { .. }
        | Check::Unspoofed { .. }
        | Check::BogonRefused { .. }
        | Check::AnsweredAfar { .. } => Answer::Elsewhere(
            "a handshake from a forged source, and a flood of them, is sent from a network as \
             an attacker sends it, and an honest one as a client does, and what answers is seen \
             there, not in the machine's ruleset",
        ),
        Check::Exposed { .. } | Check::Encrypted { .. } => Answer::Elsewhere(
            "what answers is asked as a stranger on a network asks, by scanning and speaking to \
             it, and not of the machine's own tables",
        ),
        Check::Audited { .. } => Answer::Elsewhere(
            "a server is audited as a client meets it, from a network, and not by reading its \
             configuration",
        ),
        Check::Certified(_) => Answer::Elsewhere(
            "a certificate is trusted as a client meets it, from a network, by roots the world \
             and the operator's devices hold and this machine does not",
        ),
        Check::Clocked { .. } => {
            Answer::Elsewhere("a clock is asked for the time as a client on a network asks it")
        }
        Check::NtsServed { .. } => Answer::Elsewhere(
            "a clock served over NTS is asked as a client on a network asks it, its certificate \
             trusted by roots the operator's devices hold and this machine does not",
        ),
        Check::Leased { .. } | Check::DhcpFloodWithstood { .. } => Answer::Elsewhere(
            "an address is handed to a client on a network as it asks for one, and a flood of \
             made-up clients is sent there as an attacker sends it and what it is answered counted",
        ),
        Check::Reflected { .. } | Check::ReflectedUnderFlood { .. } => Answer::Elsewhere(
            "what the reflector passes is announced by a device on one network and heard by a \
             client on another, as they meet, and not read from the reflector's table",
        ),
        Check::Apart { .. } => Answer::Elsewhere(
            "two devices of a class are told apart by the router of their network, asked from it",
        ),
        Check::NameRefused { .. } => Answer::Elsewhere(
            "a name is asked for as a client on a network asks for one, with an address of its \
             own, and the router's resolver asked what it answers",
        ),
        Check::Page(_) => Answer::Elsewhere(
            "a page is asked as a browser on a network asks it, at the machine's address there",
        ),
        Check::SshAudited { .. } => Answer::Elsewhere(
            "an SSH server is audited as a client meets it, from a network, and not by \
             reading its configuration",
        ),
        Check::TlsAudited(_) => Answer::Elsewhere(
            "a site is audited as a client meets it, from a network, and not by reading its \
             configuration",
        ),
        Check::JoinedAs { .. } => Answer::Elsewhere(
            "a device joins as it does, from the internet, with the file it was handed",
        ),
        Check::WiresEncrypted(_) => Answer::Elsewhere(
            "what crossed the wires is read by the run that captured it, once every round is \
             over",
        ),
        Check::LogsIn { .. } => Answer::Elsewhere(
            "an account logs in as the operator does, from a network, with the key the build \
             made it, which the machine holds no private half of",
        ),
        Check::Kept { .. } => Answer::Elsewhere(
            "a record is asked of the provider that keeps it, as the world finds it, and not of \
             the machine that told it",
        ),
        Check::AnswersFor { .. } => Answer::Elsewhere(
            "who answers for an address is asked on the wire, as a host there asks for a \
             neighbour, and not of the machine's own tables",
        ),
        Check::ReachedApart { .. } => Answer::Elsewhere(
            "what a client meets reaching the machine is the path its packets take, asked from \
             the network as the client asks, and not of the machine",
        ),
        // What only the machine that built the image can say: where a file
        // came from, and what the build produced.
        Check::FileMatchesSource { .. }
        | Check::FileModeFromSource { .. }
        | Check::TreeMatchesSource { .. } => Answer::Elsewhere(
            "what the file was copied from is on the machine that built the image, which this \
             is not",
        ),
        Check::ArtefactExists { .. } => Answer::Elsewhere(
            "what the build produced is beside the build, and a running machine cannot see it",
        ),
    }
}

/// `argv`'s words, as the helpers that run a command take them.
fn words(argv: &[String]) -> Vec<&str> {
    argv.iter().map(String::as_str).collect()
}

/// Whether `path` holds `content`, its white space at either end aside.
fn file_equals(path: &str, content: &str) -> Answer {
    let Some(found) = read(path) else {
        return missing(path);
    };
    let found = found.trim();
    if found == content {
        Answer::Ok
    } else {
        Answer::compared(
            false,
            format!("{path} holds {:?}", shorten(found)),
            content.to_owned(),
            shorten(found),
        )
    }
}

/// Whether `path` holds `needle` anywhere.
fn file_contains(path: &str, needle: &str) -> Answer {
    let Some(found) = read(path) else {
        return missing(path);
    };
    if found.contains(needle) {
        Answer::Ok
    } else {
        Answer::Failed(format!("nothing in {path} matched {needle:?}"))
    }
}

/// Whether `path` is a `kind` of path: asked of the filesystem itself, so
/// that a link is what it is, not what it points at.
fn path_is(path: &str, kind: PathKind) -> Answer {
    match std::fs::symlink_metadata(path) {
        Err(_) => missing(path),
        Ok(found) => {
            let is = match kind {
                PathKind::Anything => true,
                PathKind::File => found.is_file(),
                PathKind::Directory => found.is_dir(),
            };
            if is {
                Answer::Ok
            } else {
                Answer::Failed(format!("{path} is there and is not a {}", kind.word()))
            }
        }
    }
}

/// Whether the link at `path` points at a target ending in `suffix`.
fn symlink_ends_with(path: &str, suffix: &str) -> Answer {
    match std::fs::read_link(path) {
        Ok(target) => {
            let target = target.to_string_lossy().into_owned();
            if target.ends_with(suffix) {
                Answer::Ok
            } else {
                Answer::Failed(format!("{path} points at {target:?}"))
            }
        }
        Err(error) => Answer::Failed(format!("{path} is not a symbolic link: {}", said(&error))),
    }
}

/// Whether no file under `root` but those `excused` is a log of its own.
fn no_log_files(root: &str, excused: &[&str]) -> Answer {
    match logs_under(Path::new(root), excused) {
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
    }
}

/// Whether what `argv` prints holds `needle` -- or, not `contains`, does
/// not.
fn command_says(argv: &[&str], needle: &str, contains: bool) -> Answer {
    let ran = match output_of(argv) {
        Ok(ran) => ran,
        Err(why) => return Answer::Failed(why),
    };
    // Nor is what a journal read that left a file out did not print, read
    // every time: the line may be in the file it skipped.
    if !contains && !ran.whole {
        return Answer::Failed(format!(
            "{} left a journal file out in each of its {} reads, so what it did not print \
             says nothing: {}",
            argv.join(" "),
            crate::journal::READS,
            shorten(ran.said.trim())
        ));
    }
    // What a command that failed did not print is not something it said: its
    // error has no needle in it either.
    if !contains && !ran.worked {
        return Answer::Failed(format!(
            "{} exited with {}, so what it did not print says nothing: {}",
            argv.join(" "),
            ran.status,
            shorten(ran.said.trim())
        ));
    }
    // What it printed, and not what it complained of: an error that names
    // the thing asked about -- `no such connection profile office` -- is no
    // answer about it.
    match (contains, ran.printed.contains(needle)) {
        (true, true) | (false, false) => Answer::Ok,
        (true, false) => Answer::Failed(format!(
            "nothing in the output of {} matched {needle:?}: {}",
            argv.join(" "),
            heard(&ran.said)
        )),
        (false, true) => Answer::Failed(format!(
            "the output of {} contains {needle:?}",
            argv.join(" ")
        )),
    }
}

/// The claims about the room the machine has: memory available, as the
/// kernel estimates it can be given without swapping (`MemAvailable` in
/// `/proc/meminfo`), and space on a file system free to an unprivileged
/// writer (`statvfs(3)`'s `f_bavail` fragments) -- `at-least` the bytes the
/// claim says, or `less-than` them, each compared and said with both
/// values: `what` is `found` against `bytes`, `at_least`.
fn room(what: &str, (bytes, at_least): (u64, bool), found: Result<u64, String>) -> Answer {
    let bound = if at_least { "at least" } else { "less than" };
    match found {
        Err(why) => Answer::Failed(why),
        Ok(found) if (found >= bytes) == at_least => Answer::Ok,
        Ok(found) => {
            let expected = format!("{bound} {bytes}");
            Answer::compared(
                false,
                format!("{what} is {found} bytes, not {expected}"),
                expected,
                found.to_string(),
            )
        }
    }
}

/// The bytes `field` -- `MemAvailable`, `MemTotal` -- says in a
/// `/proc/meminfo`, which counts in kibibytes, or why it says none.
pub(crate) fn memory_said(meminfo: &str, field: &str) -> Result<u64, String> {
    meminfo
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|kibibytes| kibibytes.trim().parse::<u64>().ok())
        .map(|kibibytes| kibibytes.saturating_mul(1024))
        .ok_or_else(|| format!("/proc/meminfo says no {field} in kB"))
}

/// A command that is to be refused: it fails, and what it complained of --
/// not what it printed -- holds `needle`, the refusal's own words. One that
/// worked was refused nothing; one that failed otherwise -- a program
/// missing, a service gone -- is no answer about the refusal, and says so.
fn refused(needle: &str, argv: &[&str]) -> Answer {
    match output_of(argv) {
        Ok(ran) if ran.worked => Answer::Failed(format!(
            "{} was not refused: {}",
            argv.join(" "),
            heard(&ran.said)
        )),
        Ok(ran) if ran.complained().contains(needle) => Answer::Ok,
        Ok(ran) => Answer::Failed(format!(
            "{} exited with {}, and its complaint does not say {needle:?}: {}",
            argv.join(" "),
            ran.status,
            heard(&ran.said)
        )),
        Err(why) => Answer::Failed(why),
    }
}

/// The claim about the clock as a server: asked for the time the way a client
/// asks, it answers (Q-091).
fn clock_answers(address: &str) -> Answer {
    let Ok(address) = address.parse::<std::net::Ipv4Addr>() else {
        return Answer::Failed(format!("{address:?} is not an address to ask for the time"));
    };
    asked_for_the_time(std::net::SocketAddrV4::new(address, NTP))
        .map_or_else(Answer::Failed, |()| Answer::Ok)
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
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
        .map_err(asking(server, "a socket to ask from"))?;
    socket
        .connect(server)
        .map_err(asking(server, "a way there"))?;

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
    sent_through(|| socket.send(&request)).map_err(asking(server, "the request"))?;

    let mut answer = [0_u8; 512];
    let length = atomos_cryptography::tls::Uninterrupted::new(&socket, ANSWER_WITHIN)
        .received(|socket| socket.recv(&mut answer))
        .map_err(asking(server, "no answer"))?;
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

/// What [`asked_for_the_time`] says where `server` could not be asked, at
/// the step `what`.
fn asking(
    server: std::net::SocketAddrV4,
    what: &str,
) -> impl FnOnce(std::io::Error) -> String + '_ {
    move |error| format!("asking {server} for the time: {what}: {}", said(&error))
}

/// What `send` sent, sent again where a signal interrupted it: a signal is
/// no answer and no refusal -- a child of this daemon ending while it sends
/// interrupts the call, and the request goes all the same.
fn sent_through(
    mut send: impl FnMut() -> Result<usize, std::io::Error>,
) -> Result<usize, std::io::Error> {
    loop {
        match send() {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            answered => return answered,
        }
    }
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
    acl_read(path, atomos_syscall::fs::getxattr(path, ACL))
}

/// [`acl_of`], of what the kernel answered when `path`'s list was read.
fn acl_read(
    path: &str,
    read: Result<Vec<u8>, atomos_syscall_process::Errno>,
) -> Result<Vec<String>, String> {
    match read {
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
pub(crate) fn name_in(database: Database, id: u32) -> Option<String> {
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
    zoned(zone, dated(None).output(), dated(Some(zone)).output())
}

/// [`in_this_zone`]'s answer, of what `date` printed for the machine's own
/// zone, `here`, and for `zone`, `there`.
fn zoned(
    zone: &str,
    here: Result<std::process::Output, std::io::Error>,
    there: Result<std::process::Output, std::io::Error>,
) -> Answer {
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

/// Whether the machine runs with the ID `atomos-init` kept on the ESP it booted
/// from (Q-149): what `atomos-init` said of it, which it says in the kernel's
/// log, against the ID systemd runs with.
///
/// Asked by its identifier: journald takes `atomos-init: ` off the front of a
/// line a program wrote into the kernel's log and keeps it as the line's
/// identifier, so the line it shows is what came after.
fn id_kept() -> Answer {
    id_kept_by(
        output_of(&[
            "journalctl",
            "--boot",
            "--identifier",
            "atomos-init",
            "--output",
            "cat",
        ]),
        std::fs::read_to_string("/etc/machine-id"),
    )
}

/// [`id_kept`]'s answer, of what the journal read of `atomos-init`'s lines
/// came to, `journal`, and of what `/etc/machine-id` read as, `id`.
fn id_kept_by(journal: Result<Ran, String>, id: Result<String, std::io::Error>) -> Answer {
    let journal = match journal {
        Ok(Ran {
            worked: true,
            printed,
            ..
        }) => printed,
        Ok(Ran { said, .. }) => return Answer::Failed(format!("journalctl failed: {said}")),
        Err(why) => return Answer::Failed(why),
    };
    match id {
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
fn private_key_under(root: &Path, own: &[&str]) -> Result<Option<String>, String> {
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        if NOT_THE_IMAGE
            .iter()
            .chain(own)
            .any(|skipped| directory == Path::new(skipped))
        {
            continue;
        }
        let mut listed = Vec::new();
        for entry in std::fs::read_dir(&directory).map_err(unreadable(&directory))? {
            let entry = entry.map_err(unreadable(&directory))?;
            let path = entry.path();
            let kind = entry.file_type().map_err(unreadable(&path))?;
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
            if holds_a_private_key(&path).map_err(unreadable(&path))? {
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

/// What a walk says of `path`, which it could not look at: what could not
/// be looked at was not seen to hold nothing.
fn unreadable(path: &Path) -> impl FnOnce(std::io::Error) -> String + '_ {
    move |error| {
        format!(
            "{} could not be looked at: {}",
            path.display(),
            said(&error)
        )
    }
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
    let excused = |path: &Path| {
        excused
            .iter()
            .any(|excused| path == Path::new(excused) || path.starts_with(excused))
    };
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        let entries = std::fs::read_dir(&directory).map_err(unreadable(&directory))?;
        for entry in entries {
            let entry = entry.map_err(unreadable(&directory))?;
            let path = entry.path();
            if excused(&path) {
                continue;
            }
            let kind = entry.file_type().map_err(unreadable(&path))?;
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
fn holds_a_private_key(path: &Path) -> Result<bool, std::io::Error> {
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
/// lines of a report, beside the command, which is said whole; each of its
/// lines after the one before, `; ` between them, as the line the daemon
/// says it on is one.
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
mod tests;
