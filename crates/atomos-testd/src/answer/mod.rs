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

use std::os::unix::fs::FileTypeExt as _;
use std::path::Path;

use atomos_accounts::Database;
use atomos_error::said;
use atomos_syscall_process::bounded;
use atomos_test_world::claim::{Check, Claim, PathKind};

use running::{dated, output_of};

pub(crate) use atomos_test_answer::{Outcome, Said};
pub(crate) use atomos_test_world::patience::PATIENCE;
pub(crate) use failing::Failing;
pub(crate) use running::{
    Ran, Running, Unran, WEIGHED, output_within, ran_once, start, talk_to, weighed_run, weighing,
};

mod anew;
mod attack;
mod command;
mod edges;
mod failing;
mod kernel_setting;
mod password;
mod running;

/// What came of asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The machine agrees, and this is the raw answer it agreed by: a value
    /// it holds ([`value`]) or content it holds or printed ([`content`]) --
    /// said beside the answer, so that what a claim that held was drawn
    /// from is known, not guessed (roadmap M0.268).
    Ok(Said),
    /// It agrees, and this is what was measured while it was asked: said
    /// beside the answer, which is `ok`.
    Measured(String),
    /// It does not: what was asked answered, and this is what it said
    /// instead -- another answer ([`Outcome::Otherwise`]).
    Failed(String),
    /// It does not: what was asked turned the asker away -- a connection
    /// reset or refused, an error in place of an answer -- and this is what
    /// came ([`Outcome::Refused`]).
    Refused(String),
    /// It does not: nothing came back within the asker's patience, and this
    /// is what was waited for ([`Outcome::Silent`]).
    Silent(String),
    /// It does not: the service it is about is not running, and this is
    /// what was found of it ([`Outcome::Stopped`]).
    Stopped(String),
    /// It was not asked -- the one asking could not: no wire on the
    /// network, a line it could not read -- and this is why: failed, as
    /// whatever nobody asked is, with no outcome of the claim's, which a
    /// breaking run takes for no sign of a fault (M3.226).
    Unasked(String),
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
            Self::Ok(_) | Self::Measured(_) => "ok",
            Self::Compared(compared) if compared.holds => "ok",
            Self::Failed(_)
            | Self::Refused(_)
            | Self::Silent(_)
            | Self::Stopped(_)
            | Self::Unasked(_)
            | Self::Compared(_) => "failed",
            Self::Elsewhere(_) => "elsewhere",
            Self::Unbuilt(_) => "unbuilt",
            Self::Unjudged(_) => "unjudged",
        }
    }

    /// Whether the machine agrees.
    pub(crate) fn holds(&self) -> bool {
        match self {
            Self::Ok(_) | Self::Measured(_) => true,
            Self::Compared(compared) => compared.holds,
            Self::Failed(_)
            | Self::Refused(_)
            | Self::Silent(_)
            | Self::Stopped(_)
            | Self::Unasked(_)
            | Self::Elsewhere(_)
            | Self::Unbuilt(_)
            | Self::Unjudged(_) => false,
        }
    }

    /// How it failed, where it failed: the outcome a breaking run holds to
    /// the one its breaker plants (M3.226). None where it holds, was
    /// not asked, is asked elsewhere or is about what is not built.
    pub(crate) fn outcome(&self) -> Option<Outcome> {
        match self {
            Self::Failed(_) => Some(Outcome::Otherwise),
            Self::Compared(compared) if !compared.holds => Some(Outcome::Otherwise),
            Self::Refused(_) => Some(Outcome::Refused),
            Self::Silent(_) => Some(Outcome::Silent),
            Self::Stopped(_) => Some(Outcome::Stopped),
            Self::Ok(_)
            | Self::Measured(_)
            | Self::Compared(_)
            | Self::Unasked(_)
            | Self::Elsewhere(_)
            | Self::Unbuilt(_)
            | Self::Unjudged(_) => None,
        }
    }

    /// Whether the machine disagrees: the answer is `failed`.
    pub(crate) fn fails(&self) -> bool {
        self.word() == "failed"
    }

    /// What is worth saying beside it.
    pub(crate) fn detail(&self) -> &str {
        match self {
            Self::Ok(_) => "",
            Self::Failed(why)
            | Self::Refused(why)
            | Self::Silent(why)
            | Self::Stopped(why)
            | Self::Unasked(why)
            | Self::Unbuilt(why)
            | Self::Unjudged(why)
            | Self::Measured(why) => why,
            Self::Compared(compared) => &compared.why,
            Self::Elsewhere(why) => why,
        }
    }

    /// The values it was compared by, where it was: expected, then found.
    pub(crate) fn values(&self) -> Option<(&str, &str)> {
        match self {
            Self::Compared(compared) => Some((&compared.expected, &compared.found)),
            Self::Ok(_)
            | Self::Measured(_)
            | Self::Failed(_)
            | Self::Refused(_)
            | Self::Silent(_)
            | Self::Stopped(_)
            | Self::Unasked(_)
            | Self::Elsewhere(_)
            | Self::Unbuilt(_)
            | Self::Unjudged(_) => None,
        }
    }

    /// The raw answer a claim that held was drawn from: what it was
    /// answered by, what was measured, or the value found. None for one
    /// that did not hold, whose reason says what was found.
    pub(crate) fn raw(&self) -> Option<Said> {
        match self {
            Self::Ok(raw) => Some(raw.clone()),
            Self::Measured(measured) => Some(value(measured)),
            Self::Compared(compared) if compared.holds => Some(value(&compared.found)),
            Self::Compared(_)
            | Self::Failed(_)
            | Self::Refused(_)
            | Self::Silent(_)
            | Self::Stopped(_)
            | Self::Unasked(_)
            | Self::Elsewhere(_)
            | Self::Unbuilt(_)
            | Self::Unjudged(_) => None,
        }
    }

    /// The line that says it of `claim`, `speaker`'s, asked `from` a
    /// network where the prober asked it, asking it having taken `took`, its
    /// verdict given `at` -- milliseconds since the Unix epoch by the
    /// machine's clock ([`now`]): the daemon's answer line, every value it
    /// has in it, and its evidence -- the claim's kind, what was asked, the
    /// raw answer and when (roadmap M0.268). Where it failed, what the
    /// machine's host took meanwhile, `hosted`, stands first in its reason
    /// and among its values (roadmap M0.649): of an answer that failed, or
    /// that could not be judged -- neither passed -- and of no other.
    pub(crate) fn line(
        &self,
        speaker: atomos_test_answer::Speaker,
        claim: &Claim,
        asked: (Option<&str>, std::time::Duration, u64),
        hosted: &crate::taken::Hosted,
    ) -> String {
        self.line_after(speaker, claim, asked, hosted, "")
    }

    /// The line that says it, as [`line`](Self::line) does, with `before`
    /// -- what came before it while the machine settled
    /// ([`held_after`](crate::settling::held_after)) -- said after its
    /// reason, where there is any.
    pub(crate) fn line_after(
        &self,
        speaker: atomos_test_answer::Speaker,
        claim: &Claim,
        (from, took, at): (Option<&str>, std::time::Duration, u64),
        hosted: &crate::taken::Hosted,
        before: &str,
    ) -> String {
        let verdict = match self.word() {
            "ok" => atomos_test_answer::Verdict::Ok,
            "failed" => atomos_test_answer::Verdict::Failed,
            "elsewhere" => atomos_test_answer::Verdict::Elsewhere,
            "unjudged" => atomos_test_answer::Verdict::Unjudged,
            _ => atomos_test_answer::Verdict::Unbuilt,
        };
        let (expected, found) = self.values().unzip();
        let (reason, taken) = if self.fails() || matches!(self, Self::Unjudged(_)) {
            (hosted.before(self.detail()), hosted.taken())
        } else {
            (self.detail().to_owned(), None)
        };
        let reason = match (reason.is_empty(), before.is_empty()) {
            (_, true) => reason,
            (true, false) => before.to_owned(),
            (false, false) => format!("{reason}; {before}"),
        };
        let (kind, asked) =
            atomos_test_world::claim::asked(&claim.check, atomos_cryptography::digest::content);
        atomos_test_answer::Answer {
            reason,
            from: from.map(str::to_owned),
            took: Some(u64::try_from(took.as_millis()).unwrap_or(u64::MAX)),
            taken,
            expected: expected.map(str::to_owned),
            found: found.map(str::to_owned),
            kind: Some(kind),
            // What was asked, a page claim's request content by its digest
            // alone, as `atomos test` says it of a claim it answers itself:
            // the one function of both.
            asked: Some(asked),
            raw: self.raw(),
            at: Some(at),
            outcome: self.outcome(),
            ..atomos_test_answer::Answer::new(speaker, verdict, &claim.id, &claim.origin)
        }
        .written()
    }
}

/// A value the machine answered a claim by -- a mode, an owner, a link's
/// target, an address, a measurement, what was asked -- said whole where it
/// is short text, and by its length and SHA-256 otherwise
/// ([`Said::value`]).
pub(crate) fn value(bytes: impl AsRef<[u8]>) -> Said {
    Said::value(bytes.as_ref(), atomos_cryptography::digest::content)
}

/// Content the machine answered a claim by -- a file's, what a command
/// printed or complained of, a page's body -- said by its length and
/// SHA-256 alone, as it may hold a secret beside what was sought
/// ([`Said::content`]).
pub(crate) fn content(bytes: impl AsRef<[u8]>) -> Said {
    Said::content(bytes.as_ref(), atomos_cryptography::digest::content)
}

/// `count` things, said with the noun that fits it: `one` for 1, `many`
/// for every other count.
pub(crate) fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// The machine's time, in milliseconds since the Unix epoch, which an
/// answer's verdict is dated by: its realtime clock, as the journal dates
/// its lines; a clock before the epoch is said as the epoch.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

impl Answer {
    /// The failure an error of the system, of `kind`, makes of a claim,
    /// `why` what it says (M3.226): a refusal where the system or the
    /// one asked turned the asker away -- permission denied, a connection
    /// refused, reset or aborted, a host or network said unreachable --, no
    /// answer where nothing came within the asker's patience -- a read or
    /// a connection that timed out --, and another answer otherwise: a file
    /// that is not there among them.
    pub(crate) fn failed_by(kind: std::io::ErrorKind, why: String) -> Self {
        Failing::of(Some(kind), why).answer()
    }

    /// The same answer, what it says said again by `say`: a failure keeps
    /// how it failed where the one who asked says what it was asking.
    pub(crate) fn reworded(self, say: impl FnOnce(&str) -> String) -> Self {
        match self {
            Self::Measured(why) => Self::Measured(say(&why)),
            Self::Failed(why) => Self::Failed(say(&why)),
            Self::Refused(why) => Self::Refused(say(&why)),
            Self::Silent(why) => Self::Silent(say(&why)),
            Self::Stopped(why) => Self::Stopped(say(&why)),
            Self::Unasked(why) => Self::Unasked(say(&why)),
            Self::Unbuilt(why) => Self::Unbuilt(say(&why)),
            Self::Unjudged(why) => Self::Unjudged(say(&why)),
            Self::Compared(mut compared) => {
                compared.why = say(&compared.why);
                Self::Compared(compared)
            }
            unsaid @ (Self::Ok(_) | Self::Elsewhere(_)) => unsaid,
        }
    }
}

/// Ask the machine about one claim, what it would have the daemon say left
/// unsaid: the tests' ([`about_saying`] says it).
#[cfg(test)]
pub(crate) fn about(claim: &Claim) -> Answer {
    asked(claim, &Asking::default())
}

/// One claim asked of the machine, each line its answer has the daemon say
/// said by `say`.
pub(crate) fn about_saying(claim: &Claim, say: &dyn Fn(&str)) -> Answer {
    let asking = Asking::default();
    let answer = asked(claim, &asking);
    for line in asking.told() {
        say(&line);
    }
    answer
}

/// How long an ask took, and what the machine's host took meanwhile.
pub(crate) type Timing = (std::time::Duration, crate::taken::Hosted);

/// A unit's run kept in an [`Asking`]: the answer it gave, the evidence it
/// was run on, and the [`Timing`] of the ask that ran it, once told.
type Kept = (Answer, usize, Option<Timing>);

/// One asking of the claims -- a round, with the asks again while the
/// machine settles; a breaker's wait for its claim to fail, or to hold again
/// -- and what it learned of the units it ran: a claim that runs a unit is
/// answered by that one run for the rest of the asking, until the machine
/// says something new since -- for a pool's service, an event ZFS posted --
/// as asking again changes nothing the run read, and a start at each ask
/// met systemd's start limit (roadmap M19.47, [`crate::pool_services`]). A
/// new asking runs it again. An ask its run answers is said with the time
/// that run took and what the machine's host took from it, never the
/// moment's re-ask's (roadmap M0.649): a run that failed while QEMU stood
/// still is said with the standstill. What a claim's answer has the daemon
/// say on its line besides the answer -- a provoking claim's excused
/// refusals -- waits in the asking for whoever holds the line's transcript
/// ([`Self::told`]).
#[derive(Debug, Default)]
pub(crate) struct Asking {
    /// Each unit run, by its name: the answer its run gave, how much the
    /// machine had said when it ended -- the evidence it was run on -- and
    /// how long the ask that ran it took, with what the host took
    /// meanwhile, once [`Self::timed`] was told.
    ran: std::cell::RefCell<std::collections::BTreeMap<String, Kept>>,
    /// The unit the last ask ran, or whose kept run answered it.
    last: std::cell::RefCell<Option<(String, bool)>>,
    /// The lines the claims asked want said, in the order they came.
    said: std::cell::RefCell<Vec<String>>,
}

impl Asking {
    /// The answer the run of `unit` gave in this asking, where it ran, and
    /// the evidence it was run on -- the ask that reads it answered by it.
    pub(crate) fn ran(&self, unit: &str) -> Option<(Answer, usize)> {
        let kept = self
            .ran
            .borrow()
            .get(unit)
            .map(|(answer, evidence, _)| (answer.clone(), *evidence));
        if kept.is_some() {
            *self.last.borrow_mut() = Some((unit.to_owned(), false));
        }
        kept
    }

    /// `answer`, the one the run of `unit` gave on `evidence`, kept for the
    /// rest of the asking, or until the machine says more.
    pub(crate) fn keep(&self, unit: &str, answer: Answer, evidence: usize) {
        self.ran
            .borrow_mut()
            .insert(unit.to_owned(), (answer, evidence, None));
        *self.last.borrow_mut() = Some((unit.to_owned(), true));
    }

    /// What an ask is said with, `measured` its own timing: where it ran a
    /// unit, that, kept with the run; where a kept run answered it, the
    /// run's; else its own.
    pub(crate) fn timed(&self, measured: Timing) -> Timing {
        let Some((unit, fresh)) = self.last.borrow_mut().take() else {
            return measured;
        };
        let mut ran = self.ran.borrow_mut();
        match ran.get_mut(&unit) {
            Some((_, _, timed)) if fresh => {
                *timed = Some(measured.clone());
                measured
            }
            Some((_, _, Some(timed))) => timed.clone(),
            _ => measured,
        }
    }

    /// `line`, which a claim's answer has the daemon say on its line, kept
    /// until [`Self::told`] hands it on.
    pub(crate) fn tell(&self, line: &str) {
        self.said.borrow_mut().push(line.to_owned());
    }

    /// The lines told since the last call, in their order, handed on once.
    pub(crate) fn told(&self) -> Vec<String> {
        self.said.take()
    }
}

/// [`about_saying`], within `asking`: a claim that runs a unit answered by its run
/// in it, where it ran already.
pub(crate) fn asked(claim: &Claim, asking: &Asking) -> Answer {
    asked_check(&claim.id, &claim.check, asking)
}

/// Ask the machine about `check`, the claim `id`'s, within `asking`: every
/// kind matched, so that one this daemon does not answer cannot be
/// forgotten -- it answers it, or says whose it is.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per kind, exhaustive, so that a kind added and not answered here is a \
              compile error"
)]
pub(crate) fn asked_check(id: &str, check: &Check, asking: &Asking) -> Answer {
    match check {
        // A claim about something not built yet is asked all the same: where
        // it holds it holds, and where it does not it is not built, not
        // failed.
        Check::Unbuilt { why, claim } => {
            let answer = asked_check(id, claim, asking);
            if answer.holds() {
                answer
            } else {
                Answer::Unbuilt(why.clone())
            }
        }
        // A claim asked once its unit's start is over: the claim inside it,
        // asked after the wait.
        Check::OnceStarted {
            unit,
            within,
            claim,
        } => crate::started::asked((unit, *within), atomos_dbus::address::SYSTEM_BUS, || {
            asked_check(id, claim, asking)
        }),
        // A claim whose probe an enforcer refuses on purpose: asked like the
        // claim inside it, the refusal it says excused where it holds -- and
        // what the claim inside has said, a `provoking` inside it its records.
        Check::Provoking { provoked, claim } => crate::refusals::provoking(
            crate::journal::JOURNALCTL,
            (id, provoked),
            || asked_check(id, claim, asking),
            |line: &str| asking.tell(line),
        ),
        Check::Attack { takes, argv } => attack::attacked(*takes, argv, crate::quorum::kept),
        Check::FileEquals { path, content } => equals(path, content),
        Check::FileContains { path, needle } => contains(path, needle),
        // A kernel setting is a file of the kernel's own, under /proc/sys.
        Check::KernelSetting { name, value, held } => {
            kernel_setting::of_the_machine(name, value, *held)
        }
        Check::PathIs { path, kind } => path_is(path, *kind),
        Check::SymlinkTargetEndsWith { path, suffix } => symlink_ends_with(path, suffix),
        Check::FileMode { path, bits } => match mode(path) {
            Err(error) => unread(path, &error),
            Ok(found) if found == *bits => Answer::Ok(value(format!("{found:o}"))),
            Ok(found) => Answer::Failed(format!("{path} is {found:o}, not {bits:o}")),
        },
        Check::FileOwner { path, owner } => match owner_of(path) {
            Err(error) => unread(path, &error),
            Ok((uid, _)) => named(uid, Database::Passwd, owner, path, "owned by"),
        },
        Check::FileAcl { path, entry } => acl_holds(path, entry),
        Check::PasswordLocked { account } => password::locked(Path::new(password::SHADOW), account),
        Check::FileGroup { path, group } => match owner_of(path) {
            Err(error) => unread(path, &error),
            Ok((_, gid)) => named(gid, Database::Group, group, path, "in group"),
        },
        Check::NoPrivateKeyMaterial { root, own } => no_private_keys(root, &words(own)),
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
            available_memory(Path::new("/proc/meminfo")).map_err(Answer::Failed),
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
                .map_err(|error| {
                    Answer::failed_by(error.kind(), format!("{path}: {}", said(&error)))
                }),
        ),
        Check::ArcLimits { share } => crate::arc::about(*share),
        Check::MemoryShare { of, least, most } => crate::shares::about(of, *least, *most),
        Check::UnitCapabilities { unit, held } => crate::capabilities::about(unit, *held),
        Check::FullyNamed { name, domain } => crate::names::about(name, domain),
        Check::SshdReads { read } => crate::sshd_reads::about(read),
        Check::TimeSourceAnswers { name } => crate::time_record::about(name),
        Check::KeaServesNot { interface } => crate::ingress::kea_serves_not(interface),
        Check::LinkHeld {
            interface,
            layer,
            address,
        } => crate::interfaces::link_held(interface, *layer, address),
        Check::Routed { asked } => crate::routes::routed(asked),
        Check::SentRefused { link, destination } => crate::routes::sent_refused(link, *destination),
        Check::LeaseAside(aside) => crate::routes::lease_aside(aside),
        Check::ClockAnswers { address } => clock_answers(address),
        Check::AnswersAnew { name, answer } => anew::about(name, answer),
        Check::Logged(asked) => crate::journal::about(asked),
        Check::PoolServiceRuns { pool, service } => {
            crate::pool_services::about(pool, service, asking)
        }
        Check::IsolationLeakSaid { network, provider } => {
            crate::isolation::about(network, provider)
        }
        Check::IngressVerdicts => crate::ingress::xdp_verdicts(),
        Check::IngressAttached { interface } => crate::ingress::xdp_attached(interface),
        Check::IngressJudged {
            interface,
            number,
            vlan,
        } => crate::ingress::xdp_judged(interface, *number, *vlan),
        Check::IngressUncarried { interface, vlan } => {
            crate::ingress::xdp_uncarried(interface, *vlan)
        }
        Check::IngressServed { interface } => crate::ingress::xdp_served(interface),
        Check::DhcpRestarted {
            interface,
            taking_down,
            bringing_up,
            stopping,
            starting,
            beside,
        } => crate::ingress::dhcp_restarted(
            interface,
            [taking_down, bringing_up, stopping, starting],
            beside,
        ),
        Check::IngressLatePort {
            interface,
            networks,
        } => crate::ingress::late_port(interface, networks),
        Check::IngressVlanRemade {
            interface,
            remaking,
        } => crate::ingress::vlan_remade(interface, remaking),
        Check::IngressPrivilegeUnheld => crate::ingress::bpf_unheld(),
        Check::HardwareSeen { unit, record } => crate::hardware::about(unit, record),
        Check::MemoryPeak {
            unit,
            most,
            subgroup,
        } => crate::memory::about(unit, *most, subgroup.as_deref()),
        Check::RunWatched { unit, micros } => crate::watched::about(unit, *micros),
        Check::PodsTasks {
            member,
            group,
            pod_parts,
            k3s_parts,
            k3s_alone,
            k3s_per_pod,
            most_pods,
            task_bytes,
        } => crate::pods::about(
            member,
            group,
            [
                *pod_parts,
                *k3s_parts,
                *k3s_alone,
                *k3s_per_pod,
                *most_pods,
                *task_bytes,
            ],
        ),
        Check::ResolvedHere(lookup) => crate::resolved::about(lookup),
        Check::MountsHeld { rows } => crate::mount_table::held(rows),
        Check::NothingRaised { place } => crate::mount_table::nothing_raised(place),
        Check::MountOption {
            point,
            kind,
            option,
        } => crate::mounted::about(point, kind, option),
        Check::DefaultApplication { media_type, entry } => {
            crate::desktop::default_application(media_type, entry.as_deref())
        }
        Check::ManualPage { path } => crate::desktop::manual_page(path),
        Check::FontScripts { directory } => crate::desktop::font_scripts(directory),
        Check::Translated {
            domain,
            release,
            locale,
            messages,
        } => crate::desktop::translated(domain, release, locale, messages),
        Check::UdfMountedReadOnly { directory } => crate::disc::about(directory),
        Check::NeighbourTold {
            link,
            network,
            told,
        } => crate::neighbours::about(link, network, *told),
        Check::WritesDeclared { declared } => crate::written::about(declared),
        Check::NothingRefused => crate::refusals::about(Some(&|line: &str| asking.tell(line))),
        Check::DevicesTranslated => crate::iommu::about(),
        Check::ProfileEnforced { profile } => crate::enforced::about(profile),
        Check::SocketsAttributed { tunnels } => crate::sockets::about_attributed(tunnels),
        Check::ListenersDeclared { networks } => crate::sockets::about_declared(networks),
        Check::UnitActive { unit } => crate::units::about_active(unit),
        Check::UnitInactive { unit } => crate::units::about_inactive(unit),
        Check::UnitSteady { unit } => crate::units::about_steady(unit),
        Check::UnitListens {
            unit,
            port,
            declared,
        } => crate::units::about_listens(unit, *port, declared),
        Check::WireguardListens {
            device,
            port,
            another: _,
        } => crate::wireguard::listens(device, *port),
        Check::WireguardKeyed { device } => crate::wireguard::keyed(device),
        Check::WireguardPeer {
            device,
            key,
            exactly,
            allowed,
        } => crate::wireguard::peer(device, key.as_deref(), *exactly, allowed),
        // What a machine cannot ask about itself: each a real claim, and
        // each checked by something that is not here, so that saying so is
        // the answer rather than an apology for one.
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
        | Check::AnsweredAfar { .. }
        | Check::Proven { .. } => Answer::Elsewhere(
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
        Check::Leased { .. } | Check::DhcpFloodWithstood { .. } | Check::DhcpAlone { .. } => {
            Answer::Elsewhere(
                "an address is handed to a client on a network as it asks for one, a flood of \
                 made-up clients is sent there as an attacker sends it and what it is answered \
                 counted, and a host on a VLAN asks as it asks its own server, what answers heard \
                 on the wire",
            )
        }
        Check::Reflected { .. } | Check::ReflectedUnderFlood { .. } => Answer::Elsewhere(
            "what the reflector passes is announced by a device on one network and heard by a \
             client on another, as they meet, and not read from the reflector's table",
        ),
        Check::Apart { .. } => Answer::Elsewhere(
            "two devices of a class are told apart by the router of their network, asked from it",
        ),
        Check::NameRefused { .. } | Check::NamesReloaded { .. } => Answer::Elsewhere(
            "a name is asked for as a client on a network asks for one, with an address of its \
             own, and the router's resolver asked what it answers",
        ),
        Check::Page(_) => Answer::Elsewhere(
            "a page is asked as a browser on a network asks it, at the machine's address there",
        ),
        Check::SshAudited { .. } | Check::SshIdentified { .. } => Answer::Elsewhere(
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
        Check::LogsIn { .. } | Check::Greets { .. } => Answer::Elsewhere(
            "an account logs in from a network as the operator does -- running a command, or on \
             a terminal as a person does -- with the key the build made it, which the machine \
             holds no private half of",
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
        // What a test's steps are, which the run does and asks one after the
        // other (decision 0277 section 3), never the machine.
        Check::Steps(_) => Answer::Elsewhere(
            "a test's steps are done and asked one after the other by the run, in a world of the \
             test's own, which only the run can start again",
        ),
        Check::Act(_) => Answer::Elsewhere(
            "an act among a test's steps is done by the run, as a person does it to the machine, \
             and the machine then settles before the next step is asked",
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

/// The words of a claim's list: an argument vector, a list of paths.
fn words(list: &[String]) -> Vec<&str> {
    list.iter().map(String::as_str).collect()
}

/// What a path is, as `path-is` names it, and what else it may be: the
/// raw answer of a claim about what is at a path.
fn type_of(found: &std::fs::Metadata) -> &'static str {
    let kind = found.file_type();
    if kind.is_file() {
        "file"
    } else if kind.is_dir() {
        "directory"
    } else if kind.is_symlink() {
        "symbolic link"
    } else if kind.is_char_device() {
        "character device"
    } else {
        "another kind of file"
    }
}

/// Whether the file at `path` holds `expected`, its contents trimmed: the
/// value found its raw answer, or compared with the one expected.
fn equals(path: &str, expected: &str) -> Answer {
    let found = match read(path) {
        Ok(found) => found,
        Err(error) => return unread(path, &error),
    };
    let found = found.trim();
    if found == expected {
        Answer::Ok(value(found))
    } else {
        Answer::compared(
            false,
            format!("{path} holds {:?}", shorten(found)),
            expected.to_owned(),
            shorten(found),
        )
    }
}

/// Whether the file at `path` holds `needle`: its contents, by their length
/// and digest, its raw answer -- never its text, which may hold a secret
/// beside the needle.
fn contains(path: &str, needle: &str) -> Answer {
    let found = match read(path) {
        Ok(found) => found,
        Err(error) => return unread(path, &error),
    };
    if found.contains(needle) {
        Answer::Ok(content(&found))
    } else {
        Answer::Failed(format!("nothing in {path} matched {needle:?}"))
    }
}

/// What is at `path`, asked of the filesystem itself: a link is what it is,
/// not what it points at.
fn path_is(path: &str, kind: PathKind) -> Answer {
    match std::fs::symlink_metadata(path) {
        Err(error) => unread(path, &error),
        Ok(found) => {
            let is = match kind {
                PathKind::Anything => true,
                PathKind::File => found.is_file(),
                PathKind::Directory => found.is_dir(),
                PathKind::CharacterDevice => found.file_type().is_char_device(),
            };
            if is {
                Answer::Ok(value(type_of(&found)))
            } else {
                Answer::Failed(format!("{path} is there and is not a {}", kind.word()))
            }
        }
    }
}

/// Whether the link at `path` points at something that ends in `suffix`.
fn symlink_ends_with(path: &str, suffix: &str) -> Answer {
    match std::fs::read_link(path) {
        Ok(target) => {
            let target = target.to_string_lossy().into_owned();
            if target.ends_with(suffix) {
                Answer::Ok(value(&target))
            } else {
                Answer::Failed(format!("{path} points at {target:?}"))
            }
        }
        Err(error) => Answer::failed_by(
            error.kind(),
            format!("{path} is not a symbolic link: {}", said(&error)),
        ),
    }
}

/// Whether no file under `root` looks like a private key, but in the trees
/// `own` the machine keeps its own keys in.
fn no_private_keys(root: &str, own: &[&str]) -> Answer {
    match private_key_under(Path::new(root), own) {
        Ok(Looked {
            key: Some(found), ..
        }) => Answer::Failed(format!("{found} looks like a private key")),
        Ok(Looked { key: None, files }) => Answer::Ok(value(format!(
            "{} under {root} looked at, none like a private key",
            counted(files, "file", "files")
        ))),
        // What could not be looked at is not something that was seen to
        // hold no key.
        Err(unseen) => unseen,
    }
}

/// Whether no file under `root` is a log of its own beside the journal, but
/// those `excused`.
fn no_log_files(root: &str, excused: &[&str]) -> Answer {
    match logs_under(Path::new(root), excused) {
        Ok((found, walked)) if found.is_empty() => Answer::Ok(value(format!(
            "{} under {root} walked, no file in them beside the journal but those excused",
            counted(walked, "directory", "directories")
        ))),
        Ok((found, _)) => {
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
        Err(unseen) => unseen,
    }
}

/// Whether what `argv` prints holds `needle` -- `contains` -- or does not.
fn command_says(argv: &[&str], needle: &str, contains: bool) -> Answer {
    let ran = match output_of(argv) {
        Ok(ran) => ran,
        Err(why) => return why.into(),
    };
    // Nor is what a journal read that left a file out did not print, read
    // every time: the line may be in the file it skipped.
    if !contains && !ran.whole {
        return Answer::Failed(format!(
            "it left a journal file out in each of its {} reads, so what it did not print says \
             nothing: {}; the command: {}",
            crate::journal::READS,
            shorten(ran.said.trim()),
            command(argv)
        ));
    }
    // What a command that failed did not print is not something it said: its
    // error has no needle in it either.
    if !contains && !ran.worked {
        return Answer::Failed(format!(
            "it exited with {}, so what it did not print says nothing: {}; the command: {}",
            ran.status,
            shorten(ran.said.trim()),
            command(argv)
        ));
    }
    // What it printed, and not what it complained of: an error that names
    // the thing asked about -- `no such connection profile office` -- is no
    // answer about it.
    match (contains, ran.printed.contains(needle)) {
        (true, true) | (false, false) => Answer::Ok(content(&ran.printed)),
        (true, false) => Answer::Failed(format!(
            "nothing in the output matched {needle:?}: {}; the command: {}",
            heard(&ran.said),
            command(argv)
        )),
        (false, true) => Answer::Failed(format!(
            "the output contains {needle:?}; the command: {}",
            command(argv)
        )),
    }
}

/// A claim about the room the machine has: memory available, as the
/// kernel estimates it can be given without swapping (`MemAvailable` in
/// `/proc/meminfo`), and space on a file system free to an unprivileged
/// writer (`statvfs(3)`'s `f_bavail` fragments) -- at least the bytes the
/// claim says, or less than them, compared and said with both values.
fn room(what: &str, (bytes, at_least): (u64, bool), found: Result<u64, Answer>) -> Answer {
    match found {
        Err(failed) => failed,
        Ok(found) if (found >= bytes) == at_least => Answer::Ok(value(found.to_string())),
        Ok(found) => {
            let bound = if at_least { "at least" } else { "less than" };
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

/// The bytes `MemAvailable` says in the kernel's account of the memory at
/// `path` -- `/proc/meminfo` -- read by its one parser
/// (`atomos_syscall_process::meminfo`), or why it says none: the file
/// unread, a line the kernel does not write, or no `MemAvailable` size.
fn available_memory(path: &Path) -> Result<u64, String> {
    let shown = path.display();
    let written = std::fs::read(path).map_err(|error| format!("{shown}: {}", said(&error)))?;
    atomos_syscall_process::meminfo::read(&written)
        .map_err(|error| format!("{shown}: {}", said(&error)))?
        .bytes("MemAvailable")
        .ok_or_else(|| format!("{shown} says no MemAvailable in kB"))
}

/// A command that is to be refused: it fails, and what it complained of --
/// not what it printed -- holds `needle`, the refusal's own words. One that
/// worked was refused nothing; one that failed otherwise -- a program
/// missing, a service gone -- is no answer about the refusal, and says so.
fn refused(needle: &str, argv: &[&str]) -> Answer {
    match output_of(argv) {
        Ok(ran) if ran.worked => Answer::Failed(format!(
            "it was not refused: {}; the command: {}",
            heard(&ran.said),
            command(argv)
        )),
        Ok(ran) if ran.complained().contains(needle) => Answer::Ok(content(&ran.said)),
        Ok(ran) => Answer::Failed(format!(
            "it exited with {}, and its complaint does not say {needle:?}: {}; the command: {}",
            ran.status,
            heard(&ran.said),
            command(argv)
        )),
        Err(why) => why.into(),
    }
}

/// The claim about the clock as a server: asked for the time the way a client
/// asks, it answers (Q-091).
fn clock_answers(address: &str) -> Answer {
    let Ok(address) = address.parse::<std::net::Ipv4Addr>() else {
        return Answer::Failed(format!("{address:?} is not an address to ask for the time"));
    };
    match asked_for_the_time(std::net::SocketAddrV4::new(address, NTP)) {
        Ok(raw) => Answer::Ok(raw),
        Err(unanswered) => unanswered.answer(),
    }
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
/// same, and says so in its answer, whose leap indicator, stratum and length
/// are its raw answer. Where it does not answer so, the failed answer says
/// how: no answer within [`ANSWER_WITHIN`], a refusal -- the port said
/// unreachable --, or another answer than a server's to this request.
pub(crate) fn asked_for_the_time(server: std::net::SocketAddrV4) -> Result<Said, Failing> {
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
        .map_err(asking(server, "its answer"))?;
    let answer = &answer[..length];
    if answer.len() < request.len() {
        return Err(Failing::new(
            Outcome::Otherwise,
            format!("{server} answered with {length} bytes, which is not a time"),
        ));
    }
    if answer[0] & 0b111 != 4 {
        return Err(Failing::new(
            Outcome::Otherwise,
            format!(
                "{server} answered in mode {}, which is not a server's",
                answer[0] & 0b111
            ),
        ));
    }
    if answer[24..32] != origin {
        return Err(Failing::new(
            Outcome::Otherwise,
            format!(
                "{server} answered, and not this request: its origin is not the time it was \
                 asked at"
            ),
        ));
    }
    Ok(value(format!(
        "LI {} stratum {} mode 4, {length} bytes",
        answer[0] >> 6,
        answer[1]
    )))
}

/// What [`asked_for_the_time`] says where `server` could not be asked, at
/// the step `what`.
fn asking(
    server: std::net::SocketAddrV4,
    what: &str,
) -> impl FnOnce(std::io::Error) -> Failing + '_ {
    move |error| {
        Failing::of(
            Some(error.kind()),
            format!("asking {server} for the time: {what}: {}", said(&error)),
        )
    }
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

/// What a claim of a path says where the path could not be read, as
/// `error` says: not there, where it is not -- nor is a path beneath a
/// file --; otherwise that it could not be read, refused where the system
/// denied it ([`Answer::failed_by`]).
fn unread(path: &str, error: &std::io::Error) -> Answer {
    match error.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => missing(path),
        kind => Answer::failed_by(kind, format!("{path} could not be read: {}", said(error))),
    }
}

/// A file's contents, as text, or why it cannot be read.
fn read(path: &str) -> Result<String, std::io::Error> {
    std::fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// The permission bits of a path, without its file type.
fn mode(path: &str) -> Result<u32, std::io::Error> {
    use std::os::unix::fs::PermissionsExt as _;
    Ok(std::fs::metadata(path)?.permissions().mode() & 0o7777)
}

/// Where the kernel keeps a path's access control list.
pub(crate) const ACL: &str = "system.posix_acl_access";

/// Whether a path's access control list holds this entry.
fn acl_holds(path: &str, entry: &str) -> Answer {
    acl_judged(path, entry, acl_of(path))
}

/// [`acl_holds`], of the list `read` of `path` ([`acl_of`]): the list where
/// it holds `entry`, else a failure that says the list it is, or that there
/// is none.
fn acl_judged(path: &str, entry: &str, read: Result<Vec<String>, Answer>) -> Answer {
    match read {
        Err(failed) => failed,
        Ok(entries) if entries.iter().any(|held| held == entry) => {
            Answer::Ok(value(entries.join(",")))
        }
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
/// none where it has none --, or the failed answer of why it cannot be
/// read: refused where the system denied it ([`Answer::failed_by`]).
fn acl_of(path: &str) -> Result<Vec<String>, Answer> {
    acl_read(path, atomos_syscall::fs::getxattr(path, ACL))
}

/// [`acl_of`], of what the kernel answered when `path`'s list was read.
fn acl_read(
    path: &str,
    read: Result<Vec<u8>, atomos_syscall_process::Errno>,
) -> Result<Vec<String>, Answer> {
    match read {
        Ok(value) => entries(&value).ok_or_else(|| {
            Answer::Failed(format!(
                "{path}'s access control list is not one the kernel writes"
            ))
        }),
        Err(atomos_syscall_process::Errno::NODATA) => Ok(Vec::new()),
        Err(atomos_syscall_process::Errno::NOENT) => Err(missing(path)),
        Err(error) => Err(Answer::failed_by(
            error.kind(),
            format!(
                "{path}'s access control list cannot be read: {}",
                said(&error)
            ),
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
    name_among(database, &read(database.path()).ok()?, id)
}

/// The name the database's text `contents` gives an id: that of its first
/// entry with the id.
fn name_among(database: Database, contents: &str, id: u32) -> Option<String> {
    database
        .identities(contents)
        .find(|identity| identity.id == id)
        .map(|identity| identity.name.to_owned())
}

/// The numeric owner and group of a path, or why they cannot be read.
fn owner_of(path: &str) -> Result<(u32, u32), std::io::Error> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata(path)?;
    Ok((metadata.uid(), metadata.gid()))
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
    owner.judged(database, read(database.path()).ok().as_deref(), wanted)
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
                Answer::Ok(value(id.to_string()))
            } else {
                Answer::Failed(format!("{path} is {relation} {id}, not {number}"))
            };
        }
        let file = database.path();
        let Some(contents) = contents else {
            return Answer::Failed(format!("{file} is not readable, so {wanted:?} is a guess"));
        };
        match name_among(database, contents, id) {
            Some(name) if name == wanted => Answer::Ok(value(format!("{name} ({id})"))),
            Some(name) => Answer::Failed(format!("{path} is {relation} {name:?}, not {wanted:?}")),
            None => Answer::Failed(format!(
                "{path} is {relation} {id}, not {wanted:?}: {file} does not name {id}"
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
    let asked = |zone| {
        dated(zone).output(
            atomos_syscall_process::supervision::Bound::Within(PATIENCE),
            None,
        )
    };
    zoned(zone, asked(None), asked(Some(zone)))
}

/// [`in_this_zone`]'s answer, of what `date` printed for the machine's own
/// zone, `here`, and for `zone`, `there`.
fn zoned(
    zone: &str,
    here: Result<
        atomos_syscall_process::supervision::Said,
        atomos_syscall_process::supervision::Error,
    >,
    there: Result<
        atomos_syscall_process::supervision::Said,
        atomos_syscall_process::supervision::Error,
    >,
) -> Answer {
    let (Ok(here), Ok(there)) = (here, there) else {
        return Answer::Failed("date could not be run, so the zone is a guess".to_owned());
    };
    let said = |produced: &atomos_syscall_process::supervision::Said| {
        String::from_utf8_lossy(&produced.output).trim().to_owned()
    };
    let (here, there) = (said(&here), said(&there));

    if here.is_empty() {
        return Answer::Failed("date said nothing about the time".to_owned());
    }
    if here == there {
        return Answer::Ok(value(here));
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
        crate::journal::read_synchronised(
            crate::journal::JOURNALCTL,
            &["--boot", "--identifier", "atomos-init", "--output", "cat"],
            PATIENCE,
        ),
        Path::new("/"),
    )
}

/// [`id_kept`]'s answer, of what the journal read of `atomos-init`'s lines
/// came to, `journal`, for the machine whose files are under `root`
/// ([`id_kept_under`]).
fn id_kept_by(journal: Result<String, String>, root: &Path) -> Answer {
    let journal = match journal {
        Ok(printed) => printed,
        Err(why) => return Answer::Failed(why),
    };
    id_kept_under(root, &journal)
}

/// [`id_kept`] of the machine whose files are under `root`, `journal` what
/// `atomos-init` said at its boot: what it said of the ID against the one
/// in `/etc/machine-id`, and then the ESP the ID is kept on judged by the
/// disk the machine started from ([`kept_on_the_started_disk`]).
fn id_kept_under(root: &Path, journal: &str) -> Answer {
    match std::fs::read_to_string(root.join("etc/machine-id")) {
        Ok(id) => match kept_as_said(journal, id.trim()) {
            Answer::Ok(_) => kept_on_the_started_disk(root, id.trim()),
            refused => refused,
        },
        Err(error) => Answer::failed_by(
            error.kind(),
            format!("/etc/machine-id could not be read: {}", said(&error)),
        ),
    }
}

/// That the machine whose files are under `root` runs with the ID `id`
/// kept on the ESP of the disk it started from, judged by the disk and
/// never by the word of the program judged (REQ-BOOT-269): the ESP at
/// `/efi` is the one carrier of the boot loader's GUID on the disk the
/// running root is read from ([`atomos_hardware::esp::started`]) -- the
/// device mounted there its device -- and the ID's file there holds `id`.
/// A partition on another disk carrying the GUID too is named in the
/// answer, and fails nothing: atomos never mounts it (REQ-BOOT-268).
fn kept_on_the_started_disk(root: &Path, id: &str) -> Answer {
    use std::os::unix::fs::MetadataExt as _;
    let esp = match atomos_hardware::esp::started(root) {
        Ok(started) => started,
        Err(why) => {
            return Answer::Failed(format!(
                "the ESP the machine started from is not known: {}",
                said(&why)
            ));
        }
    };
    let efi = root.join(atomos_image_names::ESP.trim_start_matches('/'));
    let mounted = match std::fs::metadata(&efi) {
        Ok(status) => format!(
            "{}:{}",
            atomos_syscall::fs::major(status.dev()),
            atomos_syscall::fs::minor(status.dev())
        ),
        Err(error) => {
            return Answer::Failed(format!(
                "{} could not be read: {}",
                atomos_image_names::ESP,
                said(&error)
            ));
        }
    };
    if mounted != esp.device {
        return Answer::Failed(format!(
            "{} is the device {mounted}, not {}, the ESP on {}, the disk the running root is \
             read from ({})",
            atomos_image_names::ESP,
            esp.partition,
            esp.disk,
            esp.device
        ));
    }
    let file = efi.join(atomos_image_names::ESP_MACHINE_ID);
    match std::fs::read(&file) {
        Ok(kept) if kept.strip_suffix(b"\n").unwrap_or(&kept) == id.as_bytes() => {}
        Ok(_) => {
            return Answer::Failed(format!(
                "{} on {} holds another ID than the one the machine runs with",
                file.display(),
                esp.partition
            ));
        }
        Err(error) => {
            return Answer::Failed(format!(
                "{} could not be read: {}",
                file.display(),
                said(&error)
            ));
        }
    }
    let beside = if esp.others.is_empty() {
        String::new()
    } else {
        format!(
            "; {} on another disk carries its GUID too, and is not mounted",
            esp.others.join(", ")
        )
    };
    // Where it was kept, never the ID, which machine-id(5) calls
    // confidential.
    Answer::Ok(value(format!(
        "the ID the machine runs with is the one kept on {}, at {}, the ESP of {}, the disk the \
         running root is read from{beside}",
        esp.partition,
        atomos_image_names::ESP,
        esp.disk
    )))
}

/// How each of the lines `atomos-init` says of the machine ID begins -- the
/// ID kept, made now, or made for this boot -- and no other line of its.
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
                // What was kept and where, not the ID, which machine-id(5)
                // calls confidential.
                Answer::Ok(value(format!(
                    "the ID the machine runs with is the one atomos-init said {how}"
                )))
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

    let (mut differ, mut alike) = (Vec::new(), 0_usize);
    for (keycode, symbol) in &compiled {
        let Some(there) = loaded.get(keycode) else {
            continue;
        };
        alike += usize::from(there == symbol);
        if there != symbol {
            differ.push(format!(
                "keycode {keycode} is {there} and {layout} says {symbol}"
            ));
        }
    }
    if differ.is_empty() {
        return Answer::Ok(value(format!(
            "{alike} of {} keys loaded as {layout} compiled them",
            loaded.len()
        )));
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
        Err(why) => {
            Err(Answer::from(why).reworded(|why| format!("{what} could not be read: {why}")))
        }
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

/// How much of a text file is read on the machine past its beginning: more
/// than any bundle of certificates and a key, and a bound on a log that
/// happens to be text.
const TEXT_LIMIT: u64 = 16 * 1024 * 1024;

/// Directories that are the kernel talking rather than the image.
const NOT_THE_IMAGE: &[&str] = &["/proc", "/sys", "/dev", "/run"];

/// The first file under a directory that looks like private key material,
/// each directory's files looked at in the order of their names and its
/// directories walked after them, in the order of theirs
/// ([`in_walking_order`]): the same file named on every file system.
///
/// A text file is read whole, a binary by its beginning (see
/// [`holds_a_private_key`]). A directory or a file that cannot be read is an
/// answer of its own: what could not be looked at was not seen to hold no
/// key, and a claim about it is not a pass.
fn private_key_under(root: &Path, own: &[&str]) -> Result<Looked, Answer> {
    let mut files_seen = 0_usize;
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
            files_seen += 1;
            if holds_a_private_key(&path).map_err(unreadable(&path))? {
                return Ok(Looked {
                    key: Some(path.to_string_lossy().into_owned()),
                    files: files_seen,
                });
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
    Ok(Looked {
        key: None,
        files: files_seen,
    })
}

/// What the walk for a private key came to: the first file found to hold
/// one, if any, and how many files it looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Looked {
    /// The first file that holds a private key, by its path.
    key: Option<String>,
    /// The files looked at, that one among them.
    files: usize,
}

/// What a walk says of `path`, which it could not look at: what could not
/// be looked at was not seen to hold nothing ([`unlooked`]).
fn unreadable(path: &Path) -> impl FnOnce(std::io::Error) -> Answer + '_ {
    move |error| unlooked(path, &error)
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
/// Beside them, how many directories were walked.
fn logs_under(root: &Path, excused: &[&str]) -> Result<(Vec<String>, usize), Answer> {
    let excused = |path: &Path| {
        excused
            .iter()
            .any(|excused| path == Path::new(excused) || path.starts_with(excused))
    };
    let (mut found, mut walked) = (Vec::new(), 0_usize);
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        walked += 1;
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
    Ok((found, walked))
}

/// Whether a file holds a private key in a text form keys are kept in.
///
/// The build's own check, asked again of the running machine by the one
/// judgement of it ([`atomos_secret_patterns::private_key_in_file`]): a text
/// file read to [`TEXT_LIMIT`] past its beginning, not only its beginning,
/// because in a bundle the key comes after the certificates, and a binary
/// by its beginning alone, which is read first -- the rest only where it
/// holds no NUL. Both are prefixes of the one bounded read
/// (`atomos_syscall_process::bounded::prefix`), what lies past them not
/// read: a key there is not seen (REQ-TEST-789).
fn holds_a_private_key(path: &Path) -> Result<bool, std::io::Error> {
    let mut file = std::fs::File::open(path)?;
    let beginning = atomos_secret_patterns::BEGINNING as u64;
    let mut contents = bounded::prefix(&mut file, beginning)?;
    if !contents.contains(&0) {
        contents.extend(bounded::prefix(file, TEXT_LIMIT)?);
    }
    Ok(atomos_secret_patterns::private_key_in_file(&contents).is_some())
}

/// What a walk of a tree answers where `path` in it could not be looked at,
/// as `error` says: what could not be looked at was seen to hold nothing by
/// nobody -- refused where the system denied it ([`Answer::failed_by`]).
fn unlooked(path: &Path, error: &std::io::Error) -> Answer {
    Answer::failed_by(
        error.kind(),
        format!("{} could not be looked at: {}", path.display(), said(error)),
    )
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
/// claim's own words -- a script's, written to say why -- as the reason it
/// gives, never cut by a line's length (roadmap M0.649: a reason cut at 240
/// characters lost what the host took, which a claim then said at its end);
/// each of its lines after the one before, `; ` between them, as the line
/// the daemon says it on is one. A flood of output is no reason: past
/// [`SAID_AT_MOST`] bytes its first half and its last are said, the bytes
/// left out between them counted -- the whole stays where it is read from,
/// not on the serial line, whose lock a line holds while it is written
/// (measurement 0484).
pub(crate) fn complaint(said: &str) -> String {
    let lines: Vec<&str> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let whole = lines.join("; ");
    if whole.len() <= SAID_AT_MOST {
        return whole;
    }
    let half = SAID_AT_MOST / 2;
    let first = whole.floor_char_boundary(half);
    let last = whole.ceil_char_boundary(whole.len() - half);
    let (head, tail) = (
        whole.get(..first).unwrap_or_default(),
        whole.get(last..).unwrap_or_default(),
    );
    format!("{head} [{} bytes left out] {tail}", last - first)
}

/// The most bytes of what a command printed that its failure says: 8 KiB,
/// as many as the claims' own scripts note of what they read.
pub(crate) const SAID_AT_MOST: usize = 8 * 1024;

/// The most characters of a command a failure says: past them a script's
/// text is cut, never what it said, nor what the machine's host took
/// (roadmap M0.649) -- the claims file holds the script whole, and the
/// answer's `asked=` says it whole or by its digest.
const COMMAND_SHOWN: usize = 240;

/// `argv` as a failure says it: its words, a space between, cut at
/// [`COMMAND_SHOWN`] characters.
pub(crate) fn command(argv: &[&str]) -> String {
    cut(&argv.join(" "), COMMAND_SHOWN)
}

/// How a command ended, `how`, and what it said: its [`complaint`] after
/// it, where it said anything.
pub(crate) fn ended(how: &str, said: &str) -> String {
    match complaint(said) {
        said if said.is_empty() => how.to_owned(),
        said => format!("{how}: {said}"),
    }
}

/// `said` of `argv`, as a failure of a command says it: its own words
/// first, the command after them, cut by [`command`].
pub(crate) fn with_command(said: &str, argv: &[&str]) -> String {
    format!("{said}; the command: {}", command(argv))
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
