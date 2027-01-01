// SPDX-License-Identifier: Apache-2.0

//! The tests of a machine's claims about the slot it runs from and the
//! version in it.

use std::fmt::Write as _;
use std::path::Path;

use atomos_brake::class::Class;
use atomos_cryptography::tpm_policy::nv::NvIndex;

use super::super::{Argv, Breaker, Check, Outcome};
use super::{
    Asked, Floored, Half, ON_THE_MACHINE, blessed, checks_fall_back_asked, floor_held,
    on_the_machine,
};
use crate::schema::update::{FLOOR, Published, RAISE};

/// The version the machine in these tests says it runs.
const VERSION: &str = "20261213t0900z";

/// The version the breaker of the minimum's claims binds over the
/// image's `os-release`: of the day before the floor's epoch.
const BEFORE_THE_EPOCH: &str = "20251231t0000z";

/// How many seconds the claim of the minimum waits, in these tests, for
/// its half to be the day of the version that runs.
const FLOOR_WAITS: u32 = 1;

/// What the unit that reads the minimum said this boot, in the tests
/// where it stands: its journal read as the claim reads it, the last
/// lines of it in what a failure says.
const FLOOR_SAID: &str = "[minimum-in-force] the minimum version stands";

/// What the stand-in systemd of [`asked`] says failed, as `systemctl
/// --failed --plain --no-legend` says a unit.
const FAILED: &str = "ssh.service loaded failed failed";

/// `PATH` with `programs` first: the stand-ins a test gives a claim in
/// place of the machine's own (CONTRIBUTING §7); then an image's own
/// directories, where the environment the claim runs in is laid over
/// the machine's (decision 0077) -- never a directory of the person's
/// the overlay does not cover.
pub(super) fn first_on_the_path(programs: &Path) -> String {
    format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", programs.display())
}

/// What the claim of `half` -- `updates:floor` or `updates:recorded`
/// -- says on a machine that runs `version` and whose TPM's counter
/// answers `count` and the record beside it `record` -- nothing for an
/// index that does not answer -- the unit that reads the minimum having
/// said `said`: whether it held, and what it said. Its systemd and its
/// journal are stand-ins, as a machine answers once the raise has ended
/// well -- never the systemd of the machine the test runs on
/// (CONTRIBUTING §7).
fn floor_asked(
    (version, half): (&str, Half),
    (count, record): (Option<u64>, Option<u64>),
    said: &str,
) -> (bool, String) {
    floor_asked_unset((version, half), (count, record), said, None)
}

/// What the unit that reads the minimum left of a half at boot.
#[derive(Debug, Clone, Copy)]
enum AtBoot {
    /// Its eight bytes.
    Read(u64),
    /// None, the TPM holding none, and marked so.
    Marked,
    /// Nothing at all: no bytes, and no mark.
    Nothing,
    /// None, marked so, beside the mark that the TPM refused it: a
    /// record there that could not be read.
    Refused,
}

/// What [`floor_asked`] says on a machine whose clock nothing can set,
/// where `unset` is whether the raise is loaded and never started its
/// command, what it said this boot, and what the unit that reads the
/// minimum left of the half at boot.
fn floor_asked_unset(
    (version, half): (&str, Half),
    (count, record): (Option<u64>, Option<u64>),
    said: &str,
    unset: Option<(bool, &str, AtBoot)>,
) -> (bool, String) {
    let Claimed { held, said, .. } = floor_claimed(
        (version, half),
        (count, record),
        said,
        unset,
        (Raise::Done, FLOOR_WAITS),
    );
    (held, said)
}

/// The unit that raises the minimum, as the stand-in systemd of
/// [`floor_claimed`] says it is each time the claim asks.
#[derive(Debug, Clone, Copy)]
enum Raise {
    /// Ended well before the claim asked.
    Done,
    /// Ran before the claim asked and stays active, as the raise does
    /// once it ran (`RemainAfterExit=yes`): never inactive since.
    Remained,
    /// Failed before the claim asked.
    Failed,
    /// Never started this boot, the unit that reads the minimum
    /// standing: nothing the claim sees ends it.
    NeverStarted,
    /// Never started this boot, as the unit that reads the minimum,
    /// which it requires, failed.
    Unread,
    /// Activating, whenever the claim asks.
    Activating,
    /// Activating for the claim's questions before its `n`-th; by
    /// that one it raised the counter to the day of [`VERSION`], the
    /// count 347, and ended well -- the counter written before the
    /// unit ends, as the raise writes it.
    EndsAt(usize),
    /// Activating, its first answer given only after the seconds it
    /// holds -- past the claim's whole wait: a first question that
    /// outlasts the bound, which a wait counted before its pause ends
    /// at once, and this one asks once more.
    AnsweredLate(u32),
}

impl Raise {
    /// What the stand-in systemd says of the raise until it ends: the
    /// monotonic times it entered and left the inactive state -- 0
    /// for never -- its active state and its result; and of the unit
    /// that reads the minimum, its result and whether it failed.
    fn says(self) -> (u64, u64, &'static str, &'static str, &'static str, u8) {
        match self {
            Self::Done => (2_000_000, 1_000_000, "inactive", "success", "success", 1),
            Self::Remained => (0, 1_000_000, "active", "success", "success", 1),
            Self::Failed => (2_000_000, 1_000_000, "failed", "exit-code", "success", 1),
            Self::NeverStarted => (0, 0, "inactive", "success", "success", 1),
            Self::Unread => (0, 0, "inactive", "success", "exit-code", 0),
            Self::Activating | Self::EndsAt(_) | Self::AnsweredLate(_) => {
                (0, 1_000_000, "activating", "success", "success", 1)
            }
        }
    }

    /// Writes the stand-in systemd that says the raise is as `self`
    /// says, into `at`'s `programs/`: each question whether the raise
    /// ended a line of `at`'s `asked`, the boot clock's hundredths then;
    /// the first answered late where `self` says so; and where it ends,
    /// the counter in `at`'s `counter` raised before it says so.
    fn stand_in(self, at: &Path) {
        let (entered, left, state, result, floor, floor_failed) = self.says();
        let (ends_at, late) = match self {
            Self::EndsAt(n) => (n, 0),
            Self::AnsweredLate(seconds) => (0, seconds),
            _ => (0, 0),
        };
        let (asked, ended) = (at.join("asked"), at.join("ended"));
        let kept = at.join("counter");
        let raised_to = at.join("counter-raised");
        std::fs::write(&raised_to, 347_u64.to_be_bytes()).expect("written");
        atomos_testkit::executable::write(
            at.join("programs/systemctl"),
            format!(
                "#!/bin/sh\ncase \"$*\" in\n  'show -P \
                 InactiveEnterTimestampMonotonic {RAISE}')\n    read -r up _ < /proc/uptime\n    \
                 echo \"${{up%.*}}${{up#*.}}\" >> {asked}\n    \
                 if [ {late} -gt 0 ] && [ \"$(grep -c '' {asked})\" -eq 1 ]; then sleep \
                 {late}; fi\n    if [ {ends_at} -gt 0 ] && [ \"$(grep -c '' {asked})\" -ge {ends_at} ]; \
                 then cat {raised_to} > {kept}; : > {ended}; fi\n    if [ -e {ended} ]; \
                 then echo 2000000; else echo {entered}; fi ;;\n  'show -P \
                 InactiveExitTimestampMonotonic {RAISE}') echo {left} ;;\n  'show -P \
                 ExecMainStartTimestampMonotonic {RAISE}') echo 0 ;;\n  'show -P \
                 ActiveState {RAISE}') if [ -e {ended} ]; then echo inactive; else echo \
                 {state}; fi ;;\n  'show -P Result {RAISE}') echo {result} ;;\n  'show -P \
                 Result {FLOOR}') echo {floor} ;;\n  '-q is-failed {FLOOR}') exit \
                 {floor_failed} ;;\n  *) exit 1 ;;\nesac\n",
                asked = asked.display(),
                ended = ended.display(),
                kept = kept.display(),
                raised_to = raised_to.display(),
            ),
            0o755,
        );
    }
}

/// What a claim of the minimum did: whether it held, what it said, and
/// when it asked whether the raise ended -- once before each reading of
/// the TPM.
struct Claimed {
    /// Whether it held.
    held: bool,
    /// What it said, on its standard output and error.
    said: String,
    /// The boot clock at each question, in hundredths of a second, as
    /// [`boot_clock`] reads it.
    asked: Vec<u64>,
}

/// When a stand-in was asked, as it wrote it into `log`: the boot clock
/// in hundredths of a second, a line a question -- none where it was
/// never asked.
fn questions_at(log: &Path) -> Vec<u64> {
    std::fs::read_to_string(log).map_or_else(
        |_| Vec::new(),
        |log| {
            log.lines()
                .map(|at| at.parse().expect("hundredths of the boot clock"))
                .collect()
        },
    )
}

/// The kernel's boot clock, `/proc/uptime`, in hundredths of a second:
/// what the claims count their waits on.
fn boot_clock() -> u64 {
    let uptime = std::fs::read_to_string("/proc/uptime").expect("the boot clock read");
    let (seconds, hundredths) = uptime
        .split_whitespace()
        .next()
        .and_then(|up| up.split_once('.'))
        .expect("seconds and hundredths");
    format!("{seconds}{hundredths}").parse().expect("a count")
}

/// What [`floor_asked_unset`] says where the raise is as `raise` says,
/// and the claim waits for it `seconds` at the most -- its systemd and
/// its journal stand-ins, never the systemd of the machine the test
/// runs on (CONTRIBUTING §7) -- and when it asked.
fn floor_claimed(
    (version, half): (&str, Half),
    (count, record): (Option<u64>, Option<u64>),
    said: &str,
    unset: Option<(bool, &str, AtBoot)>,
    (raise, seconds): (Raise, u32),
) -> Claimed {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let at = directory.path();
    let programs = at.join("programs");
    std::fs::create_dir(&programs).expect("made");
    raise.stand_in(at);
    let kept = at.join("counter");
    let log = at.join("said");
    std::fs::write(&log, said).expect("written");
    let os_release = at.join("os-release");
    std::fs::write(&os_release, format!("ID=atomos\nIMAGE_VERSION={version}\n")).expect("written");
    if let Some(count) = count {
        std::fs::write(&kept, count.to_be_bytes()).expect("written");
    }
    let counted = format!("cat {}", kept.display());
    let written = at.join("record");
    if let Some(record) = record {
        std::fs::write(&written, record.to_be_bytes()).expect("written");
    }
    let recorded = format!("cat {}", written.display());
    let raised_log = at.join("raised");
    let raised = format!("cat {}", raised_log.display());
    let read = at.join("read");
    let absent = at.join("absent");
    let refusal = at.join("refused");
    let refused = refusal.display().to_string();
    let (read_path, absent_path) = (read.display().to_string(), absent.display().to_string());
    let none = [absent_path.as_str()];
    let unset = unset.map(|(never_ran, raise_said, at_boot)| {
        std::fs::write(&raised_log, raise_said).expect("written");
        match at_boot {
            AtBoot::Read(at_boot) => {
                std::fs::write(&read, at_boot.to_be_bytes()).expect("written");
            }
            AtBoot::Marked => std::fs::write(&absent, b"").expect("written"),
            AtBoot::Nothing => {}
            AtBoot::Refused => {
                std::fs::write(&absent, b"").expect("written");
                std::fs::write(&refusal, b"proven\nrefused\n").expect("written");
            }
        }
        super::Unset {
            never_ran: if never_ran { "true" } else { "false" },
            raised: &raised,
            read: &read_path,
            refused: &refused,
            none: if half == Half::Record { &none } else { &[] },
        }
    });
    let argv = floor_held(&Floored {
        os_release: &os_release.display().to_string(),
        counted: &counted,
        recorded: &recorded,
        said: &format!("cat {}", log.display()),
        half,
        seconds,
        unset,
    });
    let out = atomos_testkit::run::pinned(&argv[0])
        .args(&argv[1..])
        .env("PATH", first_on_the_path(&programs))
        .output()
        .expect("timeout runs");
    let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&out.stderr));
    Claimed {
        held: out.status.success(),
        said,
        asked: questions_at(&at.join("asked")),
    }
}

/// A machine pushed to (decision 0098) whose vault opens at boot, and
/// so gives the receiver its key, and whose clock a time server on its
/// network sets: every claim of the updater's.
pub(super) fn receiving() -> crate::schema::Config {
    // A network it provides, which its file names for the receiver, and
    // a time server there; and a vault opened at boot: a project that
    // admits an administrator references the receiver's key in it, so
    // that it opens for something.
    let mut config = crate::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
         vlan: 10\ntime:\n  servers: [192.168.10.123]\n",
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
    )
    .expect("parses");
    config.updates = crate::project::image("gw.atomos.yaml", "updates:\n  reachable_from: [lan]\n")
        .expect("parses")
        .updates;
    config.published = Some(Published {
        project: "office".to_owned(),
        at: crate::error::Location { line: 7, column: 3 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
        standing: None,
    });
    assert!(crate::schema::time::settable(&config));
    config
}

/// The same machine with no time server: nothing it reaches can set its
/// clock -- an installation, on a network the internet is not on.
pub(super) fn unclocked() -> crate::schema::Config {
    let mut config = receiving();
    config.time = None;
    assert!(!crate::schema::time::settable(&config));
    config
}

/// The claim of `claims` called `id`: the claims of the updater's are
/// looked up by name, as their order is what the machine starts units
/// in.
pub(super) fn claimed<'a>(claims: &'a [super::Expectation], id: &str) -> &'a super::Expectation {
    claims
        .iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| panic!("no claim {id}"))
}

/// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
/// The hardware's reader is held to the machine's graphics cards where
/// it draws a session on its screen, broken by its PCI functions
/// hidden; a machine that draws none, which may have no card to hide,
/// is asked nothing of them.
#[test]
fn the_graphics_cards_are_claimed_where_the_machine_draws_a_session() {
    let graphics = |config: &crate::schema::Config| {
        super::derive(config)
            .into_iter()
            .find(|claim| claim.id == "updates:hardware_graphics")
    };
    assert_eq!(graphics(&receiving()), None);
    let mut drawn = receiving();
    let desktop = crate::project::image(
        "laptop.atomos.yaml",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
         desktop:\n  users: [ada]\n",
    )
    .expect("parses");
    drawn.users = desktop.users;
    drawn.desktop = desktop.desktop;
    let claim = graphics(&drawn).expect("claimed");
    assert_eq!(claim.level, super::Level::Two);
    assert_eq!(
        claim.breaker,
        super::super::dropped_in(
            super::HARDWARE,
            super::super::Section::Service,
            "TemporaryFileSystem=/sys/bus/pci:ro\n"
        )
    );
    assert!(matches!(claim.check, super::Check::HardwareSeen { .. }));
}

#[test]
fn the_restart_s_settings_are_claimed_where_a_person_s_session_decides() {
    // Requirement: M9.63 -- the updater of a machine with a desktop
    // restarts as the person's session there allows. Technique:
    // equivalence partitioning over whether the machine has a desktop.
    // Oracle: the line the settings file holds, and the field the claim
    // names.
    let desktop = crate::project::image(
        "gw.atomos.yaml",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
    )
    .expect("it reads");
    let mut config = receiving();
    let unsaid = super::derive(&config);
    assert!(!unsaid.iter().any(|claim| claim.id == "updates:restart"));
    config.desktop = desktop.desktop;
    let session = super::derive(&config);
    let claim = claimed(&session, "updates:restart");
    assert_eq!(claim.origin.field, "desktop");
    assert_eq!(
        claim.check,
        Check::FileContains {
            path: "/etc/atomos/update".to_owned(),
            needle: "restart session\n".to_owned(),
        }
    );
    assert_eq!(claim.breaker, Breaker::OfItsKind);
}

#[test]
fn the_floor_claims_read_the_tpm_until_the_raise_ended_under_its_timeout() {
    // The review of 2026-12-16 (finding 12): no wait of the claim's
    // own -- the raise's end, or its whole timeout at the most.
    let said = super::super::reading::read("-b -o cat --no-pager -u atomos-update-floor.service");
    for (half, held) in [(Half::Counter, "$count"), (Half::Record, "$record")] {
        let argv = floor_held(&Floored {
            os_release: "/usr/lib/os-release",
            counted: &on_the_machine(NvIndex::Minimum.handle()),
            recorded: &on_the_machine(NvIndex::Proven.handle()),
            said: &said,
            half,
            seconds: 1230,
            unset: None,
        });
        assert_eq!(argv[..4], ["timeout", "1240", "bash", "-c"]);
        for asked in [
            "count=$(/usr/lib/atomos/atomos-test-setup nv read 0x1a70001 2>/dev/null | od",
            "record=$(/usr/lib/atomos/atomos-test-setup nv read 0x1a70002 2>/dev/null | od",
            "want=$((day - 20454 + 1))",
            &format!("[ \"{held}\" = \"$want\" ] && exit 0"),
            "systemctl show -P InactiveEnterTimestampMonotonic atomos-update-raise.service",
            "[ \"$(systemctl show -P ActiveState atomos-update-raise.service 2>/dev/null)\" = \
             active ]",
            "systemctl -q is-failed atomos-update-floor.service",
            "[ -z \"$ended\" ] && [ -z \"$past\" ] || break",
            "sleep 1; boot_clock; [ \"$now\" -lt \"$bound\" ] 2>/dev/null || past=1; done",
            "boot_clock; bound=$((now + 123000 + 1)); past=; while :;",
            &said,
        ] {
            assert!(argv[4].contains(asked), "{asked}: {}", argv[4]);
        }
    }
}

#[test]
#[ignore = "an oracle: needs the pinned timeout, bash, sh, date, od, tr, cat, grep and tail, and the mechanism stage runs it"]
fn the_floor_claim_holds_where_the_counter_is_the_day_of_the_version_that_runs() {
    // 2026-12-13 is the 347th day of 2026: the count 347, and the
    // record beside the counter the same -- each claim holding its own
    // half, whatever the other's.
    let said = format!("{FLOOR_SAID}\n");
    let words = said.as_str();
    let counter = (VERSION, Half::Counter);
    let record = (VERSION, Half::Record);
    assert_eq!(
        floor_asked(counter, (Some(347), Some(347)), words),
        (true, String::new())
    );
    assert_eq!(
        floor_asked(counter, (Some(347), Some(346)), words),
        (true, String::new())
    );
    assert_eq!(
        floor_asked(record, (Some(346), Some(347)), words),
        (true, String::new())
    );
    // Its half a day short, a day ahead, or nothing read -- a record
    // written as none among them: said, with the other half.
    let read = |index: Option<u64>| index.map_or("unread".to_owned(), |n| n.to_string());
    for (asked, count, written) in [
        (counter, Some(346), Some(347)),
        (counter, Some(348), Some(347)),
        (counter, None, Some(347)),
        (record, Some(347), Some(346)),
        (record, Some(347), Some(0)),
        (record, Some(347), None),
    ] {
        let (held, said) = floor_asked(asked, (count, written), words);
        assert!(!held, "{asked:?} {count:?} {written:?}");
        assert!(
            said.contains(&format!(
                "the TPM's counter is {}, the record of the last version marked good beside it \
                 {}, and {VERSION} runs, whose day is the count 347",
                read(count),
                read(written)
            )),
            "{said}"
        );
        // And what the units did, as the machine's systemd and journal
        // say it: here, the stand-ins'.
        assert!(
            said.trim_end().ends_with(&format!(
                "{FLOOR}: success, {FLOOR_SAID} ; {RAISE}: inactive success"
            )),
            "{said}"
        );
    }
    // The breaker's: the image's os-release bound over by one that names
    // a version of the day before the epoch -- the count 0, which no
    // minimum holds -- whatever both halves hold of the version that
    // runs.
    for asked in [
        (BEFORE_THE_EPOCH, Half::Counter),
        (BEFORE_THE_EPOCH, Half::Record),
    ] {
        let (held, said) = floor_asked(asked, (Some(347), Some(347)), words);
        assert!(!held, "{asked:?}");
        assert!(
            said.contains(&format!(
                "and {BEFORE_THE_EPOCH} runs, whose day is the count 0"
            )),
            "{said}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs the pinned timeout, bash, sh, date, od, tr, cat, grep, tail and sleep, and the mechanism stage runs it"]
fn the_floor_claim_asks_until_the_raise_ended_or_its_wait_passed_and_judges_once_more() {
    // The counter a day short until the raise raises it: the claim
    // judges by the raise's state as the stand-in systemd says it,
    // whatever the clocks do.
    let said = format!("{FLOOR_SAID}\n");
    let asked = |raise: Raise, count: u64, seconds: u32| {
        floor_claimed(
            (VERSION, Half::Counter),
            (Some(count), Some(347)),
            said.as_str(),
            None,
            (raise, seconds),
        )
    };
    // Activating at the first question and the second, ended at the
    // third, the counter raised: asked until then, and held -- within a
    // wait far longer than the three questions take.
    let Claimed {
        held,
        said: told,
        asked: questions,
    } = asked(Raise::EndsAt(3), 346, 600);
    assert!(held, "{told}");
    assert_eq!((questions.len(), told.as_str()), (3, ""));
    // Ended before the first question: judged by it, raised or not,
    // and what the units did said where it does not hold.
    let Claimed {
        held,
        said: told,
        asked: questions,
    } = asked(Raise::Done, 347, 600);
    assert!(held, "{told}");
    assert_eq!((questions.len(), told.as_str()), (1, ""));
    // And where it stays active once it ran, as the raise does since
    // the review of 2026-12-26: ended all the same, judged at once and
    // never waited out to the bound.
    for (raise, floor, ending) in [
        (Raise::Done, "success", "inactive success"),
        (Raise::Remained, "success", "active success"),
        (Raise::Failed, "success", "failed exit-code"),
        (
            Raise::Unread,
            "exit-code",
            "inactive success, not started this boot",
        ),
    ] {
        let Claimed {
            held,
            said: told,
            asked: questions,
        } = asked(raise, 346, 600);
        assert!(!held, "{raise:?}: {told}");
        assert_eq!(questions.len(), 1, "{raise:?}: {told}");
        let found = "the TPM's counter is 346, the record of the last version marked good \
                     beside it 347";
        assert!(
            told.contains(found)
                && told.contains(&format!("{FLOOR}: {floor}, {FLOOR_SAID}"))
                && told.trim_end().ends_with(&format!("{RAISE}: {ending}")),
            "{raise:?}: {told}"
        );
    }
    // Not ended within the wait -- still activating, or never started
    // while the unit it requires stands: asked again until the wait
    // passed on the boot clock, never shorter than it, the last question
    // after it, and said. And where the first answer alone outlasts the
    // wait, asked once more after it all the same: a wait judged by the
    // time before its pause, as a whole second of the wall clock judged
    // it, stops at that one question.
    for (raise, ending) in [
        (Raise::Activating, "activating success"),
        (Raise::AnsweredLate(FLOOR_WAITS + 1), "activating success"),
        (
            Raise::NeverStarted,
            "inactive success, not started this boot",
        ),
    ] {
        let began = boot_clock();
        let Claimed {
            held,
            said: told,
            asked: questions,
        } = asked(raise, 346, FLOOR_WAITS);
        assert!(!held, "{raise:?}: {told}");
        // The claim read the clock after `began`, and its bound is a
        // hundredth past its wait: its last question no earlier.
        let bound = began + u64::from(FLOOR_WAITS) * 100 + 1;
        assert!(
            questions.len() >= 2 && questions.last().is_some_and(|last| *last >= bound),
            "{raise:?}, asked at {questions:?} of the boot clock, the bound {bound}: {told}"
        );
        assert!(
            told.trim_end().ends_with(&format!("{RAISE}: {ending}")),
            "{raise:?}: {told}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs the pinned timeout, bash, sh, date, od, tr, cat, grep and tail, and the mechanism stage runs it"]
fn a_minimum_nothing_could_raise_holds_where_it_is_still_as_read_at_boot() {
    // Nothing the machine reaches can set its clock: the raise's wait
    // says the clock is not set, and it raises nothing (decision 0078:
    // closed, not open). Each half
    // holds where the raise never started its command and the half is
    // what was read at boot -- the record's absence too, as marked --
    // and no more than the version's count, whatever is left of what
    // the raise said; and not where the raise ran, the half moved
    // since, was read neither then nor now, or is above the version that
    // runs.
    use AtBoot::{Marked, Nothing, Read, Refused};
    let never = "[clock-not-synchronised] the clock is not synchronised after 0 s: no \
                 source met the quorum yet\n";
    // As journalctl -u gives it: the raise's line, and systemd's after.
    let said =
        format!("{never}Condition check resulted in atomos-update-raise.service being skipped.\n");
    let floor_said = "";
    let counter = (VERSION, Half::Counter);
    let record = (VERSION, Half::Record);
    for (asked, now, at_boot) in [
        (counter, (Some(1), None), Read(1)),
        (record, (Some(1), None), Marked),
        (record, (Some(1), Some(9)), Read(9)),
    ] {
        for words in [said.as_str(), ""] {
            // Its words gone with the journal's retention, or its result
            // forgotten by `systemctl reset-failed`, the half is still
            // what it was.
            assert_eq!(
                floor_asked_unset(asked, now, floor_said, Some((true, words, at_boot))),
                (true, String::new()),
                "{asked:?} {now:?} {at_boot:?} {words:?}"
            );
        }
    }
    // The day of the version that runs holds as it does anywhere.
    assert_eq!(
        floor_asked_unset(
            counter,
            (Some(347), None),
            floor_said,
            Some((false, "", Read(1)))
        ),
        (true, String::new())
    );
    for (asked, now, (never_ran, at_boot)) in [
        // The raise ran its command, which reads the half again.
        (counter, (Some(1), None), (false, Read(1))),
        // Moved since it was read: raised, or lowered by a breaker.
        (counter, (Some(2), None), (true, Read(1))),
        (record, (Some(1), Some(8)), (true, Read(9))),
        // Written where none was.
        (record, (Some(1), Some(9)), (true, Marked)),
        // Read neither at boot nor now: a counter is always there, and
        // a record's absence is marked.
        (counter, (None, None), (true, Marked)),
        (record, (Some(1), None), (true, Nothing)),
        // None read, as the TPM refused it the record then -- and now.
        (record, (Some(1), None), (true, Refused)),
        // Above the version that runs, as read at boot: a version older
        // than the minimum.
        (counter, (Some(348), None), (true, Read(348))),
        (record, (Some(1), Some(348)), (true, Read(348))),
    ] {
        let (held, told) =
            floor_asked_unset(asked, now, floor_said, Some((never_ran, &said, at_boot)));
        assert!(!held, "{asked:?} {now:?} {never_ran} {at_boot:?}");
        let half = if asked.1 == Half::Counter {
            "count"
        } else {
            "record"
        };
        let read = match at_boot {
            Read(value) => value.to_string(),
            Marked | Nothing | Refused => "unread".to_owned(),
        };
        // What was read at boot first, as a report keeps only the start;
        // the raise's own word last, not systemd's.
        assert!(
            told.starts_with(&format!(
                "the {half} read at boot {read}; the TPM's counter is "
            )) && told
                .trim_end()
                .ends_with(&format!(" and said: {}", never.trim_end())),
            "{told}"
        );
        // When the raise started its command, as the machine's systemd
        // says it: here, the stand-in's, which never started it.
        assert!(
            told.contains(&format!("; {RAISE} started its command at 0 us and said: ")),
            "{told}"
        );
    }
    // The breaker's version bound over the image's os-release, of the
    // day before the epoch: below every count read at boot, so not.
    let (held, told) = floor_asked_unset(
        (BEFORE_THE_EPOCH, Half::Counter),
        (Some(1), None),
        floor_said,
        Some((true, &said, Read(1))),
    );
    assert!(!held, "{told}");
}

#[test]
fn a_machine_whose_clock_nothing_can_set_is_claimed_as_it_is() {
    // An installation on a network the internet is not on, with no time
    // server (the writer's claims there are `pushed`'s): the minimum's
    // claims hold the half to what was read of it at boot, unrefused,
    // the raise never having started its command -- not to the raise's
    // result, which `systemctl reset-failed` forgets, nor to its words,
    // which the journal's retention drops -- telling what the raise said
    // where they fail.
    let claims = super::derive(&unclocked());
    for id in ["updates:floor", "updates:recorded"] {
        let Check::CommandSucceeds { argv } = &claimed(&claims, id).check else {
            panic!("{id}");
        };
        for asked in [
            // The raise loaded, its command never started: what systemd
            // keeps through `systemctl reset-failed`.
            "[ \"$(systemctl show -P LoadState atomos-update-raise.service 2>/dev/null)\" = \
             loaded ] && [ \"$(systemctl show -P ExecMainStartTimestampMonotonic \
             atomos-update-raise.service 2>/dev/null)\" = 0 ] && exit 0; ",
            " read at boot ${read:-unread}; ",
            "said: $(/usr/lib/atomos/atomos-testd read-journal -- -b -o cat --no-pager -u \
             atomos-update-raise.service 2>&1 | grep -E '^\\[[a-z0-9-]+\\] |atomos-(update|time): ' | tail -n 1)",
        ] {
            assert!(argv[4].contains(asked), "{id}: {asked}: {}", argv[4]);
        }
        let refused = if id == "updates:floor" {
            "[ ! -e /run/atomos-update-floor/failed ]"
        } else {
            "[ ! -e /run/atomos-update-floor/proven-failed ]"
        };
        assert!(argv[4].contains(refused), "{id}: {}", argv[4]);
        assert!(
            !argv[4].contains("exec-condition") && !argv[4].contains("atomos-time wait"),
            "{id}: {}",
            argv[4]
        );
    }
    let Check::CommandSucceeds { argv } = &claimed(&claims, "updates:floor").check else {
        panic!("floor");
    };
    assert!(argv[4].contains("od -An -tu8 --endian=big /run/atomos-update-floor/count "));
    let Check::CommandSucceeds { argv } = &claimed(&claims, "updates:recorded").check else {
        panic!("recorded");
    };
    assert!(
        argv[4].contains("od -An -tu8 --endian=big /run/atomos-update-floor/proven ")
            && argv[4].contains(
                "[ -n \"$read\" ] || [ -e /run/atomos-update-floor/proven-absent ] || [ -e \
                 /run/atomos-update-floor/proven-unwritten ] || [ -e \
                 /run/atomos-update-floor/proven-unbound ]"
            ),
        "{}",
        argv[4]
    );
    // And where something can set it, none of that.
    let clocked = super::derive(&receiving());
    for id in ["updates:floor", "updates:recorded"] {
        let Check::CommandSucceeds { argv } = &claimed(&clocked, id).check else {
            panic!("{id}");
        };
        assert!(
            !argv[4].contains("read at boot")
                && !argv[4].contains("ExecMainStartTimestampMonotonic"),
            "{id}: {}",
            argv[4]
        );
    }
}

/// What the claim `updates:checks_ordered` says where `systemctl`
/// answers `after` and `requires` for `boot-complete.target`: whether it
/// held, and what it said.
fn ordered_asked(after: &str, requires: &str) -> (bool, String) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let systemctl = directory.path().join("systemctl");
    atomos_testkit::executable::write(
        &systemctl,
        format!(
            "#!/bin/sh\ncase \"$3\" in After) echo \"{after}\";; Requires) echo \"{requires}\";; \
             esac\n"
        ),
        0o755,
    );
    let out = atomos_testkit::run::pinned("bash")
        .args(["-c", super::CHECKS_ORDERED])
        .env("PATH", first_on_the_path(directory.path()))
        .output()
        .expect("bash runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
#[ignore = "an oracle: needs the pinned sh, cp, touch and rm, and the mechanism stage runs it"]
fn the_record_s_breaker_writes_it_a_day_lower_and_its_mend_writes_it_back() {
    // The review of 2026-12-16 (finding 5): `updates:recorded` broken
    // by the record one day lower, and mended by what it held. A script
    // stands in for the test's stand-in for atomos Setup, an index a
    // file: that it lowers and writes back the record in a TPM by the
    // write policy is the swtpm oracle's of atomos-test-setup.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let at = directory.path();
    let index = at.join("index");
    std::fs::write(&index, b"347").expect("written");
    let program = at.join("atomos-test-setup");
    atomos_testkit::executable::write(
        &program,
        format!(
            "#!/bin/sh
[ \"$1\" = nv ] || exit 1
case \"$2\" in
\
             lower) if [ -e {index} ]; then cp {index} \"$3\" && printf 346 > {index}; fi ;;
\
             restore) cp \"$3\" {index} ;;
*) exit 1 ;;
esac
",
            index = index.display()
        ),
        0o755,
    );
    let claim = super::recorded(crate::expectations::Origin::defaulted("update"), true);
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claim.breaker
    else {
        panic!("{:?}", claim.breaker);
    };
    // A record lowered is another answer of the floor's script.
    assert_eq!(*outcome, Outcome::Otherwise);
    let kept = at.join("kept");
    let renamed = at.join("renamed");
    let instead = at.join("instead");
    // The version's day bound over `os-release`, which a test cannot
    // mount, stood in for by a file made and taken away.
    let here = |command: &str| {
        command
            .replace(
                atomos_test_world::SETUP_PROGRAM,
                &program.display().to_string(),
            )
            .replace(super::RENAMED_INSTEAD, &instead.display().to_string())
            .replace(super::RECORD_KEPT, &kept.display().to_string())
            .replace(super::RENAMED, &format!("touch {}", renamed.display()))
            .replace(super::NAMED_AGAIN, &format!("rm {}", renamed.display()))
    };
    let ran = |command: &str| {
        let out = atomos_testkit::run::pinned("sh")
            .args(["-c", &here(command)])
            .output()
            .expect("sh runs");
        assert!(out.status.success(), "{command}: {out:?}");
    };
    ran(breaks);
    assert_eq!(std::fs::read(&index).expect("read"), b"346");
    assert_eq!(std::fs::read(&kept).expect("kept"), b"347");
    assert!(!renamed.exists(), "a record there is broken by itself");
    ran(mends);
    assert_eq!(std::fs::read(&index).expect("read"), b"347");
    assert!(!kept.exists(), "the kept record left behind");
    // No record written -- nothing anchored the minimum yet: the
    // version's day broken instead, and put back.
    std::fs::remove_file(&index).expect("removed");
    ran(breaks);
    assert!(renamed.exists() && instead.exists() && !kept.exists());
    ran(mends);
    assert!(!renamed.exists() && !instead.exists() && !index.exists());
}

#[test]
#[ignore = "an oracle: needs the pinned bash, and the mechanism stage runs it"]
fn the_ordering_claim_holds_where_the_target_is_after_every_check() {
    assert_eq!(
        ordered_asked(
            "sysinit.target nftables.service atomos-update-floor.service",
            "sysinit.target atomos-update-floor.service nftables.service"
        ),
        (true, String::new())
    );
    let (held, said) = ordered_asked(
        "sysinit.target atomos-update-floor.service",
        "sysinit.target nftables.service atomos-update-floor.service",
    );
    assert!(!held);
    assert!(
        said.contains("requires nftables.service, and is not ordered after it"),
        "{said}"
    );
    // A name that is a part of another's is not taken for it.
    let (held, _) = ordered_asked("sysinit.target-x", "sysinit.target");
    assert!(!held);
    let (held, said) = ordered_asked("sysinit.target", "");
    assert!(!held && said.contains("requires nothing"), "{said}");
}

/// What the claim `updates:checks_fall_back` says where `systemctl`
/// answers `wants` for the target a failed check reaches, `requires`
/// for `boot-complete.target`, and for each unit its `OnFailure=` and
/// `RestartMode=` from `units`: whether it held, and what it said.
fn fall_back_asked(wants: &str, requires: &str, units: &[(&str, &str, &str)]) -> (bool, String) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let systemctl = directory.path().join("systemctl");
    let mut answers = format!(
        "#!/bin/sh\ncase \"$3 $4\" in \"Requires boot-complete.target\") echo \"{requires}\";;\n"
    );
    writeln!(
        answers,
        "\"Wants atomos-update-check-failed.target\") echo \"{wants}\";;"
    )
    .expect("a string");
    for (unit, on_failure, mode) in units {
        for (property, value) in [("OnFailure", on_failure), ("RestartMode", mode)] {
            writeln!(answers, "\"{property} {unit}\") echo \"{value}\";;").expect("a string");
        }
    }
    answers.push_str("*) echo \"asked $*\" >&2; exit 1;;\nesac\n");
    atomos_testkit::executable::write(&systemctl, answers, 0o755);
    let out = atomos_testkit::run::pinned("bash")
        .args(["-c", &checks_fall_back_asked()])
        .env("PATH", first_on_the_path(directory.path()))
        .output()
        .expect("bash runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
#[ignore = "an oracle: needs the pinned bash, and the mechanism stage runs it"]
fn the_fall_back_claim_holds_where_every_check_starts_the_fallback_at_its_first_failure() {
    let failed = "atomos-update-check-failed.target";
    let fallback = "atomos-update-fallback.service";
    let floor = ("atomos-update-floor.service", failed, "normal");
    let ssh = (
        "ssh.service",
        "notify-failure.service atomos-update-check-failed.target",
        "normal",
    );
    // A target it requires is no check, and asked nothing.
    assert_eq!(
        fall_back_asked(
            fallback,
            "sysinit.target atomos-update-floor.service ssh.service",
            &[floor, ssh]
        ),
        (true, String::new())
    );
    // A check that reaches no target, or another's of a longer name.
    for on_failure in ["", "atomos-update-check-failed.target-x", fallback] {
        let (held, said) = fall_back_asked(
            fallback,
            "ssh.service",
            &[("ssh.service", on_failure, "normal")],
        );
        assert!(!held);
        assert!(
            said.contains("ssh.service, a check of the boot's assessment, does not reach"),
            "{said}"
        );
    }
    // The target wanting no fallback, or another's of a longer name.
    for wants in ["", "atomos-update-fallback.service-x"] {
        let (held, said) = fall_back_asked(wants, "ssh.service", &[ssh]);
        assert!(!held);
        assert!(
            said.contains(
                "atomos-update-check-failed.target does not want \
                 atomos-update-fallback.service"
            ),
            "{said}"
        );
    }
    // One that restarts past the failed state, its first failure
    // hidden from its fallback.
    let (held, said) = fall_back_asked(
        fallback,
        "ssh.service",
        &[("ssh.service", failed, "direct")],
    );
    assert!(!held);
    assert!(
        said.contains(
            "ssh.service, a check of the boot's assessment, restarts past the failed state \
             (direct): its first failure starts no fallback"
        ),
        "{said}"
    );
    let (held, said) = fall_back_asked(fallback, "", &[]);
    assert!(!held && said.contains("requires nothing"), "{said}");
}

#[test]
fn the_blessed_claim_waits_under_a_timeout_the_daemon_waits_out() {
    let argv = blessed(&ON_THE_MACHINE);
    assert_eq!(argv[..4], ["timeout", "130", "bash", "-c"]);
    for asked in [
        "/usr/lib/os-release",
        "/usr/lib/systemd/systemd-bless-boot status",
        "/efi/loader/entries/atomos_$IMAGE_VERSION.conf",
        "/efi/EFI/ATOMOS/atomos_$IMAGE_VERSION.efi",
        "boot_clock; bound=$((now + 12000 + 1)); past=; while :;",
        "sleep 1; boot_clock; [ \"$now\" -lt \"$bound\" ] 2>/dev/null || past=1; done",
    ] {
        assert!(argv[4].contains(asked), "{asked}: {}", argv[4]);
    }
}

/// What the claim says on a machine whose `systemd-bless-boot` answers
/// `states` in turn -- `fails` for one that fails -- whose ESP holds
/// `on_the_esp`, each a file's path under it, and whose systemd says
/// [`FAILED`]
/// failed -- a stand-in, never the systemd of the machine the test runs
/// on (CONTRIBUTING §7): whether it held, and what it said.
fn asked(states: &[&str], on_the_esp: &[&str], version: bool) -> (bool, String) {
    let (held, said, _) = asked_late(states, on_the_esp, version, 0);
    (held, said)
}

/// What [`asked`] says where the stand-in gives its first answer only
/// after `late` seconds, and when the claim asked: the boot clock at
/// each question, as [`boot_clock`] reads it.
fn asked_late(
    states: &[&str],
    on_the_esp: &[&str],
    version: bool,
    late: u32,
) -> (bool, String, Vec<u64>) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let at = directory.path();
    let os_release = at.join("os-release");
    let line = if version {
        format!("IMAGE_VERSION={VERSION}\n")
    } else {
        String::new()
    };
    std::fs::write(&os_release, format!("ID=atomos\n{line}")).expect("written");
    // A stand-in that answers the next of `states` each time it is run.
    let answers = states.join("\n") + "\n";
    std::fs::write(at.join("answers"), answers).expect("written");
    let bless_boot = at.join("systemd-bless-boot");
    atomos_testkit::executable::write(
        &bless_boot,
        format!(
            "#!/bin/sh\n\
             read -r up _ < /proc/uptime\n\
             echo \"${{up%.*}}${{up#*.}}\" >> {asked_at}\n\
             [ {late} -gt 0 ] && [ \"$(wc -l < {asked_at})\" -eq 1 ] && sleep {late}\n\
             state=$(head -n 1 {answers})\n\
             [ \"$(wc -l < {answers})\" -gt 1 ] && sed -i 1d {answers}\n\
             [ \"$state\" = fails ] && {{ echo 'Failed to read LoaderBootCountPath' >&2; \
             exit 1; }}\n\
             echo \"$state\"\n",
            answers = at.join("answers").display(),
            asked_at = at.join("asked").display(),
        ),
        0o755,
    );
    atomos_testkit::executable::write(
        at.join("systemctl"),
        format!(
            "#!/bin/sh\n[ \"$*\" = '--failed --plain --no-legend' ] || exit 1\necho \
             '{FAILED}'\n"
        ),
        0o755,
    );
    let esp = at.join("esp");
    for directory in ["loader/entries", "EFI/ATOMOS"] {
        std::fs::create_dir_all(esp.join(directory)).expect("an ESP");
    }
    for path in on_the_esp {
        std::fs::write(esp.join(path), b"MZ").expect("written");
    }
    let text = |path: &Path| path.display().to_string();
    let argv = blessed(&Asked {
        os_release: &text(&os_release),
        bless_boot: &text(&bless_boot),
        esp: &text(&esp),
        seconds: 2,
    });
    let out = atomos_testkit::run::pinned(&argv[0])
        .args(&argv[1..])
        .env("PATH", first_on_the_path(at))
        .output()
        .expect("timeout runs");
    let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), said, questions_at(&at.join("asked")))
}

#[test]
#[ignore = "an oracle: needs the pinned bash, timeout, sh, head, wc, sed, ls, tr and sleep, and the mechanism stage runs it"]
fn the_blessed_claim_asks_until_its_wait_passed_on_the_boot_clock_and_once_more_after() {
    let [entry, uki] = installed("");
    let named: &[&str] = &[&entry, &uki];
    // Still counted at every question: asked again until the wait of
    // two seconds passed on the boot clock -- the claim read it after
    // `began`, its bound a hundredth past -- the last question no
    // earlier, and said.
    let began = boot_clock();
    let (held, said, questions) = asked_late(&["indeterminate"], named, true, 0);
    assert!(
        !held && said.contains("is still counted after 2 s"),
        "{said}"
    );
    let bound = began + 2 * 100 + 1;
    assert!(
        questions.len() >= 2 && questions.last().is_some_and(|last| *last >= bound),
        "asked at {questions:?} of the boot clock, the bound {bound}: {said}"
    );
    // Still counted at a first answer that outlasts the whole wait,
    // marked good by the next: asked once more after the wait, and
    // held -- where a wait judged by the time before its pause, as a
    // whole second of the wall clock judged it, ends at the first.
    let (held, said, questions) = asked_late(&["indeterminate", "good"], named, true, 3);
    assert!(held, "{said}");
    assert_eq!((questions.len(), said.as_str()), (2, ""));
}

#[test]
#[ignore = "an oracle: needs the pinned bash, timeout, sh, head, wc, sed, ls, tr and sleep, and the mechanism stage runs it"]
fn the_blessed_claim_holds_where_the_boot_is_good_or_clean_and_its_entry_is_named_for_it() {
    let [entry, uki] = installed("");
    let named: &[&str] = &[&entry, &uki];
    // Installed, which nothing counted: clean.
    assert_eq!(asked(&["clean"], named, true), (true, String::new()));
    // Updated, its boots counted, and marked good while the claim waits.
    assert_eq!(
        asked(&["indeterminate", "good"], named, true),
        (true, String::new())
    );
}

/// The system entry of [`VERSION`], `count` in its name, and its UKI:
/// their paths under the ESP.
fn installed(count: &str) -> [String; 2] {
    [
        format!("loader/entries/atomos_{VERSION}{count}.conf"),
        format!("EFI/ATOMOS/atomos_{VERSION}.efi"),
    ]
}

#[test]
#[ignore = "an oracle: needs the pinned bash, timeout, sh, head, wc, sed, ls, tr and sleep, and the mechanism stage runs it"]
fn the_blessed_claim_says_which_state_or_file_it_found_where_it_does_not_hold() {
    let [entry, uki] = installed("");
    let [counted, _] = installed("+2-1");
    let [spent, _] = installed("+0-3");
    for (states, on_the_esp, version, says) in [
        // A boot still counted when the wait is over, with what failed.
        (
            &["indeterminate"][..],
            &[counted.as_str(), uki.as_str()][..],
            true,
            format!(
                "the boot of {VERSION} is still counted after 2 s: boot-complete.target was \
                 not reached; failed: {FAILED} "
            ),
        ),
        // One counted and marked bad.
        (
            &["bad"],
            &[],
            true,
            format!("status says the boot of {VERSION} is bad"),
        ),
        // The program that says it, failing: its own words, and that.
        (&["fails"], &[], true, "status failed".to_owned()),
        // Clean, as a boot that started the UKI at the fallback path
        // is: no system entry under its own name on the ESP it started
        // from.
        (
            &["clean"],
            &[uki.as_str()],
            true,
            format!(
                "atomos_{VERSION}.conf, the version's system entry under its own name, is \
                 not there"
            ),
        ),
        // Clean, but the system entry renamed as one with no tries
        // left: the breaker's.
        (
            &["clean"],
            &[spent.as_str(), uki.as_str()][..],
            true,
            format!("holds: atomos_{VERSION}+0-3.conf"),
        ),
        // The entry, and no UKI it starts.
        (
            &["good"],
            &[entry.as_str()][..],
            true,
            format!("atomos_{VERSION}.efi, the version's UKI, is not there"),
        ),
        // No version at all.
        (
            &["good"],
            &[entry.as_str(), uki.as_str()][..],
            false,
            "names no IMAGE_VERSION".to_owned(),
        ),
    ] {
        let (held, said) = asked(states, on_the_esp, version);
        assert!(!held, "{states:?} held");
        assert!(said.contains(&says), "{states:?}: {said}");
    }
    let (_, said) = asked(&["fails"], &[], true);
    assert!(
        said.contains("Failed to read LoaderBootCountPath"),
        "{said}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned bash, cat, tail and tr, and the mechanism stage runs it"]
fn the_entry_started_is_the_version_named_in_whatever_case_it_is_given() {
    // A version is written in small letters; an entry may be given in
    // capitals, its file renamed so on FAT. The entry of another
    // version, or of none, is not it.
    let temporary = tempfile::tempdir().expect("a directory");
    let file = temporary.path().join("LoaderEntrySelected-4a67b082");
    let path = file.display().to_string();
    let held = |entry: &str, version: &str| {
        let mut variable = vec![6, 0, 0, 0];
        for unit in entry.encode_utf16().chain([0]) {
            variable.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&file, variable).expect("written");
        atomos_testkit::run::pinned("bash")
            .args(["-c", &super::selected(&path)])
            .env("IMAGE_VERSION", version)
            .status()
            .expect("bash runs")
            .success()
    };
    for entry in [
        "atomos_20261214t0900z.conf",
        "ATOMOS_20261214T0900Z+2-1.CONF",
        "atomos_20261214t0900z+2-1.conf",
    ] {
        assert!(held(entry, "20261214t0900z"), "{entry}");
    }
    for (entry, version) in [
        ("atomos_20261213t0900z.conf", "20261214t0900z"),
        ("other.conf", "20261214t0900z"),
        ("atomos_20261214t0900z.conf", ""),
        // atomos Setup's entry of the version, and its UKI of old.
        ("atomos_20261214t0900z-setup.conf", "20261214t0900z"),
        ("atomos_20261214t0900z.efi", "20261214t0900z"),
    ] {
        assert!(!held(entry, version), "{entry} {version}");
    }
    // What does not hold, said: the entry started beside the version.
    held("atomos_20261213t0900z.conf", "20261214t0900z");
    let said = atomos_testkit::run::pinned("bash")
        .args(["-c", &super::selected(&path)])
        .env("IMAGE_VERSION", "20261214t0900z")
        .output()
        .expect("bash runs");
    assert_eq!(
        String::from_utf8_lossy(&said.stdout),
        "systemd-boot started atomos_20261213t0900z.conf, and 20261214t0900z runs\n"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned bash, cat, tail and tr, and the mechanism stage runs it"]
fn a_firmware_variable_is_read_whole_and_cut_in_a_pipe() {
    // efivarfs refuses a seek (Linux 6.12, `ESPIPE`): `tail` handed the
    // file seeks past its four bytes of attributes and fails, as
    // `updates:slot` did on every machine in stage 3. The file is read
    // whole by `cat`, and only the pipe is cut.
    let temporary = tempfile::tempdir().expect("a directory");
    let file = temporary.path().join("LoaderEntrySelected-4a67b082");
    let mut held = vec![6, 0, 0, 0];
    for unit in "atomos_20261214t0900z+2-1.conf".encode_utf16().chain([0]) {
        held.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&file, held).expect("written");
    let path = file.display().to_string();
    let script = super::variable(&path);
    assert!(
        script.starts_with(&format!("cat \"{path}\" | ")),
        "{script}"
    );
    let out = atomos_testkit::run::pinned("bash")
        .args(["-c", &script])
        .output()
        .expect("bash runs");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "atomos_20261214t0900z+2-1.conf"
    );
}

/// What `updates:unpinned` says, asked of `variables` -- each by its
/// name, with what it holds -- and of a `loader.conf` holding `conf`:
/// whether it holds, and what it said.
fn pinned(variables: &[(&str, &str)], conf: Option<&str>) -> (bool, String) {
    let temporary = tempfile::tempdir().expect("a directory");
    let (efivars, esp) = (temporary.path().join("vars"), temporary.path().join("esp"));
    std::fs::create_dir_all(&efivars).expect("made");
    std::fs::create_dir_all(esp.join("loader")).expect("made");
    for (name, entry) in variables {
        let mut held = vec![7, 0, 0, 0];
        for unit in entry.encode_utf16().chain([0]) {
            held.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(
            efivars.join(format!("{name}-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")),
            held,
        )
        .expect("written");
    }
    if let Some(conf) = conf {
        std::fs::write(esp.join("loader/loader.conf"), conf).expect("written");
    }
    let text = |path: &Path| path.display().to_string();
    let out = atomos_testkit::run::pinned("bash")
        .args(["-c", &super::unpinned(&text(&efivars), &text(&esp))])
        .output()
        .expect("bash runs");
    let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), said)
}

#[test]
#[ignore = "an oracle: needs the pinned bash, tail, tr, sed and grep, and the mechanism stage runs it"]
fn the_unpinned_claim_fails_where_the_boot_loader_is_told_to_start_an_entry() {
    // Nothing named, or the newest version by itself: holds.
    for (variables, conf) in [
        (&[][..], None),
        (&[("LoaderEntryDefault", "")][..], Some("timeout 3\n")),
        (
            &[("LoaderEntryDefault", atomos_image::entries::DEFAULT)][..],
            Some("default ATOMOS_????????T????Z.CONF\n"),
        ),
        (
            &[("LoaderEntryOneShot", "atomos_*z.conf")][..],
            Some("default\tatomos_*z.conf\n"),
        ),
        // atomos's own: every version's system entry, never a Setup's.
        (
            &[][..],
            Some(&*format!("default {}\n", atomos_image::entries::DEFAULT)),
        ),
        (&[][..], Some(&*atomos_image::entries::loader_conf())),
    ] {
        assert_eq!(
            pinned(variables, conf),
            (true, String::new()),
            "{variables:?} {conf:?}"
        );
    }
    // A version's entry, or anything else, named: fails, and says what.
    for (variables, conf, says) in [
        (
            &[("LoaderEntryDefault", "atomos_20261201t0800z.conf")][..],
            None,
            "LoaderEntryDefault names atomos_20261201t0800z.conf",
        ),
        (
            &[("LoaderEntryOneShot", "windows.conf")][..],
            None,
            "LoaderEntryOneShot names windows.conf",
        ),
        (
            &[][..],
            Some("default @saved\n"),
            "names @saved as the default",
        ),
        (&[][..], Some("default\n"), "names an empty default"),
        // Every version's and Setup's too: Setup would start unasked
        // where no system entry has a try left (review of
        // setupentrylay, finding 1).
        (
            &[("LoaderEntryDefault", "atomos_*")][..],
            None,
            "LoaderEntryDefault names atomos_*",
        ),
        (&[][..], Some("default *\n"), "names * as the default"),
        // A set other than atomos's own default: said, as the shell's
        // sets are not systemd-boot's.
        (
            &[][..],
            Some("default atomos_*[!p].conf\n"),
            "names atomos_*[!p].conf as the default",
        ),
        // atomos's own, followed by another: the last is read.
        (
            &[][..],
            Some(&*format!(
                "{}default @saved\n",
                atomos_image::entries::loader_conf()
            )),
            "names @saved as the default",
        ),
    ] {
        let (held, said) = pinned(variables, conf);
        assert!(!held, "{variables:?} {conf:?} held");
        assert!(said.contains(says), "{said}");
    }
}

/// Verifies: `updates:unpinned`'s breaker breaks the claim on an ESP
/// atomos owns -- whose `loader.conf` names atomos's default -- and on
/// one with none, and its mend gives back the file byte for byte, or
/// none. Technique: scenario, the commands run with `/efi` and `/run`
/// in a directory of the test's own. Oracle: the claim itself.
#[test]
#[ignore = "an oracle: needs the pinned bash, tail, tr, sed, grep, cp and rm, and the mechanism stage runs it"]
fn the_unpinned_breaker_pins_after_atomos_s_default_and_its_mend_gives_the_file_back() {
    let claim = super::pinned_to_nothing(crate::expectations::Origin::defaulted("update"));
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    for before in [Some(atomos_image::entries::loader_conf()), None] {
        let temporary = tempfile::tempdir().expect("a directory");
        let (efivars, esp, run) = (
            temporary.path().join("vars"),
            temporary.path().join("esp"),
            temporary.path().join("run"),
        );
        for directory in [&efivars, &esp, &run] {
            std::fs::create_dir_all(directory).expect("made");
        }
        let conf = esp.join("loader/loader.conf");
        if let Some(before) = &before {
            std::fs::create_dir_all(esp.join("loader")).expect("made");
            std::fs::write(&conf, before).expect("written");
        }
        let here = |commands: &str| {
            commands
                .replace("/efi/", &format!("{}/", esp.display()))
                .replace("/run/", &format!("{}/", run.display()))
        };
        let ran = |script: &str| {
            atomos_testkit::run::pinned("bash")
                .args(["-c", script])
                .output()
                .expect("bash runs")
                .status
                .success()
        };
        let check = super::unpinned(&efivars.display().to_string(), &esp.display().to_string());
        assert!(ran(&check), "{before:?}: holds before");
        assert!(ran(&here(breaks)), "{before:?}: broken");
        assert!(!ran(&check), "{before:?}: the claim bites");
        assert!(ran(&here(mends)), "{before:?}: mended");
        assert!(ran(&check), "{before:?}: holds again");
        assert_eq!(std::fs::read_to_string(&conf).ok(), before);
        assert_eq!(std::fs::read_dir(&run).expect("listed").count(), 0);
    }
}

#[test]
fn each_class_of_the_brake_is_claimed_of_the_image_from_its_own_field() {
    // Every class of the catalogue, by its word, under the block.
    for (&(class, field, together), listed) in super::BRAKE_FIELDS.iter().zip(Class::ALL) {
        assert_eq!(class, listed);
        assert_eq!(field, format!("brake.{}", class.word()));
        assert_eq!(together, format!("brake.project.{}", class.word()));
    }
    let mut config = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
    config.brake = Some(
        atomos_yaml::read("\n\ndeletions: [3/h, 7/d]\nproject:\n  publications: [9/h]\n")
            .expect("it reads"),
    );
    let limits = crate::schema::brake::limits("p", config.brake.as_ref()).expect("limits");
    let claims = super::braked(&config, &limits);
    assert_eq!(claims.len(), Class::ALL.len());
    let deletions = claims
        .iter()
        .find(|claim| claim.id == "updates:brake_deletions")
        .expect("claimed");
    assert_eq!(
        (deletions.origin.field(), deletions.origin.line()),
        ("brake.deletions", Some(3))
    );
    assert_eq!(
        deletions.check,
        Check::FileContains {
            path: "/etc/atomos/brake".to_owned(),
            needle: "deletions 3 7 20 40\n".to_owned(),
        }
    );
    assert_eq!(deletions.breaker, Breaker::OfItsKind);
    // The project's limit alone written: from its own field.
    let publications = claims
        .iter()
        .find(|claim| claim.id == "updates:brake_publications")
        .expect("claimed");
    assert_eq!(
        (publications.origin.field(), publications.origin.line()),
        ("brake.project.publications", Some(5))
    );
    // A class the block says nothing of: atomos's default, defaulted.
    let grants = &claims[0];
    assert_eq!(grants.id, "updates:brake_administrator_grants");
    assert_eq!(
        (grants.origin.field(), grants.origin.line()),
        ("brake.administrator_grants", None)
    );
    assert_eq!(
        grants.check,
        Check::FileContains {
            path: "/etc/atomos/brake".to_owned(),
            needle: "administrator_grants 3 5 6 10\n".to_owned(),
        }
    );
    // Each needle a whole line of what the build writes.
    let written = limits.text().expect("written");
    for claim in &claims {
        let Check::FileContains { needle, .. } = &claim.check else {
            panic!("{:?}", claim.check);
        };
        assert!(
            written.lines().any(|line| format!("{line}\n") == *needle),
            "{needle}"
        );
    }
}

#[test]
fn a_machine_that_takes_updates_claims_its_writer_confined() {
    let mut config = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
    let ids = |config: &crate::schema::Config| -> Vec<String> {
        super::derive(config)
            .into_iter()
            .map(|claim| claim.id)
            .collect()
    };
    assert_eq!(
        ids(&config),
        ["updates:slot", "updates:blessed", "updates:unpinned"]
    );
    // Pushed to, on no network and with no vault: no receiver, and so
    // nothing of a push's -- the minimum and
    // the fallback alone, and nothing listening, claimed.
    config.published = Some(Published {
        project: "office".to_owned(),
        at: crate::error::Location { line: 7, column: 3 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
        standing: None,
    });
    assert_eq!(
        ids(&config),
        [
            "updates:slot",
            "updates:blessed",
            "updates:unpinned",
            "updates:by_stick_alone",
            "updates:floor",
            "updates:checks_ordered",
            "updates:checks_fall_back",
            "updates:raise_proves_marked",
            "updates:floor_passed",
            "updates:trial_restarts_by_its_reason",
            "updates:recorded",
            "updates:hardware",
            "updates:hardware_secure_boot",
            "updates:hardware_disks",
            "updates:hardware_memory",
            "updates:hardware_confined"
        ]
        .into_iter()
        .map(str::to_owned)
        .chain(Class::ALL.map(|class| format!("updates:brake_{}", class.word())))
        .collect::<Vec<_>>()
    );
    let claims = super::derive(&receiving());
    let writer = claimed(&claims, "updates:writer");
    assert_eq!(writer.id, "updates:writer");
    assert_eq!(writer.origin.field(), "administrators");
    assert_eq!(writer.origin.line(), Some(7));
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
        ..
    } = &writer.breaker
    else {
        panic!("{:?}", writer.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    // Its drop-in, written as every breaker's is, takes the namespace
    // back.
    assert!(
        breaks.starts_with("mkdir -p '/run/systemd/system/atomos-update-push-a@.service.d' && "),
        "{breaks}"
    );
    assert!(breaks.contains("PrivateNetwork=no\n' > "), "{breaks}");
    assert_eq!(
        mends,
        "rm '/run/systemd/system/atomos-update-push-a@.service.d/atomos-broken.conf' && \
         systemctl daemon-reload"
    );
    let Check::CommandSucceeds { argv } = &writer.check else {
        panic!("{:?}", writer.check);
    };
    assert!(
        argv[2].contains(
            "--property=PrivateNetwork,RestrictAddressFamilies,DevicePolicy,DeviceAllow \
             atomos-update-push-a@claim.service | sort"
        ),
        "{}",
        argv[2]
    );
    assert!(
        argv[2].contains(
            "DevicePolicy=closed\\nDeviceAllow=/dev/disk/atomos/a rw\\n\
             DeviceAllow=/dev/disk/atomos/a-verity rw\\n"
        ),
        "{}",
        argv[2]
    );
    assert_eq!(claims.len(), 30 + Class::ALL.len());
}

#[test]
fn every_check_is_claimed_to_start_the_fallback_where_it_fails_for_good() {
    let config = receiving();
    let claims = super::derive(&config);
    // Broken by a requirement of a unit that starts none, ordered
    // after it, so that the ordering claim's breaker is not this one.
    let falls_back = claimed(&claims, "updates:checks_fall_back");
    assert_eq!(falls_back.id, "updates:checks_fall_back");
    let Check::CommandSucceeds { argv } = &falls_back.check else {
        panic!("{:?}", falls_back.check);
    };
    assert_eq!(argv[..4], ["timeout", "30", "bash", "-c"]);
    assert!(
        argv[4].contains("systemctl show -P OnFailure \"$unit\"")
            && argv[4].contains("*\" atomos-update-check-failed.target \"*")
            && argv[4].contains("systemctl show -P Wants atomos-update-check-failed.target")
            && argv[4].contains("*\" atomos-update-fallback.service \"*"),
        "{}",
        argv[4]
    );
    let Breaker::Commands {
        breaks, outcome, ..
    } = &falls_back.breaker
    else {
        panic!("{:?}", falls_back.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("boot-complete.target.d")
            && breaks.contains("Requires=systemd-journald.service")
            && breaks.contains("After=systemd-journald.service"),
        "{breaks}"
    );
}

#[test]
fn the_record_is_claimed_and_broken_whichever_way_it_holds() {
    let claims = super::derive(&receiving());
    // The record beside the counter, a claim of its own, broken by the
    // record written a day lower under its write policy,
    // and mended by what it held written back (the review of
    // 2026-12-16, finding 5).
    // And a claim for each class of the velocity brake after it.
    assert_eq!(claims.len(), 30 + Class::ALL.len());
    let recorded = claimed(&claims, "updates:recorded");
    assert_eq!(recorded.id, "updates:recorded");
    let Check::CommandSucceeds { argv } = &recorded.check else {
        panic!("{:?}", recorded.check);
    };
    assert_eq!(argv[..4], ["timeout", "1240", "bash", "-c"]);
    assert!(
        argv[4].contains("[ \"$record\" = \"$want\" ] && exit 0"),
        "{}",
        argv[4]
    );
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &recorded.breaker
    else {
        panic!("{:?}", recorded.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    // Lowered and written back by the test's stand-in for atomos
    // Setup; where it kept nothing, the version's day, as
    // `updates:floor`'s.
    assert_eq!(
        breaks,
        "/usr/lib/atomos/atomos-test-setup nv lower /run/atomos-broken-record && { [ -e \
         /run/atomos-broken-record ] || { sed 's/^IMAGE_VERSION=.*/IMAGE_VERSION=20251231t0000z/' \
         /usr/lib/os-release > /run/atomos-broken-os-release && mount --bind \
         /run/atomos-broken-os-release /usr/lib/os-release && touch \
         /run/atomos-broken-record.renamed; }; }"
    );
    assert_eq!(
        mends,
        "if [ -e /run/atomos-broken-record.renamed ]; then rm \
         /run/atomos-broken-record.renamed && umount /usr/lib/os-release && rm \
         /run/atomos-broken-os-release; else /usr/lib/atomos/atomos-test-setup nv restore \
         /run/atomos-broken-record && rm /run/atomos-broken-record; fi"
    );
}

/// Verifies: REQ-TPM-22. Technique: partition -- pushed to, and not.
/// Oracle: specification: where versions are pushed, the
/// brake's clock unit is claimed to end well, broken by another
/// program's index at the handle of one of the anchor's and mended by
/// atomos's defined there again; where none are, no such claim.
#[test]
fn a_machine_pushed_to_claims_its_anchor_s_indices_held_to_their_names() {
    let claims = super::derive(&receiving());
    let held = claimed(&claims, "updates:anchor_indices");
    assert_eq!(
        held.check,
        Check::CommandSucceeds {
            argv: Argv::new([
                "timeout",
                "240",
                "systemctl",
                "start",
                "atomos-update-brake-clock.service"
            ])
        }
    );
    assert_eq!(
        held.breaker,
        Breaker::Commands {
            breaks: "/usr/lib/atomos/atomos-test-setup nv foreign \
                     /run/atomos-broken-anchor-index"
                .to_owned(),
            mends: "/usr/lib/atomos/atomos-test-setup nv own /run/atomos-broken-anchor-index \
                    && rm /run/atomos-broken-anchor-index"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    // No vault opened at boot: nothing pushed to it.
    let mut alone = receiving();
    alone.vault = None;
    assert!(!alone.receives_pushes());
    assert!(
        super::derive(&alone)
            .iter()
            .all(|claim| claim.id != "updates:anchor_indices")
    );
}

#[test]
fn the_hardware_is_claimed_held_to_what_runs_with_a_breaker_for_each_reader() {
    let claims = super::derive(&receiving());
    let hardware: Vec<&super::Expectation> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("updates:hardware"))
        .collect();
    let broken: Vec<(&str, String)> = hardware
        .iter()
        .map(|claim| {
            let Breaker::Commands {
                breaks, outcome, ..
            } = &claim.breaker
            else {
                panic!("{:?}", claim.breaker);
            };
            // A record the machine contradicts, or none, is another
            // answer of the reader's.
            assert_eq!(*outcome, Outcome::Otherwise, "{}", claim.id);
            (claim.id.as_str(), breaks.clone())
        })
        .collect();
    for (id, hidden) in [
        ("updates:hardware", "TemporaryFileSystem=/sys/class/tpm:ro"),
        (
            "updates:hardware_secure_boot",
            "TemporaryFileSystem=/sys/firmware/efi/efivars:ro",
        ),
        (
            "updates:hardware_disks",
            "TemporaryFileSystem=/sys/block:ro",
        ),
        (
            "updates:hardware_memory",
            "InaccessiblePaths=/sys/devices/system/memory",
        ),
        ("updates:hardware_confined", "ProcSubset=all"),
    ] {
        let Some((_, breaks)) = broken.iter().find(|(named, _)| *named == id) else {
            panic!("{id} in {broken:?}");
        };
        assert!(
            breaks.contains("atomos-update-hardware.service.d")
                && breaks.contains(&format!("{hidden}\n")),
            "{id}: {breaks}"
        );
    }
    for claim in &hardware[..4] {
        assert_eq!(
            claim.check,
            Check::HardwareSeen {
                unit: "atomos-update-hardware.service".to_owned(),
                record: "/run/atomos-update-hardware/inventory".to_owned(),
            },
            "{}",
            claim.id
        );
    }
    let Check::CommandSucceeds { argv } = &hardware[4].check else {
        panic!("{:?}", hardware[4].check);
    };
    assert!(
        argv[2].contains(
            "--property=CapabilityBoundingSet,NoNewPrivileges,ProcSubset,\
             RestrictAddressFamilies,PrivatePIDs,DevicePolicy atomos-update-hardware.service"
        ),
        "{}",
        argv[2]
    );
}
