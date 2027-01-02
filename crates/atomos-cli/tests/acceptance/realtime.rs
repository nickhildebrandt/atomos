// SPDX-License-Identifier: Apache-2.0

//! Realtime scheduling on a desktop session's machine (decision 0253,
//! R22.47, M22.150): the grant, `atomos-realtime`, started by the system
//! bus for RealtimeKit's name, holding `CAP_SYS_NICE` alone; the sound
//! server of the person at the screen, PipeWire and its server of
//! PulseAudio's protocol, their data threads granted `SCHED_RR` within the
//! bounds as they start, or, started before the person's session reached
//! the screen, once it does; and nobody else -- WirePlumber, a process of the
//! person's own outside the sound server, root's, and the person's own
//! sound server once the person is logged in over SSH alone -- each refused
//! and said in the grant's journal. The grant's own canary and its watchdog
//! run as they must, and never find the canary starved on a machine at
//! rest.
//!
//! What it reads -- each thread of the sound server with its policy and
//! priority, the process's realtime limit, the grant's journal -- is
//! printed under a line that starts with [`READ`].

use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use atomos_config::media::{SOUND_UNITS, own_runtime, sound_units};
use atomos_journal::identity::{self, Read};
use atomos_journal::message::realtime::{
    REALTIME_CALLER_AWAY, REALTIME_CALLER_NOT_ENTITLED, REALTIME_GRANTED, REALTIME_REFUSED,
    REALTIME_STARVATION,
};
use atomos_journal_export::Exported;
use atomos_testkit::qemu::{ClaimsTold, Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, it_handed_over, tail};
use super::console_lines::asked_as_said;
use super::desktop::{DesktopMachine, a_desktop_machine};
use super::desktop_served::SERVING;
use super::kept::{LOGINS_PERMITTED, SSHD_STARTED, said_on_the_console, said_when};
use super::login::{logged_in_as, written_as};

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ realtime";

/// `SCHED_OTHER`, `SCHED_FIFO` and `SCHED_RR`, as `/proc/<pid>/stat` says
/// a policy.
const OTHER: u32 = 0;
const FIFO: u32 = 1;
const ROUND_ROBIN: u32 = 2;

/// The grant's own unit.
const GRANT: &str = "atomos-realtime.service";

/// The fields of the grant's entries the tests read, and nothing
/// written as binary: what `journalctl --output-fields` is asked for, so
/// that a field the journal adds of its own, as `_SELINUX_CONTEXT`, which
/// it may write as binary, is not exported.
const GRANT_S_FIELDS: &str = "MESSAGE_ID,MESSAGE,SYSLOG_IDENTIFIER,ATOMOS_REALTIME_PROCESS,\
                              ATOMOS_REALTIME_USER,\
                              ATOMOS_REALTIME_ASKER,ATOMOS_REALTIME_THREAD,\
                              ATOMOS_REALTIME_PRIORITY";

/// A desktop session's machine, booted, its person `ada` at its screen.
pub(crate) struct Seated {
    /// The machine.
    pub(crate) machine: Machine,
    /// The port its SSH is reached at.
    port: u16,
    /// `ada`'s key.
    key: PathBuf,
    /// root's key, which the build made.
    root: PathBuf,
    /// The proof that the machine's claims were told before the value was
    /// made, as one of them restarts the session: held, never read.
    _told: ClaimsTold,
}

impl Seated {
    /// What `script` says, run by `user`; the test fails where it fails.
    fn run(&self, user: &str, script: &str) -> String {
        let key = if user == "root" {
            &self.root
        } else {
            &self.key
        };
        let (ran, said) = logged_in_as(user, self.port, key, script);
        assert!(ran, "{user}: {script}:\n{said}");
        said
    }

    /// What `script` says, run by `ada` over SSH.
    pub(crate) fn as_ada(&self, script: &str) -> String {
        self.run("ada", script)
    }

    /// The port its SSH is reached at.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// root's key.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// What `script` says, run by root over SSH.
    pub(crate) fn as_root(&self, script: &str) -> String {
        self.run("root", script)
    }

    /// `bytes` written as root's file at `path`, over SSH.
    pub(crate) fn written_by_root(&self, path: &str, bytes: &[u8]) {
        written_as("root", self.port, &self.root, path, bytes);
    }

    /// The grant's journal of this boot.
    fn journal(&self) -> String {
        self.as_root(&format!(
            "journalctl -b -q --no-pager -o cat -u {GRANT} || true"
        ))
    }

    /// The grant's entries of this boot that are instances of `message`, as
    /// the journal's reader of the export format reads `journalctl -o
    /// export`, by their identity (`atomos_journal::identity`; decision
    /// 0256: an entry is matched by its identity, never by its prose).
    fn entries(&self, message: &atomos_catalogue::Entry) -> Vec<Exported> {
        let mut entries = atomos_journal_export::entries(
            self.as_root(&format!(
                "journalctl -b -q --no-pager -o export --output-fields={GRANT_S_FIELDS} \
                 -u {GRANT} || true"
            ))
            .as_bytes(),
        );
        entries.retain(|entry| {
            let field = |name: &str| entry.text(name);
            identity::is(
                &Read {
                    id: field("MESSAGE_ID"),
                    identifier: field("SYSLOG_IDENTIFIER"),
                    text: field("MESSAGE").unwrap_or_default(),
                },
                message,
            )
        });
        entries
    }

    /// How many times the grant has refused the user `uid` a raised nice
    /// level in this boot: its entries of [`REALTIME_REFUSED`] that say so.
    fn raised_nice_refused(&self, uid: &str) -> usize {
        self.entries(&REALTIME_REFUSED)
            .iter()
            .filter(|entry| {
                entry.text("ATOMOS_REALTIME_USER") == Some(uid)
                    && entry
                        .text("MESSAGE")
                        .is_some_and(|said| said.contains("a raised nice level is not granted"))
            })
            .count()
    }

    /// The first of the grant's entries of `message` that `matches`,
    /// waited for within [`Timeout::Answer`].
    fn said(
        &self,
        message: &atomos_catalogue::Entry,
        matches: impl Fn(&Exported) -> bool,
    ) -> Exported {
        let until = Instant::now() + Timeout::Answer.duration();
        loop {
            if let Some(entry) = self
                .entries(message)
                .into_iter()
                .find(|entry| matches(entry))
            {
                return entry;
            }
            assert!(
                Instant::now() < until,
                "no such entry of the grant's ({}):\n{}",
                message.id,
                self.journal()
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the grant's journal read every second for the line; the event it should wait on instead: the line, followed as journalctl --follow says it"
            )]
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

/// How the grant's lines begin on the machine's console, where the journal
/// forwards them at info and louder: by its identifier and process,
/// `atomos-realtime[<pid>]: `.
const GRANT_SAYS: &str = "atomos-realtime[";

/// A thread of a process, as `/proc/<pid>/task/<tid>` says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Thread {
    /// Its number.
    pub(crate) tid: u32,
    /// Its name.
    pub(crate) name: String,
    /// Its realtime priority.
    pub(crate) priority: u32,
    /// Its policy, as the kernel numbers it.
    pub(crate) policy: u32,
}

/// The threads a readout of `<tid> <comm> <rt_priority> <policy>` lines
/// names: `/proc/<pid>/stat`'s fields 40 and 41.
pub(crate) fn threads(readout: &str) -> Vec<Thread> {
    readout
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let tid = words.next()?.parse().ok()?;
            let name = words.next()?.to_owned();
            let priority = words.next()?.parse().ok()?;
            let policy = words.next()?.parse().ok()?;
            Some(Thread {
                tid,
                name,
                priority,
                policy,
            })
        })
        .collect()
}

/// The threads of `unit`, a unit of the system's manager, as root reads
/// them.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn threads_of(seated: &Seated, unit: &str) -> (u32, Vec<Thread>, String) {
    let pid: u32 = seated
        .as_root(&format!("systemctl show -p MainPID --value {unit}"))
        .trim()
        .parse()
        .expect("a process");
    assert!(pid > 0, "{unit} runs no process");
    // A thread's name in `comm`, its fields after the name's parenthesis in
    // `stat`: 40th and 41st of the line, 38th and 39th after `) `.
    let readout = seated.as_root(&format!(
        "for t in /proc/{pid}/task/*; do \
         printf '%s %s %s\\n' \"${{t##*/}}\" \"$(tr ' ' _ < $t/comm)\" \
         \"$(sed 's/^.*) //' $t/stat | cut -d' ' -f38,39)\"; done"
    ));
    println!(
        "{READ}: the threads of {unit}, process {pid}: tid name rt_priority policy\n{readout}"
    );
    (pid, threads(&readout), readout)
}

/// The desktop's machine, under Secure Boot, booted into ada's session at
/// its screen -- the session of the seat's foreground, as logind says --
/// with every claim it makes held.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn a_seated_desktop(at: &Path) -> Seated {
    let DesktopMachine {
        machine,
        port,
        key,
        told,
    } = a_desktop_machine(at).session();
    let said = told.said().plain();
    it_handed_over(&said);
    every_claim_it_makes_about_itself(&said, &[], 30);
    let seated = Seated {
        machine,
        port,
        key,
        root: at.join("keys/ssh-root"),
        _told: told,
    };
    // ada logs in once sshd listens and logins are let in; her desktop
    // session is in the foreground of seat0 once its compositor serves on
    // the screen, which it does as the session in front: each as the
    // machine says it on its console, then asked once.
    said_on_the_console(
        &seated.machine,
        &[SSHD_STARTED, LOGINS_PERMITTED, SERVING],
        Timeout::Boot.duration(),
    );
    let (ada, said) = logged_in_as("ada", port, &seated.key, "true");
    assert!(
        ada,
        "ada could not log in: {said}\n{}",
        tail(&plain(&seated.machine.said()))
    );
    let session = seated.as_root(
        "id=$(loginctl show-seat seat0 -p ActiveSession --value); \
         loginctl show-session \"$id\" -p Name -p Service -p Active -p Seat || true",
    );
    println!("{READ}: seat0's session\n{session}");
    for line in [
        "Name=ada",
        "Service=atomos-desktop",
        "Active=yes",
        "Seat=seat0",
    ] {
        assert!(
            session.lines().any(|said| said == line),
            "seat0's session is not ada's desktop: {line:?}:\n{session}"
        );
    }
    seated
}

/// The grant is no RealtimeKit's: no daemon of RealtimeKit's is on the
/// image; and once the bus started it, it runs as its own account with
/// `CAP_SYS_NICE` alone.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_grant_holds_one_capability(seated: &Seated) {
    let rtkit = seated.as_root(
        "ls /usr/libexec/rtkit-daemon /usr/share/dbus-1/system.d/org.freedesktop.RealtimeKit1.conf \
         2>&1 || true",
    );
    assert!(
        rtkit.lines().all(|line| line.contains("No such file")),
        "RealtimeKit's files on the image:\n{rtkit}"
    );
    // What the bus and the grant said up to here, read before any assertion
    // on them, so that a refusal below is told by its cause.
    let state = seated.as_root(&format!(
        "ls -l /usr/share/dbus-1/system.d/atomos-realtime.conf \
         /usr/share/dbus-1/system-services/org.freedesktop.RealtimeKit1.service; \
         systemctl status --no-pager {GRANT} || true; \
         busctl --system get-property org.freedesktop.RealtimeKit1 \
         /org/freedesktop/RealtimeKit1 org.freedesktop.RealtimeKit1 MaxRealtimePriority || true; \
         journalctl -b --no-pager -o cat -u dbus.service -u {GRANT} | tail -40"
    ));
    println!("{READ}: the grant's files, state and log\n{state}");
    // Started by its name's first call.
    let properties = seated.as_ada(
        "busctl --system get-property org.freedesktop.RealtimeKit1 \
         /org/freedesktop/RealtimeKit1 org.freedesktop.RealtimeKit1 MaxRealtimePriority \
         RTTimeUSecMax MinNiceLevel",
    );
    assert_eq!(properties, "i 20\nx 200000\ni 0\n");
    let shown = seated.as_root(&format!(
        "systemctl show -p ActiveState -p User -p MainPID {GRANT}; \
         grep -E '^Cap(Eff|Prm|Bnd|Amb)' /proc/$(systemctl show -p MainPID --value {GRANT})/status; \
         systemd-analyze security --no-pager {GRANT} | tail -1"
    ));
    println!("{READ}: the grant\n{shown}");
    for line in [
        "ActiveState=active",
        "User=atomos-realtime",
        // CAP_SYS_NICE, 23, and nothing else.
        "CapEff:\t0000000000800000",
        "CapPrm:\t0000000000800000",
        "CapBnd:\t0000000000800000",
        "CapAmb:\t0000000000800000",
    ] {
        assert!(shown.lines().any(|said| said == line), "{line:?}:\n{shown}");
    }
    // Its three threads: the one that answers, the canary at the top of
    // ordinary scheduling, and the watchdog, realtime above every grant.
    // `stat`'s fields 19, 40 and 41: nice, realtime priority and policy.
    let readout = seated.as_root(&format!(
        "for t in /proc/$(systemctl show -p MainPID --value {GRANT})/task/*; do \
         printf '%s %s\\n' \"$(tr ' ' _ < $t/comm)\" \
         \"$(sed 's/^.*) //' $t/stat | cut -d' ' -f17,38,39)\"; done"
    ));
    println!("{READ}: the grant's threads: name nice rt_priority policy\n{readout}");
    let mut threads: Vec<(&str, i32, u32, u32)> = readout
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            Some((
                words.next()?,
                words.next()?.parse().ok()?,
                words.next()?.parse().ok()?,
                words.next()?.parse().ok()?,
            ))
        })
        .collect();
    threads.sort_unstable();
    assert_eq!(
        threads,
        [
            ("atomos-realtime", 0, 0, OTHER),
            ("canary", -20, 0, OTHER),
            ("watchdog", 0, 21, FIFO)
        ],
        "{readout}"
    );
}

/// What starts each line the probe of [`a_sound_unit_s_own_process_is_refused_every_realtime_policy`]
/// says, which the unit's journal holds.
const PROBED: &str = "ATOMOS-REALTIME-PROBE";

/// The probe a sound unit runs as its own program, in its own sandbox and under
/// its own limits, as its person: `sched_setattr(2)` -- x86-64's call 314,
/// `struct sched_attr` of its first size, 56 bytes -- asked for
/// `SCHED_FIFO` (1) and `SCHED_RR` (2) at priority 1 and `SCHED_DEADLINE`
/// (6) with a runtime, each with `SCHED_FLAG_RESET_ON_FORK` (1) and
/// without; then `setrlimit(2)` (call 160) of `RLIMIT_RTPRIO` (14) raised
/// to 1, soft and hard; and the process's realtime limit as the kernel says
/// it. Each answer a line: what was asked, then `taken` or `refused:` and
/// the kernel's error. In perl, which every image carries in `perl-base`,
/// whose `syscall` asks the kernel itself -- each structure in a variable
/// of its own, as `syscall` hands a string's buffer on writable. Then it
/// sleeps until its unit is stopped: a unit of a client of PipeWire is
/// bound to PipeWire's, and would be stopped with it, its probe cut off,
/// were that one's probe to end.
const PROBE: &str = r#"use strict;
use warnings;
$| = 1;
for my $asked (['fifo', 1, 1, 0], ['rr', 2, 1, 0], ['deadline', 6, 0, 1]) {
    my ($name, $policy, $priority, $timed) = @$asked;
    for my $flags (0, 1) {
        my @times = $timed ? (1000000, 10000000, 10000000) : (0, 0, 0);
        my $attr = pack('LLQlLQQQLL', 56, $policy, $flags, 0, $priority, @times, 0, 0);
        my $done = syscall(314, 0, $attr, 0);
        my $said = $done == 0 ? 'taken' : "refused: $!";
        my $reset = $flags ? '|reset_on_fork' : '';
        print "ATOMOS-REALTIME-PROBE $name$reset $said\n";
    }
}
my $limit = pack('QQ', 1, 1);
my $raised = syscall(160, 14, $limit);
print 'ATOMOS-REALTIME-PROBE rlimit_rtprio=1 ', ($raised == 0 ? 'taken' : "refused: $!"), "\n";
open(my $limits, '<', '/proc/self/limits') or die "limits: $!";
while (my $line = <$limits>) {
    print "ATOMOS-REALTIME-PROBE limit $line" if $line =~ /^Max realtime priority/;
}
sleep;
"#;

/// The file of [`PROBE`] in ada's runtime directory, which each sound unit
/// sees bound in below its own ([`own_runtime`]).
const PROBE_FILE: &str = "atomos-realtime-probe.pl";

/// Where the test lays its drop-ins over the sound units: the directory of
/// units the system's manager reads first, gone at the next start.
const PROBE_DROP_INS: &str = "/run/systemd/system";

/// Each of the sound stack's units refuses its own processes every
/// realtime policy by its realtime limit of 0, in place of
/// `RestrictRealtime=` (the coordinator's ruling of 2026-12-30 on
/// denialsall's review): a probe each of ada's units runs as its own
/// program -- the unit's `ExecStart=` replaced by a drop-in of the test's
/// own in `/run/systemd/system`, the probe's file in her runtime directory,
/// so that it runs in the unit's sandbox and under its limits, as ada
/// ([`PROBE`]) -- is refused `SCHED_FIFO`, `SCHED_RR` and `SCHED_DEADLINE`,
/// each with `SCHED_RESET_ON_FORK` and without, by the kernel (`EPERM`),
/// and is refused a realtime limit raised again (its hard limit 0, no
/// `CAP_SYS_RESOURCE`): no filter answers, so no refusal is recorded, which
/// the machine's judge holds as it stops. Its program replaced rather than
/// a command added beside it: the probe is the unit's main process, under
/// exactly what the unit lays on its program. The drop-ins are taken away
/// after and the units started again as they ship, and then WirePlumber
/// asks the grant for a raised nice level once, and PipeWire's servers none
/// (their `nice.level` left at 20).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn a_sound_unit_s_own_process_is_refused_every_realtime_policy(seated: &Seated) {
    let uid = seated.as_ada("id -u").trim().to_owned();
    let person: u32 = uid.parse().expect("ada's user ID");
    let before = seated.raised_nice_refused(&uid);
    let units = sound_units(person);
    let listed = units.join(" ");
    seated.as_ada(&format!(
        "cat > \"$XDG_RUNTIME_DIR/{PROBE_FILE}\" <<'PROBE'\n{PROBE}PROBE"
    ));
    let laid: Vec<String> = SOUND_UNITS
        .iter()
        .zip(&units)
        .map(|(service, unit)| {
            format!(
                "mkdir -p {PROBE_DROP_INS}/{unit}.d && printf '[Service]\\nExecStart=\\n\
                 ExecStart=/usr/bin/perl /run/{}/runtime/{PROBE_FILE}\\nRestart=no\\n\
                 SyslogIdentifier={PROBED}-%%N\\n' > \
                 {PROBE_DROP_INS}/{unit}.d/90-atomos-realtime-probe.conf\n",
                own_runtime(*service, person)
            )
        })
        .collect();
    let laid = laid.concat();
    let tenths = Timeout::Answer.duration().as_millis() / 100;
    let probed = seated.as_root(&format!(
        "{laid}systemctl daemon-reload && systemctl restart {listed} || exit 1\n\
         for unit in {listed}; do for _ in $(seq {tenths}); do \
         journalctl -b -q --no-pager -o cat _UID={uid} SYSLOG_IDENTIFIER={PROBED}-${{unit%.service}} \
         | grep -q '^{PROBED} limit ' && break; sleep 0.1; done; done\n\
         for unit in {listed}; do journalctl -b -q --no-pager -o cat \
         _UID={uid} SYSLOG_IDENTIFIER={PROBED}-${{unit%.service}} | grep -F '{PROBED} ' \
         | sed \"s/^/$unit /\"; done"
    ));
    println!("{READ}: each sound unit's own process asking realtime\n{probed}");
    seated.as_ada(&format!("rm \"$XDG_RUNTIME_DIR/{PROBE_FILE}\""));
    let taken: Vec<String> = units
        .iter()
        .map(|unit| {
            format!(
                "rm {PROBE_DROP_INS}/{unit}.d/90-atomos-realtime-probe.conf && \
                 rmdir {PROBE_DROP_INS}/{unit}.d && "
            )
        })
        .collect();
    let taken = taken.concat();
    seated.as_root(&format!(
        "{taken}systemctl daemon-reload && systemctl restart {listed}"
    ));
    let wireplumber = seated
        .as_root(&format!("systemctl show -p MainPID --value {}", units[1]))
        .trim()
        .to_owned();
    // WirePlumber asks its nice level as module-rt loads, before it asks
    // for a thread: its refusal said, the nice level's was said before.
    seated.said(&REALTIME_CALLER_NOT_ENTITLED, |entry| {
        entry.text("ATOMOS_REALTIME_PROCESS") == Some(wireplumber.as_str())
    });
    let asked = seated.raised_nice_refused(&uid) - before;
    println!("{READ}: raised nice levels asked of the grant by one start of each: {asked}");
    for unit in &units {
        for asked in [
            "fifo",
            "fifo|reset_on_fork",
            "rr",
            "rr|reset_on_fork",
            "deadline",
            "deadline|reset_on_fork",
            "rlimit_rtprio=1",
        ] {
            let refused = format!("{unit} {PROBED} {asked} refused: Operation not permitted");
            assert!(
                probed.lines().any(|line| line == refused),
                "{asked} not refused by the kernel in {unit}:\n{probed}"
            );
        }
        let limit = format!("{unit} {PROBED} limit ");
        let limits: Vec<Vec<&str>> = probed
            .lines()
            .filter_map(|line| line.strip_prefix(limit.as_str()))
            .map(|line| line.split_whitespace().collect())
            .collect();
        assert!(
            !limits.is_empty()
                && limits
                    .iter()
                    .all(|words| words.get(3..5) == Some(&["0", "0"][..])),
            "{unit}'s realtime limit, soft and hard:\n{probed}"
        );
    }
    assert!(!probed.contains(" taken"), "{probed}");
    assert_eq!(
        asked,
        1,
        "WirePlumber alone asks it, once a start:\n{}",
        seated.journal()
    );
}

/// PipeWire and its server of PulseAudio's protocol, as the machine's
/// start left them -- started with ada's first login, before her session
/// reached seat0's screen, and never started again -- hold their data
/// threads at realtime: asked for as they started and refused, the person
/// at no screen yet, they are granted once her session comes to the
/// screen. Each such thread runs `SCHED_RR` within the bounds, the grant
/// said so of that very thread, each process bounded its own realtime time
/// first, and every other thread of theirs runs as any thread does.
/// WirePlumber, started with PipeWire, asks as well and is refused.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_sound_server_s_data_thread_runs_realtime(seated: &Seated) {
    let uid = seated.as_ada("id -u").trim().to_owned();
    let units = sound_units(uid.parse().expect("ada's user ID"));
    for unit in [&units[0], &units[2]] {
        let pid: u32 = seated
            .as_root(&format!("systemctl show -p MainPID --value {unit}"))
            .trim()
            .parse()
            .expect("a process");
        let process = pid.to_string();
        let granted = seated.said(&REALTIME_GRANTED, |entry| {
            entry.text("ATOMOS_REALTIME_PROCESS") == Some(process.as_str())
                && entry.text("ATOMOS_REALTIME_USER") == Some(uid.as_str())
                && entry.text("ATOMOS_REALTIME_ASKER") == Some("sound-server")
        });
        println!("{READ}: the grant's word to {unit}\n{granted:?}");
        // The process the machine's start began, never started again; and
        // whether it asked before her session reached the screen, as it
        // does where her login's runtime directory came first.
        let restarts = seated.as_root(&format!("systemctl show -p NRestarts --value {unit}"));
        assert_eq!(restarts.trim(), "0", "{unit} was started again");
        let away = seated
            .entries(&REALTIME_CALLER_AWAY)
            .into_iter()
            .filter(|entry| entry.text("ATOMOS_REALTIME_PROCESS") == Some(process.as_str()))
            .count();
        println!("{READ}: {unit}'s asks refused as at no screen before the grant: {away}");
        let (_, threads, readout) = threads_of(seated, unit);
        let realtime: Vec<&Thread> = threads
            .iter()
            .filter(|thread| thread.policy != OTHER)
            .collect();
        // One data loop each, all PipeWire asks for: the two threads a
        // person's sound server holds at most (measurement 0188).
        assert_eq!(
            realtime.len(),
            1,
            "{unit}'s realtime threads, measured one:\n{readout}"
        );
        for data in &realtime {
            assert_eq!(data.policy, ROUND_ROBIN, "{readout}");
            assert!((1..=20).contains(&data.priority), "{readout}");
            assert!(data.name.starts_with("data-loop"), "{readout}");
        }
        // The grant said so of that very thread, at that priority.
        let grants = seated.entries(&REALTIME_GRANTED);
        assert!(
            realtime.iter().any(|data| grants.iter().any(|entry| {
                entry.text("ATOMOS_REALTIME_PROCESS") == Some(process.as_str())
                    && entry.text("ATOMOS_REALTIME_THREAD") == Some(data.tid.to_string().as_str())
                    && entry.text("ATOMOS_REALTIME_PRIORITY")
                        == Some(data.priority.to_string().as_str())
            })),
            "{grants:?}\n{readout}"
        );
        let limits = seated.as_root(&format!("grep 'Max realtime timeout' /proc/{pid}/limits"));
        println!("{READ}: {unit}'s realtime limit\n{limits}");
        let words: Vec<&str> = limits.split_whitespace().collect();
        assert_eq!(words[3..], ["200000", "200000", "us"], "{limits}");
        // Whatever the thread starts runs as any thread does.
        let shown = seated.as_root(&format!("chrt -p {}", realtime[0].tid));
        println!("{READ}: {unit}'s data thread as chrt says it\n{shown}");
        assert!(shown.contains("SCHED_RR|SCHED_RESET_ON_FORK"), "{shown}");
    }
    let wireplumber: u32 = seated
        .as_root(&format!("systemctl show -p MainPID --value {}", units[1]))
        .trim()
        .parse()
        .expect("a process");
    let wireplumber = wireplumber.to_string();
    let refused = seated.said(&REALTIME_CALLER_NOT_ENTITLED, |entry| {
        entry.text("ATOMOS_REALTIME_PROCESS") == Some(wireplumber.as_str())
            && entry.text("ATOMOS_REALTIME_USER") == Some(uid.as_str())
    });
    println!("{READ}: the grant's word to WirePlumber\n{refused:?}");
    println!(
        "{READ}: what the sound stack's module-rt said since the boot\n{}",
        module_rt_said(seated, &uid)
    );
    println!("{READ}: the grant's journal\n{}", seated.journal());
}

/// What the sound units of the user `uid` said of realtime scheduling and
/// their nice level since the boot -- `module-rt`'s lines -- read by root.
fn module_rt_said(seated: &Seated, uid: &str) -> String {
    let units: Vec<String> = sound_units(uid.parse().expect("a user ID"))
        .iter()
        .map(|unit| format!("_UID={uid} _SYSTEMD_UNIT={unit}"))
        .collect();
    seated.as_root(&format!(
        "journalctl -b -q --no-pager -o short-monotonic {} \
         | grep -E 'mod\\.rt|RTKit|realtime|nice' || true",
        units.join(" + ")
    ))
}

/// A process of ada's own that is not the sound server -- `busctl`, run by
/// ada's shell over SSH -- and one of root's ask for the shell's thread,
/// and are refused as callers that may not ask, and said; the shell runs as
/// it did.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn whoever_else_asks_is_refused(seated: &Seated) {
    let ask = "busctl --system call org.freedesktop.RealtimeKit1 /org/freedesktop/RealtimeKit1 \
               org.freedesktop.RealtimeKit1 MakeThreadRealtime tu $$ 10 2>&1; \
               echo \"asked $$ $?\"; chrt -p $$";
    for (who, said) in [("ada", seated.as_ada(ask)), ("root", seated.as_root(ask))] {
        println!("{READ}: {who} asks for the shell's thread\n{said}");
        let (tid, status) = said
            .lines()
            .find_map(|line| line.strip_prefix("asked "))
            .and_then(|asked| asked.split_once(' '))
            .unwrap_or_else(|| panic!("{said}"));
        assert_ne!(status, "0", "{who} was granted:\n{said}");
        assert!(said.contains("policy: SCHED_OTHER"), "{said}");
        // Refused as neither the compositor nor the sound server.
        let refused = seated.said(&REALTIME_CALLER_NOT_ENTITLED, |entry| {
            entry.text("ATOMOS_REALTIME_THREAD") == Some(tid)
        });
        println!("{READ}: the grant's word\n{refused:?}");
    }
}

/// An SSH session of `user`'s, through `port` with `key`, held open by a
/// `sleep` it runs until it is dropped: the user logged in, at no seat's
/// screen, for as long.
struct HeldOpen(Child);

impl HeldOpen {
    /// The session, opened, and its turn in the firewall's limit, for the
    /// caller to let go once it has seen that the session stands.
    fn of(user: &str, port: u16, key: &Path) -> (Self, super::connection::Turn) {
        let turn = super::connection::admitted_by_its_firewall(port);
        let child = atomos_testkit::run::orphanless("ssh")
            .args(["-q", "-n", "-i"])
            .arg(key)
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                super::login::CONNECT_TIMEOUT,
                "-p",
                &port.to_string(),
                &format!("{user}@127.0.0.1"),
                "sleep 3600",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("ssh runs; the effect stage checks that it is installed");
        (Self(child), turn)
    }
}

impl Drop for HeldOpen {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// ada's desktop session ended, ada logged in over SSH alone -- one
/// session held open for the whole claim, so that ada is logged in and at
/// no seat's screen, as logind's record says, whenever the sound server
/// asks: ada's sound server, started again, is refused as at no seat's
/// screen, said, and its data thread runs as any thread does.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn a_person_at_no_screen_is_granted_nothing(seated: &Seated) {
    // Her sessions as logind names them on the console, `New session <id>
    // of user ada.`, counted before her next login, which asks her number:
    // that login and the one held open below are two more.
    let sessions = |said: &str| {
        said.lines()
            .filter(|line| line.contains("New session ") && line.ends_with(" of user ada."))
            .count()
    };
    let before = sessions(&plain(&seated.machine.said()));
    let uid = seated.as_ada("id -u").trim().to_owned();
    // The desktop's session, which logind removes as the desktop stops.
    let desktop = seated
        .as_root("loginctl show-seat seat0 -p ActiveSession --value")
        .trim()
        .to_owned();
    assert!(!desktop.is_empty(), "seat0 has no session in front");
    seated.as_root("systemctl stop atomos-desktop@ada.service");
    let (_held, turn) = HeldOpen::of("ada", seated.port, &seated.key);
    // The desktop's session removed: logind finalizes it, and takes it off
    // the seat, once its scope is empty.
    let removed = format!("Removed session {desktop}.");
    said_when(
        &seated.machine,
        &format!("{removed:?} and ada's session over SSH"),
        Timeout::Start.duration(),
        |said| said.contains(&removed) && sessions(said) > before + 1,
    );
    let record = seated.as_root(&format!("cat /run/systemd/users/{uid}"));
    println!("{READ}: ada, over SSH alone\n{record}");
    assert!(
        record
            .lines()
            .any(|line| line == "STATE=active" || line == "STATE=online")
            && record
                .lines()
                .any(|line| line.starts_with("SESSIONS=") && line.len() > "SESSIONS=".len())
            && record.lines().any(|line| line == "ACTIVE_SEATS="),
        "ada is not logged in at no seat's screen:\n{record}"
    );
    drop(turn);
    // PipeWire started again asks for its data thread as it starts its
    // context, and so may another of her units started with it, in no fixed
    // order: once PipeWire runs a data thread, its threads and the grant's
    // refusals are read again at each line the grant says on the console,
    // until it refused that data thread as at no seat's screen -- matched by
    // its message's identity (decision 0256), never by its prose.
    let pipewire = &sound_units(uid.parse().expect("ada's user ID"))[0];
    seated.as_root(&format!("systemctl restart {pipewire}"));
    let deadline = Instant::now() + Timeout::Start.duration();
    let (threads, readout, data) = asked_as_said(
        &seated.machine,
        deadline,
        || {
            let (_, threads, readout) = threads_of(seated, pipewire);
            let data = threads
                .iter()
                .find(|thread| thread.name.starts_with("data-loop"))?
                .clone();
            let thread = data.tid.to_string();
            seated
                .entries(&REALTIME_CALLER_AWAY)
                .iter()
                .any(|entry| {
                    entry.text("ATOMOS_REALTIME_THREAD") == Some(thread.as_str())
                        && entry.text("ATOMOS_REALTIME_USER") == Some(uid.as_str())
                })
                .then_some((threads, readout, data))
        },
        |line| line.contains(GRANT_SAYS),
    )
    .unwrap_or_else(|| {
        panic!(
            "the grant refused no data thread of PipeWire's started again within {:?}; its \
             journal:\n{}",
            Timeout::Start.duration(),
            seated.journal()
        )
    });
    // Refused as at no seat's screen.
    let thread = data.tid.to_string();
    let refused = seated.said(&REALTIME_CALLER_AWAY, |entry| {
        entry.text("ATOMOS_REALTIME_THREAD") == Some(thread.as_str())
            && entry.text("ATOMOS_REALTIME_USER") == Some(uid.as_str())
    });
    println!("{READ}: the grant's word\n{refused:?}");
    assert!(
        threads.iter().all(|thread| thread.policy == OTHER),
        "{readout}"
    );
    // Through the whole claim, the canary was never found starved.
    let journal = seated.journal();
    println!("{READ}: the grant's journal\n{journal}");
    let starved = seated.entries(&REALTIME_STARVATION);
    assert!(starved.is_empty(), "{starved:?}\n{journal}");
}

#[cfg(test)]
mod tests {
    use super::{Thread, threads};

    #[test]
    fn a_readout_names_each_thread_with_its_policy() {
        assert_eq!(
            threads("812 pipewire 0 0\n815 data-loop.0 20 2\nnot a thread\n"),
            [
                Thread {
                    tid: 812,
                    name: "pipewire".to_owned(),
                    priority: 0,
                    policy: 0
                },
                Thread {
                    tid: 815,
                    name: "data-loop.0".to_owned(),
                    priority: 20,
                    policy: 2
                }
            ]
        );
    }
}
