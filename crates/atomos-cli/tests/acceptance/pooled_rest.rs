// SPDX-License-Identifier: Apache-2.0

//! A machine with a pool at rest writes nothing to the pool's disk while
//! its journal takes no line -- as Debian's resting pool takes none
//! (measurement 0577, REQ-TIME-274): its claims answered and the test
//! image's follower of its journal stopped, which a shipped image does not
//! carry.
//!
//! Each rest is one login of root's, its own lines kept out of it: the
//! login's service manager waited for until it has started (`systemctl
//! --user is-system-running --wait`), journald asked to write and close
//! what it holds (`journalctl --sync`) and the journal's cursor taken and
//! followed; then a lead until the journal has taken no line for [`LEAD`],
//! each line beginning it again, in which
//! journald's own sync of the lines before it -- five minutes after them,
//! which the desktop's lab found writing a journal file's header inside
//! the rest (measurement 0577) -- has run; every file's pages written back
//! (`sync`) and the pool's open transaction group committed (`zpool
//! sync`). Then the writes and discards each member partition of the pool
//! completed are read (`/sys/class/block/<partition>/stat`; a partition
//! counts no flush of its own, its disk's), and the time the time service
//! saved last (`/var/lib/systemd/timesync/clock`); the rest is held in the
//! guest -- ended at once by a line of the journal's, which makes it no
//! quiet one --; and both are read again beside the journal's lines written
//! since the lead's last. A lead held for a fixed time took a line of a timer's
//! somewhere in it each time, and the offline desktop's agreeing no keys,
//! every 1,024 seconds, fell in each of its ten rests, a lead and a rest
//! and their login taking as long (measurement 0577): a lead that
//! waits for the journal to be still begins each rest after such a line,
//! not in step with it. A lead in which the journal is not still within
//! [`Timeout::Scenario`] counts its rest's lines from its own beginning,
//! so that the lines in it fail the rest's quiet. A rest in which the
//! journal took a line -- a timer's run -- or the time was saved -- once
//! an hour (REQ-TIME-274) -- says nothing of the pool at rest, and the
//! next is held, [`RESTS`] at most: a machine whose journal takes a line,
//! or whose clock is saved, in each of them is one whose pool does not
//! rest.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::Duration;

use atomos_testkit::timeout::Timeout;

use super::login::output_as;
use super::pooled::as_root;

/// How long a rest is held: ten minutes, in which a pool committing a
/// transaction group every five seconds commits some 120 -- or until the
/// journal takes a line, which ends it as no quiet one. The test's
/// subject, as the brief asks it, not a wait for an event.
pub(crate) const REST: Duration = Duration::from_mins(10);

/// How long the journal is to take no line before each rest begins:
/// journald's own sync, which it makes five minutes after a line where
/// nothing asked it sooner (`SyncIntervalSec=` of journald.conf(5), which
/// atomos leaves at its default), and half a minute over. The test's
/// subject, not a wait for an event: the journal is followed through it,
/// and each line begins it again.
const LEAD: Duration = Duration::from_secs(330);

/// How many rests are held at most until one in which the journal takes
/// no line: the first after the claims meets the timers that run once some
/// ten to twenty minutes after the boot (the journal's retention, the
/// temporary files' cleaning, the update's fallback); the two daily
/// watches of the pool, each at a moment of the hour after the boot, the
/// units that run on the hour (the brake's clock and the keeping of its
/// ledger, the journal's retention of the time; measurement 0577) and the
/// time's save an hour after the clock was first synchronised
/// (REQ-TIME-274) may each take one of the rests after it: five such at
/// most on a server, each in a rest of its own, and the sixth is quiet. An
/// offline desktop's time service says besides that it agreed no keys,
/// every 1,024 seconds (measurement 0577), which a rest begun after it
/// misses, its lead and itself 930 seconds; and its compositor says the
/// ten minutes in which it missed a refresh (REQ-COMPOSITOR-27), one of
/// which ends in each rest: ten rests leave them room. A machine whose
/// pool rests stops at its first quiet rest, so that the bound only costs
/// a machine that fails.
pub(crate) const RESTS: usize = 10;

/// One rest of a pool, as the guest said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PoolRest {
    /// Each member partition of the pool, by its kernel's name, and the
    /// writes and discards it completed in the rest.
    pub(crate) written: Vec<(String, u64)>,
    /// The journal's lines written in the rest.
    pub(crate) lines: Vec<String>,
    /// Whether the time service saved the time in the rest.
    pub(crate) saved: bool,
}

impl PoolRest {
    /// Whether nothing but the pool's own work could write in the rest:
    /// the journal took no line, and the time was not saved.
    pub(crate) fn quiet(&self) -> bool {
        self.lines.is_empty() && !self.saved
    }
}

/// The pool `pool` of the machine reached through `port` as root by
/// `root`'s key, held at rest: the test image's follower of its journal
/// stopped, its rests held ([`rests_of_its_pool`]), and the first quiet
/// one held to no write ([`a_quiet_rest_writes_nothing`]).
///
/// # Panics
///
/// Where the follower does not stop, root's script does not run, no rest
/// is quiet, or the quiet one's partitions took a write.
pub(crate) fn its_pool_rests_without_a_write(port: u16, root: &Path, pool: &str) {
    as_root(port, root, "systemctl stop atomos-test-journal.service");
    let rests = rests_of_its_pool(port, root, pool);
    if let Err(why) = a_quiet_rest_writes_nothing(&rests) {
        panic!("{why}");
    }
}

/// The rests of the pool `pool` of the machine reached through `port` as
/// root by `root`'s key, held one after another until one in which the
/// journal takes no line, [`RESTS`] at most; each printed as it ends,
/// `MEASURED rest <n>` and its journal's lines, so that a run stopped
/// among its rests -- each a quarter of an hour or more -- still shows
/// what each met.
///
/// # Panics
///
/// Where root's script does not run, or what it says is no rest.
fn rests_of_its_pool(port: u16, root: &Path, pool: &str) -> Vec<PoolRest> {
    let mut rests = Vec::new();
    while rests.len() < RESTS {
        // A rest and its lead are over a scenario's bound (15 minutes):
        // the login is bounded by an acceptance's.
        let said = String::from_utf8_lossy(&output_as(
            "root",
            port,
            root,
            &rest_script(pool),
            Timeout::Acceptance,
        ))
        .into_owned();
        let rest = pool_rest_from(&said).unwrap_or_else(|why| panic!("{why}:\n{said}"));
        println!(
            "MEASURED rest {}: written {:?}, {} lines of the journal{}",
            rests.len(),
            rest.written,
            rest.lines.len(),
            if rest.saved { ", the time saved" } else { "" }
        );
        for line in &rest.lines {
            println!("    {line}");
        }
        let quiet = rest.quiet();
        rests.push(rest);
        if quiet {
            break;
        }
    }
    rests
}

/// The shell function that waits for the journal's follower, read from the
/// descriptor `$journal`, for `$1` seconds at most: 0 and the line in
/// `line` where it wrote one; 1 where it wrote none in that time; and where
/// it ended, the script failed, said on standard error -- never a rest
/// taken for a quiet one because nothing followed the journal in it. The
/// descriptor is the script's own, opened on a process substitution, not a
/// coprocess's, which bash closes and forgets once it has reaped the
/// coprocess, at a moment of its own.
const FOLLOWED: &str = "followed() { local status=0; read -r -t \"$1\" line <&\"$journal\" || status=$?; \
                        if [ \"$status\" -eq 0 ]; then return 0; fi; \
                        if [ \"$status\" -le 128 ]; then echo \"the journal's follower ended\" >&2; exit 1; fi; \
                        return 1; }";

/// Root's script of one rest of `pool`, in root's shell, bash: its member
/// partitions, by `zpool list` resolved to the kernel's names, each said
/// `BEFORE` and `AFTER` with the writes and discards it completed; the
/// journal followed from the lead's beginning (`journalctl --follow`, each
/// line's cursor read), the lead ended by no line in [`LEAD`] -- or, where
/// [`Timeout::Scenario`] passes first, with the lines counted from its
/// beginning --, and the rest by [`REST`] or by the first line it takes,
/// which makes it no quiet one; the time saved, by the modification of its
/// file, `SAVED` before and after; and each line the journal took in it
/// `LINE`, read into a file of `/run` first, so that a read that fails
/// fails the script rather than say no line. A follower that ends fails
/// the script.
fn rest_script(pool: &str) -> String {
    format!(
        "set -eu\n\
         members=$(zpool list -vHPL {pool} | awk '$1 ~ \"^/dev/\" {{ sub(\"^/dev/\", \"\", $1); print $1 }}')\n\
         [ -n \"$members\" ]\n\
         echo \"MANAGER $(systemctl --user is-system-running --wait || true)\"\n\
         journalctl --sync\n\
         cursor=$(journalctl --quiet --lines=1 --show-cursor --output=cat | sed -n 's/^-- cursor: //p')\n\
         [ -n \"$cursor\" ]\n\
         exec {{journal}}< <(exec journalctl --quiet --follow --after-cursor=\"$cursor\" --output=json --output-fields=__CURSOR)\n\
         follower=$!\n\
         {FOLLOWED}\n\
         pattern='\"__CURSOR\" *: *\"([^\"]*)\"'\n\
         seen=$cursor; still=no; deadline=$((SECONDS + {within}))\n\
         while [ \"$SECONDS\" -lt \"$deadline\" ]; do\n\
           if followed {lead}; then\n\
             if [[ $line =~ $pattern ]]; then seen=${{BASH_REMATCH[1]}}; fi\n\
           else\n\
             still=yes; break\n\
           fi\n\
         done\n\
         if [ \"$still\" = yes ]; then cursor=$seen; fi\n\
         sync\n\
         zpool sync {pool}\n\
         saved() {{ date --reference={TIME_SAVED_FILE} +%s%N 2>/dev/null || echo none; }}\n\
         for member in $members; do echo \"BEFORE $member $(awk '{{ print $5 + $12 }}' /sys/class/block/$member/stat)\"; done\n\
         echo \"SAVED $(saved)\"\n\
         followed {rest} || true\n\
         for member in $members; do echo \"AFTER $member $(awk '{{ print $5 + $12 }}' /sys/class/block/$member/stat)\"; done\n\
         echo \"SAVED $(saved)\"\n\
         kill \"$follower\" 2>/dev/null || true\n\
         lines=$(mktemp -p /run)\n\
         journalctl --quiet --no-pager --after-cursor=\"$cursor\" --output=short-monotonic > \"$lines\"\n\
         sed 's/^/LINE /' \"$lines\"\n\
         rm \"$lines\"\n",
        lead = LEAD.as_secs(),
        within = Timeout::Scenario.duration().as_secs(),
        rest = REST.as_secs(),
    )
}

/// The file whose modification time is the time the time service saved
/// last (decision 0207).
const TIME_SAVED_FILE: &str = "/var/lib/systemd/timesync/clock";

/// The rest `said` -- root's script's output -- says: each member
/// partition's writes in it, the count after less the count before, and
/// the journal's lines.
///
/// # Errors
///
/// Where it names no partition, a partition read once alone, a count that
/// is no number, or one that fell.
fn pool_rest_from(said: &str) -> Result<PoolRest, String> {
    let mut before = Vec::new();
    let mut after = Vec::new();
    let mut lines = Vec::new();
    let mut saved = Vec::new();
    for line in said.lines() {
        if let Some(line) = line.strip_prefix("LINE ") {
            lines.push(line.to_owned());
            continue;
        }
        if let Some(at) = line.strip_prefix("SAVED ") {
            saved.push(at.to_owned());
            continue;
        }
        let (counts, rest) = if let Some(rest) = line.strip_prefix("BEFORE ") {
            (&mut before, rest)
        } else if let Some(rest) = line.strip_prefix("AFTER ") {
            (&mut after, rest)
        } else {
            continue;
        };
        let (partition, writes) = rest
            .split_once(' ')
            .ok_or_else(|| format!("{line:?} names no count"))?;
        let writes = writes
            .parse::<u64>()
            .map_err(|_| format!("{line:?} counts no writes"))?;
        counts.push((partition.to_owned(), writes));
    }
    if before.is_empty() {
        return Err("the rest names no member partition".to_owned());
    }
    let names = |counts: &[(String, u64)]| -> Vec<String> {
        counts.iter().map(|(name, _)| name.clone()).collect()
    };
    if names(&before) != names(&after) {
        return Err(format!(
            "the rest read {:?} before it and {:?} after",
            names(&before),
            names(&after)
        ));
    }
    let written = before
        .iter()
        .zip(&after)
        .map(|((name, first), (_, last))| {
            last.checked_sub(*first)
                .map(|writes| (name.clone(), writes))
                .ok_or_else(|| format!("{name}'s writes fell from {first} to {last}"))
        })
        .collect::<Result<_, _>>()?;
    let [before_saved, after_saved] = saved.as_slice() else {
        return Err(format!(
            "the rest read the time saved {} times, not before and after",
            saved.len()
        ));
    };
    Ok(PoolRest {
        written,
        lines,
        saved: before_saved != after_saved,
    })
}

/// The first of `rests` in which nothing but the pool's own work could
/// write ([`PoolRest::quiet`]), where its pool's partitions took no write.
///
/// # Errors
///
/// Where there is no such rest, naming what each was not quiet for; or
/// where its partitions took a write, naming them.
fn a_quiet_rest_writes_nothing(rests: &[PoolRest]) -> Result<&PoolRest, String> {
    let Some(rest) = rests.iter().find(|rest| rest.quiet()) else {
        let said = rests
            .iter()
            .map(|rest| {
                let saved = if rest.saved { "the time saved; " } else { "" };
                format!(
                    "{saved}{} lines: {}",
                    rest.lines.len(),
                    rest.lines.join(" | ")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!(
            "none of {} rests of {REST:?} was quiet:\n{said}",
            rests.len()
        ));
    };
    if rest.written.iter().all(|(_, writes)| *writes == 0) {
        Ok(rest)
    } else {
        Err(format!(
            "the pool's partitions took writes in a rest of {REST:?} in which the journal took \
             no line and the time was not saved: {:?}",
            rest.written
        ))
    }
}

/// Verifies: REQ-STORAGE-352. Technique: partition. Oracle: specification.
#[test]
fn a_rest_is_read_as_each_partition_s_writes_the_time_saved_and_the_journal_s_lines() {
    let said = "BEFORE vda6 4247\nBEFORE vdb1 12\nSAVED 1798675341000000000\nAFTER vda6 4247\n\
                AFTER vdb1 15\nSAVED 1798675341000000000\n\
                LINE [  900.1] saved systemd[1]: Starting a timer's unit...\n";
    assert_eq!(
        pool_rest_from(said),
        Ok(PoolRest {
            written: vec![("vda6".to_owned(), 0), ("vdb1".to_owned(), 3)],
            lines: vec!["[  900.1] saved systemd[1]: Starting a timer's unit...".to_owned()],
            saved: false,
        })
    );
    // The time saved in it, or never saved at all.
    let saved =
        "BEFORE vda6 1\nSAVED 1798675341000000000\nAFTER vda6 1\nSAVED 1798678941000000000\n";
    assert!(pool_rest_from(saved).expect("a rest").saved);
    let never = "BEFORE vda6 1\nSAVED none\nAFTER vda6 1\nSAVED none\n";
    assert!(pool_rest_from(never).expect("a rest").quiet());
    // What is no rest is refused by its reason.
    for (said, why) in [
        ("", "the rest names no member partition"),
        (
            "BEFORE vda6 1\n",
            "the rest read [\"vda6\"] before it and [] after",
        ),
        ("BEFORE vda6\n", "\"BEFORE vda6\" names no count"),
        ("BEFORE vda6 x\n", "\"BEFORE vda6 x\" counts no writes"),
        (
            "BEFORE vda6 5\nAFTER vda6 4\n",
            "vda6's writes fell from 5 to 4",
        ),
        (
            "BEFORE vda6 1\nAFTER vda6 1\nSAVED none\n",
            "the rest read the time saved 1 times, not before and after",
        ),
    ] {
        assert_eq!(pool_rest_from(said), Err(why.to_owned()), "{said:?}");
    }
}

/// Verifies: REQ-STORAGE-352. Technique: decision-table. Oracle: specification.
#[test]
fn the_first_quiet_rest_is_judged_and_a_write_in_it_is_named() {
    let rest = |writes: u64, lines: &[&str], saved: bool| PoolRest {
        written: vec![("vda6".to_owned(), writes)],
        lines: lines.iter().map(|line| (*line).to_owned()).collect(),
        saved,
    };
    // A rest a timer's line or the time's save fell in is passed over,
    // whatever it wrote.
    let rests = [
        rest(35, &["a timer ran"], false),
        rest(32, &[], true),
        rest(0, &[], false),
    ];
    assert_eq!(a_quiet_rest_writes_nothing(&rests), Ok(&rests[2]));
    // A write in the quiet rest is named.
    let written = [rest(35, &["a timer ran"], false), rest(32, &[], false)];
    assert_eq!(
        a_quiet_rest_writes_nothing(&written),
        Err(format!(
            "the pool's partitions took writes in a rest of {REST:?} in which the journal took \
             no line and the time was not saved: [(\"vda6\", 32)]"
        ))
    );
    // No quiet rest at all: what each was not quiet for named.
    let loud = [rest(0, &["one"], false), rest(0, &["two", "three"], true)];
    assert_eq!(
        a_quiet_rest_writes_nothing(&loud),
        Err(format!(
            "none of 2 rests of {REST:?} was quiet:\n1 lines: one\nthe time saved; 2 lines: two | three"
        ))
    );
}

/// Verifies: REQ-STORAGE-352. Technique: partition over what the follower
/// does. Oracle: specification.
#[test]
fn a_follower_that_ends_fails_the_rest_rather_than_make_it_quiet() {
    // Interdiff review 1 of the brief poolrest: a `journalctl --follow`
    // that ended as the rest began made the rest's read return at once, and
    // the rest a quiet one of no length.
    let waited = |producer: &str| {
        atomos_testkit::run::Run::new("bash")
            .args([
                "-c",
                &format!(
                    "set -eu\nexec {{journal}}< <({producer})\nfollower=$!\n{FOLLOWED}\n\
                     if followed 1; then echo \"LINE $line\"; else echo STILL; fi\n\
                     kill \"$follower\" 2>/dev/null || true"
                ),
            ])
            .timeout(Timeout::Answer)
            .output()
            .expect("bash runs")
    };
    // A line: said, and the rest ends on it.
    let wrote = waited("echo a-line; exec sleep 30 2>/dev/null");
    assert!(wrote.status.success(), "{wrote:?}");
    assert_eq!(String::from_utf8_lossy(&wrote.stdout), "LINE a-line\n");
    // Nothing in the time: the rest is held whole.
    let silent = waited("exec sleep 30 2>/dev/null");
    assert!(silent.status.success(), "{silent:?}");
    assert_eq!(String::from_utf8_lossy(&silent.stdout), "STILL\n");
    // Ended: the script fails, said.
    let ended = waited("true");
    assert_eq!(ended.status.code(), Some(1), "{ended:?}");
    assert!(ended.stdout.is_empty(), "{ended:?}");
    assert_eq!(
        String::from_utf8_lossy(&ended.stderr),
        "the journal's follower ended\n"
    );
}
