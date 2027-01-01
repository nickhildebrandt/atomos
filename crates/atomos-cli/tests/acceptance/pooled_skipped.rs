// SPDX-License-Identifier: Apache-2.0

//! The pooled machine's base kept serving beside a run its own condition
//! skips (the brief floodkept; realuse-r11-9, realuse-r21-5): a oneshot of
//! the base listed while its `ExecCondition=` waits, and skipped by it as
//! the attack begins -- as the minimum's raise, waiting in its condition
//! for a clock nothing set, was skipped while `exhaustion:log_flood` and
//! `exhaustion:disk_fill` ran on the office's file server (2026-12-30) --
//! is the same run, ended well, for each claim; and the claim without the
//! skip in its rule names it lost.

use std::collections::BTreeMap;
use std::path::Path;

use super::{
    ORDINARY, POOLED_CONFIGURATION, as_root, changed_in_its_project, handed_as, pooled_booted,
    pooled_built, told_as_the_daemon_tells_it,
};

/// Where the claims and [`ASK`] are handed over on the machine.
const HANDED: &str = "/run/atomos-skipped";

/// The oneshot of the base [`ASK`] lays, skipped by its condition: named
/// outside what a claim stops as its own (`atomos-attack-*`,
/// `atomos-layers-*`), as a service of the base is.
const SKIPPED: &str = "atomos-skipped-beside.service";

/// The rule of the claims' `kept` that reads a run its condition skipped
/// as the same run ended well; the claim without it is the breaker.
const THE_SKIP_KEPT: &str = " || [ \"$result\" = exec-condition ]";

/// Where the claims' `kept` begins, and what the whole ask has it say
/// first, on standard error: when it reads the base's runs, as the kernel
/// counts the time since the start (`/proc/uptime`, read by bash's own
/// words), so that the oneshot is seen skipped before it.
const KEPT: (&str, &str) = (
    "kept() { ",
    "kept() { read -r kept_at _ < /proc/uptime; echo \"KEPT_AT $kept_at\" >&2; ",
);

/// How long the oneshot's condition waits for the attack at most, in
/// seconds: past every claim asked here.
const PATIENCE: u32 = 600;

/// One ask, by bash as root, of the claim whose script is the file `$1`,
/// beside the oneshot `$2` ([`SKIPPED`]), with what the test daemon tells
/// it (`$3`, [`told_as_the_daemon_tells_it`]) under its timeout (`$5` on):
/// the oneshot laid in `base-agent.slice`, wanted by `multi-user.target` --
/// as the raise is, so that systemd keeps the unit, and its run, once it
/// is inactive -- with two conditions, the first waiting `$4` seconds at
/// most ([`PATIENCE`]) for systemd's record of the attack's first unit
/// started after the journal's end as the ask begins
/// (`SD_MESSAGE_UNIT_STARTED`, `39f53479d3a045ac8e11786248231fbf`, of
/// `atomos-attack-1.service`) and the second skipping it (`false`); the
/// claim asked once the unit waits in its condition, its run noted then,
/// in a unit of its own in `atomos-test.slice`, as the test daemon asks
/// it; and what the claim said, then a line `ASKED exit <the claim's> held
/// <the run it was asked beside> now <the unit's run> result <its result>
/// skipped <when it became inactive> read <when the claim's `kept` read
/// the base's runs>`, both in microseconds since the start, as systemd
/// says the one and `KEPT_AT` ([`KEPT`]) the other in hundredths, `none`
/// where there is none.
const ASK: &str = r#"set -u
claim=$1; unit=$2; told=$3; patience=$4; shift 4
laid=/run/systemd/system/$unit; wanted=/run/systemd/system/multi-user.target.wants
started=39f53479d3a045ac8e11786248231fbf
cursor=$(/usr/lib/atomos/atomos-testd journal-cursor) || { echo "the journal's end could not be read"; exit 1; }
printf '%s\n' '[Unit]' 'Description=A service of the base its condition skips as the attack begins' '[Service]' 'Type=oneshot' 'Slice=base-agent.slice' "ExecCondition=/usr/lib/atomos/atomos-testd journal-says --within $patience --line $started -- \"--after-cursor=$cursor\" UNIT=atomos-attack-1.service MESSAGE_ID=$started -o cat --output-fields=MESSAGE_ID" 'ExecCondition=/usr/bin/false' 'ExecStart=/usr/bin/true' > "$laid"
mkdir -p "$wanted" && ln -sfn "../$unit" "$wanted/$unit" && systemctl daemon-reload && systemctl start --no-block "$unit" || { echo "$unit was not started"; exit 1; }
i=0; until [ "$(systemctl show -P SubState "$unit")" = condition ]; do [ "$i" -lt 100 ] || { echo "$unit never waited in its condition: $(systemctl show -P ActiveState -P SubState "$unit" | paste -sd /)"; exit 1; }; sleep 0.1; i=$((i + 1)); done
held=$(systemctl show -P InvocationID "$unit")
systemd-run --quiet --wait --pipe --collect --slice=atomos-test.slice --unit=atomos-asked-beside-skipped --setenv="$told" -p KillMode=process bash -c '"$@"; echo "ASK_EXIT $?"' asked "$@" bash "$claim" > "$claim.said" 2>&1
cat "$claim.said"
ended=$(sed -n 's/^ASK_EXIT //p' "$claim.said" | tail -n 1)
read=$(sed -n 's/^KEPT_AT \([0-9]*\)\.\([0-9][0-9]\)$/\1\20000/p' "$claim.said" | tail -n 1)
now=$(systemctl show -P InvocationID "$unit"); result=$(systemctl show -P Result "$unit"); skipped=$(systemctl show -P InactiveEnterTimestampMonotonic "$unit")
echo "ASKED exit ${ended:-none} held ${held:-none} now ${now:-none} result ${result:-none} skipped ${skipped:-none} read ${read:-none}"
"#;

/// The pooled machine built in `at`, started in the ordinary shape, and
/// `exhaustion:log_flood` and `exhaustion:disk_fill` -- the claims as the
/// machine derives them -- each asked twice beside a oneshot of the base
/// its condition skips as the attack begins ([`ASK`]): broken first, its
/// `kept` without the skip ([`THE_SKIP_KEPT`]), which fails naming the
/// skipped run, so that the skip is seen to fall between the claim's list
/// of the base's runs and its judgement; then whole, saying when its
/// `kept` read the runs ([`KEPT`]), which holds, the oneshot the same run,
/// skipped by its condition before that read.
///
/// Each ask's last line is printed, as `<id> <broken|whole>: ASKED ...`.
///
/// # Panics
///
/// Where a claim is not derived or not handed over, or an ask does not
/// run or answers otherwise.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn keeps_serving_beside_a_run_its_condition_skips(at: &Path) {
    use atomos_config::expectations::Check;
    // Built after the project is laid, which a second laying would take its
    // administrator from again.
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    let own = pooled_built(at);
    let claims =
        atomos_config::expectations::derive(&crate::acceptance::vm::assembled(&configuration));
    let (_machine, port, root, _) = pooled_booted(at, at, &own, ORDINARY, (None, &[]), &[]);
    hand(port, &root, "ask", ASK);
    for attack in ["log_flood", "disk_fill"] {
        let id = format!("exhaustion:{attack}");
        let Some(Check::Attack { argv, .. }) = claims
            .iter()
            .find(|claim| claim.id == id)
            .map(|claim| &claim.check)
        else {
            panic!("the machine claims {id}, an attack");
        };
        let [timeout, killed_after, seconds, shell, command, script] = argv.as_slice() else {
            panic!("{id} runs as timeout's bash: {argv:?}");
        };
        assert_eq!(
            (shell.as_str(), command.as_str()),
            ("bash", "-c"),
            "{id} runs as timeout's bash"
        );
        let broken = script.replace(THE_SKIP_KEPT, "");
        let timed = script.replace(KEPT.0, KEPT.1);
        assert!(
            broken != *script && timed.matches(KEPT.1).count() == 1,
            "{id} reads a run its condition skipped, in one `kept`"
        );
        for (name, asked, holds) in [
            (format!("{attack}-broken"), &broken, false),
            (attack.to_owned(), &timed, true),
        ] {
            hand(port, &root, &name, asked);
            let said = as_root(
                port,
                &root,
                &format!(
                    "bash {HANDED}/ask {HANDED}/{name} {SKIPPED} {} {PATIENCE} {timeout} \
                     {killed_after} {seconds}",
                    told_as_the_daemon_tells_it()
                ),
            );
            let form = if holds { "whole" } else { "broken" };
            let last = said.lines().rev().find(|line| line.starts_with("ASKED "));
            println!("{id} {form}: {}", last.unwrap_or("no ASKED line"));
            if let Err(why) = answered_beside_the_skip(&id, holds, &said) {
                panic!("{why}:\n{said}");
            }
        }
    }
}

/// `content` handed to the machine reached through `port` as root by
/// `root`'s key, as the file `name` in [`HANDED`].
fn hand(port: u16, root: &Path, name: &str, content: &str) {
    let (written, said) = handed_as(
        "root",
        port,
        root,
        &format!("mkdir -p {HANDED} && cat > {HANDED}/{name}"),
        content.as_bytes(),
    );
    assert!(written, "{name} was not handed over: {said}");
}

/// The words of the last line `ASKED` of `said` ([`ASK`]), each key with
/// the value after it.
fn words_asked(said: &str) -> BTreeMap<&str, &str> {
    said.lines()
        .rev()
        .find_map(|line| line.strip_prefix("ASKED "))
        .map_or_default(|line| {
            line.split_whitespace()
                .collect::<Vec<_>>()
                .chunks(2)
                .filter_map(|pair| match pair {
                    [key, value] => Some((*key, *value)),
                    _ => None,
                })
                .collect()
        })
}

/// Whether the ask of `id` that said `said` answered as it should:
/// where the claim is whole (`holds`), it held, the oneshot the same run,
/// skipped by its condition before the claim's `kept` read the base's
/// runs; where it is broken, it failed, naming that run skipped.
///
/// # Errors
///
/// How it answered otherwise.
fn answered_beside_the_skip(id: &str, holds: bool, said: &str) -> Result<(), String> {
    let words = words_asked(said);
    let word = |key: &str| words.get(key).copied().unwrap_or("none");
    let held = word("held");
    if held == "none" {
        return Err(format!("{id}: {SKIPPED} was asked beside no run"));
    }
    if !holds {
        let lost = format!("{SKIPPED} (run {held}, now {held}, exec-condition)");
        return if word("exit") != "0" && said.contains(&lost) {
            Ok(())
        } else {
            Err(format!("{id}, broken: not failed naming {lost}"))
        };
    }
    if (word("exit"), word("now"), word("result")) != ("0", held, "exec-condition") {
        return Err(format!(
            "{id}: not held beside the run its condition skipped"
        ));
    }
    let moment = |key: &str| word(key).parse::<u64>().ok();
    if moment("skipped")
        .zip(moment("read"))
        .is_some_and(|(skipped, read)| skipped < read)
    {
        Ok(())
    } else {
        Err(format!(
            "{id}: {SKIPPED} was not skipped before the claim read the base's runs"
        ))
    }
}

#[test]
fn an_ask_s_last_line_is_read_by_its_words() {
    // What the ask said before its last line is the claim's, which may
    // hold a line of its own beginning the same way.
    let said = "ASKED exit 1\nthe claim's words\n\
                ASKED exit 0 held run-a now run-a result exec-condition skipped 12 read none\n";
    assert_eq!(
        words_asked(said),
        BTreeMap::from([
            ("exit", "0"),
            ("held", "run-a"),
            ("now", "run-a"),
            ("result", "exec-condition"),
            ("skipped", "12"),
            ("read", "none"),
        ])
    );
    assert!(words_asked("the claim's words\n").is_empty());
}

#[test]
fn a_whole_ask_holds_only_beside_the_same_run_skipped_before_the_read() {
    // Each answer but the first breaks one of its conditions (MC/DC).
    let line = |exit: &str,
                held: &str,
                (now, result): (&str, &str),
                (skipped, read): (&str, &str)| {
        format!(
            "ASKED exit {exit} held {held} now {now} result {result} skipped {skipped} read {read}"
        )
    };
    let (same, early) = (("run-a", "exec-condition"), ("19", "20"));
    let id = "exhaustion:log_flood";
    assert_eq!(
        answered_beside_the_skip(id, true, &line("0", "run-a", same, early)),
        Ok(())
    );
    for said in [
        line("0", "none", same, early),
        line("1", "run-a", same, early),
        line("0", "run-a", ("run-b", "exec-condition"), early),
        line("0", "run-a", ("run-a", "success"), early),
        line("0", "run-a", same, ("20", "20")),
        line("0", "run-a", same, ("none", "20")),
        line("0", "run-a", same, ("19", "none")),
    ] {
        assert!(
            answered_beside_the_skip(id, true, &said).is_err(),
            "held: {said}"
        );
    }
    // Broken: failed, naming the skipped run lost.
    let lost = format!("{SKIPPED} (run run-a, now run-a, exec-condition)\n");
    let failed = line("1", "run-a", same, early);
    assert_eq!(
        answered_beside_the_skip(id, false, &format!("{lost}{failed}")),
        Ok(())
    );
    for said in [format!("{lost}{}", line("0", "run-a", same, early)), failed] {
        assert!(
            answered_beside_the_skip(id, false, &said).is_err(),
            "broken, held: {said}"
        );
    }
}
