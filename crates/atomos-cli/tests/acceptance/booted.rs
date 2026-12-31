// SPDX-License-Identifier: Apache-2.0

//! What a booted machine said: on its console, that the initramfs handed
//! over, that the system came up and nothing failed to start -- the lines
//! of the kernel, systemd and the programs, which only the console carries
//! -- and in its test daemon's transcript, every claim it makes about
//! itself. A judge of the daemon's lines takes the transcript
//! ([`Transcript`]): never the console, on which the kernel printed into
//! a summary once (`0 unjudged[   32.244018] clocksource: ...`, 2026-12-29).
//! And what its journal holds of its stops: nothing failed in one.

use atomos_testkit::qemu::{Machine, Said, Transcript};

/// The handover, which is `atomos-init`'s whole job -- started by the
/// kernel; in a measured run it mounts the machine's share first and
/// starts itself again on it (M0.101): a measured run whose share was not
/// mounted would count nothing of this machine, and fails here rather than
/// as a gap.
pub(crate) fn it_handed_over(said: &str) {
    if atomos_testkit::measured::measurement().is_some() {
        assert!(
            said.contains(atomos_boot_disk::measurement::KEPT),
            "the measured machine kept no counters:\n{}",
            tail(said)
        );
    }
    assert!(
        said.contains("Run /init as init process"),
        "the kernel did not reach our init:\n{}",
        tail(said)
    );
    assert!(
        !said.contains("cannot start: "),
        "atomos-init refused to hand over:\n{}",
        tail(said)
    );
}

/// The driver of SHA-256 the kernel registers as the best of a processor
/// whose flags, as `/proc/cpuinfo` lists them, are `flags`: the order of
/// Linux's `sha256_ssse3` -- SHA-NI's where the processor has the SHA
/// extensions, AVX2's where it has AVX2 and BMI2, AVX's, SSSE3's -- and the
/// generic implementation, built in, where it has none. atomos's baseline
/// is x86-64-v2, which has SSSE3 and neither AVX nor anything later, so
/// each step is a processor atomos runs on (roadmap M15.87).
pub(crate) fn the_best_sha256_of(flags: &str) -> &'static str {
    let has = |wanted: &str| flags.split_whitespace().any(|flag| flag == wanted);
    if has("sha_ni") {
        "sha256-ni"
    } else if has("avx2") && has("bmi2") {
        "sha256-avx2"
    } else if has("avx") {
        "sha256-avx"
    } else if has("ssse3") {
        "sha256-ssse3"
    } else {
        "sha256-generic"
    }
}

/// The flags of the processor of each of QEMU's named models a test
/// starts a machine on, as its `/proc/cpuinfo` lists those
/// [`the_best_sha256_of`] reads: `Haswell-v2`, the oldest atomos supports
/// (`atomos_hardware::level::Level::oldest_model`), has AVX2 and BMI2 and
/// no SHA extensions -- Intel's first with them came years later.
const MODELS: [(&str, &str); 1] = [(
    "Haswell-v2",
    "fpu sse2 ssse3 sse4_1 sse4_2 popcnt avx avx2 bmi2",
)];

/// The flags of the processor the machine `described` is given, as its
/// `/proc/cpuinfo` lists them: the host's without the extensions it
/// withholds where it is given the newest -- KVM's `host` -- and its
/// model's own ([`MODELS`]) where it names one, never the host's.
fn the_flags_of(described: &atomos_qemu::machine::Machine) -> String {
    match described.processor {
        atomos_qemu::machine::Processor::Newest => the_host_s_flags_without(&described.withheld),
        atomos_qemu::machine::Processor::Model(model) => MODELS
            .iter()
            .find(|(named, _)| *named == model)
            .map_or_else(
                || panic!("{model}: write its flags into MODELS"),
                |(_, flags)| (*flags).to_owned(),
            ),
    }
}

#[test]
fn the_oldest_processor_hashes_with_the_best_its_model_has_whatever_the_host() {
    // Requirement: a machine started on a named model is held to its
    // model's driver, never the host's (roadmap M15.87; the host of the
    // build hosts has SHA-NI, Haswell has none). Technique: example of
    // the one model a test starts on. Oracle: Linux 6.12's `sha256_ssse3`
    // order, AVX2's with AVX2 and BMI2.
    let model = atomos_hardware::level::BASELINE.oldest_model();
    let described = atomos_qemu::machine::Machine {
        processor: atomos_qemu::machine::Processor::Model(model),
        ..atomos_testkit::qemu::described(std::path::Path::new("/nonexistent"))
    };
    assert_eq!(the_best_sha256_of(&the_flags_of(&described)), "sha256-avx2");
}

/// The flags of a machine on KVM with this host's processor given without
/// the extensions `withheld`, as its `/proc/cpuinfo` would list them.
fn the_host_s_flags_without(withheld: &[atomos_qemu::machine::Extension]) -> String {
    let processor = std::fs::read_to_string("/proc/cpuinfo").expect("the host's processor");
    let flags = processor
        .lines()
        .find_map(|line| line.strip_prefix("flags"))
        .and_then(|rest| rest.split_once(':'))
        .map(|(_, flags)| flags)
        .expect("the processor's flags");
    let named: Vec<&str> = withheld
        .iter()
        .map(|extension| match extension {
            atomos_qemu::machine::Extension::Sha => "sha_ni",
        })
        .collect();
    flags
        .split_whitespace()
        .filter(|flag| !named.contains(flag))
        .collect::<Vec<_>>()
        .join(" ")
}

/// That dm-verity hashes the system of the machine `described` with the
/// best driver its processor has ([`the_best_sha256_of`] its flags), as the
/// kernel said when `atomos-init` loaded its table: the processor's own
/// instructions, whose module `atomos-init` loaded before it, as it said --
/// VIA's hash engine's driver, which every other processor refuses, left
/// unsaid (roadmap M15.87).
pub(crate) fn hashed_by(said: &str, described: &atomos_qemu::machine::Machine) {
    let driver = the_best_sha256_of(&the_flags_of(described));
    assert!(
        said.lines().any(|line| line.trim_end().ends_with(
            "atomos-init: the implementations of sha256 in sha256_ssse3 loaded for dm-verity"
        )),
        "atomos-init did not load the processor's implementations of SHA-256:\n{}",
        tail(said)
    );
    assert!(
        said.contains(&format!(
            "device-mapper: verity: sha256 using shash \"{driver}\""
        )),
        "dm-verity does not hash with {driver}:\n{}",
        tail(said)
    );
}

/// And then the system the configuration describes.
pub(crate) fn the_system_came_up(said: &str) {
    assert!(
        said.contains("Reached target multi-user.target"),
        "systemd did not finish starting:\n{}",
        tail(said)
    );
    // The system's own name, out of os-release, the `identity` module's
    // statement (M24.56), which systemd greets with on `/dev/console` alone:
    // the machine's screen, as it ships (archreview-r9 §8), and not the
    // harness's line. Its claims `identity:named` and
    // `identity:hostnamectl` hold it on the machine.
    for what in [
        // The hostname, from `hostname`.
        "gw01",
        // The host key made on the machine rather than in the build
        // sandbox: Debian's unit, which runs only where there is none.
        "Finished sshd-keygen.service",
        "Started ssh.service",
        // The clock, which no configuration asked for: the time service's
        // synchronising process, on a machine that serves time too.
        "Started atomos-time.service",
        // And the ruleset loading, which is nftables saying the file this
        // project generated is a ruleset -- the oracle that decides (§7).
        "Finished nftables.service",
    ] {
        assert!(said.contains(what), "{what:?} is missing:\n{}", tail(said));
    }
}

/// Every claim the configuration produced, answered on the machine itself.
///
/// §7 is explicit that reading back the file a module just wrote proves
/// nothing, so the daemon in the image asks the machine. What it cannot answer
/// from inside it says so about, by name, and that is not a pass either.
///
/// A claim about something not built yet says so itself, and is reported as
/// `unbuilt` rather than failed -- an installation's pool, which the
/// installer makes, and every claim of the journal's and the vault's kept on
/// it: `not_built` is for what a machine in a test cannot make true -- a
/// network with no keyfile, a wire nobody plugged in -- each a claim's id,
/// or the beginning of ids ending in `/` or `:`, as the daemon is told them
/// ([`atomos_test_world::selection::names`]).
pub(crate) fn every_claim_it_makes_about_itself(
    said: &impl AsRef<Transcript>,
    not_built: &[(&str, &str)],
    at_least: usize,
) {
    let said = said.as_ref();
    let reported = reported(said);
    let summary = reported
        .iter()
        .find_map(|line| line.strip_prefix("TESTD summary "))
        .unwrap_or_else(|| panic!("the daemon did not report:\n{}", tail(said)));
    every_failure_read(said);

    let failures: Vec<&str> = reported
        .iter()
        .filter_map(|line| not_passed(line))
        .collect();
    // Each named as the daemon, told them, reads the names: the claim, or
    // the claims a name ending in `/` or `:` begins -- what it did not wait
    // for is what is excused here, and nothing more.
    let named = |claim: &str, failure: &str| {
        atomos_test_world::selection::names(
            claim,
            failure.split_whitespace().next().unwrap_or_default(),
        )
    };

    let unexpected: Vec<&&str> = failures
        .iter()
        .filter(|failure| !not_built.iter().any(|(claim, _)| named(claim, failure)))
        // A machine booted from QEMU's emulated FAT directory boots from a
        // disk with no GPT on it, so atomos-init finds no ESP to keep its ID
        // on, and says so; that one answer is the harness's, not the image's
        // (Q-149). Every other answer to the claim still fails -- and the
        // tests that boot a real disk hold it whole.
        .filter(|failure| {
            !(failure.starts_with("boot:machine_id_kept")
                && failure.contains("booted from no disk"))
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "{} claim(s) this image makes about itself are not true, and are not on the list of \
         things that are not built:\n{}",
        unexpected.len(),
        unexpected
            .iter()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    for (claim, why) in not_built {
        assert!(
            failures.iter().any(|failure| named(claim, failure)),
            "nothing {claim:?} names failed any more. It was on the list because {why}, so \
             either that is built now -- in which case delete the line -- or the claim stopped \
             being derived, which is worse"
        );
    }

    let answered: usize = summary
        .split_once(" answered")
        .and_then(|(count, _)| count.parse().ok())
        .unwrap_or_default();
    assert!(
        answered > at_least,
        "only {answered} claim(s) were answered on the machine, which is too few to mean \
         anything: {summary}"
    );
}

/// The attack round was made on the start that `said` it (decision 0152):
/// an attack of the catalogue answered, and no claim said to be the round's
/// -- a start asked for it with [`atomos_testkit::qemu::attacked`]. Whether
/// each held is [`every_claim_it_makes_about_itself`]'s.
pub(crate) fn every_attack_made(said: &impl AsRef<Transcript>) {
    let said = said.as_ref();
    let reported = reported(said);
    let unmade: Vec<&&str> = reported
        .iter()
        .filter(|line| line.contains(atomos_test_world::answer::THE_ATTACK_ROUND))
        .collect();
    assert!(
        unmade.is_empty()
            && reported
                .iter()
                .any(|line| line.starts_with("TESTD ok exhaustion:")
                    || line.starts_with("TESTD failed exhaustion:")),
        "the start was asked the attack round and did not make it: {unmade:?}\n{}",
        tail(said)
    );
}

/// The start that `said` it asked no attack round (decision 0152): every
/// attack of the catalogue said to be the round's, none made -- the start a
/// machine's memory is read on (measurement 0240, amended 2026-12-26), which
/// what a round leaves would be read in.
pub(crate) fn every_attack_left_to_its_round(said: &impl AsRef<Transcript>) {
    let attacks: Vec<atomos_test_world::answer::Answer> = reported(said)
        .into_iter()
        .filter_map(atomos_test_world::answer::Answer::read)
        .filter(|answer| answer.id.starts_with("exhaustion:"))
        .collect();
    assert!(
        !attacks.is_empty()
            && attacks.iter().all(|answer| {
                answer.verdict == atomos_test_world::answer::Verdict::Elsewhere
                    && answer.reason == atomos_test_world::answer::THE_ATTACK_ROUND
            }),
        "the start the memory is read on made attacks, or said none: {attacks:?}"
    );
}

/// Each claim `failing` names failed on the boot that `said` it, as its
/// daemon was told (`atomos.failing`): a claim named so is asked, said and
/// never waited for, and one that held, or that the image no longer makes,
/// would be excused unseen.
pub(crate) fn failed_as_told(said: &impl AsRef<Transcript>, failing: &[&str]) {
    let said = said.as_ref();
    let answers: Vec<atomos_test_world::answer::Answer> = reported(said)
        .into_iter()
        .filter_map(atomos_test_world::answer::Answer::read)
        .collect();
    for name in failing {
        let answered: Vec<atomos_test_world::answer::Verdict> = answers
            .iter()
            .filter(|answer| atomos_test_world::selection::names(name, &answer.id))
            .map(|answer| answer.verdict)
            .collect();
        assert!(
            !answered.is_empty()
                && answered
                    .iter()
                    .all(|verdict| *verdict == atomos_test_world::answer::Verdict::Failed),
            "{name} was told failing and answered {answered:?}:\n{}",
            tail(said)
        );
    }
}

/// What follows the verdict of a line of the daemon's that did not pass --
/// `TESTD failed ` or `TESTD unjudged `, neither of which is a pass -- and
/// nothing for any other line.
pub(crate) fn not_passed(line: &str) -> Option<&str> {
    line.strip_prefix("TESTD failed ")
        .or_else(|| line.strip_prefix("TESTD unjudged "))
}

/// That every claim the daemon's first summary in `said` counts as failed
/// or not judged was read: at least as many of its `TESTD failed` and
/// `TESTD unjudged` lines before that summary as the summary says. The
/// serial console lost lines -- a serial getty's start reset the terminal
/// and flushed what journald had queued for it (D-20261226-1715) -- and
/// tore them, which the transcript does not: a record lost from it is
/// named by its reader. What is left to hold is the daemon's own count
/// against its own lines, so that a failure it counted and did not say is
/// a failure all the same. The lines said ok are not counted: one of
/// those unsaid fails no claim (roadmap M0.404).
pub(crate) fn every_failure_read(said: &impl AsRef<Transcript>) {
    let said = said.as_ref();
    let mut read = 0_usize;
    let summary = reported(said)
        .into_iter()
        .find_map(|line| {
            read += usize::from(not_passed(line).is_some());
            line.strip_prefix("TESTD summary ")
        })
        .unwrap_or_else(|| panic!("the daemon did not report:\n{}", tail(said)));
    let counted = |verdict: &str| -> usize {
        summary
            .split(", ")
            .find_map(|part| part.strip_suffix(verdict))
            .and_then(|count| count.parse().ok())
            .unwrap_or_else(|| panic!("the daemon's summary counts no{verdict}: {summary}"))
    };
    let failed = counted(" failed") + counted(" unjudged");
    assert!(
        read >= failed,
        "the daemon's summary says {failed} claim(s) did not pass, and {read} such line(s) \
         were said before it: a failure among them is unseen:\n{}",
        tail(said)
    );
}

#[test]
fn every_failure_the_summary_counts_is_read() {
    every_failure_read(&Transcript::written(FAILED_ONCE));
}

/// The breaker of the red of 2026-12-29: the kernel printed into the
/// middle of the daemon's summary on the console. Oracle: the transcript,
/// which no other writer shares: the verdict is the one the daemon said --
/// its one failure read, the rest held -- never a summary read short.
/// Verifies: REQ-TEST-893. Technique: fault-injection. Oracle: specification.
#[test]
fn a_kernel_line_inside_the_console_s_summary_leaves_the_verdict_right() {
    let console = FAILED_ONCE.replace(
        "0 unbuilt, 0 unjudged\n",
        "0 unbuilt, 0 unjudged[   32.244018] clocksource: Long readout interval, skipping \
         watchdog check: cs_nsec: 1061993573 wd_nsec: 1061993539\n",
    );
    let said = Said::new(console, Transcript::written(FAILED_ONCE));
    assert!(
        said.contains("0 unjudged[   32.244018]"),
        "the console as the red saw it"
    );
    every_failure_read(&said);
    every_claim_it_makes_about_itself(&said, &[("nss:asked", "stood in")], 0);
    assert!(claim_held(&said, "nss:installed") && !claim_held(&said, "nss:asked"));
}

#[test]
#[should_panic(
    expected = "the daemon's summary says 1 claim(s) did not pass, and 0 such line(s) were said \
                before it"
)]
fn a_failed_line_the_daemon_did_not_say_is_a_failure() {
    // The breaker: the one failed line not said, its summary counting it.
    let unsaid = FAILED_ONCE
        .lines()
        .filter(|line| !line.contains("TESTD failed "))
        .collect::<Vec<_>>()
        .join("\n");
    every_failure_read(&Transcript::written(&unsaid));
}

/// Verifies: REQ-BOOT-211. Technique: partition. Oracle: specification, the
/// daemon's summary line.
#[test]
#[should_panic(
    expected = "the daemon's summary says 2 claim(s) did not pass, and 1 such line(s) were said \
                before it"
)]
fn a_not_judged_line_the_daemon_did_not_say_is_a_failure_as_a_failed_one_is() {
    // A claim not judged is no pass: the summary counts it with what
    // failed, so that its line unsaid is a failure unseen too. Held whole,
    // and then with the one unjudged line taken out.
    let judged_once = Transcript::written(&FAILED_ONCE.replace(
        "TESTD summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged",
        "TESTD unjudged exhaustion:thread_bomb [exhaustion:-]\tnot made: after \
         exhaustion:fork_bomb\ttook=0\n\
         TESTD summary 2 answered, 1 failed, 0 elsewhere, 0 unbuilt, 1 unjudged",
    ));
    every_failure_read(&judged_once);
    every_claim_it_makes_about_itself(
        &judged_once,
        &[
            ("nss:asked", "stood in"),
            ("exhaustion:thread_bomb", "stood in"),
        ],
        0,
    );
    let unsaid = judged_once
        .lines()
        .filter(|line| !line.contains("TESTD unjudged "))
        .collect::<Vec<_>>()
        .join("\n");
    every_failure_read(&Transcript::written(&unsaid));
}

#[test]
fn an_attack_answered_was_made() {
    every_attack_made(&Transcript::written(
        "TESTD ok exhaustion:fork_bomb [exhaustion:-]\t\ttook=20\n",
    ));
}

#[test]
#[should_panic(expected = "the start was asked the attack round and did not make it")]
fn an_attack_said_to_be_the_round_s_was_not_made() {
    every_attack_made(&Transcript::written(
        "TESTD elsewhere exhaustion:fork_bomb [exhaustion:-]\tthe attack round's, which this \
         start does not ask (decision 0152)\ttook=0\n",
    ));
}

/// A round the daemon said whole: one claim held, one failed, and its
/// summary.
const FAILED_ONCE: &str = "TESTD ok nss:installed [nss:-]\t\ttook=2\n\
     TESTD failed nss:asked [nss:-]\tno answer\ttook=2\n\
     TESTD summary 1 answered, 1 failed, 0 elsewhere, 0 unbuilt, 0 unjudged\n";

/// Nothing the machine starts fails to: Unbound included, which serves a
/// network whose socket nothing names here -- the gateway is built without
/// settings, as an installation is, whose wiring is the installer's -- and
/// binds the network's address before it is there rather than refusing to
/// start (Q-091); and each network's Kea that is there, which starts and
/// serves it. Read on its console `said` for its starts, and from the
/// journal `machine` handed its harness ([`Machine::journal`]) for its
/// stops ([`nothing_failed_in_its_stops`]).
pub(crate) fn nothing_failed_to_start(said: &str, machine: &Machine) {
    nothing_failed(said, &Transcript::default(), machine, &[], &[]);
}

/// [`nothing_failed_to_start`], on a machine whose test declared the claims
/// `declared` untrue there, each with why: the transient instance one of
/// them started to be asked in -- recognised by the claim's own drop-in,
/// [`ASKED_DROP_IN`], named in its verdict of the same boot, never by the
/// unit's name alone -- fails as the claim's report, which is asserted
/// where the claims are, as the daemon's own unit's is. An instance whose
/// claim gave no verdict, or one the test did not declare, is a unit that
/// failed.
///
/// `lacking`: the networks whose card the machine has not, as its test
/// declares them -- what is bound to such a card is not started with it
/// ([`failed_to_start`]); every other network's units are held as any.
pub(crate) fn nothing_failed_to_start_but(
    said: &Said,
    machine: &Machine,
    declared: &[(&str, &str)],
    lacking: &[&str],
) {
    nothing_failed(said, said.transcript(), machine, declared, lacking);
}

/// [`nothing_failed_to_start_but`] of the console `said`, the instances of
/// the claims `declared` as the daemon's `transcript` names them, the
/// networks `lacking` their card, and the stops of `machine`.
fn nothing_failed(
    said: &str,
    transcript: &Transcript,
    machine: &Machine,
    declared: &[(&str, &str)],
    lacking: &[&str],
) {
    let failures = failed_to_start(said, transcript, declared, lacking);
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    no_generator_failed(said);
    nothing_failed_in_its_stops(machine);
}

/// Every stop of `machine` up to now is judged as its start is
/// (`atomos_testkit::stops`): each the journal it handed out holds was read
/// whole -- the journal's hand-over listened before it began -- no unit
/// failed after it began, and no start queued before it was made in it;
/// and its own part of the journal ([`Machine::own_journal`]) holds every
/// stop its console shows ended
/// (`atomos_testkit::stops::every_stop_handed_over`): a journal cut before
/// a start's end is said cut. A unit the stop cut short -- ended by its
/// own signal, or its start under way as the stop began -- failed, which is true and right: the
/// judgement says it apart (`Stop::cut_short`), on the test's own output,
/// each with the time it had been starting where its start was under way,
/// so that a slow one of atomos's own is seen, and it is no finding.
///
/// A test that stops its machine at its end calls this once the machine has
/// stopped ([`powered_off_and_judged`]), so that the last stop is judged too. The
/// journal judged is the workspace's: QEMU appends every machine started in
/// it to one file, so the stops of every machine started there before are
/// judged with this one's; its own part alone is counted against its
/// console.
///
/// A restart no stop of systemd's makes -- `atomos-init`'s, in the
/// initramfs, of a version on trial that fails -- shows the kernel's line
/// with no stop in the journal, so a test whose machine restarts so does
/// not call this ([`powered_off_at_once_after_restarts_of_its_own`]).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn nothing_failed_in_its_stops(machine: &Machine) {
    let said = machine.said();
    if let Err(unhanded) =
        atomos_testkit::stops::every_stop_handed_over(&machine.own_journal(), &said)
    {
        panic!(
            "its own journal is cut: {}\n{}",
            atomos_error::said(&unhanded),
            tail(&said)
        );
    }
    let stops = atomos_testkit::stops::stops(&machine.journal());
    for stop in &stops {
        if !stop.cut_short.is_empty() {
            println!(
                "the stop of boot {} into {} cut short, failed as they should be: {}",
                stop.boot,
                stop.target,
                stop.cut_short
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if !stop.said_again.is_empty() {
            println!(
                "the stop of boot {} into {}: {} said again what failed before it: {}",
                stop.boot,
                stop.target,
                atomos_testkit::stops::BOOT_CHECK,
                stop.said_again.join(", ")
            );
        }
        assert!(
            stop.read_whole,
            "the stop of boot {} into {} is not in the journal whole: its hand-over \
             ({}) did not listen before it began",
            stop.boot,
            stop.target,
            atomos_test_world::JOURNAL_HANDED
        );
        assert!(
            stop.found.is_empty(),
            "the stop of boot {} into {}: {}",
            stop.boot,
            stop.target,
            stop.found
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        );
    }
}

/// The drop-in a claim asked in a transient instance of a unit writes for
/// it (atomos-config's `updates::pushed`), beside the instance's
/// `.d` directory under `/run/systemd/system`.
const ASKED_DROP_IN: &str = "atomos-asked.conf";

/// The lines of the console `said` that say a unit failed to start, but
/// the daemon's own and the instances of the claims `declared`, as the
/// daemon's `transcript` names them ([`nothing_failed_to_start_but`]).
fn failed_to_start<'a>(
    said: &'a str,
    transcript: &Transcript,
    declared: &[(&str, &str)],
    lacking: &[&str],
) -> Vec<&'a str> {
    let instances = declared_instances(transcript, declared);
    // The units bound to a card the machine lacks, each whole as the
    // journal names it: never a unit of another network.
    let uncarded: Vec<String> = lacking
        .iter()
        .flat_map(|network| {
            [
                format!("atomos-ingress@{network}.service"),
                format!("atomos-kea@{network}.service"),
                format!("atomos-update-receive@{network}.socket"),
            ]
        })
        .map(|unit| format!("Dependency failed for {unit} - "))
        .collect();
    // Each instance as systemd's journal says it failed, whole -- its name
    // and its description -- which the console's own line shortens in the
    // middle.
    let whole: Vec<&str> = said
        .lines()
        .filter_map(|line| {
            line.split_once("systemd[1]: Failed to start ")
                .map(|(_, what)| what)
        })
        .filter(|what| {
            instances
                .iter()
                .any(|instance| what.starts_with(&format!("{instance} - ")))
        })
        .collect();
    said.lines()
        .filter(|line| {
            line.contains("Failed to start")
                // A mount's failure as the journal says it, whole: the
                // console's own line shortens the unit's name in the middle.
                || (line.contains("systemd[1]:") && UNMOUNTED.iter().any(|said| line.contains(said)))
        })
        // The daemon's own unit exits non-zero when a claim failed, which is
        // its report rather than the system failing to come up. What it found
        // is asserted where the claims are.
        .filter(|line| !line.contains("atomos-testd"))
        // A network's unit of the XDP ingress program whose card is not
        // there: its wait for the device runs out and the unit is not
        // started -- "dependency", never failed -- a fault of the hardware
        // the owner decided fails no boot (2026-12-16, decision 0086). Kea's
        // start says it at the journal's critical level, which
        // `ingress:served/<network>` asserts where the claims are. The
        // network's own Kea, bound to that unit (decision 0086), is not
        // started with it, and says so the same way. So is the update
        // receiver's socket on that card (roadmap M9.61): the device's start
        // job, which the ingress unit asks at boot, pulls in what the device
        // upholds, and the socket, bound to the device, is not started with
        // it -- once the card is there, its device starts it. Only for the
        // networks the test declares the machine lacks the card of: the
        // same unit of another network is a failed boot.
        .filter(|line| !uncarded.iter().any(|said| line.contains(said.as_str())))
        // A declared claim's own instance, whole or shortened.
        .filter(|line| {
            let Some((_, what)) = line.split_once("Failed to start ") else {
                return true;
            };
            let what = what.trim();
            !whole.iter().any(|instance| {
                *instance == what
                    || what.split_once('\u{2026}').is_some_and(|(before, after)| {
                        instance.starts_with(before) && instance.ends_with(after)
                    })
            })
        })
        .collect()
}

/// A boot's lines of a claim asked in a transient instance of the writer
/// that failed, as the journal and the console say them, and its
/// daemon's transcript: the claim's verdict naming its drop-in -- `verdict`
/// false for a boot that gave none.
fn an_instance_failed(verdict: bool) -> (String, Transcript) {
    let unit = "atomos-update-push-a@clock.service";
    let failed = format!(
        "[  435.30] systemd[1]: Failed to start {unit} - Write a version an administrator \
         pushes into slot a.\n[FAILED] Failed to start atomos-update-push\u{2026}n administrator \
         pushes into slot a.\n"
    );
    let answered = format!(
        "TESTD failed updates:writer_clock [o:1]\ttimeout 270 bash -c mkdir -p \
         '/run/systemd/system/{unit}.d' && printf %s x > \
         '/run/systemd/system/{unit}.d/atomos-asked.conf' && systemctl start {unit}\n"
    );
    (
        failed,
        Transcript::written(if verdict { answered.as_str() } else { "" }),
    )
}

#[test]
fn a_declared_claim_s_own_instance_failing_is_its_report_and_no_other_unit_is() {
    // Requirement: a unit that fails is a failed boot, but for the
    // transient instance a claim the test declared untrue was asked in,
    // recognised by the claim's drop-in in its verdict of the same boot.
    // Technique: decision table over the verdict and the declaration.
    // Oracle: the lines systemd 257 and the daemon say.
    let declared = [("updates:writer_clock", "no network bound")];
    let (console, transcript) = an_instance_failed(true);
    assert_eq!(
        failed_to_start(&console, &transcript, &declared, &[]),
        Vec::<&str>::new()
    );
    // An instance whose claim gave no verdict: a unit that failed, both
    // of its lines.
    let (console, unanswered) = an_instance_failed(false);
    assert_eq!(
        failed_to_start(&console, &unanswered, &declared, &[]).len(),
        2
    );
    // A verdict the test did not declare: the same.
    let (console, undeclared) = an_instance_failed(true);
    assert_eq!(failed_to_start(&console, &undeclared, &[], &[]).len(), 2);
    // A verdict on the console alone, not in the transcript, names no
    // instance: the daemon's lines are its transcript's.
    let (console, answered) = an_instance_failed(true);
    let on_the_console = format!("{console}{answered}");
    assert_eq!(
        failed_to_start(&on_the_console, &Transcript::default(), &declared, &[]).len(),
        2
    );
    // The daemon's own unit failing is its report; a unit beside it is not.
    let beside = "[  9.1] systemd[1]: Failed to start atomos-testd.service - The test daemon.\n\
                  [  9.2] systemd[1]: Failed to start unbound.service - Unbound.\n";
    assert_eq!(
        failed_to_start(beside, &Transcript::default(), &declared, &[]),
        ["[  9.2] systemd[1]: Failed to start unbound.service - Unbound."]
    );
}

#[test]
fn a_unit_bound_to_a_card_is_excused_for_a_network_the_machine_lacks_alone() {
    // Requirement: a network's units bound to its card -- the ingress
    // program's, its Kea, the update receiver's socket -- not started
    // because the card is not there fail no boot (decision 0086) where the
    // test declares the machine lacks it, and are a failed boot for every
    // other network. Technique: decision table over the unit's kind and
    // whether its network is declared lacking, a name that only begins
    // like a lacking one among them. Oracle: the lines systemd 257 says
    // (the effect run of 2026-12-26, booted.rs's gateway).
    let said =
        |unit: &str| format!("[   93.23] systemd[1]: Dependency failed for {unit} - What it is.\n");
    let none = Transcript::default();
    let lacking = ["admin", "private"];
    for unit in [
        "atomos-ingress@admin.service",
        "atomos-kea@private.service",
        "atomos-update-receive@admin.socket",
    ] {
        assert_eq!(
            failed_to_start(&said(unit), &none, &[], &lacking),
            Vec::<&str>::new(),
            "{unit}"
        );
        assert_eq!(
            failed_to_start(&said(unit), &none, &[], &[]).len(),
            1,
            "{unit}"
        );
    }
    for unit in [
        "atomos-update-receive@office.socket",
        "atomos-update-receive@admin2.socket",
        "atomos-ingress@lan.service",
    ] {
        assert_eq!(
            failed_to_start(&said(unit), &none, &[], &lacking).len(),
            1,
            "{unit}"
        );
    }
}

/// The boot of `said` waited for none of the cards `lacking` (decision
/// 0086): systemd reached `basic.target` -- which every later unit waits
/// for -- before the job of each such card's device ran out, as PID 1's
/// journal says the two events on the console, compared by their order
/// alone. Both are said: the network's ingress unit asks the device at
/// boot, and the job runs out where the card is not there. The receiver's
/// socket bound to the card and ordered before `sockets.target` held the
/// boot until it did (the booted tests of 2026-12-26), which the build's
/// audit now refuses of any unit (`no_boot_target_waits_for_a_card`).
pub(crate) fn the_boot_waits_for_no_card(said: &str, lacking: &[&str]) {
    if let Some(held) = held_by_a_card(said, lacking) {
        panic!("{held}: the boot waited for a card that is not there");
    }
}

/// The first card of `lacking` the boot of `said` waited for, as
/// [`the_boot_waits_for_no_card`] tells it: when it reached `basic.target`
/// and when the device's job ran out, as far as `said` says either.
fn held_by_a_card(said: &str, lacking: &[&str]) -> Option<String> {
    let at = |event: &str| said.find(&format!("systemd[1]: {event}"));
    let basic = at("Reached target basic.target - ");
    lacking.iter().find_map(|network| {
        let device = format!(
            "sys-subsystem-net-devices-{}.device",
            network.replace('-', "\\x2d")
        );
        let ran_out = at(&format!("Timed out waiting for device {device} - "));
        match (basic, ran_out) {
            (Some(basic), Some(ran_out)) if basic < ran_out => None,
            _ => Some(format!(
                "basic.target reached at {basic:?}, {device}'s job ran out at {ran_out:?}"
            )),
        }
    })
}

#[test]
fn a_boot_that_waited_for_a_missing_card_is_told() {
    // Requirement: decision 0086 -- a missing card holds no boot. Technique:
    // the two events in both orders, either missing, a second card. Oracle:
    // the lines systemd 257 said in the booted test of 2026-12-26 that
    // waited.
    let basic = "[  108.903410] systemd[1]: Reached target basic.target - Basic System.\n";
    let ran_out = "[  108.523207] systemd[1]: Timed out waiting for device \
                   sys-subsystem-net-devices-admin.device - /sys/subsystem/net/devices/admin.\n";
    let mended = format!("{basic}{ran_out}");
    assert_eq!(held_by_a_card(&mended, &["admin"]), None);
    for said in [
        format!("{ran_out}{basic}"),
        basic.to_owned(),
        ran_out.to_owned(),
    ] {
        assert!(held_by_a_card(&said, &["admin"]).is_some(), "{said}");
    }
    assert!(held_by_a_card(&mended, &["admin", "private"]).is_some());
}

/// The units whose transient instances the claims `declared` were asked
/// in, as their verdicts in the transcript `said` name them: the drop-in's path
/// `'/run/systemd/system/<unit>.d/`[`ASKED_DROP_IN`]`'`, as
/// `atomos_config::expectations::DropIn` writes it.
fn declared_instances(said: &Transcript, declared: &[(&str, &str)]) -> Vec<String> {
    reported(said)
        .into_iter()
        .filter_map(|line| line.strip_prefix("TESTD failed "))
        .filter(|verdict| {
            declared
                .iter()
                .any(|(claim, _)| verdict.starts_with(&format!("{claim} ")))
        })
        .flat_map(|verdict| {
            verdict
                .split("'/run/systemd/system/")
                .skip(1)
                .filter_map(|rest| {
                    rest.split_once(".d/")
                        .filter(|(unit, after)| {
                            !unit.contains(['\'', ' ']) && after.starts_with(ASKED_DROP_IN)
                        })
                        .map(|(unit, _)| unit.to_owned())
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// How systemd 257 says that a program it waited for did not succeed
/// (`src/basic/process-util.c`, `wait_for_terminate_and_check`): "%s failed
/// with exit status %i.", "%s terminated by signal %s." and "%s failed due
/// to unknown reason." -- a generator named by its path, as the demo of
/// 2026-12-21 showed it: `(sd-exec-[219]:
/// /usr/lib/systemd/system-generators/systemd-ssh-generator failed with exit
/// status 1.`
const UNSUCCESSFUL: [&str; 3] = [
    " failed with exit status ",
    " terminated by signal ",
    " failed due to unknown reason.",
];

/// No generator failed at boot: what a generator would have made -- units,
/// mounts, sockets -- is missing without any unit failing to start, so the
/// line systemd says of it is the only trace. The ones of systemd's own that
/// atomos does not run are masked (`MASKED_GENERATORS`, decision 0337), never
/// left to fail.
pub(crate) fn no_generator_failed(said: &str) {
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| {
            line.contains("/system-generators/")
                && UNSUCCESSFUL.iter().any(|said| line.contains(said))
        })
        .collect();
    assert!(failed.is_empty(), "a generator failed at boot: {failed:?}");
}

/// What systemd says of a mount that did not happen: its own wait ran out,
/// what it needs did not start -- the pool's creation or its import -- or
/// the filesystem refused; and of a unit that failed.
const UNMOUNTED: &[&str] = &[
    "Timed out mounting",
    "Dependency failed for",
    "Failed to mount",
    "Failed to start",
];

/// The identifier of the disk that is the `number`th member of a pool, for
/// `role`: its table's, 1, or its partition's, 2.
fn pool_guid(number: u32, role: u8) -> atomos_boot_disk::gpt::Guid {
    let mut bytes = [role; 16];
    bytes[0] = u8::try_from(number).expect("a small number");
    atomos_boot_disk::gpt::Guid::from_bytes(bytes)
}

/// The list of the members [`pool_disks`] makes, as the installer lists them
/// for the ESP the machine starts from (Q-370).
pub(crate) fn pool_listed(pool: &str, disks: u32) -> String {
    let named: Vec<String> = (1..=disks)
        .map(|number| atomos_image::disk::member(pool, number))
        .collect();
    let members: Vec<(
        &str,
        atomos_boot_disk::gpt::Guid,
        atomos_image::disk::Transport,
    )> = named
        .iter()
        .zip(1..=disks)
        .map(|(name, number)| {
            (
                name.as_str(),
                pool_guid(number, 2),
                atomos_image::disk::Transport::Internal,
            )
        })
        .collect();
    atomos_image::disk::members_list(&members)
}

/// The disks of a machine started from `disk` with the pool members
/// `members` beside it ([`pool_disks`]), each a virtio disk after its own
/// of 512-byte sectors that says it writes `physical` bytes whole
/// (`atomos_qemu::machine::Disk::physical`).
pub(crate) fn beside_its_own(
    disk: &std::path::Path,
    (members, physical): (&[std::path::PathBuf], u32),
) -> Vec<atomos_qemu::machine::Disk> {
    std::iter::once(atomos_testkit::qemu::booted_from(disk))
        .chain(
            members
                .iter()
                .enumerate()
                .map(|(n, member)| atomos_qemu::machine::Disk {
                    physical,
                    ..atomos_testkit::qemu::beside(member, atomos_qemu::machine::Bus::Virtio, n)
                }),
        )
        .collect()
}

/// A disk for each of the `disks` members of the pool `pool`, in `at`: as
/// the installer marks a disk beside the one that boots -- one partition of
/// atomos's member type named `<pool>:<n>`, and nothing else -- which the
/// machine creates the pool on at its first start (Q-370), listed by
/// [`pool_listed`]. Sparse files of a gibibyte each.
pub(crate) fn pool_disks(at: &std::path::Path, pool: &str, disks: u32) -> Vec<std::path::PathBuf> {
    const BYTES: u64 = 1 << 30;
    (1..=disks)
        .map(|number| {
            let guid = |role: u8| pool_guid(number, role);
            let sector = atomos_boot_disk::sector::Size::Bytes512;
            // A disk that carries its member alone (decision 0061 as
            // amended 2026-12-20): no boot region.
            let layout = atomos_image::disk::Layout {
                sector,
                guid: guid(1),
                boot: None,
                data: vec![atomos_image::disk::Data {
                    name: atomos_image::disk::member(pool, number),
                    bytes: atomos_image::disk::room(BYTES, false, sector),
                    guid: guid(2),
                }],
                whole: Some(BYTES / sector.bytes()),
            };
            let laid = atomos_image::disk::lay_out(&layout).expect("a member's disk");
            let extents = laid.extents();
            let path = at.join(format!("member-{pool}-{number}.raw"));
            let mut file = std::fs::File::create(&path).expect("a disk file");
            atomos_image::raw::write(
                &atomos_image::sparse::Disk {
                    sectors: laid.bytes() / atomos_image::sparse::SECTOR,
                    extents: &extents,
                },
                &mut file,
            )
            .expect("its table");
            path
        })
        .collect()
}

/// What the daemon said, a line each, as its transcript holds it: never
/// read from the console, where the journal's copy of a line comes back
/// with the time and the program's name in front of it and the kernel's
/// lines print into it.
pub(crate) fn reported(said: &impl AsRef<Transcript>) -> Vec<&str> {
    said.as_ref().lines().collect()
}

/// The claims a test judges alone of a machine started from `image`, said
/// to its daemon: every other claim the image carries left out (Q-187), the
/// system credential `atomos.left-out` written into `file`, which the test
/// hands the machine -- an id a line, as `atomos test --leave-out` hands
/// it -- so that the daemon asks the claims `judged` names
/// ([`atomos_test_world::selection::names`]) and no other, and says its
/// summary once they are answered.
///
/// # Panics
///
/// Where the image carries no claims, or a name of `judged` names none of
/// them -- a test asking nothing of what it judges -- or `file` cannot be
/// written.
pub(crate) fn judged_alone(image: &[u8], judged: &[&str], file: &std::path::Path) {
    leaving_out(image, judged, Leaving::AllBut, file);
}

/// The claims `left` names of a machine started from `image`, each with why
/// that machine cannot hold them, left out (Q-187) as [`judged_alone`]
/// leaves claims out: never asked, so never waited for, and every other
/// claim the image carries asked and judged. The number of claims asked.
///
/// A list of what is excused rather than of what is judged: a claim the
/// image comes to make is judged by the test that boots it, unless a reason
/// here says why it cannot hold.
///
/// # Panics
///
/// As [`judged_alone`]: a name of `left` that names no claim the image
/// carries -- a reason that no longer holds -- among them.
pub(crate) fn left_out_of(image: &[u8], left: &[(&str, &str)], file: &std::path::Path) -> usize {
    let names: Vec<&str> = left.iter().map(|(name, _)| *name).collect();
    leaving_out(image, &names, Leaving::Named, file)
}

/// Which of an image's claims [`leaving_out`] leaves out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leaving {
    /// Those the names name.
    Named,
    /// Every claim but those.
    AllBut,
}

/// The claims of `image` `selecting` names, as `leaving` says, written as the
/// system credential `atomos.left-out` into `file`: the number of claims
/// the daemon is left to ask. The claims are read from the UKI's `.claims`
/// section by their first field -- the claims file's id, which holds no
/// tab -- by hand, until `atomos_test_world::claim` reads them for every
/// reader (02-claimtyped).
fn leaving_out(
    image: &[u8],
    selecting: &[&str],
    leaving: Leaving,
    file: &std::path::Path,
) -> usize {
    let claims = atomos_boot_disk::uki::carried(image, atomos_boot_disk::uki::Section::Claims)
        .expect("the image's claims");
    let ids: Vec<&str> = std::str::from_utf8(claims)
        .expect("claims in UTF-8")
        .lines()
        .filter_map(|line| line.split('\t').next())
        .collect();
    let named = |id: &str| {
        selecting
            .iter()
            .any(|name| atomos_test_world::selection::names(name, id))
    };
    for name in selecting {
        assert!(
            ids.iter()
                .any(|id| atomos_test_world::selection::names(name, id)),
            "{name} names no claim the image carries"
        );
    }
    let (left, asked): (Vec<&str>, Vec<&str>) = ids
        .into_iter()
        .partition(|id| named(id) == (leaving == Leaving::Named));
    std::fs::write(
        file,
        format!("io.systemd.credential:atomos.left-out={}", left.join("\n")),
    )
    .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
    asked.len()
}

/// Whether the claim `claim` held on the boot whose daemon `said` it,
/// failing a boot that answered it not at all.
pub(crate) fn claim_held(said: &impl AsRef<Transcript>, claim: &str) -> bool {
    let said = said.as_ref();
    reported(said)
        .iter()
        .find(|line| {
            line.starts_with(&format!("TESTD ok {claim} "))
                || not_passed(line).is_some_and(|rest| rest.starts_with(&format!("{claim} ")))
        })
        .map_or_else(
            || panic!("{claim} was not answered:\n{}", tail(said)),
            |line| line.starts_with("TESTD ok "),
        )
}

/// The end of what a machine said, which is where a failure is.
pub(crate) fn tail(said: &str) -> String {
    let lines: Vec<&str> = said.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

/// `machine` shut down by its power button, as a person ends a day, and
/// what it said: its stop held up by nothing it started, never by a limit
/// of systemd's left to run out for a signal it could not deliver
/// (measurement 0358), and judged as every stop before it
/// ([`nothing_failed_in_its_stops`]).
pub(crate) fn powered_off_at_once(machine: &mut Machine) -> String {
    let said = powered_off_at_once_after_restarts_of_its_own(machine);
    nothing_failed_in_its_stops(machine);
    said
}

/// [`powered_off_at_once`] of a machine that also restarted by no stop of
/// systemd's -- `atomos-init`'s, of a version on trial that failed --,
/// whose console shows more stops ended than its journal can hold: its
/// stops not judged here ([`nothing_failed_in_its_stops`]), but with the
/// next machine's of its workspace, whose journal file it shares.
pub(crate) fn powered_off_at_once_after_restarts_of_its_own(machine: &mut Machine) -> String {
    let said = atomos_testkit::qemu::plain(
        &machine
            .power_off(atomos_testkit::timeout::Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}")),
    );
    atomos_testkit::timed::stopped_within(&said, atomos_testkit::timed::POWERING_OFF)
        .unwrap_or_else(|held| panic!("{}", atomos_error::said(&*held)));
    said
}

/// `machine` shut down by its power button, within a boot's time, and
/// that last stop judged as every stop before it
/// ([`nothing_failed_in_its_stops`]): how a test that judged its machine
/// ends it.
pub(crate) fn powered_off_and_judged(machine: &mut Machine) {
    machine
        .power_off(atomos_testkit::timeout::Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    nothing_failed_in_its_stops(machine);
}
