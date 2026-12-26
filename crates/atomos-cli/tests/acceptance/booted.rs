// SPDX-License-Identifier: Apache-2.0

//! What a booted machine said: on its console, that the initramfs handed
//! over, that the system came up and that nothing failed to start; and on
//! its daemon's own port (`atomos_testkit::qemu::answers`), every claim it
//! makes about itself.

/// The handover, which is `atomos-init`'s whole job -- started by the
/// kernel, or in a measured run by the measurement's first program, which
/// the kernel starts, which mounts the machine's share and which becomes
/// `atomos-init` (M0.101): a measured run whose share was not mounted would
/// count nothing of this machine, and fails here rather than as a gap.
pub(crate) fn it_handed_over(said: &str) {
    let started = match atomos_testkit::measured::measurement() {
        Some(_) => {
            assert!(
                said.contains(atomos_engine::measured::KEPT),
                "the measured machine kept no counters:\n{}",
                tail(said)
            );
            format!("Run /{} as init process", atomos_engine::measured::INIT)
        }
        None => "Run /init as init process".to_owned(),
    };
    assert!(
        said.contains(&started),
        "the kernel did not reach our init:\n{}",
        tail(said)
    );
    assert!(
        !said.contains("cannot start this system"),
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
    // build machines has SHA-NI, Haswell has none). Technique: example of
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
    // The system's own name, out of os-release: atomos and its release, the
    // `identity` module's statement (M24.56), which systemd greets with.
    let welcome = format!("Welcome to atomos {}!", atomos_version::VERSION);
    for what in [
        welcome.as_str(),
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

/// Every claim the configuration produced, answered on the machine itself:
/// `answers`, what its daemon answered on its own port
/// ([`atomos_testkit::qemu::Machine::answers`]).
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
///
/// Every round that ended is held to its summary first
/// ([`held_to_their_summaries`]): a summary whose answers did not all arrive
/// is no record of the claims.
pub(crate) fn every_claim_it_makes_about_itself(
    answers: &str,
    not_built: &[(&str, &str)],
    at_least: usize,
) {
    held_to_their_summaries(answers);
    let reported = reported(answers);
    let summary = reported
        .iter()
        .find_map(|line| line.strip_prefix("TESTD summary "))
        .unwrap_or_else(|| panic!("the daemon did not report:\n{}", tail(answers)));

    let failures: Vec<&str> = reported
        .iter()
        .filter_map(|line| line.strip_prefix("TESTD failed "))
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

/// The attack round was made on the start whose daemon answered `answers`
/// on its own port (decision 0152):
/// an attack of the catalogue answered, and no claim said to be the round's
/// -- a start asked for it with [`atomos_testkit::qemu::attacked`]. Whether
/// each held is [`every_claim_it_makes_about_itself`]'s.
pub(crate) fn every_attack_made(answers: &str) {
    let reported = reported(answers);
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
        tail(answers)
    );
}

/// Each claim `failing` names failed on the boot whose daemon answered
/// `answers` on its own port, as it was told (`atomos.failing`): a claim
/// named so is asked, said and never waited for, and one that held, or that
/// the image no longer makes, would be excused unseen.
pub(crate) fn failed_as_told(answers: &str, failing: &[&str]) {
    let read: Vec<atomos_test_world::answer::Answer> = answers
        .lines()
        .filter_map(atomos_test_world::answer::Answer::read)
        .collect();
    for name in failing {
        let answered: Vec<atomos_test_world::answer::Verdict> = read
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
            tail(answers)
        );
    }
}

#[test]
fn an_attack_answered_was_made() {
    every_attack_made("TESTD ok exhaustion:fork_bomb [exhaustion:-]\t\ttook=20\n");
}

#[test]
#[should_panic(expected = "the start was asked the attack round and did not make it")]
fn an_attack_said_to_be_the_round_s_was_not_made() {
    every_attack_made(
        "TESTD elsewhere exhaustion:fork_bomb [exhaustion:-]\tthe attack round's, which this \
         start does not ask (decision 0152)\ttook=0\n",
    );
}

/// Nothing the machine starts fails to: Unbound included, which serves a
/// network whose socket nothing names here -- the gateway is built without
/// settings, as an installation is, whose wiring is the installer's -- and
/// binds the network's address before it is there rather than refusing to
/// start (Q-091); and each network's Kea that is there, which starts and
/// serves it.
pub(crate) fn nothing_failed_to_start(said: &str) {
    nothing_failed_to_start_but(said, "", &[]);
}

/// [`nothing_failed_to_start`], on a machine whose test declared the claims
/// `declared` untrue there, each with why: the transient instance one of
/// them started to be asked in -- recognised by the claim's own drop-in,
/// [`ASKED_DROP_IN`], named in its verdict of the same boot in `answers`,
/// what its daemon answered on its own port, never by the unit's name alone
/// -- fails as the claim's report, which is asserted where the claims are,
/// as the daemon's own unit's is. An instance whose claim gave no verdict,
/// or one the test did not declare, is a unit that failed.
pub(crate) fn nothing_failed_to_start_but(said: &str, answers: &str, declared: &[(&str, &str)]) {
    let failures = failed_to_start(said, answers, declared);
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    no_generator_failed(said);
}

/// The drop-in a claim asked in a transient instance of a unit writes for
/// it (atomos-config's `updates::pushed`), beside the instance's
/// `.d` directory under `/run/systemd/system`.
const ASKED_DROP_IN: &str = "atomos-asked.conf";

/// The lines of `said` that say a unit failed to start, but the
/// daemon's own and the instances of the claims `declared`, as their
/// verdicts in `answers` name them ([`nothing_failed_to_start_but`]).
fn failed_to_start<'a>(said: &'a str, answers: &str, declared: &[(&str, &str)]) -> Vec<&'a str> {
    let instances = declared_instances(answers, declared);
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
        // started with it, and says so the same way.
        .filter(|line| {
            !line.contains("Dependency failed for atomos-ingress@")
                && !line.contains("Dependency failed for atomos-kea@")
        })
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
/// that failed, as the journal and the console say them, and the claim's
/// verdict naming its drop-in as its daemon answered it on its own port --
/// none where `verdict` is false, a boot that gave none.
fn an_instance_failed(verdict: bool) -> (String, String) {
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
    (failed, if verdict { answered } else { String::new() })
}

#[test]
fn a_declared_claim_s_own_instance_failing_is_its_report_and_no_other_unit_is() {
    // Requirement: a unit that fails is a failed boot, but for the
    // transient instance a claim the test declared untrue was asked in,
    // recognised by the claim's drop-in in its verdict of the same boot.
    // Technique: decision table over the verdict and the declaration.
    // Oracle: the lines systemd 257 and the daemon say.
    let declared = [("updates:writer_clock", "no network bound")];
    let (said, answers) = an_instance_failed(true);
    assert_eq!(
        failed_to_start(&said, &answers, &declared),
        Vec::<&str>::new()
    );
    // An instance whose claim gave no verdict: a unit that failed, both
    // of its lines.
    let (said, answers) = an_instance_failed(false);
    assert_eq!(failed_to_start(&said, &answers, &declared).len(), 2);
    // A verdict the test did not declare: the same.
    let (said, answers) = an_instance_failed(true);
    assert_eq!(failed_to_start(&said, &answers, &[]).len(), 2);
    // A verdict said on the console alone, not on the daemon's port: no
    // verdict, the same.
    let (said, answers) = an_instance_failed(true);
    assert_eq!(
        failed_to_start(&format!("{said}{answers}"), "", &declared).len(),
        2
    );
    // The daemon's own unit failing is its report; a unit beside it is not.
    let beside = "[  9.1] systemd[1]: Failed to start atomos-testd.service - The test daemon.\n\
                  [  9.2] systemd[1]: Failed to start unbound.service - Unbound.\n";
    assert_eq!(
        failed_to_start(beside, "", &declared),
        ["[  9.2] systemd[1]: Failed to start unbound.service - Unbound."]
    );
}

/// The units whose transient instances the claims `declared` were asked
/// in, as their verdicts in `answers` name them: the drop-in's path
/// `'/run/systemd/system/<unit>.d/`[`ASKED_DROP_IN`]`'`, as
/// `atomos_config::expectations::DropIn` writes it.
fn declared_instances(answers: &str, declared: &[(&str, &str)]) -> Vec<String> {
    reported(answers)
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
/// line systemd says of it is the only trace. One of systemd's own that atomos
/// does not use is switched off by its own switch on the kernel's command
/// line (`systemd.ssh_auto=no`), never left to fail.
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
fn pool_guid(number: u32, role: u8) -> atomos_image::gpt::Guid {
    let mut bytes = [role; 16];
    bytes[0] = u8::try_from(number).expect("a small number");
    atomos_image::gpt::Guid::from_bytes(bytes)
}

/// The list of the members [`pool_disks`] makes, as the installer lists them
/// for the ESP the machine starts from (Q-370).
pub(crate) fn pool_listed(pool: &str, disks: u32) -> String {
    let named: Vec<String> = (1..=disks)
        .map(|number| atomos_image::disk::member(pool, number))
        .collect();
    let members: Vec<(&str, atomos_image::gpt::Guid, atomos_image::disk::Transport)> = named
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
/// `members` beside it ([`pool_disks`]), each a virtio disk after its own.
pub(crate) fn beside_its_own(
    disk: &std::path::Path,
    members: &[std::path::PathBuf],
) -> Vec<atomos_qemu::machine::Disk> {
    std::iter::once(atomos_testkit::qemu::booted_from(disk))
        .chain(members.iter().enumerate().map(|(n, member)| {
            atomos_testkit::qemu::beside(member, atomos_qemu::machine::Bus::Virtio, n)
        }))
        .collect()
}

/// A disk for each of the `disks` members of the pool `pool`, in `at`: as
/// the installer marks a disk beside the one that boots -- one partition of
/// atomos's member type named `<pool>:<n>`, and nothing else -- which the
/// machine creates the pool on at its first start (Q-370), listed by
/// [`pool_listed`]. Sparse files of a gibibyte each.
pub(crate) fn pool_disks(at: &std::path::Path, pool: &str, disks: u32) -> Vec<std::path::PathBuf> {
    use std::io::{Seek as _, SeekFrom, Write as _};
    const BYTES: u64 = 1 << 30;
    (1..=disks)
        .map(|number| {
            let guid = |role: u8| pool_guid(number, role);
            let written = atomos_image::disk::member_disk(
                (guid(1), guid(2)),
                (pool, number),
                (BYTES / 512, atomos_image::sector::Size::Bytes512),
            )
            .expect("a member's table");
            let path = at.join(format!("member-{pool}-{number}.raw"));
            let mut file = std::fs::File::create(&path).expect("a disk file");
            file.set_len(BYTES).expect("its size");
            file.write_all(&written.front).expect("its table");
            file.seek(SeekFrom::Start(BYTES - written.back.len() as u64))
                .expect("its end");
            file.write_all(&written.back).expect("its backup table");
            path
        })
        .collect()
}

/// The daemon's own lines of `answers`, what it answered on its own port
/// ([`atomos_testkit::qemu::Machine::answers`]): each begins with `TESTD `,
/// and the pool listings it says after each summary, `ZFS ...`, are left
/// out.
pub(crate) fn reported(answers: &str) -> Vec<&str> {
    answers
        .lines()
        .filter(|line| line.starts_with("TESTD "))
        .collect()
}

/// Every round of `answers` that ended held to its summary, as the kit
/// holds a machine's ([`atomos_testkit::qemu::held_to_their_summaries`]).
pub(crate) use atomos_testkit::qemu::held_to_their_summaries;

/// Verifies: REQ-TEST-844. Technique: fault-injection. Oracle: specification.
///
/// A round whose failed answer was lost on the way still says it in its
/// summary: the claims are refused, naming the count and both numbers,
/// before a single claim of it is read.
#[test]
#[should_panic(expected = "counts 1 failed, and 0 such answers were received")]
fn a_round_whose_failed_answer_was_dropped_is_no_record_of_the_claims() {
    let answers = "TESTD round 1\n\
                   TESTD ok system:hostname/live [hostname:4]\n\
                   TESTD ok system:timezone [timezone:5]\n\
                   TESTD summary 2 answered, 1 failed, 0 elsewhere, 0 unbuilt\n";
    every_claim_it_makes_about_itself(answers, &[], 0);
}

/// Whether `line`, one a machine's daemon answered on its own port, begins
/// a start of it: its first round's, `TESTD round 1`, or the one line of a
/// start that had no claims to read, `TESTD nothing <the file> could not
/// be read`, said instead of any round.
fn begins_a_start(line: &str) -> bool {
    line == atomos_test_world::summary::begun(atomos_test_world::answer::Speaker::Machine, 1)
        || line.starts_with("TESTD nothing ")
}

/// What the daemon of each start of a machine answered on its own port,
/// in `answers`, in the order it started: each from the line that begins it
/// ([`begins_a_start`]) to the next such line -- of a machine started more
/// than once, one boot's answers each. What came before the first such
/// line is of no start's, and in none.
pub(crate) fn answers_by_start(answers: &str) -> Vec<&str> {
    let mut beginnings: Vec<usize> = Vec::new();
    let mut at = 0;
    for line in answers.split_inclusive('\n') {
        if begins_a_start(line.trim_end()) {
            beginnings.push(at);
        }
        at += line.len();
    }
    let ends = beginnings
        .iter()
        .skip(1)
        .copied()
        .chain(std::iter::once(answers.len()));
    beginnings
        .iter()
        .zip(ends)
        .filter_map(|(from, to)| answers.get(*from..to))
        .collect()
}

/// Wait until the daemon of `machine`'s start number `start`, counted from
/// one as [`answers_by_start`] counts them, said a line beginning `line` on its own
/// port, within `patience`, and return every line it answered there: each
/// round of that start that ended held to its summary
/// ([`held_to_their_summaries`]) -- an earlier start the test cut short in
/// the middle of a round is no failure of this one's. A test that restarts
/// a machine counts its starts before, and waits for the one after.
///
/// # Panics
///
/// As [`atomos_testkit::qemu::Machine::answered`], where that start said no
/// such line; at once where the next start began without it
/// ([`said_at_start`]); and as [`held_to_their_summaries`].
#[track_caller]
pub(crate) fn answered_at_start(
    machine: &atomos_testkit::qemu::Machine,
    start: usize,
    line: &str,
    patience: std::time::Duration,
) -> String {
    let answers = machine.answered(
        &format!("{line:?} at its daemon's start {start}"),
        patience,
        |answers| said_at_start(answers, start, line).is_some(),
    );
    match said_at_start(&answers, start, line) {
        Some(Ok(own)) => held_to_their_summaries(own),
        Some(Err(why)) => panic!("{why}"),
        None => {}
    }
    answers
}

/// Of `answers`, what a machine's daemon answered on its own port, what
/// its start number `start` ([`answers_by_start`]) answered, once it said a
/// line beginning `line`; or why it never will -- the next start began
/// without it, as a machine reset in the middle of a round begins -- naming
/// both starts and what the first answered. None while neither is so.
fn said_at_start<'a>(
    answers: &'a str,
    start: usize,
    line: &str,
) -> Option<Result<&'a str, String>> {
    let starts = answers_by_start(answers);
    let own = start
        .checked_sub(1)
        .and_then(|index| starts.get(index).copied())?;
    if own.lines().any(|said| said.starts_with(line)) {
        Some(Ok(own))
    } else if starts.len() > start {
        Some(Err(format!(
            "its daemon started again (start {}) before it said {line:?} at its start {start}; \
             that start answered:\n{}",
            start + 1,
            tail(own)
        )))
    } else {
        None
    }
}

#[test]
fn a_start_is_waited_for_until_it_says_its_line_or_the_next_begins() {
    // Requirement: a wait for one start's line ends once that start said
    // it, and at once where the machine started again without it -- as a
    // reset in the middle of a round does (effect run of 2026-12-25: 900 s
    // waited out). Technique: state transitions -- waiting, said, started
    // again. Oracle: docs/boot/testd.md, "What it says" -- each start's
    // rounds numbered from one.
    let first = "TESTD round 1\n\
                 TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt\n\
                 TESTD broken failed a:b [a:1]\n";
    assert_eq!(said_at_start(first, 1, "TESTD broken summary "), None);
    let broken = format!("{first}TESTD broken summary 1 failed as they should, 0 did not\n");
    assert_eq!(
        said_at_start(&broken, 1, "TESTD broken summary "),
        Some(Ok(broken.as_str()))
    );
    let again = format!("{first}TESTD round 1\n");
    let why = match said_at_start(&again, 1, "TESTD broken summary ") {
        Some(Err(why)) => why,
        other => panic!("the start after was not seen: {other:?}"),
    };
    assert!(
        why.starts_with(
            "its daemon started again (start 2) before it said \"TESTD broken summary \" at its \
             start 1; that start answered:\n"
        ) && why.contains("TESTD broken failed a:b"),
        "{why}"
    );
    assert_eq!(said_at_start(&again, 3, "TESTD summary "), None);
}

/// [`answered_at_start`] its summary, `TESTD summary `: the start's first
/// round answered whole.
#[track_caller]
pub(crate) fn reported_at_start(
    machine: &atomos_testkit::qemu::Machine,
    start: usize,
    patience: std::time::Duration,
) -> String {
    answered_at_start(machine, start, "TESTD summary ", patience)
}

#[test]
fn each_start_of_the_daemon_is_its_own_answers() {
    // Requirement: the answers of a machine started more than once are
    // told apart by the start each begins with: its first round's line, or
    // the one line of a start with no claims to read. Technique: example of
    // three starts -- one that read no claims, one cut off before its
    // summary -- and a line before any. Oracle: docs/boot/testd.md, "What it
    // says" -- each start's rounds numbered from one.
    let answers = "TESTD rebooting\n\
                   TESTD nothing /etc/x could not be read\n\
                   TESTD round 1\n\
                   TESTD ok a [a:1]\n\
                   TESTD round 1\n\
                   TESTD ok b [b:1]\n\
                   TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n\
                   TESTD round 2\n\
                   TESTD probed round 1\n";
    assert_eq!(
        answers_by_start(answers),
        [
            "TESTD nothing /etc/x could not be read\n",
            "TESTD round 1\nTESTD ok a [a:1]\n",
            "TESTD round 1\nTESTD ok b [b:1]\n\
             TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n\
             TESTD round 2\nTESTD probed round 1\n",
        ]
    );
    assert_eq!(answers_by_start("TESTD rebooting\n"), Vec::<&str>::new());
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
    let claims = atomos_image::uki::carried(image, atomos_image::uki::Section::Claims)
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

/// Whether the claim `claim` held on the boot whose daemon answered
/// `answers` on its own port, failing a boot that answered it not at all.
pub(crate) fn claim_held(answers: &str, claim: &str) -> bool {
    reported(answers)
        .iter()
        .find(|line| {
            line.starts_with(&format!("TESTD ok {claim} "))
                || line.starts_with(&format!("TESTD failed {claim} "))
        })
        .map_or_else(
            || panic!("{claim} was not answered:\n{}", tail(answers)),
            |line| line.starts_with("TESTD ok "),
        )
}

/// The end of what a machine said, or its daemon answered, which is where
/// a failure is.
pub(crate) fn tail(said: &str) -> String {
    let lines: Vec<&str> = said.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}
