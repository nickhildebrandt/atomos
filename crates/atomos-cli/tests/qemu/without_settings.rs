// SPDX-License-Identifier: Apache-2.0

//! The gateway built without its settings: its configuration built,
//! installed on its disks and started, holding every claim it makes but
//! those no network bound to a socket can hold, each left out with why, and
//! the three that say its clock is unset held untrue -- with the raise of
//! its minimum never said outstanding, which `clocked` asks too, and its
//! journal handed out of its last start.

use std::path::Path;

use atomos_qemu::machine::{self, Processor};
use atomos_test_image::fitting::setup_installed;
use atomos_testkit::qemu::{Machine, Said, described_with_a_harness_line, plain};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    beside_its_own, every_claim_it_makes_about_itself, hashed_by, it_handed_over, left_out_of,
    nothing_failed_to_start_but, pool_disks, pool_listed, reported, tail, the_system_came_up,
};
use crate::acceptance::building::{
    Starting, after_sealing, around, build_the_image, enrolled_firmware, flagship_sealed, output,
    signing_keys,
};
use crate::acceptance::kept::vault_secret;
use crate::acceptance::pooled::RESTARTING;
use crate::acceptance::slots::after_the_last;
use crate::acceptance::vaulted::PASSPHRASE;

/// What the gateway built without its settings shows alone, judged by
/// name besides every claim it holds: its pool, its journal on it, and its
/// vault opened by its TPM.
const BUILT_WITHOUT_ITS_SETTINGS: &[&str] = &[
    "storage:imported/system",
    "storage:disks/system",
    "storage:integrity/system",
    "storage:reserved/system",
    "storage:mounted/srv",
    "storage:owned/srv",
    "storage:owned/var/log/journal",
    "journal:dataset",
    "journal:boot_kept",
    "vault:opened_by/tpm",
    "vault:held_open/tpm",
    "vault:sealed/tpm",
];

/// Why a network's own claim cannot hold on the gateway built without its
/// settings: the network is bound to no socket, its installer's to bind
/// (Q-052, Q-119), and the image carries no profile of it.
const NO_PROFILE: &str = "bound to no socket, the installer's to bind (Q-052, Q-119): no profile";

/// Why what is served on a network, or reached through it, cannot: no
/// profile brings the network up, so there is no device of it.
const NO_DEVICE: &str = "no profile brings the network up: no device to attach to, serve or ask on";

/// Why what asks the world past the way out cannot: only `external` reaches
/// it, which is bound to nothing.
const NO_WORLD: &str = "the world past the way out, which only the unbound `external` reaches";

/// Why the clock's claims, and those of what waits for it, cannot: only a
/// server past the way out sets it, and the updater's writer waits for it at
/// every start -- `updates:units` two minutes -- its raise holding its
/// privilege meanwhile. The minimum and its record hold without it: the
/// stand-in for atomos Setup lays both at the day of the version it
/// installs, the one that runs (decision 0094 as amended 2026-12-26).
const NO_CLOCK: &str = "no server sets the clock, which the updater's units wait for";

/// The claims of the gateway built without its settings that it cannot
/// hold, each with why, left out of what its daemon asks: every other claim
/// it makes is judged -- the three that say its clock is unset asked and
/// held untrue ([`UNSET_WITHOUT_ITS_NETWORKS`]). Measured 2026-12-23: each
/// failed at every second start, and the daemon waited 195 s for them -- the
/// settling window, and `updates:units` two minutes for the clock. Where its
/// networks are bound and its world stands around it, `atomos test` judges
/// them
/// (`the_flagship_bound_by_atomos_test_holds_every_claim`).
const UNBOUND: &[(&str, &str)] = &[
    ("networks:configured/private", NO_PROFILE),
    ("networks:configured/admin", NO_PROFILE),
    ("networks:configured/external", NO_PROFILE),
    ("networks:address/private", NO_PROFILE),
    ("networks:address/admin", NO_PROFILE),
    ("networks:address/external", NO_PROFILE),
    ("networks:vlan/private", NO_PROFILE),
    ("networks:vlan/admin", NO_PROFILE),
    ("networks:pppoe_authentication/external", NO_PROFILE),
    ("networks:pppoe_keepalive/external", NO_PROFILE),
    ("networks:pppoe_secret_not_in_image/external", NO_PROFILE),
    ("networks:pppoe_user/external", NO_PROFILE),
    ("networks:pppoe_weak_methods_refused/external", NO_PROFILE),
    ("networks:secret_from_vault/external", NO_PROFILE),
    (
        "networks:pppoe_dials_with_its_password/external",
        NO_PROFILE,
    ),
    ("vault:known_to_networkmanager", NO_PROFILE),
    ("networks:up/private", NO_DEVICE),
    ("networks:up/admin", NO_DEVICE),
    ("networks:pppoe_session/external", NO_DEVICE),
    ("networks:way_out/external", NO_DEVICE),
    ("ingress:attached/private", NO_DEVICE),
    ("ingress:attached/admin", NO_DEVICE),
    ("ingress:judged/private", NO_DEVICE),
    ("ingress:judged/admin", NO_DEVICE),
    ("ingress:dhcp_held_back/private", NO_DEVICE),
    ("ingress:late_port/private", NO_DEVICE),
    ("ingress:vlan_remade/private", NO_DEVICE),
    ("hardening:running/atomos-kea@private.service", NO_DEVICE),
    ("time:answers/private", NO_DEVICE),
    ("time:answers/admin", NO_DEVICE),
    ("dns:reaches/", NO_WORLD),
    ("dns:refuses_rebinding", NO_WORLD),
    ("dns:answers_for_the_world", NO_WORLD),
    ("dns:validates", NO_WORLD),
    ("dns:refuses_forgeries", NO_WORLD),
    ("dns:explains_refusals", NO_WORLD),
    ("dns:threats/feodo", NO_WORLD),
    ("dns:threats/feodo/version", NO_WORLD),
    ("firewall:blocked/drop", NO_WORLD),
    ("firewall:blocked/feodo", NO_WORLD),
    ("updates:writer_unreached", NO_CLOCK),
    ("updates:writer_alone", NO_CLOCK),
    ("updates:writer_dev_read_only", NO_CLOCK),
    ("ingress:privilege_unheld", NO_CLOCK),
];

/// What `machine`, the gateway, said through the start after the one the
/// test's stand-in for atomos Setup seals in, to its summary and
/// `multi-user.target`, and the length its transcript had as that start
/// began. Patience for firmware and systemd twice, a hang a failed test. The
/// start sealed in ends by starting again (`SuccessAction=reboot`): by the
/// kernel's last line of it, its daemon's every line is in the transcript --
/// a write to the port returns once QEMU took it -- and the next daemon says
/// nothing before the firmware ran again. A summary of the first start's
/// ends no wait (2026-12-24: a round ran past the patience, and the claims
/// asked by then held all the same).
fn the_start_after_the_sealing(machine: &Machine) -> (Said, usize) {
    let patience = Timeout::Boot.duration() * 2;
    let waited = std::time::Instant::now();
    let _ = machine.waiting_for("the restart after the sealing", patience, |said| {
        after_the_last(&plain(said), &setup_installed()).contains(RESTARTING)
    });
    let from = machine.transcript().len();
    let started = machine
        .waiting_for(
            "the summary of the start after the sealing, and multi-user.target",
            patience.saturating_sub(waited.elapsed()),
            |said| {
                said.holds_all(&["Reached target multi-user.target"])
                    && said.transcript().get(from..).is_some_and(|sealed| {
                        sealed
                            .lines()
                            .any(|line| line.starts_with("TESTD summary "))
                    })
            },
        )
        .plain();
    (started, from)
}

/// The gateway's configuration, built in `at`, installed on its disks and
/// started on a machine of `processor`: it hands over, creates its pool and
/// holds every claim it makes but those it cannot built without its
/// settings ([`UNBOUND`]), which its daemon never asks.
pub(super) fn starts_holding_every_claim_it_can_unbound(at: &Path, processor: Processor) {
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    let image = build_the_image(at);
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");

    // On a disk around it, as an installation's: and Q-370, the gateway's
    // pool `system` is two disks, which the installer marks as its members --
    // stood in for here -- and the machine creates the pool on them at its
    // first start.
    let members = pool_disks(at, "system", 2);
    let disk = at.join("gateway.qcow2");
    around(
        &disk,
        &image,
        pool_listed("system", 2).as_bytes(),
        Starting::Built(&output(at, "efi")),
    );
    // Its vault opened by its TPM (decision 0258): handed what the test's
    // stand-in for atomos Setup seals at the first start, which starts the
    // machine again.
    // Of its claims, those it cannot hold built without its settings left
    // out ([`UNBOUND`]), each with why; every other asked and judged.
    let left_out = at.join("left-out.credential");
    let asked = left_out_of(&image, UNBOUND, &left_out);
    let description = machine::Machine {
        processor,
        disks: beside_its_own(&disk, (&members, atomos_qemu::machine::BLOCK)),
        credentials: [flagship_sealed(at), machine::Credential::File(left_out)]
            .into_iter()
            .chain(atomos_testkit::qemu::failing(
                &UNSET_WITHOUT_ITS_NETWORKS.map(|(claim, _)| claim),
            ))
            .collect(),
        // An installation's, whose console is its screen.
        ..described_with_a_harness_line(at)
    };
    let machine = Machine::start(&enrolled_firmware(&at.join("keys"), at), at, &description);
    let (started, from) = the_start_after_the_sealing(&machine);
    let said = after_sealing(&started);
    let sealed = started.transcript().since(from);

    it_handed_over(said);
    the_system_came_up(said);
    // Its system hashed by the processor's own instructions (roadmap
    // M15.87): the host's, as KVM gives them, or its model's.
    hashed_by(said, &description);
    // At its first start, the one the stand-in sealed in.
    assert!(
        started.contains("creating the pool system on mirror "),
        "the pool was not created on its two disks:\n{}",
        tail(&started)
    );
    // Handed its own passphrase as a file's path alone, and built with the
    // project's typed: neither, nor the ISP's password, said on its
    // console.
    let own = vault_secret(&at.join("office"), "machines/gw01/passphrase");
    assert!(
        ![own.as_str(), PASSPHRASE, "the ISP's password"]
            .iter()
            .any(|secret| started.contains(secret)),
        "a secret was said on the console"
    );
    for claim in BUILT_WITHOUT_ITS_SETTINGS {
        assert!(
            reported(&sealed)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&sealed)
        );
    }
    // Every claim asked holds but the three told failing -- more than half
    // of them answered `ok`, the rest those only the prober or the
    // installer answers -- and none left out was asked: the credential
    // reached the daemon, which otherwise waits 195 s for what cannot hold.
    every_claim_it_makes_about_itself(&sealed, &UNSET_WITHOUT_ITS_NETWORKS, asked / 2);
    let unasked: Vec<String> = sealed
        .lines()
        .filter_map(atomos_test_world::answer::Answer::read)
        .filter(|answer| {
            UNBOUND
                .iter()
                .any(|(name, _)| atomos_test_world::selection::names(name, &answer.id))
        })
        .map(|answer| answer.id)
        .collect();
    assert!(
        unasked.is_empty(),
        "claims left out were asked: {unasked:?}"
    );
    // Nothing failed to start at either start: the one the stand-in sealed
    // in, whose reboot may come while the pool is created, and the one
    // after -- but the instances its untrue claims were asked in, which
    // fail as their report.
    for (claim, why) in UNSET_WITHOUT_ITS_NETWORKS {
        assert!(
            reported(&sealed)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD failed {claim} "))),
            "{claim} is not untrue, where {why}:\n{}",
            tail(&sealed)
        );
    }
    nothing_failed_to_start_but(&started, &UNSET_WITHOUT_ITS_NETWORKS);
    nothing_to_raise_is_said_outstanding(&machine);
    // Its writer's claim asks the kernel first whether the clock is set,
    // and fails at once where it is not, the writer never started: it would
    // hear the same, and its start waits behind the raise's five minutes
    // for the clock (roadmap M9.95, asked by the coordinator on
    // 2026-12-26). That a writer refuses a push while the clock is not set
    // is `atomos-update/tests/pushed.rs`'s (`UNSET_CLOCK`).
    let writer_clock = reported(&sealed)
        .into_iter()
        .find(|line| line.starts_with("TESTD failed updates:writer_clock "))
        .unwrap_or_else(|| panic!("updates:writer_clock not answered:\n{}", tail(&sealed)));
    assert!(
        writer_clock.contains(
            "the kernel does not say that the clock is set, so the writer, which starts after"
        ),
        "{writer_clock}"
    );
    // Its journal handed out as it was written, which a failed run keeps:
    // that of the start after the sealing, the one held to its claims. The
    // machine starts twice by design -- the stand-in's start, Setup's
    // installation, which ends by starting it again
    // (`SuccessAction=reboot`), and the sealed one after it -- and the
    // first may hand out entries of its own before it ends or none: the
    // stand-in counts the minimum to the installed version's day a step at
    // a time first, which takes the TPM some twenty seconds, while that
    // start mounts its file systems and starts the journal's writer, or not
    // yet; nothing orders the two. Those entries are Setup's start's, not
    // the machine's, and are not counted.
    its_journal_came_out_of_its_last_start(at, said);
}

/// What systemd says as it starts the unit that writes the journal on the
/// machine's port ([`its_journal_came_out_of_its_last_start`]): its kernel
/// log's line, never the status line, which it cuts short.
const JOURNAL_WRITER_STARTED: &str = "systemd[1]: Started atomos-test-journal.service ";

/// What the minimum's raise says after its pass skipped for the clock,
/// [`atomos_update::floor::Outstanding`]: the start of the sentence, and the
/// minimum it names.
pub(super) const OUTSTANDING: &str =
    " is marked good, and this machine's TPM still holds a minimum version of ";

/// That a machine whose clock was set from its start, by what it `said`,
/// never said the raise of its minimum outstanding: the judge after the
/// raise's pass reads the clock the kernel keeps, and a raise that ran
/// leaves nothing to say (the brief raiseunsaid, "clock from the start:
/// never said"; the review of 2026-12-26, 2).
pub(super) fn never_said_outstanding(said: &str) {
    assert!(
        !said.contains(OUTSTANDING),
        "the raise of the minimum said outstanding with the clock set:\n{}",
        said.lines()
            .filter(|line| line.contains(OUTSTANDING))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// What systemd says once the raise's wait for the clock, its
/// `ExecCondition=`, ran out: the pass skipped, its judge of what is
/// outstanding ended before it.
const RAISE_SKIPPED: &str = "atomos-update-raise.service: Skipped due to 'exec-condition'";

/// That `machine` -- the gateway built without its settings, whose clock
/// no server sets, installed by the stand-in for atomos Setup with the
/// version it runs -- says nothing outstanding once its raise's wait for
/// the clock ran out after the sealing's start: Setup counted the minimum
/// to that version's day as it installed it (decision 0094 as amended
/// 2026-12-26), so there is nothing to raise and nothing the clock holds
/// back. A raise the clock holds back, on a machine that took a later
/// version since its installation, is `clocked`'s
/// (`a_clock_that_comes_after_the_raise_s_wait_raises_the_minimum_in_the_same_start`).
fn nothing_to_raise_is_said_outstanding(machine: &Machine) {
    // The raise starts once the boot completed and waits five minutes for
    // the clock; the daemon's round may end before it does.
    let said = plain(&machine.waiting_for(
        &format!("{RAISE_SKIPPED:?} after the sealing"),
        Timeout::Scenario.duration(),
        |said| after_sealing(&plain(said)).contains(RAISE_SKIPPED),
    ));
    never_said_outstanding(after_sealing(&said));
}

/// The journal the machine of the workspace `at` wrote on its port
/// (docs/boot/testd.md, "Its journal, as it is written"): in journald's
/// export format, the entries of its last start -- the one the test ran
/// until, appended by QEMU after those of every start before it that
/// reached its file systems --, with the fields the console's forwarded
/// lines leave out, and the unit that writes it started by the port's
/// appearance. Oracle: the export format, an entry its text fields,
/// `NAME=value` a line, `__CURSOR=` the first, its boot `_BOOT_ID=`, an
/// empty line after it; and the entry systemd writes as it starts a unit,
/// `UNIT=` its name. `said`, what its console said in that start, says it
/// started the journal's writer.
fn its_journal_came_out_of_its_last_start(at: &Path, said: &str) {
    assert!(
        said.contains(JOURNAL_WRITER_STARTED),
        "the start after the sealing never started its journal's writer:\n{}",
        tail(said)
    );
    let path = at.join(atomos_testkit::qemu::JOURNAL);
    let written = std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    let written = String::from_utf8_lossy(&written);
    // Each entry's lines, from its cursor on.
    let mut entries: Vec<Vec<&str>> = Vec::new();
    for line in written.lines() {
        match entries.last_mut() {
            Some(entry) if !line.starts_with("__CURSOR=") => entry.push(line),
            _ => entries.push(vec![line]),
        }
    }
    let boot_of = |entry: &[&str]| {
        entry
            .iter()
            .find_map(|line| line.strip_prefix("_BOOT_ID="))
            .map(str::to_owned)
    };
    let last = entries
        .iter()
        .rev()
        .find_map(|entry| boot_of(entry))
        .unwrap_or_else(|| panic!("no entry of a start in {}", path.display()));
    let its_own: Vec<&Vec<&str>> = entries
        .iter()
        .filter(|entry| boot_of(entry).as_deref() == Some(last.as_str()))
        .collect();
    for field in [
        "__CURSOR=",
        "_PID=",
        "_SYSTEMD_UNIT=atomos-testd.service",
        "UNIT=atomos-test-journal.service",
    ] {
        assert!(
            its_own
                .iter()
                .any(|entry| entry.iter().any(|line| line.starts_with(field))),
            "no entry of the start {last} with {field} in {}",
            path.display()
        );
    }
}

/// What the gateway built without its settings claims untrue: no network
/// of it bound, it reaches no time server, so its clock is never set --
/// the service says so, the updater's units wait for it in vain, and its
/// writer hears so of the kernel; and no mark of the clock synchronised
/// reaches the target that would start the raise of the minimum; and the
/// journal's retention, judging no file by a clock not set, gives no verdict.
const UNSET_WITHOUT_ITS_NETWORKS: [(&str, &str); 5] = [
    (
        "time:synchronised",
        "no network of it is bound, and it reaches no time server",
    ),
    (
        "time:synchronised_target",
        "no server sets the clock, so no mark of it reaches the target",
    ),
    (
        "updates:units",
        "the updater's units wait for a clock no server it reaches sets",
    ),
    (
        "updates:writer_clock",
        "its writer hears that the clock is not set",
    ),
    (
        "journal:keep",
        "nothing sets the clock, so the retention judges no file and gives no verdict",
    ),
];
