// SPDX-License-Identifier: Apache-2.0

//! The assertion daemon running inside the guest.
//!
//! It reads the claims the build derived from the configuration, asks the
//! machine about each of them, and says what it found. It is in **test images
//! only**: a shipped image contains neither this binary nor anything that
//! talks to it ([§5](../../../CONTRIBUTING.md)).
//!
//! That is also why it runs without the hardening baseline every other unit
//! gets. A checker confined to what the hardening allows it to see would be
//! answering a different question from the one it was asked — and it is in no
//! image an operator ever boots.
//!
//! Handed another machine's claims through QEMU's firmware configuration
//! device, it is also the prober on the other end of that machine's wires
//! (Q-144, [`probe`]): what the machine itself can only say is asked
//! elsewhere -- a port from a network, traffic between two -- it asks from
//! there. To be the network a machine joins and what a probe reaches, it runs
//! itself again inside a network namespace, as `serve-dhcp` and `listen`; to
//! be the world's resolvers, over UDP, TCP and TLS, as `serve-dns` ([`dns`]);
//! and to be the provider the machine keeps its domain with, as
//! `serve-update` and, behind socat's TLS, `serve-provider` ([`provider`]); and to be the server of a page the
//! project's tests ask the machine for, behind socat's TLS again, as
//! `serve-page` ([`page`]). To be the scanners of a person's network, it
//! stands them up behind the machine, published by multicast DNS, as
//! `serve-scanners`, and asks the machine's scan service about them as an
//! app does, as `ask-scanner` ([`scanners`]). On a machine that joins a WLAN it stands
//! for the access point, as `air`: a simulated radio of its own, bridged to
//! the prober's wire ([`radios`]). A TLS server of the machine's it audits
//! from there as `audit-tls` ([`tls`]), its SSH server as `audit-ssh`
//! ([`ssh_audit`]), reads a page it asks by curl again through atomos's one
//! client as `ask-page` ([`probe::pages`]), and holds a certificate to its
//! horizon as `horizon` -- from there, and on a machine that asks another
//! ([`horizon`]); and a handshake from a forged
//! source, and a flood of them, it sends and watches for there as
//! `send-syn`, `watch-segments` and `flood-syns` ([`probe::forged`]). And
//! on the machine itself it runs the ingress program in a process of its
//! own as `xdp-stopped`, which it stops and continues as the runs go on
//! (`xdp-verdicts`); and, started as the program of a unit a claim makes,
//! reads the credentials systemd handed it by their names, never saying
//! what they hold, as `read-credentials` ([`credentials`]). And, run by an operator's test of a measurement's, it
//! times what reading the system from its slot costs, as `read-cost`
//! ([`read_cost`]). On the machine under test, just before its first
//! summary, it says what coming up took -- as it started and as every claim
//! was answered, the moment and the processor time the machine had spent,
//! and the memory each unit holds -- which the bench's image scenarios
//! compare ([`measured`]). A breaker that sets a zone in a network's view of
//! the resolver, gives it a name's address, and takes it away again, runs
//! it as `view-local-zone`, `view-local-data` and `view-local-zone-remove`,
//! and the claim that nothing leaves in the clear
//! has the resolver forget the servers it found out of reach and list its
//! authority zones as `flush-infra` and `list-auth-zones` -- each over
//! Unbound's control socket by atomos's own client ([`resolver`], decision
//! 0313). And, run by the desktop session's QEMU test as root, it traces a
//! rest of the desktop's through the kernel, its wakeups and its frames, as
//! `trace-rest` ([`rest_trace`]).
//!
//! The format it reads and the report it writes are one document,
//! [`docs/boot/testd.md`](../../../docs/boot/testd.md), because the other half
//! of both is in a crate this one may not depend on (§5).

#![forbid(unsafe_code)]

mod account;
mod admission;
mod answer;
mod arc;
mod asked;
mod attacks;
mod behind;
mod breaking;
mod capabilities;
mod confinement;
mod coverage;
mod credentials;
mod denials;
mod desktop;
mod devices;
mod dhcp;
mod disc;
mod dns;
mod early;
mod endurance;
mod evidence;
mod fill;
mod fixtures;
mod full;
mod hardware;
mod held;
mod horizon;
mod ingress;
mod interfaces;
mod io_uring;
mod journal;
mod manager;
mod measured;
mod memory;
mod names;
mod neighbours;
mod network_state;
mod nts;
mod page;
mod probe;
mod provider;
mod quorum;
mod radios;
mod read_cost;
mod reloaded;
mod resolver;
mod rest_trace;
mod said;
mod scanners;
mod service_manager;
mod settling;
mod shares;
mod signer;
mod sockets;
mod ssh_audit;
mod sshd_configuration;
mod systemd;
mod threads;
mod time_source;
mod tls;
mod tracked;
mod way;
mod wireguard;
mod woken;
mod written;

use std::process::ExitCode;

use atomos_monotonic::Monotonic;
use atomos_test_world::answer::{Speaker, THE_ATTACK_ROUND, Verdict};
use atomos_test_world::claim;
use atomos_test_world::summary::{self, Counted, Summary};

use self::fixtures::ask;

/// Where the build puts the claims.
const CLAIMS: &str = "/usr/lib/atomos/expectations";

/// The claims a run leaves out (Q-187), a claim's id a line: the system
/// credential `atomos test` hands the machine through its firmware, which
/// systemd keeps here.
const LEFT_OUT: &str = "/run/credentials/@system/atomos.left-out";

/// The claims the breaking run answers and does not break, an id a line
/// (measurement 0073).
const UNBROKEN: &str = "/run/credentials/@system/atomos.unbroken";

/// The claims a test knows fail where it boots the machine -- a world it
/// does not stand for, another TPM than the one its key is sealed to; a
/// partner it boots later defers the round instead ([`DEFERRED`]) -- each an id, or the
/// beginning of ids ending in `/` or `:`, apart by spaces or lines, read by
/// the rule the test checks them by ([`atomos_test_world::selection`]): a
/// system credential, as [`LEFT_OUT`] is. Each is asked and said as any
/// other, and only not waited for while the machine settles, which a claim
/// that cannot hold there would hold up to the end every round.
const FAILING: &str = "/run/credentials/@system/atomos.failing";

/// Whether this start asks the attack round (decision 0152): the system
/// credential `atomos.attacks`, whatever it holds, as [`LEFT_OUT`] is
/// handed -- by `atomos test` to the machine it tests, and by a test to
/// the machine it asks the attacks of. On any other start each attack is
/// said to be that round's, and none is made: an attack freezes, kills or
/// starves the workload, and a round of them takes the machine's memory and
/// processor for half a minute and more, which every other claim of the
/// start, and every test that watches it, would meet.
const ATTACKING: &str = "/run/credentials/@system/atomos.attacks";

/// Whether this start asks no round of its own, only what it is asked on
/// its line (decision 0277 §3): the system credential `atomos.unasked`,
/// whatever it holds, as [`ATTACKING`] is handed -- by `atomos test` to a
/// test of steps' world whose machines started from the images its first
/// boot did, whose round answered every claim already. Its daemon says it
/// asked nothing, at once, and is the world's on its line.
const UNASKED: &str = "/run/credentials/@system/atomos.unasked";

/// What a test's step reads the journal's end by: journald's own
/// `journalctl`.
const JOURNAL: &str = journal::JOURNALCTL;

/// What restarts a unit for a test's step, as an operator does: systemd's
/// own `systemctl`, on the machine's manager.
const RESTART: &dyn Fn(&str) -> Result<(), String> =
    &|unit| systemd::restarted(systemd::MACHINE, "systemctl", unit);

/// What reboots the machine on the line's `reboot`, as an operator does:
/// systemd's own `systemctl`, on the machine's manager.
const REBOOT: &[&str] = &["systemctl", "reboot"];

/// Whether the start's round waits until the line asks it (docs/boot/testd.md,
/// "Asked on its line"): the system credential `atomos.deferred`, whatever it
/// holds, as [`ATTACKING`] is -- handed by a test whose machine claims what
/// another machine it starts later answers for, a bond's partner, so that
/// every claim is asked once that machine stands ([`asked::deferred`]).
const DEFERRED: &str = "/run/credentials/@system/atomos.deferred";

/// How long `systemctl reboot` is given to hand the reboot to systemd, which
/// is all it does before it returns.
const REBOOTING: std::time::Duration = std::time::Duration::from_secs(30);

/// Where this machine is read out: its network -- its connection table
/// among it -- and what each of its parts held at most.
const READ_FROM: (&network_state::Network<'static>, &memory::Machine<'static>) =
    (&network_state::MACHINE, &memory::MACHINE);

/// Where the kernel says the ID of the boot it runs, a new one each boot
/// (`proc_sys_kernel(5)`).
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// The daemon's first line each time it starts
/// ([`atomos_test_world::answer::BOOTED`]): the ID of the boot it runs in,
/// as the kernel says it at `boot_id` -- or, where it cannot be read, a
/// word that is no ID and why, which two boots both say alike.
fn booted(boot_id: &std::path::Path) -> String {
    let booted = atomos_test_world::answer::BOOTED;
    match std::fs::read_to_string(boot_id) {
        Ok(id) => format!("{booted}{}", id.trim()),
        Err(error) => format!("{booted}unread\t{}", atomos_error::said(&error)),
    }
}

/// The daemon begun with `arguments`: before anything else it says, each
/// time it starts, the boot it runs in, read at `boot_id` ([`booted`]),
/// which a reader parts what it said by (docs/boot/testd.md, "Said on its
/// line"); and the claims it answers, read from the file its first argument
/// names or else [`CLAIMS`] -- none where that cannot be read, or where the
/// start was handed both [`UNASKED`] and [`DEFERRED`] (`unasked`,
/// `deferred`), which it says ([`asked_of`]).
fn begun(
    arguments: &[String],
    boot_id: &std::path::Path,
    (unasked, deferred): (bool, bool),
) -> Option<String> {
    said::line(&booted(boot_id));
    let path = arguments
        .get(1)
        .cloned()
        .unwrap_or_else(|| CLAIMS.to_owned());
    asked_of(&path, unasked, deferred)
        .map_err(|nothing| said::line(&atomos_error::said(&nothing)))
        .ok()
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // A program started with no name at all has no arguments after it.
    if let Some(status) = atomos_version::answered(
        arguments.get(1..).unwrap_or_default(),
        env!("CARGO_BIN_NAME"),
    ) {
        return ExitCode::from(status);
    }
    if let Some(ended) = subcommand(&arguments) {
        return ended;
    }
    // The machine's boot, read before the daemon does anything: its unit is
    // ordered after the target the machine starts into (`measured`).
    let measuring = measured::Measuring::started(measured::Places::machine());
    // Everything the daemon starts runs at any process's weight, though the
    // daemon itself is out of the out-of-memory killer's reach: started
    // through itself, as `weighed` (the flagship's breaking run of
    // 2026-12-27).
    answer::weighing();
    // What its writer still holds written before the daemon ends, within its
    // bound, whichever way it ends.
    let _finishing = said::Finishing;
    // Whether the start asks no round of its own, and whether its round waits
    // for the line: read before anything is done, since together they ask
    // nothing ([`asked_of`]).
    let unasked = std::path::Path::new(UNASKED).exists();
    let handed_deferred = std::path::Path::new(DEFERRED).exists();
    let Some(contents) = begun(
        &arguments,
        std::path::Path::new(BOOT_ID),
        (unasked, handed_deferred),
    ) else {
        return ExitCode::FAILURE;
    };

    // The machine's early bound of tasks, read before any claim reloads
    // systemd and makes every bound anew (roadmap M4.231).
    said::line(&early::said(
        &early::on_the_machine,
        std::path::Path::new(early::GROUPS),
    ));
    // What the start wrote beside the image, before anything is asked
    // (STD-STRUCT-27): what a claim does after is the test's.
    written::record_the_start();
    let (mut claims, unreadable) = claim::read(&contents);
    claim::leave_out(
        &mut claims,
        &std::fs::read_to_string(LEFT_OUT).unwrap_or_default(),
    );
    // What a prober was handed, read -- and its DHCP client's scripts
    // written -- before a thread of the round below forks (§5d rule 36).
    let handed = probe::handed();
    let failing = std::fs::read_to_string(FAILING).unwrap_or_default();
    // A test's steps, and each step, are the run's to ask, one by one in the
    // test's own world (decision 0277 §3): never in a round, nor broken in
    // the breaking run.
    let rounded = claim::in_rounds(&claims);
    // Each operator's test asked with the files it places in place, placed
    // just before and removed after (roadmap M3.151). What coming up took is
    // said by the machine under test, never by the prober, whose machine is
    // the test's own (`measured`).
    let attacking = std::path::Path::new(ATTACKING).exists();
    // Each attack made once the machine is back as it was before the
    // round's first (decision 0152).
    let attacks = attacks::Round::begun();
    let say = |lines: &[String]| said::answered(lines);
    // The machine under test's round, where its test defers it, once the
    // line asks it -- a prober's never: it is asked on its own line. A start
    // deferred says nothing of what coming up took, which would hold the
    // test's wait.
    let under_test = matches!(handed, Ok(None));
    let told = under_test && handed_deferred;
    let (deferred, opened) = asked::deferred(
        told,
        told.then(asked::line).flatten(),
        asked::pause,
        &said::line,
    );
    let (held, failed) = first_round(
        &rounded,
        (&unreadable, &failing, attacking, unasked),
        &Monotonic,
        attacks.asking(ask),
        (under_test && !deferred).then_some(&measuring),
        &say,
    );

    // Asked for on this boot: every claim that held, broken, asked again, and
    // mended (Q-230) -- at once, or once told to on the daemon's line, where it
    // has one, so that a prober can finish asking first.
    let breakers = std::fs::read_to_string(breaking::BREAKERS).unwrap_or_default();
    let unbroken = std::fs::read_to_string(UNBROKEN).unwrap_or_default();
    let broke = !breaking::at_once(breaking::asked(), asked::present())
        || breaking::run_over(&rounded, &held, (&breakers, &unbroken), systemd::MACHINE);

    // A machine handed another machine's claims, networks and wires is the
    // prober on the other end of them (Q-144): it asks what that machine
    // could only say was asked elsewhere.
    let probed = probe::probed(handed, |handed| probe::run_handed(handed, said::port()));

    // Asked on its line, where whoever runs the machine has one to the
    // daemon: a round of its own each time -- the machine after something was
    // done to it -- the breaking run, and one claim broken and mended while a
    // prober asks it -- and the long run's resources sampled and judged by
    // their slope, which its own module answers (Q-266, roadmap M0.138).
    let mut line = Line {
        rounds: 1,
        claims: &claims,
        rounded: &rounded,
        held: &held,
        failing: &failing,
        breaking: &breakers,
        unbroken: &unbroken,
        one_by_one: breaking::OneByOne::new(&breakers, systemd::MACHINE),
        stepping: asked::Stepping::default(),
        journal: JOURNAL,
        restart: RESTART,
        reboot: REBOOT,
    };
    asked::serve(
        opened,
        reloaded::serving(endurance::serving(|command| {
            on_the_line(command, &mut line);
        })),
    );
    if failed == 0 && probed && broke {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What the daemon keeps between the commands of its line ([`on_the_line`]).
struct Line<'a> {
    /// How many rounds were asked, the first at the start among them.
    rounds: u32,
    /// Every claim of the machine.
    claims: &'a [claim::Claim],
    /// Those its rounds ask: a test's steps, and each step, are the run's to
    /// ask one by one (decision 0277 §3).
    rounded: &'a [claim::Claim],
    /// Which of those held at the first round.
    held: &'a [bool],
    /// The claims the test says fail where it runs.
    failing: &'a str,
    /// The breakers handed.
    breaking: &'a str,
    /// The claims the breaking run leaves unbroken ([`UNBROKEN`]).
    unbroken: &'a str,
    /// One claim broken and mended while a prober asks it.
    one_by_one: breaking::OneByOne<'a>,
    /// What a test's steps asked before, kept for those after (decision 0277
    /// §3).
    stepping: asked::Stepping,
    /// What a step reads the journal's end by.
    journal: &'a str,
    /// What restarts a unit for a step.
    restart: &'a dyn Fn(&str) -> Result<(), String>,
    /// What reboots the machine, a program and its arguments.
    reboot: &'a [&'a str],
}

/// The daemon's answer to `command` on its line, where whoever runs the
/// machine has one to the daemon: a round of its own each time -- the
/// machine after something was done to it -- the breaking run, one claim
/// broken and mended while a prober asks it, and a test's steps.
fn on_the_line(command: asked::Command, line: &mut Line<'_>) {
    match command {
        asked::Command::Round => {
            line.rounds += 1;
            // A round on the line is no start: nothing unreadable said
            // again, and its attacks not made again.
            let _ = round(
                line.rounds,
                line.rounded,
                (&[], line.failing, false),
                &Monotonic,
                ask,
                None,
                &|lines: &[String]| said::answered(lines),
            );
        }
        asked::Command::Breaking if breaking::asked() => {
            let _ = breaking::run_over(
                line.rounded,
                line.held,
                (line.breaking, line.unbroken),
                systemd::MACHINE,
            );
        }
        // An act among a test's steps, and the mark before each.
        asked::Command::Step(step) => {
            said::line(&line.stepping.answered(step, line.journal, line.restart));
        }
        asked::Command::Break(id) => reply("broke", &id, line.one_by_one.broke(line.claims, &id)),
        asked::Command::Mend(id) => reply("mended", &id, line.one_by_one.mended(&id)),
        // Started again cleanly, as an operator would: the daemon answers
        // on the way up as at the first boot. Said first, as nothing is
        // after.
        asked::Command::Reboot => {
            // What its writer still holds written before the machine goes
            // down, within its bound.
            said::last("TESTD rebooting");
            match answer::output_within(line.reboot, REBOOTING) {
                Ok(ran) if ran.worked => {}
                Ok(ran) => said::line(&format!("TESTD rebooting failed\t{}", ran.said.trim())),
                Err(why) => said::line(&format!("TESTD rebooting failed\t{why}")),
            }
        }
        // Whether the other voters keep the quorum without this one, once
        // another member that was stopped goes on, waited for whole
        // (decision 0148, amended 2026-12-26).
        asked::Command::Quorum => reply("quorum", "whole", quorum::whole()),
        // Its access points, on a machine that joins a WLAN: off the air,
        // and on it again.
        asked::Command::Aired(on) => reply("air", if on { "on" } else { "off" }, radios::aired(on)),
        // Each place it writes to full, and emptied again (Q-265).
        asked::Command::Full => full::fill_each(),
        // Which way out the world is reached by now (Q-272).
        asked::Command::Way(address) => way::tell(address),
        // What woke a unit over a span of the machine's own time
        // (measurement 0373), said once the span is out.
        asked::Command::Woken(unit, seconds) => said::line(&woken::said(
            &unit,
            woken::measured(
                std::path::Path::new(woken::UNITS),
                std::path::Path::new(woken::PROCESSES),
                &unit,
                seconds,
                woken::paused,
            ),
        )),
        // One claim asked once, as the round asks it: what a link carries
        // while a way out is gone (Q-274).
        asked::Command::Ask(id) => asked_once(line.claims, &id, line.stepping.marked()),
        // What one call answers -- what the machine holds, read out: how
        // full its connection table is, around a flood (measurement 0097),
        // and what each part held at most, once a test asked everything of it
        // (decision 0099) -- said; the prober's commands, the breaking run on
        // a boot that asks for none, the long run's sampling and a lease's
        // name asked again once the resolver was reloaded, which their own
        // modules answered before this, nothing.
        asked => said::lines(asked::answered(&asked, READ_FROM).lines()),
    }
}

/// What the prober runs inside a network namespace: this daemon again, to
/// be the network a machine joins, or to be what a probe reaches -- how it
/// ended, or none where `arguments` name no such command.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn subcommand(arguments: &[String]) -> Option<ExitCode> {
    let rest = arguments.get(2..).unwrap_or_default();
    let verb = arguments.get(1).map(String::as_str);
    if let Some(ended) =
        verb.and_then(|verb| kernel_refusal(verb, rest).or_else(|| manager_verb(verb, rest)))
    {
        return Some(ended);
    }
    Some(match verb {
        Some("serve-dhcp") => serving(rest),
        Some("listen") => listening(rest),
        Some("serve-dns") => answering(rest),
        Some("serve-update") => updating(rest),
        Some("serve-provider") => {
            let answered = provider::serve_request(rest, std::io::stdin(), std::io::stdout());
            exited("serve-provider", answered)
        }
        Some("serve-page") => {
            let answered = page::serve_request(rest, std::io::stdin(), std::io::stdout());
            exited("serve-page", answered)
        }
        Some("ask-time") => asking_the_time(rest),
        Some("set-kernel-setting") => setting_assigned(rest),
        // A clock of the machine's asked over NTS, as a device asks it.
        Some("ask-nts") => exited("ask-nts", nts::ask(rest)),
        // A person's network scanners, stood up where the test's namespace
        // is, and the machine's scan service asked about them as an app
        // asks it (roadmap M22.96).
        Some("serve-scanners") => exited(
            "serve-scanners",
            scanners::serve(rest, std::io::stdin().lock()),
        ),
        Some("ask-scanner") => exited(
            "ask-scanner",
            scanners::asking::ask(rest, &mut std::io::stdout().lock()),
        ),
        // The device signer asked as one of the test's units asks it
        // (roadmap M4.69): in the moment, after it, or by a unit admitted
        // to nothing.
        Some("ask-signer") => signer::ask(rest),
        // The name and disposition the machine's user database gives a
        // user ID, as a test asks it (decision 0317).
        Some("account") => account(rest),
        // What a claim's script reads the journal by: read whole, and a line
        // waited for (`journal`).
        Some("journal-cursor") => journal::cursor_verb(rest),
        Some("journal-says") => journal::says_verb(rest),
        Some("read-journal") => journal::read_verb(rest),
        // A device granted to a container as KubeVirt's virt-handler grants
        // a hotplugged volume (roadmap M11.22).
        Some("grant-device") => exited("grant-device", devices::grant(rest)),
        // What the USB admission service's unit and its Landlock domain
        // refuse, tried from inside a copy of the unit (decision 0310).
        Some("admission") => exited(
            "admission",
            admission::asked(
                rest,
                std::path::Path::new("/sys"),
                std::path::Path::new("/run"),
            ),
        ),
        // The world's time servers' requests, handed on to them once the
        // world's clock was set (decision 0132).
        Some("serve-time") => probe::clock::serve_time(rest),
        // The ingress program run in a process of its own, which the daemon
        // stops and continues as it runs (`xdp-verdicts`); a network's Kea
        // seen to fall silent while the program is held back from it, and to
        // serve again once released; and a card of a bond taken off its bus
        // and found again, judged by its own unit -- first while the kernel
        // refuses the unit's run. The last two are a test of the machine's
        // own, in the QEMU test of the gateway and of the router alone.
        Some(verb @ (ingress::STOPPED_RUNS | ingress::HELD_BACK | ingress::CARD_RETURNED)) => {
            exited(verb, ingress::verb(verb, rest))
        }
        // What a server of the machine's shows a client there (Q-249).
        Some("audit-tls") => tls::audit(rest),
        // What the machine's SSH server offers a client there.
        Some("audit-ssh") => ssh_audit::audit(rest),
        // A page read by atomos's one client beside curl, as the prober
        // asks it from a network (decision 0405's differential).
        Some("ask-page") => exited(
            "ask-page",
            probe::pages::ask(rest, &mut std::io::stdout().lock()),
        ),
        // Whether a certificate lasts its horizon (`tls` with `valid_for`),
        // asked from a network and on a machine that asks another.
        Some("horizon") => horizon::verb(rest),
        // And on a machine that joins a WLAN, the access points the test
        // stands for, before NetworkManager looks for them.
        Some("air") => radios::air(rest),
        // How long a connection to the machine takes, as a client waits for
        // it (Q-256).
        Some("time-connections") => probe::timing::time_connections(rest),
        // The device the breaker of `sockets-attributed` makes, whose
        // socket no process holds, and takes away (roadmap M3.170).
        Some(verb @ ("vxlan" | "unlink")) => exited(verb, sockets::unowned::verb(verb, rest)),
        // A device's announcements by multicast DNS or SSDP, what the
        // machine's reflector sends a client on another network, and a
        // flood of one device's announcements (roadmap M5.68).
        Some("announce") => exited(
            "announce",
            probe::reflect::announce(rest, &probe::reflect::ON_THE_WIRE),
        ),
        Some("hear-reflections") => exited(
            "hear-reflections",
            probe::reflect::hear_reflections(
                rest,
                &probe::reflect::ON_THE_WIRE,
                &mut std::io::stdout(),
            ),
        ),
        Some("flood-announcements") => exited(
            "flood-announcements",
            probe::reflect::flood_announcements(
                rest,
                &probe::reflect::ON_THE_WIRE,
                &mut std::io::stdout(),
            ),
        ),
        Some(other) => return measuring(other, rest),
        None => return None,
    })
}

/// What the prober runs on a machine to measure, to tell its resolver, to
/// drive the kernel's PPP or to start a weighed program or read its unit's
/// credentials -- how it ended, or none where `command` is none of these.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn measuring(command: &str, rest: &[String]) -> Option<ExitCode> {
    Some(match Some(command) {
        // What reading the system from its slot costs, for a measurement
        // (measurement 0196).
        Some("read-cost") => read_cost::read_cost(rest),
        // The machine's resolver told over its control socket by atomos's
        // own client: a breaker's zone of a network's view set, given a
        // name's address and taken away, and what the claim that nothing leaves in the clear asks of
        // it (`dns:nothing_in_the_clear`, decision 0313).
        Some(
            verb @ ("view-local-zone"
            | "view-local-data"
            | "view-local-zone-remove"
            | "flush-infra"
            | "list-auth-zones"),
        ) => exited(
            verb,
            resolver::verb(
                verb,
                rest,
                std::path::Path::new(atomos_unbound_control::SOCKET),
                &mut std::io::stdout(),
            ),
        ),
        // A desktop's rest traced by the kernel, its wakeups and frames
        // (roadmap M22.456).
        Some("trace-rest") => rest_trace::trace_rest(rest, &mut std::io::stdout()),
        // The kernel's PPP driven as a PPPoE client drives it, every
        // refusal on the way, in a QEMU test's guest (roadmap M21.7).
        Some("attach-ppp") => probe::ppp::attach_ppp(rest),
        // A program the daemon starts, at the weight it is given before it
        // becomes the program: what the daemon starts through itself
        // (`answer::weighing`).
        Some(answer::WEIGHED) => exited(
            answer::WEIGHED,
            answer::weighed_run(rest).map(|never| match never {}),
        ),
        // The credentials systemd handed the unit it runs in, read by their
        // names and never said: what `updates:quorum_uncredentialed` starts
        // in a unit made as the units that ask a cluster's etcd are.
        Some(credentials::VERB) => credentials::read_credentials(rest),
        Some(other) => return attacking(other, rest),
        None => return None,
    })
}

/// What the prober runs inside a network namespace to attack a machine:
/// forged SYNs and their floods, a flood of DHCP discoveries, and threads
/// and memory held above its base -- how it ended, or none where `command`
/// is no such attack.
fn attacking(command: &str, rest: &[String]) -> Option<ExitCode> {
    Some(match Some(command) {
        // A SYN from a source of the prober's choosing, what answers one,
        // and a flood of them while a client connects beside it.
        Some(asked @ ("send-syn" | "watch-segments" | "flood-syns")) => forging(asked, rest),
        // A flood of DHCP discoveries for made-up hardware addresses, sent in
        // the manner its argument says, while a client asks beside it
        // (decision 0086).
        Some("flood-discoveries") => probe::starvation::flood_discoveries(
            rest,
            probe::starvation::packet_socket,
            (
                &probe::starvation::STARVATION,
                probe::clock::counting(std::path::Path::new(probe::clock::PORT)),
            ),
        ),
        // Threads held above a machine's base, up to a most, until stopped:
        // the attack of `exhaustion:thread_bomb` (decision 0152).
        Some("hold-threads") => threads::hold_threads(rest),
        // Memory no compressor shrinks, filled at memory's speed above a
        // machine's base, its own or a file's of a file system in memory:
        // the attack of `exhaustion:memory_bomb` and `memory_files`
        // (decision 0152).
        Some("fill-memory") => fill::fill_memory(rest),
        _ => return None,
    })
}

/// What the kernel refuses a process, asked from inside one -- how it
/// ended, or none where `verb` names neither: whether it lays a helper's
/// layers for a process without privileges (decision 0139), and whether
/// its switch refuses `io_uring` to a process, root's or one without
/// privileges (D-20261227-1555-9).
fn kernel_refusal(verb: &str, rest: &[String]) -> Option<ExitCode> {
    Some(match verb {
        "confinement" => exited(verb, confinement::asked(rest)),
        "io-uring" => exited(verb, io_uring::asked(rest)),
        _ => return None,
    })
}

/// systemd's manager, asked -- how it ended, or none where `verb` names
/// none of the three: through atomos's one client of it, its answers as
/// `systemctl show` writes them (D-20261223-0653); and whether every unit
/// of root's that may open a local socket is kept from it, asked from
/// inside each (decision 0327), and what it reaches, asked there.
fn manager_verb(verb: &str, rest: &[String]) -> Option<ExitCode> {
    Some(match verb {
        "service-manager" => exited(
            verb,
            service_manager::asked(atomos_dbus::address::SYSTEM_BUS, rest),
        ),
        manager::OUT_OF_REACH => exited(verb, manager::out_of_reach(rest)),
        manager::REACHED => exited(verb, manager::reached(rest)),
        _ => return None,
    })
}

/// A SYN from a source of the prober's choosing (`send-syn`), what answers
/// one (`watch-segments`), and a flood of them while a client connects
/// beside it (`flood-syns`).
fn forging(asked: &str, rest: &[String]) -> ExitCode {
    match asked {
        "send-syn" => probe::forged::send_syn(rest, probe::forged::raw_sender),
        "watch-segments" => probe::forged::watch_segments(
            rest,
            probe::forged::packet_receiver,
            probe::forged::ANSWERED_WITHIN,
        ),
        _ => probe::forged::flood_syns(
            rest,
            (probe::forged::raw_sender, probe::forged::packet_receiver),
            &probe::forged::FLOOD,
        ),
    }
}

/// A kernel setting given a value in the namespace the daemon is run in,
/// as the prober sets one in a network's (`set-kernel-setting`).
fn setting_assigned(rest: &[String]) -> ExitCode {
    exited(
        "set-kernel-setting",
        atomos_testd::setting::assigned(std::path::Path::new(atomos_testd::setting::ROOT), rest)
            .map_err(|error| atomos_error::said(&error)),
    )
}

/// The name and disposition the machine's user database gives the user
/// ID `rest` names, on standard output ([`account::named`]).
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
fn account(rest: &[String]) -> ExitCode {
    exited(
        "account",
        account::named(
            rest,
            &atomos_user_database::Database::machine(),
            &mut std::io::stdout(),
        ),
    )
}

/// How a server the prober runs itself as for one request ended: what
/// `what` could not do, said where socat leaves it.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn exited(what: &str, came: Result<(), String>) -> ExitCode {
    match came {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{what}: {why}");
            ExitCode::FAILURE
        }
    }
}

/// A line for the journal, through the process's journal (decision 0256),
/// from the line that calls it: what a server the prober runs itself as
/// could not accept, as [`atomos_serving::accepting`] says it, and what
/// placing a test's files did ([`fixtures`]).
#[track_caller]
fn say(priority: atomos_journal::Priority, line: &str) {
    atomos_journal::say(priority, line);
}

/// What came of breaking or mending the claim `id`, answered on the
/// daemon's line ([`came_of`]).
fn reply(word: &str, id: &str, came: Result<(), String>) {
    said::line(&came_of(word, id, came));
}

/// What came of breaking or mending the claim `id`, as the daemon says it:
/// `TESTD <word> <id>`, and after a tab why nothing was, where nothing was.
fn came_of(word: &str, id: &str, came: Result<(), String>) -> String {
    match came {
        Ok(()) => format!("TESTD {word} {id}"),
        Err(why) => format!("TESTD {word} {id}\t{why}"),
    }
}

/// Why a start asks no claim: what the daemon says instead, `TESTD
/// nothing` and why ([`asked_of`]).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum Unasked {
    /// The start was handed both [`UNASKED`] and [`DEFERRED`].
    #[error(
        "TESTD nothing atomos.unasked and atomos.deferred were both handed: a start that asks \
         no round has none to defer"
    )]
    BothHanded,
    /// The claims' file could not be read: the path alone is said, and
    /// nothing else (docs/boot/testd.md).
    #[error("TESTD nothing {path} could not be read")]
    Unreadable {
        /// The claims' file.
        path: String,
    },
}

/// The claims a start asks, the file at `path` read -- or, where it asks
/// none, what the daemon says instead, `TESTD nothing` and why. Not a failed
/// claim: a machine with no claims on it is a machine nobody asked anything
/// about, and saying that clearly is the answer. Nor does a start handed
/// both [`UNASKED`], `unasked`, and [`DEFERRED`], `deferred`, ask any: the
/// one asks no round of the start, the other defers that round until the
/// line asks it -- together the daemon would wait on its line for a round it
/// would then not ask.
fn asked_of(path: &str, unasked: bool, deferred: bool) -> Result<String, Unasked> {
    if unasked && deferred {
        return Err(Unasked::BothHanded);
    }
    std::fs::read_to_string(path).map_err(|_| Unasked::Unreadable {
        path: path.to_owned(),
    })
}

/// The start's own round of `claims` ([`round`]) -- unless the start asks
/// none, `unasked`: then nothing is asked, its first round is begun and
/// summed up as none at once, said by `say`, and no claim held, none
/// failed. Whoever runs the machine waits for that summary as for any
/// round's.
fn first_round(
    claims: &[claim::Claim],
    (unreadable, failing, attacking, unasked): (&[claim::Error], &str, bool, bool),
    clock: &impl atomos_monotonic::Clock,
    ask: impl Fn(&claim::Claim) -> answer::Answer,
    measuring: Option<&measured::Measuring>,
    say: &dyn Fn(&[String]),
) -> (Vec<bool>, usize) {
    if unasked {
        said::line(&summary::begun(Speaker::Machine, 1));
        say(&[Summary::of(Speaker::Machine, [], 0).written()]);
        return (vec![false; claims.len()], 0);
    }
    round(
        1,
        claims,
        (unreadable, failing, attacking),
        clock,
        ask,
        measuring,
        say,
    )
}

/// Answer every claim in round `number`, begun by its line, a line each and
/// a summary -- asking again what the machine does, while it fails, until
/// it has settled ([`settling`]) -- with a line for each line of the claims
/// file that could not be read. Each
/// claim's line is said as soon as its answer is final, so that whoever
/// watches sees every claim as it is answered rather than all of them at the
/// end. The machine is asked by `ask` and settles by `clock`: its own
/// [`answer::about`] and [`Monotonic`], a test's in tests. The attacks are a
/// round of their own, after every other claim -- asked where `attacking`,
/// each said to be that round's where not. Where `measuring` is given, what
/// coming up took is said just before the summary, its readiness read once
/// every claim is answered ([`measured`]). Each record of lines is said by
/// `say`: the daemon's journal and line ([`said::answered`]), a test's list
/// in tests. Which claims held, and how many did not pass: failed, or not
/// judged.
fn round(
    number: u32,
    claims: &[claim::Claim],
    (unreadable, failing, attacking): (&[claim::Error], &str, bool),
    clock: &impl atomos_monotonic::Clock,
    ask: impl Fn(&claim::Claim) -> answer::Answer,
    measuring: Option<&measured::Measuring>,
    say: &dyn Fn(&[String]),
) -> (Vec<bool>, usize) {
    said::line(&summary::begun(Speaker::Machine, number));
    for bad in unreadable {
        say(&[format!("TESTD failed <line {}>\t{bad}", bad.line())]);
    }

    // What a file says does not change while the machine settles; what the
    // machine does may. Only those are asked again, and only while they fail
    // -- and not those the test said fail where it runs. One about what
    // nothing builds yet is never waited for: its answer can only move from
    // `unbuilt` to `ok`, on which no verdict rests (PF-1). It is asked once
    // more as the window kept open for what failed ends, where one is.
    let standing = |answer: &answer::Answer| match answer {
        _ if answer.fails() => settling::Standing::Awaited,
        answer::Answer::Unbuilt(_) => settling::Standing::Provisional,
        _ => settling::Standing::Settled,
    };
    let unsettled = |claim: &claim::Claim, answer: &answer::Answer| {
        claim.live()
            && !atomos_test_world::selection::any_names(failing, &claim.id)
            && standing(answer) != settling::Standing::Settled
    };
    // The operator's own tests are asked once, as the machine has come up:
    // after what it does has settled -- a test asked of another machine of
    // its project, once the networks they share answer it. Every other claim
    // is asked now, and said at once where nothing would change its answer.
    let mut answers: Vec<Option<answer::Answer>> = vec![None; claims.len()];
    // How long each claim's last asking took, which its line says.
    let took = std::cell::RefCell::new(std::collections::BTreeMap::new());
    let timed = |index: usize, claim: &claim::Claim| {
        let started = clock.now();
        let answer = ask(claim);
        took.borrow_mut()
            .insert(index, clock.now().saturating_duration_since(started));
        answer
    };
    let told = |index: usize, claim: &claim::Claim, answer: &answer::Answer| {
        let took = took.borrow().get(&index).copied().unwrap_or_default();
        say(&told(claim, answer, took));
    };
    let mut unsettled_answers = Vec::new();
    for (index, claim) in claims.iter().enumerate() {
        if claim.operators() || claim.attack() {
            continue;
        }
        let answer = timed(index, claim);
        if unsettled(claim, &answer) {
            unsettled_answers.push(((index, claim), answer));
        } else {
            told(index, claim, &answer);
            answers[index] = Some(answer);
        }
    }
    // What failed of what the machine does, asked again for as long as the
    // machine is given from the end of the pass: a pass on an emulated
    // processor outlasts the whole of it.
    settling::settle(
        &mut unsettled_answers,
        settling::DAEMON_PAUSE,
        clock,
        standing,
        |(index, claim)| Some(timed(*index, claim)),
        |(index, claim), answer| told(*index, claim, answer),
    );
    for ((index, _), answer) in unsettled_answers {
        answers[index] = Some(answer);
    }
    // What is left: the operator's own tests, asked now; then the attack
    // round, each attack made where this start asks it, and said to be that
    // round's where it does not.
    for (index, claim) in claims.iter().enumerate() {
        if claim.operators() {
            let answer = timed(index, claim);
            told(index, claim, &answer);
            answers[index] = Some(answer);
        }
    }
    let answers: Vec<answer::Answer> = claims
        .iter()
        .enumerate()
        .zip(answers)
        .map(|((index, claim), answer)| {
            answer.unwrap_or_else(|| {
                let answer = if attacking {
                    timed(index, claim)
                } else {
                    answer::Answer::Elsewhere(THE_ATTACK_ROUND)
                };
                told(index, claim, &answer);
                answer
            })
        })
        .collect();

    let held: Vec<bool> = answers.iter().map(answer::Answer::holds).collect();
    let summary = Summary::of(
        Speaker::Machine,
        answers
            .iter()
            .filter_map(|answer| Verdict::named(answer.word())),
        unreadable.len(),
    );
    let failed = summary.count(Counted::Failed).unwrap_or_default();
    let unjudged = summary.count(Counted::Unjudged).unwrap_or_default();
    let readings = measuring.map_or_default(measured::Measuring::said);
    if !readings.is_empty() {
        say(&readings);
    }
    say(&[summary.written()]);
    evidence::said("the round");
    sockets::said("the round", claims);
    // What was not judged is not passed: counted with what failed.
    (held, failed + unjudged)
}

/// What `readout` asks the machine for, said: how full the connection table
/// of `network` is, what `network` holds, or what each part of `machine`
/// held at most -- a line each.
fn read_out(
    readout: asked::ReadOut,
    (network, machine): (&network_state::Network<'_>, &memory::Machine<'_>),
) -> String {
    match readout {
        asked::ReadOut::Tracked => tracked::said(tracked::read(network.netfilter)),
        asked::ReadOut::Memory => memory::told(machine).join("\n"),
        asked::ReadOut::Network => network_state::told(network).join("\n"),
    }
}

/// The claim `id` asked once and said, or said to be none of the machine's
/// -- a step's `journal` of the lines since the journal's end was `marked`,
/// where it was, just before the act the step follows.
fn asked_once(claims: &[claim::Claim], id: &str, marked: Option<&str>) {
    match claim::by_id(claims, id) {
        Some(claim) => {
            let started = std::time::Instant::now();
            let answer = fixtures::ask_since(claim, marked);
            said::answered(&told(claim, &answer, started.elapsed()));
        }
        None => said::line(
            &atomos_test_world::answer::Answer {
                reason: "not asked: no such claim".to_owned(),
                at: Some(answer::now()),
                ..atomos_test_world::answer::Answer::new(
                    atomos_test_world::answer::Speaker::Machine,
                    atomos_test_world::answer::Verdict::Failed,
                    id,
                    "-",
                )
            }
            .written(),
        ),
    }
}

/// One claim's answer, as the daemon says it, asking it having taken
/// `took`. The origin travels with the answer: a claim that failed is a line
/// somebody wrote, and the first question is always which one (§6).
fn told(claim: &claim::Claim, answer: &answer::Answer, took: std::time::Duration) -> Vec<String> {
    answer.lines(
        atomos_test_world::answer::Speaker::Machine,
        claim,
        (None, took, crate::answer::now()),
    )
}

/// `serve-dhcp <device> <own> <address> <prefix> <taken>`.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn serving(arguments: &[String]) -> ExitCode {
    let parsed = match arguments {
        [device, own, address, prefix, taken] => own
            .parse()
            .ok()
            .zip(address.parse().ok())
            .zip(prefix.parse().ok())
            .map(|((own, address), prefix)| {
                (
                    device.as_str(),
                    dhcp::Offer {
                        own,
                        address,
                        prefix,
                    },
                    taken,
                )
            }),
        _ => None,
    };
    let Some((device, offer, taken)) = parsed else {
        eprintln!(
            "serve-dhcp <device> <own address> <address handed out> <prefix> <file it is written \
             to>"
        );
        return ExitCode::FAILURE;
    };
    exited(
        "serve-dhcp",
        dhcp::serve(device, offer, std::path::Path::new(taken)),
    )
}

/// `listen <address> <tcp/port or udp/port>...`.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn listening(arguments: &[String]) -> ExitCode {
    let parsed = arguments
        .split_first()
        .and_then(|(address, ports)| Some((address.parse().ok()?, ports)));
    let Some((address, ports)) = parsed else {
        eprintln!("listen <address> <tcp/port or udp/port>...");
        return ExitCode::FAILURE;
    };
    exited("listen", probe::crossing::listen(address, ports))
}

/// `ask-time <address>`: whether the clock there answers a time request,
/// as a client asks it -- what the prober runs in a network's namespace to
/// ask the machine's clock from there. Where it answers, what it answered
/// -- its leap indicator, stratum, mode and length -- is printed on a line
/// of its own, the raw answer the prober's claim is drawn from.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn asking_the_time(arguments: &[String]) -> ExitCode {
    let Some(address) = arguments
        .first()
        .and_then(|address| address.parse::<std::net::Ipv4Addr>().ok())
    else {
        eprintln!("ask-time <address>");
        return ExitCode::FAILURE;
    };
    match answer::asked_for_the_time(std::net::SocketAddrV4::new(address, answer::NTP)) {
        Ok(answered) => {
            println!("{}", answered.written());
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// `serve-update <address:port> <directory>`: the zone's primary server of
/// the provider whose terms are in the directory, over DNS over TLS under
/// the world's certificate and its key the prober wrote beside them.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn updating(arguments: &[String]) -> ExitCode {
    let [at, directory] = arguments else {
        eprintln!("serve-update <address:port> <the provider's directory>");
        return ExitCode::FAILURE;
    };
    exited(
        "serve-update",
        provider::serve(at, std::path::Path::new(directory)),
    )
}

/// `serve-dns <address> <zone> [<certificate> <key>]`: over TLS too where
/// the world's certificate and its key are named.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn answering(arguments: &[String]) -> ExitCode {
    let Some((address, zone, certified)) = answering_told(arguments) else {
        eprintln!("serve-dns <address> <the world's zone> [<the world's certificate> <its key>]");
        return ExitCode::FAILURE;
    };
    exited("serve-dns", dns::serve(address, &zone, certified))
}

/// The world's certificate's file and its key's, where a resolver is told
/// to answer over TLS.
type Certified<'a> = Option<(&'a std::path::Path, &'a std::path::Path)>;

/// What `serve-dns` is told: the address, the world's zone as its file
/// holds it, and the certificate's and the key's files, where both are
/// named -- or none, for arguments that are not these.
fn answering_told(arguments: &[String]) -> Option<(std::net::Ipv4Addr, String, Certified<'_>)> {
    let certified = match arguments.get(2..).unwrap_or_default() {
        [] => None,
        [certificate, key] => Some((std::path::Path::new(certificate), std::path::Path::new(key))),
        _ => return None,
    };
    let address = arguments.first()?.parse().ok()?;
    let zone = std::fs::read_to_string(arguments.get(1)?).ok()?;
    Some((address, zone, certified))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    use atomos_monotonic::{Clock as _, Moved};
    use atomos_test_world::claim::{self, Check, Claim};

    use crate::answer::Answer;
    use crate::settling::{DAEMON_PAUSE, SETTLING};

    /// Verifies: M0.541 (docs/boot/testd.md, "Asked on its line").
    /// Technique: decision table of the two credentials. Oracle: the
    /// specification -- a start handed both `atomos.unasked` and
    /// `atomos.deferred` asks no claim, its file read or not, and says why;
    /// every other combination asks the claims its file holds.
    #[test]
    fn a_start_both_unasked_and_deferred_is_refused_and_says_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let claims = directory.path().join("expectations");
        std::fs::write(&claims, "a claim\n").expect("written");
        let claims = claims.to_str().expect("a path in UTF-8");
        assert_eq!(
            super::asked_of(claims, true, true).map_err(|refused| refused.to_string()),
            Err(
                "TESTD nothing atomos.unasked and atomos.deferred were both handed: a start \
                 that asks no round has none to defer"
                    .to_owned()
            )
        );
        for (unasked, deferred) in [(true, false), (false, true), (false, false)] {
            assert_eq!(
                super::asked_of(claims, unasked, deferred),
                Ok("a claim\n".to_owned()),
                "{unasked} {deferred}"
            );
        }
        let missing = directory.path().join("none");
        let missing = missing.to_str().expect("a path in UTF-8");
        assert_eq!(
            super::asked_of(missing, false, false).map_err(|refused| refused.to_string()),
            Err(format!("TESTD nothing {missing} could not be read"))
        );
    }

    /// Verifies: M3.152 (decision 0277 §3). Technique: partition -- each act
    /// of a test's step, one refused, a mark the journal cannot give, and a
    /// claim broken, mended and asked once that is none of the machine's.
    /// Oracle: the acts the line takes, and the mark it keeps.
    #[test]
    fn the_line_takes_a_step_s_acts_and_refuses_what_is_none_of_the_machine_s() {
        let claims =
            claim::read("links:carries/ber-ham\t4\tlinks.between:3\tpath-is\t/\tdirectory\n").0;
        let restarted = RefCell::new(Vec::new());
        let restart = |unit: &str| {
            restarted.borrow_mut().push(unit.to_owned());
            if unit == "refused.service" {
                Err("refused".to_owned())
            } else {
                Ok(())
            }
        };
        let mut line = super::Line {
            rounds: 1,
            claims: &claims,
            rounded: &claims,
            held: &[true],
            failing: "",
            breaking: "",
            unbroken: "",
            one_by_one: crate::breaking::OneByOne::new("", crate::systemd::MACHINE),
            stepping: crate::asked::Stepping::default(),
            journal: "/nonexistent/journalctl",
            restart: &restart,
            reboot: &["/nonexistent/systemctl", "reboot"],
        };
        for command in [
            crate::asked::Command::Step(crate::asked::StepCommand::Restart("a.service".to_owned())),
            crate::asked::Command::Step(crate::asked::StepCommand::Restart(
                "refused.service".to_owned(),
            )),
            crate::asked::Command::Step(crate::asked::StepCommand::Mark),
            crate::asked::Command::Break("links:carries/ber-muc".to_owned()),
            crate::asked::Command::Mend("links:carries/ber-ham".to_owned()),
            crate::asked::Command::Ask("links:carries/ber-muc".to_owned()),
        ] {
            super::on_the_line(command, &mut line);
        }
        assert_eq!(*restarted.borrow(), ["a.service", "refused.service"]);
        assert_eq!(line.stepping.marked(), None, "no journal, no mark");
        assert_eq!(line.rounds, 1, "no round was asked");
    }

    /// Verifies: docs/boot/testd.md ("Asked on its line"): `ask`, `break`,
    /// `reboot`, `quorum`, `air off` and `air on`, `way`, `woken` and a
    /// read-out, each taken by the line on a machine that is no test
    /// image's -- this one. Technique: partition of the line's commands;
    /// the reboot by a stand-in for `systemctl reboot` that hands it on,
    /// one that refuses, and one that is not there. Oracle: the rounds the
    /// line counts, and the stand-in's own record of each reboot asked.
    #[test]
    fn the_line_asks_a_round_reboots_and_takes_each_command_off_a_booted_machine() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (systemctl, log) = (
            directory.path().join("systemctl"),
            directory.path().join("log"),
        );
        atomos_testkit::executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\necho \"$*\" >> {log}\n[ \"$1\" = reboot ] || {{ echo refused >&2; \
                 exit 1; }}\n",
                log = log.display()
            ),
            0o755,
        );
        let systemctl = systemctl.to_str().expect("a path in UTF-8");
        let (reboots, refuses) = ([systemctl, "reboot"], [systemctl, "refuse"]);
        let unasked = |_: &str| -> Result<(), String> {
            panic!("no step restarts a unit here");
        };
        let mut line = super::Line {
            rounds: 1,
            claims: &[],
            rounded: &[],
            held: &[],
            failing: "",
            breaking: "",
            unbroken: "",
            one_by_one: crate::breaking::OneByOne::new("", crate::systemd::MACHINE),
            stepping: crate::asked::Stepping::default(),
            journal: "/nonexistent/journalctl",
            restart: &unasked,
            reboot: &reboots,
        };
        // A round of its own: counted, and of no claim here.
        super::on_the_line(crate::asked::Command::Round, &mut line);
        assert_eq!(line.rounds, 2);
        // Rebooted by what reboots the machine; refused by it, and said; and
        // with nothing there to reboot it, said too.
        super::on_the_line(crate::asked::Command::Reboot, &mut line);
        line.reboot = &refuses;
        super::on_the_line(crate::asked::Command::Reboot, &mut line);
        line.reboot = &["/nonexistent/systemctl", "reboot"];
        super::on_the_line(crate::asked::Command::Reboot, &mut line);
        assert_eq!(
            std::fs::read_to_string(&log).expect("the stand-in ran"),
            "reboot\nrefuse\n"
        );
        // Each said with why it cannot be here: a boot that asks for no
        // breaking run, no cluster's client, no WLAN the test stands for, a
        // way out to the loopback, a unit with no control group, and the
        // connection table read.
        for command in [
            crate::asked::Command::Breaking,
            crate::asked::Command::Quorum,
            crate::asked::Command::Aired(false),
            crate::asked::Command::Aired(true),
            crate::asked::Command::Way(std::net::Ipv4Addr::LOCALHOST),
            crate::asked::Command::Woken("atomos-none.service".to_owned(), 1),
            crate::asked::Command::ReadOut(crate::asked::ReadOut::Tracked),
        ] {
            super::on_the_line(command, &mut line);
        }
        assert_eq!(line.rounds, 2, "no other round was asked");
    }

    /// The claim `id` of `kind` with `fields`, a test's, at level 3, read
    /// from its line as the daemon reads the claims file: why not, where
    /// the line is no claim.
    pub(crate) fn read(id: &str, kind: &str, fields: &[&str]) -> Result<Claim, String> {
        let line = [id, "3", "tests:1", kind]
            .iter()
            .chain(fields)
            .map(|field| atomos_test_world::escape(field))
            .collect::<Vec<_>>()
            .join("\t");
        let (mut claims, unreadable) = atomos_test_world::claim::read(&line);
        match unreadable.first() {
            Some(error) => Err(error.to_string()),
            None => Ok(claims.remove(0)),
        }
    }

    /// The claim `id` of `kind` with `fields`, a test's: a line no claim
    /// is fails the test.
    pub(crate) fn claimed(id: &str, kind: &str, fields: &[&str]) -> Claim {
        read(id, kind, fields).unwrap_or_else(|why| panic!("{why}"))
    }

    /// A claim of each kind, by its word and its fields as the line format
    /// of docs/boot/testd.md writes them: what the daemon and its breaker
    /// are asked of.
    pub(crate) const SAMPLES: &[(&str, &[&str])] = &[
        ("file-equals", &["/etc/hostname", "gw"]),
        ("file-contains", &["/etc/hostname", "gw"]),
        ("memory-available", &["1073741824", "at-least"]),
        ("space-available", &["/var", "1073741824", "less-than"]),
        ("arc-limits", &["50"]),
        ("memory-share", &["upper", "1", "50"]),
        ("capabilities", &["chrony.service", "0000000002000400"]),
        ("fully-named", &["host", "gw01", "office.example"]),
        (
            "sshd-reads",
            &[
                "hostkey",
                "/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key",
            ],
        ),
        ("time-source-answers", &["ptbtime1.ptb.de"]),
        ("kernel-setting", &["net.ipv4.ip_forward", "1"]),
        (
            "kernel-setting-not",
            &["net.ipv4.conf.*.accept_redirects", "1"],
        ),
        ("path-is", &["/etc/hostname", "file"]),
        ("symlink-ends-with", &["/etc/localtime", "Europe/Berlin"]),
        ("command-contains", &["gw", "hostname"]),
        ("command-excludes", &["absent", "journalctl"]),
        ("command-succeeds", &["true"]),
        ("command-reports", &["/var/tmp/report.tap", "pytest"]),
        ("nothing-denied", &[]),
        ("steps", &["act", "check"]),
        ("restart", &["k3s.service"]),
        ("disturb", &["network"]),
        ("upgrade", &["gw01"]),
        ("attack", &["workload", "true"]),
        ("command-refused", &["denied", "cat", "/etc/shadow"]),
        ("port-open", &["private", "tcp/22", "private"]),
        ("port-closed", &["uplink", "udp/123", "private"]),
        ("file-mode", &["/etc/shadow", "640"]),
        ("file-acl", &["/var/log/journal", "group:adm:r-x"]),
        ("mode-from-source", &["/etc/motd", "files/motd"]),
        ("file-owner", &["/etc/shadow", "root"]),
        ("file-group", &["/etc/shadow", "shadow"]),
        ("password-locked", &["root"]),
        (
            "tree-matches-source",
            &["/etc/skel", "files/skel", "dotfiles"],
        ),
        ("file-matches-source", &["/etc/motd", "files/motd"]),
        ("ntp-answers", &["127.0.0.1"]),
        ("nts-time", &["office", "time.example", "4460"]),
        ("routes", &["office", "uplink"]),
        ("forwards-port", &["uplink", "office", "tcp/443"]),
        ("echo-answered", &["private"]),
        ("echo-unanswered", &["uplink"]),
        ("echoed", &["office", "uplink"]),
        ("not-echoed", &["voice", "uplink"]),
        ("synproxied", &["uplink", "tcp/443", "7"]),
        ("window-scaled", &["uplink", "tcp/443", "7"]),
        ("unspoofed", &["uplink", "office", "tcp/443"]),
        ("bogon-refused", &["uplink", "tcp/443"]),
        ("xdp-verdicts", &[]),
        ("xdp-attached", &["office"]),
        ("xdp-judged", &["office", "10", "10"]),
        ("xdp-served", &["office"]),
        (
            "dhcp-restarted",
            &[
                "guests",
                "down guests",
                "up guests",
                "stop guests",
                "start guests",
                "lan",
                "192.168.10.1",
                "stop lan",
                "start lan",
            ],
        ),
        ("kea-serves-not", &["uplink"]),
        ("xdp-late-port", &["office", "office", "guests"]),
        ("xdp-vlan-remade", &["office", "remake"]),
        ("bpf-unheld", &[]),
        ("link-held", &["lan", "carrier", "global"]),
        ("route-taken", &["192.0.2.1", "uplink", "-"]),
        (
            "hardware-seen",
            &["atomos-hardware.service", "/var/lib/atomos/hardware"],
        ),
        ("memory-peak", &["k3s.service", "1073741824"]),
        ("dhcp-flood-withstood", &["office", "made-up"]),
        (
            "reflected",
            &["mdns", "office", "guests", "udp/5353@192.0.2.7", "-"],
        ),
        ("reflected-under-flood", &["office", "guests", "tcp/631"]),
        ("answered-afar", &["uplink", "tcp/443"]),
        (
            "resolves",
            &[
                "office",
                "office",
                "gw.office.example",
                "192.0.2.1",
                "plain",
            ],
        ),
        (
            "resolves-not",
            &["guests", "office", "gw.office.example", "-", "dnssec"],
        ),
        (
            "http",
            &[
                "office",
                "office",
                "https://wiki.example.org/health",
                "200",
                "10",
                "GET",
                "-",
                "-",
                "-",
            ],
        ),
        (
            "http-not",
            &[
                "guests",
                "office",
                "https://wiki.example.org/",
                "200",
                "10",
                "GET",
                "-",
                "-",
                "-",
            ],
        ),
        (
            "http-node",
            &[
                "office",
                "office",
                "https://wiki.example.org/health",
                "200",
                "10",
                "GET",
                "-",
                "-",
                "-",
                "status",
                "up",
            ],
        ),
        (
            "http-node-not",
            &[
                "guests",
                "office",
                "https://wiki.example.org/health",
                "200",
                "10",
                "GET",
                "-",
                "-",
                "-",
                "status",
            ],
        ),
        ("tls", &["office", "office", "wiki.example", "443"]),
        ("tls-not", &["guests", "office", "wiki.example", "443"]),
        ("journal", &["k3s.service", "err", "-", "started"]),
        ("journal-not", &["k3s.service", "-", "-", "panic"]),
        ("clocked", &["office", "office"]),
        ("not-clocked", &["guests", "office"]),
        ("apart", &["office"]),
        ("neighbour-told", &["lan", "lan"]),
        ("neighbour-untold", &["lan", "uplink"]),
        (
            "names-reloaded",
            &["office", "printer.office.example", "02:00:00:00:00:01"],
        ),
        (
            "name-held",
            &[
                "office",
                "gw.office.example",
                "02:00:00:00:00:02",
                "02:00:00:00:00:01",
            ],
        ),
        (
            "name-refused",
            &["office", "gw.office.example", "02:00:00:00:00:01"],
        ),
        ("leased", &["office", "any"]),
        ("not-leased", &["guests", "any"]),
        ("exposed", &["office", "office", "tcp/443"]),
        ("exposed-not", &["office", "office", "tcp/23,udp/69"]),
        ("encrypted", &["office", "office", "tcp/8443"]),
        ("encrypted-not", &["office", "office", "tcp/80"]),
        ("audited", &["office", "office", "ssh"]),
        ("audited-not", &["guests", "office", "ssh"]),
        ("ssh-audited", &["office", "office"]),
        (
            "tls-audited",
            &["office", "vault.example", "office", "4460", "nts"],
        ),
        ("latency", &["private", "private", "tcp/443", "5"]),
        ("latency-not", &["guests", "private", "tcp/443", "5"]),
        ("joined", &["uplink", "laptop"]),
        ("joined-out", &["uplink", "laptop"]),
        ("logs-in", &["office", "admin"]),
        ("kept", &["example.org"]),
        ("answers-for", &["office", "192.0.2.9"]),
        ("answers-not-for", &["office", "192.0.2.9"]),
        ("reached-apart", &["office", "tcp/443"]),
        ("no-route", &["guests", "private"]),
        ("artefact", &["installer"]),
        ("timezone", &["Europe/Berlin"]),
        ("keymap", &["de"]),
        ("machine-id-kept", &[]),
        ("writes-declared", &["/etc/atomos"]),
        ("sockets-attributed", &["wireguard/vpn", "udp/51820"]),
        (
            "listeners-declared",
            &[
                "lan",
                "provider",
                "tcp/22,tcp/53",
                "uplink",
                "consumer",
                "-",
            ],
        ),
        ("udf-read-only", &["/run"]),
        ("wires-encrypted", &["tcp/22=ssh;over-tls;-;-;-"]),
        ("no-private-keys", &["/usr"]),
        ("unbuilt", &["the installer", "file-mode", "/etc/x", "644"]),
        ("no-log-files", &["/var/log", "/var/log/journal"]),
        (
            "default-application",
            &["text/html", "org.atomos.Browser.desktop"],
        ),
        ("manual-page", &["/usr/share/doc/atomos/index.html"]),
        ("font-scripts", &["/usr/share/fonts"]),
        ("wireguard-listens", &["wg0", "51820", "51821"]),
        ("wireguard-keyed", &["wg0"]),
        (
            "wireguard-peer",
            &[
                "wg0",
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                "exactly",
                "10.99.0.2/32",
            ],
        ),
    ];

    /// The fields of the sample claim of `kind`, after its kind: the one
    /// lookup of [`SAMPLES`].
    pub(crate) fn sample_fields(kind: &str) -> &'static [&'static str] {
        SAMPLES.iter().find(|(word, _)| *word == kind).map_or_else(
            || panic!("no sample of a {kind} claim"),
            |(_, fields)| *fields,
        )
    }

    /// The sample claim of `kind`, whole: an id, a level, an origin and
    /// its check.
    pub(crate) fn sampled(kind: &str) -> Claim {
        claimed("a:b", kind, sample_fields(kind))
    }

    /// The sample claim of `kind`.
    pub(crate) fn sample(kind: &str) -> Check {
        sampled(kind).check
    }

    /// A round over `claims`, each answered by `answers` from its id and how
    /// often it was asked before, on a clock that only the round's pauses
    /// and `answers` move: which held, how many failed, the ids in the
    /// order they were asked, and how long the round took on that clock.
    /// Told failing what `failing` names, and asking the attack round where
    /// `attacking`.
    fn round_of(
        claims: &str,
        (failing, attacking): (&str, bool),
        answers: impl Fn(&str, usize, &Moved) -> Answer,
    ) -> (Vec<bool>, usize, Vec<String>, std::time::Duration) {
        let (claims, unreadable) = claim::read(claims);
        let clock = Moved::new();
        let started = clock.now();
        let asked = RefCell::new(Vec::<String>::new());
        let ask = |claim: &claim::Claim| {
            let before = asked.borrow().iter().filter(|id| **id == claim.id).count();
            asked.borrow_mut().push(claim.id.clone());
            answers(&claim.id, before, &clock)
        };
        let (held, failed) = super::round(
            1,
            &claims,
            (&unreadable, failing, attacking),
            &clock,
            ask,
            None,
            &|_: &[String]| {},
        );
        (held, failed, asked.into_inner(), clock.now() - started)
    }

    /// Verifies: REQ-BOOT-211. Technique: partition. Oracle: specification.
    #[test]
    fn a_claim_not_judged_is_counted_with_what_failed_and_asked_once() {
        // One claim held, one not judged: the round is not passed, and the
        // unjudged one -- whose proof the machine does not hold to be asked
        // again for -- is asked once, as a failure told failing is.
        let claims = "system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n\
                      networks:up/private\t3\tnetworks:1\txdp-attached\tprivate\n";
        let (held, failed, asked, _) = round_of(claims, ("", false), |id, _, _| match id {
            "networks:up/private" => Answer::Unjudged("not made: before it".to_owned()),
            _ => Answer::Ok(crate::answer::value("synchronised")),
        });
        assert_eq!(held, [true, false]);
        assert_eq!(failed, 1);
        assert_eq!(asked, ["system:hostname", "networks:up/private"]);
    }

    /// Verifies: REQ-CI-802. Technique: fault-injection. Oracle: specification.
    #[test]
    fn the_machine_under_test_s_round_says_what_coming_up_took_and_answers_as_ever() {
        // Technique: fault injection, a machine whose kernel's files are
        // missing, so that its readings are said as `nothing` with why.
        // Oracle: docs/boot/testd.md -- the readings said just before the
        // summary, and the round's answers what they are without them.
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let measuring = crate::measured::Measuring::started(crate::measured::Places {
            processes: root.path().join("proc"),
            groups: root.path().join("cgroup"),
        });
        let (claims, unreadable) = claim::read("checks:it\t1\tchecks:-\tpath-is\t/\tdirectory\n");
        let said = RefCell::new(Vec::<String>::new());
        let say = |lines: &[String]| said.borrow_mut().extend(lines.iter().cloned());
        let clock = Moved::new();
        let (held, failed) = super::round(
            1,
            &claims,
            (&unreadable, "", false),
            &clock,
            |_: &Claim| Answer::Ok(crate::answer::content("")),
            Some(&measuring),
            &say,
        );
        assert_eq!((held, failed), (vec![true], 0));
        let said = said.into_inner();
        assert_eq!(said.len(), 3, "{said:?}");
        assert!(said[0].starts_with("TESTD ok checks:it"), "{said:?}");
        assert!(
            said[1].starts_with("TESTD measured nothing\t") && said[1].contains("proc/stat"),
            "the readings just before the summary: {said:?}"
        );
        assert_eq!(
            said[2], "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged",
            "{said:?}"
        );
    }

    #[test]
    fn a_live_claim_failing_in_a_first_pass_longer_than_settling_is_asked_again_and_holds() {
        // Finding L: on an emulated processor the first pass outlasts the
        // whole window. The clock arriving claim fails on its first ask, and
        // the walk of the filesystem after it takes longer than the machine
        // is given; the window counts from the end of the pass, so the clock
        // is asked again and holds.
        let claims = "time:synchronised\t4\ttime:-\tcommand-succeeds\tchronyc\n\
                      hardening:no_private_keys\t2\thardening:-\tpath-is\t/\tanything\n";
        let (held, failed, asked, _) =
            round_of(claims, ("", false), |id, before, clock| match id {
                "time:synchronised" if before == 0 => Answer::Failed("states , reach ,".to_owned()),
                "hardening:no_private_keys" => {
                    // The long run's took about 107 s, nearly twice the window.
                    clock.advance(SETTLING * 2);
                    Answer::Ok(crate::answer::value(
                        "no file under / looks like a private key",
                    ))
                }
                _ => Answer::Ok(crate::answer::value("synchronised")),
            });
        assert_eq!(held, [true, true]);
        assert_eq!(failed, 0);
        assert_eq!(
            asked,
            [
                "time:synchronised",
                "hardening:no_private_keys",
                "time:synchronised"
            ]
        );
    }

    #[test]
    fn a_failing_claim_is_asked_again_only_where_it_is_live_and_not_told_failing() {
        // A file's claim, one the test says fails where it runs, and an
        // operator's test are each asked once; the live claim that never
        // holds is asked once a pause for the whole window, and said as it
        // last answered. The operator's test is asked last.
        let claims = "networks:up/private\t3\tnetworks:1\txdp-attached\tprivate\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n\
                      system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n\
                      dns:reaches/9.9.9.9\t4\tdns:-\tresolves\tlan\tlan\t9.9.9.9\t-\tplain\n\
                      broken\n";
        let (held, failed, asked, took) = round_of(claims, ("dns:", false), |id, before, _| {
            Answer::Failed(format!("{id} no, {before}"))
        });
        assert_eq!(held, [false; 4]);
        // Four claims, and the line that is none.
        assert_eq!(failed, 5);
        let again =
            usize::try_from(SETTLING.as_secs() / DAEMON_PAUSE.as_secs()).unwrap_or(usize::MAX);
        let mut expected = vec![
            "networks:up/private",
            "system:hostname",
            "dns:reaches/9.9.9.9",
        ];
        expected.extend(std::iter::repeat_n("networks:up/private", again));
        expected.push("tests:reach");
        assert_eq!(asked, expected);
        assert_eq!(took, SETTLING);
    }

    #[test]
    fn the_attacks_are_a_round_of_their_own_asked_only_where_the_start_asks_it() {
        // Decision 0152, amended 2026-12-25: the attacks took 17 to 50 s of
        // every test machine's start, and its memory and its workload, which
        // the claims and tests beside it met. Asked, the attacks come after
        // every other claim, the operator's tests among them, each once --
        // one that fails is no claim of the machine's settling, and is not
        // made again. Not asked, none is made, and each is said to be the
        // round's: neither held nor failed.
        let claims = "exhaustion:fork_bomb\t3\texhaustion:-\tattack\tworkload\ttrue\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n\
                      system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n";
        let (held, failed, asked, took) = round_of(claims, ("", true), |id, _, _| {
            if id == "exhaustion:fork_bomb" {
                Answer::Failed("the base stalled".to_owned())
            } else {
                Answer::Ok(crate::answer::content(""))
            }
        });
        assert_eq!(held, [false, true, true]);
        assert_eq!(failed, 1);
        assert_eq!(
            asked,
            ["system:hostname", "tests:reach", "exhaustion:fork_bomb"]
        );
        assert_eq!(took, std::time::Duration::ZERO, "not one pause");
        let (held, failed, asked, _) = round_of(claims, ("", false), |_, _, _| {
            Answer::Ok(crate::answer::content(""))
        });
        assert_eq!(held, [false, true, true]);
        assert_eq!(failed, 0);
        assert_eq!(asked, ["system:hostname", "tests:reach"]);
    }

    /// Requirement decision 0277 §3 with the coordinator's ruling of
    /// 2026-12-26 (a step's world held to the main world's record): a start
    /// handed `atomos.unasked` asks nothing -- not a claim, not an attack,
    /// not a pause -- and says the summary of a round of nothing, whose end
    /// the run waits for as for any round's; one not handed it asks its
    /// round as ever. Technique: partition of the start. Oracle: the
    /// summary's form (docs/boot/testd.md, "What it says").
    #[test]
    fn a_start_that_asks_no_round_asks_nothing_and_says_so_and_another_asks_its_round() {
        let claims = "exhaustion:fork_bomb\t3\texhaustion:-\tattack\tworkload\ttrue\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n\
                      system:hostname\t2\tsystem:-\tpath-is\t/etc/hostname\tfile\n";
        let (claims, unreadable) = claim::read(claims);
        let started = |unasked| {
            let clock = Moved::new();
            let begun = clock.now();
            let asked = RefCell::new(Vec::<String>::new());
            let ask = |claim: &Claim| {
                asked.borrow_mut().push(claim.id.clone());
                Answer::Ok(crate::answer::content(""))
            };
            let said = RefCell::new(Vec::<String>::new());
            let say = |lines: &[String]| said.borrow_mut().extend(lines.iter().cloned());
            let (held, failed) = super::first_round(
                &claims,
                (&unreadable, "", true, unasked),
                &clock,
                ask,
                None,
                &say,
            );
            let took = clock.now() - begun;
            (held, failed, asked.into_inner(), said.into_inner(), took)
        };
        let (held, failed, asked, said, took) = started(true);
        assert_eq!(held, [false; 3], "none held: none was asked");
        assert_eq!(failed, 0);
        assert!(asked.is_empty(), "{asked:?}");
        assert_eq!(took, std::time::Duration::ZERO, "not one pause");
        assert_eq!(
            said,
            ["TESTD summary 0 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged"]
        );
        let (held, failed, asked, said, _) = started(false);
        assert_eq!(held, [true; 3]);
        assert_eq!(failed, 0);
        assert_eq!(
            said.last().map(String::as_str),
            Some("TESTD summary 3 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged"),
            "{said:?}"
        );
        assert_eq!(
            asked,
            ["system:hostname", "tests:reach", "exhaustion:fork_bomb"]
        );
    }

    #[test]
    fn a_live_claim_about_unbuilt_work_is_said_at_once_and_never_waited_for() {
        // PF-1: a claim declared unbuilt -- then journal sealing, now a
        // backup where the vault does not open at boot -- held every round
        // the whole minute, for an answer that could only move from
        // `unbuilt` to `ok`. Asked once, and the round over with its first
        // pass.
        let claims = "backup:endpoint\t3\tbackup:-\tunbuilt\tnot built\txdp-attached\tx\n\
                      tests:reach\t4\ttests:1\tcommand-succeeds\ttrue\n";
        let (held, failed, asked, took) = round_of(claims, ("", false), |id, _, _| {
            if id == "backup:endpoint" {
                Answer::Unbuilt("not built".to_owned())
            } else {
                Answer::Ok(crate::answer::value("true"))
            }
        });
        assert_eq!(held, [false, true]);
        assert_eq!(failed, 0);
        assert_eq!(asked, ["backup:endpoint", "tests:reach"]);
        assert_eq!(took, std::time::Duration::ZERO, "not one pause");
    }

    #[test]
    fn a_failing_then_holding_claim_still_settles_beside_one_about_unbuilt_work() {
        // The window is kept open for the claim that fails while the
        // machine arrives -- what settling exists for -- and the claim about
        // unbuilt work is asked once more as it ends, holding by then.
        let claims = "networks:up/private\t3\tnetworks:1\txdp-attached\tprivate\n\
                      backup:endpoint\t3\tbackup:-\tunbuilt\tnot built\txdp-attached\tx\n";
        let (held, failed, asked, took) =
            round_of(claims, ("", false), |id, before, _| match (id, before) {
                ("networks:up/private", 0..=4) => Answer::Failed("no carrier".to_owned()),
                ("backup:endpoint", 0) => Answer::Unbuilt("not built".to_owned()),
                _ => Answer::Ok(crate::answer::value("up")),
            });
        assert_eq!(held, [true, true]);
        assert_eq!(failed, 0);
        let mut expected = vec!["networks:up/private", "backup:endpoint"];
        expected.extend(std::iter::repeat_n("networks:up/private", 5));
        expected.push("backup:endpoint");
        assert_eq!(asked, expected);
        // Five pauses: the window ended when the link came up.
        assert_eq!(took, DAEMON_PAUSE * 5);
    }

    #[test]
    fn one_claim_is_asked_once_by_its_id_and_none_that_is_not_there() {
        let (claims, _) =
            claim::read("links:carries/ber-ham\t4\tlinks.between:3\tpath-is\t/\tdirectory\n");
        // Said on the daemon's line: that it holds, and that the other is
        // none of the machine's.
        super::asked_once(&claims, "links:carries/ber-ham", None);
        super::asked_once(&claims, "links:carries/ber-muc", None);
        assert_eq!(claims.len(), 1);
    }

    #[test]
    fn a_command_the_prober_runs_is_told_apart_from_a_claims_file() {
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        let arguments = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        // Each called without what it needs: said how it is called, and
        // ended as a failure -- the servers of one request too, which say
        // so before they read their standard input.
        for command in [
            "serve-dhcp",
            "listen",
            "serve-dns",
            "serve-update",
            "serve-provider",
            "serve-page",
            "serve-time",
            "ask-time",
            "ask-nts",
            "set-kernel-setting",
            "account",
            "confinement",
            "io-uring",
            "audit-tls",
            "audit-ssh",
            "air",
            "time-connections",
            "vxlan",
            "unlink",
            "manager-reached",
            "send-syn",
            "watch-segments",
            "flood-syns",
            "flood-discoveries",
            "attach-ppp",
            "xdp-stopped",
            "horizon",
            "read-cost",
            "trace-rest",
            "serve-scanners",
            "ask-scanner",
            "weighed",
            "grant-device",
            "view-local-zone",
            "view-local-data",
            "view-local-zone-remove",
            "flush-infra",
            "read-credentials",
        ] {
            assert_eq!(
                super::subcommand(&arguments(&["atomos-testd", command])).map(exit),
                Some(exit(std::process::ExitCode::FAILURE)),
                "{command}"
            );
        }
        // The manager asked with what it takes none of: said how it is
        // called, and ended as a failure.
        assert_eq!(
            super::subcommand(&arguments(&["atomos-testd", "manager-out-of-reach", "x"])).map(exit),
            Some(exit(std::process::ExitCode::FAILURE))
        );
        // And one that takes nothing, given something.
        assert_eq!(
            super::subcommand(&arguments(&["atomos-testd", "list-auth-zones", "all"])).map(exit),
            Some(exit(std::process::ExitCode::FAILURE))
        );
        // A DHCP server on a device there is none of: refused, and ended as
        // a failure.
        assert_eq!(
            super::subcommand(&arguments(&[
                "atomos-testd",
                "serve-dhcp",
                "atomos-none0",
                "10.0.0.1",
                "10.0.0.2",
                "24",
                "/nonexistent/taken",
            ]))
            .map(exit),
            Some(exit(std::process::ExitCode::FAILURE))
        );
        // Told what it needs, but unable to do it: said why, and ended as a
        // failure -- a port that is none, a time asked where no request
        // may be sent (the broadcast address, refused a socket that did not
        // ask for it), a provider whose terms are not there.
        for words in [
            &["listen", "127.0.0.1", "tcp/none"][..],
            &["ask-time", "255.255.255.255"],
            &["serve-update", "127.0.0.1:0", "/nonexistent/provider"],
        ] {
            let mut called = vec!["atomos-testd"];
            called.extend(words);
            assert_eq!(
                super::subcommand(&arguments(&called)).map(exit),
                Some(exit(std::process::ExitCode::FAILURE)),
                "{words:?}"
            );
        }
        // A listener told no ports listens on nothing, and is done.
        assert_eq!(
            super::subcommand(&arguments(&["atomos-testd", "listen", "127.0.0.1"])).map(exit),
            Some(exit(std::process::ExitCode::SUCCESS))
        );
        // A claims file, or none, is the daemon's own run.
        assert!(super::subcommand(&arguments(&["atomos-testd", "/claims"])).is_none());
        assert!(super::subcommand(&arguments(&["atomos-testd"])).is_none());
    }

    #[test]
    fn the_world_s_resolver_is_told_its_certificate_and_key_together_or_neither() {
        // The address and the zone, and the certificate's and key's paths.
        type Told = Option<(String, String, Option<(String, String)>)>;

        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-serve-dns-")
            .tempdir()
            .expect("a directory of the test's own");
        let zone = temporary.path().join("zone");
        std::fs::write(&zone, ". 6 3600 00\n").expect("written");
        let zone = zone.to_string_lossy().into_owned();
        let told = |words: &[&str]| -> Told {
            let arguments: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            super::answering_told(&arguments).map(|(address, zone, certified)| {
                (
                    address.to_string(),
                    zone,
                    certified.map(|(certificate, key)| {
                        (certificate.display().to_string(), key.display().to_string())
                    }),
                )
            })
        };
        // In the clear, and over TLS with both files named.
        assert_eq!(
            told(&["9.9.9.9", &zone]),
            Some(("9.9.9.9".to_owned(), ". 6 3600 00\n".to_owned(), None))
        );
        assert_eq!(
            told(&["9.9.9.9", &zone, "/run/c.pem", "/run/k.pem"]),
            Some((
                "9.9.9.9".to_owned(),
                ". 6 3600 00\n".to_owned(),
                Some(("/run/c.pem".to_owned(), "/run/k.pem".to_owned()))
            ))
        );
        // A certificate without its key, a word too many, no address, an
        // unreadable zone: none of them what it is told.
        for words in [
            &["9.9.9.9", &zone, "/run/c.pem"][..],
            &["9.9.9.9", &zone, "/run/c.pem", "/run/k.pem", "more"],
            &["nine", &zone],
            &["9.9.9.9", "/nonexistent/zone"],
            &["9.9.9.9"],
        ] {
            assert_eq!(told(words), None, "{words:?}");
        }
        // And told it, but unable to read the certificate: a failure.
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        let arguments: Vec<String> = [
            "atomos-testd",
            "serve-dns",
            "192.0.2.1",
            &zone,
            "/nonexistent/c.pem",
            "/nonexistent/k.pem",
        ]
        .iter()
        .map(|word| (*word).to_owned())
        .collect();
        assert_eq!(
            super::subcommand(&arguments).map(exit),
            Some(exit(std::process::ExitCode::FAILURE))
        );
    }

    /// Verifies: REQ-TEST-2. Technique: partition. Oracle: specification (the booted line: `TESTD booted <boot id>`).
    /// The kernel's boot ID read, its line feed gone, and the line it says
    /// parted by as a boot of its own; a boot ID that cannot be read is
    /// said with why.
    #[test]
    fn the_daemon_says_first_the_boot_it_runs_in() {
        let directory = tempfile::tempdir().expect("a directory");
        let boot_id = directory.path().join("boot_id");
        std::fs::write(&boot_id, "0d5f6d32-5b2e-4f3c-9c1a-6a3e2b1f9e7d\n").expect("written");
        let line = super::booted(&boot_id);
        assert_eq!(line, "TESTD booted 0d5f6d32-5b2e-4f3c-9c1a-6a3e2b1f9e7d");
        assert_eq!(
            atomos_test_world::answer::boots(&format!("TESTD ok a [b:1]\n{line}\n")),
            [format!("{line}\n")]
        );
        assert_eq!(atomos_test_world::answer::Answer::read(&line), None);
        let unread = super::booted(&directory.path().join("absent"));
        assert!(unread.starts_with("TESTD booted unread\t"), "{unread}");
        // The machine's own, as the kernel says it: an ID.
        let own = super::booted(std::path::Path::new(super::BOOT_ID));
        assert_eq!(own.len(), "TESTD booted ".len() + 36, "{own}");
    }

    /// Verifies: REQ-TEST-2. Technique: partition. Oracle: specification (the claims' file, named or the build's, read or not).
    /// Begun, it says its boot and reads the claims its first argument
    /// names, or the build's where none does -- none where they cannot be
    /// read.
    #[test]
    fn the_daemon_begun_reads_the_claims_named_or_the_build_s() {
        let directory = tempfile::tempdir().expect("a directory");
        let boot_id = directory.path().join("boot_id");
        std::fs::write(&boot_id, "0d5f6d32-5b2e-4f3c-9c1a-6a3e2b1f9e7d\n").expect("written");
        let claims = directory.path().join("claims");
        std::fs::write(&claims, "a claim\n").expect("written");
        let named: Vec<String> = ["atomos-testd".to_owned(), claims.display().to_string()].into();
        assert_eq!(
            super::begun(&named, &boot_id, (false, false)).as_deref(),
            Some("a claim\n")
        );
        let absent: Vec<String> = [
            "atomos-testd".to_owned(),
            directory.path().join("absent").display().to_string(),
        ]
        .into();
        assert_eq!(super::begun(&absent, &boot_id, (false, false)), None);
        // None named: the build's, which no test machine here carries.
        assert_eq!(
            super::begun(&named[..1], &boot_id, (false, false)),
            std::fs::read_to_string(super::CLAIMS).ok()
        );
    }

    #[test]
    fn what_came_of_a_break_is_said_with_why_nothing_was() {
        assert_eq!(
            super::came_of("broke", "dns:x", Ok(())),
            "TESTD broke dns:x"
        );
        assert_eq!(
            super::came_of("mended", "dns:x", Err("no such claim".to_owned())),
            "TESTD mended dns:x\tno such claim"
        );
        // And answered so on the daemon's line, its standard output.
        super::reply("broke", "dns:x", Ok(()));
    }

    #[test]
    fn a_server_for_one_request_exits_as_it_answered() {
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        assert_eq!(
            exit(super::exited("serve-page", Ok(()))),
            exit(std::process::ExitCode::SUCCESS)
        );
        assert_eq!(
            exit(super::exited("serve-page", Err("no pages".to_owned()))),
            exit(std::process::ExitCode::FAILURE)
        );
    }

    #[test]
    fn a_readout_on_the_line_says_the_table_the_network_or_each_part_s_memory() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(directory.path().join("nf_conntrack_count"), "3\n").expect("written");
        std::fs::write(directory.path().join("nf_conntrack_max"), "131072\n").expect("written");
        std::fs::write(directory.path().join("meminfo"), "MemTotal: 2 kB\n").expect("written");
        std::fs::write(
            directory.path().join("slabinfo"),
            "slabinfo - version: 2.1\n# name\n",
        )
        .expect("written");
        let at = |name: &str| directory.path().join(name).to_string_lossy().into_owned();
        let (netfilter, meminfo, absent) = (at(""), at("meminfo"), at("no-zfs"));
        let slabinfo = at("slabinfo");
        let machine = crate::memory::Machine {
            showing: &["printf", "Id=atomos-time.service\nMemoryPeak=4\n"],
            arcstats: &absent,
            meminfo: &meminfo,
            slabinfo: &slabinfo,
            root: &absent,
            groups: &absent,
        };
        let network = crate::network_state::Network {
            netfilter: &netfilter,
            ruleset: &["printf", "table inet atomos {\n}\n"],
            neighbours: &["printf", ""],
        };
        let read_out = |readout| super::read_out(readout, (&network, &machine));
        assert_eq!(
            read_out(crate::asked::ReadOut::Tracked),
            "TESTD tracked 3 131072"
        );
        assert_eq!(
            read_out(crate::asked::ReadOut::Network),
            "TESTD network tracked 3 131072\nTESTD network ruleset\ttable inet atomos {\n\
             TESTD network ruleset\t}\nTESTD network done"
        );
        // A root that says no memory blocks: said, and the rest read.
        let memory = read_out(crate::asked::ReadOut::Memory);
        assert!(
            memory.starts_with(&format!(
                "TESTD memory failed\t{absent}/sys/devices/system/memory"
            )),
            "{memory}"
        );
        assert!(
            memory.ends_with(
                "\nTESTD memory unit atomos-time.service 4\nTESTD memory meminfo MemTotal 2048\n\
                 TESTD memory done"
            ),
            "{memory}"
        );
    }
}
