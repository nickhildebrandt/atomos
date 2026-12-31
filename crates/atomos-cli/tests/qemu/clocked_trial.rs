// SPDX-License-Identifier: Apache-2.0

//! A version on trial and how its start is judged (roadmap M9.98): the
//! version built on trial, started offline, held or with a peer that
//! answers nothing, the boot's assessment read from its console, the
//! check of the minimum's waits for the clock, and the minimum raised
//! later -- the helpers [`super`]'s tests of a version on trial and
//! [`super::networks`]' share.

use std::path::Path;
use std::time::Duration;

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    Machine, asked, bench, booted_from, card, credential, described, plain,
};
use atomos_testkit::timeout::Timeout;

use super::said::the_entry_started;
use super::{
    A_DESKTOP_S_MEMORY, A_WAIT_ENDED, COUNTED, ITS_CARD, ITS_OWN_CARD, MEMORY, RAISE_RAN,
    THE_MINIMUM_S_CHECK, THE_WAITS_SAYERS,
};
use crate::acceptance::booted::tail;
use crate::acceptance::building::{
    build_from, built_answering, enrolled_firmware, installed_count, installed_laying,
    on_what_it_needs, setup_credential, signing_keys, started_from, wire,
};
use crate::acceptance::kept::{machine_own, with_ssh_forwarded};
use crate::acceptance::pooled::as_root;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};
use crate::acceptance::vm::root_logs_in;

/// What systemd says as `systemd-bless-boot` marked the boot good: its run
/// at `boot-complete.target`, ended.
pub(super) const MARKED_GOOD: &str = "Finished systemd-bless-boot.service";

/// What systemd says as a check `boot-complete.target` requires failed for
/// good, the boot then neither marked good nor complete.
pub(super) const NOT_COMPLETE: &str = "Dependency failed for boot-complete.target";

/// Whether a start's console `said` how its boot was assessed: marked good
/// ([`MARKED_GOOD`]), or not complete ([`NOT_COMPLETE`]).
pub(super) fn assessed(said: &str) -> bool {
    let said = plain(said);
    said.contains(MARKED_GOOD) || said.contains(NOT_COMPLETE)
}

/// What [`super::SAVED_CONFIGURATION`] is given to be a desktop: a person, and a
/// desktop session for her.
pub(super) const A_DESKTOP: &str =
    "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\ndesktop:\n  users: [ada]\n";

/// The machine of `configuration` -- [`super::SAVED_CONFIGURATION`], or that
/// machine as a desktop where `desktop` ([`A_DESKTOP`]) -- of a project
/// that admits an administrator, built in `at` -- a desktop's session,
/// which opens unasked, acknowledged as the desktop's tests build it --
/// installed by atomos Setup
/// with the version before it, two days earlier, so that its minimum is
/// that version's day ([`installed_laying`]), and its version laid on trial
/// as the writer leaves an update it wrote: its system entry counted with three
/// tries, and, where `before`, a copy of it named as the version before
/// the writer ranked below it, with one try -- the entry systemd-boot
/// starts once the version on trial has spent its tries. Answers the
/// version.
pub(super) fn built_on_trial(at: &Path, configuration: &Path, shape: (bool, bool)) -> String {
    built_on_trial_laying(at, configuration, shape, &[])
}

/// [`built_on_trial`], `laid` laid over its root at boot
/// ([`installed_laying`]): a version on trial whose unit the test changes.
pub(super) fn built_on_trial_laying(
    at: &Path,
    configuration: &Path,
    (desktop, before): (bool, bool),
    laid: &[atomos_test_image::fitting::Laid],
) -> String {
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    let source = configuration.display().to_string();
    if desktop {
        crate::common::fixtures::session_acknowledged(at, "saved.atomos.yaml");
        build_from(at, &source);
    } else {
        built_answering(at, &source, (true, None), &[PASSPHRASE]);
    }
    let record = std::fs::read_to_string(at.join("image.manifest.json")).expect("the record");
    let version =
        atomos_engine::manifest::version(&record).expect("a record that names its version");
    let earlier = crate::acceptance::slots::days_before(&version, 2);
    installed_laying(at, configuration, &earlier, laid);
    let mut named = vec![(version.as_str(), "+3")];
    if before {
        named.push((earlier.as_str(), "+1"));
    }
    crate::acceptance::slots::counted(&started_from(at), &version, &named);
    version
}

/// The machine built in `at` ([`built_on_trial`]), started there from its
/// disk and its TPM as they were left, its firmware's variables made anew
/// from the enrolled ones (systemd-boot counts a version's tries in the
/// names of its entries on the disk, never in a variable): its card
/// on the network its time servers are behind with its cable pulled before
/// its first instruction -- a laptop on a train, its network not joined --
/// on the listening end of a wire, `at`'s `wire<wire>`, which no machine
/// joins, and one on the host's network, which forwards a port to its SSH; a
/// bench where `hidden`, the hypervisor hidden from it and with it its clock,
/// so that nothing it reaches sets its clock, and a virtual machine
/// otherwise, whose clock the hypervisor's sets; with a screen, a sound card
/// and the desktop's memory and processors where `desktop`. The machine,
/// and that port.
pub(super) fn started_offline(
    at: &Path,
    wire_at: usize,
    (hidden, desktop): (bool, bool),
) -> (Machine, u16) {
    let (machine, port) = started_held(at, wire_at, (hidden, desktop));
    machine.cable(0, false).expect("the cable pulled");
    let_run(&machine);
    (machine, port)
}

/// The machine built in `at` as [`started_offline`] starts it, held before
/// its first instruction, on what its image needs ([`on_what_it_needs`]: the
/// floor of one that runs the Management Plane): the machine, and the port
/// to its SSH.
pub(super) fn started_held(
    at: &Path,
    wire_at: usize,
    (hidden, desktop): (bool, bool),
) -> (Machine, u16) {
    let (vault, own) = machine_own(at, "saved");
    with_ssh_forwarded(|network| {
        let mut started = machine::Machine {
            memory: MEMORY,
            identity: if hidden {
                bench(at)
            } else {
                described(at).identity
            },
            disks: vec![booted_from(&started_from(at))],
            cards: vec![
                card(ITS_CARD.0, Some(ITS_CARD.1), wire(at, wire_at, true)),
                card(ITS_OWN_CARD.0, Some(ITS_OWN_CARD.1), network),
            ],
            // Beside its passphrase, the image's key the stand-in for atomos
            // Setup installs its vault with at the first start
            // (D-20261224-0120).
            credentials: vec![
                credential("atomos.vault", &own),
                setup_credential(at, &vault, &own),
            ],
            ports: vec![asked(at)],
            start: machine::Start::Held,
            ..described(at)
        };
        if desktop {
            started.memory = A_DESKTOP_S_MEMORY;
            started.processors = std::num::NonZeroU32::new(2).expect("two");
            started.sound = machine::Sound::Hda;
        }
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &on_what_it_needs(at, started),
        )
    })
}

/// `machine`, held before its first instruction, let run.
pub(super) fn let_run(machine: &Machine) {
    machine
        .monitor()
        .and_then(|mut monitor| monitor.execute(r#"{"execute":"cont"}"#))
        .expect("the machine let run");
}

/// The other end of `at`'s `wire<wire_at>`, held by the test: a link with a
/// peer that hears every frame and answers none -- a socket in a hotel's
/// wall whose DHCP server never answers. Its frames are read and let go,
/// so that the machine's are never held up, until the machine ends.
pub(super) fn a_silent_peer(at: &Path, wire_at: usize) -> std::thread::JoinHandle<()> {
    use std::io::Read as _;
    let machine::Network::Stream { socket, .. } = wire(at, wire_at, true) else {
        unreachable!("a wire is a stream");
    };
    let mut peer = std::os::unix::net::UnixStream::connect(&socket)
        .unwrap_or_else(|error| panic!("{}: {}", socket.display(), atomos_error::said(&error)));
    std::thread::spawn(move || {
        let mut frames = [0_u8; 4096];
        while peer.read(&mut frames).is_ok_and(|read| read > 0) {}
    })
}

/// The machine built in `at` ([`built_on_trial`]), started as
/// [`started_offline`] starts it but for its cable to its time servers,
/// plugged in on `at`'s `wire<wire_at>` to [`a_silent_peer`]: a link that
/// never answers. The machine, the port to its SSH, and the peer.
pub(super) fn started_unanswered(
    at: &Path,
    wire_at: usize,
    desktop: bool,
) -> (Machine, u16, std::thread::JoinHandle<()>) {
    let (machine, port) = started_held(at, wire_at, (true, desktop));
    let peer = a_silent_peer(at, wire_at);
    let_run(&machine);
    (machine, port, peer)
}

/// What `uplink`, the card of [`super::SAVED_CONFIGURATION`]'s network its time
/// servers are behind, says of itself, asked as root through `port` by the
/// key `root`: its carrier (`1` where it has a link) and its IPv4
/// addresses, none where no DHCP server answered it.
pub(super) fn the_uplink_s_link(port: u16, root: &Path) -> Vec<String> {
    as_root(
        port,
        root,
        "cat /sys/class/net/uplink/carrier; ip -4 -o address show dev uplink | wc -l",
    )
    .split_whitespace()
    .map(str::to_owned)
    .collect()
}

/// What a start of the machine says of itself, asked as root through `port`
/// by the key `root`: when `boot-complete.target` was reached, in
/// microseconds of the boot -- 0 where it was not -- `systemd-bless-boot`'s
/// status, the exit status of a wait of no time for the clock over the
/// time service's interface -- `atomos_config::schema::time::NOT_YET`
/// where nothing set it, never where the service would not say -- and the
/// TPM's counter as the minimum's units last read it.
pub(super) fn said_of_the_start(port: u16, root: &Path) -> Vec<String> {
    as_root(
        port,
        root,
        &format!(
            "systemctl show -P ActiveEnterTimestampMonotonic boot-complete.target; \
             /usr/lib/systemd/systemd-bless-boot status; {} >/dev/null 2>&1; echo $?; \
             {COUNTED}",
            atomos_config::schema::time::waited(0)
        ),
    )
    .split_whitespace()
    .map(str::to_owned)
    .collect()
}

/// How the minimum's check says its verdict on a version of the minimum's
/// day, the last line it says (`atomos-update floor check`): the minimum in
/// force, and the version that runs.
pub(super) const THE_CHECK_S_VERDICT: &str = "the minimum version this machine's TPM holds is of";

/// The lines a start's console `said` while [`THE_MINIMUM_S_CHECK`] ran --
/// from systemd's start of it to the check's own last line, its verdict
/// ([`THE_CHECK_S_VERDICT`]), never systemd's "Started": the console
/// writes systemd's line as systemd says it, and the check's as the
/// journal hands them on, which can be later (14 ms in a capture of
/// 2026-12-27), so a wait said in between would be missed -- that end a
/// wait for the clock ([`A_WAIT_ENDED`]), as the program that waited said
/// them ([`THE_WAITS_SAYERS`]): none where the check called no wait. None
/// as well where the check said no verdict, which
/// [`marked_good_without_waiting_for_the_clock`] refuses first.
pub(super) fn waits_of_the_check(said: &str) -> Vec<&str> {
    let started = format!("Starting {THE_MINIMUM_S_CHECK}");
    let ran: Vec<&str> = said
        .lines()
        .skip_while(|line| !line.contains(&started))
        .collect();
    let Some(verdict) = ran
        .iter()
        .position(|line| line.contains(THE_CHECK_S_VERDICT))
    else {
        return Vec::new();
    };
    ran.into_iter()
        .take(verdict)
        .filter(|line| {
            THE_WAITS_SAYERS.iter().any(|sayer| line.contains(sayer))
                && A_WAIT_ENDED.iter().any(|wait| line.contains(wait))
        })
        .collect()
}

/// That the start of `what`, whose console said `said` up to its boot's
/// assessment ([`assessed`]), was marked good while nothing had set its
/// clock, and its check of the minimum ended having called no wait for the
/// clock ([`waits_of_the_check`]) -- read from the console, so that a boot
/// that did not complete, which the updater starts again at once, still
/// says why; then, asked as root through `port` by the key `root` once
/// root logged in to `machine`, its minimum the count atomos Setup gave the
/// counter as it installed the version `installed`, raised by no clock
/// ([`said_of_the_start`]).
/// Held by what was called, never by how long the boot took
/// (CONTRIBUTING.md §5d rule 45): that moment, systemd's of
/// `boot-complete.target`, is printed, a measurement.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
pub(super) fn marked_good_without_waiting_for_the_clock(
    said: &str,
    (machine, port, root): (&Machine, u16, &Path),
    (what, installed): (&str, &str),
) {
    assert!(
        said.contains(&format!("Started {THE_MINIMUM_S_CHECK}")),
        "{what}: the check of the minimum never ended:\n{}",
        tail(said)
    );
    assert!(
        said.contains(THE_CHECK_S_VERDICT),
        "{what}: the check of the minimum said no verdict on a version of the minimum's \
         day:\n{}",
        tail(said)
    );
    let waits = waits_of_the_check(said);
    assert!(
        waits.is_empty(),
        "{what}: the check of the minimum waited for the clock, which its verdict on a version \
         of the minimum's day does not need: {waits:?}"
    );
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed with result"))
        .collect();
    assert!(
        !said.contains(NOT_COMPLETE),
        "{what}: the boot did not complete, the units failed: {failed:?}\n{}",
        tail(said)
    );
    root_logs_in(machine, port, root);
    let facts = said_of_the_start(port, root);
    eprintln!(
        "{what}: boot-complete.target reached {:?} into the boot",
        facts
            .first()
            .and_then(|moment| moment.parse().ok())
            .map(Duration::from_micros)
    );
    assert_eq!(
        facts.get(1..).unwrap_or_default(),
        [
            "good".to_owned(),
            atomos_config::schema::time::NOT_YET.to_string(),
            installed_count(installed).to_string()
        ],
        "{what}: marked good, the clock not set, the minimum the day of {installed}, \
         which atomos Setup installed"
    );
}

/// The start that follows a version's trial offline, of the machine built
/// in `at` with `version` on trial and `before` beside it
/// ([`built_on_trial`]): a virtual machine whose clock the hypervisor's
/// sets, its cable on `at`'s `wire<wire_at>` pulled, asked as root by the
/// key `root`. Holds that systemd-boot started the version's entry, not
/// the version before's, and that, once the raise ran, the version is
/// uncounted, its minimum raised to its day by the clock, the version
/// before untouched; `what` names the trial in what fails.
pub(super) fn kept_and_raised(
    at: &Path,
    (version, before): (&str, &str),
    wire_at: usize,
    what: &str,
) {
    let root = at.join("keys/ssh-root");
    let (machine, port) = started_offline(at, wire_at, (false, false));
    root_logs_in(&machine, port, &root);
    let started = the_entry_started(port, &root);
    assert_eq!(
        started,
        format!("atomos_{version}.conf"),
        "after {what} systemd-boot started {started:?}, not {version}'s system entry"
    );
    let raised = plain(
        &machine.waiting_for(RAISE_RAN, Timeout::Scenario.duration(), |said| {
            plain(said).contains(RAISE_RAN)
        }),
    );
    let built = atomos_update::floor::day_of(version).expect("a version of a day");
    let mut said: Vec<String> = as_root(
        port,
        &root,
        &format!(
            "/usr/lib/systemd/systemd-bless-boot status; {COUNTED}; ls /efi/{}",
            atomos_image::entries::ENTRIES
        ),
    )
    .split_whitespace()
    .map(str::to_owned)
    .collect();
    // The entries in byte order, whatever order `ls` lists them in.
    if let Some(listed) = said.get_mut(2..) {
        listed.sort();
    }
    assert_eq!(
        said,
        [
            "clean".to_owned(),
            atomos_version_floor::count(built.number()).to_string(),
            format!("atomos_{before}+1.conf"),
            format!("atomos_{version}-setup.conf"),
            format!("atomos_{version}.conf")
        ],
        "after {what}: uncounted, the minimum raised to {built}, the version before \
         untouched:\n{}",
        tail(&raised)
    );
}
