// SPDX-License-Identifier: Apache-2.0

//! A device taken out of a network's VPN, refused once the router runs the
//! project's next version (02-removedpeer; D-20261229-2152-19, REQ-NET-403;
//! what `atomos vpn remove` says of itself): the router of the access
//! running, its vault opened by its hypervisor, a client outside it -- the
//! prober, standing as the world the router reaches the internet on --
//! holding the old configuration of each device the project let in, a
//! ping running over the tunnel of the one taken out; `atomos vpn remove`
//! run on the project, the next version built and pushed to the running
//! router by `atomos publish`; and, once that version starts, the device's
//! open tunnel carrying nothing more, awaited past its own next handshake,
//! and its handshake refused while the device left in joins. Its breaker:
//! a version whose project kept the device's key, pushed first, which the
//! device still joins and over whose open tunnel the echoes come back once
//! the device made its next handshake -- the claim red on it. The time
//! from the version's start to the first refused handshake is measured and
//! said, with no bound.

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_qemu::machine::{self, Display, Handed};
use atomos_test_world::answer::{Answer, Outcome, Speaker, Verdict};
use atomos_testkit::qemu::{self, Machine, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::tail;
use crate::acceptance::kept::vault_secret;
use crate::acceptance::prober::{handed, standing, the_prober_built, the_world, the_world_s_wire};
use crate::acceptance::slots::{
    AFTER_THAT, Publishing, Started, Updated, publishable, starting, until_said, updated_as,
    version_built_of, versions,
};
use crate::acceptance::slotted::{ACCESS, Fitted};
use crate::acceptance::vaulted::atomos_typed;
use crate::acceptance::vm::assembled;
use crate::common::fixtures::ACCESS_DEVICES;

/// The network of the router's own its access makes.
const NETWORK: &str = "vpn";

/// The device taken out of it by `atomos vpn remove`.
const REMOVED: &str = "sensor-hall";

/// The device left in: the access still answers a handshake once the
/// router runs the version without [`REMOVED`] -- what tells a handshake
/// refused from one nothing was there to answer.
const LEFT_IN: &str = "sensor-yard";

/// The prober's card at the other end of the wire the router reaches the
/// internet on: its `external`, its second card.
const WORLD_CARD: &str = "52:54:00:00:06:12";

/// What the prober is told it stands for, once asked one claim at a time
/// on its line, as `atomos test`'s breaking run tells it.
const UNASKED: &str = "asked a claim at a time, as the breaking run asks it\n";

/// The machines of the scenario: the router, on the memory `atomos test`
/// gives an image at least, and the prober standing as its world.
fn the_router_beside_its_world() -> Machines {
    Machines::of(1, qemu::MEMORY.max(image_at_most()), Display::OF_A_MACHINE).and(Machines::of(
        1,
        crate::acceptance::prober::MEMORY,
        Display::None,
    ))
}

/// Verifies: REQ-NET-403. Technique: scenario on a running router, with
/// its breaker. Oracle: D-20261229-2152-19 (the project's file writes the
/// devices a VPN lets in; its profiles are rolled out with the images) and
/// `atomos vpn remove`'s own words -- the routers refuse the device once
/// they run the project's next version -- against WireGuard's handshake
/// (Noise `IKpsk2`: an initiation from a key the router holds no peer of is
/// answered with nothing).
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_device_taken_out_of_the_vpn_is_refused_once_the_router_runs_the_next_version() {
    let _machines = qemu::declared(the_router_beside_its_world());
    let at = workspace();
    // The router on its disk, and the version after it: its project the
    // same, the device's key left in it -- the breaker's version.
    let update = updated_as(&at, &ACCESS);
    let first = at.join("first");
    let prober_at = at.join("prober");
    std::fs::create_dir_all(&prober_at).expect("a directory for the prober");
    the_prober_built(&prober_at);
    // Each device's configuration as the project let it in first: the
    // router's public half, and the preshared key the project's vault
    // keeps for the device -- which `atomos vpn remove` takes out of it.
    let mut prober = standing(
        &prober_at,
        &holding_the_old_configurations(&prober_at, &first),
    );
    let Started { machine, port } = update.started_beside(&at, the_world_s_wire(&prober_at));
    until_said(&machine, "TESTD summary", Timeout::Scenario.duration());
    for name in [REMOVED, LEFT_IN] {
        let (_, answer) = joined(&mut prober, name);
        assert_eq!(
            answer.verdict,
            Verdict::Ok,
            "{name} does not join the router before anything is taken out: {answer:?}"
        );
    }

    // The breaker: the version after, whose project kept the device's key,
    // pushed and started -- the device still joins, its open tunnel carries
    // the echoes again once it made its own next handshake, and the claim
    // is red.
    let kept = across(
        (&machine, &mut prober),
        || update.publishing(port),
        (&update.after, Timeout::Boot.duration()),
    );
    eprintln!("the version that kept the device's key: {kept:?}");
    assert!(
        kept.removed.verdict == Verdict::Ok && kept.came_back.is_some() && kept.let_in(),
        "the device, or its open tunnel, was refused by a version that kept its key: the claim \
         cannot tell the two apart\n{kept:?}"
    );
    // The taken round's echoes are awaited an answer's time once the
    // device left in joined: several of WireGuard's retries of an
    // unanswered handshake, every 5 s while its data goes unanswered.
    let patience = Timeout::Answer.duration();

    // The device taken out by the administrator, as a person takes it out,
    // while the router runs; the next version built from the project so
    // changed, and pushed to it.
    let said = atomos_typed(
        &[
            "--yes".as_ref(),
            "vpn".as_ref(),
            "remove".as_ref(),
            REMOVED.as_ref(),
            "--network".as_ref(),
            NETWORK.as_ref(),
            "-p".as_ref(),
            update.second.as_os_str(),
        ],
        &[crate::acceptance::vaulted::PASSPHRASE],
    );
    assert!(said.contains("Device removed"), "{said}");
    let next = next_version(&update);
    let taken = across(
        (&machine, &mut prober),
        || update.publishing(port),
        (&next, patience),
    );
    eprintln!("the version the device was taken out of: {taken:?}");
    assert!(
        !taken.let_in() && taken.came_back.is_none() && taken.refused(),
        "{REMOVED} got in through the version it was taken out of, or was not refused a \
         handshake:\n{taken:?}"
    );
    // Measured and said, with no bound: how long after the version started
    // the device was refused -- from the moment the access answered the
    // device left in at the latest, its own handshakes meanwhile unanswered
    // while its open tunnel was awaited, and the one the prober asked after
    // that answered by nothing.
    let kept_back = kept.came_back.as_ref().map_or_else(
        || "no echo".to_owned(),
        |back| {
            format!(
                "echo {} between {:.1} s and {:.1} s after its start",
                back.number,
                back.answered.0.as_secs_f64(),
                back.answered.1.as_secs_f64()
            )
        },
    );
    eprintln!(
        "{NETWORK}/{REMOVED} taken out: the version {next} started; {LEFT_IN} joined again \
         {:.1} s after, asked from {:.1} s, from when {REMOVED} is refused at the latest; of {} \
         echoes over its open tunnel, {} answered before the start and none after, awaited \
         {:.1} s once {LEFT_IN} joined -- where the version that kept its key answered \
         {kept_back}; {REMOVED}'s handshake asked {:.1} s after the start, answered by nothing",
        taken.back.1.as_secs_f64(),
        taken.back.0.as_secs_f64(),
        taken.sent,
        taken.before,
        patience.as_secs_f64(),
        taken.removed_asked.as_secs_f64(),
    );
    drop(machine);
    drop(prober);
}

/// The prober standing as the world of the router built in `first` --
/// `the_world` on its `external` -- handed the claim that each device of
/// [`ACCESS_DEVICES`] joins, asked one at a time on its line, and each
/// device's configuration as the project let it in ([`old_configurations`]):
/// a client outside the router that holds them.
fn holding_the_old_configurations(prober_at: &Path, first: &Path) -> machine::Machine {
    use atomos_config::expectations::{derive, wire};
    let machine_file = first.join(ACCESS.file_name());
    let config = assembled(&machine_file);
    let claims: Vec<_> = derive(&config)
        .into_iter()
        .filter(|claim| {
            claim
                .id
                .starts_with(&format!("wireguard:joined/{NETWORK}/"))
        })
        .collect();
    assert_eq!(
        claims.len(),
        ACCESS_DEVICES.len(),
        "a claim that each device joins: {:?}",
        claims.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
    let mut described = the_world(prober_at, &machine_file, ("external", WORLD_CARD));
    described.handed.retain(|file| file.name != "claims");
    described.handed.extend(
        [
            ("claims", wire::write(&claims)),
            ("devices", old_configurations(first, &config)),
            ("unasked", UNASKED.to_owned()),
        ]
        .map(|(name, text)| Handed {
            name: name.to_owned(),
            file: handed(prober_at, name, &text),
        }),
    );
    described.ports = vec![qemu::asked(prober_at)];
    described
}

/// Each device of [`ACCESS_DEVICES`] as the prober is handed it, a line
/// each, as `atomos test` hands a device of the test world's (Q-251): its
/// network, its name, its address, the private half of the test world's
/// pair for it, the router's public half as the build of `first` kept it
/// beside the project's keys, the port its access listens on in `config`,
/// everything through the tunnel, and the preshared key the project's
/// vault keeps for it now.
fn old_configurations(first: &Path, config: &atomos_config::schema::Config) -> String {
    use std::fmt::Write as _;

    use atomos_config::expectations::wire;
    let world = wire::world_read(&wire::world(config)).expect("the router's world");
    let tunnel = world
        .tunnels
        .iter()
        .find(|tunnel| tunnel.network == NETWORK)
        .expect("the router's access to the VPN");
    let server = std::fs::read_to_string(
        first
            .join("atomos.project.keys")
            .join(format!("wireguard-{NETWORK}.pub")),
    )
    .expect("the router's public half, as the build kept it");
    let mut lines = String::new();
    for (name, address) in ACCESS_DEVICES {
        let pair = atomos_cryptography::wireguard::Pair::the_test_world_s(NETWORK, name)
            .expect("the test world's pair for the device");
        let preshared = vault_secret(
            first,
            &atomos_config::schema::wireguard::preshared_entry(NETWORK, name),
        );
        let _ = writeln!(
            lines,
            "{NETWORK}\t{name}\t{address}\t{}\t{}\t{}\t0.0.0.0/0\t{}",
            pair.private().expose_secret(),
            server.trim(),
            tunnel.port,
            preshared.trim()
        );
    }
    lines
}

/// The version after the one `update` pushed, built from its project as
/// the administrator left it, and made ready to publish: its version. The
/// disk the build before laid there, which nothing reads once its version
/// was pushed, is taken away first: a build of a virtual machine lays its
/// own, and holds that nothing lay there before it.
fn next_version(update: &Updated) -> String {
    let disk = crate::acceptance::building::output(&update.second, "img");
    std::fs::remove_file(&disk)
        .unwrap_or_else(|why| panic!("{}, the disk before: {why}", disk.display()));
    let [_, _, later] = versions();
    let (tested, version) = version_built_of(
        (&ACCESS, &update.second),
        AFTER_THAT,
        (
            Fitted {
                pushed: true,
                breaking: false,
                sealed: false,
                laid_over: &[],
            },
            &later,
        ),
    );
    assert!(
        version > update.after,
        "{version} is no version after {}",
        update.after
    );
    publishable(&update.second, &tested, false);
    version
}

/// What the router did with the devices as it took a version: how long
/// after the version started the device left in joined again -- asked from,
/// and answered --, how long after it the handshake of [`REMOVED`] asked
/// then was sent, and what came of it; and what the ping over its open
/// tunnel met: how many echoes it sent, how many of those sent before the
/// version started were answered, and which of those sent after it.
#[derive(Debug)]
struct Across {
    /// How long after the version started the last ask of [`LEFT_IN`]'s
    /// handshake began, and was answered made.
    back: (Duration, Duration),
    /// The first echo over [`REMOVED`]'s open tunnel sent after the start
    /// that was answered, where one was by the end of the time awaited.
    came_back: Option<CameBack>,
    /// How long after the version started [`REMOVED`]'s handshake was
    /// asked, once [`LEFT_IN`] had joined: its initiation sent then, and
    /// again as WireGuard sends one that was not answered.
    removed_asked: Duration,
    /// What came of it.
    removed: Answer,
    /// How many echoes the ping over [`REMOVED`]'s open tunnel sent.
    sent: u32,
    /// How many of those sent before the version started were answered.
    before: usize,
    /// The numbers of those sent after it that were answered.
    after: Vec<u32>,
}

/// An echo over [`REMOVED`]'s open tunnel sent after the version started,
/// answered: its number, and when after the start it was answered, as far
/// as the test knows it -- no sooner than it was sent, the n-th echo no
/// sooner than n seconds after the flow was asked for, and no later than
/// the prober said it, which it does once it is asked, after [`LEFT_IN`]
/// joined, for an answer it may have had since the start.
#[derive(Debug)]
struct CameBack {
    /// Its number.
    number: u32,
    /// The earliest and the latest it was answered, after the start.
    answered: (Duration, Duration),
}

impl Across {
    /// Whether [`REMOVED`] got in: its handshake made, or an echo over its
    /// open tunnel answered after the version started.
    fn let_in(&self) -> bool {
        self.removed.verdict == Verdict::Ok || !self.after.is_empty()
    }

    /// Whether [`REMOVED`]'s handshake was refused as the prober says one
    /// nothing answered -- silent, no handshake made -- not a prober's
    /// fault, nor a claim it could not judge, which fail too. What the
    /// machine's host took meanwhile may be said before it.
    fn refused(&self) -> bool {
        self.removed.verdict == Verdict::Failed
            && self.removed.outcome == Some(Outcome::Silent)
            && self
                .removed
                .reason
                .contains("no handshake is made with the machine")
    }
}

/// The router and the prober as the router takes `version`, which
/// `publish` pushes: a ping kept running over [`REMOVED`]'s open tunnel
/// from before the push; once the version starts -- `atomos-init`'s line
/// of it --, [`LEFT_IN`]'s handshake asked until it is made, each ask a
/// handshake of its own; then an answer to an echo sent after the start
/// awaited for `patience` at most -- which comes once the device made its
/// own next handshake, WireGuard's after its data went unanswered, where
/// the router lets it in; then the ping stopped and read, before
/// [`REMOVED`]'s handshake is asked, once, as an ask sets the device's
/// peer anew; and the publication's end. The ping must have carried
/// echoes both ways before the push, and sent some after the start.
///
/// An echo is told sent before the version started by its number: the
/// n-th went no sooner than n seconds after the flow was asked for, and
/// one that went from then on went after the start -- and at least one
/// did, or the flow shows nothing of the version. The n-th went later
/// than that by what ping's waits of a second each ran over, which no
/// answer hides: the machine answers nothing from its restart until the
/// version starts, tens of seconds.
fn across(
    (machine, prober): (&Machine, &mut Machine),
    publish: impl FnOnce() -> Publishing,
    (version, patience): (&str, Duration),
) -> Across {
    let flow_asked = flowing(prober);
    let publishing = publish();
    let ended = starting(version);
    let _ = machine.waiting_for(
        &format!("{ended:?}"),
        Timeout::Scenario.duration() * 2,
        |said| plain(said).contains(&ended),
    );
    let started = Instant::now();
    let until = started + Timeout::Boot.duration();
    let back = loop {
        let (asked, answer) = joined(prober, LEFT_IN);
        if answer.verdict == Verdict::Ok {
            break (asked - started, started.elapsed());
        }
        assert!(
            Instant::now() < until,
            "{LEFT_IN} never joined the version {version} within {:?} of its start: {answer:?}\n{}",
            Timeout::Boot.duration(),
            tail(&plain(&machine.said()))
        );
    };
    // The last number an echo sent before the start can have.
    let last_before = u32::try_from((started - flow_asked).as_secs()).unwrap_or(u32::MAX);
    let came_back =
        an_echo_answered_again(prober, last_before.saturating_add(1), patience).map(|number| {
            let sent = flow_asked + Duration::from_secs(u64::from(number));
            CameBack {
                number,
                answered: (sent.saturating_duration_since(started), started.elapsed()),
            }
        });
    let (sent, answered) = flowed(prober);
    let (asked, removed) = joined(prober, REMOVED);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        sent > last_before.saturating_add(1),
        "the ping over {REMOVED}'s tunnel sent {sent} echoes, none of them after the version \
         {version} started"
    );
    let (before, after): (Vec<u32>, Vec<u32>) = answered
        .into_iter()
        .partition(|&number| number <= last_before);
    assert!(
        !before.is_empty(),
        "{REMOVED}'s tunnel carried nothing before the version {version} started: it was never \
         open"
    );
    Across {
        back,
        came_back,
        removed_asked: asked - started,
        removed,
        sent,
        before: before.len(),
        after,
    }
}

/// The claim that the device `name` joins the router, asked of the prober
/// once, afresh -- its peer set again, which forgets the handshake there
/// was, and something sent through it: an initiation at once, and again
/// as WireGuard sends one where none was answered. When it was asked, and
/// what the prober answered.
fn joined(prober: &mut Machine, name: &str) -> (Instant, Answer) {
    let id = format!("wireguard:joined/{NETWORK}/{name}");
    let asked = Instant::now();
    let said = prober.told(
        &format!("ask {id}"),
        |said| {
            said.lines().find_map(|line| {
                Answer::read(line)
                    .filter(|answer| answer.speaker == Speaker::Prober && answer.id == id)
                    .map(|_| line.to_owned())
            })
        },
        Timeout::Answer.duration(),
    );
    let answer = Answer::read(said.as_str()).expect("the prober's answer");
    (asked, answer)
}

/// The ping over [`REMOVED`]'s open tunnel started by the prober
/// (docs/boot/testd.md, "Asked on its line"): when it was asked for -- its
/// n-th echo sent no sooner than n seconds after.
fn flowing(prober: &mut Machine) -> Instant {
    let line = format!("TESTD probed flow {NETWORK} {REMOVED}");
    let asked = Instant::now();
    let said = prober.told(
        &format!("flow {NETWORK} {REMOVED}"),
        |said| the_prober_s_line(said, &line),
        Timeout::Answer.duration(),
    );
    assert_eq!(said.as_str(), line, "no flow over the tunnel");
    asked
}

/// The number of the first echo from `from` on over [`REMOVED`]'s open
/// tunnel answered within `patience`, as the prober awaits it, the ping
/// left running; none where none was.
fn an_echo_answered_again(prober: &mut Machine, from: u32, patience: Duration) -> Option<u32> {
    let line = format!("TESTD probed awaited {NETWORK} {REMOVED} {from}");
    let seconds = patience.as_secs() + u64::from(patience.subsec_nanos() > 0);
    let said = prober.told(
        &format!("awaited {NETWORK} {REMOVED} {from} {seconds}"),
        |said| the_prober_s_line(said, &line),
        patience + Timeout::Answer.duration(),
    );
    let number = said
        .as_str()
        .strip_prefix(&format!("{line} "))
        .unwrap_or_else(|| panic!("no answer awaited: {}", said.as_str()));
    (number != "-").then(|| number.parse().expect("the number of an echo"))
}

/// The ping over [`REMOVED`]'s open tunnel stopped by the prober: how many
/// echoes it sent, and the numbers of those answered.
fn flowed(prober: &mut Machine) -> (u32, Vec<u32>) {
    let line = format!("TESTD probed flowed {NETWORK} {REMOVED}");
    let said = prober.told(
        &format!("flowed {NETWORK} {REMOVED}"),
        |said| the_prober_s_line(said, &line),
        Timeout::Answer.duration(),
    );
    let counted = said
        .as_str()
        .strip_prefix(&format!("{line} "))
        .unwrap_or_else(|| panic!("the flow said no count: {}", said.as_str()));
    let (sent, runs) = counted.split_once(' ').expect("sent, then the answered");
    let answered = if runs == "-" {
        Vec::new()
    } else {
        runs.split(',')
            .flat_map(|run| {
                let (first, last) = run.split_once('-').expect("a run");
                first.parse::<u32>().expect("a number")..=last.parse::<u32>().expect("a number")
            })
            .collect()
    };
    (sent.parse().expect("a count"), answered)
}

/// The first whole line of `said` from `line` -- the prober's words that
/// begin it -- to its end, where there is one.
fn the_prober_s_line(said: &str, line: &str) -> Option<String> {
    said.split_inclusive('\n')
        .filter(|whole| whole.ends_with('\n'))
        .find_map(|whole| {
            let spoken = &whole[whole.find(line)?..];
            let spoken = spoken.trim_end_matches(['\r', '\n']);
            (spoken == line
                || spoken.starts_with(&format!("{line} "))
                || spoken.starts_with(&format!("{line}\t")))
            .then(|| spoken.to_owned())
        })
}
