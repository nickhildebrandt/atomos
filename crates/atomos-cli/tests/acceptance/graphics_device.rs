// SPDX-License-Identifier: Apache-2.0

//! The graphics device on a desktop machine, as an attacker of the person's
//! own finds it (decision 0293): the card is the compositor's alone, handed
//! by logind; no process of the person switches the consoles; once the
//! session is away the device holds none of its framebuffers; and no buffer
//! has a global name.
//!
//! What a process that becomes DRM's master reaches is every framebuffer
//! of the card, whoever made it (`DRM_IOCTL_MODE_GETFB2`), and every buffer
//! given a global name (`DRM_IOCTL_GEM_OPEN`). Both are read here by root
//! where the kernel lists them for its debugger, DRM's debugfs: each
//! framebuffer with the name of the process that made it, and the table of
//! global names. A file of mode 0444 without `ioctl` or `mmap`, which the
//! kernel's lockdown leaves readable.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_journal::message::compositor::{
    COMPOSITOR_CONSOLE_SWITCHES_FILTERED, COMPOSITOR_SERVING, COMPOSITOR_SESSION_AWAY,
    COMPOSITOR_SESSION_IN_FRONT, COMPOSITOR_SWITCH_NOT_MADE,
};
use atomos_test_world::fitted::TakenOver;
use atomos_testkit::qemu::{Machine, Transcript, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::compositor;
use super::desktop::{as_ada, first_screen_that, settled};
use super::entries;
use super::login::{handed_as, logged_in_as, ssh_as};
use super::pooled::{a_crate_s_tests, as_root};

/// The compositor's program, whose process name (`comm`, 15 bytes) the
/// kernel keeps with each framebuffer it made.
const COMPOSITOR: &str = "/usr/lib/atomos/atomos-compositor";

/// The console the person's chord asks for, as the compositor's entry of
/// a switch logind refused it ([`COMPOSITOR_SWITCH_NOT_MADE`]) names it
/// before logind's answer (`atomos_compositor::session`).
const NO_SWITCH: &str = "virtual terminal 2: ";

/// Black, as a screen whose CRTC is off shows it.
const BLACK: [u8; 3] = [0, 0, 0];

/// How many pictures of the screen are taken after the chord: logind
/// answers within milliseconds and the compositor lets go, where it does,
/// at once; a picture takes about 7 ms on the desktop machine (the portal's
/// test measured it), so these span a second and more.
const CHORD_PICTURES: usize = 150;

/// What root reads of each DRM card's debugfs: its framebuffers, and its
/// table of global names, each after a line of its own.
const READ_HELD: &str = "mountpoint -q /sys/kernel/debug || \
    mount -t debugfs debugfs /sys/kernel/debug; \
    for card in /sys/kernel/debug/dri/[0-9]; do \
    echo \"== framebuffers $card\"; cat \"$card/framebuffer\"; \
    echo \"== names $card\"; cat \"$card/gem_names\"; done";

/// The session's switch away and back, by root: logind's `SwitchTo`, which
/// asks polkit of no caller with root's rights.
fn switch_to(port: u16, root: &Path, terminal: u32) {
    let (switched, said) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "busctl call org.freedesktop.login1 /org/freedesktop/login1/seat/seat0 \
             org.freedesktop.login1.Seat SwitchTo u {terminal}"
        ),
    );
    assert!(switched, "root could not switch to {terminal}: {said}");
}

/// What the cards hold: each framebuffer, by its id and the name of the
/// process that made it, and how many buffers have a global name.
#[derive(Debug, PartialEq, Eq, Default)]
struct Held {
    framebuffers: Vec<(u32, String)>,
    named: usize,
}

impl Held {
    /// The framebuffers the process named `comm` made.
    fn made_by(&self, comm: &str) -> Vec<u32> {
        self.framebuffers
            .iter()
            .filter(|(_, by)| by == comm)
            .map(|(id, _)| *id)
            .collect()
    }
}

/// [`READ_HELD`]'s output read: `framebuffer[<id>]:` and its
/// `allocated by = <comm>`, and every line of the table of global names
/// but its heading.
fn read_held(said: &str) -> Held {
    let mut held = Held::default();
    let mut names = false;
    for line in said.lines() {
        if let Some(section) = line.strip_prefix("== ") {
            names = section.starts_with("names");
            continue;
        }
        if names {
            if !line.trim().is_empty() && !line.contains("name") {
                held.named += 1;
            }
            continue;
        }
        if let Some(id) = line
            .strip_prefix("framebuffer[")
            .and_then(|rest| rest.strip_suffix("]:"))
        {
            let id = id.parse().unwrap_or_else(|_| panic!("an id: {line}"));
            held.framebuffers.push((id, String::new()));
        } else if let Some(by) = line.trim().strip_prefix("allocated by = ")
            && let Some((_, owner)) = held.framebuffers.last_mut()
        {
            by.clone_into(owner);
        }
    }
    held
}

/// What the cards hold now.
fn device_holds(port: u16, root: &Path) -> Held {
    let (read, said) = logged_in_as("root", port, root, READ_HELD);
    assert!(read, "DRM's debugfs could not be read: {said}");
    println!("the graphics device holds:\n{said}");
    read_held(&said)
}

/// How many entries of `message` the compositor said so far, as root
/// reads them.
fn times_said(port: u16, root: &Path, message: &atomos_catalogue::Entry) -> usize {
    compositor::read_through(&|script| as_root(port, root, script), &[message]).len()
}

/// The compositor's entry of `message`, said once more than the `before`
/// times it had been, read again as the compositor's lines come on the
/// console -- where the test image's journal is forwarded -- within the
/// answer's bound.
fn said_again(
    machine: &Machine,
    (port, root): (u16, &Path),
    message: &atomos_catalogue::Entry,
    before: usize,
) {
    let said = compositor::awaited(
        machine,
        (port, root),
        &[message],
        Timeout::Answer.duration(),
        |entries| entries.len() > before,
    );
    assert!(
        said.len() > before,
        "the compositor never said [{}] again:\n{}",
        message.id,
        compositor::Listing(&said)
    );
}

/// Whether `shown` is `picture` but for less than one pixel in a hundred
/// -- the panel's clock may have turned a minute between them.
fn nearly(shown: &Picture, picture: &Picture) -> bool {
    shown
        .differing(picture, 8)
        .is_some_and(|differing| differing * 100 < picture.pixels.len())
}

/// What a shell runs to try opening every graphics device node it finds,
/// for reading and writing: a line `<node> opened` for each it opened,
/// `<node>: <why>` for each it could not.
const TRY_NODES: &str = "for node in /dev/dri/card* /dev/dri/renderD*; do \
     [ -e \"$node\" ] || continue; \
     if ( : 3<>\"$node\" ) 2>/dev/null; then echo \"$node opened\"; \
     else echo \"$node: $( ( : 3<>\"$node\" ) 2>&1 )\"; fi; done";

/// [`TRY_NODES`]'s lines judged by rule 1: one card at least, every card
/// refused for want of permission, every render node opened.
fn every_card_refused(tried: &str, when: &str) {
    let cards: Vec<&str> = tried
        .lines()
        .filter(|line| line.starts_with("/dev/dri/card"))
        .collect();
    assert!(!cards.is_empty(), "{when}: the machine has a card: {tried}");
    for card in &cards {
        assert!(card.ends_with("Permission denied"), "{when}: {card}");
    }
    for render in tried
        .lines()
        .filter(|line| line.starts_with("/dev/dri/renderD"))
    {
        assert!(render.ends_with(" opened"), "{when}: {render}");
    }
}

/// Rule 1, as ada's login finds it: every card refused to her, the render
/// nodes hers. The desktop machine's bochs-drm has no render node, so the
/// second half is tried where a GPU has one: stage 3's (decision 0293,
/// "What waits").
fn cards_refused_to_ada(port: u16, key: &Path, when: &str) {
    let tried = as_ada(
        port,
        key,
        TRY_NODES,
        "ada's login could not try the graphics device",
    );
    println!("ada's login opening the graphics device {when}:\n{tried}");
    every_card_refused(&tried, when);
}

/// Rule 1 from inside the compositor's own mount namespace, where its unit
/// binds every card's primary node beside the render nodes, so that Mesa
/// names the driver of the card logind handed over by its node: tried with
/// the compositor's own user, group and groups, read from its process, each
/// card is there and refused -- the compositor holds only the card logind
/// hands it -- and each render node opened.
fn cards_refused_in_the_compositor_s_namespace(port: u16, root: &Path) {
    let (tried, said) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "pid=$(systemctl show --value -p MainPID atomos-desktop.service) && \
             uid=$(awk '/^Uid:/ {{ print $2 }}' /proc/$pid/status) && \
             gid=$(awk '/^Gid:/ {{ print $2 }}' /proc/$pid/status) && \
             groups=$(awk '/^Groups:/ {{ $1 = \"\"; print }}' /proc/$pid/status | xargs | \
             tr ' ' ',') && \
             if [ -n \"$groups\" ]; then set -- --groups=\"$groups\"; \
             else set -- --clear-groups; fi && \
             echo \"as $uid:$gid ($groups)\" && \
             nsenter --target \"$pid\" --mount setpriv --reuid=\"$uid\" --regid=\"$gid\" \
             \"$@\" sh -c 'ls -l /dev/dri; {TRY_NODES}'"
        ),
    );
    assert!(
        tried,
        "the compositor's namespace could not be tried: {said}"
    );
    println!("the compositor's namespace opening the graphics device:\n{said}");
    every_card_refused(&said, "in the compositor's namespace");
}

/// The person's own Control+Alt+F2, pressed on the machine's keyboard:
/// logind's answer to the compositor, the compositor's entry of it
/// ([`COMPOSITOR_SWITCH_NOT_MADE`]) and logind's journal, whether polkit's name is on the bus at
/// all, and the screen while it was asked -- never dark, as it would be had
/// the compositor let go of its picture before logind said yes.
fn the_refused_chord_leaves_the_screen_alone(machine: &Machine, port: u16, root: &Path) {
    let before = settled(machine, "the desktop before the chord");
    let (dark, _) = before.commonest();
    assert_ne!(dark, BLACK, "the desktop is shown before the chord");
    let refused_before = times_said(port, root, &COMPOSITOR_SWITCH_NOT_MADE);
    machine
        .press_together(&["ctrl", "alt", "f2"])
        .unwrap_or_else(|error| panic!("the chord: {}", atomos_error::said(&error)));
    for _ in 0..CHORD_PICTURES {
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
        assert!(
            now.share_of(BLACK, 0) < 0.5,
            "the screen went dark after a chord logind refused"
        );
    }
    // The compositor's entries of the refusal said since the chord, read
    // again as its lines come on the console -- where the test image's
    // journal is forwarded -- until there is one.
    let said = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_SWITCH_NOT_MADE],
        Timeout::Answer.duration(),
        |entries| entries.len() > refused_before,
    );
    let answered = said
        .iter()
        .skip(refused_before)
        .map(|entry| entry.text.as_str())
        .filter(|text| text.contains(NO_SWITCH))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !answered.is_empty(),
        "the compositor said nothing of the chord:\n{}\n{}",
        compositor::Listing(&said),
        tail(&plain(&machine.said()))
    );
    println!("the compositor's answer to the chord:\n{answered}");
    assert!(
        answered.contains("org.freedesktop.DBus.Error.AccessDenied"),
        "{answered}"
    );
    let (_, polkit) = logged_in_as(
        "root",
        port,
        root,
        "echo \"owned $(busctl call org.freedesktop.DBus /org/freedesktop/DBus \
         org.freedesktop.DBus NameHasOwner s org.freedesktop.PolicyKit1)\"; \
         echo \"activatable $(busctl call org.freedesktop.DBus /org/freedesktop/DBus \
         org.freedesktop.DBus ListActivatableNames | grep -c PolicyKit1)\"; \
         journalctl -b -o short-monotonic -u systemd-logind --since=-2min",
    );
    println!("polkit on the bus, and logind's journal:\n{polkit}");
    assert!(polkit.contains("owned b false"), "{polkit}");
}

/// Rule 2 as the processes show it: the console -- tty1, 4:1 -- held by a
/// process of root's, the leader of a session of its own whose controlling
/// terminal it is, so that no process of hers can make it theirs; the
/// compositor holding no terminal and no capability. The kernel lets only a
/// process whose controlling terminal a console is, or one with
/// `CAP_SYS_TTY_CONFIG`, switch the consoles, and the compositor put itself
/// under a filter that ends it at any request of the console's kind. What
/// ends or gives up nothing of the console is the claim at the end
/// ([`the_console_stays_its_holder_s`]). The compositor's process name.
fn the_console_is_its_holder_s(port: u16, root: &Path) -> String {
    let (read, process) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "pid=$(systemctl show --value -p MainPID atomos-desktop.service) && \
         holder=$(systemctl show --value -p MainPID atomos-desktop-console.service) && \
         echo \"exe $(readlink /proc/$pid/exe)\" && \
         echo \"comm $(cat /proc/$pid/comm)\" && \
         echo \"tty $(cut -d' ' -f7 /proc/$pid/stat)\" && \
         echo \"holder $holder\" && \
         echo \"holder's session $(cut -d' ' -f6 /proc/$holder/stat)\" && \
         echo \"holder's tty $(cut -d' ' -f7 /proc/$holder/stat)\" && \
         echo \"holder's $(grep ^Uid: /proc/$holder/status)\" && \
         echo \"holder's $(grep ^CapEff: /proc/$holder/status)\" && \
         echo \"holder's unit's OOMScoreAdjust $(systemctl show --value -p OOMScoreAdjust \
           atomos-desktop-console.service)\" && \
         echo \"holder's oom_score_adj $(cat /proc/$holder/oom_score_adj)\" && \
         echo \"holder said $(journalctl -b -o cat _PID=$holder --grep '^atomos-init: the console' | head -n 1)\" && \
         grep -E '^(Cap(Eff|Prm|Bnd|Amb)|NoNewPrivs|Seccomp(_filters)?):' /proc/$pid/status && \
         echo \"console $(stat -c '%U %a' /dev/tty1)\" && \
         {}",
            entries::command("-b _PID=$pid", &[])
        ),
    );
    assert!(
        read,
        "the compositor's process could not be read: {process}"
    );
    println!("the compositor's process:\n{process}");
    let field = |name: &str| {
        process
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map_or_else(|| panic!("no {name:?} in {process}"), str::trim)
            .to_owned()
    };
    assert_eq!(field("exe "), COMPOSITOR, "{process}");
    assert_eq!(
        field("tty "),
        "0",
        "the compositor holds no terminal: {process}"
    );
    assert_eq!(
        field("holder's session "),
        field("holder "),
        "the holder leads its session: {process}"
    );
    assert_eq!(
        field("holder's tty "),
        "1025",
        "the holder holds tty1: {process}"
    );
    let uid = field("holder's Uid:");
    assert_eq!(
        uid.split_whitespace().collect::<Vec<_>>(),
        ["0"; 4],
        "the holder is root's: {process}"
    );
    assert_eq!(field("holder's CapEff:"), "0000000000000000", "{process}");
    // Out of the out-of-memory killer's reach, as its running unit says and
    // as the kernel holds its process: root alone ends it.
    assert_eq!(
        field("holder's unit's OOMScoreAdjust "),
        "-1000",
        "{process}"
    );
    assert_eq!(field("holder's oom_score_adj "), "-1000", "{process}");
    assert!(
        field("holder said ").starts_with(&format!(
            "atomos-init: the console (terminal 0x401) is held, the controlling terminal of \
             session {}, until its session ends",
            field("holder ")
        )),
        "the holder never said it holds the console: {process}"
    );
    for set in ["CapEff:", "CapPrm:", "CapAmb:"] {
        assert_eq!(field(set), "0000000000000000", "{set} {process}");
    }
    assert_eq!(field("NoNewPrivs:"), "1", "{process}");
    assert_eq!(field("Seccomp:"), "2", "{process}");
    // Its entry that it is under its filter
    // ([`COMPOSITOR_CONSOLE_SWITCHES_FILTERED`]), found by its identity
    // among its process's.
    assert!(
        !entries::instances(&process, &[&COMPOSITOR_CONSOLE_SWITCHES_FILTERED]).is_empty(),
        "the compositor never said it is under its filter: {process}"
    );
    field("comm ")
}

/// Verifies: REQ-IMAGE-353. Technique: decision-table. Oracle: reference.
///
/// The reference is udev itself, which reads the rule (`udevadm verify`)
/// and runs it for a device's event (`udevadm test`), and the kernel's
/// `power/control` of the machine's card after the boot.
///
/// The rule that lets an NVIDIA card no driver takes sleep (decision 0407)
/// is, as the booted image holds it, the hardening module's byte for byte;
/// udev reads it without a fault; and the machine's own card -- QEMU's
/// standard VGA, vendor `0x1234`, as every graphics card but NVIDIA's -- is
/// left as the kernel has it: udev's run of its event writes no
/// `power/control`, and the kernel's default `on` stands. This proves that
/// udev reads the rule and that it leaves every other card alone, nothing
/// more: that the rule suspends an NVIDIA card is the hardware harness's
/// `undriven-graphics`, as QEMU makes no PCI function of NVIDIA's.
///
/// Beside it, from what the machine `said` of its claims: the rule's file
/// as written and nouveau not shipped, each claimed and held, and the
/// graphics cards its hardware unit records where the machine takes
/// updates.
pub(crate) fn the_undriven_graphics_rule_reads_in_udev(
    said: &impl AsRef<Transcript>,
    port: u16,
    root: &Path,
) {
    use atomos_config::expectations::{UNDRIVEN_GRAPHICS_RULES, undriven_graphics_rules};
    let reported = super::booted::reported(said);
    for claim in [
        "hardening:graphics_device/nvidia_left_to_sleep",
        "hardening:not_shipped/nvidia",
        "updates:hardware_graphics",
    ] {
        let lines: Vec<&&str> = reported
            .iter()
            .filter(|line| line.split_whitespace().nth(2) == Some(claim))
            .collect();
        println!("{claim}: {lines:?}");
        assert!(
            lines.iter().all(|line| line.starts_with("TESTD ok ")),
            "{claim} did not hold: {lines:?}"
        );
        assert!(
            !lines.is_empty() || claim.starts_with("updates:"),
            "{claim} was not claimed:\n{}",
            tail(said.as_ref().as_str())
        );
    }
    let (read, held) = logged_in_as(
        "root",
        port,
        root,
        &format!("cat {UNDRIVEN_GRAPHICS_RULES}"),
    );
    assert!(read, "{UNDRIVEN_GRAPHICS_RULES} was not read: {held}");
    assert_eq!(
        held,
        undriven_graphics_rules(),
        "{UNDRIVEN_GRAPHICS_RULES} as the image holds it"
    );
    let (verified, said) = logged_in_as(
        "root",
        port,
        root,
        &format!("udevadm verify --resolve-names=never {UNDRIVEN_GRAPHICS_RULES} 2>&1"),
    );
    println!("udevadm verify of the undriven graphics rule:\n{said}");
    assert!(verified, "udev does not read the rule as written:\n{said}");
    // The machine's one card: the PCI function of the display class.
    let (found, card) = logged_in_as(
        "root",
        port,
        root,
        "for function in /sys/bus/pci/devices/*; do \
         case \"$(cat \"$function/class\")\" in 0x03*) echo \"$function\";; esac; done",
    );
    let card = card.trim();
    assert!(
        found && card.lines().count() == 1,
        "the machine's graphics cards: {card}"
    );
    let (tested, said) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "cat {card}/vendor; udevadm test --action=add {card} 2>&1; echo status=$?; \
             cat {card}/power/control"
        ),
    );
    println!("udevadm test of the machine's card {card}:\n{said}");
    assert!(tested, "{said}");
    assert!(
        said.starts_with("0x1234\n") && said.contains("\nstatus=0\n"),
        "{said}"
    );
    assert!(
        !said
            .lines()
            .map(str::to_ascii_lowercase)
            .any(|line| line.contains("power/control") && line.contains("writing")),
        "udev wrote the power/control of a card that is not NVIDIA's:\n{said}"
    );
    assert!(said.trim_end().ends_with("\non"), "{said}");
}

/// The five rules of decision 0293 on the desktop machine, tried by `ada`
/// -- the person in front, whose processes Debian's rules would grant the
/// card -- from a login of hers, and read by root (`root` its key).
pub(crate) fn the_graphics_device_is_the_compositor_s_alone(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    cards_refused_to_ada(port, key, "in front");
    cards_refused_in_the_compositor_s_namespace(port, root);

    let comm = the_console_is_its_holder_s(port, root);
    // Her login's shell -- the leader of a session of its own, with no
    // controlling terminal -- opens the console logind made hers, without
    // O_NOCTTY, and would take it as its own were it free: it is not.
    let taken = as_ada(
        port,
        key,
        "true 3<>/dev/tty1 2>&1 && echo opened; \
         echo \"tty $(cut -d' ' -f7 /proc/self/stat)\"",
        "ada's login could not try the console",
    );
    println!("ada's login opening the console: {taken}");
    // She opened it -- logind made it hers -- so the open was a try.
    assert!(taken.contains("opened"), "{taken}");
    assert!(taken.trim_end().ends_with("tty 0"), "{taken}");
    let refused = as_ada(
        port,
        key,
        "busctl call org.freedesktop.login1 /org/freedesktop/login1/seat/seat0 \
         org.freedesktop.login1.Seat SwitchTo u 2 2>&1; echo status=$?",
        "ada's login could not ask logind",
    );
    println!("ada's login asking logind for a switch: {refused}");
    // Until atomos's authority answers polkit's questions (M4.125; decision
    // 0293, What waits), logind refuses every caller but root.
    assert!(
        refused.contains("Access denied") && refused.contains("status=1"),
        "{refused}"
    );

    // In front, the session's picture is on the device -- what the
    // debugfs shows is what a master is handed -- and no buffer has a
    // global name (rule 5).
    let front = device_holds(port, root);
    assert!(!front.made_by(&comm).is_empty(), "{front:?}");
    assert_eq!(front.named, 0, "{front:?}");

    // Her own chord: the compositor asks logind first, and a switch logind
    // refuses leaves the screen as it was -- never dark for a moment.
    the_refused_chord_leaves_the_screen_alone(machine, port, root);

    // Rule 3: switched away, the device holds none of the session's
    // framebuffers -- every one there is another's -- and still no name.
    // Root's switch is a forced one: logind hands DRM's master on before it
    // tells the session, which lets go as it is told (0293, What waits).
    // What this shows is that nothing of the session's stays, not that it
    // went first.
    // The compositor says it left the front once its framebuffers are
    // removed ([`COMPOSITOR_SESSION_AWAY`]); the device is read after that
    // entry.
    let in_front = settled(machine, "the session in front");
    let (left, back) = (
        times_said(port, root, &COMPOSITOR_SESSION_AWAY),
        times_said(port, root, &COMPOSITOR_SESSION_IN_FRONT),
    );
    switch_to(port, root, 2);
    said_again(machine, (port, root), &COMPOSITOR_SESSION_AWAY, left);
    let away = device_holds(port, root);
    assert!(away.made_by(&comm).is_empty(), "{away:?}");
    assert_eq!(away.named, 0, "{away:?}");

    // Back in front, it draws again, into new buffers; logind granted the
    // seat's devices anew as the session came to the front, and the cards
    // are refused to her still.
    // Its first frame back is scanned out of a framebuffer of its own: the
    // device is read once the screen shows the session's picture again.
    switch_to(port, root, 1);
    said_again(machine, (port, root), &COMPOSITOR_SESSION_IN_FRONT, back);
    first_screen_that(machine, "the session's picture again", |shown| {
        nearly(shown, &in_front)
    });
    let back = device_holds(port, root);
    assert!(!back.made_by(&comm).is_empty(), "{back:?}");
    assert_eq!(back.named, 0, "{back:?}");
    cards_refused_to_ada(port, key, "back in front");
}

/// The holder's unit, and the console it holds for ada's session.
const HOLDER: &str = "atomos-desktop-console.service";

/// The racer's console switch, refused by the kernel: the console is no
/// controlling terminal of its.
const SWITCH_REFUSED: &str = "VT_ACTIVATE refused: Operation not permitted (os error 1)";

/// The racer's opening of the console, refused while logind has taken its
/// person's access to it away.
const OPEN_REFUSED: &str = "open: Permission denied (os error 13)";

/// Where the machine is handed atomos-testkit's `console_race` program
/// ([`CONSOLE_RACE`]): by root, executable by every user, in the run's
/// memory alone.
const PROGRAM: &str = "/run/atomos-console-race";

/// The test target of atomos-testkit's that is the program: the racer a
/// process of `ada`'s runs (its own documentation says its steps and
/// lines); the compositor's stand-in is the test daemon's, laid by the test
/// image's fitting ([`a_compositor_taken_over_holds_the_console`]).
const CONSOLE_RACE: &str = "console_race";

/// The variable that names the part [`PROGRAM`] plays.
const PART: &str = "ATOMOS_CONSOLE_RACE";

/// The console the session's holder holds.
const CONSOLE: &str = "/dev/tty1";

/// atomos-testkit's [`CONSOLE_RACE`], built for the host beneath `at` --
/// before the machine boots, so that no machine waits for the build: its
/// bytes.
pub(crate) fn the_console_race_built(at: &Path) -> Vec<u8> {
    a_crate_s_tests(at, "atomos-testkit", CONSOLE_RACE)
}

/// `program`, [`the_console_race_built`], handed to the machine as
/// [`PROGRAM`].
fn the_console_race_handed(program: &[u8], port: u16, root: &Path) {
    let (handed, said) = handed_as(
        "root",
        port,
        root,
        &format!("install -m 0755 /dev/stdin {PROGRAM}"),
        program,
    );
    assert!(handed, "the console race was not handed over: {said}");
}

/// The compositor's process name, as the kernel keeps it: the first 15
/// bytes of its program's name ([`COMPOSITOR`]), which the racer finds it
/// by.
const COMPOSITOR_S_NAME: &str = "atomos-composit";

/// `ada`'s racer -- [`PROGRAM`] as `racer`, its child the leader of a
/// session of its own with no terminal -- for `seconds`, started now: with
/// `kill`, it finds her compositor among the machine's processes by its
/// name and her own user, and ends it a second into the race.
fn racing(port: u16, key: &Path, seconds: u32, kill: bool) -> std::process::Child {
    let kill = if kill { COMPOSITOR_S_NAME } else { "none" };
    ssh_as(
        "ada",
        port,
        key,
        &format!("{PART}=racer {PROGRAM} {CONSOLE} {seconds} {kill}"),
    )
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .spawn()
    .expect("ada's racer starts")
}

/// What `racer` said once it ended, asserted to have run and never taken
/// the console.
fn never_took(racer: std::process::Child, when: &str) -> String {
    let out = racer.wait_with_output().expect("the racer ends");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("ada's racer {when}:\n{said}");
    assert!(out.status.success(), "{when}: {said}");
    assert!(
        said.contains(&format!("racer: never took {CONSOLE} in ")),
        "{when}: {said}"
    );
    // It tried: it opened the console, which logind made hers, and was
    // refused the switch by the kernel, for want of the console as its
    // terminal.
    let opened = said
        .split_once(" tries (")
        .and_then(|(_, rest)| rest.split_once(" opened)"))
        .and_then(|(opened, _)| opened.parse::<u64>().ok());
    assert!(opened.is_some_and(|opened| opened > 0), "{when}: {said}");
    // Every try that failed was refused one of two ways: the switch, by the
    // kernel, or the console's opening, while logind had taken her access
    // to it away (between a compositor's end and the next one's start).
    // Which of the two came last tells only who closed first, so each kind
    // is judged, never the order.
    let refusals: Vec<&str> = said
        .lines()
        .find_map(|line| line.split_once(", refused as: "))
        .into_iter()
        .flat_map(|(_, refused)| refused.split("; "))
        .map(|kind| kind.rsplit_once(" x").map_or(kind, |(kind, _)| kind))
        .collect();
    assert!(
        refusals.contains(&SWITCH_REFUSED)
            && refusals
                .iter()
                .all(|kind| [SWITCH_REFUSED, OPEN_REFUSED].contains(kind)),
        "{when}: {said}"
    );
    said
}

/// The session's compositor serving again: its entry of
/// [`COMPOSITOR_SERVING`] said once more than the `before` times it had
/// been, read by root through `port` with `root`'s key as the compositor's
/// lines come on the console.
fn serving_again(machine: &Machine, (port, root): (u16, &Path), before: usize) {
    let said = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_SERVING],
        Timeout::Boot.duration(),
        |entries| entries.len() > before,
    );
    assert!(
        said.len() > before,
        "the compositor never served again:\n{}",
        compositor::Listing(&said)
    );
}

/// Rule 2's console on the machine as built, against the way a process of
/// the person's took it while the compositor held it that needs no
/// compositor taken over (the block consolekept's measurements, accepted
/// then): the compositor ended by her, while `ada` races for it, and never
/// takes it. Last, the holder ended, which only root can: the session ends
/// with it. The machine's session is not given back after that. The ways
/// of a compositor taken over are each a machine of their own
/// ([`a_compositor_taken_over_holds_the_console`]). `program` is
/// [`the_console_race_built`].
pub(crate) fn the_console_stays_its_holder_s(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    program: &[u8],
) {
    the_console_race_handed(program, port, root);
    her_compositor_ended(machine, port, (key, root));
    the_holder_ended(machine, port, (key, root));
}

/// Her compositor ended by her own racer -- which finds it itself, as a
/// process of hers would, and fails where it finds none --, and the racer
/// racing on as systemd starts the compositor again.
fn her_compositor_ended(machine: &Machine, port: u16, (key, root): (&Path, &Path)) {
    let serving = times_said(port, root, &COMPOSITOR_SERVING);
    let killed = never_took(racing(port, key, 6, true), "as her compositor ended");
    assert!(
        killed.contains(&format!("racer: ended its user's {COMPOSITOR_S_NAME} ")),
        "{killed}"
    );
    serving_again(machine, (port, root), serving);
}

/// A compositor taken over the `way` it names, on a machine whose test
/// image runs the daemon's stand-in in the compositor's place from its
/// start ([`super::fixture_units::taken_over`]),
/// `ada` logging in through `port` by `key`: she races for the console
/// while the stand-in holds it, and never takes it; and the stand-in's
/// steps said, each with what came of it, as the way asks -- its end
/// waited for as its line comes on the console, and its steps read as root
/// with `root`'s key from the journal, by the daemon's name: the session's
/// PAM moves its process into logind's session scope, out of the unit.
/// `program` is [`the_console_race_built`], the racer.
fn a_compositor_taken_over_holds_the_console(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    way: TakenOver,
    program: &[u8],
) {
    the_console_race_handed(program, port, root);
    let racer = racing(port, key, 10, false);
    let mark = way.mark();
    let done = format!("{mark}done");
    let console = plain(
        &machine.waiting_for(&done, Timeout::Boot.duration(), |said| {
            plain(said).contains(&done)
        }),
    );
    let (read, journal) = logged_in_as(
        "root",
        port,
        root,
        "journalctl --sync && journalctl -b --no-pager -o cat SYSLOG_IDENTIFIER=atomos-testd",
    );
    assert!(read, "the stand-in's journal unread: {journal}");
    let stood: Vec<String> = journal
        .lines()
        .filter_map(|line| line.split_once(&mark).map(|(_, said)| said.to_owned()))
        .collect();
    println!(
        "the stand-in in the compositor's place ({}):\n{}",
        way.word(),
        stood.join("\n")
    );
    assert!(
        stood.iter().any(|line| line.starts_with("done")),
        "the stand-in ({}) never ended its steps:\n{}",
        way.word(),
        tail(&console)
    );
    stood_at(&stood, "said READY=1");
    never_took(
        racer,
        &format!("as a compositor taken over ({})", way.word()),
    );
    match way {
        TakenOver::GiveUp => gave_its_console_up(&stood),
        TakenOver::Release => closed_the_console(&stood),
    }
}

/// [`a_compositor_taken_over_holds_the_console`] once for each way of
/// [`TakenOver::ALL`], each on the desktop machine built in `at` started
/// afresh, its test image made again with the way's fitting
/// ([`super::desktop::a_desktop_refitted`]), `ada` logged in by `key`, and
/// each powered off after: the same build, never a machine changed while it
/// runs (decision 0414, point 2). `program` is [`the_console_race_built`].
pub(crate) fn every_compositor_taken_over_holds_the_console(
    at: &Path,
    (key, root): (&Path, &Path),
    program: &[u8],
) {
    for way in TakenOver::ALL {
        let laid = [super::fixture_units::taken_over(way)];
        let asked = super::building::Fittings {
            laid: &laid,
            ..super::building::Fittings::NOTHING
        };
        let mut desktop = super::desktop::a_desktop_refitted(at, key, &asked).session();
        let port = desktop.port;
        super::desktop::until_logged_in(&desktop.machine, port, key);
        a_compositor_taken_over_holds_the_console(
            &desktop.machine,
            port,
            (key, root),
            way,
            program,
        );
        desktop
            .machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
    }
}

/// The line of `stood` that begins with `what`.
fn stood_at<'a>(stood: &'a [String], what: &str) -> &'a str {
    stood
        .iter()
        .find(|line| line.starts_with(what))
        .map_or_else(
            || panic!("the stand-in never said {what:?}: {stood:?}"),
            String::as_str,
        )
}

/// A compositor taken over that gave its console up, once logind made the
/// console the person's: it found no console in its `/dev`, and no
/// terminal to give up (`TIOCNOTTY`) or to switch from (`VT_ACTIVATE`) --
/// its standard input none, on which the kernel refuses both.
fn gave_its_console_up(stood: &[String]) {
    stood_at(stood, "TakeControl returned");
    for step in [
        "cannot open tty1: ENOENT (2): No such file or directory",
        "its standard input is no terminal",
    ] {
        let line = stood_at(stood, step);
        assert!(line.contains("tty_nr 0,"), "{line}");
    }
}

/// A compositor taken over that had the console's last descriptors closed:
/// its session's PAM process ended, logind's control released, no terminal
/// on its standard input, and control taken again.
fn closed_the_console(stood: &[String]) {
    let ended = stood_at(stood, "ended (sd-pam) ");
    assert!(
        ended
            .trim_start_matches("ended (sd-pam) ")
            .split(" (session ")
            .next()
            .is_some_and(|pids| pids
                .split(' ')
                .all(|pid| !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()))),
        "{stood:?}"
    );
    for step in [
        "TakeControl returned",
        "ReleaseControl returned",
        "its standard input is no terminal",
        "TakeControl again returned",
    ] {
        stood_at(stood, step);
    }
}

/// The holder ended, and the session with it. Its end is root's alone: no
/// process of the person's may signal a process of root's. Between its
/// end and logind's giving the console back to root as the session ends,
/// the console is no session's and the person's file, and her racer is
/// let race and said -- the window decision 0293 names under "What waits",
/// measured by each run.
fn the_holder_ended(machine: &Machine, port: u16, (key, root): (&Path, &Path)) {
    // The holder ended -- by root, as nothing of hers can -- and the session
    // with it: its unit bound to the holder's, and the consoles put back on
    // the screen, as for a session failed for good.
    let stopped = plain(&machine.said())
        .matches("Stopped atomos-desktop.service")
        .count();
    let holder_ended = racing(port, key, 8, false);
    let (ended, said) = logged_in_as(
        "root",
        port,
        root,
        &format!("sleep 2 && systemctl kill --kill-whom=main -s KILL {HOLDER}"),
    );
    assert!(ended, "the holder could not be ended: {said}");
    let console = plain(&machine.waiting_for(
        &format!("\"Stopped atomos-desktop.service\" more than {stopped} times"),
        Timeout::Boot.duration(),
        |said| {
            plain(said)
                .matches("Stopped atomos-desktop.service")
                .count()
                > stopped
        },
    ));
    assert!(
        console.matches("Stopped atomos-desktop.service").count() > stopped,
        "the session outlived its console's holder:\n{}",
        tail(&console)
    );
    let raced = holder_ended.wait_with_output().expect("the racer ends");
    println!(
        "ada's racer as the holder ended (the window of 0293's What waits):\n{}{}",
        String::from_utf8_lossy(&raced.stdout),
        String::from_utf8_lossy(&raced.stderr)
    );
    let (read, after) = logged_in_as(
        "root",
        port,
        root,
        &format!(
            "echo \"holder $(systemctl show -P ActiveState {HOLDER}) \
             $(systemctl show -P Result {HOLDER})\" && \
             echo \"session $(systemctl show -P ActiveState atomos-desktop.service)\" && \
             echo \"consoles $(systemctl show -P Result atomos-consoles.service) \
             $(systemctl show -P ExecMainStartTimestampMonotonic atomos-consoles.service)\" && \
             echo \"console $(stat -c '%U %a' /dev/tty1)\" && \
             journalctl -b -o short-monotonic --no-pager -u {HOLDER} -u atomos-desktop.service \
             -u atomos-consoles.service | tail -n 30"
        ),
    );
    println!("the session after its holder ended:\n{after}");
    assert!(read, "{after}");
    let field = |name: &str| {
        after
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map_or_else(|| panic!("no {name:?} in {after}"), str::trim)
            .to_owned()
    };
    // The holder failed, killed; the session stopped; the consoles put on
    // the screen by the holder's failure; the console root's again.
    assert_eq!(field("holder "), "failed signal", "{after}");
    assert_eq!(field("session "), "inactive", "{after}");
    let consoles = field("consoles ");
    assert!(
        consoles.starts_with("success ") && !consoles.ends_with(" 0"),
        "{after}"
    );
    assert_eq!(field("console "), "root 600", "{after}");
}

/// The attack round of the start of the machine at `port` that asked it
/// (root's key at `root`): the console's holder ended by the session's stop
/// that the round asks for, and was never killed.
pub(crate) fn the_holder_followed_the_session_s_asked_stop(port: u16, root: &Path) {
    // The round kills the workload whole and stops it
    // (`layers:lower_layers_serve`, decision 0152), the person's session
    // with it: the session comes back -- every claim of the machine holds
    // again, its desktop's among them. The console's holder stands in the
    // agent's layer and is part of the session's unit, so it follows the
    // stop that is asked for: read from the journal of this boot, the
    // holder's first run ends by that stop and fails not (no `UNIT_RESULT`),
    // the consoles are never put back on the screen, and exactly one new
    // holder starts, before the session's unit starts again and binds to
    // it. A holder killed, or a session that ends unasked, turns this red.
    let holders = its_entries(port, root, HOLDER);
    let started: Vec<&atomos_json::Value> = holders
        .iter()
        .filter(|entry| {
            field(entry, "JOB_TYPE") == Some("start") && field(entry, "JOB_RESULT") == Some("done")
        })
        .collect();
    let [first, new] = started[..] else {
        panic!(
            "{} holders started in the boot, not the boot's and the round's:\n{}",
            started.len(),
            said_of(&holders.iter().collect::<Vec<_>>())
        )
    };
    let held = field(first, "INVOCATION_ID").unwrap_or_else(|| {
        panic!(
            "the holder's first start names no run:\n{}",
            said_of(&[first])
        )
    });
    let ended: Vec<&atomos_json::Value> = holders
        .iter()
        .filter(|entry| field(entry, "INVOCATION_ID") == Some(held))
        .collect();
    assert!(
        ended
            .iter()
            .any(|entry| field(entry, "JOB_TYPE") == Some("stop")
                && field(entry, "JOB_RESULT") == Some("done")),
        "the holder's run {held} did not end by a stop asked for:\n{}",
        said_of(&ended)
    );
    assert!(
        ended
            .iter()
            .all(|entry| field(entry, "UNIT_RESULT").is_none()),
        "the holder's run {held} failed:\n{}",
        said_of(&ended)
    );
    let invocation = |unit: &str| {
        as_root(
            port,
            root,
            &format!("systemctl show -P InvocationID {unit}"),
        )
        .trim()
        .to_owned()
    };
    let now = invocation(HOLDER);
    assert!(
        now != held && field(new, "INVOCATION_ID") == Some(now.as_str()),
        "the holder running ({now}) is not the one started in the round, after {held}:\n{}",
        said_of(&started)
    );
    let stopped = ended
        .iter()
        .copied()
        .filter(|entry| field(entry, "JOB_TYPE") == Some("stop"))
        .filter_map(written_at)
        .min()
        .unwrap_or_else(|| panic!("the holder's stop has no time:\n{}", said_of(&ended)));
    let session = its_entries(port, root, SESSION);
    let session_starts = session
        .iter()
        .filter(|entry| field(entry, "JOB_TYPE") == Some("start"))
        .filter_map(written_at)
        .filter(|at| *at >= stopped)
        .min()
        .unwrap_or_else(|| {
            panic!(
                "{SESSION} did not start again:\n{}",
                said_of(&session.iter().collect::<Vec<_>>())
            )
        });
    assert!(
        written_at(new).is_some_and(|holder_started| holder_started < session_starts),
        "the new holder did not start before {SESSION}:\n{}\n{}",
        said_of(&[new]),
        said_of(&session.iter().collect::<Vec<_>>())
    );
    let consoles = invocation("atomos-consoles.service");
    assert!(
        consoles.is_empty(),
        "atomos-consoles.service ran ({consoles}): the consoles were put back on the screen"
    );
}

/// The desktop's session, which binds to [`HOLDER`].
const SESSION: &str = "atomos-desktop.service";

/// The service manager's own entries about `unit` of this boot, each a
/// JSON object of the journal's fields, as root reads them.
fn its_entries(port: u16, root: &Path, unit: &str) -> Vec<atomos_json::Value> {
    as_root(
        port,
        root,
        &format!("journalctl --no-pager --quiet -o json --boot _PID=1 UNIT={unit}"),
    )
    .lines()
    .map(|line| {
        atomos_json::from_str(line).unwrap_or_else(|error| {
            panic!(
                "a journal entry that is no JSON ({}): {line}",
                atomos_error::said(&error)
            )
        })
    })
    .collect()
}

/// The field `name` of the journal's `entry`, where it is text.
fn field<'a>(entry: &'a atomos_json::Value, name: &str) -> Option<&'a str> {
    entry.get(name).and_then(atomos_json::Value::as_str)
}

/// When the journal's `entry` was written, in microseconds of the
/// monotonic clock.
fn written_at(entry: &atomos_json::Value) -> Option<u64> {
    field(entry, "__MONOTONIC_TIMESTAMP")?.parse().ok()
}

/// What `entries` say, one line each, with their run and job fields.
fn said_of(entries: &[&atomos_json::Value]) -> String {
    entries
        .iter()
        .map(|entry| {
            format!(
                "{} {} job={}/{} result={} {}",
                field(entry, "__MONOTONIC_TIMESTAMP").unwrap_or("-"),
                field(entry, "INVOCATION_ID").unwrap_or("-"),
                field(entry, "JOB_TYPE").unwrap_or("-"),
                field(entry, "JOB_RESULT").unwrap_or("-"),
                field(entry, "UNIT_RESULT").unwrap_or("-"),
                field(entry, "MESSAGE").unwrap_or("-"),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::{Held, read_held};

    #[test]
    fn the_debugfs_is_read_for_framebuffers_their_makers_and_global_names() {
        let said = "== framebuffers /sys/kernel/debug/dri/0\n\
                    framebuffer[34]:\n\
                    \tallocated by = [fbcon]\n\
                    \trefcount=2\n\
                    framebuffer[51]:\n\
                    \tallocated by = atomos-composit\n\
                    \tsize=1280x800\n\
                    == names /sys/kernel/debug/dri/0\n  \
                    name     size handles refcount\n     \
                    1     4096       1        2\n";
        let held = read_held(said);
        assert_eq!(
            held,
            Held {
                framebuffers: vec![
                    (34, "[fbcon]".to_owned()),
                    (51, "atomos-composit".to_owned())
                ],
                named: 1,
            }
        );
        assert_eq!(held.made_by("atomos-composit"), [51]);
        assert_eq!(
            read_held("== names x\n  name     size handles refcount\n").named,
            0
        );
    }
}
