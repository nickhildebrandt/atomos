// SPDX-License-Identifier: Apache-2.0

//! The graphics device on a desktop machine, as an attacker of the person's
//! own finds it (decision 0293): the card is the compositor's alone, handed
//! by logind; no process of the person switches the consoles but through
//! logind, which atomos's authority answers -- yes to the active session,
//! no to everyone else, an inactive session among them (M4.125); once the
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

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{as_ada, first_screen_that, settled};
use super::login::logged_in_as;

/// The compositor's program, whose process name (`comm`, 15 bytes) the
/// kernel keeps with each framebuffer it made.
const COMPOSITOR: &str = "/usr/lib/atomos/atomos-compositor";

/// What the compositor says first, once it is under its filter against
/// switching the consoles (`atomos_compositor::console::REFUSED`).
const FILTERED: &str = "the consoles are switched by logind alone: ";

/// What the compositor says when logind refuses it the second console, before
/// logind's answer (`atomos_compositor::session`'s line of a switch not
/// made).
const NO_SWITCH: &str = "no switch to virtual terminal 2: ";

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

/// What the compositor says once the session has left the front, its
/// framebuffers removed (`atomos_compositor::session`).
const LEFT: &str = "the session left the front";

/// What the compositor says once the session is in front again.
const BACK: &str = "the session is in front again";

/// How many times the serial console has said `line` so far.
fn times_said(machine: &Machine, line: &str) -> usize {
    plain(&machine.said()).matches(line).count()
}

/// The compositor's `line`, said once more than the `before` times the
/// console had said it, watched for on the console -- where the test
/// image's journal is forwarded -- within the answer's bound.
fn said_again(machine: &Machine, line: &str, before: usize) {
    let said = plain(&machine.waiting_for(
        &format!("{line:?} again"),
        Timeout::Answer.duration(),
        |said| plain(said).matches(line).count() > before,
    ));
    assert!(
        said.matches(line).count() > before,
        "the compositor never said {line:?} again:\n{}",
        tail(&said)
    );
}

/// Whether `shown` is `picture` but for less than one pixel in a hundred
/// -- the panel's clock may have turned a minute between them.
fn nearly(shown: &Picture, picture: &Picture) -> bool {
    shown
        .differing(picture, 8)
        .is_some_and(|differing| differing * 100 < picture.pixels.len())
}

/// Rule 1, as ada's login finds it: every card refused to her, the render
/// nodes hers. The desktop machine's bochs-drm has no render node, so the
/// second half is tried where a GPU has one: stage 3's (decision 0293,
/// "What waits").
fn cards_refused_to_ada(port: u16, key: &Path, when: &str) {
    let tried = as_ada(
        port,
        key,
        "for node in /dev/dri/card* /dev/dri/renderD*; do \
         [ -e \"$node\" ] || continue; \
         if ( : 3<>\"$node\" ) 2>/dev/null; then echo \"$node opened\"; \
         else echo \"$node: $( ( : 3<>\"$node\" ) 2>&1 )\"; fi; done",
        "ada's login could not try the graphics device",
    );
    println!("ada's login opening the graphics device {when}:\n{tried}");
    let cards: Vec<&str> = tried
        .lines()
        .filter(|line| line.starts_with("/dev/dri/card"))
        .collect();
    assert!(!cards.is_empty(), "the machine has a card: {tried}");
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

/// The person's own Control+Alt+F2, pressed on the machine's keyboard:
/// logind's answer to the compositor, the compositor's line of it on the
/// console and logind's journal, whether polkit's name is on the bus at
/// all, and the screen while it was asked -- never dark, as it would be had
/// the compositor let go of its picture before logind said yes.
fn the_refused_chord_leaves_the_screen_alone(machine: &Machine, port: u16, root: &Path) {
    let before = settled(machine, "the desktop before the chord");
    let (dark, _) = before.commonest();
    assert_ne!(dark, BLACK, "the desktop is shown before the chord");
    let refused_before = plain(&machine.said()).matches(NO_SWITCH).count();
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
    // The compositor's lines of the refusal said since the chord, watched
    // for on the console -- where the test image's journal is forwarded --
    // until there is one.
    let said = plain(&machine.waiting_for(
        &format!("{NO_SWITCH:?} again"),
        Timeout::Answer.duration(),
        |said| plain(said).matches(NO_SWITCH).count() > refused_before,
    ));
    let answered = said
        .lines()
        .filter(|line| line.contains(NO_SWITCH))
        .skip(refused_before)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !answered.is_empty(),
        "the compositor said nothing of the chord:\n{}",
        tail(&said)
    );
    println!("the compositor's answer to the chord:\n{answered}");
    // logind asked polkit's name, the bus asked systemd to start the
    // authority, and systemd refused the start: logind answers with that
    // error, as with any but an absent polkit's, and grants nothing.
    assert!(
        answered.contains("org.freedesktop.systemd1.OnlyByDependency"),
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

/// The five rules of decision 0293 on the desktop machine, tried by `ada`
/// -- the person in front, whose processes Debian's rules would grant the
/// card -- from a login of hers, and read by root (`root` its key).
pub(crate) fn the_graphics_device_is_the_compositor_s_alone(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    cards_refused_to_ada(port, key, "in front");

    // Rule 2: the compositor holds its console as its controlling terminal
    // -- tty1, 4:1 -- so that no other process of hers can make it theirs,
    // and it holds no capability; the kernel lets only a process whose
    // controlling terminal a console is, or one with CAP_SYS_TTY_CONFIG,
    // switch the consoles, and the compositor put itself under a filter
    // that ends it at any request of the console's kind.
    let (read, process) = logged_in_as(
        "root",
        port,
        root,
        "pid=$(systemctl show --value -p MainPID atomos-desktop.service) && \
         echo \"exe $(readlink /proc/$pid/exe)\" && \
         echo \"comm $(cat /proc/$pid/comm)\" && \
         echo \"tty $(cut -d' ' -f7 /proc/$pid/stat)\" && \
         grep -E '^(Cap(Eff|Prm|Bnd|Amb)|NoNewPrivs|Seccomp(_filters)?):' /proc/$pid/status && \
         echo \"console $(stat -c '%U %a' /dev/tty1)\" && \
         echo \"said $(journalctl -b -o cat _PID=$pid --grep '^the consoles are switched' | head -n 1)\"",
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
        "1025",
        "the compositor holds tty1: {process}"
    );
    for set in ["CapEff:", "CapPrm:", "CapAmb:"] {
        assert_eq!(field(set), "0000000000000000", "{set} {process}");
    }
    assert_eq!(field("NoNewPrivs:"), "1", "{process}");
    assert_eq!(field("Seccomp:"), "2", "{process}");
    assert!(
        field("said ").starts_with(FILTERED),
        "the compositor never said it is under its filter: {process}"
    );
    let comm = field("comm ");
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
    // logind asks atomos's authority, which refuses the console switch to a
    // process of no session at a seat -- her login over SSH's -- as to
    // everyone but the active session and the login daemon (decision 0293,
    // rule 2; M4.125).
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

    // The breaker: with nobody behind polkit's name, her own chord is
    // refused, and a switch logind refuses leaves the screen as it was --
    // never dark for a moment.
    authority_refused(port, root, true);
    the_refused_chord_leaves_the_screen_alone(machine, port, root);
    authority_refused(port, root, false);

    // Rule 3: switched away by her own chord, the device holds none of the
    // session's framebuffers -- every one there is another's -- and still
    // no name. The compositor says it left the front once its framebuffers
    // are removed; the device is read after that line.
    let in_front = settled(machine, "the session in front");
    let (left, back) = (times_said(machine, LEFT), times_said(machine, BACK));
    a_desktop_s_console_switch_is_the_authority_s_to_answer(machine, port, root, left);
    let away = device_holds(port, root);
    assert!(away.made_by(&comm).is_empty(), "{away:?}");
    assert_eq!(away.named, 0, "{away:?}");
    // Behind the console she switched to, her session is the inactive one
    // at the seat: a process of it asks logind for the console back, and
    // atomos's authority refuses it (decision 0293, rule 2).
    an_inactive_session_s_switch_is_refused(port, root);

    // Back in front, it draws again, into new buffers; logind granted the
    // seat's devices anew as the session came to the front, and the cards
    // are refused to her still. Root's switch is a forced one.
    // Its first frame back is scanned out of a framebuffer of its own: the
    // device is read once the screen shows the session's picture again.
    switch_to(port, root, 1);
    said_again(machine, BACK, back);
    first_screen_that(machine, "the session's picture again", |shown| {
        nearly(shown, &in_front)
    });
    let back = device_holds(port, root);
    assert!(!back.made_by(&comm).is_empty(), "{back:?}");
    assert_eq!(back.named, 0, "{back:?}");
    cards_refused_to_ada(port, key, "back in front");
    root_checks_the_switch_for_her_processes(port, root);
}

/// Root asks the authority, as a mechanism may, whether her processes may
/// switch the console (decision 0297's dated note: root is resolved as any
/// caller, through its connection, and checks for another process): her
/// session's leader, in front again, is authorised; a process of hers in a
/// system unit, of no session, is refused (decision 0293, rule 2).
fn root_checks_the_switch_for_her_processes(port: u16, root: &Path) {
    let check = |subject: &str| {
        format!(
            "{subject} && \
             start=$(sed 's/.*) //' \"/proc/$pid/stat\" | cut -d' ' -f20) && \
             busctl call org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority \
             org.freedesktop.PolicyKit1.Authority CheckAuthorization '(sa{{sv}})sa{{ss}}us' \
             unix-process 2 pid u \"$pid\" start-time t \"$start\" \
             org.freedesktop.login1.chvt 0 0 ''"
        )
    };
    let leader = check(
        "uid=$(id -u ada) && \
         session=$(loginctl show-seat seat0 -p ActiveSession --value) && \
         [ \"$(loginctl show-session \"$session\" -p User --value)\" = \"$uid\" ] && \
         pid=$(loginctl show-session \"$session\" -p Leader --value)",
    );
    let (asked, said) = logged_in_as("root", port, root, &leader);
    println!("root's check for her session's leader:\n{said}");
    assert!(asked, "root could not ask for her session's leader: {said}");
    assert!(said.starts_with("(bba{ss}) true false"), "{said}");
    // Started as `exec`, so that systemd-run returns once `sleep` runs: a
    // simple unit's start returns at the fork, while its process is still
    // root's, and is judged so (root's own check, logind's default).
    let apart = check(
        "systemd-run --quiet --unit=ada-apart --property=Type=exec --uid=ada sleep 120 && \
         pid=$(systemctl show -p MainPID --value ada-apart.service) && [ \"$pid\" -gt 0 ]",
    );
    let (asked, said) = logged_in_as("root", port, root, &apart);
    println!("root's check for a process of hers in no session:\n{said}");
    let (stopped, stopping) = logged_in_as("root", port, root, "systemctl stop ada-apart.service");
    assert!(
        stopped,
        "her process apart could not be stopped: {stopping}"
    );
    assert!(asked, "root could not ask for her process apart: {said}");
    assert!(said.starts_with("(bba{ss}) false false"), "{said}");
}

/// atomos's authority stopped and its start refused for the run, so that
/// the bus cannot start it, where `refused`; else its start allowed again,
/// so that the bus starts it for the next check -- the breaker of
/// `authority:answers`, its very commands.
fn authority_refused(port: u16, root: &Path, refused: bool) {
    let command = if refused {
        atomos_config::expectations::authority::BREAKS
    } else {
        atomos_config::expectations::authority::MENDS
    };
    let (done, said) = logged_in_as("root", port, root, command);
    assert!(
        done,
        "the authority's start could not be refused or allowed: {said}"
    );
}

/// The authority's records of the console switch this boot, as its
/// journal holds them.
fn the_authority_s_records(port: u16, root: &Path) -> String {
    let (read, said) = logged_in_as(
        "root",
        port,
        root,
        "journalctl -b -o cat -u atomos-authority.service \
         --grep 'authorise org.freedesktop.login1.chvt'",
    );
    assert!(read, "the authority's journal could not be read: {said}");
    said
}

/// Her own Control+Alt+F2, pressed on the machine's keyboard, with atomos's
/// authority answering (the QEMU claim of roadmap M4.125, archreview-r36):
/// the compositor asks logind, logind asks the authority, which authorises
/// the active session's process as decided (decision 0293, rule 2), and the
/// session leaves the front -- `left` the times the compositor had said so
/// before. What the switch reaches today is the second console's own
/// login prompt, logind's `autovt@tty2`: a text login on a console is what
/// D-20261226-1715 takes away, which this base does not hold yet.
fn a_desktop_s_console_switch_is_the_authority_s_to_answer(
    machine: &Machine,
    port: u16,
    root: &Path,
    left: usize,
) {
    machine
        .press_together(&["ctrl", "alt", "f2"])
        .unwrap_or_else(|error| panic!("the chord: {}", atomos_error::said(&error)));
    said_again(machine, LEFT, left);
    let (read, active) = logged_in_as("root", port, root, "cat /sys/class/tty/tty0/active");
    assert!(read, "the active console could not be read: {active}");
    println!("the console in front after her chord: {active}");
    assert_eq!(active.trim(), "tty2", "{active}");
    let records = the_authority_s_records(port, root);
    println!("the authority's records of the console switch:\n{records}");
    assert!(
        records
            .lines()
            .any(|line| line.starts_with("access: ada (uid ")
                && line.ends_with(" authorise org.freedesktop.login1.chvt: allow (project)")),
        "{records}"
    );
}

/// A process of her session, now behind the second console, asks logind
/// for the first: root places its own shell in her session's scope and
/// runs `busctl` there as her, so that the caller is her session's as the
/// kernel and logind name it. Refused, and recorded so.
fn an_inactive_session_s_switch_is_refused(port: u16, root: &Path) {
    let (asked, said) = logged_in_as(
        "root",
        port,
        root,
        "uid=$(id -u ada) && \
         session=$(loginctl show-seat seat0 -p Sessions --value | tr ' ' '\\n' | \
         while read -r id; do \
         [ \"$(loginctl show-session \"$id\" -p User --value)\" = \"$uid\" ] && \
         [ \"$(loginctl show-session \"$id\" -p Service --value)\" = atomos-desktop ] && \
         echo \"$id\"; done) && \
         echo \"active $(loginctl show-session \"$session\" -p Active --value)\" && \
         echo $$ > \"/sys/fs/cgroup/user.slice/user-$uid.slice/session-$session.scope/cgroup.procs\" && \
         setpriv --reuid=\"$uid\" --regid=\"$uid\" --init-groups \
         busctl call org.freedesktop.login1 /org/freedesktop/login1/seat/seat0 \
         org.freedesktop.login1.Seat SwitchTo u 1 2>&1; echo status=$?",
    );
    println!("her inactive session asking logind for the console back:\n{said}");
    assert!(asked, "her session's process could not ask: {said}");
    assert!(said.contains("active no"), "{said}");
    assert!(
        said.contains("Access denied") && said.contains("status=1"),
        "{said}"
    );
    let records = the_authority_s_records(port, root);
    assert!(
        records
            .lines()
            .any(|line| line.starts_with("access: ada (uid ")
                && line.ends_with(" authorise org.freedesktop.login1.chvt: refuse (project)")),
        "{records}"
    );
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
