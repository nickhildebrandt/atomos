// SPDX-License-Identifier: Apache-2.0

//! The stand-ins of the tests of a machine: a machine whose QEMU is a
//! process of the test's own and what it said, a stand-in of QEMU's VNC
//! server for its screen, and what the tests read of them -- and the tests
//! of the screen read through that stand-in. The stand-ins that accept a
//! connection of their own, QMP's and a broker's, stay with the tests of
//! the machine (`qemu/tests.rs`).

use std::io::Write as _;
use std::path::Path;

use atomos_qemu::machine;
use atomos_qemu::verdict::Verdict;

use crate::qemu::Machine;

/// A machine whose QEMU is `guest`, that said `said` on its console -- and
/// in its daemon's transcript each daemon's line of it, from its `TESTD `
/// on: the last one, where it has not ended, a record begun.
pub(super) fn having_said(
    workspace: &std::path::Path,
    said: &str,
    guest: std::process::Child,
) -> Machine {
    let serial = workspace.join("serial.log");
    std::fs::write(&serial, said).expect("what it said");
    let transcript = workspace.join(crate::qemu::TRANSCRIPT);
    std::fs::write(&transcript, "").expect("its transcript");
    for line in said.split_inclusive('\n') {
        let Some(at) = line.find(crate::qemu::DAEMON) else {
            continue;
        };
        if let Some(whole) = line[at..].strip_suffix('\n') {
            super::transcribed(&transcript, &format!("{whole}\n"));
        } else {
            // Begun: a head that says more than has come.
            let number = super::records_in(&transcript) + 1;
            let begun = &line[at..];
            atomos_append::Log::open(&transcript)
                .and_then(|mut log| {
                    log.append(format!("{number} {} {begun}", begun.len() + 1).as_bytes())
                })
                .expect("begun");
        }
    }
    // Read on the harness's line, its own line beside it, asked on the
    // line to its daemon, as a machine of a test image is, its screen
    // drawn on vgem's node.
    let described = machine::Machine {
        ports: vec![super::asked(workspace)],
        ..crate::qemu::drawn_on(
            crate::qemu::described_with_a_harness_line(workspace),
            &[vgem_s()],
        )
        .expect("drawn on vgem's node")
    };
    let launched = atomos_qemu::launch::Launched::adopted(
        guest,
        &described,
        &workspace.join(crate::qemu::QEMU_LOG),
    )
    .expect("adopted");
    Machine {
        monitors: None,
        launched,
        transcript: crate::qemu::appended::Appended {
            file: Some(transcript),
            from: 0,
        },
        secure_boot: (Verdict::Enabled, workspace.join("enrolled.vars.fd")),
        screen: None,
        workspace: workspace.to_owned(),
        _held: (
            atomos_qemu::directory::Directory::open(workspace).expect("its directory"),
            super::nothing_reserved(),
        ),
        records: crate::qemu::Records::Console,
        provoked: None,
        excused: Vec::new(),
        journal: crate::qemu::appended::Appended {
            file: Some(workspace.join(crate::qemu::JOURNAL)),
            from: 0,
        },
    }
}

/// A machine whose QEMU still runs -- a process of the test's own that
/// sleeps, stopped as the machine is dropped -- that said `said`.
pub(in crate::qemu) fn running_having_said(workspace: &std::path::Path, said: &str) -> Machine {
    let sleeping = crate::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("it runs");
    having_said(workspace, said, sleeping)
}

/// The names of the phases on `test`'s own track of the timeline in
/// `record`, in order: what no phase names and the test whole left
/// out.
pub(super) fn phases_in(record: &Path, test: &str) -> Vec<String> {
    let written = std::fs::read_to_string(record.join("timeline.json")).expect("the timeline");
    let read: atomos_json::Value =
        atomos_json::from_str(&format!("{written}\n]")).expect("a JSON array once closed");
    let events = read.as_array().expect("an array");
    let track = events
        .iter()
        .find(|event| event["ph"] == "M" && event["args"]["name"] == test)
        .map(|event| event["tid"].clone())
        .expect("the test's track");
    events
        .iter()
        .filter(|event| event["ph"] == "X" && event["tid"] == track)
        .filter(|event| event["cat"] != "other" && event["cat"] != "route")
        .map(|event| {
            format!(
                "{}: {}",
                event["cat"].as_str().expect("a phase"),
                event["name"].as_str().expect("a name")
            )
        })
        .collect()
}

/// What a test failed saying, a panic's message.
pub(in crate::qemu) fn failed_saying<T: std::fmt::Debug>(test: impl FnOnce() -> T) -> String {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test))
        .expect_err("the wait failed the test");
    payload
        .downcast_ref::<String>()
        .cloned()
        .expect("a message of words")
}

/// A kernel's start as a machine's console shows it: its banner, its
/// verdict of Secure Boot, `found` -- `enabled` or `disabled` -- and the
/// audit subsystem's first record. What every boot says before its own
/// lines, which a machine is held to as it is read (decisions 0063 and
/// 0102) and as it is dropped (roadmap M4.97).
pub(in crate::qemu) fn kernel_started(found: &str) -> String {
    format!(
        "[    0.000000] Linux version 6.12.48+deb13-amd64\n\
         [    0.000000] Secure boot {found}\n\
         [    0.512345] audit: type=2000 audit(1798123975.738:1): state=initialized \
         audit_enabled=0 res=1\n"
    )
}

/// What `machine` tells QEMU, one argument a line, held to the golden
/// copy `case` in `tests/golden/machine/`; `ATOMOS_BLESS=1` writes it
/// again, for its diff to be read. What each copy changed of the command
/// lines before the description is in that directory's README.
#[track_caller]
pub(super) fn golden(case: &str, machine: &atomos_qemu::machine::Machine) {
    // Drawn on vgem's node where its screen draws in 3D, as a machine
    // started on a host with vgem at `renderD128` is.
    let vgem = atomos_qemu::render::RenderNode {
        path: std::path::PathBuf::from("/dev/dri/renderD128"),
        driver: atomos_qemu::render::VGEM.to_owned(),
    };
    let mut written = crate::qemu::drawn_on(machine.clone(), &[vgem])
        .expect("a host with vgem")
        .arguments()
        .expect("a machine QEMU can be told of")
        .join("\n");
    written.push('\n');
    crate::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/machine")
            .join(case),
        written,
    );
}

/// vgem's render node as a host lists it, which a test's machine whose
/// screen draws in 3D is drawn on ([`crate::qemu::drawn_on`]): named here, so
/// that what a test tells QEMU does not hang on the host that runs it.
pub(super) fn vgem_s() -> atomos_qemu::render::RenderNode {
    atomos_qemu::render::RenderNode {
        path: Path::new("/dev/dri/renderD128").to_owned(),
        driver: atomos_qemu::render::VGEM.to_owned(),
    }
}

/// [`crate::qemu::described`] as [`Machine::start`] tells it, drawn on
/// [`vgem_s`] node.
pub(super) fn described(workspace: &Path) -> machine::Machine {
    crate::qemu::drawn_on(crate::qemu::described(workspace), &[vgem_s()])
        .expect("drawn on vgem's node")
}

/// A machine whose screen is a stand-in of QEMU's VNC server, `first`
/// whole and then each of `changes` -- the frame it leaves and the tile it
/// sends -- one for each request of what changed, as QEMU answers: a
/// request for the whole screen answered with the frame as it stands, one
/// for a change answered with the next change, or not at all once there is
/// none, the connection kept open until the machine is dropped. `changes`
/// may never end: a screen that never stands still.
pub(super) fn shown_by_a_stand_in<Changes>(
    workspace: &std::path::Path,
    first: crate::screen::Picture,
    changes: Changes,
) -> (Machine, std::thread::JoinHandle<()>)
where
    Changes: IntoIterator<Item = (crate::screen::Picture, crate::rfb::tests::Tile)>,
    Changes::IntoIter: Send + 'static,
{
    use std::io::Read as _;

    use crate::rfb::tests::{greet, written};

    let mut machine = running_having_said(workspace, "");
    let (client, mut server) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let size = (
        u16::try_from(first.width).expect("a width"),
        u16::try_from(first.height).expect("a height"),
    );
    let mut changes = changes.into_iter();
    let stand_in = std::thread::spawn(move || {
        greet(&mut server, size.0, size.1).expect("greeted");
        let mut now = first;
        let mut request = [0_u8; 10];
        while server.read_exact(&mut request).is_ok() {
            let sent = if request[1] == 0 {
                written(&now, &[(0, 0, size.0, size.1)])
            } else if let Some((next, tile)) = changes.next() {
                now = next;
                written(&now, &[tile])
            } else {
                continue;
            };
            if server.write_all(&sent).is_err() {
                break;
            }
        }
    });
    let screen = crate::rfb::Screen::over(
        client,
        &workspace.join("screen.sock"),
        crate::timeout::Timeout::Answer.duration(),
    )
    .expect("greeted");
    machine.screen = Some(std::sync::Mutex::new(screen));
    (machine, stand_in)
}

/// `picture` with its pixel at `at` (column, row) made `colour`.
pub(super) fn with_pixel(
    picture: &crate::screen::Picture,
    (column, row): (usize, usize),
    colour: [u8; 3],
) -> crate::screen::Picture {
    let mut changed = picture.clone();
    changed.pixels[row * picture.width + column] = colour;
    changed
}

#[cfg(test)]
mod tests {
    //! The tests of a machine's screen, read through the stand-in of
    //! QEMU's VNC server above.

    use std::time::Duration;

    use crate::qemu::tests::{answering, ended_at_once, ending_as_asked, failed_saying};

    /// Verifies: a test waits for a screen by the changes QEMU's VNC server
    /// sends. Technique: state transition -- the screen shown at once, after a
    /// change, and never; still at once, still where only a part not looked
    /// at changes, and never still within the patience. Oracle: the frames
    /// the stand-in sent, and the stillness asked.
    #[test]
    fn a_screen_is_waited_for_by_the_changes_its_server_sends() {
        use super::{shown_by_a_stand_in, with_pixel};
        use crate::rfb::tests::coloured;
        use crate::screen::{Waited, first_that, settled};

        let quick = Duration::from_millis(100);
        let patience = crate::timeout::Timeout::Answer.duration();
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let first = coloured(4, 2, [10, 20, 30]);
        let drawn = with_pixel(&first, (2, 1), [200, 0, 0]);

        // Shown after one change, read by the machine's own calls and waited
        // for.
        let at = temporary.path().join("first-that");
        std::fs::create_dir(&at).expect("made");
        let (machine, stand_in) =
            shown_by_a_stand_in(&at, first.clone(), vec![(drawn.clone(), (2, 1, 1, 1))]);
        let wanted = drawn.clone();
        assert_eq!(
            first_that(&machine, patience, |shown| *shown == wanted).expect("shown"),
            drawn
        );
        // The machine's own reads: the whole screen as it stands, the frame
        // kept, no change past its deadline, no pointer sent.
        assert_eq!(machine.screen().expect("the screen"), drawn);
        assert_eq!(machine.shown().expect("the frame kept"), drawn);
        assert!(
            machine
                .screen_changed(std::time::Instant::now() + quick)
                .expect("read")
                .is_none()
        );
        assert!(machine.pointer().expect("its pointer").is_none());
        // Shown at once, where the screen already shows it.
        assert_eq!(
            first_that(&machine, patience, |shown| *shown == wanted).expect("shown"),
            drawn
        );
        // Never: said with what the screen mostly is, its pictures kept.
        let never = first_that(&machine, quick, |_| false).expect_err("never shown");
        assert!(
            matches!(&never, Waited::NeverShown { commonest: ([10, 20, 30], _), kept, .. }
                if kept.contains("never-shown-00.ppm")),
            "{}",
            atomos_error::said(&never)
        );
        drop(machine);
        stand_in.join().expect("the stand-in");

        // Still where only a part not looked at changes: the change in the
        // pixel at (2, 1) left out of what is looked at.
        let at = temporary.path().join("settled");
        std::fs::create_dir(&at).expect("made");
        let (machine, stand_in) =
            shown_by_a_stand_in(&at, first.clone(), vec![(drawn.clone(), (2, 1, 1, 1))]);
        let blind = |shown: &crate::screen::Picture| with_pixel(shown, (2, 1), [0, 0, 0]);
        assert_eq!(
            settled(&machine, quick, patience, blind).expect("still"),
            drawn
        );
        drop(machine);
        stand_in.join().expect("the stand-in");

        // Never still where the part looked at changes with every update, the
        // patience three times the stillness asked: a wait that let a change
        // of the part looked at pass would be still after the first stillness.
        let at = temporary.path().join("unsettled");
        std::fs::create_dir(&at).expect("made");
        let flickering = [(drawn.clone(), (2, 1, 1, 1)), (first.clone(), (2, 1, 1, 1))];
        let (machine, stand_in) =
            shown_by_a_stand_in(&at, first.clone(), flickering.into_iter().cycle());
        let unsettled = settled(&machine, quick, quick * 3, crate::screen::Picture::clone)
            .expect_err("never still");
        assert!(
            matches!(&unsettled, Waited::Unsettled { kept, .. } if kept.contains("unsettled-00.ppm")),
            "{}",
            atomos_error::said(&unsettled)
        );
        drop(machine);
        stand_in.join().expect("the stand-in");
    }

    /// Verifies: a machine watched reads its screen's changes and its frame
    /// as the machine itself does, and a stand-in of QEMU's VNC server whose
    /// change was never read ends with the machine. Technique: scenario -- a
    /// change of 4 MiB, more than a Unix socket holds unread, asked for by a
    /// deadline already passed. Oracle: the frame of none drawn yet, black;
    /// the stand-in's end.
    #[test]
    fn a_machine_watched_reads_its_screen_and_a_change_never_read_ends_with_it() {
        use super::shown_by_a_stand_in;
        use crate::rfb::tests::coloured;

        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let first = coloured(1024, 1024, [10, 20, 30]);
        let next = coloured(1024, 1024, [30, 20, 10]);
        let (machine, stand_in) =
            shown_by_a_stand_in(temporary.path(), first, vec![(next, (0, 0, 1024, 1024))]);
        let watched = machine.watched();
        let none = watched.screen_changed(std::time::Instant::now());
        assert_eq!(none.expect("read"), None);
        let black = coloured(1024, 1024, [0; 3]);
        let shown = watched.shown().expect("the frame kept");
        assert!(shown == black, "{:?} differ", shown.differing(&black, 0));
        drop(machine);
        stand_in.join().expect("the stand-in");
    }

    /// Verifies: a machine whose QEMU ends before its screen is served, or
    /// while it is reached, starts with no screen, which the machine then says
    /// as it ended, and one whose QEMU runs and serves none says so; a
    /// machine without a screen reaches for none. Technique: partition --
    /// QEMU ended, QEMU ending as its QMP is asked, QEMU running with its QMP
    /// answered and no screen, no screen. Oracle: the screen answered, and
    /// the start's message.
    #[test]
    fn a_screen_is_served_while_qemu_runs_and_none_is_once_it_ended() {
        use atomos_qemu::launch::Launched;

        // Its QMP's sockets below the kit's short directory (§5d rule 31).
        let temporary =
            crate::shallow::directory("screen-served").expect("a directory of the test's own");
        // Each case a machine of a directory of its own, launched as far as
        // a test launches one: its QEMU a process of the test's own.
        let launched = |case: &str, qemu: std::process::Child| {
            let at = temporary.path().join(case);
            std::fs::create_dir(&at).expect("made");
            let described = super::described(&at);
            let launched = Launched::adopted(qemu, &described, &at.join("qemu.log"));
            (launched.expect("adopted"), at)
        };
        let (ended, _) = launched("ended", ended_at_once());
        assert!(crate::qemu::served(&ended).is_none());
        let sleeping = || {
            crate::run::command("sleep")
                .arg("60")
                .spawn()
                .expect("it runs")
        };
        let at = temporary.path().join("ending");
        std::fs::create_dir(&at).expect("made");
        let ending = sleeping();
        let qemu = ending_as_asked(&at.join("qmp.sock"), &ending);
        let ending = Launched::adopted(ending, &super::described(&at), &at.join("qemu.log"))
            .expect("adopted");
        assert!(crate::qemu::served(&ending).is_none());
        assert_eq!(qemu.join().expect("its QMP"), 1);
        let (running, at) = launched("running", sleeping());
        let _qemu = answering(&at.join("qmp.sock"), 1);
        let said = failed_saying(|| crate::qemu::served(&running).is_some());
        assert!(said.starts_with("its screen: "), "{said}");
        let unscreened = atomos_qemu::machine::Machine {
            display: atomos_qemu::machine::Display::None,
            ..super::described(&at)
        };
        let unscreened =
            Launched::adopted(sleeping(), &unscreened, &at.join("qemu.log")).expect("adopted");
        assert!(crate::qemu::served(&unscreened).is_none());
    }
}
