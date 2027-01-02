// SPDX-License-Identifier: Apache-2.0

//! The hotplug service's command line: `atomos-hotplug serve
//! [--seat=SEAT]`, `atomos-hotplug open`, `atomos-hotplug media
//! --seat=SEAT` or `atomos-hotplug mounter`, read by its tree in
//! `atomos-arguments`' model before anything starts (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other command
//! line is refused in GNU's words with the usage status. systemd starts
//! `serve` (decision 0310), and `open` where the service failed
//! (`OnFailure=`); on a desktop it starts `media` (roadmap M22.755) and,
//! on the media service's first request, `mounter`.

use atomos_arguments::{
    Argument, Command, Exit, FAILURE, Flag, Kind, Program, Relation, SUCCESS, USAGE,
};

/// The hotplug service's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What it ends with: every gate opened; a gate that would not open, or
/// the service unable to go on; or its command line refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `--seat=SEAT`: the seat a person sits at, whose presence logind says.
pub static SEAT: Flag = Flag::long(
    "seat",
    "the seat a person sits at, whose presence logind says (seat0); without it nobody is \
     ever present",
)
.takes(Argument::new("SEAT", Kind::Text).read_as::<String>());

/// `serve`: the service.
pub static SERVE: Command = Command {
    description: "Decides which interface of each USB and Thunderbolt device gets its driver, \
                  and when, at its start and at every announcement of the kernel's, and \
                  tells systemd once it is up. It ends only where it cannot go on.",
    flags: &[&SEAT],
    exits: &[&FAILURE, &USAGE],
    ..Command::named("serve", "Decide which device gets its driver")
};

/// `open`: every gate opened.
pub static OPEN: Command = Command {
    description: "Opens every gate, so that every device gets its driver, where the service \
                  could not run; said as critical.",
    exits: &EXITS,
    ..Command::named("open", "Open every gate")
};

/// `media --seat=SEAT`: the media service.
pub static MEDIA: Command = Command {
    description: "Lists the sticks, cards and discs plugged in, and mounts those the person \
                  present at the seat brought, through its mounter, below \
                  /run/media/<person>/; tells systemd once it is up. It ends only where it \
                  cannot go on.",
    flags: &[&SEAT],
    relations: &[Relation::AtLeastOne(&[&SEAT])],
    exits: &[&FAILURE, &USAGE],
    ..Command::named("media", "Mount the media of the person present")
};

/// `mounter`: the media service's mounter.
pub static MOUNTER: Command = Command {
    description: "Mounts and unmounts what the media service asks on the socket systemd \
                  hands it, each fact of a medium found again by itself. It ends only where \
                  the socket fails.",
    exits: &[&FAILURE, &USAGE],
    ..Command::named("mounter", "Mount what the media service asks")
};

/// The program.
static ROOT: Command = Command {
    description: "The service that decides which interface of a USB device gets its driver, \
                  and when (decision 0310). systemd starts it on every machine whose kernel \
                  holds new USB devices; what it says goes to the journal.",
    commands: &[&SERVE, &OPEN, &MEDIA, &MOUNTER],
    exits: &EXITS,
    ..Command::named("atomos-hotplug", "Give new USB devices their drivers")
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, MEDIA, MOUNTER, OPEN, SEAT, SERVE};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each command, `serve`
    /// with a seat in its two GNU spellings and without one. Oracle:
    /// specification (decision 0310's start lines; `getopt_long`).
    #[test]
    fn each_command_is_read_with_its_seat() {
        let open = started(&COMMAND_LINE, &["open"]).unwrap_or_else(|why| panic!("{why}"));
        assert!(std::ptr::eq(open.command(), &raw const OPEN));
        let serving = started(&COMMAND_LINE, &["serve"]).unwrap_or_else(|why| panic!("{why}"));
        assert!(std::ptr::eq(serving.command(), &raw const SERVE));
        assert_eq!(serving.value::<String>(&SEAT), Ok(None));
        for words in [
            ["serve", "--seat", "seat0"],
            ["serve", "--seat=seat0", "--"],
        ] {
            let seated = started(&COMMAND_LINE, &words).unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(seated.command(), &raw const SERVE));
            assert_eq!(seated.value::<String>(&SEAT), Ok(Some("seat0".to_owned())));
        }
        let words = ["media", "--seat=seat0"];
        let media = started(&COMMAND_LINE, &words).unwrap_or_else(|why| panic!("{why}"));
        assert!(std::ptr::eq(media.command(), &raw const MEDIA));
        assert_eq!(media.value::<String>(&SEAT), Ok(Some("seat0".to_owned())));
        let mounter = started(&COMMAND_LINE, &["mounter"]).unwrap_or_else(|why| panic!("{why}"));
        assert!(std::ptr::eq(mounter.command(), &raw const MOUNTER));
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no command, an
    /// unknown one, a seat with no argument, a seat to `open`, an extra
    /// operand. Oracle: specification (GNU's refusals, glibc's and
    /// coreutils' words).
    #[test]
    fn a_command_line_it_does_not_take_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing command"),
            (&["close"][..], "unknown command 'close'"),
            (
                &["serve", "--seat"][..],
                "option '--seat' requires an argument",
            ),
            (
                &["open", "--seat=seat0"][..],
                "unrecognized option '--seat=seat0'",
            ),
            (&["serve", "seat0"][..], "extra operand 'seat0'"),
            (&["media"][..], "missing option '--seat'"),
            (
                &["mounter", "--seat=seat0"][..],
                "unrecognized option '--seat=seat0'",
            ),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-hotplug {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line the
    /// modules write of it, read in their golden copies, and the files
    /// that hold them: the media service's and its mounter's units).
    /// Oracle: specification (the tree, by which the program reads its
    /// words).
    #[test]
    fn every_start_line_the_modules_write_is_read_by_the_tree() {
        let read = atomos_testkit::command_line::unread_shipped(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(
            read.places,
            [
                "/etc/systemd/system/atomos-media-mounter.service",
                "/etc/systemd/system/atomos-media.service",
            ]
        );
    }
}
