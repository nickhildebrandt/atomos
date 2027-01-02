// SPDX-License-Identifier: Apache-2.0

//! The endpoint's command line, `atomos-backup-endpoint`: `serve`, for a
//! connection its socket accepted, and `ask MACHINE REQUEST...`, for a
//! program of the backup's, read by its tree in `atomos-arguments`' model
//! before anything starts (the owner, 2026-12-23, D-20261223-0659-4), so
//! that `--help` and `--version` are answered as every program of atomos
//! answers them and any other command line is refused in GNU's words with
//! the usage status. The request's words are read after, by the backup's
//! one grammar (`atomos_backup_endpoint_interface::Request::read`), which
//! the tree does not know: one it refuses ends the run as a refused
//! request does ([`REFUSED`]). systemd is to start `serve` for each
//! connection its socket accepts, and the backup's programs `ask`, once
//! the machines' pull and fetch are ported onto the endpoint (M10.46):
//! until then no image lays it.

use atomos_arguments::{
    Argument, Arity, Command, Exit, FAILURE, Kind, Operand, Program, SUCCESS, USAGE,
};

/// The endpoint's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// A request refused: by the backup's grammar before anything is reached,
/// or by the endpoint asked.
pub static REFUSED: Exit = Exit {
    status: 3,
    meaning: "refused: the request is none of the backup's grammar, or the endpoint asked \
              refused it",
};

/// What a run ends with: served, or given what it asked whole; failed,
/// said; its command line refused; or its request refused.
static EXITS: [&Exit; 4] = [&SUCCESS, &FAILURE, &USAGE, &REFUSED];

/// The place of the machine among `ask`'s operands.
pub const MACHINE: usize = 0;

/// The place of the request's first word among `ask`'s operands.
pub const REQUEST: usize = 1;

/// `serve`: the connection on standard input served.
pub static SERVE: Command = Command {
    description: "Serves the one connection systemd accepted, handed as its standard input: \
                  mutual TLS completed, the machine the handshake names held to its own \
                  share of the connections and to its own address, its one request read by \
                  the backup's one grammar and answered in the scope its settings admit it \
                  for. What it says goes to the journal.",
    exits: &[&SUCCESS, &FAILURE, &USAGE],
    ..Command::named("serve", "Serve the connection a socket accepted")
};

/// `ask MACHINE REQUEST...`: a request asked of a machine's endpoint.
pub static ASK: Command = Command {
    description: "Asks the endpoint of the machine named the request its words make, over \
                  mutual TLS, by the key the image names for it and a certificate the \
                  unit's own key issues for the connection, and writes what it is given to \
                  standard output -- a list once the backup's one reader took it whole.",
    operands: &[
        Operand::new(
            Argument::new("MACHINE", Kind::Text),
            Arity::One,
            "the machine whose endpoint is asked, by its name in the settings this machine \
             reaches endpoints by",
        ),
        Operand::new(
            Argument::new("REQUEST", Kind::Text),
            Arity::Some,
            "the request's words, as the backup's grammar reads them: list, send \
             POOL/DATASET SNAPSHOT [GUID], send VOLUME SNAPSHOT [GUID], or resume SNAPSHOT \
             GUID GUID|- OBJECT OFFSET",
        ),
    ],
    exits: &EXITS,
    ..Command::named("ask", "Ask a machine's backup endpoint")
};

/// The program.
static ROOT: Command = Command {
    description: "The backup's endpoint (Q-454), which a hub pulls a machine's backups through \
                  and a machine fetches its own back through, over atomos's mutual TLS, and \
                  the one client of it.",
    commands: &[&SERVE, &ASK],
    exits: &EXITS,
    ..Command::named(
        "atomos-backup-endpoint",
        "Serve or ask the backup's endpoint",
    )
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{ASK, COMMAND_LINE, MACHINE, REQUEST, SERVE};

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17, REQ-BACKUP-216. Technique: partition -- each
    /// command with what it takes, and each without it or with more.
    /// Oracle: specification (the tree; GNU's refusals).
    #[test]
    fn it_reads_serve_and_ask_and_refuses_any_other_command_line() {
        let serve = started(&COMMAND_LINE, &["serve"]).expect("read by the tree");
        assert!(std::ptr::eq(serve.command(), &raw const SERVE));
        let ask = started(
            &COMMAND_LINE,
            &["ask", "files", "send", "data/srv", "atomos-x"],
        )
        .expect("read by the tree");
        assert!(std::ptr::eq(ask.command(), &raw const ASK));
        assert_eq!(ask.operand::<String>(MACHINE).expect("read"), ["files"]);
        assert_eq!(
            ask.operand::<String>(REQUEST).expect("read"),
            ["send", "data/srv", "atomos-x"]
        );
        for refused in [
            &["listen"][..],
            &[],
            &["serve", "now"],
            &["ask", "files"],
            &["ask"],
        ] {
            assert!(started(&COMMAND_LINE, refused).is_err(), "{refused:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition (every start line the
    /// modules write of it, read in their golden copies, and the files
    /// that hold them). Oracle: specification (the tree, by which the
    /// program reads its words) -- none yet: no image lays the endpoint
    /// until the machines' pull and fetch are ported onto it (M10.46; the
    /// coordinator's ruling of 2027-01-01), and its socket's unit comes
    /// with them.
    #[test]
    fn every_start_line_the_modules_write_is_read_by_the_tree() {
        let read = atomos_testkit::command_line::unread_shipped(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(read.unread, Vec::<String>::new());
        assert_eq!(read.places, Vec::<String>::new());
    }
}
