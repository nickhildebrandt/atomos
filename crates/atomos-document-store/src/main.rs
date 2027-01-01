// SPDX-License-Identifier: Apache-2.0

//! `atomos-document-store`: atomos's own document store (decision 0334),
//! the person's service that owns `org.freedesktop.portal.Documents` on
//! the session's bus, started when an app or a portal first asks for it.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use atomos_dbus::address::{self, Bus};
use atomos_dbus::connection::{self, Connection};
use atomos_document_store::service::{self, NAME, PATIENCE, Places, Store};
use atomos_document_store::view::VALID;
use atomos_document_store::{mount, say};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::document_store::DOCUMENT_STORE_ENDED;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};

/// `RequestName`'s `DO_NOT_QUEUE`: the name now, or not at all.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer for the name's new owner.
const PRIMARY_OWNER: u32 = 1;

atomos_error::error! {
    /// Why the store ended, or never began.
    #[derive(Debug)]
    enum Stopped {
        /// The session's bus is not named ([`address::of`]).
        #[error("the session's bus is not named")]
        Unnamed(#[source] address::Unnamed),
        /// The person's runtime directory is not named: its variable is not
        /// set.
        #[error("XDG_RUNTIME_DIR is not set")]
        RuntimeDirectory,
        /// The store's own namespaces could not be entered.
        #[error("no view can be mounted")]
        Namespaces(#[source] mount::Error),
        /// The bus could not be reached.
        #[error("the session's bus could not be reached")]
        Bus(#[source] connection::Error),
        /// The name could not be asked for.
        #[error("{NAME} could not be taken")]
        Name(#[source] connection::Error),
        /// Another program holds the name.
        #[error("{NAME} is held by another program")]
        Held,
        /// Serving failed.
        #[error("the store stopped")]
        Served(#[source] service::Error),
    }
}

fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    match run(journal) {
        Ok(()) => ExitCode::SUCCESS,
        Err(stopped) => {
            say(
                journal,
                Priority::Error,
                &DOCUMENT_STORE_ENDED,
                said(&stopped),
            );
            ExitCode::FAILURE
        }
    }
}

/// The store, served until the bus closes it.
fn run(journal: &mut dyn atomos_journal::Journal) -> Result<(), Stopped> {
    let address = address::of_the_process(Bus::Session).map_err(Stopped::Unnamed)?;
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").ok_or(Stopped::RuntimeDirectory)?;
    let places = Places {
        uid: atomos_syscall::process::getuid().as_raw(),
        gid: atomos_syscall::process::getgid().as_raw(),
        runtime: PathBuf::from(runtime),
        processes: PathBuf::from("/proc"),
    };
    // Each document's directory and each view's device is a descriptor:
    // as many as the service may have (systemd's hard limit, 524288). Kept
    // where it cannot be raised: the store's own bounds hold either way.
    let _ = getrlimit(Resource::Nofile).and_then(|limit| {
        let raised = Rlimit {
            current: limit.maximum,
            maximum: limit.maximum,
        };
        setrlimit(Resource::Nofile, raised)
    });
    // Before any thread, which the kernel requires of a user namespace.
    mount::enter(places.uid, places.gid).map_err(Stopped::Namespaces)?;
    let mut connection = Connection::open(&address, PATIENCE).map_err(Stopped::Bus)?;
    let answer = connection
        .request_name(NAME, DO_NOT_QUEUE, PATIENCE)
        .map_err(Stopped::Name)?;
    if answer != PRIMARY_OWNER {
        return Err(Stopped::Held);
    }
    Store::new(places, VALID)
        .serve(&mut connection, journal)
        .map_err(Stopped::Served)
}
