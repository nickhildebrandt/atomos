// SPDX-License-Identifier: Apache-2.0

//! The program's commands, read by its tree ([`crate::command_line`]):
//! `serve`, and `ask <machine> <request>`.

use std::io::Write;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::Path;

use atomos_arguments::Invocation;
use atomos_backup_endpoint_interface::Request;
use atomos_cryptography::tls::revocation::Checked;
use atomos_revocation::machine::Unopened;

use crate::ask::{self, Answered};
use crate::command_line::{ASK, MACHINE, REQUEST};
use crate::journal;
use crate::serve;
use crate::store::Zfs;

/// The end of a run that served, or was given what it asked, whole.
pub const DONE: u8 = atomos_arguments::SUCCESS.status;

/// The end of a run that failed.
pub const FAILED: u8 = atomos_arguments::FAILURE.status;

/// The end of a run whose request was refused: by the backup's grammar,
/// or by the endpoint asked.
pub const REFUSED: u8 = crate::command_line::REFUSED.status;

/// The command `invocation` -- the command line its tree read -- asks for,
/// run on the machine whose files are below `root`, its credentials in
/// `credentials`, every peer's key judged by the machine's revocation
/// source `checked` its `main` made (decision 0415), an endpoint it asks
/// answering on `port` ([`atomos_backup_endpoint_interface::PORT`]) and
/// what it is given written to `out`: the run's end. A source that could
/// not be made ends the run failed, said as the command's failure: no
/// peer is taken unjudged.
#[must_use]
pub fn run(
    invocation: &Invocation,
    (root, credentials): (&Path, Option<&Path>),
    checked: Result<Checked, Unopened>,
    port: u16,
    out: &mut dyn Write,
) -> u8 {
    let asking = std::ptr::eq(invocation.command(), &raw const ASK);
    let checked = match checked {
        Ok(checked) => checked,
        Err(unopened) => {
            let unopened = atomos_error::said(&unopened);
            if asking {
                journal::ask_failed(unopened);
            } else {
                journal::endpoint_failed(unopened);
            }
            return FAILED;
        }
    };
    if asking {
        // Text operands, which the tree read: words that are no UTF-8 are
        // read as none, which names no machine and asks no request, and
        // so ends as either does.
        let machine = invocation
            .operand::<String>(MACHINE)
            .unwrap_or_default()
            .concat();
        let request = invocation
            .operand::<String>(REQUEST)
            .unwrap_or_default()
            .join(" ");
        asked(
            (root, credentials),
            (&machine, port, &request),
            checked,
            out,
        )
    } else {
        let accepted = std::io::stdin();
        served(root, credentials, checked, accepted.as_fd())
    }
}

/// The connection the process was started for, `accepted`, served, its
/// client's issuer judged as `checked` says, ZFS opened once a request is
/// read.
pub(crate) fn served(
    root: &Path,
    credentials: Option<&Path>,
    checked: Checked,
    accepted: BorrowedFd<'_>,
) -> u8 {
    let ended = serve::connection(accepted)
        .map_err(unaccepted)
        .and_then(|connection| serve::served(root, credentials, checked, opened, connection));
    match ended {
        Ok(()) => DONE,
        Err(failed) => {
            journal::endpoint_failed(&failed);
            FAILED
        }
    }
}

/// ZFS, through its own libraries.
///
/// # Errors
///
/// [`crate::Failed`] where it cannot be reached.
fn opened() -> Result<Zfs, crate::Failed> {
    atomos_zfs::Zfs::open()
        .map(Zfs)
        .map_err(|error| crate::Failed::new(format!("ZFS: {}", atomos_error::said(&error))))
}

/// The connection systemd accepted, which the process could not hold, as
/// the fault of the machine's it is.
#[expect(
    clippy::needless_pass_by_value,
    reason = "what `map_err` hands over, said: a function of its own, so that the line that \
              calls it is one the tests run"
)]
pub(crate) fn unaccepted(error: std::io::Error) -> crate::Failed {
    crate::Failed::new(format!(
        "the connection systemd accepted: {}",
        atomos_error::said(&error)
    ))
}

/// `asked` of `machine`'s endpoint on `port`, its key judged as `checked`
/// says, what it gives written to `out`.
fn asked(
    (root, credentials): (&Path, Option<&Path>),
    (machine, port, asked): (&str, u16, &str),
    checked: Checked,
    out: &mut dyn Write,
) -> u8 {
    let request = match Request::read(asked) {
        Ok(request) => request,
        Err(unrequested) => {
            journal::ask_refused(
                &format!(
                    "{asked:?} is asked of {machine}, and is no request: {}",
                    atomos_error::said(&unrequested)
                ),
                &[],
            );
            return REFUSED;
        }
    };
    match ask::asked(root, credentials, (machine, port, &request), checked, out) {
        Ok(Answered::Given) => DONE,
        Ok(Answered::Refused(why)) => {
            let text = format!("{machine} refused the request asked of it");
            let asked = request.line();
            let fields = crate::refusal_fields(&asked, &why);
            journal::ask_refused(&text, &fields);
            REFUSED
        }
        Err(failed) => {
            journal::ask_failed(format_args!("{} of {machine}: {failed}", request.line()));
            FAILED
        }
    }
}
