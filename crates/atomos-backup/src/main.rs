// SPDX-License-Identifier: Apache-2.0

//! `atomos-backup <act> <pool> ...`: the backup's programs in Rust (Q-454),
//! each run by one unit as one account, through ZFS's own libraries
//! (`atomos-zfs`), never `zfs` -- the form 02-backupport ports the backup's
//! other programs into.
//!
//! - `check <pool> asked|ordered`: what a fetch received back from the hub
//!   checked, each dataset judged alone ([`check`]): sealed, a filesystem,
//!   a snapshot this machine took and of the moment its marker names, and
//!   every block of it that holds data read with the pool's key, which
//!   checks each block's MAC -- a raw receive checks none, and a stream's
//!   own checksums are unkeyed, so this read is what proves the hub
//!   altered nothing; holes, which hold nothing, never read
//!   ([`read`]). For the pool's restore order, what it found whole marked
//!   for the order.
//! - `mark <pool>`: the directory of each dataset's moment marker made
//!   once, immutable, where no account -- not the service whose dataset it
//!   is in -- can rename, replace or fill it ([`marker`]).
//! - `moment <pool> <snapshot>`: each dataset's moment marker written for
//!   the snapshot about to be taken, through the directory `mark` made,
//!   held to being that directory -- the snapshots' account's, immutable --
//!   and never through a link ([`marker`]).
//!
//! Each line is said in the journal as it is said, an instance of the
//! catalogue's messages (`atomos_journal::message::backup`). The program
//! ends 0 where every dataset was judged whole -- for a restore order,
//! where what was whole is marked --, or every directory is the backup's,
//! or every marker written; 1 where one was not; 2 for arguments that ask
//! for no act.

#![forbid(unsafe_code)]

mod act;
mod check;
mod judged;
mod listed;
mod marker;
mod read;

use atomos_journal::Priority;
use atomos_journal::message::backup::BACKUP_ACT_REFUSED;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&arguments, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let journal: &mut dyn atomos_journal::Journal = &mut atomos_journal::Process;
    let code = match act::Act::of(&arguments) {
        Ok(act::Act::Check { pool, asked }) => check::checked(&pool, asked, journal),
        Ok(act::Act::Mark { pool }) => marker::marked(&pool, journal),
        Ok(act::Act::Moment { pool, snapshot }) => marker::written(&pool, &snapshot, journal),
        Err(refused) => {
            journal.say(Priority::Error, &BACKUP_ACT_REFUSED, refused);
            2
        }
    };
    std::process::exit(code);
}
