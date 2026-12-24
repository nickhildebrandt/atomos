// SPDX-License-Identifier: Apache-2.0

//! What follows the firewall's transaction once `nft` committed it,
//! `atomos-feeds settle` (decision 0092), started by the sets' unit after
//! `nft` and only where it succeeded:
//!
//! - the connections the kernel tracks to or from a network of a feed's
//!   set are forgotten ([`crate::conntrack`]), so that a list that names an
//!   address a connection already reaches stops it as it stops a new one;
//! - what each set holds, which the loader wrote beside the transaction
//!   ([`pending`]), is put where the monitoring reads it -- only now, so
//!   that it says what the firewall holds and never what it failed to load.
//!
//! The sets of the feeds are made again as the loader made them, from the
//! same settings and lists, rather than read back from the transaction:
//! one reader of what the fetcher keeps, and no reader of `nft`'s language.
//! A connection that cannot be forgotten is said at `error`, and the run
//! ends well all the same, as the loader's does; one where what the sets
//! hold cannot be put in place for the monitoring exits 2.

use std::path::{Path, PathBuf};

use atomos_journal::Priority;
use atomos_syscall_process::replacement::{Existing, Name, moved};

use crate::program::{Context, say};
use crate::settings::Settings;

/// Where the loader writes what each set holds until `nft` committed it:
/// beside `metrics`, where it goes then.
#[must_use]
pub fn pending(metrics: &Path) -> PathBuf {
    let mut beside = metrics.as_os_str().to_owned();
    beside.push(".pending");
    PathBuf::from(beside)
}

/// The settling's run with `settings`, in `context`, saying what it does to
/// `journal`: its exit status -- 0, or 2 where what the sets hold could not
/// be put where the monitoring reads it.
pub fn run(
    settings: &Settings,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let cover = crate::loading::blocked_networks(settings, context);
    match (context.forgetting)(&cover) {
        Ok(forgotten) => say(
            journal,
            Priority::Info,
            format_args!(
                "{forgotten} connections tracked to or from a network the sets hold forgotten"
            ),
        ),
        Err(error) => say(
            journal,
            Priority::Error,
            format_args!(
                "the connections tracked to or from a network the sets hold could not be \
                 forgotten, and those made before the lists named it go on: {}",
                atomos_error::said(&error)
            ),
        ),
    }
    // Moved, as the loader wrote it, over what the sets held before: the
    // loader's run replaced it whole beside its place.
    if let Err(error) = moved(
        Name::path(&pending(&context.metrics)),
        Name::path(&context.metrics),
        Existing::Replaced,
    ) {
        say(
            journal,
            Priority::Error,
            format_args!(
                "what the sets hold could not be put in place for the monitoring at {}: {}",
                context.metrics.display(),
                atomos_error::said(&error)
            ),
        );
        return 2;
    }
    0
}
