// SPDX-License-Identifier: Apache-2.0

//! `journal` — where everything a machine runs is logged, and for how long
//! (Q-136).
//!
//! Everything logs to the journal: the owner's rule, and no field turns it
//! off. journald is systemd's and is there on every machine; what this module
//! decides is where it keeps what it is told, how long, and that it hands
//! none of it to a syslog daemon there is none of.
//!
//! ## What this module decides, and no configuration can
//!
//! - **On the first pool, where there is one**: in a subvolume of its own,
//!   `atomos-journal`, which the pool is made with and the `storage` module
//!   mounts at `/var/log/journal`. Until it is mounted, and on a machine with
//!   no pool at all, the journal is in memory.
//! - **In memory, at most 64 MiB.** Memory is the machine's; that is not a
//!   field.
//! - **Nothing is forwarded to syslog.** Debian's systemd ships a drop-in that
//!   has journald hand every line to a syslog daemon; an atomos machine has
//!   none, and the build refuses an image that would. A file of the same name
//!   in `/etc` takes the place of Debian's, which stays as it is (§12a).
//!
//! What a configuration says is how long an entry is kept, 90 days unless
//! `journal.keep` says otherwise, and how much of the pool the journal may
//! take, journald's own share unless `journal.size` says.

use std::fmt::Write as _;

use atomos_config::schema::Config;
use atomos_config::schema::journal::{IN_MEMORY, for_journald};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "journal";

/// Where journald reads what this project decides.
const CONFIGURATION: &str = "/etc/systemd/journald.conf.d/atomos.conf";

/// The file that takes the place of Debian's
/// `/usr/lib/systemd/journald.conf.d/syslog.conf`: the same name, in `/etc`.
const NOT_TO_SYSLOG: &str = "/etc/systemd/journald.conf.d/syslog.conf";

/// The input saying how many days an entry is kept.
const KEEP: &str = "keep";

/// The input saying how much of the pool the journal may take, as journald
/// reads it, or nothing for journald's own share.
const SIZE: &str = "size";

/// The input naming the pool the journal is kept on, or nothing for memory.
const POOL: &str = "pool";

/// The module.
#[derive(Debug)]
pub struct Journal;

impl Module for Journal {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The convention it writes through has to be registered, or the
        // declaration that this module calls it is only a comment. Where its
        // step runs is worked out from what it reads and writes (Q-106).
        &[systemfile::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let days = config.journal_keeps();
        let pool = config.journal_pool().map(|pool| pool.name.value.clone());
        let size = config
            .journal
            .as_ref()
            .and_then(|journal| journal.value.size_bytes())
            .map(for_journald);
        let summary = match &pool {
            Some(pool) => format!("Configure the journal: on the pool {pool}, {days} days"),
            None => format!("Configure the journal: in memory, {days} days"),
        };
        // Not conditional: every machine logs, and this is where to.
        Ok(vec![
            Step::new(ID, summary, crate::limits::WRITES)
                .reads_nothing()
                .writes(Place::path(NOT_TO_SYSLOG))
                .writes(Place::path(CONFIGURATION))
                .with(KEEP, days.to_string())
                .with(SIZE, size.unwrap_or_default())
                .with(POOL, pool.unwrap_or_default()),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let input = |name: &str| {
            step.inputs.get(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step without its {name}, which the planner always gives it"),
            })
        };
        let (keep, size, pool) = (input(KEEP)?, input(SIZE)?, input(POOL)?);
        systemfile::install(
            build.image,
            &SystemFile {
                path: NOT_TO_SYSLOG.to_owned(),
                contents: "[Journal]\n\
                           # No syslog daemon to hand a line to: everything stays in the \
                           journal.\n\
                           # This file takes the place of Debian's of the same name.\n\
                           ForwardToSyslog=no\n"
                    .to_owned(),
                because: "an atomos machine has no syslog daemon".to_owned(),
            },
        )?;
        let mut contents = String::from("[Journal]\n");
        if pool.is_empty() {
            contents.push_str("# No pool: the journal is lost at every boot.\nStorage=volatile\n");
        } else {
            let _ = writeln!(
                contents,
                "# Kept on the pool {pool}, in the subvolume mounted here.\nStorage=persistent"
            );
        }
        let _ = writeln!(contents, "RuntimeMaxUse={}", for_journald(IN_MEMORY));
        // journald's own default, said rather than inherited: what is kept is
        // compressed where it is long enough to gain from it.
        contents.push_str("Compress=yes\n");
        if !size.is_empty() {
            let _ = writeln!(contents, "SystemMaxUse={size}");
        }
        let _ = writeln!(contents, "MaxRetentionSec={keep}d");
        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents,
                because: "journal.keep and journal.size, and where the journal is kept".to_owned(),
            },
        )
    }
}
