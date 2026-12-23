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
//! - **On the state pool, where there is one**: in a dataset of its own,
//!   `atomos-journal`, which the pool is made with and the `storage` module
//!   mounts at `/var/log/journal`. Until it is mounted, and on a machine with
//!   no pool at all, the journal is in memory.
//! - **In memory, at most 64 MiB.** Memory is the machine's; that is not a
//!   field.
//! - **Nothing is forwarded to syslog.** Debian's systemd ships a drop-in that
//!   has journald hand every line to a syslog daemon; an atomos machine has
//!   none, and the build refuses an image that would. A file of the same name
//!   in `/etc` takes the place of Debian's, which stays as it is (§12a).
//! - **Each person reads their own entries** (Q-557, systemd's standard):
//!   `SplitMode=uid`, said rather than inherited -- journald keeps the
//!   entries of a person's programs in a file of their own, which they read
//!   with plain `journalctl`, and administrators, through the group `adm`,
//!   read all of it. Only a journal kept on a pool is split so: in memory,
//!   journald keeps one file, which administrators alone read.
//! - **Nothing is sealed** (`Seal=no`): journald's Forward Secure Sealing
//!   broke by itself and proved nothing, so a machine's journal is not
//!   tamper-evident until atomos seals it itself (roadmap M4.123), and every
//!   command says so of a machine that keeps it on a pool
//!   (`unbuilt-journal-sealing`).
//!
//! How long an entry is kept is the security evidence's period, which the
//! project's `retention` writes once for every machine (decision 0160): the
//! journal is security evidence. How much of the pool the journal may take
//! is journald's own share, a tenth of the pool at most 4 GiB, and no
//! field.

use std::fmt::Write as _;

use atomos_config::schema::Config;
use atomos_config::schema::journal::{IN_MEMORY, for_journald};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("journal");

/// Where journald reads what this project decides.
const CONFIGURATION: &str = "/etc/systemd/journald.conf.d/atomos.conf";

/// The file that takes the place of Debian's
/// `/usr/lib/systemd/journald.conf.d/syslog.conf`: the same name, in `/etc`.
const NOT_TO_SYSLOG: &str = "/etc/systemd/journald.conf.d/syslog.conf";

/// The input saying how many days an entry is kept.
const KEEP: &str = "keep";

/// The input naming the pool the journal is kept on, or nothing for memory.
const POOL: &str = "pool";

/// The module.
#[derive(Debug)]
pub struct Journal;

impl Module for Journal {
    fn id(&self) -> ModuleId {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [ModuleId] {
        // The convention it writes through has to be registered, or the
        // declaration that this module calls it is only a comment. Where its
        // step runs is worked out from what it reads and writes (Q-106).
        &[systemfile::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let days = config.journal_keeps();
        let pool = config.journal_pool().map(|pool| pool.name.value.clone());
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
        let (keep, pool) = (input(KEEP)?, input(POOL)?);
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
                "# Kept on the pool {pool}, in the dataset mounted here.\nStorage=persistent"
            );
        }
        // journald's own defaults, said rather than inherited (Q-557, the
        // owner, 2026-12-22): each person's entries in a file of their own,
        // which they read -- where the journal is kept on a disk -- and no
        // seal, which journald's sealing would only pretend (roadmap M4.123).
        contents.push_str(
            "# Kept on a disk, each person's entries are a file they read; administrators read all.\n\
             SplitMode=uid\n\
             # Not sealed: not tamper-evident until atomos seals the journal itself.\n\
             Seal=no\n",
        );
        let _ = writeln!(contents, "RuntimeMaxUse={}", for_journald(IN_MEMORY));
        // journald's own default, said rather than inherited: what is kept is
        // compressed where it is long enough to gain from it.
        contents.push_str("Compress=yes\n");
        let _ = writeln!(contents, "MaxRetentionSec={keep}d");
        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents,
                because: "the security evidence's period (retention.security_evidence), and \
                          where the journal is kept"
                    .to_owned(),
            },
        )
    }
}
