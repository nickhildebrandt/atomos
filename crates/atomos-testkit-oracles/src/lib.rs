// SPDX-License-Identifier: Apache-2.0

//! Debian's programs a test asks as its oracles (CONTRIBUTING §7), and what
//! they wrote and answered, recorded; built on the test kit's one way of
//! running a program (`atomos_testkit::run`).
//!
//! Debian's programs an oracle test asks, laid over the machine's own and
//! started as every program a test starts: [`oracle`]; and
//! `systemd-analyze verify` asked of atomos's own units, looked up where an
//! image has them, never in the machine's own configuration: [`systemd`].
//!
//! Debian's servers of a test's own: PostgreSQL as Debian packages it, the
//! one server the pooler's and `atomos-db`'s tests hold their SQL to, and a
//! connection to it that reads its protocol message by message:
//! [`postgres`]; Debian's [`dbus_daemon`], the reader a bus policy an image
//! ships is held on while the images run it; and Debian's journald
//! [`held_journald`] while a sender says its line and ends, so that it
//! reads the line after its sender is gone, as a loaded machine's journald
//! does by chance (decision 0256 §1). And PipeWire's own daemon on a
//! runtime directory of the test's own, and a consumer of a video stream of
//! its graph that a producer's frames reach through the daemon:
//! [`pipewire`]'s daemon and viewer.
//!
//! What they wrote, recorded: journald's own files, with journalctl asked
//! as their reader's oracle: [`journal_files`]; journal files of boots
//! whose clock the time service set and stepped, [`stepped`]; systemd
//! [`credentials`] sealed every way systemd seals one; and each kind of
//! call the backup's programs make of `zfs`, and what OpenZFS answered to
//! them, which a `zfs` is held to: [`zfs_answers`].
//!
//! A transcript held to what OpenZFS answered, line by line:
//!
//! ```
//! use atomos_testkit_oracles::zfs_answers;
//!
//! assert!(zfs_answers::held("NAME\n", "NAME\n").is_ok());
//! assert!(zfs_answers::held("name\n", "NAME\n").is_err());
//! ```

#![forbid(unsafe_code)]

pub mod credentials;
pub mod dbus_daemon;
pub mod held_journald;
pub mod journal_files;
pub mod oracle;
pub mod pipewire;
pub mod postgres;
pub mod stepped;
pub mod systemd;
pub mod zfs_answers;
