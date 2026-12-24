// SPDX-License-Identifier: Apache-2.0

//! A newer version of the machine written into its free slot (decision
//! 0067, Q-406): what `atomos-update` does, as a library for its program,
//! its tests and the fuzz target of the manifest's reader.
//!
//! Two processes, apart by what they may do. The **fetcher** has the network
//! and nothing else -- no device, no capability, a user of its own for each
//! run: it is asked for one file of the machine's at the project's update
//! address, fetches it over HTTPS and hands its bytes on ([`fetch`]). The
//! **writer** has the free slot's two partitions and the ESP, and no
//! network and no manager: it trusts nothing the fetcher hands it. It reads
//! the [`manifest`] first, holds its signatures to the administrators
//! ([`verifier`]) and it to the running machine, the minimum version its
//! TPM holds ([`floor`]) and the day ([`judged`]),
//! and only then streams each part into the free slot, its SHA-256 taken
//! as it is written and again from the disk, and puts the UKI in place on
//! the ESP last ([`written`]). The partition table is never written: each
//! slot keeps the names it was laid out with. A failure once writing began
//! leaves the slot cleared and nothing on the ESP that starts it.
//!
//! Between the two, a socket of systemd's: the writer asks, one connection a
//! file ([`source`]). That is the way a Management Server will feed a
//! machine (M9.2). Without one -- every project today -- the machine fetches
//! nothing: an administrator's `atomos publish` reaches its receiver over
//! mutual TLS, which admits the administrator's certificate for the
//! machine's own principal and hands the connection to the free slot's
//! socket ([`receive`]), where systemd starts the writer for it, and the
//! writer asks the administrator's command for each file exactly as it asks
//! the fetcher ([`push`], decision 0098). Before it pushes, and after each version until
//! it runs proven and marked good, the command reads what the machine says
//! of itself ([`report`]). The writer's unit is a template with an instance for
//! each slot, A and B, each allowed to open its own slot's two partitions
//! alone -- by the names udev links them by, which this program tells it
//! ([`machine::Machine::linked`]). A timer's unit asks systemd for
//! both instances, and systemd runs the free slot's alone: each instance's
//! first condition is this program, saying whether its slot is the free one
//! ([`program`]).
//!
//! [`judged`]: judged::judged
//! [`written`]: written::written

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod administrators;
pub mod anchor;
pub mod braked;
pub mod deadline;
pub mod esp;
pub mod fetch;
pub mod floor;
pub mod judged;
pub mod machine;
pub mod manifest;
pub mod program;
pub mod proof;
pub mod push;
pub mod receive;
pub mod report;
pub mod restart;
pub mod settings;
pub mod source;
pub mod verifier;
pub mod written;
