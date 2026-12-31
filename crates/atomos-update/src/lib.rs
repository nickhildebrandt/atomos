// SPDX-License-Identifier: Apache-2.0

//! A newer version of the machine written into its free slot (decision
//! 0067, Q-406): what `atomos-update` does, as a library for its program,
//! its tests and the fuzz target of the manifest's reader.
//!
//! The **writer** has the free slot's two partitions and the ESP, and no
//! network and no manager: it trusts nothing it is handed. An
//! administrator's `atomos publish` reaches the machine's receiver over
//! mutual TLS, which admits the administrator's certificate for the
//! machine's own principal and hands the connection to the free slot's
//! socket ([`receive`]), where systemd starts the writer for it; the writer
//! asks the administrator's command for each file over that connection
//! ([`source`], [`push`], decision 0098). It reads the [`manifest`] first,
//! holds its signatures to the administrators ([`verifier`]) and it to the
//! running machine, the minimum version its TPM holds ([`floor`]) and the
//! day ([`judged`]), and only then streams each part into the free slot,
//! its SHA-256 taken as it is written and again from the disk, and puts the
//! UKI in place on the ESP last ([`written`]); a system a cut connection
//! left begun it takes up where it was cut ([`prefix`]). The partition table is never
//! written: each slot keeps the names it was laid out with. A failure once
//! writing began leaves the slot cleared and nothing on the ESP that starts
//! it. Before it pushes, and after each version until it runs marked good,
//! the command reads what the machine says of itself ([`report`]), and
//! each manifest it signs follows the publication the machine took last,
//! which the writer holds it to ([`published`]). The
//! writer's unit is a template with an instance for each slot's socket, A
//! and B, each allowed to open its own slot's two partitions alone -- by
//! the names udev links them by, which this program tells it
//! ([`machine::Machine::linked`], [`program`]).
//!
//! On a server of a site's cluster the restart into a version written is
//! admitted only while the other voters of the cluster's etcd keep the
//! quorum without it, and a member started again gives the cluster's turn
//! back once the quorum is whole ([`quorum`], roadmap M5.244).
//!
//! An installed machine that does not run takes a version from its
//! installer stick by the same writer ([`stick`], Q-471): atomos Setup,
//! started from the stick, reads the machine from its disk
//! ([`installed`]) and hands the writer the stick's files ([`medium`]).
//!
//! [`judged`]: judged::judged
//! [`written`]: written::written

#![forbid(unsafe_code)]

pub mod administrators;
pub mod braked;
pub mod clock;
pub mod deadline;
pub mod esp;
pub mod floor;
pub mod held_back;
pub mod installed;
mod journal;
pub mod judged;
pub mod kept;
pub mod ledger;
pub mod machine;
pub mod manifest;
pub mod medium;
pub mod networks;
pub mod prefix;
pub mod program;
pub mod published;
pub mod push;
pub mod quorum;
pub mod receive;
pub mod release;
pub mod report;
pub mod restart;
pub mod settings;
pub mod settled;
pub mod source;
pub mod stick;
pub mod verifier;
pub mod waited;
pub mod written;
