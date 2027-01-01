// SPDX-License-Identifier: Apache-2.0

//! Where a start of a machine begins, as a QEMU test's record says it in
//! its `starts` ([`super::STARTS`]): a [`Start`] a line, in the order the
//! harness began them, written as it keeps the record.

use serde::{Deserialize, Serialize};

/// How a start of a machine began.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Began {
    /// The harness started QEMU on it: its console is written anew.
    Launched,
    /// The harness pressed its reset button: QEMU and its console go on.
    Reset,
    /// The machine restarted itself, which its kernel said on its console
    /// (`reboot: Restarting system`), heard by the harness at the reading
    /// that saw it: QEMU and its console go on.
    Restarted,
}

/// Where a start of a machine begins: which machine, which of its starts,
/// how and when it began, and the console and transcript it is in, each by
/// its number in the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    /// Its number in the record, counted from 1 in the order the harness
    /// began the starts: what a [`super::Claim`] names it by.
    pub number: u32,
    /// The machine, as the record's timeline calls it: its directory in
    /// the test's workspace, or `the machine` where that is the workspace.
    pub machine: String,
    /// Which of the machine's starts it is, counted from 1: what the
    /// timeline's spans call it by (`start <start> of <machine>`).
    pub start: u32,
    /// How it began.
    pub began: Began,
    /// When it began, by the host's clock: milliseconds since the Unix
    /// epoch, as a test daemon's answer says when it was given.
    pub at: u64,
    /// The console it is in, by its number in the record's consoles
    /// (`consoles/<n>-<name>.gz`), the number a console has whether or not
    /// the record had room to keep it.
    pub console: u32,
    /// The transcript its machine's daemon wrote in it, by its number in
    /// the record's transcripts (`transcripts/<n>-<name>.gz`); none where
    /// its machine wrote none.
    pub transcript: Option<u32>,
}

/// A start that could not be written as its line.
#[derive(Debug, thiserror::Error)]
#[error("a start could not be written as its line")]
pub struct Unwritten(#[source] atomos_json::Error);

impl Start {
    /// Its JSON line, without its line end, every field written.
    ///
    /// # Errors
    ///
    /// [`Unwritten`], where atomos-json could not write it: never a blank
    /// line a reader would refuse far from the cause.
    pub fn line(&self) -> Result<String, Unwritten> {
        atomos_json::to_string(self).map_err(Unwritten)
    }

    /// The start a JSON line says, refused where a field is missing, a
    /// field the form does not have is there, or a word is not one of
    /// [`Began`]'s.
    ///
    /// # Errors
    ///
    /// `atomos_json`'s, which says why and where.
    pub fn read(line: &str) -> Result<Self, atomos_json::Error> {
        atomos_json::from_str(line)
    }
}
