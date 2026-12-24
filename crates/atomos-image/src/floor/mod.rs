// SPDX-License-Identifier: Apache-2.0

//! The minimum version a machine's TPM holds (roadmap M9.19, Q-383,
//! [decision 0078]): what the counter is, how a day is counted in it, and
//! the commands of `tpm2-tools` that define, read and raise it -- the facts
//! the build writes into the units, `atomos-update` reads back, and a test
//! holds to a software TPM.
//!
//! **One NV counter** (`TPM_NT_COUNTER`) in the owner's range of NV indices,
//! [`INDEX`]. A counter is the one object of a TPM whose value nothing lowers:
//! `TPM2_NV_Increment` adds one, nothing else writes it, and an index taken
//! away and defined again starts above the highest count any counter of the
//! TPM ever had -- so root, which holds the owner's empty authorization on
//! every machine and may take an index away, raises the minimum at most and
//! never lowers it, and neither does `TPM2_Clear`. The same holds against
//! the machine: what may open the TPM may count the counter, or another
//! counter it then takes away, past every release, and nothing lowers it
//! again -- a minimum ahead of the clock, which `atomos-update` does not
//! enforce rather than refuse every update by (decision 0078, "The
//! residual risk").
//!
//! **A day is counted, from [`EPOCH_DAY`]**: a count of 1 is that day, 2
//! the day after. A version is its build's moment to the minute (Q-325); a
//! counter adds one at a time, so a minute's count would take some 525,600
//! increments a year and the first definition as many since the epoch.
//! A day's takes 365, and the minimum is the day of the version marked
//! good: a version of an earlier day is refused, one of the same day is
//! held to the version that runs by the updater, as before (decision 0078,
//! "The granularity").
//!
//! **The counter is checked to be one**, by its Name: what `tpm2_nvreadpublic`
//! says the TPM names the index has to be the Name of a counter defined with
//! [`ATTRIBUTES`] and counted ([`name`]) -- an ordinary index of the same
//! handle, which its owner could write lower, is refused rather than read.
//!
//! **Beside it, the last version proven and marked good** ([`proven`],
//! decision 0094): what a version is held to at every start, and in the
//! minimum's place while the minimum is ahead of the clock -- in the TPM
//! too, so that it outlives every start, with a pool or without; written
//! only under atomos's Secure Boot state, by a policy over PCR 7, and only
//! with a version's day, by the raise once a version is marked good. A
//! record of no version -- none at its handle, defined and never written,
//! or written as none -- is no record, whatever made it so, and holds a
//! version closed while the minimum is ahead: the first start of a machine
//! and a start after both indices were taken away look the same to a TPM.
//!
//! [decision 0078]: ../../../docs/decisions/0078-the-tpm-anchored-minimum-version.md

use atomos_cryptography::digest::sha256;

pub mod first;
pub mod proven;

/// The counter's handle: in the owner's range of NV indices, `0x01800000`
/// to `0x01BFFFFF` in TCG's registry of handles, which no specification
/// hands out.
pub const INDEX: u32 = 0x01A7_0001;

/// A counter of atomos's in the TPM, defined, counted, read and checked by
/// the same commands as the minimum's: its handle, and what the commands
/// that raise it say it is and count in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counter {
    /// Its handle, in the owner's range of NV indices.
    pub index: u32,
    /// What it is, said: `the minimum version`.
    pub what: &'static str,
    /// What one count of it is, said in the plural: `day(s)`.
    pub unit: &'static str,
}

/// The minimum version's counter (decision 0078).
pub const MINIMUM: Counter = Counter {
    index: INDEX,
    what: "the minimum version",
    unit: "day(s)",
};

/// The velocity brake's ledger's anchor (decision 0097): how far the
/// ledger on the ESP has come, which nothing lowers -- a ledger taken
/// away, cut or put back to an earlier copy is behind it. Beside the
/// minimum's counter, `0x01A70002` left to the record of the last version
/// proven (the state model), and before the record of the count it was
/// begun at ([`first::INDEX`]).
pub const LEDGER_ANCHOR: Counter = Counter {
    index: 0x01A7_0003,
    what: "the velocity brake's ledger anchor",
    unit: "count(s)",
};

/// How long the velocity brake's unit tries each step on its ledger's
/// anchor, in seconds slept between tries: ten -- the unit runs before every
/// writer's pass, and a pass with the anchor unknown is judged by the
/// ledger's history alone, and says so.
pub const ANCHOR_PATIENCE: u32 = 10;
/// `TPMA_NV_AUTHWRITE`: counted by its own authorization value, which is
/// empty.
const AUTHWRITE: u32 = 0x0000_0004;

/// `TPM_NT_COUNTER` in `TPMA_NV`'s type field.
const COUNTER: u32 = 0x0000_0010;

/// `TPMA_NV_AUTHREAD`: read by its own authorization value, which is empty.
const AUTHREAD: u32 = 0x0004_0000;

/// `TPMA_NV_NO_DA`: a wrong authorization counts no failure towards the
/// TPM's dictionary-attack lockout.
const NO_DA: u32 = 0x0200_0000;

/// `TPMA_NV_WRITTEN`: set by the TPM once the counter was first counted.
const WRITTEN: u32 = 0x2000_0000;

/// The counter's attributes as it is defined: a counter, counted and read by
/// its own empty authorization value -- so that no hierarchy's is needed:
/// a process that may open the TPM may raise the minimum, never lower it,
/// and may raise it past every release, the minimum then ahead of the clock
/// -- and no dictionary-attack lockout. Not `TPMA_NV_ORDERLY`, whose
/// count a TPM keeps in RAM and, after a shutdown it was not told of,
/// moves on by as many as it might have lost: days of a minimum gone ahead
/// of every release. Not `TPMA_NV_POLICY_DELETE`, which only the platform
/// hierarchy may define.
pub const ATTRIBUTES: u32 = AUTHWRITE | COUNTER | AUTHREAD | NO_DA;

/// `TPM_ALG_SHA256`: the counter's name algorithm.
const SHA256: u16 = 0x000B;

/// The counter's size: eight bytes, most significant first.
pub const SIZE: usize = 8;

/// The day a count of 1 is, as days since 1970-01-01: 2026-01-01, before
/// the first version atomos built (Q-325, 2026-12-13).
pub const EPOCH_DAY: i64 = 20_454;

/// Where the units leave what `tpm2-tools` read of the counter: its public
/// area as `tpm2_nvreadpublic` says it, [`PUBLIC`], its count as
/// `tpm2_nvread` writes it, [`COUNT`], and -- where the TPM refused for as
/// long as the unit waits -- what it refused, [`FAILED`]; and whether chrony
/// set the clock, [`SYNCHRONISED`].
pub const DIRECTORY: &str = "/run/atomos-update-floor";

/// The public area's file under [`DIRECTORY`].
pub const PUBLIC: &str = "public";

/// The count's file under [`DIRECTORY`].
pub const COUNT: &str = "count";

/// The record under [`DIRECTORY`] of what the TPM refused the unit that
/// reads the counter: the [`Step`] on its first line, then what
/// `tpm2-tools` said ([`refused`]).
pub const FAILED: &str = "failed";

/// The mark under [`DIRECTORY`] that chrony set the clock this start, left
/// by [`clock_commands`]: an empty file, there or not.
pub const SYNCHRONISED: &str = "synchronised";

/// How long the unit that reads the minimum waits for chrony to set the
/// clock, in seconds: two minutes. Asked only so that a version below the
/// minimum is told from a minimum ahead of the clock by a clock that is
/// today's -- never by the firmware's, which whoever reaches its setup may
/// set back (decision 0078). chrony's first samples (`iburst`) set the
/// clock within seconds of a network; a machine whose clock is not set
/// within two minutes is offline, or refused by its servers, and waiting
/// longer delays the trial's verdict without changing it.
pub const CLOCK_PATIENCE: u32 = 120;

/// How often the unit asks chrony within [`CLOCK_PATIENCE`], in seconds.
pub const CLOCK_ASKED_EVERY: u32 = 5;

/// Where the unit asked before each pushed version is judged leaves whether
/// chrony set the clock, [`SYNCHRONISED`], as [`clock_commands`] leaves it
/// (decision 0098): shown the push's writer read-only, which judges a
/// manifest's thirty days and an administrator's key's by the clock and
/// refuses to judge without it.
pub const PUSH_CLOCK: &str = "/run/atomos-update-clock";

/// How long that unit waits for chrony, in seconds: five minutes, as the
/// raise of the minimum waits -- a push arrives on a machine that has been
/// up for a while, whose clock chrony set long since or never will, and a
/// machine just started sets it within seconds of a network.
pub const PUSH_CLOCK_PATIENCE: u32 = 300;

/// How long the unit that reads the minimum tries, in seconds slept between
/// tries: a minute -- the unit is a check of the boot's assessment, and a
/// TPM that answers a minute late is a TPM that answers.
pub const READ_PATIENCE: u32 = 60;

/// How long the unit that raises the minimum tries, in seconds slept
/// between tries that counted nothing: five minutes -- a TPM may refuse NV
/// writes for a while after a burst of them (`TPM_RC_NV_RATE`), and the
/// first raise counts the days since [`EPOCH_DAY`].
pub const RAISE_PATIENCE: u32 = 300;

/// The Name the TPM gives the counter once it was counted: the name
/// algorithm, then the SHA-256 of its public area, of its handle and
/// [`ATTRIBUTES`], with no policy.
#[must_use]
pub fn name() -> [u8; 34] {
    name_of(INDEX)
}

/// The Name the TPM gives a counter of atomos's at `index` once it was
/// counted, as [`name`] says the minimum's.
#[must_use]
pub fn name_of(index: u32) -> [u8; 34] {
    named_as(index, ATTRIBUTES, &[], true)
}

/// The Name the TPM gives the index `index` of the attributes `attributes`
/// and the write policy `policy` -- none for one authorised by its value --
/// once it was written, or where `written` is false before: the name
/// algorithm, then the SHA-256 of its public area -- the handle, the name
/// algorithm, the attributes, with `TPMA_NV_WRITTEN` where it was written,
/// the policy and [`SIZE`] -- as TPM 2.0's `TPMS_NV_PUBLIC` lays it out.
fn named_as(index: u32, attributes: u32, policy: &[u8], written: bool) -> [u8; 34] {
    let attributes = if written {
        attributes | WRITTEN
    } else {
        attributes
    };
    let mut public = Vec::with_capacity(14 + policy.len());
    public.extend_from_slice(&index.to_be_bytes());
    public.extend_from_slice(&SHA256.to_be_bytes());
    public.extend_from_slice(&attributes.to_be_bytes());
    // The policy, a TPM2B: its size, then its bytes.
    public.extend_from_slice(
        &u16::try_from(policy.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    public.extend_from_slice(policy);
    public.extend_from_slice(&u16::try_from(SIZE).unwrap_or(u16::MAX).to_be_bytes());
    let mut out = [0u8; 34];
    out[..2].copy_from_slice(&SHA256.to_be_bytes());
    out[2..].copy_from_slice(&sha256(&public));
    out
}

/// The day number -- days since 1970-01-01 -- a count stands for.
#[must_use]
pub fn day(count: u64) -> i64 {
    EPOCH_DAY.saturating_add(i64::try_from(count).unwrap_or(i64::MAX).saturating_sub(1))
}

/// The count that stands for the day `day` -- days since 1970-01-01: 1 for
/// [`EPOCH_DAY`] and every day before it, which no version is of.
#[must_use]
pub fn count(day: i64) -> u64 {
    u64::try_from(day.saturating_sub(EPOCH_DAY).saturating_add(1))
        .unwrap_or(0)
        .max(1)
}

/// The step of the unit that reads the counter the TPM refused, as the
/// first line of [`FAILED`] names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Asked which NV indices it holds: the TPM not reached, or not
    /// answering.
    Reached,
    /// The counter defined, where the TPM had none.
    Defined,
    /// The counter counted for the first time, where it never was.
    Counted,
    /// The counter read.
    Read,
    /// The record of the last version proven ([`proven`]) read beside the
    /// counter it read: recorded in [`proven::FAILED`], apart from the
    /// counter's, which was read.
    Proven,
}

impl Step {
    /// Every step, in the order the unit takes them.
    pub const ALL: [Self; 5] = [
        Self::Reached,
        Self::Defined,
        Self::Counted,
        Self::Read,
        Self::Proven,
    ];

    /// The word the unit's commands record it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Reached => "reached",
            Self::Defined => "defined",
            Self::Counted => "counted",
            Self::Read => "read",
            Self::Proven => "proven",
        }
    }

    /// The index it was asked of, as a sentence names it.
    fn index(self) -> String {
        match self {
            Self::Proven => format!(
                "the record of the last version proven beside the minimum, {:#010x}",
                proven::INDEX
            ),
            Self::Reached | Self::Defined | Self::Counted | Self::Read => {
                format!("the minimum version's counter {INDEX:#010x}")
            }
        }
    }

    /// What was asked of the TPM, as a sentence says it.
    fn asked(self) -> &'static str {
        match self {
            Self::Reached => "list the NV indices it holds, among them",
            Self::Defined => "define",
            Self::Counted => "count for the first time",
            Self::Read | Self::Proven => "read",
        }
    }
}

/// Why the TPM refused, by the response code `tpm2-tools` said: TPM 2.0
/// Library Part 2, 6.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// `TPM_RC_BAD_AUTH` or `TPM_RC_AUTH_FAIL`: an authorization value
    /// other than the empty one -- for a definition, the owner hierarchy's.
    Authorization,
    /// `TPM_RC_NV_SPACE`: no NV memory left.
    Space,
    /// A warning a TPM gives while it cannot do a command for now --
    /// `TPM_RC_NV_RATE`, `TPM_RC_RETRY`, `TPM_RC_NV_UNAVAILABLE`,
    /// `TPM_RC_TESTING`, `TPM_RC_YIELDED` -- for every try.
    Busy,
    /// Another response code.
    Other(u32),
    /// None said: the TPM's device not opened, or nothing answered.
    Unanswered,
}

impl Cause {
    /// The cause the response code `code` says, where one was said.
    #[must_use]
    pub fn of(code: Option<u32>) -> Self {
        /// A response code of the TPM's own, not of a layer of the TSS.
        const LAYER: u32 = 0xFFFF_F000;
        /// `RC_FMT1`: the code carries a parameter, handle or session number.
        const FORMAT_ONE: u32 = 0x080;
        let Some(code) = code else {
            return Self::Unanswered;
        };
        if code & LAYER != 0 {
            return Self::Other(code);
        }
        if code & FORMAT_ONE != 0 {
            return match FORMAT_ONE | (code & 0x03F) {
                // TPM_RC_BAD_AUTH, TPM_RC_AUTH_FAIL.
                0x0A2 | 0x08E => Self::Authorization,
                _ => Self::Other(code),
            };
        }
        match code {
            // TPM_RC_NV_SPACE.
            0x14B => Self::Space,
            // TPM_RC_YIELDED, TPM_RC_TESTING, TPM_RC_NV_RATE, TPM_RC_RETRY,
            // TPM_RC_NV_UNAVAILABLE.
            0x908 | 0x90A | 0x920 | 0x922 | 0x923 => Self::Busy,
            _ => Self::Other(code),
        }
    }
}

/// Why what `tpm2-tools` read is not the counter.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The public area names no index, or not the counter's.
    #[error(
        "tpm2_nvreadpublic said nothing of the NV index {INDEX:#010x}, atomos's minimum version"
    )]
    Unnamed,
    /// The index is another than a counter atomos defines.
    #[error(
        "the NV index {INDEX:#010x} is named {found}, and a counter atomos defines {expected}: \
         another program defined it, or it was taken away and an index of another kind made \
         in its place -- which its owner could write lower -- and it is not read as the \
         minimum version"
    )]
    Foreign {
        /// The Name the TPM gives it, as hexadecimal.
        found: String,
        /// The counter's, as hexadecimal.
        expected: String,
    },
    /// The count is not eight bytes.
    #[error("tpm2_nvread handed {bytes} bytes for the counter, which is {SIZE}")]
    Count {
        /// How many it handed.
        bytes: usize,
    },
    /// The TPM refused a step for as long as the unit tried.
    #[error("{}", refusal(*.step, Cause::of(*.code), .said))]
    Refused {
        /// The step.
        step: Step,
        /// The response code `tpm2-tools` said, where it said one.
        code: Option<u32>,
        /// What it said, its own lines.
        said: String,
    },
    /// A record of a refusal that names no step: not the unit's.
    #[error(
        "{DIRECTORY}/{FAILED} names no step of the unit that reads the minimum version, and \
         was not written by it"
    )]
    Unrecorded,
}

/// What [`Error::Refused`] says: the cause, and what mends it.
fn refusal(step: Step, cause: Cause, said: &str) -> String {
    let index = step.index();
    match (step, cause) {
        (Step::Reached, Cause::Unanswered) => format!(
            "the TPM did not answer for {READ_PATIENCE} seconds of tries, and the minimum \
             version was not read: no /dev/tpmrm0, or the TPM turned off in the firmware's \
             setup -- a machine without a TPM 2.0 is not supported (Q-343) -- ({said})"
        ),
        (Step::Defined, Cause::Authorization) => format!(
            "the TPM refused to {} {index}: its owner hierarchy has an authorization value, \
             set by another system or by hand, which atomos's units do not know and never ask \
             for. `tpm2_changeauth -c o -p <value>` sets it empty again; clearing the TPM in \
             the firmware's setup does too, and takes every secret sealed to it -- ({said})",
            step.asked()
        ),
        (Step::Defined, Cause::Space) => format!(
            "the TPM refused to {} {index}: its NV memory is full of indices other programs \
             defined. `tpm2_getcap handles-nv-index` lists them, and `tpm2_nvundefine` takes \
             one away that is no longer used -- ({said})",
            step.asked()
        ),
        (_, Cause::Busy) => format!(
            "the TPM stayed busy for every try to {} {index}, for {READ_PATIENCE} seconds -- it \
             limits its rate of NV writes, or tests itself -- and the next start tries again \
             ({said})",
            step.asked()
        ),
        (_, Cause::Other(code)) => format!(
            "the TPM refused to {} {index}, with the response code {code:#x} ({said})",
            step.asked()
        ),
        (_, Cause::Authorization | Cause::Space | Cause::Unanswered) => {
            format!("tpm2-tools could not {} {index} ({said})", step.asked())
        }
    }
}

/// The longest stretch of what `tpm2-tools` said that a refusal repeats.
const SAID: usize = 400;

/// What the unit that reads the counter recorded in [`FAILED`], `record`:
/// the step on its first line, and what `tpm2-tools` said -- its own lines,
/// `ERROR: `, rather than its libraries' -- with the response code it
/// said last.
#[must_use]
pub fn refused(record: &str) -> Error {
    let mut lines = record.lines();
    let Some(step) = lines.next().and_then(|word| {
        Step::ALL
            .into_iter()
            .find(|step| step.word() == word.trim())
    }) else {
        return Error::Unrecorded;
    };
    let rest: Vec<&str> = lines
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let own: Vec<&str> = rest
        .iter()
        .copied()
        .filter(|line| line.starts_with("ERROR: "))
        .collect();
    let mut said = if own.is_empty() { rest } else { own }.join("; ");
    if said.is_empty() {
        "nothing said".clone_into(&mut said);
    }
    if said.len() > SAID {
        let mut end = SAID;
        while !said.is_char_boundary(end) {
            end -= 1;
        }
        said.truncate(end);
        said.push_str(" ...");
    }
    Error::Refused {
        step,
        code: code(record),
        said,
    }
}

/// The last response code `tpm2-tools` said in `said`: `(0x9A2)`.
fn code(said: &str) -> Option<u32> {
    said.rmatch_indices("(0x").find_map(|(at, _)| {
        let digits = &said[at + 3..];
        let end = digits.find(')')?;
        let hex = &digits[..end];
        if hex.is_empty() || hex.len() > 8 {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    })
}

/// The counter, as `tpm2-tools` read it: [`read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    /// Its count.
    pub count: u64,
}

impl Floor {
    /// The day number -- days since 1970-01-01 -- the minimum version is
    /// of.
    #[must_use]
    pub fn day(self) -> i64 {
        day(self.count)
    }

    /// Whether the minimum is anchored (decision 0078): counted past the
    /// first count, [`EPOCH_DAY`]'s, which a TPM that never had a counter
    /// gives and no version is of. Only a version a manifest proves raises
    /// it; so from then on a UKI with no manifest beside it is one whose
    /// manifest was taken away, and is refused as one whose manifest is
    /// refused. The anchor is the counter itself rather than an index of
    /// its own: nothing lowers a counter -- taken away, or the TPM cleared
    /// (`TPM2_Clear`), it is defined again above every count it had --
    /// where a bit field (`TPM_NT_BITS`) taken away or cleared is defined
    /// again with no bit set, the anchor gone with it. A counter another
    /// counter ran ahead of anchors as well, though no proven version
    /// raised it: a manifest is asked where none was needed, and every
    /// disk a build lays carries one.
    #[must_use]
    pub fn anchored(self) -> bool {
        self.count > 1
    }
}

/// That `public` -- what `tpm2_nvreadpublic` says of [`INDEX`], a YAML
/// mapping of the handle -- names the counter atomos defines, counted.
///
/// # Errors
///
/// [`Error::Unnamed`] where `public` names no Name of the index, and
/// [`Error::Foreign`] where the Name is not the counter's ([`name`]).
pub fn named(public: &str) -> Result<(), Error> {
    named_at(INDEX, public)
}

/// That `public` names the counter atomos defines at `index`, counted, as
/// [`named`] says of the minimum's.
///
/// # Errors
///
/// As [`named`].
pub fn named_at(index: u32, public: &str) -> Result<(), Error> {
    let found = named_of(public, index).ok_or(Error::Unnamed)?;
    let expected = atomos_hexadecimal::encode(name_of(index));
    if found != expected {
        return Err(Error::Foreign { found, expected });
    }
    Ok(())
}

/// The Name `public` -- what `tpm2_nvreadpublic` says, a YAML mapping of
/// each handle -- gives the index `index`, in lower-case hexadecimal; none
/// where it names none.
fn named_of(public: &str, index: u32) -> Option<String> {
    let handle = format!("{index:#x}:");
    let mut lines = public.lines().skip_while(|line| line.trim() != handle);
    lines.next()?;
    lines
        .take_while(|line| line.starts_with(' '))
        .find_map(|line| line.trim().strip_prefix("name:"))
        .map(|named| named.trim().to_ascii_lowercase())
}

/// The value `public` -- what `tpm2_nvreadpublic` says, a YAML mapping of
/// each handle -- gives the index `index` under `key`, or under `inner`
/// inside `key` where `inner` is not empty: `attributes`, `value`. None
/// where it gives none.
fn field_of(public: &str, index: u32, key: &str, inner: &str) -> Option<String> {
    let handle = format!("{index:#x}:");
    let mut lines = public.lines().skip_while(|line| line.trim() != handle);
    lines.next()?;
    let mut within = false;
    lines
        .take_while(|line| line.starts_with(' '))
        .find_map(|line| {
            let nested = line.starts_with("    ");
            let (name, value) = line.trim().split_once(':')?;
            if !nested {
                within = name == key;
            }
            let wanted = if inner.is_empty() {
                !nested && name == key
            } else {
                nested && within && name == inner
            };
            wanted.then(|| value.trim().to_owned())
        })
}

/// The counter, from `public` -- [`named`] -- and `count`, what
/// `tpm2_nvread` wrote of it.
///
/// # Errors
///
/// What [`named`] refuses, and [`Error::Count`] where `count` is not
/// [`SIZE`] bytes.
pub fn read(public: &str, count: &[u8]) -> Result<Floor, Error> {
    counted(INDEX, public, count).map(|count| Floor { count })
}

/// The count of the counter atomos defines at `index`, from `public` and
/// `count`, as [`read`] reads the minimum's.
///
/// # Errors
///
/// As [`read`].
pub fn counted(index: u32, public: &str, count: &[u8]) -> Result<u64, Error> {
    named_at(index, public)?;
    let bytes: [u8; SIZE] = count
        .try_into()
        .map_err(|_| Error::Count { bytes: count.len() })?;
    Ok(u64::from_be_bytes(bytes))
}

/// What the units' commands begin with: the directory `directory` they
/// leave what they read in, the counter's handle `index` and the record's
/// ([`proven::INDEX`]), and `rest`, which sleeps
/// between tries -- a second, then twice as long each time up to eight --
/// and fails once `patience` seconds were slept.
fn tries(index: u32, directory: &str, patience: u32) -> String {
    format!(
        "set -u; d={directory}; i={index:#x}; p={:#x}; waited=0; pause=1; \
         rest() {{ [ \"$waited\" -lt {patience} ] || return 1; sleep \"$pause\"; \
         waited=$((waited + pause)); [ \"$pause\" -ge 8 ] || pause=$((pause * 2)); }}; ",
        proven::INDEX
    )
}

/// The commands the unit that reads the minimum runs, `directory` where
/// they leave what they read ([`DIRECTORY`] on a machine), trying for
/// `patience` seconds ([`READ_PATIENCE`]). Each pass asks the TPM which NV
/// indices it holds, and takes the one step the answer calls for: the
/// counter defined where the TPM has none, and counted once where its
/// public area does not say `written` -- the TPM then sets it above every
/// count it ever had, at least 1. Where it was counted, it is read, and the
/// record of the last version proven ([`proven`]) beside it with it: what
/// the TPM holds at the record's handle left in `directory` -- the mark
/// that it holds nothing there ([`proven::ABSENT`]), or its public area
/// and, where it was written, its value ([`proven::PUBLIC`],
/// [`proven::VALUE`]), and the policy it is written under on this start
/// ([`proven::POLICY`]) -- for the program to hold a version to. The record
/// is never made here: only the raise writes it, with the day of a version
/// marked good ([`proven::record_commands`]), so that a record of no
/// version is never one this unit made (decision 0094). So a read that
/// fails for a moment is tried again and never counts a day. Where the TPM
/// does not answer, or refuses a step, until the patience is spent, the
/// step and what `tpm2-tools` said are left in [`FAILED`] -- or, where the
/// counter was read and the record beside it not, in [`proven::FAILED`] --
/// for the program to name the cause of; the commands end well either way,
/// for it to judge. POSIX `sh`; `tpm2-tools` told the TPM by
/// `TPM2TOOLS_TCTI`.
#[must_use]
pub fn read_commands(directory: &str, patience: u32) -> String {
    reading(MINIMUM, directory, patience, true)
}

/// The commands that read the velocity brake's ledger anchor
/// ([`LEDGER_ANCHOR`]) into `directory`, as [`read_commands`] reads the
/// minimum's -- defined where the TPM has none, counted once where never
/// written, read where it was -- and the record of the count it was begun
/// at beside it ([`first`]): reset unwritten before the counter is counted
/// for the first time, filled with the count read where it is unwritten,
/// and read -- what the TPM holds there left in `directory`, a refusal in
/// [`first::FAILED`]. Run where the ledger asks for the begin, and before
/// every raise ([`anchor_raise_commands`]).
#[must_use]
pub fn anchor_read_commands(directory: &str, patience: u32) -> String {
    reading(LEDGER_ANCHOR, directory, patience, false)
}

/// The commands of [`read_commands`] for `counter`, and beside it once it
/// was read, where `proving` says so, the record of the last version proven
/// ([`proven::functions`]) -- the minimum's -- and otherwise the record of
/// the count it was begun at ([`first::functions`]) -- the anchor's; one
/// loop for every counter of atomos's, so that what the oracle holds of one
/// it holds of each.
fn reading(counter: Counter, directory: &str, patience: u32, proving: bool) -> String {
    let (functions, removed, read, marked, failed, filled) = if proving {
        (
            proven::functions(),
            format!(
                "\"$d/{}\" \"$d/{}\" \"$d/{}\" \"$d/{}\"",
                proven::PUBLIC,
                proven::VALUE,
                proven::ABSENT,
                proven::FAILED
            ),
            "step=proven; prove && break; ",
            String::new(),
            format!(
                "if [ \"$step\" = proven ]; then f=\"$d/{}\"; else f=\"$d/{FAILED}\"; fi; ",
                proven::FAILED
            ),
            String::new(),
        )
    } else {
        (
            first::functions(),
            format!(
                "\"$d/{UNDEFINED}\" \"$d/{}\" \"$d/{}\" \"$d/{}\" \"$d/{}\" \"$d/{}\"",
                first::PUBLIC,
                first::VALUE,
                first::UNWRITTEN,
                first::ABSENT,
                first::FAILED
            ),
            "break; ",
            "step=first; first_reset && step=counted && ".to_owned(),
            format!("f=\"$d/{FAILED}\"; "),
            format!("[ ! -s \"$d/{COUNT}\" ] || {{ first_known && first_written; }}; "),
        )
    };
    format!(
        "{}{functions}\
         rm -f \"$d/{PUBLIC}\" \"$d/{COUNT}\" \"$d/{FAILED}\" \"$d/said\" \"$d/listed\" \
         {removed}; \
         while :; do \
         step=reached; \
         if /usr/bin/tpm2_nvreadpublic >\"$d/listed\" 2>\"$d/said\"; then \
         if ! grep -qx \"$i:\" \"$d/listed\"; then \
         step=defined; \
         /usr/bin/tpm2_nvdefine \"$i\" -C o -s {SIZE} -a {ATTRIBUTES:#x} >/dev/null \
         2>\"$d/said\" && continue; \
         elif /usr/bin/tpm2_nvreadpublic \"$i\" >\"$d/{PUBLIC}\" 2>\"$d/said\"; then \
         if grep -q \"[|]written\" \"$d/{PUBLIC}\"; then \
         step=read; \
         if /usr/bin/tpm2_nvread -C \"$i\" -s {SIZE} -o \"$d/{COUNT}\" \"$i\" 2>\"$d/said\"; then \
         {read}\
         fi; \
         else \
         step=counted; \
         {marked}/usr/bin/tpm2_nvincrement -C \"$i\" \"$i\" 2>\"$d/said\" && continue; \
         fi; \
         fi; \
         fi; \
         rest && continue; \
         {failed}\
         {{ echo \"$step\"; cat \"$d/said\"; }} >\"$f\"; \
         break; \
         done; \
         {filled}rm -f \"$d/said\" \"$d/listed\"",
        tries(counter.index, directory, patience),
    )
}

/// The mark the commands of [`anchor_peek_commands`] leave where the TPM
/// holds no count of the counter: none defined at its handle, or one never
/// counted -- what a counter is before anything asked it to be begun.
pub const UNDEFINED: &str = "undefined";

/// The commands that read the velocity brake's ledger anchor
/// ([`LEDGER_ANCHOR`]) into `directory` where it was begun, and define,
/// count and write nothing: its public area and count where the TPM holds
/// one counted -- and then the record of the count it was begun at
/// ([`first`]) -- the mark [`UNDEFINED`] where it holds none, and -- where
/// the TPM does not answer for `patience` seconds -- the step and what
/// `tpm2-tools` said in [`FAILED`] or [`first::FAILED`], as
/// [`anchor_read_commands`] leaves them. They end well either way. A
/// counter whose absence says something -- the anchor, which a machine
/// begins only once its ledger holds something -- is read by these, and
/// begun by [`anchor_read_commands`] only when asked.
#[must_use]
pub fn anchor_peek_commands(directory: &str, patience: u32) -> String {
    format!(
        "{}{}\
         rm -f \"$d/{PUBLIC}\" \"$d/{COUNT}\" \"$d/{FAILED}\" \"$d/{UNDEFINED}\" \
         \"$d/{}\" \"$d/{}\" \"$d/{}\" \"$d/{}\" \"$d/{}\" \"$d/said\" \"$d/listed\"; \
         while :; do \
         step=reached; \
         if /usr/bin/tpm2_nvreadpublic >\"$d/listed\" 2>\"$d/said\"; then \
         if ! grep -qx \"$i:\" \"$d/listed\"; then \
         : >\"$d/{UNDEFINED}\"; break; \
         elif /usr/bin/tpm2_nvreadpublic \"$i\" >\"$d/{PUBLIC}\" 2>\"$d/said\"; then \
         if ! grep -q \"[|]written\" \"$d/{PUBLIC}\"; then \
         rm -f \"$d/{PUBLIC}\"; : >\"$d/{UNDEFINED}\"; break; \
         fi; \
         step=read; \
         /usr/bin/tpm2_nvread -C \"$i\" -s {SIZE} -o \"$d/{COUNT}\" \"$i\" 2>\"$d/said\" && break; \
         fi; \
         fi; \
         rest && continue; \
         {{ echo \"$step\"; cat \"$d/said\"; }} >\"$d/{FAILED}\"; \
         break; \
         done; \
         [ ! -s \"$d/{COUNT}\" ] || first_known; \
         rm -f \"$d/said\" \"$d/listed\"",
        tries(LEDGER_ANCHOR.index, directory, patience),
        first::functions(),
        first::PUBLIC,
        first::VALUE,
        first::UNWRITTEN,
        first::ABSENT,
        first::FAILED,
    )
}

/// The commands the unit that reads the minimum runs outside its sandbox,
/// after [`read_commands`]: chrony asked whether it set the clock from a
/// source it selected, the correction it still slews a second at most --
/// `chronyc waitsync`, every `every` seconds for `patience`
/// ([`CLOCK_ASKED_EVERY`], [`CLOCK_PATIENCE`]): with no bound on it, a
/// source selected passes while a step left to slew -- `makestep` used up,
/// or a reference clock selected without authentication -- still holds
/// the clock a day off -- and the answer
/// left in `directory` as [`SYNCHRONISED`], there or not. They end well
/// either way: whether the version that runs needs the clock is the
/// program's to judge, and a clock not set fails only a version below the
/// minimum (decision 0078). POSIX `sh`.
#[must_use]
pub fn clock_commands(directory: &str, patience: u32, every: u32) -> String {
    let tries = patience.div_ceil(every.max(1)).max(1);
    format!(
        "rm -f {directory}/{SYNCHRONISED}; \
         /usr/bin/chronyc -n waitsync {tries} 1 0 {every} >/dev/null 2>&1 && \
         : >{directory}/{SYNCHRONISED}; \
         exit 0"
    )
}

/// The commands the unit that raises the minimum runs, trying for
/// `patience` seconds ([`RAISE_PATIENCE`]): `target` says the count the
/// counter is raised to -- `atomos-update floor raise` on a machine -- and
/// each pass reads the counter and counts it once where it is short of
/// that. So an increment whose answer was lost is read, not counted again,
/// and the counter never passes the target. A try that counted resets the
/// pause; where the TPM refuses until the patience is spent, a raise that
/// counted at all is said and kept as progress -- the next start raises it
/// on -- and one that counted nothing fails the unit, said. The counter is
/// read again into `directory` last.
#[must_use]
pub fn raise_commands(directory: &str, target: &str, patience: u32) -> String {
    counter_raise_commands(MINIMUM, directory, target, patience)
}

/// The commands that raise `counter` in `directory` to what `target` says,
/// as [`raise_commands`] raises the minimum.
#[must_use]
fn counter_raise_commands(
    counter: Counter,
    directory: &str,
    target: &str,
    patience: u32,
) -> String {
    let (what, unit) = (counter.what, counter.unit);
    format!(
        "{}\
         target=$({target}) || exit 1; \
         first=; count=; \
         while :; do \
         step=read; \
         if /usr/bin/tpm2_nvread -C \"$i\" -s {SIZE} -o \"$d/{COUNT}\" \"$i\" 2>\"$d/said\"; then \
         count=$(od -An -tu8 --endian=big \"$d/{COUNT}\" | tr -d \" \"); \
         first=${{first:-$count}}; \
         [ \"$count\" -lt \"$target\" ] || break; \
         step=count; \
         /usr/bin/tpm2_nvincrement -C \"$i\" \"$i\" 2>\"$d/said\" && {{ pause=1; continue; }}; \
         fi; \
         rest && continue; \
         if [ \"${{count:-0}}\" -gt \"${{first:-0}}\" ]; then \
         echo \"<4>atomos-update: {what} was raised by $((count - first)) of \
         $((target - first)) {unit} before the TPM stopped answering, and the next start \
         raises it on: $(cat \"$d/said\")\" >&2; \
         break; \
         fi; \
         echo \"<3>atomos-update: the TPM refused to $step {what} for {patience} \
         seconds of tries, and it is not raised: $(cat \"$d/said\")\" >&2; \
         exit 1; \
         done; \
         rm -f \"$d/said\"; \
         /usr/bin/tpm2_nvreadpublic \"$i\" >\"$d/{PUBLIC}\"",
        tries(counter.index, directory, patience)
    )
}

/// The commands that raise the velocity brake's ledger anchor
/// ([`LEDGER_ANCHOR`]) in `directory` to what `target` says, as
/// [`raise_commands`] raises the minimum -- once
/// [`anchor_read_commands`] read it there, and only where they read the
/// record of the count it was begun at ([`first`]) written, or found none: a
/// counter raised past its first count under a record unwritten -- or
/// unread, which may be unwritten -- would read as begun at a count it
/// never was. Refused so, they fail, said; the next run fills the record
/// and raises.
#[must_use]
pub fn anchor_raise_commands(directory: &str, target: &str, patience: u32) -> String {
    let what = LEDGER_ANCHOR.what;
    format!(
        "if [ -e {directory}/{FAILED} ]; then \
         echo \"<4>atomos-update: {what} is not raised: the TPM did not read it\" >&2; exit 1; fi; \
         if [ -e {directory}/{} ] || {{ [ ! -s {directory}/{} ] && [ ! -e {directory}/{} ]; }}; then \
         echo \"<4>atomos-update: {what} is not raised: the record of the count it was begun \
         at is not read written\" >&2; exit 1; fi; {}",
        first::FAILED,
        first::VALUE,
        first::ABSENT,
        counter_raise_commands(LEDGER_ANCHOR, directory, target, patience)
    )
}

#[cfg(test)]
mod tests {
    use super::{EPOCH_DAY, Error, Floor, INDEX, count, day, name, read};

    /// What `tpm2_nvreadpublic` 5.7 said of a counter defined as atomos
    /// defines one and counted, held to swtpm 0.7 -- but for the handle,
    /// which the test's own TPM had at another: its Name, worked out here,
    /// put in its place.
    fn said() -> String {
        format!(
            "{INDEX:#x}:\n  name: {}\n  hash algorithm:\n    friendly: sha256\n    value: \
             0xB\n  attributes:\n    friendly: authwrite|nt=0x1|authread|no_da|written\n    \
             value: 0x22040014\n  size: 8\n",
            atomos_hexadecimal::encode(name())
        )
    }

    #[test]
    fn the_name_is_the_tpm_s_for_a_counter_of_these_attributes() {
        // swtpm named a counter of the same attributes at 0x01800101
        // 000bf485...9a88; the same structure, at that handle, is that
        // Name. Worked out here with the handle replaced, so that what the
        // TPM hashes is what this hashes.
        let mut public = Vec::new();
        public.extend_from_slice(&0x0180_0101u32.to_be_bytes());
        public.extend_from_slice(&[0x00, 0x0B]);
        public.extend_from_slice(&0x2204_0014u32.to_be_bytes());
        public.extend_from_slice(&[0, 0, 0, 8]);
        assert_eq!(
            atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(&public)),
            "f485b556b50018e4212c5af58d99f80643e7cd46ecb55cb138bd9ffbd53e9a88"
        );
        // And the counter's own: the same layout at its handle.
        let ours = name();
        assert_eq!(&ours[..2], &[0x00, 0x0B]);
        let mut at_ours = Vec::new();
        at_ours.extend_from_slice(&INDEX.to_be_bytes());
        at_ours.extend_from_slice(&public[4..]);
        assert_eq!(ours[2..], atomos_cryptography::digest::sha256(&at_ours));
    }

    #[test]
    fn a_count_is_a_day_from_the_first_of_2026() {
        assert_eq!(day(1), EPOCH_DAY);
        assert_eq!(day(348), EPOCH_DAY + 347);
        assert_eq!(count(EPOCH_DAY), 1);
        assert_eq!(count(EPOCH_DAY + 347), 348);
        // A day before the epoch, which no version is of, counts as the
        // epoch; a count the TPM never gives, none, as the day before.
        assert_eq!(count(EPOCH_DAY - 40), 1);
        assert_eq!(day(0), EPOCH_DAY - 1);
        // Neither overflows.
        assert_eq!(day(u64::MAX), i64::MAX);
        assert_eq!(
            count(i64::MAX),
            u64::try_from(i64::MAX - EPOCH_DAY + 1).expect("fits")
        );
        for counted in [1, 2, 365, 10_000] {
            assert_eq!(count(day(counted)), counted);
        }
    }

    #[test]
    fn the_minimum_is_anchored_once_counted_past_the_epoch_s_day() {
        // The first count a TPM that never had a counter gives, and none:
        // not anchored. Any count after it -- a proven version's day, or
        // a counter defined again above one -- anchored.
        for (count, anchored) in [(0, false), (1, false), (2, true), (348, true)] {
            assert_eq!(Floor { count }.anchored(), anchored, "{count}");
        }
    }

    #[test]
    fn the_counter_is_read_where_its_name_is_the_counter_s() {
        let floor = read(&said(), &348u64.to_be_bytes()).expect("read");
        assert_eq!(floor.count, 348);
        assert_eq!(floor.day(), EPOCH_DAY + 347);
        // In capitals, too.
        let shouted = said().replace(
            &atomos_hexadecimal::encode(name()),
            &atomos_hexadecimal::encode_upper(name()),
        );
        assert!(read(&shouted, &[0; 8]).is_ok());
    }

    #[test]
    fn an_index_of_another_kind_or_none_is_refused() {
        // An ordinary index at the handle: its Name another.
        let ordinary = said().replace(&atomos_hexadecimal::encode(name())[6..], &"0".repeat(62));
        let refused = read(&ordinary, &[0; 8]).expect_err("refused");
        assert!(
            matches!(refused, Error::Foreign { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            refused.to_string().contains("could write lower"),
            "{}",
            atomos_error::said(&refused)
        );
        // Another handle, or nothing said.
        assert_eq!(
            read(&said().replace("0x1a70001:", "0x1a70002:"), &[0; 8]),
            Err(Error::Unnamed)
        );
        assert_eq!(read("", &[0; 8]), Err(Error::Unnamed));
        // The handle, and no Name in its mapping: the next mapping's is not
        // taken for it.
        let nameless = format!(
            "{INDEX:#x}:\n  size: 8\n0x1a70002:\n  name: {}\n",
            atomos_hexadecimal::encode(name())
        );
        assert_eq!(read(&nameless, &[0; 8]), Err(Error::Unnamed));
        // A count of another size.
        assert_eq!(read(&said(), &[0; 4]), Err(Error::Count { bytes: 4 }));
    }

    #[test]
    fn the_commands_define_read_and_raise_the_counter_by_its_handle() {
        let read = super::read_commands("/run/x", 60);
        assert!(
            read.starts_with("set -u; d=/run/x; i=0x1a70001; "),
            "{read}"
        );
        assert!(read.contains("[ \"$waited\" -lt 60 ]"), "{read}");
        assert!(
            read.contains("/usr/bin/tpm2_nvdefine \"$i\" -C o -s 8 -a 0x2040014 "),
            "{read}"
        );
        // Counted only where the public area does not say it was written.
        let written = read.find("grep -q \"[|]written\"").expect("asked");
        let counted = read.find("tpm2_nvincrement").expect("counted");
        assert!(written < counted, "{read}");
        assert!(
            read.contains("then step=defined; /usr/bin/tpm2_nvdefine \"$i\""),
            "{read}"
        );
        assert!(
            read.contains("else step=counted; /usr/bin/tpm2_nvincrement"),
            "{read}"
        );
        // The record of the last version proven never made here -- neither
        // defined nor written as none -- as the first start of a machine
        // and a start after the counter and the record were taken away are
        // one state to the TPM: only the raise writes it, with a version's
        // day (decision 0094).
        for made in ["tpm2_nvdefine \"$p\"", "tpm2_nvwrite", "/dev/zero"] {
            assert!(!read.contains(made), "{made}: {read}");
        }
        // Read beside the counter once it was counted, tried again as the
        // counter is, and a refusal of it left apart from the counter's
        // (the review of 2026-12-16, finding 3).
        assert!(read.contains("step=proven; prove && break; "), "{read}");
        assert!(
            read.contains(
                "if [ \"$step\" = proven ]; then f=\"$d/proven-failed\"; else f=\"$d/failed\"; fi; "
            ),
            "{read}"
        );
        assert!(
            read.contains("if ! grep -qx \"$p:\" \"$d/listed\"; then : >\"$d/proven-absent\"; "),
            "{read}"
        );
        assert!(read.ends_with("rm -f \"$d/said\" \"$d/listed\""), "{read}");
        // Not a single quote, which the unit's command line wraps them in.
        assert!(!read.contains('\''), "{read}");
        let raise = super::raise_commands("/run/x", "echo 3", 300);
        assert!(raise.contains("target=$(echo 3) || exit 1; "), "{raise}");
        assert!(
            raise.contains("[ \"$count\" -lt \"$target\" ] || break; "),
            "{raise}"
        );
        assert!(
            raise.ends_with("/usr/bin/tpm2_nvreadpublic \"$i\" >\"$d/public\""),
            "{raise}"
        );
        assert!(!raise.contains('\''), "{raise}");
    }

    #[test]
    fn a_refusal_is_named_by_its_step_and_the_tpm_s_response_code() {
        use super::{Step, refused};
        // As tpm2_nvdefine 5.7 says it to swtpm 0.7 with an owner
        // authorization set.
        let owner = "defined\nWARNING:esys:src/tss2-esys/api/Esys_NV_DefineSpace.c:345:\
                     Esys_NV_DefineSpace_Finish() Received TPM Error\n\
                     ERROR:esys:src/tss2-esys/api/Esys_NV_DefineSpace.c:121:\
                     Esys_NV_DefineSpace() Esys Finish ErrorCode (0x000009a2)\n\
                     ERROR: Failed to define NV area at index 0x1A70001\n\
                     ERROR: Esys_NV_DefineSpace(0x9A2) - tpm:session(1):authorization \
                     failure without DA implications\n";
        let error = refused(owner);
        assert_eq!(
            error,
            Error::Refused {
                step: Step::Defined,
                code: Some(0x9A2),
                said: "ERROR: Failed to define NV area at index 0x1A70001; ERROR: \
                       Esys_NV_DefineSpace(0x9A2) - tpm:session(1):authorization failure \
                       without DA implications"
                    .to_owned(),
            }
        );
        assert!(
            error
                .to_string()
                .contains("its owner hierarchy has an authorization value"),
            "{}",
            atomos_error::said(&error)
        );
        let full = refused("defined\nERROR: Esys_NV_DefineSpace(0x14B) - tpm:error(2.0)\n");
        assert!(full.to_string().contains("NV memory is full"), "{full}");
        // The record of the last version proven, refused as the counter is,
        // and named as itself (decision 0094).
        let record = refused("proven\nERROR: Esys_NV_Read(0x9A2) - tpm:session(1)\n").to_string();
        assert!(
            record.contains(
                "tpm2-tools could not read the record of the last version proven beside the \
                 minimum, 0x01a70002"
            ),
            "{record}"
        );
        let busy = refused("read\nERROR: Esys_NV_Read(0x923) - tpm:warn(2.0)\n");
        assert!(busy.to_string().contains("stayed busy"), "{busy}");
        let absent = refused(
            "reached\nERROR:tcti:src/tss2-tcti/tcti-device.c:455: Failed to open \
             /dev/tpmrm0\nERROR: Could not load tcti, got: \"device:/dev/tpmrm0\"\n",
        );
        assert!(
            absent
                .to_string()
                .starts_with("the TPM did not answer for 60 seconds"),
            "{absent}"
        );
        assert!(
            absent.to_string().contains("Could not load tcti"),
            "{absent}"
        );
        let other = refused("counted\nERROR: Esys_NV_Increment(0x149) - tpm:error\n");
        assert!(
            other
                .to_string()
                .contains("count for the first time the minimum version's counter")
                && other.to_string().contains("response code 0x149"),
            "{other}"
        );
        // Lines of the libraries alone, or none: repeated as they are.
        let quiet = refused("read\n");
        assert!(quiet.to_string().contains("(nothing said)"), "{quiet}");
        let libraries = refused("read\nWARNING:esys: something\n");
        assert!(
            libraries.to_string().contains("(WARNING:esys: something)"),
            "{libraries}"
        );
        // A long one cut short; a record of no step, refused.
        // Cut inside a character of two bytes: before it.
        let long = refused(&format!("read\nERROR: {}\n", "\u{e9}".repeat(400)));
        let Error::Refused { said, .. } = long else {
            panic!("{long:?}");
        };
        assert!(said.ends_with(" ...") && said.len() <= 404, "{said}");
        assert_eq!(refused("written\n"), Error::Unrecorded);
        assert_eq!(refused(""), Error::Unrecorded);
        assert!(Error::Unrecorded.to_string().contains("names no step"));
    }

    #[test]
    fn the_cause_is_the_tpm_s_response_code_s_and_the_step_s() {
        use super::{Cause, refused};
        // The causes by response code: format one, with its session number,
        // a warning, a layer of the TSS, none.
        for (code, cause) in [
            (Some(0x9A2), Cause::Authorization),
            (Some(0x98E), Cause::Authorization),
            (Some(0x9A5), Cause::Other(0x9A5)),
            (Some(0x14B), Cause::Space),
            (Some(0x920), Cause::Busy),
            (Some(0x922), Cause::Busy),
            (Some(0x90A), Cause::Busy),
            (Some(0x908), Cause::Busy),
            (Some(0x923), Cause::Busy),
            (Some(0x14C), Cause::Other(0x14C)),
            (Some(0x000A_000A), Cause::Other(0x000A_000A)),
            (None, Cause::Unanswered),
        ] {
            assert_eq!(Cause::of(code), cause, "{code:?}");
        }
        // Authorization and space past the definition, and an unanswered
        // step past reaching the TPM: said as they are.
        for record in [
            "read\nERROR: Esys_NV_Read(0x9A2)\n",
            "counted\nERROR: Esys_NV_Increment(0x14B)\n",
            "defined\nERROR: no code\n",
        ] {
            assert!(
                refused(record)
                    .to_string()
                    .starts_with("tpm2-tools could not "),
                "{record}"
            );
        }
        let unanswered = refused("reached\nERROR: Esys_GetCapability(0x9A2)\n");
        assert!(
            unanswered
                .to_string()
                .starts_with("tpm2-tools could not list"),
            "{unanswered}"
        );
    }

    #[test]
    fn a_response_code_is_the_last_one_said_in_hexadecimal() {
        use super::code;
        assert_eq!(code("a (0x000009a2) b (0x9A2) c"), Some(0x9A2));
        assert_eq!(code("(0x1) then (0xZZ)"), Some(1));
        assert_eq!(code("(0x123456789)"), None);
        assert_eq!(code("(0x)"), None);
        assert_eq!(code("(0x12"), None);
        assert_eq!(code("nothing"), None);
        for step in super::Step::ALL {
            assert_eq!(
                super::refused(&format!("{}\n", step.word())),
                Error::Refused {
                    step,
                    code: None,
                    said: "nothing said".to_owned()
                }
            );
        }
    }

    #[test]
    fn only_the_counter_s_name_is_named() {
        assert_eq!(super::named(&said()), Ok(()));
        assert_eq!(super::named(""), Err(Error::Unnamed));
    }

    #[test]
    fn a_field_of_a_handle_s_mapping_is_read_by_its_key_and_the_key_it_is_inside() {
        use super::field_of;
        let said = said();
        assert_eq!(
            field_of(&said, INDEX, "attributes", "value").as_deref(),
            Some("0x22040014")
        );
        assert_eq!(
            field_of(&said, INDEX, "hash algorithm", "value").as_deref(),
            Some("0xB")
        );
        assert_eq!(field_of(&said, INDEX, "size", "").as_deref(), Some("8"));
        // A key inside another is not the outer one, and the next handle's
        // mapping is not this one's.
        assert_eq!(field_of(&said, INDEX, "value", ""), None);
        assert_eq!(field_of(&said, INDEX, "size", "value"), None);
        assert_eq!(field_of(&said, INDEX + 1, "size", ""), None);
        let two = format!("{INDEX:#x}:\n  name: x\n0x1a70002:\n  size: 8\n");
        assert_eq!(field_of(&two, INDEX, "size", ""), None);
        assert_eq!(field_of(&two, INDEX + 1, "size", "").as_deref(), Some("8"));
        // A line that is no key.
        assert_eq!(
            field_of(&format!("{INDEX:#x}:\n  garbled\n"), INDEX, "size", ""),
            None
        );
    }
}
