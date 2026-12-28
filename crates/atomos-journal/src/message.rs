// SPDX-License-Identifier: Apache-2.0

//! The catalogue of the journal's messages atomos says (decision 0256):
//! every entry that matters to whoever reads the journal after the fact --
//! a person at the machine, an administrator, `atomos doctor`, a test --
//! is an instance of a [`Message`], which names it by a 128-bit identifier
//! (`MESSAGE_ID`, as `sd-id128(3)` writes one), a name, a subject, what it
//! means and what to do about it.
//!
//! The catalogue is written once, here, and said as systemd's message
//! catalogue (`journalctl(1)`, `--catalog`; systemd's "Journal Message
//! Catalogs"), which every image carries under `/usr/lib/systemd/catalog/`:
//! `journalctl -x` explains an entry of atomos's as it explains one of
//! systemd's. A test reads what entries a test or a reader matches by their
//! identifier, never by their prose, which may be reworded (M0.112).

use std::fmt::Write as _;
use std::time::Duration;

use crate::entry::FieldName;

/// The account a message is about, by its name: `ATOMOS_ACCOUNT`, of
/// [`AUTHENTICATION_SUCCEEDED`] and [`AUTHENTICATION_FAILED`].
pub const ACCOUNT: FieldName = FieldName::new("ATOMOS_ACCOUNT");

/// Who asked for what a message records, by a word of its sayer's:
/// `ATOMOS_CALLER`, of [`AUTHENTICATION_SUCCEEDED`] and
/// [`AUTHENTICATION_FAILED`].
pub const CALLER: FieldName = FieldName::new("ATOMOS_CALLER");

/// The status a message's act ended with, by its name in its library's
/// headers -- PAM's `PAM_AUTH_ERR`: `ATOMOS_STATUS`, of
/// [`AUTHENTICATION_FAILED`].
pub const STATUS: FieldName = FieldName::new("ATOMOS_STATUS");

/// The unit that says [`AUTHENTICATION_SUCCEEDED`] and
/// [`AUTHENTICATION_FAILED`]: the login daemon's, named as its program
/// (roadmap M22.16). A SIEM is sent those messages only where journald says
/// this unit wrote them (decision 0356), so the daemon's carrier gives its
/// unit this name, read from here.
pub const LOGIN_UNIT: &str = "atomos-login.service";

/// One message of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    /// Its identifier, 128 bits drawn at random once and never reused.
    pub id: u128,
    /// Its name, in kebab case, as a terminal shows it beside the text.
    pub name: &'static str,
    /// What it is about, in a line: the catalogue's `Subject`.
    pub subject: &'static str,
    /// What it means.
    pub explanation: &'static str,
    /// What to do about it.
    pub remedy: &'static str,
}

impl Message {
    /// The identifier as the journal writes it: 32 lower-case hexadecimal
    /// digits.
    #[must_use]
    pub fn id(&self) -> String {
        format!("{:032x}", self.id)
    }
}

/// A mediator decided a request for access and recorded it (decision 0297
/// point 6): every access record of `atomos-access`, whichever mediator
/// wrote it.
pub static ACCESS_DECISION: Message = Message {
    id: 0xd9f7_be5b_06ff_4e81_94f5_934c_ed7b_67e3,
    name: "access-decision",
    subject: "A request for access decided",
    explanation: "A mediator of atomos -- the authority, a consent, an \
                  admission -- decided whether a subject may do something \
                  with an object, and recorded its decision here. \
                  ATOMOS_ACCESS_SUBJECT names who asked, ATOMOS_ACCESS_OBJECT \
                  what for and ATOMOS_ACCESS_VERB to do what; \
                  ATOMOS_ACCESS_VERDICT is the answer (allow, once, ask or \
                  refuse), ATOMOS_ACCESS_SOURCE where it came from, and \
                  ATOMOS_ACCESS_PRESENT whether the person was present. An \
                  entry counts as a record only where a mediator's system \
                  unit wrote it, as journald's own fields say.",
    remedy: "Nothing, where the decision was the one meant. Where a request \
             was refused that should have been granted, the source names \
             what decided it: the project's signed configuration, a \
             package's rule, the person's answer or a failure, which the \
             mediator's entries around this one name.",
};

/// A dataset a pool's record says was made or found is not there (the owner's
/// D-20261225-0413-3): said by `atomos-pools lost`, the pool's unit without
/// root, from the facts the import and the key units laid, and never made
/// again, empty.
pub static DATASET_MISSING: Message = Message {
    id: 0xc8a6_05f1_6778_f8c1_0fa9_ed48_d059_1b5e,
    name: "dataset-missing",
    subject: "A dataset of a pool is missing",
    explanation: "The pool's record of its datasets -- the user property \
                  atomos:made of its root dataset -- says that \
                  ATOMOS_DATASET was made or found on the pool ATOMOS_POOL, and the \
                  pool does not have it: what it kept was lost, or a person \
                  destroyed it. atomos does not make it again, empty, \
                  which would start its services on nothing: its mount \
                  is held, and every service that keeps its state there \
                  is not started. Everything else on the machine starts.",
    remedy: "Bring the data back by a restore of the pool from its backups: \
             atomos restore orders it, and the machine's next image carries \
             the order. Where no backup holds it and its data is given up, \
             it cannot be made anew, empty, by atomos yet. Where the \
             dataset is there under another name, it was renamed by hand: \
             give it back its name.",
};

/// An application of the desktop did not answer for [`UNANSWERED`] or
/// longer (roadmap M7.81; the desktop's rulebook, R16.4): said by the
/// compositor of any client it waited for, from outside; an app of atomos's
/// own says its main loop's stand from inside as [`MAIN_LOOP_DID_NOT_ANSWER`].
/// Under [`UNANSWERED_LONG`] it is a notice, from there on a warning.
pub static APP_DID_NOT_ANSWER: Message = Message {
    id: 0x0dd7_789f_5e93_40a3_8930_a412_3a8c_a00b,
    name: "app-did-not-answer",
    subject: "An application did not answer for a quarter of a second or longer",
    explanation: "An application kept the person waiting: for 250 ms or \
                  longer it did not take what it was given. Under 100 ms an \
                  answer feels instant; from 250 ms on a person sees the \
                  application hang (the thresholds Apple measures hangs by). \
                  The compositor says it of any client, atomos's or \
                  another's, that it pinged -- as it sent it a press of a \
                  key or a button or a frame of scrolling, configured a \
                  window of it the person laid out anew (maximised, \
                  restored, tiled or resized), asked it to close a window, \
                  or, a part of the shell, asked it to show -- and that \
                  answered late or not at all: ATOMOS_AWAITED names what \
                  it was asked for meanwhile (press, scroll, configure, \
                  close, show) and ATOMOS_VISIBLE whether a window of it \
                  was shown. ATOMOS_APP_ID names the application, unknown \
                  where no window of it gave an identifier (a part of the \
                  shell that hangs before it shows one), \
                  ATOMOS_UNANSWERED_MS how long it did not answer, and \
                  ATOMOS_ANSWERED whether it answered at last (yes) or the \
                  entry was said before it did (no). An entry is said as \
                  the quarter second passes, while it still hangs, so that \
                  it is there however the hang ends, another as it answers, \
                  and another as the client goes unanswered, its \
                  ATOMOS_ANSWERED no. An app of atomos's own says the same \
                  hang from inside as main-loop-did-not-answer, with what \
                  its main loop was doing. No entry holds a window's title \
                  or contents, or what was typed.",
    remedy: "Where it happens again, read the application's own \
             main-loop-did-not-answer of the same time, where it says one: \
             it names the work and the system call. Where it says none, the \
             application is not atomos's: report the hang to its \
             maintainers with the entry.",
};

/// An app of atomos's own noticed, from a thread of its own, that its main
/// loop did not answer for [`UNANSWERED`] or longer (roadmap M7.81; the
/// desktop's rulebook, R16.5): what [`APP_DID_NOT_ANSWER`] says from
/// outside, said from inside with the work the loop was doing and where its
/// main thread waited. One hang can so leave one entry of each. Under
/// [`UNANSWERED_LONG`] it is a notice, from there on a warning.
pub static MAIN_LOOP_DID_NOT_ANSWER: Message = Message {
    id: 0x6370_7693_87b7_404b_baf1_320d_fa1c_802e,
    name: "main-loop-did-not-answer",
    subject: "An application's main loop did not answer for a quarter of a second or longer",
    explanation: "An application of atomos's own noticed that its main loop \
                  stood still for 250 ms or longer, from 250 ms on a hang a \
                  person sees: what the compositor says of it from outside \
                  as app-did-not-answer, said from inside, with where. \
                  ATOMOS_HANDLER names the work the loop was doing (key, \
                  button, scroll, touch, frame or worker-report), \
                  ATOMOS_SYSTEM_CALL the system call its main thread waited \
                  in (none where it was computing), ATOMOS_WAIT_CHANNEL the \
                  kernel's function it slept in, and ATOMOS_FILE_KIND and \
                  ATOMOS_FILE_SYSTEM the kind of the file the call was made \
                  on and its file system -- never its path or name. \
                  ATOMOS_APP_ID names the application, ATOMOS_UNANSWERED_MS \
                  how long its loop stood, and ATOMOS_ANSWERED whether it \
                  went on at last (yes) or the entry was said before it did \
                  (no): an entry as the quarter second passes and another as \
                  it goes on. One hang the compositor also saw leaves an \
                  entry of each, of the same unit at overlapping times: one \
                  hang. No entry holds a window's title or contents, a \
                  file's path or name, or what was typed.",
    remedy: "Read what the main loop was doing: a system call on a file is \
             work it should hand to a worker thread (the desktop's \
             rulebook, R12.4); a futex is a lock another thread held; none \
             is a long computation. Report it to the application's \
             maintainers with the entry.",
};

/// How long an application may not answer before [`APP_DID_NOT_ANSWER`]
/// and [`MAIN_LOOP_DID_NOT_ANSWER`] are said of it: 250 ms, from which on a
/// person sees it hang.
pub const UNANSWERED: Duration = Duration::from_millis(250);

/// How long an application may not answer before either message of it is
/// a warning rather than a notice: a second.
pub const UNANSWERED_LONG: Duration = Duration::from_secs(1);

/// The application an entry is about, by its application identifier.
pub const APP_ID: FieldName = FieldName::new("ATOMOS_APP_ID");

/// How long, in milliseconds, an application did not answer.
pub const UNANSWERED_MS: FieldName = FieldName::new("ATOMOS_UNANSWERED_MS");

/// Whether the application answered at last: `yes`, or `no` where the entry
/// is said before it did.
pub const ANSWERED: FieldName = FieldName::new("ATOMOS_ANSWERED");

/// What the compositor asked an application's answer for while it waited
/// for it: `press`, `scroll`, `configure`, `close` and `show`, those asked
/// for, in that order.
pub const AWAITED: FieldName = FieldName::new("ATOMOS_AWAITED");

/// Whether a window of the application was shown while the compositor
/// waited: `yes` or `no`.
pub const VISIBLE: FieldName = FieldName::new("ATOMOS_VISIBLE");

/// The work an app's main loop was doing as it did not answer.
pub const HANDLER: FieldName = FieldName::new("ATOMOS_HANDLER");

/// The system call an app's main thread waited in, by its name; `none`
/// where it was computing.
pub const SYSTEM_CALL: FieldName = FieldName::new("ATOMOS_SYSTEM_CALL");

/// The kernel's function an app's main thread slept in, as `proc(5)`'s
/// `wchan` names it.
pub const WAIT_CHANNEL: FieldName = FieldName::new("ATOMOS_WAIT_CHANNEL");

/// The kind of the file the system call an app's main thread waited in was
/// made on: `regular file`, `directory`, `pipe`, `socket`, `character
/// device`, `block device`, or the kernel's name of an anonymous inode --
/// never the file's path or name.
pub const FILE_KIND: FieldName = FieldName::new("ATOMOS_FILE_KIND");

/// The type of the file system that holds that file, as `proc(5)`'s
/// `mountinfo` names it; absent where it is on no mount: a pipe, a socket.
pub const FILE_SYSTEM: FieldName = FieldName::new("ATOMOS_FILE_SYSTEM");

/// A person's authentication succeeded: the login daemon judged the
/// password -- or whatever else PAM asked -- right for the account, for the
/// greeter, a session's lock screen or a service of the machine's that asks
/// a person's password through PAM.
pub static AUTHENTICATION_SUCCEEDED: Message = Message {
    id: 0x87be_9985_4094_46bd_a54a_d784_726c_6c44,
    name: "authentication-succeeded",
    subject: "A person authenticated",
    explanation: "The login daemon ran PAM's authentication for an account and \
                  it succeeded: the person proved they are who the account \
                  is. ATOMOS_ACCOUNT names the account, ATOMOS_CALLER who \
                  asked -- the greeter, a session's lock screen, or root for \
                  a service of the machine's such as the text console's \
                  login or polkit. Shipped to a security receiver as OCSF's \
                  Authentication, a logon that succeeded.",
    remedy: "Nothing, where the person was meant to log in. Where nobody \
             should have, the account's password is known to someone else: \
             change it, and read the entries of the same account before this \
             one for the guesses that led to it.",
};

/// A person's authentication failed: the login daemon judged what was
/// given wrong, the account may not log in now, or PAM could not judge and
/// the daemon failed closed.
pub static AUTHENTICATION_FAILED: Message = Message {
    id: 0x92a8_b61d_9b0a_4ced_a9a5_47d2_fcf6_4ce6,
    name: "authentication-failed",
    subject: "A person's authentication failed",
    explanation: "The login daemon ran PAM's authentication for an account and \
                  it did not succeed. ATOMOS_ACCOUNT names the account, \
                  ATOMOS_CALLER who asked, and ATOMOS_STATUS PAM's status, \
                  which says why: a wrong password (PAM_AUTH_ERR), an \
                  account that may not log in now (PAM_ACCT_EXPIRED, \
                  PAM_NEW_AUTHTOK_REQD, PAM_PERM_DENIED), or a stack that \
                  could not judge (PAM_SYSTEM_ERR, PAM_AUTHINFO_UNAVAIL), \
                  where the daemon fails closed. Shipped to a security \
                  receiver as OCSF's Authentication, a logon that failed.",
    remedy: "One failure is a mistyped password. Many for one account in a \
             short time are guesses, which the password policy's throttle \
             slows down: find who asked, and whether the account's password \
             must be changed. A stack that could not judge needs its PAM \
             configuration and the entries around this one read.",
};

/// The login daemon gave up an authentication because Linux-PAM's next step
/// did not come within its bound, or the transaction's thread was gone
/// (REQ-LOGIN-44): the person or program that asked was answered
/// `Unavailable`.
pub static AUTHENTICATION_STEP_MISSING: Message = Message {
    id: 0x0277_780a_7868_6501_289d_2e78_7883_1140,
    name: "authentication-step-missing",
    subject: "An authentication given up: PAM's next step did not come",
    explanation: "The login daemon waits a bounded time for each step of a \
                  PAM transaction -- a prompt, a message or the verdict -- \
                  and fails closed where none comes, so that a module that \
                  hangs never holds a person or the daemon. The entry names \
                  who asked, for which account, and the bound, or says that \
                  the transaction's thread was gone.",
    remedy: "Read the entries of the PAM modules of the stack just before \
             this one: a module that waits on a network, a device or a \
             service that is not there takes this long. Mend that module's \
             cause; the authentication is not retried by itself.",
};

/// A program left out entries of one line of its source, for their number:
/// [`crate::limit`].
pub static ENTRIES_LEFT_OUT: Message = Message {
    id: 0xfdac_e22a_75b8_4508_b6bb_5001_fb22_5e10,
    name: "entries-left-out",
    subject: "Entries left out for their number",
    explanation: "One line of the program's source said more entries within \
                  the interval than the journal takes from it, and the rest \
                  were left out, counted. The entry names the line, how many \
                  were left out and in how long. A program that says the same \
                  thing that often is usually caught in a loop: something it \
                  needs failing again at once, such as a permission refused \
                  or a peer that is not there.",
    remedy: "Read the entries of the same program just before this one: the \
             first of the run says what failed. Mend that cause; the entries \
             stop by themselves.",
};

/// An output of the compositor showed fewer than half the frames of its
/// refresh for a second (roadmap M7.75): said once as such an episode
/// begins, with its cause.
pub static FRAME_RATE_FELL: Message = Message {
    id: 0xf983_4de1_e761_4ecc_b1c7_1c8a_2576_7664,
    name: "frame-rate-fell",
    subject: "An output showed fewer than half the frames of its refresh",
    explanation: "For a second, a monitor showed fewer than half as many new \
                  frames as it refreshes, while what it shows was changing: \
                  either what changed waited for the compositor, or a window \
                  that had drawn at least half the refresh a second before \
                  went on drawing, fewer. ATOMOS_OUTPUT names the monitor, \
                  ATOMOS_FRAMES_PRESENTED counts the frames it showed in that \
                  second and ATOMOS_FRAMES_WANTED the refreshes something \
                  waited at, ATOMOS_REFRESH_MILLIHERTZ is its refresh, and \
                  ATOMOS_CAUSE says why: gpu-reset (the GPU failed a frame: \
                  its driver reset the GPU or cancelled the work), \
                  mode-change (a monitor's mode or \
                  refresh was set anew), software-rendering (frames are drawn \
                  by the processor, for want of a graphics unit), \
                  thermal-or-power (the GPU drawn on or a processor was held \
                  back for heat or for a limit of power: a reason the \
                  hardware held as the drop began, or one it counted since \
                  it was last asked), gpu-drawing \
                  or processor-drawing (frames begun in time took longer than \
                  their chance allowed, mostly on the GPU or on the \
                  processor), late-start (the compositor began its frames too \
                  late, its loop busy elsewhere or not given the processor), \
                  display (frames drawn in time reached the screen late), or \
                  client (the window named by ATOMOS_APP_ID gave its frames \
                  slower while the compositor kept up). Whatever the cause, \
                  ATOMOS_THROTTLE_REASONS names what held the hardware back, \
                  each part and the driver's reason, as card0/gt0:pl1 or \
                  core/0-1:thermal. The entry is \
                  said once an episode begins; each output's frames-presented \
                  entry counts the episodes by cause and their time.",
    remedy: "Read the entries of the compositor and of the machine around \
             it. For gpu-reset, the kernel's lines name the GPU's fault; for \
             software-rendering, give the machine a graphics unit its image \
             supports; for thermal-or-power, the reasons named say whether \
             heat or a limit of power held it back: let the machine breathe, \
             clean its fans, or give it its power supply; for gpu-drawing, \
             processor-drawing and late-start, \
             see whether the machine was busy at the time; for client, the \
             application named is the one to look at.",
};

/// An output's frames over a period (roadmap M7.75): what the compositor
/// showed on it, every ten minutes and at the session's end.
pub static FRAMES_PRESENTED: Message = Message {
    id: 0xae19_5c98_1e61_459a_82d9_563f_aedf_62cb,
    name: "frames-presented",
    subject: "The frames a monitor showed over a period",
    explanation: "The compositor counts the frames of each monitor and says \
                  them every ten minutes, at the session's end and when the \
                  monitor goes. ATOMOS_OUTPUT names the monitor and \
                  ATOMOS_PERIOD_US the length counted; ATOMOS_FRAMES_PRESENTED \
                  counts the new frames shown and ATOMOS_FRAMES_MISSED the \
                  refreshes at which something waited to be shown that a \
                  frame could have carried; ATOMOS_DRAW_P50_US and \
                  ATOMOS_DRAW_P99_US are percentiles of a frame's drawing, \
                  from its start until the GPU finished it, and \
                  ATOMOS_PRESENT_P50_US and ATOMOS_PRESENT_P99_US of the \
                  time from the change a frame shows -- a window's commit, \
                  an animation's step -- until it was light; ATOMOS_RENDERER \
                  says whether the GPU or the processor draws, and \
                  ATOMOS_REFRESH_MILLIHERTZ and ATOMOS_VARIABLE_REFRESH the \
                  monitor's refresh. ATOMOS_DROPS counts the frame-rate-fell \
                  episodes that began, each cause's in its own \
                  ATOMOS_DROPS_ field, and ATOMOS_DROPPED_US the time they \
                  lasted within the period. A monitor that showed nothing \
                  new -- a still picture -- says so with no frame.",
    remedy: "Nothing: it is a record. Where it counts drops, their \
             frame-rate-fell entries say why.",
};

/// The hardware test harness measured a claim of the machine's hardware
/// and recorded it (decision 0263): every record of the program.
pub static HARDWARE_CLAIM: Message = Message {
    id: 0x7d7c_86db_3e45_46c5_a5ce_95cb_b7ef_a89f,
    name: "hardware-claim",
    subject: "A claim of the hardware measured on this machine",
    explanation: "The hardware test harness measured one claim of this \
                  machine's hardware -- sleep, the lid, power, heat, the \
                  GPU, the input's latency -- and recorded it here, beside \
                  what the machine's services said at the time. \
                  ATOMOS_CLAIM names the claim, ATOMOS_VERDICT says whether \
                  it held, failed, was unmet or invalid, or was recorded for \
                  its trend, ATOMOS_REQUIREMENTS names what it verifies, \
                  each ATOMOS_MEASURE_ field is a measure with its unit, and \
                  ATOMOS_RECORD is the record whole.",
    remedy: "Nothing, where it held or was recorded. Where it failed, read \
             the record's evidence and the entries of the machine's \
             services around it; where it was invalid, measure it again; \
             where it was unmet, give the claim what it needs.",
};

/// The hardware test harness began or ended a step of a run -- a
/// recording of the machine's displays, sleep or gestures -- and said so as
/// it happened (decision 0263).
pub static HARDWARE_STEP: Message = Message {
    id: 0x4544_2b84_5293_4b0b_a8f9_1088_937d_b3d3,
    name: "hardware-step",
    subject: "A step of a hardware measurement on this machine",
    explanation: "The hardware test harness began or ended one step of a \
                  run on this machine -- a recording of its displays, its \
                  sleep or its gestures -- and said so as it happened, so \
                  that the entries of the machine's services between a \
                  step's start and its end are read beside it. The record \
                  of the claim the step measured follows as a hardware-claim \
                  entry.",
    remedy: "Nothing: the entry marks a step. Where a step began and no end \
             follows, the harness stopped within it; read its controller's \
             output.",
};

/// The compositor took an input device for its session: every device
/// libinput added to the seat, each time it added one -- a device plugged
/// in, made, or taken again as the session came back to the front. Its
/// fields name the device as the kernel does: [`INPUT_NAME`] and
/// [`INPUT_NODE`]. Once it is said, libinput has read the device's state
/// and hears what it does from then on: the hardware test harness plays a
/// virtual device only after this entry (decision 0263, amendment of
/// 2026-12-26).
pub static INPUT_DEVICE_TAKEN: Message = Message {
    id: 0x1918_cb86_9546_f147_2cfb_23c0_b4d8_73c7,
    name: "input-device-taken",
    subject: "An input device taken by the session",
    explanation: "The session's compositor took an input device -- a \
                  keyboard, a mouse, a touchpad -- from the seat, through \
                  logind and libinput, and reads it from now on. \
                  ATOMOS_INPUT_NAME is the device's name and \
                  ATOMOS_INPUT_NODE its event node, as the kernel names \
                  them. A device is taken each time it is added: plugged \
                  in, and again whenever the session comes back to the \
                  front of its seat.",
    remedy: "Nothing: it says what the session reads. Where a device does \
             nothing in the session, this entry says whether the session \
             was given it: with one, look at the device's settings; \
             without, read logind's and the compositor's entries around \
             the time it was plugged in.",
};

/// The field of an [`INPUT_DEVICE_TAKEN`] entry that names the device, as
/// the kernel does (`EVIOCGNAME`).
pub const INPUT_NAME: FieldName = FieldName::new("ATOMOS_INPUT_NAME");

/// The field of an [`INPUT_DEVICE_TAKEN`] entry that is the device's event
/// node, `/dev/input/eventN`.
pub const INPUT_NODE: FieldName = FieldName::new("ATOMOS_INPUT_NODE");

/// Whether an entry, by its fields as `field` gives them, is an
/// [`INPUT_DEVICE_TAKEN`] of the device `name` at `node`: the message's
/// identifier in `MESSAGE_ID`, the device's name in [`INPUT_NAME`] and its
/// node in [`INPUT_NODE`]. Read here, beside the message, so that the one
/// place that says it stays the one place its constant is used (C-WARNINGS-2):
/// the hardware test harness waits for the entry before it plays a device
/// (decision 0263, amendment of 2026-12-26).
#[must_use]
pub fn says_input_device_taken<'a>(
    field: impl Fn(&str) -> Option<&'a [u8]>,
    name: &str,
    node: &str,
) -> bool {
    field("MESSAGE_ID") == Some(INPUT_DEVICE_TAKEN.id().as_bytes())
        && field(INPUT_NAME.word()) == Some(name.as_bytes())
        && field(INPUT_NODE.word()) == Some(node.as_bytes())
}

/// The keyring said at its start which periods it keeps its certificates
/// by (Q-266): every start of `atomos-keyring`.
pub static KEYRING_PERIODS: Message = Message {
    id: 0x7140_dfc3_22fe_44f7_9222_80d7_458c_1fb8,
    name: "keyring-periods",
    subject: "The periods the keyring keeps the internal CA's certificates by",
    explanation: "The keyring said at its start which periods it keeps. \
                  ATOMOS_PERIODS is shipped where they are an image's own, \
                  and short where the keyring's configuration says so: the \
                  long run's, which only the image of a machine under test \
                  on the virtual clock is given. The entry's message says \
                  how long the internal CA's servers' intermediate lasts, \
                  how long before its end another is issued, and how often \
                  the watch looks.",
    remedy: "Nothing, where it says shipped, or short on a machine under \
             test. Short anywhere else means the machine carries a keyring \
             configuration no build of its image writes: install the image \
             as its build made it.",
};

/// A client of a network this machine hands addresses out on asked DHCP
/// for a name it may not have, and its lease was named nothing (decision
/// 0076): said once by `atomos-lease-names` for as long as it asks.
pub static LEASE_NAME_REFUSED: Message = Message {
    id: 0xde4a_8ce0_c49f_4e2c_92cc_df02_eb38_600d,
    name: "lease-name-refused",
    subject: "A lease refused the name its client asked for",
    explanation: "A client asked this machine's DHCP server for a name, and \
                  its address is answered by no name: the name is one no \
                  client is given (wpad, isatap, localhost), one the network \
                  publishes already, the name of a machine of the project \
                  that its file binds to another hardware address or to \
                  none, or one another lease holds while that lease lasts. \
                  ATOMOS_LEASE_NAME names the name, ATOMOS_HARDWARE the \
                  hardware address that asked, ATOMOS_ADDRESS the address \
                  it was leased and ATOMOS_REASON why: never, published, \
                  reserved or held. It is said once, and again only after \
                  the client stopped asking and came back.",
    remedy: "Nothing, where the client is not the one the name belongs to: \
             the name stays its owner's. Where it is, give the machine \
             another name, or its hardware address in the project's file \
             of machines; a name held by another lease is free once that \
             lease ends.",
};

/// A program said, as it ended, what the unit it ran in held at most
/// (measurement 0240, amended 2026-12-26): every part of the updater a unit
/// starts.
pub static UNIT_MEMORY_PEAK: Message = Message {
    id: 0x6959_6718_e1b3_455e_80f2_933f_aa90_733f,
    name: "unit-memory-peak",
    subject: "The most memory a unit held",
    explanation: "A program of atomos's ended and said the most memory the \
                  unit it ran in held until then, as the kernel counts it for \
                  the unit's group (memory.peak). _SYSTEMD_UNIT names the \
                  unit and ATOMOS_MEMORY_PEAK is the number of bytes. systemd \
                  says the same of a unit that stops only where it used a \
                  second of processor time, 64 MiB or a mebibyte of a disk, \
                  and a unit made for one connection is gone once it ends: \
                  the program says it itself, so that every run of it can be \
                  held to the share of the memory its measurement gives it.",
    remedy: "Nothing: the entry is a reading. Where the number is above the \
             part's share in measurement 0240, the part grew: measure it \
             again and find what it holds.",
};

/// The compositor's frames of an interval, each attributed to what wanted
/// it (roadmap M22.426): the first message of debug priority, said only
/// for an interval in which a frame was dispatched or a surface committed.
pub static FRAMES_ATTRIBUTED: Message = Message {
    id: 0x996d_9470_1898_4783_ae23_9a1c_3580_746d,
    name: "frames-attributed",
    subject: "The compositor's frames, and whom they were for",
    explanation: "The compositor counted the frames its monitors drew, and \
                  those it found to change nothing, over an interval, and \
                  attributed each to what wanted it: a client's surface by \
                  its damage or by a frame callback it asked for, or the \
                  compositor's own pointer, animation or scene. \
                  ATOMOS_INTERVAL_US is the interval's length, \
                  ATOMOS_FRAMES_DRAWN and ATOMOS_FRAMES_UNCHANGED the \
                  frames, each ATOMOS_COMPOSITOR_ field the compositor's own \
                  frames of one cause, and each ATOMOS_FRAME_SOURCE one \
                  surface: the surface, whether it was seen, its commits and \
                  its frames by cause and outcome, and last its client by who \
                  named it -- role= and the role the compositor granted a part \
                  of the shell, app= and the id a sandbox gave an app, or \
                  claimed= and the id an app's own window claims, each name \
                  an app or a sandbox gave quoted whole. No \
                  title and nothing a client shows is said. A desktop at rest \
                  says none.",
    remedy: "Nothing while a person works at the machine. Where frames are \
             drawn with nobody at it, the surface with the most frames is \
             the one that draws: a client asking for a frame callback at \
             every refresh without changing anything animates something \
             nobody sees.",
};

/// A memory controller's counts of errors can be read again after they
/// could not be (roadmap M7.16).
pub static MEMORY_ERROR_COUNTS_READ_AGAIN: Message = Message {
    id: 0xf16c_96e4_2668_1fa8_ce90_8d0d_3759_bcd8,
    name: "memory-error-counts-read-again",
    subject: "A memory controller's error counts can be read again",
    explanation: "The counts of corrected and uncorrected errors the \
                  kernel's EDAC keeps for a memory controller could not be \
                  read, and now can: ATOMOS_CONTROLLER names the \
                  controller, ATOMOS_CORRECTED and ATOMOS_UNCORRECTED its \
                  counts now. A rise since they were last read is said \
                  beside this entry.",
    remedy: "Nothing.",
};

/// A memory controller's counts of errors fell: somebody reset them
/// (`reset_counters`), and what the health watch counts from is the new
/// count (roadmap M7.16).
pub static MEMORY_ERROR_COUNTS_RESET: Message = Message {
    id: 0x82b0_2d40_304f_5204_d5f3_a9f6_c451_6fb5,
    name: "memory-error-counts-reset",
    subject: "A memory controller's error counts were reset",
    explanation: "The counts of corrected and uncorrected errors the \
                  kernel's EDAC keeps for a memory controller fell, which \
                  only a reset of them does: ATOMOS_CONTROLLER names the \
                  controller, ATOMOS_CORRECTED and ATOMOS_UNCORRECTED its \
                  counts now. The health watch counts from them on.",
    remedy: "Nothing, where an administrator reset them. Otherwise read \
             the kernel's lines of the controller around this entry.",
};

/// A memory controller's counts of errors cannot be read: what is not
/// known is never said to be well (roadmap M7.16).
pub static MEMORY_ERROR_COUNTS_UNREAD: Message = Message {
    id: 0x70f8_a52f_eebc_804c_7adf_7a4b_f902_259a,
    name: "memory-error-counts-unread",
    subject: "A memory controller's error counts cannot be read",
    explanation: "The kernel's EDAC lists a memory controller whose counts \
                  of corrected and uncorrected errors cannot be read, or \
                  say what the kernel never writes: ATOMOS_CONTROLLER names \
                  the controller. Until they can be read, the health watch \
                  counts no error of it as none: its verdict names the \
                  controller unread, and the claim on the memory's errors \
                  fails.",
    remedy: "Read the kernel's lines of the controller and its EDAC \
             driver around this entry; a driver that fails to read its \
             hardware's counters says why there.",
};

/// A memory controller counted more errors its memory corrected (roadmap
/// M7.16, Q-294).
pub static MEMORY_ERRORS_CORRECTED: Message = Message {
    id: 0x12aa_bfc6_ec7d_4f5e_6ae6_b6a8_c9e3_df13,
    name: "memory-errors-corrected",
    subject: "A memory controller corrected errors",
    explanation: "The kernel's EDAC counted more errors that a memory \
                  controller's error correction corrected: no data was \
                  lost, but memory that keeps needing correction is \
                  failing. ATOMOS_CONTROLLER names the controller, \
                  ATOMOS_CORRECTED its count now and ATOMOS_ADDED the rise; \
                  each ATOMOS_MODULE names a module with errors, by its \
                  label and its place, and its counts. The kernel takes a \
                  page that keeps failing out of use itself.",
    remedy: "Watch the count. Where it keeps rising, or one module holds \
             most of it, replace that module at the next opportunity.",
};

/// A memory controller counted errors its memory could not correct
/// (roadmap M7.16, Q-294).
pub static MEMORY_ERRORS_UNCORRECTED: Message = Message {
    id: 0x061a_e484_8683_d264_1a8e_a597_6d17_0079,
    name: "memory-errors-uncorrected",
    subject: "A memory controller met errors it could not correct",
    explanation: "The kernel's EDAC counted more errors that a memory \
                  controller could not correct: data in memory was wrong, \
                  and what held it may have failed or stopped the machine. \
                  ATOMOS_CONTROLLER names the controller, ATOMOS_UNCORRECTED \
                  its count now and ATOMOS_ADDED the rise; each \
                  ATOMOS_MODULE names a module with errors, by its label \
                  and its place, and its counts.",
    remedy: "Replace the module the counts name as soon as possible, and \
             read the kernel's machine-check lines around this entry for \
             what was affected.",
};

/// A hardware monitor's sensor passed a critical limit: a critical, lower
/// critical or emergency mark, a fan's alarm, a temperature's own alarm
/// (roadmap M7.16).
pub static SENSOR_PAST_CRITICAL_LIMIT: Message = Message {
    id: 0xffd4_634b_80a0_3531_ccee_e476_7e1f_59d1,
    name: "sensor-past-critical-limit",
    subject: "A sensor passed a critical limit",
    explanation: "A hardware monitor's driver raised a critical alarm -- a \
                  critical, lower critical or emergency mark, a fan's, a \
                  temperature's own -- or a temperature reached its \
                  critical mark: past it the hardware is in danger, and the \
                  machine may throttle or turn itself off. ATOMOS_DEVICE \
                  names the monitor, ATOMOS_CHIP its chip and \
                  ATOMOS_ATTRIBUTE the alarm or the input; a temperature's \
                  entry has ATOMOS_READING and ATOMOS_LIMIT, in \
                  millidegrees Celsius. The limits are the driver's own.",
    remedy: "Look at the machine: its cooling, its fans, the air around \
             it, its load. A fan that stopped or a heat sink that came \
             loose is mended before the machine runs on.",
};

/// A hardware monitor's sensor passed a high or low mark, or raised an
/// alarm that is not critical (roadmap M7.16).
pub static SENSOR_PAST_LIMIT: Message = Message {
    id: 0x558d_859e_eb29_ec85_5c23_db63_3899_fc14,
    name: "sensor-past-limit",
    subject: "A sensor passed a limit",
    explanation: "A hardware monitor's driver raised an alarm that is not \
                  critical: a high or a low mark, a voltage's or a \
                  current's own alarm, a power cap, a chassis opened. \
                  ATOMOS_DEVICE names the monitor, ATOMOS_CHIP its chip and \
                  ATOMOS_ATTRIBUTE the alarm. The limits are the driver's \
                  own.",
    remedy: "Look at what the alarm names; a voltage out of its range \
             points at the power supply, a chassis opened at the machine's \
             case.",
};

/// A sensor said past a limit is within it again (roadmap M7.16).
pub static SENSOR_WITHIN_LIMIT: Message = Message {
    id: 0x2c52_4adf_5694_62f4_cd01_6a54_5112_2db7,
    name: "sensor-within-limit",
    subject: "A sensor is within its limit again",
    explanation: "A sensor the health watch said past a limit is within \
                  it again: its driver's alarm is down, or its temperature \
                  below the mark. ATOMOS_DEVICE, ATOMOS_CHIP and \
                  ATOMOS_ATTRIBUTE name it as its entry did.",
    remedy: "Nothing; where it keeps passing its limit and coming back, \
             look at its cause as for the first entry.",
};

/// Every sensor is within its limits again (roadmap M7.16).
pub static SENSORS_WITHIN_LIMITS: Message = Message {
    id: 0x372e_6b2e_1c06_ad25_f4f8_c1c6_ac8c_b5c4,
    name: "sensors-within-limits",
    subject: "Every sensor is within its limits again",
    explanation: "No hardware monitor's driver has an alarm raised and no \
                  temperature is at a critical mark any more: every sensor \
                  the health watch said past a limit is back within it.",
    remedy: "Nothing.",
};

/// Every message of the catalogue, in the order of their names.
pub static MESSAGES: &[&Message] = &[
    &ACCESS_DECISION,
    &APP_DID_NOT_ANSWER,
    &AUTHENTICATION_FAILED,
    &AUTHENTICATION_STEP_MISSING,
    &AUTHENTICATION_SUCCEEDED,
    &DATASET_MISSING,
    &ENTRIES_LEFT_OUT,
    &FRAME_RATE_FELL,
    &FRAMES_ATTRIBUTED,
    &FRAMES_PRESENTED,
    &HARDWARE_CLAIM,
    &HARDWARE_STEP,
    &INPUT_DEVICE_TAKEN,
    &KEYRING_PERIODS,
    &LEASE_NAME_REFUSED,
    &MAIN_LOOP_DID_NOT_ANSWER,
    &MEMORY_ERROR_COUNTS_READ_AGAIN,
    &MEMORY_ERROR_COUNTS_RESET,
    &MEMORY_ERROR_COUNTS_UNREAD,
    &MEMORY_ERRORS_CORRECTED,
    &MEMORY_ERRORS_UNCORRECTED,
    &SENSOR_PAST_CRITICAL_LIMIT,
    &SENSOR_PAST_LIMIT,
    &SENSOR_WITHIN_LIMIT,
    &SENSORS_WITHIN_LIMITS,
    &UNIT_MEMORY_PEAK,
];

/// The catalogue as systemd's message catalogue writes it: for each
/// message, `-- ` and its identifier, its headers, an empty line and its
/// text. Every image carries it as `/usr/lib/systemd/catalog/atomos.catalog`.
#[must_use]
pub fn catalogue() -> String {
    let mut text = String::from(
        "#  SPDX-License-Identifier: Apache-2.0\n#\n\
         #  atomos's messages, as journalctl -x explains them (decision 0256).\n",
    );
    for message in MESSAGES {
        let _ = write!(
            text,
            "\n-- {}\nSubject: {}\nDefined-By: atomos\n\n{}\n\nWhat to do: {}\n",
            message.id(),
            message.subject,
            message.explanation,
            message.remedy
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{ENTRIES_LEFT_OUT, MESSAGES, catalogue};

    #[test]
    fn each_message_has_an_identifier_and_a_name_of_its_own_in_name_order() {
        let ids: BTreeSet<u128> = MESSAGES.iter().map(|message| message.id).collect();
        let names: Vec<&str> = MESSAGES.iter().map(|message| message.name).collect();
        assert_eq!(ids.len(), MESSAGES.len());
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
        for message in MESSAGES {
            assert_ne!(message.id, 0, "{}", message.name);
            assert!(
                message
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
                "{}",
                message.name
            );
            for text in [message.subject, message.explanation, message.remedy] {
                assert!(!text.is_empty() && !text.contains('\n'), "{}", message.name);
            }
        }
    }

    #[test]
    fn an_identifier_is_said_as_thirty_two_hexadecimal_digits() {
        assert_eq!(ENTRIES_LEFT_OUT.id(), "fdace22a75b84508b6bb5001fb225e10");
    }

    #[test]
    fn the_catalogue_is_said_as_systemd_s_message_catalogue() {
        let text = catalogue();
        assert!(text.contains(
            "\n-- fdace22a75b84508b6bb5001fb225e10\nSubject: Entries left out for their number\nDefined-By: atomos\n\nOne line of"
        ));
        assert_eq!(text.matches("\n-- ").count(), MESSAGES.len());
    }
}
