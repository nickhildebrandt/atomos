// SPDX-License-Identifier: Apache-2.0

//! The scanners on the machine's USB as the service knows them (decision
//! 0305; SC-1): each device that carries IPP over USB asked whether it
//! scans as soon as it is plugged, on a thread of its own, so that a list
//! answers from what is known and never waits for a device.
//!
//! - **Asked once a plug, at once and apart.** A plug the machine's USB
//!   shows that was not asked yet is asked -- its capabilities, within
//!   [`PROBED_WITHIN`] -- by a thread of its own, at the announcement that
//!   it came, or at the list that finds it first: a device that does not
//!   answer costs its own question alone, and no other device waits for
//!   it. What it said is kept for the plug: a scanner's make and model; a
//!   device that answered as no scanner, or did not answer in time, as
//!   none. One that could not be claimed or asked to be asked later is
//!   kept as nothing, and asked again at the next announcement or list.
//!   What a question came to is said on the journal once it is kept -- a
//!   scanner and its make and model, a device that answered as none, why
//!   one could not be asked -- so that a list asked after the line answers
//!   from it; one that could not be opened is said as it is opened, and a
//!   device gone by its absence from the list alone.
//! - **A list says what is being asked** ([`Probe::Asking`]): a device
//!   still being asked is named as one, so that an app shows it is being
//!   looked at, and is listed once it answered.
//! - **A call that names a scanner** waits for its question where one is
//!   being asked, and finds it where it is plugged now: a plug that changed
//!   is asked anew (SC-7: a device gone and back is reached again).
//! - **Calls share a plug's links** while any holds them -- a question
//!   while a page comes goes over another interface, as ipp-usb sends each
//!   request over a free one -- and an interface a call before is still
//!   letting go is waited for within [`LET_GO_WITHIN`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use atomos_escl::client::{self, Patience};
use atomos_http_agent::{Failure, Unread};
use atomos_journal::Priority;
use atomos_syscall_process::Errno;

use crate::service::{Refusal, locked};
use crate::usb::{Attached, Attachment};

/// The base of a scanner's eSCL on IPP over USB: the device's own server,
/// as the specification names it.
const USB_BASE: &str = "http://localhost/eSCL";

/// How long a device on USB is waited for when it is asked whether it
/// scans: a device that answers eSCL answers its capabilities at once.
pub const PROBED_WITHIN: Duration = Duration::from_secs(3);

/// How long a call waits for a device's interfaces its last call is still
/// letting go -- what was left of a page read and thrown away, or the
/// interface reset -- before it says another program holds them.
pub const LET_GO_WITHIN: Duration = Duration::from_secs(4);

/// How long a call that names a scanner waits for the question whether it
/// scans: the interfaces let go, the question's bound for its connection
/// and for its answer, and its links made ready.
pub const ANSWERED_WITHIN: Duration = LET_GO_WITHIN
    .saturating_add(PROBED_WITHIN)
    .saturating_add(PROBED_WITHIN)
    .saturating_add(atomos_http_agent::MADE_READY_WITHIN);

/// What tells one plug of a device from another: its port, its bus and its
/// number.
type Plug = (String, u16, u16);

/// The journal, shared by the service and its questions.
pub type Journal = Arc<Mutex<Box<dyn atomos_journal::Journal + Send>>>;

/// Where a device attached stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// It scans: its make and model, as its capabilities say them.
    Scans(String),
    /// It answered as no scanner, or did not answer in time.
    Not,
    /// It is being asked now.
    Asking,
}

/// What a question whether a device scans came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asked {
    /// Kept for the plug: its make and model where it scans, nothing where
    /// it answered as no scanner or did not answer in time.
    Kept(Option<String>),
    /// Not kept: it could not be claimed, or asked to be asked later.
    Again,
}

/// What is known of the devices attached.
#[derive(Debug, Default)]
struct Known {
    /// What each plug asked said, where it is kept.
    said: BTreeMap<Plug, Option<String>>,
    /// The plugs being asked now.
    asking: BTreeSet<Plug>,
    /// Why each device that does not read was passed over, as said last.
    unread: Vec<String>,
}

/// The scanners on the machine's USB: how the service reaches it, what is
/// known of each plug, the links of each plug that calls hold now -- apart,
/// so that a claim waited for holds no list -- and the journal.
pub struct UsbScanners {
    attachment: Box<dyn Attachment>,
    known: Mutex<Known>,
    answered: Condvar,
    live: Mutex<BTreeMap<Plug, Weak<atomos_http_agent::Links>>>,
    journal: Journal,
}

impl std::fmt::Debug for UsbScanners {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UsbScanners")
            .field("known", &*locked(&self.known))
            .finish_non_exhaustive()
    }
}

/// No pause: a question whether a device scans is not one an app waits for
/// a busy scanner to answer.
struct Hurried;

impl Patience for Hurried {
    fn wait(&self, _: Duration) -> bool {
        false
    }
}

impl UsbScanners {
    /// The scanners `attachment` reaches, saying what it must on `journal`.
    #[must_use]
    pub fn new(attachment: Box<dyn Attachment>, journal: Journal) -> Arc<Self> {
        Arc::new(Self {
            attachment,
            known: Mutex::default(),
            answered: Condvar::new(),
            live: Mutex::default(),
            journal,
        })
    }

    /// `text` said on the journal at `priority`.
    fn say(&self, priority: Priority, text: impl std::fmt::Display) {
        crate::serving::say(&mut **locked(&self.journal), priority, text);
    }

    /// The devices attached now and where each stands: each plug not asked
    /// yet asked, on a thread of its own, and none waited for. Why a device
    /// that does not read was passed over is said once while it does not.
    pub fn heard(self: &Arc<Self>) -> Vec<(Attached, Probe)> {
        let listed = self.attachment.attached();
        let mut known = locked(&self.known);
        if known.unread != listed.unread {
            for why in &listed.unread {
                self.say(
                    Priority::Info,
                    format_args!("a device on USB was passed over: {why}"),
                );
            }
            known.unread.clone_from(&listed.unread);
        }
        let plugs: BTreeSet<Plug> = listed.scanners.iter().map(Attached::plug).collect();
        known.said.retain(|plug, _| plugs.contains(plug));
        let mut heard = Vec::with_capacity(listed.scanners.len());
        for attached in listed.scanners {
            let plug = attached.plug();
            let probe = match known.said.get(&plug) {
                Some(Some(model)) => Probe::Scans(model.clone()),
                Some(None) => Probe::Not,
                None => {
                    if known.asking.insert(plug) {
                        let scanners = Arc::clone(self);
                        let asked = attached.clone();
                        std::thread::spawn(move || scanners.ask(&asked));
                    }
                    Probe::Asking
                }
            };
            heard.push((attached, probe));
        }
        heard
    }

    /// `attached` asked whether it scans, and what it said kept for its
    /// plug as [`Asked`] says; then what it came to said on the journal --
    /// once it is kept, so that a list asked after the line answers from
    /// it -- and whoever waits for it told. A device gone is said by
    /// nothing but its absence from the next list.
    fn ask(&self, attached: &Attached) {
        let (asked, line) = self.asked(attached);
        let plug = attached.plug();
        let mut known = locked(&self.known);
        known.asking.remove(&plug);
        if let Asked::Kept(said) = asked {
            known.said.insert(plug, said);
        }
        drop(known);
        if let Some((priority, line)) = line {
            self.say(priority, line);
        }
        self.answered.notify_all();
    }

    /// What `attached` said, asked at its plug's first call -- which resets
    /// it as its quirks say -- within [`PROBED_WITHIN`], and the line that
    /// says it: a time run out is kept, as the device would hold every list
    /// again; a device that could not be claimed, or asked to be asked
    /// later, is not, as it may answer at the next.
    fn asked(&self, attached: &Attached) -> (Asked, Option<(Priority, String)>) {
        // One that could not be opened was said so, or is gone.
        let Ok(device) = self.device(attached, None, true) else {
            return (Asked::Again, None);
        };
        let answer = device
            .with_bounds(PROBED_WITHIN, PROBED_WITHIN)
            .capabilities(&Hurried);
        let named = format!("the device {} on USB {}", attached.name, attached.port);
        match answer {
            Ok(capabilities) => {
                let line = format!("{named} scans: {}", capabilities.make_and_model);
                (
                    Asked::Kept(Some(capabilities.make_and_model)),
                    Some((Priority::Info, line)),
                )
            }
            // A device that answers, but not as a scanner does.
            Err(client::Error::Answered { .. } | client::Error::Malformed(_)) => (
                Asked::Kept(None),
                Some((Priority::Info, format!("{named} answered as no scanner"))),
            ),
            Err(error) => {
                let line = format!(
                    "{named} could not be asked whether it scans: {}",
                    atomos_error::said(&error)
                );
                let asked = if out_of_time(&error) {
                    Asked::Kept(None)
                } else {
                    Asked::Again
                };
                (asked, Some((Priority::Info, line)))
            }
        }
    }

    /// The scanner on USB `id` as it is plugged now, and its make and
    /// model: its question waited for where it is being asked, within
    /// [`ANSWERED_WITHIN`] -- the most its question takes.
    ///
    /// # Errors
    ///
    /// [`Refusal::Disconnected`] where no device attached is `id`, and
    /// [`Refusal::NoSuchScanner`] where it does not scan, could not be
    /// asked, or had not answered by then.
    pub fn plugged(self: &Arc<Self>, id: &str) -> Result<(Attached, String), Refusal> {
        let (attached, probe) = self
            .heard()
            .into_iter()
            .find(|(attached, _)| attached.id == id)
            .ok_or_else(|| Refusal::Disconnected(id.to_owned()))?;
        let model = match probe {
            Probe::Scans(model) => Some(model),
            Probe::Not => None,
            Probe::Asking => {
                let plug = attached.plug();
                let (known, _) = self
                    .answered
                    .wait_timeout_while(locked(&self.known), ANSWERED_WITHIN, |known| {
                        known.asking.contains(&plug)
                    })
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                known.said.get(&plug).cloned().flatten()
            }
        };
        let model = model.ok_or_else(|| Refusal::NoSuchScanner(id.to_owned()))?;
        Ok((attached, model))
    }

    /// The eSCL client of the scanner on USB `attached`, over its links --
    /// at its plug's `first` call, reset as its quirks say -- with eSCL's
    /// quirks of `model` where it is known.
    ///
    /// # Errors
    ///
    /// [`Refusal::Disconnected`] where the device went, and
    /// [`Refusal::Unreachable`] where it could not be opened or claimed,
    /// said on the journal.
    pub fn device(
        &self,
        attached: &Attached,
        model: Option<&str>,
        first: bool,
    ) -> Result<client::Scanner, Refusal> {
        let links = self.links(attached, first).map_err(|errno| {
            if matches!(errno, Errno::NODEV | Errno::NOENT) {
                return Refusal::Disconnected(attached.id.clone());
            }
            self.say(
                Priority::Warning,
                format_args!(
                    "the scanner {} on USB {} could not be opened: {}",
                    attached.id,
                    attached.port,
                    atomos_error::said(&std::io::Error::from(errno))
                ),
            );
            Refusal::Unreachable(attached.id.clone())
        })?;
        let client =
            atomos_http_agent::Client::over(atomos_http_agent::policy::LINKED_SCANNER, links);
        let device = client::Scanner::new(client, USB_BASE);
        Ok(match model {
            Some(model) => device.with_quirks(atomos_escl::quirks::of(model)),
            None => device,
        })
    }

    /// The links of `attached`: those its calls hold now, shared, else its
    /// interfaces claimed anew -- at its plug's `first` call reset as its
    /// quirks say -- those a call before is still letting go waited for
    /// within [`LET_GO_WITHIN`].
    fn links(
        &self,
        attached: &Attached,
        first: bool,
    ) -> Result<Arc<atomos_http_agent::Links>, Errno> {
        let mut live = locked(&self.live);
        if let Some(links) = live.get(&attached.plug()).and_then(Weak::upgrade) {
            return Ok(links);
        }
        let until = Instant::now() + LET_GO_WITHIN;
        let claimed = loop {
            match self.attachment.links(attached, first) {
                Err(Errno::BUSY) if Instant::now() < until => {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "debt (ci/polls.tsv): the interfaces' claim asked again every 20 ms while a call before still lets them go; the event would be that letting go, a condition variable the last link's drop signals"
                    )]
                    std::thread::sleep(Duration::from_millis(20));
                }
                claimed => break claimed?,
            }
        };
        let links = atomos_http_agent::Links::new(claimed, attached.quirks.connection.value());
        live.retain(|_, links| links.strong_count() > 0);
        live.insert(attached.plug(), Arc::downgrade(&links));
        Ok(links)
    }
}

/// Whether a probe's `error` is its time run out -- the head's or the
/// body's, the answer stalled at either -- which a device would do at every
/// probe again, so that it is kept as no scanner.
fn out_of_time(error: &client::Error) -> bool {
    matches!(
        error,
        client::Error::Unreachable(Failure::Late(_))
            | client::Error::Unread(
                Unread::Late(_) | Unread::Stalled { .. } | Unread::Broken(Failure::Late(_))
            )
    )
}

#[cfg(test)]
mod tests {
    use atomos_escl::client::Error;
    use atomos_http_agent::{Came, Failure, Given, Late, Step, StoodStill, Unread};

    use super::{PROBED_WITHIN, out_of_time};

    /// Technique: equivalence partitioning -- a time run out before the
    /// head, while the body was read, and on the body's connection, against
    /// a connection that failed, a body cut short and one too long.
    /// Oracle: the probe's rule, a device that answers no faster at the
    /// next probe is kept as no scanner, one that failed otherwise asked
    /// again.
    #[test]
    fn a_probe_out_of_time_in_its_head_or_its_body_is_kept_and_no_other() {
        let at = || "scanner.test:443".to_owned();
        let came = Came { bytes: 1, of: None };
        let late = |step, given| Late {
            at: at(),
            step,
            given,
            came: None,
        };
        let unconnected = || Failure::Unconnected {
            at: at(),
            cause: std::io::ErrorKind::ConnectionRefused.into(),
        };
        for late in [
            Error::Unreachable(Failure::Late(late(
                Step::Answer,
                Given::Request(PROBED_WITHIN),
            ))),
            Error::Unread(Unread::Late(Late {
                came: Some(came),
                ..late(Step::Body, Given::Step(PROBED_WITHIN))
            })),
            Error::Unread(Unread::Stalled {
                at: at(),
                still: StoodStill {
                    after: PROBED_WITHIN,
                },
                came,
            }),
            Error::Unread(Unread::Broken(Failure::Late(late(
                Step::Body,
                Given::Request(PROBED_WITHIN),
            )))),
        ] {
            assert!(out_of_time(&late), "{late:?}");
        }
        for other in [
            Error::Unreachable(unconnected()),
            Error::Unread(Unread::CutShort { at: at(), came }),
            Error::Unread(Unread::Oversized { at: at(), most: 1 }),
            Error::Unread(Unread::Broken(unconnected())),
        ] {
            assert!(!out_of_time(&other), "{other:?}");
        }
    }
}
