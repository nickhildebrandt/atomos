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
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use atomos_escl::client::{self, Patience};
use atomos_http_agent::{Failure, Link, Unread};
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
    live: Arc<Live>,
    journal: Journal,
    /// How long a claim refused `EBUSY` waits for its interfaces to be let
    /// go: [`LET_GO_WITHIN`].
    let_go_within: Duration,
}

/// The links of each plug that calls hold now, and the word that the
/// interfaces of a claim were let go, told under the same lock -- so that
/// a call refused `EBUSY` waits for it and misses none.
#[derive(Default)]
struct Live {
    links: Mutex<BTreeMap<Plug, Weak<atomos_http_agent::Links>>>,
    let_go: Condvar,
}

/// The interfaces of one claim, which tells [`Live::let_go`] once the last
/// of them is let go: shared by each [`Claimed`] link.
struct Claim {
    live: Arc<Live>,
}

impl Drop for Claim {
    fn drop(&mut self) {
        // The lock taken before the word: a call refused `EBUSY` holds it
        // from its claim until it waits, so the word comes after it waits.
        drop(locked(&self.live.links));
        self.live.let_go.notify_all();
    }
}

/// One interface of a claim, as the links hold it: the interface let go
/// first -- fields are dropped in the order they are declared -- and then
/// the claim told, where it was the last.
struct Claimed {
    link: Box<dyn Link>,
    /// Held for its drop alone.
    _claim: Arc<Claim>,
}

impl Link for Claimed {
    fn send(&mut self, bytes: &[u8], deadline: Option<Instant>) -> Result<(), std::io::Error> {
        self.link.send(bytes, deadline)
    }

    fn receive(
        &mut self,
        buffer: &mut [u8],
        deadline: Option<Instant>,
    ) -> Result<usize, std::io::Error> {
        self.link.receive(buffer, deadline)
    }

    fn reset(&mut self, deadline: Option<Instant>) -> Result<(), std::io::Error> {
        self.link.reset(deadline)
    }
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
        Self::letting_go_within(attachment, journal, LET_GO_WITHIN)
    }

    /// [`UsbScanners::new`]'s scanners, a claim refused `EBUSY` waiting
    /// `let_go_within` for its interfaces to be let go: the tests' way to a
    /// bound that only the word ends.
    fn letting_go_within(
        attachment: Box<dyn Attachment>,
        journal: Journal,
        let_go_within: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            attachment,
            known: Mutex::default(),
            answered: Condvar::new(),
            live: Arc::default(),
            journal,
            let_go_within,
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
    /// quirks say. A claim refused `EBUSY` waits for the word that a claim
    /// of this service's was let go ([`Live::let_go`]), and is asked again
    /// at each, and once more at [`LET_GO_WITHIN`]: a holder outside this
    /// process sends no word, and is answered `EBUSY` at that bound unless
    /// it let go by then. That is rule 44's stated reason (CONTRIBUTING.md
    /// §5d), not a poll: usbfs tells no other process that an interface was
    /// released (`USBDEVFS_RELEASEINTERFACE`, the kernel's
    /// `Documentation/driver-api/usb/usb.rst`), and no program an image
    /// carries holds a scanner's interfaces -- no ipp-usb, CUPS or SANE is
    /// on the machine (decisions 0305, and 0249 as amended 2026-12-23),
    /// atomos-printd prints over the network alone, the kernel's `usblp`
    /// is claimed from at once (`USBDEVFS_DISCONNECT_CLAIM`), and this
    /// service runs once, its unit's one instance -- so only a program a
    /// person runs by hand meets the bound. The lock is let go while it
    /// waits, so that the other plugs' calls go on, and a call of this plug
    /// that claimed meanwhile is shared.
    fn links(
        &self,
        attached: &Attached,
        first: bool,
    ) -> Result<Arc<atomos_http_agent::Links>, Errno> {
        let plug = attached.plug();
        let until = Instant::now() + self.let_go_within;
        let mut live = locked(&self.live.links);
        let claimed = loop {
            if let Some(links) = live.get(&plug).and_then(Weak::upgrade) {
                return Ok(links);
            }
            match self.attachment.links(attached, first) {
                Err(Errno::BUSY) if Instant::now() < until => {
                    let left = until.saturating_duration_since(Instant::now());
                    live = self
                        .live
                        .let_go
                        .wait_timeout(live, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                claimed => break claimed?,
            }
        };
        let claim = Arc::new(Claim {
            live: Arc::clone(&self.live),
        });
        let claimed = claimed
            .into_iter()
            .map(|link| -> Box<dyn Link> {
                Box::new(Claimed {
                    link,
                    _claim: Arc::clone(&claim),
                })
            })
            .collect();
        let links = atomos_http_agent::Links::new(claimed, attached.quirks.connection.value());
        live.retain(|_, links| links.strong_count() > 0);
        live.insert(plug, Arc::downgrade(&links));
        // The lock let go before the claim is: where no interface was
        // claimed, this is its last holder, and it takes the lock to tell.
        drop(live);
        drop(claim);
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
    use std::sync::mpsc::{self, Receiver};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    use atomos_escl::client::Error;
    use atomos_http_agent::{Came, Failure, Given, Late, Link, Step, StoodStill, Unread};
    use atomos_syscall::seccomp::SystemCall;
    use atomos_syscall_process::Errno;
    use atomos_testkit::blocked::Task;
    use atomos_testkit::timeout::Timeout;
    use atomos_testkit_bus::changed::Changed;

    use super::{Claim, Claimed, LET_GO_WITHIN, PROBED_WITHIN, UsbScanners, out_of_time};
    use crate::usb::{Attached, Attachment, Listed};

    /// A bound no test outlives, handed to the code under test so that
    /// only the event it waits for ends its wait.
    const CENTURY: Duration = Duration::from_hours(100 * 365 * 24);

    /// What the test's device went through.
    #[derive(Debug, Default)]
    struct Went {
        /// Its interfaces held now, by this service or another program.
        held: usize,
        /// The claims asked of it.
        claims: usize,
        /// Those refused `EBUSY`.
        refused: usize,
        /// The links whose drop began.
        letting_go: usize,
        /// Whether a link dropped may let its interface go.
        may_let_go: bool,
        /// What its links were asked, in order.
        asked: Vec<&'static str>,
    }

    /// A device of two interfaces as usbfs holds them for a descriptor:
    /// claimed while any is held, refused `EBUSY`; what it went through
    /// told at each change.
    #[derive(Debug, Default)]
    struct Device {
        went: Mutex<Went>,
        changed: Changed,
    }

    impl Device {
        /// `change` made to what it went through, and told.
        fn change<T>(&self, change: impl FnOnce(&mut Went) -> T) -> T {
            let changed = change(&mut self.went.lock().expect("the device"));
            self.changed.tell();
            changed
        }

        /// What it went through once `reached` -- `what` -- holds of it,
        /// looked at as each change is told, within [`Timeout::Answer`].
        fn reached(&self, what: &str, reached: impl Fn(&Went) -> bool) -> MutexGuard<'_, Went> {
            self.changed.awaited(what, Timeout::Answer.duration(), || {
                reached(&self.went.lock().expect("the device"))
            });
            self.went.lock().expect("the device")
        }
    }

    /// One of the device's interfaces, claimed: let go when it is dropped,
    /// once the test allows it.
    struct Interface(Arc<Device>);

    impl Link for Interface {
        fn send(&mut self, _: &[u8], _: Option<Instant>) -> Result<(), std::io::Error> {
            self.0.change(|went| went.asked.push("send"));
            Ok(())
        }

        fn receive(&mut self, _: &mut [u8], _: Option<Instant>) -> Result<usize, std::io::Error> {
            self.0.change(|went| went.asked.push("receive"));
            Ok(0)
        }

        fn reset(&mut self, _: Option<Instant>) -> Result<(), std::io::Error> {
            self.0.change(|went| went.asked.push("reset"));
            Ok(())
        }
    }

    impl Drop for Interface {
        fn drop(&mut self) {
            self.0.change(|went| went.letting_go += 1);
            self.0
                .reached("leave to let go", |went| went.may_let_go)
                .held -= 1;
            self.0.changed.tell();
        }
    }

    /// The test's USB: `Device` alone, listed by nobody, so that no
    /// question whether it scans claims it beside the test.
    struct Usb(Arc<Device>);

    impl Attachment for Usb {
        fn attached(&self) -> Listed {
            Listed::default()
        }

        fn links(&self, _: &Attached, _: bool) -> Result<Vec<Box<dyn Link>>, Errno> {
            self.0.change(|went| {
                went.claims += 1;
                if went.held > 0 {
                    went.refused += 1;
                    return Err(Errno::BUSY);
                }
                went.held = 2;
                Ok(vec![
                    Box::new(Interface(Arc::clone(&self.0))) as Box<dyn Link>,
                    Box::new(Interface(Arc::clone(&self.0))),
                ])
            })
        }
    }

    /// The service's scanners over `device`, its journal kept nowhere.
    fn scanners(device: &Arc<Device>) -> Arc<UsbScanners> {
        UsbScanners::new(Box::new(Usb(Arc::clone(device))), nowhere())
    }

    /// The service's scanners over `device`, a claim refused `EBUSY`
    /// waiting a century for its word: only the word ends the wait.
    fn waiting_for_the_word(device: &Arc<Device>) -> Arc<UsbScanners> {
        UsbScanners::letting_go_within(Box::new(Usb(Arc::clone(device))), nowhere(), CENTURY)
    }

    /// A journal kept nowhere.
    fn nowhere() -> super::Journal {
        let journal: Box<dyn atomos_journal::Journal + Send> = Box::new(Vec::<u8>::new());
        Arc::new(Mutex::new(journal))
    }

    /// The device as the service names it.
    fn attached() -> Attached {
        Attached {
            id: "usb-04a9-1912".to_owned(),
            name: "Canon LiDE 400".to_owned(),
            port: "1-1".to_owned(),
            bus: 1,
            number: 2,
            interfaces: Vec::new(),
            quirks: atomos_usb::ippusb::quirks::DEFAULT,
        }
    }

    /// A call of `scanners` for the test's device on a thread of its own:
    /// where its end is told, and the thread, through which the test sees
    /// the call wait.
    fn asked_apart(
        scanners: &Arc<UsbScanners>,
    ) -> (Receiver<Result<Arc<atomos_http_agent::Links>, Errno>>, Task) {
        let scanners = Arc::clone(scanners);
        let (named, name) = mpsc::channel();
        let (told, ended) = mpsc::channel();
        std::thread::spawn(move || {
            named
                .send(atomos_syscall::thread::gettid().expect("its ID"))
                .expect("the test listens");
            told.send(scanners.links(&attached(), false))
                .expect("the test listens");
        });
        let thread = name
            .recv_timeout(Timeout::Answer.duration())
            .expect("named");
        (ended, Task::of_this_process(thread))
    }

    /// Whether the call on `task` waits on a condition variable --
    /// `futex(2)`, as `proc_pid_syscall(5)` says it -- and not in a pause
    /// of its own, which sleeps in another call.
    fn waits_on_its_condition(task: &Task) -> bool {
        let futex = "futex"
            .parse::<SystemCall>()
            .expect("a call of the kernel's table");
        task.asleep_in(futex, Timeout::Answer.duration()).is_ok()
    }

    /// The end of the call `ended` tells, within an answer's time: a call
    /// waiting a century ends this soon only by the word.
    fn woken(
        ended: &Receiver<Result<Arc<atomos_http_agent::Links>, Errno>>,
    ) -> Result<Arc<atomos_http_agent::Links>, Errno> {
        ended
            .recv_timeout(Timeout::Answer.duration())
            .expect("woken by the word, never by its bound")
    }

    /// State transition, oracle usbfs (an interface claimed again before
    /// it is let go is refused `EBUSY`): a call that finds the interfaces
    /// still being let go by the call before waits on its condition
    /// variable -- its bound a century, so that nothing but the word ends
    /// the wait -- and the last of them let go, from another thread once
    /// the call was refused and waits, wakes it; it claims once more, and
    /// no claim is asked but after a refusal or a wake.
    #[test]
    fn a_claim_refused_busy_is_woken_by_the_last_interface_let_go() {
        let device = Arc::new(Device::default());
        let scanners = waiting_for_the_word(&device);
        let before = scanners.links(&attached(), false).expect("claimed");
        let dropping = std::thread::spawn(move || drop(before));
        drop(device.reached("the links letting go", |went| went.letting_go > 0));
        let (ended, task) = asked_apart(&scanners);
        drop(device.reached("the claim refused", |went| went.refused >= 1));
        assert!(waits_on_its_condition(&task), "the call waits for its word");
        device.change(|went| went.may_let_go = true);
        assert_eq!(woken(&ended).map(drop), Ok(()));
        dropping.join().expect("the links went");
        let went = device.went.lock().expect("the device");
        assert_eq!(went.held, 0);
        assert_eq!(went.claims, went.refused + 2, "{went:?}");
    }

    /// State transition, oracle the call's promise that a call of the plug
    /// that claimed meanwhile is shared: two calls refused `EBUSY` while
    /// the call before lets its interfaces go both wait -- a century, so
    /// that nothing but the word ends their waits -- and are both woken by
    /// the last of them let go; one claims, the other shares its links,
    /// and the device is claimed once more, not twice.
    #[test]
    fn two_calls_refused_busy_share_the_one_claim_made_once_it_is_let_go() {
        let device = Arc::new(Device::default());
        let scanners = waiting_for_the_word(&device);
        let before = scanners.links(&attached(), false).expect("claimed");
        let dropping = std::thread::spawn(move || drop(before));
        drop(device.reached("the links letting go", |went| went.letting_go > 0));
        let asked = [asked_apart(&scanners), asked_apart(&scanners)];
        drop(device.reached("both claims refused", |went| went.refused >= 2));
        for (_, task) in &asked {
            assert!(waits_on_its_condition(task), "each call waits for its word");
        }
        device.change(|went| went.may_let_go = true);
        let [first, second] = asked.map(|(ended, _)| woken(&ended).expect("claimed once let go"));
        assert!(Arc::ptr_eq(&first, &second), "the claim made is shared");
        dropping.join().expect("the links went");
        {
            let went = device.went.lock().expect("the device");
            assert_eq!(went.held, 2, "the one claim holds both interfaces");
            assert_eq!(went.claims, went.refused + 2, "{went:?}");
        }
        drop((first, second));
        assert_eq!(device.went.lock().expect("the device").held, 0);
    }

    /// Boundary value, oracle usbfs: interfaces another program holds send
    /// no word to this process, so the call is refused `EBUSY` at
    /// [`LET_GO_WITHIN`], not before, claimed at once and once more at
    /// the bound -- and only after a refusal each time.
    #[test]
    fn a_claim_another_program_holds_is_refused_busy_at_its_bound() {
        let device = Arc::new(Device::default());
        device.change(|went| went.held = 1);
        let scanners = scanners(&device);
        assert!(scanners.heard().is_empty(), "no question claims it");
        let began = Instant::now();
        let refused = scanners.links(&attached(), false).map(drop);
        assert_eq!(refused, Err(Errno::BUSY));
        assert!(began.elapsed() >= LET_GO_WITHIN, "{:?}", began.elapsed());
        let went = device.went.lock().expect("the device");
        assert!(went.claims >= 2, "{went:?}");
        assert_eq!(went.claims, went.refused, "{went:?}");
    }

    /// Specification: a claimed interface passes each exchange on to the
    /// link it wraps, and lets it go when it is dropped.
    #[test]
    fn a_claimed_interface_passes_each_exchange_on_and_lets_it_go() {
        let device = Arc::new(Device::default());
        device.change(|went| {
            went.held = 1;
            went.may_let_go = true;
        });
        let mut claimed = Claimed {
            link: Box::new(Interface(Arc::clone(&device))),
            _claim: Arc::new(Claim {
                live: Arc::default(),
            }),
        };
        claimed.send(b"GET", None).expect("sent");
        assert_eq!(claimed.receive(&mut [0; 8], None).expect("received"), 0);
        claimed.reset(None).expect("reset");
        drop(claimed);
        let went = device.went.lock().expect("the device");
        assert_eq!(went.asked, ["send", "receive", "reset"]);
        assert_eq!(went.held, 0);
    }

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
