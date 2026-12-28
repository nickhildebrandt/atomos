// SPDX-License-Identifier: Apache-2.0

//! What the checks of the units around the ingress program ask of the
//! machine (decision 0086): an interface's index and its port's, a script
//! of a claim's run, what each network's Kea runs and holds, a network's
//! statement, what the boot's assessment said, when a unit became active,
//! a unit stopped, a unit's run that ended and what it said at the error
//! level, what a device upholds, a card's unit's runs refused by the
//! kernel, a card taken off its bus and found again, and the processes of
//! atomos's units -- how the checks that wait are woken: by the change
//! they wait for, told by the kernel or the service manager, or where
//! nobody tells it, at their pace -- and how what systemd says of a unit's
//! job and of a device's upheld units is read.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use atomos_peer::unit::Placement;

/// A network's Kea, as it runs now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Kea {
    /// The run of its unit: systemd's invocation, new at every start.
    pub(crate) invocation: String,
    /// When that start began, in the machine's monotonic microseconds:
    /// before what runs ahead of Kea's own program.
    pub(crate) started: u64,
    /// The indices of the interfaces its packet sockets are bound to.
    pub(crate) sockets: BTreeSet<u32>,
    /// Whether systemd holds a job of its unit: a stop, a start or a
    /// restart queued, which a transaction that moves it out of the start
    /// it runs in queues as it is made -- the restart of a unit it is bound
    /// to queues a restart of it at once (systemd.unit(5), `BindsTo=`).
    pub(crate) job: bool,
}

/// A process of one of the machine's own units of atomos's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Process {
    /// Its unit.
    pub(crate) unit: String,
    /// Its identifier.
    pub(crate) pid: u32,
    /// Whether it holds a right to the `bpf` call -- `CAP_BPF`, or
    /// `CAP_SYS_ADMIN`, which permits it too -- in its permitted or its
    /// effective set, in the machine's user namespace, where the call asks
    /// for it.
    pub(crate) bpf: bool,
}

/// A unit whose run ended and left it active (`active`, `exited`): a
/// oneshot's run done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ended {
    /// The run: systemd's invocation, new at every start.
    pub(crate) invocation: String,
    /// Its program's exit status.
    pub(crate) status: i32,
}

/// What the checks ask of the machine, or a test's stand-in.
pub(crate) trait Units {
    /// The kernel's index of `interface`: none where it has none.
    fn index(&mut self, interface: &str) -> Option<u32>;

    /// The index of the port of `interface` -- its own, or the one a VLAN's
    /// is on: none where the kernel has no `interface`.
    fn port(&mut self, interface: &str) -> Option<u32>;

    /// `script` run, by `sh -c` as root: a claim's.
    ///
    /// # Errors
    ///
    /// Why it did not run, or failed.
    fn run(&mut self, script: &str) -> Result<(), String>;

    /// Each network's Kea that runs now, by its network.
    ///
    /// # Errors
    ///
    /// Why they were not seen.
    fn keas(&mut self) -> Result<BTreeMap<String, Kea>, String>;

    /// The statement of the network of `interface` that the program
    /// protects it: none where there is none.
    ///
    /// # Errors
    ///
    /// Why it was not read.
    fn statement(&mut self, interface: &str) -> Result<Option<String>, String>;

    /// What the boot's assessment said critically, a message each.
    ///
    /// # Errors
    ///
    /// Why the journal was not read.
    fn said(&mut self) -> Result<Vec<String>, String>;

    /// When `unit` last became active, in the machine's monotonic
    /// microseconds: none where it is not active.
    ///
    /// # Errors
    ///
    /// Why it was not asked.
    fn active_since(&mut self, unit: &str) -> Result<Option<u64>, String>;

    /// The run of `unit` that ended and left it active: none where it is
    /// not so.
    ///
    /// # Errors
    ///
    /// Why it was not asked.
    fn ended(&mut self, unit: &str) -> Result<Option<Ended>, String>;

    /// Whether `unit` is stopped: inactive, or failed.
    ///
    /// # Errors
    ///
    /// Why it was not asked.
    fn stopped(&mut self, unit: &str) -> Result<bool, String>;

    /// What the run `invocation` of a unit said at the journal's error
    /// level or above, a message each.
    ///
    /// # Errors
    ///
    /// Why the journal was not read.
    fn erred(&mut self, invocation: &str) -> Result<Vec<String>, String>;

    /// The runs of the cards' units from now on refused by the kernel
    /// where `refused` -- the pin of a card's link refused, the links'
    /// pins' directory unwritable for the program's account -- or allowed
    /// again.
    ///
    /// # Errors
    ///
    /// Why the directory's permission was not changed.
    fn refusing(&mut self, refused: bool) -> Result<(), String>;

    /// The card that is the socket `socket` -- a hardware address or a PCI
    /// slot, as the machine's binding names a card -- by its interface's
    /// name and index now: none where no card is that socket.
    fn card(&mut self, socket: &str) -> Option<(String, u32)>;

    /// The units systemd's device of `interface` upholds (`Upholds=`,
    /// systemd.unit(5)) -- which it starts whenever it finds them stopped
    /// while the device is there -- once systemd has the device: none
    /// while it has it not.
    ///
    /// # Errors
    ///
    /// Why it was not asked.
    fn upheld(&mut self, interface: &str) -> Result<Option<BTreeSet<String>>, String>;

    /// The card the port of `interface` is on taken off its bus.
    ///
    /// # Errors
    ///
    /// Why it was not: the port is no card's, or the kernel refused.
    fn unplug(&mut self, interface: &str) -> Result<(), String>;

    /// The buses looked through again, a card taken off found again.
    ///
    /// # Errors
    ///
    /// Why they were not.
    fn rescan(&mut self) -> Result<(), String>;

    /// The processes of the machine's own units of atomos's: none of the
    /// test's, which run in its slice ([`machine_s_unit`]) -- the daemon's
    /// among them.
    ///
    /// # Errors
    ///
    /// Why they were not seen.
    fn processes(&mut self) -> Result<Vec<Process>, String>;

    /// DHCP's server port at `address` held by the daemon until it is let
    /// go ([`Units::release`]): bound, without leave to share it, so that a
    /// Kea that binds it there fails.
    ///
    /// # Errors
    ///
    /// Why it was not: not an address, or the port bound already.
    fn hold(&mut self, address: &str) -> Result<Held, String>;

    /// The port `held` holds let go.
    fn release(&mut self, held: Held);

    /// Where the journal ends now, for [`Units::logged`].
    ///
    /// # Errors
    ///
    /// Why the journal was not read.
    fn cursor(&mut self) -> Result<String, String>;

    /// Whether the unit of `network`'s Kea logged `needle` after `after`, a
    /// cursor of [`Units::cursor`].
    ///
    /// # Errors
    ///
    /// Why the journal was not read.
    fn logged(&mut self, network: &str, after: &str, needle: &str) -> Result<bool, String>;

    /// Told from now on of the changes `told` names: asked before the look
    /// whose change is waited for, so that a change between the look and
    /// the wait is told to the wait.
    ///
    /// # Errors
    ///
    /// Why the kernel or the service manager could not be heard.
    fn watch(&mut self, told: Told) -> Result<(), String>;

    /// Waited for, by `deadline`, until a change `told` names is told:
    /// whether one was -- every change told before it read away, so that
    /// the next wait waits for the next.
    ///
    /// # Errors
    ///
    /// Why the kernel or the service manager could not be heard.
    fn changed(&mut self, told: Told, deadline: Instant) -> Result<bool, String>;
}

/// A port the daemon holds ([`Units::hold`]): let go when it is released,
/// or dropped.
#[derive(Debug)]
pub(crate) struct Held(pub(crate) Option<std::net::UdpSocket>);

impl Held {
    /// The UDP `port` at `address` held: bound without `SO_REUSEADDR`,
    /// which a second socket on the port needs on both, so that another's
    /// bind there fails while it is held -- Kea's at DHCP's port.
    ///
    /// # Errors
    ///
    /// `address` no IPv4 address, or the port not held, and why.
    pub(crate) fn at(address: &str, port: u16) -> Result<Self, String> {
        let at: std::net::Ipv4Addr = address
            .parse()
            .map_err(|_| format!("{address} is no address"))?;
        std::net::UdpSocket::bind((at, port))
            .map(|socket| Self(Some(socket)))
            .map_err(|error| {
                format!(
                    "{address}:{port} was not held: {}",
                    atomos_error::said(&error)
                )
            })
    }
}

/// The cursor `journalctl --show-cursor` `printed`, after the journal's
/// lines, to read the journal after.
///
/// # Errors
///
/// None printed.
pub(crate) fn cursor_in(printed: &str) -> Result<String, String> {
    printed
        .lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .map(str::to_owned)
        .ok_or_else(|| "the journal said no cursor".to_owned())
}

/// Who tells the change a check's look waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Told {
    /// The kernel, of an interface come, gone or made again -- its index
    /// -- in rtnetlink's announcements of links (`RTMGRP_LINK`,
    /// rtnetlink(7)).
    Links,
    /// The service manager, of a unit started, stopped or active -- a
    /// network's Kea, the program's unit -- in its `PropertiesChanged` on
    /// the system bus ([`crate::unit_state`]).
    Units,
    /// Nobody: a look that waits for a Kea's packet socket on an interface,
    /// whose opening the kernel announces nowhere (`sock_diag(7)`
    /// broadcasts the ends of TCP's and UDP's sockets alone) and Kea tells
    /// its manager nothing of, is made again every [`Pace::look`]; and so is
    /// a look for a line a running Kea wrote to the journal after a cursor
    /// ([`Units::logged`]), which changes no state of its unit.
    Nobody,
}

/// The unit of the machine's own a process runs in, as the one reader of
/// its control group places it (`atomos_peer::unit::holder`, decision 0216
/// amended 2026-12-22): a service of atomos's that holds the process --
/// its own group, or one below it the unit made --, outside the test's own
/// slice ([`atomos_test_world::TEST_SLICE`]). None for a process of any
/// other unit, a person's manager's among them whatever its own unit is
/// called, and none for one of the test's, whatever its unit is called --
/// placed apart by where it runs, which no unit of the image's is, never
/// by its name.
pub(crate) fn machine_s_unit(placement: &Placement) -> Option<&str> {
    let unit = placement.unit.as_str();
    let atomos_s = unit.starts_with("atomos") && unit.ends_with(".service");
    let test_s = placement
        .slices
        .iter()
        .any(|slice| slice == atomos_test_world::TEST_SLICE);
    (atomos_s && !test_s).then_some(unit)
}

/// Whether systemd holds a job of a unit, from the properties
/// `systemctl show -p Job` said of it: `Job=` and the job's number while
/// there is one, the property left out, or said empty or `0`, while there
/// is none (systemctl(1): a struct property with no job is printed only by
/// `--all`, and then as `0`).
pub(crate) fn queued(shown: &BTreeMap<String, String>) -> bool {
    shown
        .get("Job")
        .is_some_and(|job| !job.is_empty() && job != "0")
}

/// The units a device unit upholds, from the properties
/// `systemctl show -p ActiveState -p Upholds` said of it: none while it is
/// not active -- systemd has not the device, and upholds nothing for it --,
/// else each unit `Upholds=` names, separated by spaces (systemd.unit(5)),
/// none where it names none.
pub(crate) fn upholding(shown: &BTreeMap<String, String>) -> Option<BTreeSet<String>> {
    (shown.get("ActiveState").map(String::as_str) == Some("active")).then(|| {
        shown.get("Upholds").map_or_else(BTreeSet::new, |units| {
            units.split_whitespace().map(str::to_owned).collect()
        })
    })
}

/// How a check paces itself: how often it looks, how long it watches what
/// must not happen, and how long it waits for what must.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pace {
    /// How often it looks.
    pub(crate) look: Duration,
    /// How long it watches.
    pub(crate) held: Duration,
    /// How long it waits.
    pub(crate) patience: Duration,
}

/// The machine's: a look every tenth of a second, three seconds watched --
/// Kea opens its sockets within the first of its start -- and a minute
/// waited, an emulated processor's start of a unit and a card's coming back
/// among it.
pub(crate) const PACE: Pace = Pace {
    look: Duration::from_millis(100),
    held: Duration::from_secs(3),
    patience: Duration::from_mins(1),
};

/// What `look` comes to within `pace.patience`: looked at once, and again
/// each time the change it waits for is told -- by whom `told` says, asked
/// to tell before the first look --, or every `pace.look` where nobody
/// tells it ([`Told::Nobody`]). The first answer `look` gives, or why none
/// came.
///
/// # Errors
///
/// What a look said, or that none answered in time; why the change could
/// not be heard.
pub(crate) fn within<T>(
    pace: &Pace,
    told: Told,
    units: &mut dyn Units,
    mut look: impl FnMut(&mut dyn Units) -> Result<Option<T>, String>,
) -> Result<T, String> {
    let deadline = Instant::now() + pace.patience;
    if told != Told::Nobody {
        units.watch(told)?;
    }
    loop {
        if let Some(answer) = look(units)? {
            return Ok(answer);
        }
        if Instant::now() >= deadline {
            return Err(format!("not within {} s", pace.patience.as_secs()));
        }
        if told == Told::Nobody {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of a Kea's packet socket every pace.look, \
                          which nobody tells: the kernel announces no socket's opening \
                          (sock_diag(7) broadcasts the ends of TCP's and UDP's alone), and Kea \
                          tells its manager nothing of it; a running Kea's journal line changes \
                          no state of its unit. Kea leaves with atomos's own DHCP server, and \
                          with it the reason"
            )]
            std::thread::sleep(
                pace.look
                    .min(deadline.saturating_duration_since(Instant::now())),
            );
        } else {
            units.changed(told, deadline)?;
        }
    }
}

/// The Kea of `network` now: none where it does not run.
///
/// # Errors
///
/// Why it was not seen.
pub(crate) fn kea_of(units: &mut dyn Units, network: &str) -> Result<Option<Kea>, String> {
    Ok(units.keas()?.remove(network))
}

/// That every Kea of `before` but those of `left` runs still in the start
/// it ran in then: a network's DHCP never stopped by another's.
///
/// # Errors
///
/// The first that does not, or why they were not seen.
pub(crate) fn undisturbed(
    units: &mut dyn Units,
    before: &BTreeMap<String, Kea>,
    left: &[&str],
) -> Result<(), String> {
    let now = units.keas()?;
    for (network, kea) in before {
        if left.contains(&network.as_str()) {
            continue;
        }
        match now.get(network) {
            Some(running) if running.invocation == kea.invocation => {}
            Some(_) => {
                return Err(format!(
                    "the Kea of {network} was started again: another network's stopped it"
                ));
            }
            None => {
                return Err(format!(
                    "the Kea of {network} stopped: another network's stopped it"
                ));
            }
        }
    }
    Ok(())
}

/// A check's answer: held where it came to nothing wrong, with what it
/// observed as its raw answer, else failed, saying why.
pub(crate) fn answered(checked: Result<String, String>) -> crate::answer::Answer {
    match checked {
        Ok(observed) => crate::answer::Answer::Ok(crate::answer::value(observed)),
        Err(why) => crate::answer::Answer::Failed(why),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{
        Held, Told, Units, answered, cursor_in, kea_of, machine_s_unit, queued, undisturbed,
        upholding, within,
    };
    use crate::answer::Answer;
    use stand::{AT_ONCE, Looks, Machine, PATIENT};

    pub(crate) mod stand {
        //! A stand-in for the machine, shared by the checks' tests: what it is
        //! asked, and what it says it sees, a look at a time -- the last for
        //! good.

        use std::collections::{BTreeMap, BTreeSet, VecDeque};
        use std::time::{Duration, Instant};

        use crate::ingress::units::{Ended, Held, Kea, Pace, Process, Told, Units};

        /// Looks that end at once: what is not so at the first look fails.
        pub(crate) const AT_ONCE: Pace = Pace {
            look: Duration::ZERO,
            held: Duration::ZERO,
            patience: Duration::ZERO,
        };

        /// Looks one after another, for as long as something answering is
        /// given.
        pub(crate) const PATIENT: Pace = Pace {
            patience: atomos_testkit::timeout::Timeout::Answer.duration(),
            ..AT_ONCE
        };

        /// Patient, and watching long enough to look more than once.
        pub(crate) const WATCHING: Pace = Pace {
            held: Duration::from_millis(50),
            ..PATIENT
        };

        /// What a stand-in says, a look at a time: the front popped while more
        /// than one is left, the last kept.
        #[derive(Debug, Clone)]
        pub(crate) struct Looks<T>(pub(crate) VecDeque<T>);

        impl<T> Default for Looks<T> {
            fn default() -> Self {
                Self(VecDeque::new())
            }
        }

        impl<T: Clone> Looks<T> {
            /// Looks of `each`, in order.
            pub(crate) fn of(each: impl IntoIterator<Item = T>) -> Self {
                Self(each.into_iter().collect())
            }

            /// The next look: none where none is given.
            pub(crate) fn next(&mut self) -> Option<T> {
                if self.0.len() > 1 {
                    self.0.pop_front()
                } else {
                    self.0.front().cloned()
                }
            }
        }

        /// The stand-in.
        #[derive(Debug, Default)]
        pub(crate) struct Machine {
            /// What it was asked to run or do, in order.
            pub(crate) asked: Vec<String>,
            /// The script, or the act, it refuses.
            pub(crate) refusing: Option<&'static str>,
            /// The interfaces' indices, a look at a time.
            pub(crate) indices: BTreeMap<String, Looks<Option<u32>>>,
            /// The ports' indices, by interface.
            pub(crate) ports: BTreeMap<String, u32>,
            /// The cards, by socket, a look at a time.
            pub(crate) cards: BTreeMap<String, Looks<Option<(String, u32)>>>,
            /// Each network's Kea, a look at a time.
            pub(crate) keas: Looks<Result<BTreeMap<String, Kea>, String>>,
            /// The statements, by interface.
            pub(crate) statements: BTreeMap<String, Result<Option<String>, String>>,
            /// What the boot's assessment said.
            pub(crate) said: Option<Result<Vec<String>, String>>,
            /// When each unit became active.
            pub(crate) active: BTreeMap<String, Result<Option<u64>, String>>,
            /// Each unit's run that ended, a look at a time.
            pub(crate) ended: BTreeMap<String, Looks<Result<Option<Ended>, String>>>,
            /// The units stopped, a look at a time: stopped where none is
            /// given.
            pub(crate) stopped: BTreeMap<String, Looks<Result<bool, String>>>,
            /// What each run said at the error level, by its invocation.
            pub(crate) erred: BTreeMap<String, Result<Vec<String>, String>>,
            /// What each interface's device upholds, by interface: none,
            /// systemd not having the device, where the stand-in says nothing.
            pub(crate) upheld: BTreeMap<String, Result<Option<BTreeSet<String>>, String>>,
            /// The processes of the machine's own units of atomos's.
            pub(crate) processes: Option<Result<Vec<Process>, String>>,
            /// Whether a Kea logged what it was looked for, a look at a
            /// time: logged where none is given.
            pub(crate) logs: Looks<Result<bool, String>>,
            /// What was looked for in a Kea's journal, as `<network>:
            /// <needle>`.
            pub(crate) looked: Vec<String>,
            /// Whose changes it was asked to tell, and each wait for one, in
            /// order: `watch Links`, `changed Units`.
            pub(crate) told: Vec<String>,
        }

        impl Units for Machine {
            fn index(&mut self, interface: &str) -> Option<u32> {
                self.indices
                    .get_mut(interface)
                    .and_then(Looks::next)
                    .flatten()
            }

            fn port(&mut self, interface: &str) -> Option<u32> {
                self.ports.get(interface).copied()
            }

            fn run(&mut self, script: &str) -> Result<(), String> {
                self.asked.push(script.to_owned());
                if self.refusing == Some(script) {
                    return Err(format!("{script} refused"));
                }
                Ok(())
            }

            fn keas(&mut self) -> Result<BTreeMap<String, Kea>, String> {
                self.keas
                    .next()
                    .unwrap_or_else(|| Err("Kea is not looked at".to_owned()))
            }

            fn statement(&mut self, interface: &str) -> Result<Option<String>, String> {
                self.statements.get(interface).cloned().unwrap_or(Ok(None))
            }

            fn said(&mut self) -> Result<Vec<String>, String> {
                self.said.clone().unwrap_or_else(|| Ok(Vec::new()))
            }

            fn active_since(&mut self, unit: &str) -> Result<Option<u64>, String> {
                self.active.get(unit).cloned().unwrap_or(Ok(None))
            }

            fn ended(&mut self, unit: &str) -> Result<Option<Ended>, String> {
                self.ended
                    .get_mut(unit)
                    .and_then(Looks::next)
                    .unwrap_or(Ok(None))
            }

            fn stopped(&mut self, unit: &str) -> Result<bool, String> {
                self.stopped
                    .get_mut(unit)
                    .and_then(Looks::next)
                    .unwrap_or(Ok(true))
            }

            fn erred(&mut self, invocation: &str) -> Result<Vec<String>, String> {
                self.erred
                    .get(invocation)
                    .cloned()
                    .unwrap_or_else(|| Ok(Vec::new()))
            }

            fn refusing(&mut self, refused: bool) -> Result<(), String> {
                self.run(if refused { "refuse" } else { "accept" })
            }

            fn card(&mut self, socket: &str) -> Option<(String, u32)> {
                self.cards.get_mut(socket).and_then(Looks::next).flatten()
            }

            fn upheld(&mut self, interface: &str) -> Result<Option<BTreeSet<String>>, String> {
                self.upheld.get(interface).cloned().unwrap_or(Ok(None))
            }

            fn unplug(&mut self, interface: &str) -> Result<(), String> {
                self.run(&format!("unplug {interface}"))
            }

            fn rescan(&mut self) -> Result<(), String> {
                self.run("rescan")
            }

            fn processes(&mut self) -> Result<Vec<Process>, String> {
                self.processes.clone().unwrap_or_else(|| Ok(Vec::new()))
            }

            fn hold(&mut self, address: &str) -> Result<Held, String> {
                self.run(&format!("hold {address}")).map(|()| Held(None))
            }

            fn release(&mut self, held: Held) {
                assert!(held.0.is_none(), "the stand-in holds no socket");
                self.asked.push("release".to_owned());
            }

            fn cursor(&mut self) -> Result<String, String> {
                if self.refusing == Some("cursor") {
                    return Err("no journal".to_owned());
                }
                Ok("here".to_owned())
            }

            fn logged(&mut self, network: &str, after: &str, needle: &str) -> Result<bool, String> {
                assert_eq!(after, "here", "the cursor the stand-in gave");
                self.looked.push(format!("{network}: {needle}"));
                self.logs.next().unwrap_or(Ok(true))
            }

            fn watch(&mut self, told: Told) -> Result<(), String> {
                self.told.push(format!("watch {told:?}"));
                Ok(())
            }

            /// A change told at once: each look is the next.
            fn changed(&mut self, told: Told, _deadline: Instant) -> Result<bool, String> {
                self.told.push(format!("changed {told:?}"));
                Ok(true)
            }
        }

        /// The Keas of a look: each network's, by its name.
        pub(crate) fn running(keas: &[(&str, Kea)]) -> BTreeMap<String, Kea> {
            keas.iter()
                .map(|(network, kea)| ((*network).to_owned(), kea.clone()))
                .collect()
        }

        /// Kea in its run `invocation`, begun at `started`, with sockets on
        /// `sockets`.
        pub(crate) fn kea(invocation: &str, started: u64, sockets: &[u32]) -> Kea {
            Kea {
                invocation: invocation.to_owned(),
                started,
                sockets: sockets.iter().copied().collect(),
                job: false,
            }
        }
    }

    #[test]
    fn another_network_s_kea_is_undisturbed_only_in_the_start_it_ran_in() {
        use stand::{kea, running};
        let before = running(&[("lan", kea("a", 1, &[3])), ("guests", kea("b", 1, &[5]))]);
        let mut machine = Machine {
            keas: Looks::of([
                Ok(running(&[("guests", kea("b", 1, &[5]))])),
                Ok(running(&[("lan", kea("c", 2, &[3]))])),
                Ok(BTreeMap::new()),
                Err("unseen".to_owned()),
            ]),
            ..Machine::default()
        };
        assert_eq!(undisturbed(&mut machine, &before, &["lan"]), Ok(()));
        assert_eq!(
            undisturbed(&mut machine, &before, &["guests"]),
            Err("the Kea of lan was started again: another network's stopped it".to_owned())
        );
        assert_eq!(
            undisturbed(&mut machine, &before, &[]),
            Err("the Kea of guests stopped: another network's stopped it".to_owned())
        );
        assert_eq!(kea_of(&mut machine, "lan"), Err("unseen".to_owned()));
    }

    #[test]
    fn a_check_that_came_to_nothing_wrong_holds_and_one_that_did_says_why() {
        assert_eq!(
            answered(Ok("2 frames passed".to_owned())),
            Answer::Ok(crate::answer::value("2 frames passed"))
        );
        assert_eq!(
            answered(Err("why".to_owned())),
            Answer::Failed("why".to_owned())
        );
    }

    /// State transition: a look that waits for a told change is asked to
    /// be told before the first look, and looked at again after each change
    /// told; one nobody tells is looked at again at its pace, never asked
    /// to be told. What does not come in time, and a look that fails, are
    /// said.
    #[test]
    fn what_comes_within_its_time_is_taken_and_what_does_not_is_said() {
        let mut machine = Machine::default();
        let mut looks = vec![Ok(None), Ok(None), Ok(Some(3))].into_iter();
        assert_eq!(
            within(&PATIENT, Told::Links, &mut machine, |_| looks
                .next()
                .unwrap_or(Ok(None))),
            Ok(3)
        );
        assert_eq!(
            machine.told,
            ["watch Links", "changed Links", "changed Links"]
        );
        let mut machine = Machine::default();
        let mut looks = vec![Ok(None), Ok(Some(4))].into_iter();
        assert_eq!(
            within(&PATIENT, Told::Nobody, &mut machine, |_| looks
                .next()
                .unwrap_or(Ok(None))),
            Ok(4)
        );
        assert!(machine.told.is_empty(), "{:?}", machine.told);
        assert_eq!(
            within::<u8>(&AT_ONCE, Told::Units, &mut machine, |_| Ok(None)),
            Err("not within 0 s".to_owned())
        );
        assert_eq!(
            machine.told,
            ["watch Units"],
            "looked at once, at its deadline"
        );
        assert_eq!(
            within::<u8>(&PATIENT, Told::Units, &mut machine, |_| Err(
                "unseen".to_owned()
            )),
            Err("unseen".to_owned())
        );
    }

    #[test]
    fn a_look_is_the_front_while_more_are_left_and_the_last_for_good() {
        let mut looks = Looks::of([1, 2]);
        assert_eq!(looks.next(), Some(1));
        assert_eq!(looks.next(), Some(2));
        assert_eq!(looks.next(), Some(2));
        assert_eq!(Looks::<u8>::default().next(), None);
        let mut machine = Machine::default();
        assert_eq!(machine.index("lan"), None);
        assert_eq!(machine.port("lan"), None);
        assert!(machine.keas().is_err());
        assert_eq!(machine.statement("lan"), Ok(None));
        assert_eq!(machine.said(), Ok(Vec::new()));
        assert_eq!(machine.active_since("x.service"), Ok(None));
        assert_eq!(machine.ended("x.service"), Ok(None));
        assert_eq!(machine.erred("a"), Ok(Vec::new()));
        assert_eq!(machine.stopped("x.service"), Ok(true));
        assert_eq!(machine.refusing(false), Ok(()));
        assert_eq!(machine.asked, ["accept"]);
        assert_eq!(machine.processes(), Ok(Vec::new()));
        assert_eq!(machine.rescan(), Ok(()));
        machine.refusing = Some("rescan");
        assert_eq!(machine.rescan(), Err("rescan refused".to_owned()));
    }

    /// The unit of the machine's own that a process whose group file
    /// says `text` runs in, as the daemon places it.
    fn of(text: &str) -> Option<String> {
        let placement = atomos_peer::unit::group(text).ok()?.holder()?;
        machine_s_unit(&placement).map(str::to_owned)
    }

    // Requirement: the daemon counts each process of the machine's own to
    // the atomos unit that holds it, and none of the test's (decision 0086,
    // decision 0216 amended 2026-12-22). Technique: equivalence classes of
    // systemd's group layout (systemd.unit(5), "Slice=", "Delegate=");
    // oracle: the unit whose group, or a group below it, holds the process.
    #[test]
    fn a_process_is_the_machine_s_by_its_unit_and_the_test_s_by_its_slice() {
        assert_eq!(
            of("0::/system.slice/atomos-ingress-clients.service\n").as_deref(),
            Some("atomos-ingress-clients.service")
        );
        assert_eq!(
            of("1:name=x:/\n0::/system.slice/system-atomos\\x2dkea.slice/atomos-kea@lan.service\n")
                .as_deref(),
            Some("atomos-kea@lan.service")
        );
        // A group a unit made below its own is that unit's.
        assert_eq!(
            of("0::/system.slice/atomos-a.service/payload\n").as_deref(),
            Some("atomos-a.service")
        );
        // A person's unit of an atomos name is their manager's, never the
        // machine's.
        assert_eq!(
            of("0::/user.slice/user-0.slice/user@0.service/app.slice/atomos-a.service\n"),
            None
        );
        // The test's own, by where they run: whatever their unit is called.
        for unit in [
            "atomos-testd.service",
            "atomos-test-radios.service",
            "atomos-x.service",
        ] {
            assert_eq!(
                of(&format!(
                    "0::/atomos.slice/{}/{unit}\n",
                    atomos_test_world::TEST_SLICE
                )),
                None,
                "{unit}"
            );
        }
        // Another's unit, a scope, a slice of its own and no unified line.
        assert_eq!(of("0::/system.slice/unbound.service\n"), None);
        assert_eq!(of("0::/user.slice/user-0.slice/session-1.scope\n"), None);
        assert_eq!(of("0::/atomos.slice\n"), None);
        assert_eq!(of("1:name=x:/system.slice/atomos-a.service\n"), None);
    }

    #[test]
    fn a_port_held_is_bound_alone_and_an_address_is_asked_of_it() {
        let held = Held::at("127.0.0.1", 0).expect("held");
        let port = held
            .0
            .as_ref()
            .and_then(|socket| socket.local_addr().ok())
            .map(|at| at.port())
            .expect("its port");
        // A second bind on the port fails while it is held -- Kea's would.
        let why = Held::at("127.0.0.1", port).expect_err("held once");
        assert!(
            why.starts_with(&format!("127.0.0.1:{port} was not held: ")),
            "{why}"
        );
        assert_eq!(
            Held::at("lan", 67).expect_err("no address"),
            "lan is no address"
        );
    }

    #[test]
    fn the_cursor_is_the_line_journalctl_prints_after_the_journal_s() {
        assert_eq!(
            cursor_in("-- cursor: s=1a;i=2b\n").as_deref(),
            Ok("s=1a;i=2b")
        );
        assert_eq!(
            cursor_in("Dec 24 a line\n-- cursor: s=3\n").as_deref(),
            Ok("s=3")
        );
        assert_eq!(cursor_in(""), Err("the journal said no cursor".to_owned()));
    }

    /// The properties `systemctl show` said, a `name=value` line each.
    fn shown(lines: &[&str]) -> BTreeMap<String, String> {
        lines
            .iter()
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }

    /// Verifies: REQ-TEST-877. Technique: partition. Oracle: systemctl(1),
    /// a unit's `Job` printed with its number while systemd holds one, left
    /// out without `--all` and `0` with it while it holds none.
    #[test]
    fn a_unit_s_job_is_queued_only_where_systemd_says_its_number() {
        for (said, held) in [
            (&["Job=1234"][..], true),
            (&["Job=7", "MainPID=12"][..], true),
            (&[][..], false),
            (&["MainPID=12"][..], false),
            (&["Job="][..], false),
            (&["Job=0"][..], false),
        ] {
            assert_eq!(queued(&shown(said)), held, "{said:?}");
        }
    }

    /// Verifies: REQ-TEST-878. Technique: partition. Oracle: systemd.unit(5),
    /// `Upholds=` a space-separated list of units, and a device unit
    /// `active` only while systemd has the device.
    #[test]
    fn a_device_upholds_what_it_names_only_while_systemd_has_it() {
        let set = |units: &[&str]| -> BTreeSet<String> {
            units.iter().map(|unit| (*unit).to_owned()).collect()
        };
        for (said, upheld) in [
            (
                &["ActiveState=active", "Upholds=atomos-ingress@lan.service"][..],
                Some(set(&["atomos-ingress@lan.service"])),
            ),
            (
                &["ActiveState=active", "Upholds=a.service  b.service"][..],
                Some(set(&["a.service", "b.service"])),
            ),
            (&["ActiveState=active", "Upholds="][..], Some(set(&[]))),
            (&["ActiveState=active"][..], Some(set(&[]))),
            (&["ActiveState=inactive", "Upholds=a.service"][..], None),
            (&["ActiveState=activating", "Upholds=a.service"][..], None),
            (&["Upholds=a.service"][..], None),
        ] {
            assert_eq!(upholding(&shown(said)), upheld, "{said:?}");
        }
    }
}
