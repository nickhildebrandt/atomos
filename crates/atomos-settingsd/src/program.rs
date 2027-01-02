// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings daemon at work (decision 0215): its connections -- the
//! system bus to logind and systemd, the session bus it serves and
//! notifies on, the power service's socket and the compositor's count --
//! a timer, and the one loop that waits on all of them in `poll(2)` and
//! hands what comes to the [`State`], doing what it answers.
//!
//! **Idle means silent** (rulebook R22.5): with nothing changing, it wakes
//! once a minute at most. Logind's and the power service's changes are
//! announced, the compositor says when a phase is reached, and its timer
//! runs only for the fifteen seconds the panel is shown when mains is
//! plugged in while the person is away; a sound server not reached ends
//! the wait at the time it is to be tried again, only until it is
//! reached. The one wake with nothing
//! changing is the watchdog's (R22.39): where systemd watches the daemon,
//! the wait ends at half its time -- a minute, for the unit's
//! `WatchdogSec=120s` -- and the round that comes of it tells systemd the
//! daemon is alive, so that only a loop that goes round is taken for one.
//!
//! **Only logind is heard, and nothing of it is lost unseen.** A signal
//! counts where the unique name that holds logind's name broadcast it, as
//! atomos-dbus's follower of a name's owner says
//! ([`atomos_dbus::owner::Followed`]): the bus's word of each change of the
//! name is followed, so that a restarted logind is heard and nobody else
//! ever is. A signal sent to the daemon alone is no word of logind's,
//! whoever sent it. While a call waits for its answer, the connection
//! keeps only what logind and the bus send, so that a stranger's flood
//! costs the daemon nothing it heeds; what logind itself sends past
//! atomos-dbus's bound is let go and counted. Where any was, the bus is
//! asked again who holds logind's name -- the change may have been among
//! them --, and a signal may have been lost: logind's state is read again
//! whole at the next round -- the session, the inhibitors, the lid, closed
//! meanwhile, locking the session -- and the count starts again, as after a
//! wake that may have gone unheard. **Its one reaction to logind's name
//! changing hands**: the new holder alone is heard from then on, and,
//! where somebody holds it, logind's state is read again whole, as where
//! signals were let go; while nobody does, nothing is heard. It is the
//! same where the bus signalled the change and where the daemon learned
//! it by asking again after messages were let go. The start
//! reads the lid too: a lid closed while no daemon watched -- before the
//! session's first, or while this one was started again -- locks the
//! session. Where logind cannot be read then, or says the lid is no
//! boolean, the session is locked: a lid closed unseen is not to leave it
//! open.
//!
//! **What fails, and what it does then.**
//!
//! - The system bus, the session bus, or the name on it: the daemon ends,
//!   failed -- without them it can do nothing -- and systemd starts it
//!   again with the session.
//! - No graphical session for the person: it ends, as it has nothing to
//!   act for.
//! - No session bus named: it ends -- neither `DBUS_SESSION_BUS_ADDRESS`
//!   nor `XDG_RUNTIME_DIR` says where it is.
//! - No compositor's socket handed (`WAYLAND_SOCKET`), or the compositor
//!   without the idle notifier (roadmap M22.71): said once, and the daemon
//!   serves the brightness and the battery without the idle policy. The
//!   notifier tells whether the person is at the machine, and the
//!   compositor serves it to the settings daemon alone (R22.34), on the
//!   connection it made for the daemon it started; the public display, which
//!   every application reaches, is never asked for it. A socket named but
//!   not one the process was handed ends the start; the compositor gone
//!   later ends the daemon, as the session is.
//! - The power service's socket is systemd's, held from `sockets.target`
//!   on, and systemd starts the service for a connection (roadmap M12.50,
//!   systemd.socket(5)): a connection made while the service is not
//!   running, or is started again, waits in the socket's queue. So a
//!   connect that fails -- no socket, or nobody listening, the socket unit
//!   failed -- finds no service to come: said once, the battery is not
//!   known, and the daemon asks no more. A subscription that ends -- the
//!   connection ended, a last reply, an error answered, a failure -- after
//!   it ran, its connection having brought a state in a reply that
//!   continues, is a service stopped or started again: said, and
//!   subscribed to again at once, a connect that has systemd start it;
//!   the battery stays as it last said until it says its state anew, so
//!   that a warning shown is not withdrawn and shown again for a restart.
//!   One that ends before it ran is subscribed to once more; a second such
//!   in a row, or an error answered or a message garbled before it ran,
//!   is a service that cannot serve: said, the battery is not known, and
//!   the daemon asks no more -- a failing service is bounded by its unit's
//!   `Restart=` and start limit, and once the socket unit fails, the
//!   connect does. A battery not known warns of nothing (a
//!   warning shown is withdrawn), and the policy is that of a machine on
//!   mains.
//! - A call to logind or to the notification server refused: said, and the
//!   daemon goes on.
//! - The sound server not reached, hung or gone: said, and tried again as
//!   [`crate::sound::connection`] says; meanwhile the sound is published as
//!   not known.
//!
//! **Its objects on the session bus**, under the name
//! `de.ts13.atomos.SettingsDaemon`, are served from their one description
//! each (`atomos_settingsd_interface`, decision 0215) by atomos-dbus's
//! served form ([`atomos_dbus::served`]): `Introspect`, `Get`, `GetAll` and
//! `Set` answered from the description, and a call it does not describe
//! refused by its standard error; `Peer` is the connection's own. Between
//! the root and the objects, a path's `Introspect` lists what is below it;
//! any other path is no object.
//!
//! - `de.ts13.atomos.SettingsDaemon.Power`: the panel's brightness, set and
//!   stepped through logind and answered with the level the panel has now
//!   ([`crate::backlight`]); what the idle policy made of the display; and
//!   the battery's four -- its charge, whether it charges, whether the
//!   machine runs on it (decision 0448) and its warning --, the shell's
//!   battery indicator's source over the session bus, as every desktop
//!   component speaks to another (Q-629): the daemon is the one reader of
//!   the power service's state in the session, and the indicator shows
//!   what the notices are made of.
//! - `de.ts13.atomos.SettingsDaemon.Sound`: the sound server's volumes
//!   ([`crate::sound`]).
//!
//! Every change is announced by `PropertiesChanged` with the new value,
//! before the write or the step that made it is answered. Nothing of them
//! is privileged (rulebook R22.35): they do nothing the person cannot do
//! with logind or their own sound server directly, and the session bus is
//! the person's alone.

use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_dbus::address;
use atomos_dbus::connection::Connection;
use atomos_dbus::description::{self, Interface, Method, Object, Property};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::owner::{self, Followed};
use atomos_dbus::served::{self, Answered, Failure, Implementation, Outcome};
use atomos_dbus::specified::INVALID_ARGS;
use atomos_dbus::value::Value;
use atomos_directories::Directories;
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::settingsd::{
    SETTINGSD_BACKLIGHT_PASSED_OVER, SETTINGSD_CALL_REFUSED, SETTINGSD_DELAYS_CHANGED,
    SETTINGSD_DOCKED_UNKNOWN, SETTINGSD_IDLE_PHASE_REACHED, SETTINGSD_INHIBITORS_CHANGED,
    SETTINGSD_INHIBITORS_UNKNOWN, SETTINGSD_LID_MOVED, SETTINGSD_LOGIND_MOVED,
    SETTINGSD_LOGIND_READ_AGAIN, SETTINGSD_LOGIND_UNREAD, SETTINGSD_MACHINE_SUSPENDING,
    SETTINGSD_MACHINE_WOKE, SETTINGSD_NO_PANEL_BACKLIGHT, SETTINGSD_PANEL_BACKLIGHT_CHOSEN,
    SETTINGSD_PANEL_LEVEL_NOT_SET, SETTINGSD_POWER_SERVICE_ABSENT, SETTINGSD_POWER_SERVICE_LOST,
    SETTINGSD_POWER_STATE_PASSED_OVER, SETTINGSD_SERVING, SETTINGSD_SESSION_LOCKING,
    SETTINGSD_VIRTUALISATION_UNKNOWN,
};
use atomos_journal::notify::Supervisor;
use atomos_notifications_interface::freedesktop;
use atomos_settingsd_interface as interface;
use atomos_settingsd_interface::sound::Change;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::{Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};
use atomos_systemd_client::manager::{self, Instance};
use atomos_varlink::connection::{self as varlink, Descriptors, Filled};
use atomos_varlink::message::{Call, Message as VarlinkMessage};

use crate::backlight::{self, Backlight};
use crate::bluetooth::{self, Hosted};
use crate::idle::{Conditions, SHOWN_ON_MAINS, Timings};
use crate::idling::{self, Heard, Idling};
use crate::journal::{idleness_unwatched, power_subscribed_again};
use crate::logind::{self, Told};
use crate::notices;
use crate::power::{self, Power};
use crate::sound::{self, connection::Connection as Sound};
use crate::state::{Asked, Effect, State};

/// How long a call on a bus is waited for.
pub const ANSWER: Duration = Duration::from_secs(5);

/// How long the daemon's own waits last: the machine's in the program,
/// shorter ones in a test, which would otherwise wait minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// How long the panel is shown when mains is plugged in while the
    /// person is away.
    pub shown: Duration,
    /// The first wait before the sound server is asked again.
    pub retry_first: Duration,
    /// The longest wait before the sound server is asked again.
    pub retry_longest: Duration,
    /// How long the sound server's answer to a request is waited for.
    pub answer: Duration,
}

impl Pace {
    /// The machine's: GNOME's fifteen seconds shown (`POWER_UP_TIME_ON_AC`),
    /// the sound server asked again after a minute, then at doubling
    /// intervals up to a quarter of an hour, its answer waited for ten
    /// seconds (decision 0217).
    pub const MACHINE: Self = Self {
        shown: SHOWN_ON_MAINS,
        retry_first: Duration::from_mins(1),
        retry_longest: Duration::from_mins(15),
        answer: sound::connection::ANSWER,
    };
}

/// The longest message the power service's state may be.
const POWER_LIMIT: usize = 64 * 1024;

/// The variable a compositor names the connection it made for the daemon
/// by: its number (R22.34).
pub const COMPOSITOR_SOCKET: &str = "WAYLAND_SOCKET";

/// Where the daemon finds what it works with: the machine's places in
/// the program, a test's own in a test.
#[derive(Debug)]
pub struct Places {
    /// The system bus's address.
    pub system_bus: String,
    /// The session bus's address.
    pub session_bus: String,
    /// The power service's socket.
    pub power: PathBuf,
    /// Where the kernel lists its backlights.
    pub backlights: PathBuf,
    /// The connection the compositor made for the daemon and handed it,
    /// where it did.
    pub compositor: Option<UnixStream>,
    /// Where Bluetooth is served, where the person has a runtime
    /// directory.
    pub bluetooth: Option<bluetooth::Place>,
    /// The person's runtime directory, where the sound server's socket
    /// is, where they have one.
    pub sound: Option<PathBuf>,
    /// The person the daemon acts for.
    pub uid: u32,
    /// logind's records of the people, `/run/systemd/users`: where the
    /// person's graphical session is named.
    pub users: PathBuf,
}

impl Places {
    /// The machine's, for the person `uid`, as `environment` names them:
    ///
    /// - the system bus and the session bus where atomos-dbus finds them
    ///   ([`atomos_dbus::address::of`]): at `DBUS_SYSTEM_BUS_ADDRESS`, or
    ///   where the D-Bus Specification puts it; at
    ///   `DBUS_SESSION_BUS_ADDRESS`, or -- the specification defining no
    ///   default for it -- at `bus` in the person's runtime directory,
    ///   `XDG_RUNTIME_DIR`, where systemd's user manager and sd-bus put it;
    /// - the compositor's connection, `compositor`: the descriptor
    ///   `WAYLAND_SOCKET` names, which the program takes first
    ///   ([`COMPOSITOR_SOCKET`]); none where it names none;
    /// - Bluetooth's socket, [`bluetooth::SOCKET`] in the person's runtime
    ///   directory, its callers read in `/proc`; none where no runtime
    ///   directory is named;
    /// - the person's runtime directory, where PipeWire's socket is,
    ///   [`atomos_pipewire::connection::SOCKET`], as PipeWire's own clients
    ///   find it;
    ///   none where no runtime directory is named.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] where neither names the session bus, or a bus's
    /// variable holds what is no text.
    pub fn of(
        uid: u32,
        environment: impl Fn(&str) -> Option<OsString>,
        compositor: Option<OwnedFd>,
    ) -> Result<Self, Error> {
        let directories = Directories::of(|variable| environment(variable.word()));
        let runtime = directories.runtime().ok();
        let session_bus = address::of(address::Bus::Session, &environment)?;
        let bluetooth = runtime.map(|directory| bluetooth::Place {
            socket: directory.join(bluetooth::SOCKET),
            processes: PathBuf::from("/proc"),
        });
        let sound = runtime.map(Path::to_path_buf);
        Ok(Self {
            system_bus: address::of(address::Bus::System, &environment)?,
            session_bus,
            power: PathBuf::from(power::SOCKET),
            backlights: PathBuf::from(backlight::BACKLIGHTS),
            compositor: compositor.map(UnixStream::from),
            bluetooth,
            sound,
            uid,
            users: PathBuf::from("/run/systemd/users"),
        })
    }
}

/// Why the daemon ended.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A bus failed.
    #[error("the {bus} bus failed")]
    Bus {
        /// Which.
        bus: &'static str,
        /// What failed.
        #[source]
        source: atomos_dbus::connection::Error,
    },
    /// A message could not be made.
    #[error("a message could not be made")]
    Message(#[from] atomos_dbus::message::Error),
    /// A match rule could not be made.
    #[error("a match rule could not be made")]
    Rule(#[from] atomos_dbus::matching::Error),
    /// An object's description describes no object that may be served.
    #[error("an object's description describes no object that may be served")]
    Described(#[from] description::Error),
    /// An answer or an announcement could not be made.
    #[error("an answer could not be made")]
    Answer(#[from] served::Error),
    /// The person has no graphical session.
    #[error("the person has no graphical session")]
    NoSession,
    /// logind answered a property that is a boolean with something else.
    #[error("logind's {property} is no boolean")]
    NotBoolean {
        /// The property's name.
        property: &'static str,
    },
    /// Nothing names the session bus, or a bus's variable holds what is no
    /// text.
    #[error(transparent)]
    Unnamed(#[from] address::Unnamed),
    /// The compositor's connection could not be taken.
    #[error("the compositor's connection ({COMPOSITOR_SOCKET}) could not be taken")]
    Handed(#[source] atomos_syscall::io::Inheritance),
    /// Another holds the daemon's name.
    #[error("another process holds {name} on the session bus")]
    Taken {
        /// The name.
        name: &'static str,
    },
    /// The compositor's connection failed.
    #[error("the compositor's connection failed")]
    Compositor(#[from] idling::Error),
    /// The kernel failed a wait or the timer.
    #[error("the kernel failed the wait or the timer")]
    Kernel(#[from] atomos_syscall_process::Errno),
}

/// The daemon: its connections, its timer and its state.
#[derive(Debug)]
pub struct Daemon {
    system: Connection,
    session: Connection,
    session_path: String,
    /// Who holds logind's name, followed.
    logind: Followed,
    /// The person the daemon acts for.
    uid: u32,
    power_place: PathBuf,
    power: Option<varlink::Connection>,
    /// Whether the subscription to the power service ran -- its connection
    /// brought a state in a reply that continues: its end is then the
    /// service's stop or restart, subscribed to again at once.
    power_ran: bool,
    /// Whether the subscription before this one ended before it ran: a
    /// second such in a row is a service that cannot serve, asked no more.
    power_unran: bool,
    pace: Pace,
    backlights: PathBuf,
    idling: Option<Idling>,
    /// The end of the panel's showing.
    showing: OwnedFd,
    state: State,
    /// The objects served on the session bus.
    objects: Rc<Objects>,
    /// What the power's object publishes.
    published: interface::power::Power,
    notified: [Option<u32>; 2],
    /// When systemd is next told the daemon is alive, where it watches.
    beat_at: Option<Instant>,
    /// Bluetooth, where it is served.
    bluetooth: Option<Hosted>,
    /// The sound server, where the person has a runtime directory.
    sound: Option<Sound>,
    /// What the sound's object publishes.
    sound_published: interface::sound::Sound,
}

/// The daemon's objects on the session bus, each of its one description,
/// made once at the start.
#[derive(Debug)]
struct Objects {
    /// `de.ts13.atomos.SettingsDaemon.Power`.
    power: Object,
    /// `de.ts13.atomos.SettingsDaemon.Sound`.
    sound: Object,
}

/// The paths of the objects served.
const SERVED: [&str; 2] = [interface::power::PATH, interface::sound::PATH];

/// Which bus a call goes over.
#[derive(Debug, Clone, Copy)]
enum Bus {
    System,
    Session,
}

impl Daemon {
    /// The daemon at `places`, its state at the start read: the person's
    /// session and its conditions from logind, the panel, the power
    /// service's first state and the compositor's count, its name taken and
    /// its object served. What it says goes to `journal`.
    ///
    /// # Errors
    ///
    /// [`Error`] for what the daemon cannot work without.
    pub fn start(
        places: Places,
        pace: Pace,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Self, Error> {
        let objects = Rc::new(Objects {
            power: Object::new(&[&interface::power::DESCRIBED])?,
            sound: Object::new(&[&interface::sound::DESCRIBED])?,
        });
        let mut system = Connection::open(&places.system_bus, ANSWER).map_err(system_bus)?;
        let session_path = session_of(&places.users, places.uid)?;
        for rule in logind::rules(&session_path)? {
            system.add_match(&rule, ANSWER).map_err(system_bus)?;
        }
        let logind = Followed::follow(&mut system, logind::LOGIND, ANSWER).map_err(system_bus)?;
        system.keep_only_from(logind.heeded());
        let conditions = conditions(&mut system, &session_path, places.uid, journal)?;
        let mut session = Connection::open(&places.session_bus, ANSWER).map_err(session_bus)?;
        // `Peer.GetMachineId` refused as no method, as the daemon refused it
        // before the connection answered `Peer`: what asks the person's
        // settings has no need of the machine's identity (decision 0150).
        session.keep_machine_identity();
        // DBUS_NAME_FLAG_DO_NOT_QUEUE: one daemon a session, never a second
        // waiting behind it.
        if session
            .request_name(interface::NAME, 4, ANSWER)
            .map_err(session_bus)?
            != 1
        {
            return Err(Error::Taken {
                name: interface::NAME.word(),
            });
        }
        let panel = panel(&places.backlights, journal);
        let state = State::new(Timings::GNOME, conditions, panel);
        let idling = idling(places.compositor, journal)?;
        let showing =
            atomos_syscall::time::timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::NONBLOCK)?;
        let published = published(&state);
        let bluetooth = places.bluetooth.as_ref().and_then(|place| {
            Hosted::start(
                place,
                &places.system_bus,
                atomos_syscall::process::geteuid().as_raw(),
                journal,
            )
        });
        let sound = places.sound.as_deref().map(|place| {
            Sound::start(
                place,
                (pace.retry_first, pace.retry_longest),
                pace.answer,
                Instant::now(),
                journal,
            )
        });
        let mut daemon = Self {
            system,
            session,
            session_path,
            logind,
            uid: places.uid,
            power_place: places.power,
            power: None,
            power_ran: false,
            power_unran: false,
            pace,
            backlights: places.backlights,
            idling,
            showing,
            state,
            objects,
            published,
            notified: [None, None],
            beat_at: None,
            bluetooth,
            sound,
            sound_published: interface::sound::Sound::default(),
        };
        if let Some(idling) = &mut daemon.idling {
            idling.ask(daemon.state.delays())?;
        }
        daemon.subscribe(journal)?;
        // A lid closed while no daemon watched -- before the session's
        // first, or while this one was started again -- locks the session
        // as its closing would have.
        let effects = match daemon.lid(journal) {
            Ok((closed, docked)) => daemon.state.lid(closed, docked),
            Err(error) => unread(&error, journal),
        };
        daemon.apply(effects, journal)?;
        daemon.bluetooth_held(journal);
        journal.say(
            Priority::Info,
            &SETTINGSD_SERVING,
            format_args!(
                "serving {} for the session {}: dim, lock, blank, warning and suspend after {}",
                interface::NAME,
                daemon.session_path,
                daemon.state.delays()
            ),
        );
        Ok(daemon)
    }

    /// Waits for what comes next and answers it; tells `supervisor` the
    /// daemon is alive where its watchdog's half has passed.
    ///
    /// # Errors
    ///
    /// [`Error`] where a bus or the compositor failed, which ends the
    /// daemon.
    pub fn serve_once(
        &mut self,
        journal: &mut dyn atomos_journal::Journal,
        supervisor: &mut dyn Supervisor,
    ) -> Result<(), Error> {
        self.read_again_if_let_go(journal)?;
        let beat = supervisor.watchdog().map(|watchdog| watchdog / 2);
        if let Some(beat) = beat {
            self.beat_at.get_or_insert_with(|| Instant::now() + beat);
        }
        let ready = self.wait()?;
        if ready[0] || self.system.pending() {
            self.system_messages(journal)?;
        }
        // The compositor's word before the session's calls: a step asked
        // as the person comes back is taken from their level, not the
        // dimmed one.
        if ready[3] {
            let heard = self
                .idling
                .as_mut()
                .map(Idling::heard)
                .transpose()?
                .unwrap_or_default();
            for heard in heard {
                let effects = match heard {
                    Heard::Idled(phase) => {
                        journal.say(
                            Priority::Info,
                            &SETTINGSD_IDLE_PHASE_REACHED,
                            format_args!("idle: {}", phase.word()),
                        );
                        // Dimmed from the level the panel has, which keys
                        // the firmware handles may have moved.
                        self.read_level(journal)?;
                        self.state.idled(phase)
                    }
                    Heard::Resumed => self.state.resumed(),
                };
                self.apply(effects, journal)?;
            }
        }
        if ready[1] || self.session.pending() {
            self.session_messages(journal)?;
        }
        if ready[2]
            && let Some(connection) = self.power.take()
        {
            self.power_messages(connection, journal)?;
        }
        if ready[4] {
            expired(&self.showing);
            let effects = self.state.shown();
            self.apply(effects, journal)?;
        }
        // Held as the session is now, then served: a pairing is withdrawn
        // before a call that came with the lock is answered.
        self.bluetooth_held(journal);
        if let Some(bluetooth) = &mut self.bluetooth {
            bluetooth.serve(Instant::now(), journal);
        }
        if let Some(sound) = &mut self.sound {
            sound.serve(Instant::now(), journal);
        }
        self.publish_sound()?;
        // The round went round: alive, where the watchdog's time has come.
        let now = Instant::now();
        if let (Some(beat), Some(at)) = (beat, self.beat_at)
            && at <= now
        {
            supervisor.tell("WATCHDOG=1");
            self.beat_at = Some(now + beat);
        }
        Ok(())
    }

    /// Bluetooth held as locked while the session is locked or not the
    /// active one of its seat: nothing pairs while nobody may (Q-594).
    fn bluetooth_held(&mut self, journal: &mut dyn atomos_journal::Journal) {
        let conditions = self.state.conditions();
        let locked = conditions.locked || !conditions.active;
        if let Some(bluetooth) = &mut self.bluetooth {
            bluetooth.lock(locked, journal);
        }
    }

    /// Who holds logind's name asked again, and logind's state read again,
    /// where messages were let go on the system bus while a call waited:
    /// the name's change, the session's, the inhibitors' and the
    /// machine's -- what a lost signal would have changed. A change of the
    /// name's holder the bus says now is met as one it signalled.
    fn read_again_if_let_go(
        &mut self,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let lost = self.system.let_go();
        if lost == 0 {
            return Ok(());
        }
        let asked = self
            .logind
            .ask_again(&mut self.system, ANSWER)
            .map_err(system_bus)?;
        if let owner::Heard::Owner(holder) = asked {
            self.logind_moved(holder.as_deref(), journal)?;
        }
        self.read_again(
            &format!("{lost} messages on the system bus were let go while a call waited"),
            journal,
        )
    }

    /// logind's state read again whole, `why` said: a signal of logind's
    /// may have been lost. The count starts again, as after a wake that may
    /// have gone unheard; the session's conditions and the inhibitors are
    /// taken as read, and a lid that is closed locks the session as its
    /// closing would have. Where logind cannot be read, the session is
    /// locked: a lid closed unseen is not to leave it open.
    fn read_again(
        &mut self,
        why: &str,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        journal.say(
            Priority::Warning,
            &SETTINGSD_LOGIND_READ_AGAIN,
            format_args!("{why}: logind's state read again, and the count starts again"),
        );
        let effects = self.count_again()?;
        self.apply(effects, journal)?;
        let now = *self.state.conditions();
        let read = conditions(&mut self.system, &self.session_path, self.uid, journal)
            .and_then(|read| Ok((read, self.lid(journal)?)));
        let effects = match read {
            Ok((read, (closed, docked))) => {
                let mut effects = self.state.conditions_changed(Conditions {
                    on_battery: now.on_battery,
                    power_saver: now.power_saver,
                    ..read
                });
                effects.extend(self.state.lid(closed, docked));
                effects
            }
            Err(error) => unread(&error, journal),
        };
        self.apply(effects, journal)
    }

    /// Whether logind says the lid is closed, and, where it is, whether
    /// the machine is docked.
    fn lid(&mut self, journal: &mut dyn atomos_journal::Journal) -> Result<(bool, bool), Error> {
        let closed = lid_closed(&mut self.system)?;
        Ok((closed, closed && docked(&mut self.system, journal)))
    }

    /// The count started again, and the panel's level read: what a wake
    /// asks of the state.
    fn count_again(&mut self) -> Result<Vec<Effect>, Error> {
        let level = self
            .state
            .backlight()
            .and_then(|panel| read_level(&self.backlights, panel));
        // The count starts again: a wake with no input -- an alarm's, the
        // network's -- is an absence too, and the compositor's
        // notifications that went idle before the sleep would never go idle
        // again.
        if let Some(idling) = &mut self.idling {
            idling.restart(self.state.delays())?;
        }
        Ok(self.state.woke(level))
    }

    /// logind's name held by `owner` from now on, or by nobody: only its
    /// signals heard, and its state read again where it came back.
    fn logind_moved(
        &mut self,
        owner: Option<&str>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        journal.say(
            Priority::Notice,
            &SETTINGSD_LOGIND_MOVED,
            format_args!("logind's name is held by {}", owner.unwrap_or("nobody")),
        );
        self.system.keep_only_from(self.logind.heeded());
        if owner.is_some() {
            self.read_again("logind came back", journal)?;
        }
        Ok(())
    }

    /// The panel's level read, and taken where another moved it.
    fn read_level(&mut self, journal: &mut dyn atomos_journal::Journal) -> Result<(), Error> {
        let level = self
            .state
            .backlight()
            .and_then(|panel| read_level(&self.backlights, panel));
        let effects = self.state.level_read(level);
        self.apply(effects, journal)
    }

    /// Waits until a connection or the timer is ready: which of the system
    /// bus, the session bus, the power service, the compositor and the
    /// showing's timer.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 04-servingusers4 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn wait(&mut self) -> Result<[bool; 5], Error> {
        if self.system.pending() || self.session.pending() {
            return Ok([
                self.system.pending(),
                self.session.pending(),
                false,
                false,
                false,
            ]);
        }
        let now = Instant::now();
        let beat = self.beat_at.map(|at| at.saturating_duration_since(now));
        let bluetooth = self
            .bluetooth
            .as_ref()
            .and_then(|hosted| hosted.longest(now));
        let sound = self.sound.as_ref().and_then(|sound| sound.longest(now));
        let longest = [beat, bluetooth, sound]
            .into_iter()
            .flatten()
            .min()
            .map(Timespec::from);
        let served = self
            .bluetooth
            .as_ref()
            .map_or_else(Vec::new, Hosted::watched);
        let mut watched = vec![
            PollFd::new(&self.system, PollFlags::IN),
            PollFd::new(&self.session, PollFlags::IN),
            PollFd::new(&self.showing, PollFlags::IN),
        ];
        if let Some(power) = &self.power {
            watched.push(PollFd::new(power, PollFlags::IN));
        }
        if let Some(idling) = &self.idling {
            watched.push(PollFd::new(idling, PollFlags::IN));
        }
        // Bluetooth's and the sound server's last: a round follows whatever
        // woke the wait.
        watched.extend(
            served
                .iter()
                .map(|(descriptor, flags)| PollFd::new(descriptor, *flags)),
        );
        let sound = self.sound.as_ref().and_then(Sound::watched);
        if let Some((descriptor, flags)) = &sound {
            watched.push(PollFd::new(descriptor, *flags));
        }
        atomos_syscall::event::poll(&mut watched, longest.as_ref())?;
        let ready: Vec<bool> = watched
            .iter()
            .map(|watched| !watched.revents().is_empty())
            .collect();
        // The three always watched first, then the power service and the
        // compositor where each is there, in that order.
        let mut rest = ready[3..].iter().copied();
        let power = self.power.is_some() && rest.next() == Some(true);
        let idling = self.idling.is_some() && rest.next() == Some(true);
        Ok([ready[0], ready[1], power, idling, ready[2]])
    }

    /// What came on the system bus: logind's signals.
    fn system_messages(&mut self, journal: &mut dyn atomos_journal::Journal) -> Result<(), Error> {
        while let Some(message) = self.system.receive(Duration::ZERO).map_err(system_bus)? {
            // Only what logind broadcasts, from the name that holds its
            // name: a signal sent to the daemon alone, or by anybody else,
            // is no word of logind's.
            match self.logind.heard(&message) {
                owner::Heard::FromOwner if logind::broadcast(&message) => {}
                owner::Heard::Owner(owner) => {
                    self.logind_moved(owner.as_deref(), journal)?;
                    continue;
                }
                owner::Heard::FromOwner | owner::Heard::Other => continue,
            }
            for told in logind::told(&message, &self.session_path) {
                let conditions = *self.state.conditions();
                let effects = match told {
                    Told::Inhibitors => {
                        let (idle, sleep) = inhibitors(&mut self.system, self.uid, journal);
                        journal.say(
                            Priority::Info,
                            &SETTINGSD_INHIBITORS_CHANGED,
                            format_args!("held back by inhibitors: idle {idle}, sleep {sleep}"),
                        );
                        self.state.conditions_changed(Conditions {
                            idle_inhibited: idle,
                            sleep_inhibited: sleep,
                            ..conditions
                        })
                    }
                    Told::Active(active) => self.state.conditions_changed(Conditions {
                        active,
                        ..conditions
                    }),
                    Told::Locked(locked) => self.state.conditions_changed(Conditions {
                        locked,
                        ..conditions
                    }),
                    Told::Lid(closed) => {
                        journal.say(
                            Priority::Info,
                            &SETTINGSD_LID_MOVED,
                            format_args!("the lid {}", if closed { "closed" } else { "opened" }),
                        );
                        let docked = closed && docked(&mut self.system, journal);
                        self.state.lid(closed, docked)
                    }
                    Told::Sleeping(true) => Vec::new(),
                    Told::Sleeping(false) => {
                        journal.say(
                            Priority::Info,
                            &SETTINGSD_MACHINE_WOKE,
                            "the machine woke: the count starts again",
                        );
                        self.count_again()?
                    }
                };
                self.apply(effects, journal)?;
            }
        }
        Ok(())
    }

    /// What came on the session bus: calls of the objects, each answered
    /// from its description; at a path between the root and the objects,
    /// `Introspect` lists what is below it, and at any other, no object is
    /// served.
    fn session_messages(&mut self, journal: &mut dyn atomos_journal::Journal) -> Result<(), Error> {
        let objects = Rc::clone(&self.objects);
        while let Some(call) = self.session.receive(Duration::ZERO).map_err(session_bus)? {
            if call.kind() != Kind::MethodCall {
                continue;
            }
            let path = call.path().map_or("", |path| -> &str { path });
            let reply = match path {
                interface::power::PATH => {
                    // Answered with the level the panel has now.
                    self.read_level(journal)?;
                    let mut serving = Brightness {
                        daemon: &mut *self,
                        journal: &mut *journal,
                        failed: None,
                    };
                    let answered = served::answer(&objects.power, &[], &call, &mut serving);
                    sent_after(serving.failed, answered)?
                }
                interface::sound::PATH => {
                    let mut serving = Volumes {
                        daemon: &mut *self,
                        journal: &mut *journal,
                        failed: None,
                    };
                    let answered = served::answer(&objects.sound, &[], &call, &mut serving);
                    sent_after(serving.failed, answered)?
                }
                _ => served::answer_unserved(&served::children(SERVED, path), &call)?,
            };
            // None to a call that asks for none.
            reply.into_iter().try_for_each(|reply| {
                self.session
                    .send(&reply, ANSWER)
                    .map(drop)
                    .map_err(session_bus)
            })?;
        }
        Ok(())
    }

    /// The panel set to the brightness `asked` through logind, its effect
    /// published: the refusal a call or a write is answered with where the
    /// machine has no backlight or logind refused, and the daemon's own
    /// failure, which ends it.
    fn brightness(
        &mut self,
        asked: Asked,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Result<(), Failure>, Error> {
        let wanted = self.state.backlight().and_then(|panel| {
            let level = read_level(&self.backlights, panel)?;
            Some((panel.name().to_owned(), self.state.asked(level, asked)?))
        });
        let Some((backlight, level)) = wanted else {
            return Ok(Err(no_backlight()));
        };
        if let Err(error) = self.set_level(&backlight, level, journal)? {
            return Ok(Err(Failure::new(interface::power::FAILED, said(&error))));
        }
        let effects = self.state.level_set(level);
        self.apply(effects, journal)?;
        Ok(Ok(()))
    }

    /// `change` asked of the sound server, its effect published before the
    /// write is answered, so that the caller hears the new value before its
    /// write's end: the refusal the write is answered with, and the
    /// daemon's own failure, which ends it.
    fn sound_change(
        &mut self,
        change: &Change,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Result<(), Failure>, Error> {
        let asked = self
            .sound
            .as_mut()
            .map_or(Err(sound::Refusal::NoServer), |sound| {
                sound.ask(change, Instant::now(), journal).map(drop)
            });
        self.publish_sound()?;
        Ok(asked.map_err(sound::Refusal::failure))
    }

    /// Publishes what changed of the sound, announcing it.
    fn publish_sound(&mut self) -> Result<(), Error> {
        let now = sound::published(self.sound.as_ref().and_then(Sound::snapshot));
        let changed = now.changed_from(&self.sound_published);
        if !changed.is_empty() {
            let signal = served::changed(
                interface::sound::PATH,
                &interface::sound::DESCRIBED,
                &changed,
                &[],
            )?;
            self.session.send(&signal, ANSWER).map_err(session_bus)?;
        }
        self.sound_published = now;
        Ok(())
    }

    /// What came from the power service over `connection`: its state, or
    /// its end. The end -- the connection ended, a last reply, an error
    /// answered, a failure -- of a subscription that ran, its connection
    /// having brought a state in a reply that continues, is the service's
    /// stop or restart: said, and subscribed to again at once, the battery
    /// kept as it last said until the new state replaces it. One that ended
    /// before it ran -- the connection ended or failed under it, or its one
    /// reply was final -- is subscribed to once more, and a second such in
    /// a row, or an error answered or a message garbled before it ran, is a
    /// service that cannot serve: said, the battery not known, and asked no
    /// more.
    fn power_messages(
        &mut self,
        mut connection: varlink::Connection,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let mut states = Vec::new();
        // Why the subscription ended, and whether the service refused it
        // rather than ended it.
        let ended = loop {
            match connection.received() {
                Ok(Some(received)) => {
                    // A call from the service is none of the subscriber's.
                    let VarlinkMessage::Reply(reply) = received.message else {
                        continue;
                    };
                    if let Some(name) = reply.error {
                        break Some((format!("it answered the error {name}"), true));
                    }
                    states.push((
                        Power::of(&reply.parameters).map_err(|error| said(&error)),
                        reply.continues,
                    ));
                    if !reply.continues {
                        break Some(("it ended the subscription".to_owned(), false));
                    }
                    continue;
                }
                Ok(None) => {}
                Err(error) => break Some((said(&error), true)),
            }
            match connection.fill() {
                Ok(Filled::Read) => {}
                Ok(Filled::Waiting) => break None,
                Ok(Filled::Ended) => break Some(("it ended the connection".to_owned(), false)),
                Err(error) => break Some((said(&error), false)),
            }
        };
        for (state, continues) in states {
            match state {
                Ok(power) => {
                    self.power_ran |= continues;
                    let effects = self.state.power_changed(power);
                    self.apply(effects, journal)?;
                }
                Err(why) => journal.say(
                    Priority::Warning,
                    &SETTINGSD_POWER_STATE_PASSED_OVER,
                    format_args!("the power service's state is passed over: {why}"),
                ),
            }
        }
        let Some((why, refused)) = ended else {
            self.power = Some(connection);
            return Ok(());
        };
        // Let go before the next is made: the service sees one subscriber.
        drop(connection);
        if self.power_ran {
            self.power_unran = false;
            power_subscribed_again(
                journal,
                format_args!(
                    "the power service's subscription ended ({why}): subscribed again at once, the battery as it last said until it says its state"
                ),
            );
            return self.subscribe(journal);
        }
        if !refused && !self.power_unran {
            self.power_unran = true;
            power_subscribed_again(
                journal,
                format_args!(
                    "the power service's subscription ended ({why}) before it said its state: subscribed once more"
                ),
            );
            return self.subscribe(journal);
        }
        journal.say(
            Priority::Warning,
            &SETTINGSD_POWER_SERVICE_LOST,
            format_args!(
                "the power service is gone ({why}) before it said its state: the battery is not known, asked no more"
            ),
        );
        let effects = self.state.power_lost();
        self.apply(effects, journal)
    }

    /// Subscribes to the power service, over a connection that has brought
    /// no state yet. Its socket is systemd's, and a connection made while
    /// the service is not running waits for systemd to start it: a connect
    /// that fails finds no service to come, so it is said once, the
    /// battery is not known, and the daemon asks no more.
    fn subscribe(&mut self, journal: &mut dyn atomos_journal::Journal) -> Result<(), Error> {
        self.power_ran = false;
        let stream = match UnixStream::connect(&self.power_place) {
            Ok(stream) => stream,
            Err(error) => {
                journal.say(
                    Priority::Notice,
                    &SETTINGSD_POWER_SERVICE_ABSENT,
                    format_args!(
                        "the power service is not there ({}): the battery is not known, asked no \
                         more",
                        said(&error)
                    ),
                );
                let effects = self.state.power_lost();
                return self.apply(effects, journal);
            }
        };
        let mut connection = varlink::Connection::new(stream, POWER_LIMIT, Descriptors::Refused);
        let mut call = Call::new(power::SUBSCRIBE, atomos_json::Map::new());
        call.more = true;
        connection.send(&call.json(), Vec::new());
        // A call of a few dozen bytes fits a socket's buffer at once, the
        // service's acceptance or not.
        let _ = connection.flush();
        self.power = Some(connection);
        Ok(())
    }

    /// Does what `effects` name.
    fn apply(
        &mut self,
        effects: Vec<Effect>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        for effect in effects {
            match effect {
                Effect::Level { backlight, level } => {
                    // A refusal is said where it is met; the policy goes on.
                    let _refused = self.set_level(&backlight, level, journal)?;
                }
                Effect::Lock => {
                    journal.say(
                        Priority::Info,
                        &SETTINGSD_SESSION_LOCKING,
                        "locking the session",
                    );
                    let call = logind::lock(&self.session_path)?;
                    self.called(Bus::System, &call, journal);
                }
                Effect::IdleHint(idle) => {
                    let call = logind::set_idle_hint(&self.session_path, idle)?;
                    self.called(Bus::System, &call, journal);
                }
                Effect::Suspend => {
                    journal.say(
                        Priority::Notice,
                        &SETTINGSD_MACHINE_SUSPENDING,
                        "suspending the machine: nobody used it",
                    );
                    let call = logind::suspend()?;
                    self.called(Bus::System, &call, journal);
                }
                Effect::Notify(notice) => {
                    let slot = notice.slot() as usize;
                    let call =
                        notices::notification(notice, self.notified[slot].unwrap_or_default())
                            .call()?;
                    self.notified[slot] = self
                        .called(Bus::Session, &call, journal)
                        .and_then(|answer| freedesktop::notified(&answer).ok());
                }
                Effect::Withdraw(slot) => {
                    if let Some(id) = self.notified[slot as usize].take() {
                        let call = freedesktop::close(id)?;
                        self.called(Bus::Session, &call, journal);
                    }
                }
                // Published below, with the battery's.
                Effect::Display(_) | Effect::Brightness(_) => {}
                Effect::Delays(delays) => {
                    journal.say(
                        Priority::Info,
                        &SETTINGSD_DELAYS_CHANGED,
                        format_args!(
                            "dim, lock, blank, warning and suspend after {}",
                            self.state.delays()
                        ),
                    );
                    if let Some(idling) = &mut self.idling {
                        idling.ask(&delays)?;
                    }
                }
                Effect::Showing => arm(&self.showing, self.pace.shown)?,
            }
        }
        self.publish()
    }

    /// Publishes what changed, announcing it.
    fn publish(&mut self) -> Result<(), Error> {
        let now = published(&self.state);
        let changed = now.changed_from(&self.published);
        if !changed.is_empty() {
            let signal = served::changed(
                interface::power::PATH,
                &interface::power::DESCRIBED,
                &changed,
                &[],
            )?;
            self.session.send(&signal, ANSWER).map_err(session_bus)?;
        }
        self.published = now;
        Ok(())
    }

    /// Sets the backlight `backlight` to `level` through logind: why not,
    /// where logind refused, which is said.
    fn set_level(
        &mut self,
        backlight: &str,
        level: u32,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Result<(), atomos_dbus::connection::Error>, Error> {
        let call = logind::set_brightness(&self.session_path, backlight, level)?;
        Ok(self
            .system
            .call(&call, ANSWER)
            .map(drop)
            .inspect_err(|error| {
                journal.say(
                    Priority::Warning,
                    &SETTINGSD_PANEL_LEVEL_NOT_SET,
                    format_args!(
                        "logind did not set the panel's level to {level}: {}",
                        said(error)
                    ),
                );
            }))
    }

    /// `call` made over `bus`: its answer, or nothing where it was refused,
    /// which is said.
    fn called(
        &mut self,
        bus: Bus,
        call: &Message,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Option<Message> {
        let connection = match bus {
            Bus::System => &mut self.system,
            Bus::Session => &mut self.session,
        };
        match connection.call(call, ANSWER) {
            Ok(answer) => Some(answer),
            Err(error) => {
                let member = call.member().map_or_default(|member| -> &str { member });
                journal.say(
                    Priority::Warning,
                    &SETTINGSD_CALL_REFUSED,
                    format_args!("{member} was refused: {}", said(&error)),
                );
                None
            }
        }
    }
}

/// What the power's object publishes of `state`.
fn published(state: &State) -> interface::power::Power {
    let power = state.power();
    interface::power::Power {
        brightness: state.brightness(),
        display: state.display(),
        battery: power.and_then(|power| power.percent),
        charging: power.is_some_and(|power| power.charging),
        on_battery: power.is_some_and(Power::on_battery),
        warning: state.warning(),
    }
}

/// The power's object served over the daemon: its properties what it
/// published, its steps and its brightness written set through logind.
struct Brightness<'a> {
    daemon: &'a mut Daemon,
    journal: &'a mut dyn atomos_journal::Journal,
    /// The daemon's own failure met while it answered, which ends it.
    failed: Option<Error>,
}

impl Brightness<'_> {
    /// The brightness `asked` reached: the refusal it is answered with,
    /// where it is refused.
    fn reach(&mut self, asked: Asked) -> Result<(), Failure> {
        let reached = self.daemon.brightness(asked, self.journal);
        let failure = Failure::new(
            interface::power::FAILED,
            "the daemon failed while it set the brightness",
        );
        kept_apart(reached, failure, &mut self.failed)
    }
}

impl Implementation for Brightness<'_> {
    fn call(&mut self, _: &'static Interface, method: &'static Method, _: &Message) -> Outcome {
        // The interface's methods are its two steps.
        let asked = if *method == interface::power::STEP_UP {
            Asked::Up
        } else {
            Asked::Down
        };
        match self.reach(asked) {
            Ok(()) => {
                let percent = self.daemon.state.brightness().unwrap_or_default();
                Outcome::Returned(vec![i32::from(percent).into()])
            }
            Err(failure) => Outcome::Failed(failure),
        }
    }

    fn property(&self, _: &'static Interface, property: &'static Property) -> Value {
        // Every property of the description has its value in the record.
        self.daemon
            .published
            .value(property)
            .unwrap_or(Value::Int32(-1))
    }

    fn set(
        &mut self,
        _: &'static Interface,
        _: &'static Property,
        value: Value,
    ) -> Result<(), Failure> {
        // The brightness is the one property that may be written.
        if self.daemon.published.brightness.is_none() {
            return Err(no_backlight());
        }
        let percent = interface::power::asked_brightness(&value)
            .ok_or_else(|| Failure::new(INVALID_ARGS, "a brightness is from 0 to 100"))?;
        self.reach(Asked::Percent(percent))
    }
}

/// The sound's object served over the daemon: its properties what it
/// published, a write asked of the sound server.
struct Volumes<'a> {
    daemon: &'a mut Daemon,
    journal: &'a mut dyn atomos_journal::Journal,
    /// The daemon's own failure met while it answered, which ends it.
    failed: Option<Error>,
}

impl Implementation for Volumes<'_> {
    fn property(&self, _: &'static Interface, property: &'static Property) -> Value {
        // Every property of the description has its value in the record.
        self.daemon
            .sound_published
            .value(property)
            .unwrap_or(Value::Int32(-1))
    }

    fn set(
        &mut self,
        _: &'static Interface,
        property: &'static Property,
        value: Value,
    ) -> Result<(), Failure> {
        let change = Change::of(property, &value)
            .map_err(|unasked| Failure::new(INVALID_ARGS, atomos_error::said(&unasked)))?;
        let asked = self.daemon.sound_change(&change, self.journal);
        kept_apart(asked, sound::Refusal::NoServer.failure(), &mut self.failed)
    }
}

/// What a call is answered with of `answered`, the daemon's answer or its
/// own failure: the refusal or nothing the daemon answered, or `failure`
/// where it failed, its own failure kept in `failed`, which ends it once
/// the call is answered.
fn kept_apart(
    answered: Result<Result<(), Failure>, Error>,
    failure: Failure,
    failed: &mut Option<Error>,
) -> Result<(), Failure> {
    let asked = answered.as_ref().map_or(Err(failure), Clone::clone);
    *failed = answered.err();
    asked
}

/// The reply to send of `answered`, where the daemon did not fail while it
/// answered (`failed`).
fn sent_after(
    failed: Option<Error>,
    answered: Result<Answered, served::Error>,
) -> Result<Option<Message>, Error> {
    // The daemon's own failure first, which ends it.
    failed.map_or(Ok(()), Err)?;
    // Each change, a set's among them, is announced once, by the daemon's
    // own publishing before the answer: the signal the answer gives is
    // the same change, and is not sent again.
    Ok(answered?.reply)
}

/// The refusal of a brightness asked of a machine without a backlight.
fn no_backlight() -> Failure {
    Failure::new(
        interface::power::NO_BACKLIGHT,
        "the machine has no backlight",
    )
}

/// Arms `timer` to expire `after` from now.
fn arm(timer: &OwnedFd, after: Duration) -> Result<(), Error> {
    let setting = Itimerspec {
        it_interval: Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: Timespec::from(after),
    };
    atomos_syscall::time::timerfd_settime(timer, TimerfdTimerFlags::empty(), &setting)?;
    Ok(())
}

/// Reads `timer`'s count of expiries, so that it is no longer ready.
fn expired(timer: &OwnedFd) {
    let mut count = [0_u8; 8];
    let _ = atomos_syscall::io::read(timer, &mut count);
}

/// The system bus's failure, `source`.
const fn system_bus(source: atomos_dbus::connection::Error) -> Error {
    Error::Bus {
        bus: "system",
        source,
    }
}

/// The session bus's failure, `source`.
const fn session_bus(source: atomos_dbus::connection::Error) -> Error {
    Error::Bus {
        bus: "session",
        source,
    }
}

/// The conditions logind and systemd report at the start: the person's
/// session's, its inhibitors, and whether the machine is virtual -- taken
/// as not where systemd does not say, which is said.
fn conditions(
    system: &mut Connection,
    session_path: &str,
    uid: u32,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Conditions, Error> {
    let (idle_inhibited, sleep_inhibited) = inhibitors(system, uid, journal);
    let session_property = |system: &mut Connection, name: &str| {
        system
            .property(logind::LOGIND, session_path, logind::SESSION, name, ANSWER)
            .map(|value| value.boolean().unwrap_or_default())
    };
    let active = session_property(system, "Active").map_err(system_bus)?;
    let locked = session_property(system, "LockedHint").map_err(system_bus)?;
    let virtual_machine = manager::virtualisation(Instance::System)
        .and_then(|call| call.on(system, ANSWER))
        .map_or_else(
            |error| {
                journal.say(
                    Priority::Warning,
                    &SETTINGSD_VIRTUALISATION_UNKNOWN,
                    format_args!(
                        "systemd did not say whether the machine is virtual, taken as not: {}",
                        said(&error)
                    ),
                );
                false
            },
            |virtualisation| logind::virtual_machine(&virtualisation),
        );
    Ok(Conditions {
        active,
        locked,
        idle_inhibited,
        sleep_inhibited,
        virtual_machine,
        ..Conditions::default()
    })
}

/// What logind's block inhibitors hold back for the person `uid`: `idle`,
/// by one of theirs, and `sleep`, by anyone's ([`logind::held`]) -- none
/// where logind does not list them, which is said.
fn inhibitors(
    system: &mut Connection,
    uid: u32,
    journal: &mut dyn atomos_journal::Journal,
) -> (bool, bool) {
    listed_inhibitors(system, uid).unwrap_or_else(|error| {
        journal.say(
            Priority::Warning,
            &SETTINGSD_INHIBITORS_UNKNOWN,
            format_args!(
                "logind did not list its inhibitors, none taken as held: {}",
                said(&error)
            ),
        );
        (false, false)
    })
}

/// What logind's block inhibitors hold back for the person `uid`, as it
/// lists them.
fn listed_inhibitors(system: &mut Connection, uid: u32) -> Result<(bool, bool), Error> {
    let answer = system
        .call(&logind::list_inhibitors()?, ANSWER)
        .map_err(system_bus)?;
    let held = answer
        .body()?
        .first()
        .map_or((false, false), |listed| logind::held(listed, uid));
    Ok(held)
}

/// Whether logind says the lid is closed: an answer that is no boolean is
/// none, not an open lid.
fn lid_closed(system: &mut Connection) -> Result<bool, Error> {
    system
        .property(
            logind::LOGIND,
            logind::MANAGER_PATH,
            logind::MANAGER,
            "LidClosed",
            ANSWER,
        )
        .map_err(system_bus)?
        .boolean()
        .ok_or(Error::NotBoolean {
            property: "LidClosed",
        })
}

/// The session locked where logind's state could not be read, `error`
/// said: a lid closed unseen is not to leave it open.
fn unread(error: &Error, journal: &mut dyn atomos_journal::Journal) -> Vec<Effect> {
    journal.say(
        Priority::Warning,
        &SETTINGSD_LOGIND_UNREAD,
        format_args!(
            "logind's state could not be read, so the session is locked: {}",
            said(error)
        ),
    );
    vec![Effect::Lock]
}

/// Whether logind says the machine is docked -- an external display in
/// use -- taken as not where it does not say, which is said.
fn docked(system: &mut Connection, journal: &mut dyn atomos_journal::Journal) -> bool {
    system
        .property(
            logind::LOGIND,
            logind::MANAGER_PATH,
            logind::MANAGER,
            "Docked",
            ANSWER,
        )
        .map_or_else(
            |error| {
                journal.say(
                    Priority::Warning,
                    &SETTINGSD_DOCKED_UNKNOWN,
                    format_args!(
                        "logind did not say whether the machine is docked, taken as not: {}",
                        said(&error)
                    ),
                );
                false
            },
            |value| value.boolean().unwrap_or_default(),
        )
}

/// The panel's backlight and its level, chosen among those under
/// `backlights` as Mutter chooses -- each passed over said, and the one
/// chosen.
fn panel(backlights: &Path, journal: &mut dyn atomos_journal::Journal) -> Option<(Backlight, u32)> {
    let found = backlight::found(backlights);
    for unread in found.iter().filter_map(|found| {
        found
            .attributes
            .as_ref()
            .err()
            .map(|error| (&found.name, error))
    }) {
        journal.say(
            Priority::Warning,
            &SETTINGSD_BACKLIGHT_PASSED_OVER,
            format_args!(
                "the backlight {} is passed over: {}",
                unread.0,
                said(unread.1)
            ),
        );
    }
    let panel = backlight::chosen(&found).and_then(|panel| {
        let level = read_level(backlights, &panel)?;
        Some((panel, level))
    });
    match &panel {
        Some((panel, level)) => journal.say(
            Priority::Info,
            &SETTINGSD_PANEL_BACKLIGHT_CHOSEN,
            format_args!(
                "the panel's backlight is {} ({}, {} levels above a floor of {}, scale {}), at level {level}",
                panel.name(),
                panel.kind().word(),
                panel.max() - panel.floor(),
                panel.floor(),
                panel.scale().word()
            ),
        ),
        None => journal.say(
            Priority::Info,
            &SETTINGSD_NO_PANEL_BACKLIGHT,
            "the machine has no backlight it can set",
        ),
    }
    panel
}

/// The compositor's count, over the connection it handed the daemon; none
/// where it handed none or offers no idle notifier, which is said.
fn idling(
    compositor: Option<UnixStream>,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Option<Idling>, Error> {
    let Some(compositor) = compositor else {
        idleness_unwatched(
            journal,
            "the compositor handed the daemon no connection (WAYLAND_SOCKET), and the idle notifier is served on none other: nothing dims, locks or suspends by idleness (roadmap M22.71)",
        );
        return Ok(None);
    };
    match Idling::over(compositor) {
        Ok(idling) => Ok(Some(idling)),
        Err(idling::Error::Missing(what)) => {
            idleness_unwatched(
                journal,
                format_args!(
                    "the compositor offers no {what}: nothing dims, locks or suspends by idleness until it does (roadmap M22.71)"
                ),
            );
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// The object of person `uid`'s graphical session: their display session,
/// as logind's record of them under `users` names it (`atomos-peer`'s one
/// reader of logind's state), at the path logind serves it.
fn session_of(users: &Path, uid: u32) -> Result<String, Error> {
    atomos_peer::logind::display_of(users, uid)
        .map(|id| logind::session_path(&id))
        .ok_or(Error::NoSession)
}

/// The panel's level now, as its file says it; `None` where it cannot be
/// read.
fn read_level(root: &Path, panel: &Backlight) -> Option<u32> {
    std::fs::read_to_string(backlight::level_file(root, panel))
        .ok()
        .and_then(|text| backlight::read(&text).ok())
}
