// SPDX-License-Identifier: Apache-2.0

//! The boot's check that a version's own networks come up (the
//! archreview-r78 addendum, the coordinator's ruling Q1 (a) of 2026-12-28;
//! Q-383, decisions 0078 and 0086): `atomos-update networks held
//! <networks>`, run at every start once NetworkManager started, before
//! `boot-complete.target`, for each administration network
//! (`ssh.reachable_from`) and update network (`updates.reachable_from`) the
//! machine binds to a card -- the networks a version that cannot reach
//! could be neither administered nor updated again.
//!
//! What it asks is NetworkManager's word, over the system bus, never the
//! world's: whether the profile the version carries for the network is
//! loaded, and what became of the device NetworkManager has of the
//! network's interface -- never whether anything on the network answers
//! (Q-383: the device's own checks, no external reachability). It tells
//! a fault of the version on trial from a fault of the machine's hardware
//! or of the network it is plugged into, and fails -- the version on trial
//! falling back -- for the version's alone:
//!
//! - **Activated**, or **activating**: NetworkManager brought the profile
//!   up on the card, or is bringing it up -- waiting for an address a DHCP
//!   server has not given yet among it: no fault.
//! - **Unloaded**, a fault of the version: NetworkManager has no profile of
//!   the network's (`GetConnectionByUuid`), or does not answer.
//! - **Absent**, a fault of the hardware: NetworkManager knows no device of
//!   the network's interface within [`PATIENCE`] -- its card is not there
//!   (decision 0086: said at the journal's critical level, and no fault of
//!   the version; another version would find the same). A card that is
//!   there but was not named is the ingress assessment's to tell
//!   (`Unmade`).
//! - **Misconfigured**, a fault of the version: the device failed with one
//!   of NetworkManager's reasons that are the configuration's
//!   ([`Configuration`]) -- seen at any moment within the patience.
//! - **Idle**, a fault of the version: a wired card with its link, its
//!   profile loaded, and NetworkManager neither bringing it up nor having
//!   failed it for a reason of the world: the profile is not one for its
//!   card.
//! - **Unmanaged**, a fault of the version: NetworkManager leaves the card
//!   alone.
//! - **Unlinked**, no fault: the card has no link -- its cable out, a
//!   switch off -- or, for a WLAN, no access point of it in range.
//! - **Unanswered**, no fault: the device failed, or waits again, for a
//!   reason of the world -- no DHCP answer within NetworkManager's own wait
//!   (`IP_CONFIG_UNAVAILABLE`), a supplicant's time out.
//!
//! No sleep and no retry: the program listens for NetworkManager's word of
//! each device's state (`StateChanged`) and of each device made
//! (`DeviceAdded`) before it asks, and waits on those signals alone, once
//! for each network until its verdict is final -- activated, or failed with
//! a configuration's reason -- and for the rest until [`PATIENCE`] after its
//! own start, which is after NetworkManager's. The patience is a bound,
//! never a verdict on its own (CONTRIBUTING.md §5d rule 45): what the bound
//! ends is judged by the state NetworkManager says then, and a device still
//! waiting for a link or an answer is no fault.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::BUS;
use atomos_dbus::value::Value;
use atomos_journal::entry::Entry;
use atomos_journal::message::update::{
    UPDATE_NETWORK_ABSENT, UPDATE_NETWORK_COMING_UP, UPDATE_NETWORK_FAULTED,
    UPDATE_NETWORK_UNREACHED, UPDATE_NETWORK_UP, UPDATE_NETWORKS_CHECK_FAILED,
    UPDATE_NETWORKS_MISASKED, UPDATE_NETWORKS_UNASKED,
};
use atomos_journal::{Journal, Priority};
use atomos_namespace::{ReverseDomainName, Standard};

/// How long after its own start -- which is after NetworkManager's, its
/// unit ordered so -- the check waits for a network's device to come up
/// or fail before it judges what NetworkManager says of it then.
///
/// Measured 2026-12-28 on two QEMU runs of
/// `clocked::networks::a_version_on_trial_whose_update_network_s_cable_is_out_is_marked_good`:
/// a bound virtual card's device -- its link up at once -- reached
/// `prepare`, activating, 1.4 s and 1.7 s after NetworkManager's process
/// started, and was activated at 1.6 s and 2.0 s, within a tenth of a
/// second of the check's own start either way. A real card's link comes
/// once its
/// autonegotiation ends, a few seconds after it is brought up, and
/// NetworkManager itself waits six seconds at its start for a card's link
/// (`NetworkManager.conf(5)`, `carrier-wait-timeout`); the bound is
/// twenty, above both with room. It holds back a boot only where a
/// network neither comes up nor fails: a cable out, a DHCP server that does
/// not answer, a card away.
pub const PATIENCE: Duration = Duration::from_secs(20);

/// How long a single question to NetworkManager or the bus is waited on:
/// every D-Bus library's patience.
const ANSWER: Duration = atomos_dbus::connection::REPLY_TIMEOUT;

/// NetworkManager's name on the bus, the interface of its object, and
/// its object.
const NETWORK_MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.NetworkManager");
const MANAGER: &str = "/org/freedesktop/NetworkManager";

/// Where its profiles are, and their interface.
const SETTINGS: &str = "/org/freedesktop/NetworkManager/Settings";
const SETTINGS_INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.Settings",
);

/// A device's interface.
const DEVICE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.NetworkManager.Device",
);

/// The device states NetworkManager says (`NMDeviceState`,
/// `nm-dbus-interface.h`) that the check tells apart.
mod state {
    /// `NM_DEVICE_STATE_UNMANAGED`.
    pub(super) const UNMANAGED: u32 = 10;
    /// `NM_DEVICE_STATE_UNAVAILABLE`: no link, or for a WLAN its radio
    /// not ready.
    pub(super) const UNAVAILABLE: u32 = 20;
    /// `NM_DEVICE_STATE_DISCONNECTED`: available, and no profile up.
    pub(super) const DISCONNECTED: u32 = 30;
    /// `NM_DEVICE_STATE_PREPARE`, the first of the activating states.
    pub(super) const PREPARE: u32 = 40;
    /// `NM_DEVICE_STATE_SECONDARIES`, the last of them.
    pub(super) const SECONDARIES: u32 = 90;
    /// `NM_DEVICE_STATE_ACTIVATED`.
    pub(super) const ACTIVATED: u32 = 100;
    /// `NM_DEVICE_STATE_FAILED`.
    pub(super) const FAILED: u32 = 120;
}

/// `NM_DEVICE_TYPE_WIFI`: a WLAN's device, which is available and
/// disconnected where no access point of its network is in range.
const WIFI: u32 = 2;

/// The reasons NetworkManager fails a device for (`NMDeviceStateReason`,
/// `nm-dbus-interface.h`) that are the configuration's -- a profile, or
/// what the version gave NetworkManager to apply it with -- and no other:
/// every other reason is the world's or the hardware's (no link, no DHCP
/// answer, a supplicant's time out, a card removed), which no other
/// version would mend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Configuration {
    /// `NM_DEVICE_STATE_REASON_CONFIG_FAILED` (4): the device could not be
    /// configured as the profile says.
    ConfigFailed = 4,
    /// `NM_DEVICE_STATE_REASON_SUPPLICANT_CONFIG_FAILED` (9): the
    /// supplicant refused the profile's security settings.
    SupplicantConfigFailed = 9,
    /// `NM_DEVICE_STATE_REASON_PPP_START_FAILED` (12): the PPP service the
    /// profile needs could not be started.
    PppStartFailed = 12,
    /// `NM_DEVICE_STATE_REASON_DHCP_START_FAILED` (15): the DHCP client
    /// could not be started -- before a single question was asked.
    DhcpStartFailed = 15,
    /// `NM_DEVICE_STATE_REASON_DEPENDENCY_FAILED` (50): a device the
    /// profile depends on failed -- a VLAN's parent, a port's bond.
    DependencyFailed = 50,
    /// `NM_DEVICE_STATE_REASON_IP_METHOD_UNSUPPORTED` (65): the profile asks
    /// for a way of addressing the device does not support.
    IpMethodUnsupported = 65,
    /// `NM_DEVICE_STATE_REASON_SRIOV_CONFIGURATION_FAILED` (66): the
    /// profile's SR-IOV settings could not be applied.
    SriovConfigurationFailed = 66,
    /// `NM_DEVICE_STATE_REASON_DEVICE_HANDLER_FAILED` (68): the handler the
    /// profile names for its device failed.
    DeviceHandlerFailed = 68,
}

impl Configuration {
    /// Every one, in NetworkManager's order.
    pub const ALL: [Self; 8] = [
        Self::ConfigFailed,
        Self::SupplicantConfigFailed,
        Self::PppStartFailed,
        Self::DhcpStartFailed,
        Self::DependencyFailed,
        Self::IpMethodUnsupported,
        Self::SriovConfigurationFailed,
        Self::DeviceHandlerFailed,
    ];

    /// The configuration's reason NetworkManager's `reason` is: none where
    /// it is not one.
    #[must_use]
    pub fn of(reason: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|known| *known as u32 == reason)
    }

    /// Its word, as `nm-dbus-interface.h` names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::ConfigFailed => "CONFIG_FAILED",
            Self::SupplicantConfigFailed => "SUPPLICANT_CONFIG_FAILED",
            Self::PppStartFailed => "PPP_START_FAILED",
            Self::DhcpStartFailed => "DHCP_START_FAILED",
            Self::DependencyFailed => "DEPENDENCY_FAILED",
            Self::IpMethodUnsupported => "IP_METHOD_UNSUPPORTED",
            Self::SriovConfigurationFailed => "SRIOV_CONFIGURATION_FAILED",
            Self::DeviceHandlerFailed => "DEVICE_HANDLER_FAILED",
        }
    }
}

/// One network the check is asked about: its name, which is its
/// interface's, and its profile's uuid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// The network, and its interface.
    pub name: String,
    /// Its profile's uuid, as the image's keyfile has it.
    pub uuid: String,
}

atomos_error::error! {
    /// What the check could not ask of the bus or NetworkManager, and why.
    #[error("{asking}")]
    #[derive(Debug)]
    pub struct Unasked {
        /// What was being asked: the step the journal names.
        pub asking: &'static str,
        /// How the bus failed it.
        #[source]
        pub error: Error,
    }
}

/// The step `asking`, for `map_err`.
fn at(asking: &'static str) -> impl FnOnce(Error) -> Unasked {
    move |error| Unasked { asking, error }
}

atomos_error::error! {
    /// Why the words of `networks held` are none it takes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Asked {
        /// No network.
        #[error("no network to check")]
        Nothing,
        /// A word that is not `<network>:<uuid>`.
        #[error("{0:?} is no network and its profile's uuid, `<network>:<uuid>`")]
        Unread(String),
        /// A network named twice.
        #[error("{0} is named twice")]
        Twice(String),
    }
}

/// The networks `words` names: `<network>:<uuid>`, apart by commas, as the
/// unit's one argument; one at least, none twice.
///
/// # Errors
///
/// [`Asked`].
pub fn asked(words: &str) -> Result<Vec<Network>, Asked> {
    let mut out: Vec<Network> = Vec::new();
    for word in words.split(',').filter(|word| !word.is_empty()) {
        let Some((name, uuid)) = word
            .split_once(':')
            .filter(|(name, uuid)| !name.is_empty() && !uuid.is_empty())
        else {
            return Err(Asked::Unread(word.to_owned()));
        };
        if out.iter().any(|network| network.name == name) {
            return Err(Asked::Twice(name.to_owned()));
        }
        out.push(Network {
            name: name.to_owned(),
            uuid: uuid.to_owned(),
        });
    }
    if out.is_empty() {
        return Err(Asked::Nothing);
    }
    Ok(out)
}

/// What the check found of one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Its profile is up on its card.
    Activated,
    /// NetworkManager is bringing it up: the state it is in.
    Activating(u32),
    /// NetworkManager has no profile of it, or did not say: why.
    Unloaded(String),
    /// NetworkManager knows no device of its interface: its card is not
    /// there.
    Absent,
    /// Its device failed for a reason of the configuration's.
    Misconfigured(Configuration),
    /// A wired card with its link that NetworkManager neither brings up
    /// nor failed for the world's reason.
    Idle,
    /// NetworkManager leaves its card alone.
    Unmanaged,
    /// No link, or a WLAN with no access point of it in range.
    Unlinked,
    /// Failed, or down, for a reason of the world's: NetworkManager's
    /// reason.
    Unanswered(u32),
}

impl Found {
    /// Whether it is a fault of the version on trial.
    #[must_use]
    pub const fn faults_the_version(&self) -> bool {
        matches!(
            self,
            Self::Unloaded(_) | Self::Misconfigured(_) | Self::Idle | Self::Unmanaged
        )
    }
}

/// What the check follows of one network's device, as NetworkManager said
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Followed {
    /// Its device's object, once NetworkManager has one of its interface.
    device: Option<String>,
    /// Whether the device is a WLAN's.
    wireless: bool,
    /// Its state now.
    state: u32,
    /// The configuration's reason it failed for, at any moment seen.
    misconfigured: Option<Configuration>,
    /// The reason of its last failure, or of its state now where
    /// NetworkManager gave one.
    reason: u32,
    /// Whether it was seen activating or activated.
    came_up: bool,
    /// Whether it was seen activated: a word of an earlier state, kept
    /// while a question waited and heard after its answer, takes nothing
    /// from it.
    activated: bool,
}

impl Followed {
    /// The device said to be in `state` for `reason`.
    fn told(&mut self, state: u32, reason: u32) {
        self.state = state;
        if reason != 0 {
            self.reason = reason;
        }
        if (state == state::FAILED || state == state::DISCONNECTED)
            && let Some(configuration) = Configuration::of(reason)
        {
            self.misconfigured = Some(configuration);
        }
        if (state::PREPARE..=state::ACTIVATED).contains(&state) {
            self.came_up = true;
        }
        if state == state::ACTIVATED {
            self.activated = true;
        }
    }

    /// Whether what it is now is final: activated, or failed for the
    /// configuration's reason.
    const fn settled(&self) -> bool {
        self.misconfigured.is_some() || self.activated
    }

    /// What it is found to be, as NetworkManager says it now.
    fn found(&self) -> Found {
        if let Some(configuration) = self.misconfigured {
            return Found::Misconfigured(configuration);
        }
        if self.device.is_none() {
            return Found::Absent;
        }
        match self.state {
            state::ACTIVATED => Found::Activated,
            state::PREPARE..=state::SECONDARIES if self.activated => Found::Activated,
            state::PREPARE..=state::SECONDARIES => Found::Activating(self.state),
            state::UNMANAGED => Found::Unmanaged,
            state::UNAVAILABLE => Found::Unlinked,
            state::DISCONNECTED if self.wireless => Found::Unlinked,
            // Down after a failure of the world's -- no DHCP answer --
            // which NetworkManager starts again.
            state::DISCONNECTED if self.reason != 0 && self.came_up => {
                Found::Unanswered(self.reason)
            }
            state::DISCONNECTED => Found::Idle,
            _ => Found::Unanswered(self.reason),
        }
    }
}

/// What NetworkManager is asked, and what it says, on one connection to
/// the bus.
struct Asking<'a> {
    connection: &'a mut Connection,
}

impl Asking<'_> {
    /// A call of NetworkManager's `member` on `path`'s `interface`, with
    /// `body`.
    fn call(
        &mut self,
        (path, interface, member): (&str, ReverseDomainName, &str),
        body: Vec<Value>,
    ) -> Result<Message, Error> {
        let call = Message::method_call(path, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_destination(NETWORK_MANAGER.word()))
            .and_then(|call| call.with_body(body))
            .map_err(Error::Message)?;
        self.connection.call(&call, ANSWER)
    }

    /// The object path the first value of `answer` is.
    fn path_of(answer: &Message, method: &'static str) -> Result<String, Error> {
        answer
            .body()?
            .first()
            .and_then(Value::object_path)
            .map(ToString::to_string)
            .ok_or(Error::Unexpected { method })
    }

    /// Why NetworkManager has not the profile `uuid`, where it refuses it
    /// or answers out of shape; none where it has it. The bus failing is no
    /// answer.
    fn unloaded(&mut self, uuid: &str) -> Result<Option<String>, Error> {
        match self
            .call(
                (SETTINGS, SETTINGS_INTERFACE, "GetConnectionByUuid"),
                vec![uuid.into()],
            )
            .and_then(|answer| Self::path_of(&answer, "GetConnectionByUuid"))
        {
            Ok(_) => Ok(None),
            Err(error @ (Error::Refused { .. } | Error::Unexpected { .. })) => {
                Ok(Some(atomos_error::said(&error)))
            }
            Err(error) => Err(error),
        }
    }

    /// The device of `interface`: none where NetworkManager has none.
    fn device(&mut self, interface: &str) -> Result<Option<String>, Error> {
        match self.call(
            (MANAGER, NETWORK_MANAGER, "GetDeviceByIpIface"),
            vec![interface.into()],
        ) {
            Ok(answer) => Self::path_of(&answer, "GetDeviceByIpIface").map(Some),
            Err(Error::Refused { name, .. }) if name.ends_with(".UnknownDevice") => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The device property `name` of `device`.
    fn property(&mut self, device: &str, name: &str) -> Result<Value, Error> {
        self.connection
            .property(NETWORK_MANAGER.word(), device, DEVICE, name, ANSWER)
    }

    /// `followed`'s device at `device`, read whole: its kind, its state
    /// and the reason it is in it.
    fn read(&mut self, followed: &mut Followed, device: String) -> Result<(), Error> {
        let kind = self.property(&device, "DeviceType")?;
        let reason = self.property(&device, "StateReason")?;
        let (state, why) = reason
            .fields()
            .and_then(|fields| Some((fields.first()?.uint32()?, fields.get(1)?.uint32()?)))
            .ok_or(Error::Unexpected { method: "Get" })?;
        followed.wireless = kind.uint32() == Some(WIFI);
        followed.device = Some(device);
        followed.told(state, why);
        Ok(())
    }

    /// The device `message`, a `DeviceAdded`, names, read into the first of
    /// `followed` whose network's interface it is and that has none yet. A
    /// device gone again before it was asked is none of these.
    fn added(
        &mut self,
        message: &Message,
        networks: &[Network],
        followed: &mut [Followed],
    ) -> Result<(), Unasked> {
        let Some(device) = message
            .body()
            .unwrap_or_default()
            .first()
            .and_then(Value::object_path)
            .map(ToString::to_string)
        else {
            return Ok(());
        };
        let interface = match self.interface_of(&device) {
            Ok(interface) => interface,
            Err(Error::Refused { .. } | Error::Unexpected { .. }) => return Ok(()),
            Err(error) => return Err(at("asking a new device's interface")(error)),
        };
        if let Some((_, each)) = networks
            .iter()
            .zip(followed.iter_mut())
            .find(|(network, each)| network.name == interface && each.device.is_none())
        {
            self.read(each, device)
                .map_err(at("reading a new device"))?;
        }
        Ok(())
    }

    /// The interface `device` is of.
    fn interface_of(&mut self, device: &str) -> Result<String, Error> {
        self.property(device, "Interface")?
            .string()
            .map(str::to_owned)
            .ok_or(Error::Unexpected { method: "Get" })
    }
}

/// The rules the check listens by, asked for before anything is asked, so
/// that nothing said in between is missed: every device's change of state,
/// and every device made.
fn rules() -> Result<[MatchRule; 2], atomos_dbus::matching::Error> {
    Ok([
        MatchRule::new()
            .kind(Kind::Signal)
            .sender(NETWORK_MANAGER.word())?
            .interface(DEVICE.word())?
            .member("StateChanged")?,
        MatchRule::new()
            .kind(Kind::Signal)
            .sender(NETWORK_MANAGER.word())?
            .interface(NETWORK_MANAGER.word())?
            .member("DeviceAdded")?
            .path(MANAGER)?,
    ])
}

/// A connection to the bus at `address` that hears NetworkManager's
/// signals ([`rules`]), and who holds NetworkManager's name -- asked once
/// its signals are listened for: its signals alone are heard -- the bus
/// routes them by the name, and a stranger may send this connection one of
/// the same shape directly -- and, while a question waits, nothing of
/// anybody else's is kept. Nobody, where nobody does: every question then
/// fails.
fn listening(address: &str) -> Result<(Connection, [MatchRule; 2], Option<String>), Unasked> {
    let mut connection =
        Connection::open(address, ANSWER).map_err(at("connecting to the system bus"))?;
    let rules = rules().map_err(Error::from).map_err(at(
        "writing the rules NetworkManager's signals are heard by",
    ))?;
    let [changes, added] = &rules;
    connection
        .add_match(changes, ANSWER)
        .map_err(at("listening for its devices' changes of state"))?;
    connection
        .add_match(added, ANSWER)
        .map_err(at("listening for its devices coming"))?;
    let owner = connection
        .name_owner(NETWORK_MANAGER.word(), ANSWER)
        .map_err(at("asking who holds NetworkManager's name"))?
        .map(|owner| owner.to_string());
    if let Some(owner) = &owner {
        connection.keep_only_from(vec![owner.clone(), BUS.word().to_owned()]);
    }
    Ok((connection, rules, owner))
}

/// Each of `networks` found as NetworkManager on the bus at `address` says
/// it, waited on until each is settled or `patience` after the start.
///
/// # Errors
///
/// [`Unasked`]: what the bus failed with -- not reached, or gone -- and
/// at which step.
pub fn assessed(
    networks: &[Network],
    address: &str,
    patience: Duration,
) -> Result<Vec<Found>, Unasked> {
    let started = Instant::now();
    let (mut connection, [changes, added], owner) = listening(address)?;
    let from_network_manager = |message: &Message| {
        message
            .sender()
            .is_some_and(|sender| owner.as_deref() == Some(&**sender))
    };
    let mut asking = Asking {
        connection: &mut connection,
    };
    let mut unloaded: BTreeMap<usize, String> = BTreeMap::new();
    let mut followed: Vec<Followed> = vec![Followed::default(); networks.len()];
    for (index, network) in networks.iter().enumerate() {
        if let Some(why) = asking
            .unloaded(&network.uuid)
            .map_err(at("asking for a network's profile"))?
        {
            unloaded.insert(index, why);
            continue;
        }
        let device = asking
            .device(&network.name)
            .map_err(at("asking for a network's device"))?;
        if let (Some(device), Some(each)) = (device, followed.get_mut(index)) {
            asking
                .read(each, device)
                .map_err(at("reading a network's device"))?;
        }
    }
    let waiting = |followed: &[Followed], unloaded: &BTreeMap<usize, String>| {
        followed
            .iter()
            .enumerate()
            .any(|(index, each)| !unloaded.contains_key(&index) && !each.settled())
    };
    while waiting(&followed, &unloaded) {
        let Some(left) = patience.checked_sub(started.elapsed()) else {
            break;
        };
        // What came while a question waited first, then the bus.
        let message = match asking.connection.kept() {
            Some(message) => message,
            None => match asking
                .connection
                .receive(left)
                .map_err(at("waiting for NetworkManager's signals"))?
            {
                Some(message) => message,
                None => break,
            },
        };
        if !from_network_manager(&message) {
            continue;
        }
        if changes.matches_from(&message, |_| true) {
            let path = message.path().map(ToString::to_string);
            let body = message.body().unwrap_or_default();
            let told = body
                .first()
                .and_then(Value::uint32)
                .zip(body.get(2).and_then(Value::uint32));
            if let Some((state, reason)) = told {
                for each in &mut followed {
                    if each.device.is_some() && each.device == path {
                        each.told(state, reason);
                    }
                }
            }
        } else if added.matches_from(&message, |_| true) {
            asking.added(&message, networks, &mut followed)?;
        }
    }
    Ok(followed
        .iter()
        .enumerate()
        .map(|(index, each)| {
            unloaded
                .get(&index)
                .map_or_else(|| each.found(), |why| Found::Unloaded(why.clone()))
        })
        .collect())
}

/// What the check says, critically, of the network `name` whose card
/// NetworkManager does not know: the words a claim and a test find it by.
#[must_use]
pub fn absent(name: &str) -> String {
    format!("{name}, a network this machine is administered or updated on, has no card here")
}

/// The line the check fails with, naming the networks that are the
/// version's faults: the words a test finds it by.
#[must_use]
pub fn failing(faulted: &[&str]) -> String {
    format!(
        "the boot's check fails: NetworkManager does not bring up {} as this version should",
        faulted.join(", ")
    )
}

/// What is said of `network`, found `found`, and at which priority.
fn said(
    network: &str,
    found: &Found,
    patience: Duration,
) -> (Priority, &'static atomos_journal::message::Message, String) {
    let within = patience.as_secs();
    match found {
        Found::Activated => (
            Priority::Info,
            &UPDATE_NETWORK_UP,
            format!("NetworkManager brought up {network}'s profile on its card"),
        ),
        Found::Activating(state) => (
            Priority::Info,
            &UPDATE_NETWORK_COMING_UP,
            format!(
                "NetworkManager is bringing up {network}'s profile on its card (state \
                 {state}) and has not finished within {within} s -- waiting for an answer on \
                 the network, no fault of this version's"
            ),
        ),
        Found::Unloaded(why) => (
            Priority::Error,
            &UPDATE_NETWORK_FAULTED,
            format!(
                "NetworkManager has no profile of {network}'s loaded: {why} -- a fault of this \
                 version or its configuration"
            ),
        ),
        Found::Absent => (
            Priority::Critical,
            &UPDATE_NETWORK_ABSENT,
            format!(
                "{}: NetworkManager knows no device {network} within {within} s -- a fault of \
                 the machine's hardware or its wiring, which no restart mends and no other \
                 version would; the version is not faulted for it",
                absent(network)
            ),
        ),
        Found::Misconfigured(configuration) => (
            Priority::Error,
            &UPDATE_NETWORK_FAULTED,
            format!(
                "NetworkManager failed {network}'s profile on its card for a reason of the \
                 configuration's, {} ({}) -- a fault of this version or its configuration",
                configuration.word(),
                *configuration as u32
            ),
        ),
        Found::Idle => (
            Priority::Error,
            &UPDATE_NETWORK_FAULTED,
            format!(
                "NetworkManager has not brought up {network}'s profile on its card, which has \
                 its link, within {within} s, and failed it for no reason of the network's: \
                 the profile is none for its card -- a fault of this version or its \
                 configuration"
            ),
        ),
        Found::Unmanaged => (
            Priority::Error,
            &UPDATE_NETWORK_FAULTED,
            format!(
                "NetworkManager leaves {network}'s card alone -- a fault of this version or its \
                 configuration"
            ),
        ),
        Found::Unlinked => (
            Priority::Warning,
            &UPDATE_NETWORK_UNREACHED,
            format!(
                "{network}'s card has no link -- its cable out, the other end off, or no access \
                 point of it in range: no fault of this version's"
            ),
        ),
        Found::Unanswered(reason) => (
            Priority::Warning,
            &UPDATE_NETWORK_UNREACHED,
            format!(
                "NetworkManager has not brought up {network} for a reason of the network's \
                 ({reason}), and asks again: no fault of this version's"
            ),
        ),
    }
}

/// Says `text` to `journal` at `priority`, an entry of `message`.
fn say(
    journal: &mut dyn Journal,
    priority: Priority,
    message: &'static atomos_journal::message::Message,
    text: &str,
) {
    journal.record(&Entry::new(priority, message, text));
}

/// `networks held <networks>`: each of the networks `words` names
/// ([`asked`]) found -- waited on for `patience` at most -- by
/// NetworkManager on the bus at `address`, and said to `journal`: 0 where
/// no network is a fault of the version, 1 where one is, or the bus or
/// NetworkManager could not be asked, 2 where it was asked wrongly.
pub fn held(words: &str, address: &str, patience: Duration, journal: &mut dyn Journal) -> u8 {
    let networks = match asked(words) {
        Ok(networks) => networks,
        Err(why) => {
            say(
                journal,
                Priority::Error,
                &UPDATE_NETWORKS_MISASKED,
                &atomos_error::said(&why),
            );
            return 2;
        }
    };
    let found = match assessed(&networks, address, patience) {
        Ok(found) => found,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                &UPDATE_NETWORKS_UNASKED,
                &format!(
                    "NetworkManager could not be asked for this version's networks: {} -- \
                     the boot's check fails",
                    atomos_error::said(&error)
                ),
            );
            return 1;
        }
    };
    let mut faulted = Vec::new();
    for (network, found) in networks.iter().zip(&found) {
        let (priority, message, text) = said(&network.name, found, patience);
        say(journal, priority, message, &text);
        if found.faults_the_version() {
            faulted.push(network.name.as_str());
        }
    }
    if faulted.is_empty() {
        return 0;
    }
    say(
        journal,
        Priority::Error,
        &UPDATE_NETWORKS_CHECK_FAILED,
        &failing(&faulted),
    );
    1
}

#[cfg(test)]
mod tests {
    use super::{Asked, Configuration, Followed, Found, asked, state};

    #[test]
    fn the_configuration_s_reasons_are_nm_dbus_interface_h_s_numbers_and_no_other() {
        let numbered: Vec<(u32, &str)> = Configuration::ALL
            .iter()
            .map(|reason| (*reason as u32, reason.word()))
            .collect();
        assert_eq!(
            numbered,
            [
                (4, "CONFIG_FAILED"),
                (9, "SUPPLICANT_CONFIG_FAILED"),
                (12, "PPP_START_FAILED"),
                (15, "DHCP_START_FAILED"),
                (50, "DEPENDENCY_FAILED"),
                (65, "IP_METHOD_UNSUPPORTED"),
                (66, "SRIOV_CONFIGURATION_FAILED"),
                (68, "DEVICE_HANDLER_FAILED"),
            ]
        );
        // The world's: no reason, IP_CONFIG_UNAVAILABLE, DHCP_FAILED,
        // SUPPLICANT_TIMEOUT, CARRIER, REMOVED, SSID_NOT_FOUND.
        for world in [0, 5, 17, 11, 40, 36, 53] {
            assert_eq!(Configuration::of(world), None, "{world}");
        }
    }

    #[test]
    fn the_words_name_each_network_and_its_profile_once() {
        let networks = asked("lan:2f1c,uplink:9a0b").expect("two");
        assert_eq!(
            networks
                .iter()
                .map(|network| (network.name.as_str(), network.uuid.as_str()))
                .collect::<Vec<_>>(),
            [("lan", "2f1c"), ("uplink", "9a0b")]
        );
        assert_eq!(asked(""), Err(Asked::Nothing));
        assert_eq!(asked("lan"), Err(Asked::Unread("lan".to_owned())));
        assert_eq!(asked("lan:"), Err(Asked::Unread("lan:".to_owned())));
        assert_eq!(asked("lan:1,lan:2"), Err(Asked::Twice("lan".to_owned())));
    }

    /// A device as NetworkManager said it: each of `told`, a state and its
    /// reason, in turn.
    fn told(wireless: bool, told: &[(u32, u32)]) -> Found {
        let mut followed = Followed {
            device: Some("/org/freedesktop/NetworkManager/Devices/2".to_owned()),
            wireless,
            ..Followed::default()
        };
        for (state, reason) in told {
            followed.told(*state, *reason);
        }
        followed.found()
    }

    #[test]
    fn a_device_is_judged_by_its_state_and_the_reasons_it_failed_for() {
        // Up, or coming up: no fault.
        assert_eq!(told(false, &[(30, 0), (40, 0), (100, 0)]), Found::Activated);
        assert_eq!(told(false, &[(30, 0), (70, 0)]), Found::Activating(70));
        // Failed for the configuration's reason, whatever came after.
        for reason in Configuration::ALL {
            let found = told(false, &[(40, 0), (120, reason as u32), (30, 0), (40, 0)]);
            assert_eq!(found, Found::Misconfigured(reason));
            assert!(found.faults_the_version());
        }
        // No link, a WLAN with no access point: the world's.
        assert_eq!(told(false, &[(20, 40)]), Found::Unlinked);
        assert_eq!(told(true, &[(30, 0)]), Found::Unlinked);
        // Down after no DHCP answer, asked again: the world's.
        assert_eq!(
            told(false, &[(70, 0), (120, 5), (30, 5)]),
            Found::Unanswered(5)
        );
        assert_eq!(told(false, &[(70, 0), (120, 5)]), Found::Unanswered(5));
        // A wired card with its link never brought up, and one left alone.
        assert_eq!(told(false, &[(20, 0), (30, 0)]), Found::Idle);
        assert_eq!(told(false, &[(10, 0)]), Found::Unmanaged);
        assert_eq!(Followed::default().found(), Found::Absent);
        assert_eq!(state::ACTIVATED, 100);
        for (found, faults) in [
            (Found::Activated, false),
            (Found::Activating(70), false),
            (Found::Absent, false),
            (Found::Unlinked, false),
            (Found::Unanswered(5), false),
            (Found::Unloaded(String::new()), true),
            (Found::Idle, true),
            (Found::Unmanaged, true),
        ] {
            assert_eq!(found.faults_the_version(), faults, "{found:?}");
        }
    }
}
