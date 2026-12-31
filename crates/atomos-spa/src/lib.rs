// SPDX-License-Identifier: Apache-2.0

//! SPA's plugin interface, as atomos's sound policy reaches it
//! (D-20261229-1411): the one crate that calls into PipeWire's C plugins,
//! and only into the part of their interface a sound card needs. The
//! policy, `atomos-media-policy`, is the one crate that depends on it, so
//! that a plugin's fault takes down the policy and nothing else; nothing
//! catches it.
//!
//! The references below resolve to SPA's headers, `libspa-0.2-dev` 1.4.2,
//! under `/usr/include/spa-0.2/spa/`: `support/plugin.h` (a plugin's
//! entry point `spa_handle_factory_enum`, its factories, its handles),
//! `support/loop.h` (the loop and its control), `support/system.h`, and
//! `monitor/device.h` (a device, its methods and its events). SPA is
//! headers alone: its plugins are shared objects loaded at run time, never
//! linked, and its declarations are generated from those headers by
//! `cargo xtask binding atomos-spa`, which the `deps` stage holds them to;
//! bindgen's layout assertions hold every structure to the headers when
//! the crate is built.
//!
//! A [`Host`] is what WirePlumber's process is to the cards: SPA's support
//! plugin loaded from the one directory the image lays it in, [`PLUGINS`]
//! -- never a directory the environment names --, and its system and its
//! loop made, whose descriptor ([`Host::descriptor`]) the caller's own
//! event loop waits on and whose work [`Host::dispatch`] does. A card is a
//! [`Device`], made by ALSA's plugin as its card profiles' device
//! (`api.alsa.acp.device`) with the properties it is given: its profiles,
//! routes and volumes are parameters, enumerated
//! ([`Device::enum_params`]) and set ([`Device::set_param`]) as SPA's
//! PODs, which cross as values of `atomos-pipewire`'s one reader and
//! writer of them ([`atomos_pipewire::pod`]); what the plugin says --
//! the device's information, the parameters it answers, its events, the
//! nodes it offers and takes back -- waits as [`Event`]s, drained by
//! [`Device::events`].
//!
//! Everything a plugin hands over is read as untrusted input: a
//! dictionary's strings as bytes, each bounded and kept whole, never cut;
//! a POD copied within the size its header says, bounded too, and read by
//! `atomos-pipewire`'s reader outside the `unsafe` module; an answer to a
//! sequence nobody asked, or of a kind SPA does not define, said as
//! [`Event::Unreadable`] rather than dropped.
//!
//! **What is not bound.** BlueZ's plugin, `bluez5/libspa-bluez5.so`, offers
//! its device enumerator, `api.bluez5.enum.dbus`, through the same
//! interface; hosting it would take one support interface more, SPA's
//! `Spa:Pointer:Interface:DBus` (`support/dbus.h`), a connection to the
//! system bus the plugin drives through libdbus, which this crate does not
//! make. Nor does it make a node, a stream or anything that carries sound:
//! PipeWire's daemon makes the nodes a card offers, as the policy asks it
//! through `atomos-pipewire`.
//!
//! A host and its devices belong to the thread that made them: SPA's loop
//! and its plugins are not written to be called from two threads, and
//! neither a [`Host`] nor a [`Device`] is `Send` or `Sync`.
//!
//! A caller starts from a [`Host`], and asks it for a card's device by
//! the card's ALSA path; the hundredth card, which no machine has, makes a
//! device of the two profiles every card has:
//!
//! ```
//! use atomos_pipewire::param::{ParamId, Profile};
//! use atomos_pipewire::pod::Text;
//! use atomos_pipewire::properties::Properties;
//! use atomos_spa::{Event, Host};
//!
//! let host = Host::new()?;
//! let path = Text::new("api.alsa.path").expect("no NUL");
//! let card = Properties::new().with(path, Text::new("hw:99").expect("no NUL"));
//! let device = host.card(&card)?;
//! let asked = device.enum_params(ParamId::EnumProfile, 0, 32)?;
//! let profiles = device
//!     .events()
//!     .into_iter()
//!     .filter_map(|event| match event {
//!         Event::Param { sequence, param, .. } if sequence == asked => Profile::of(&param).ok(),
//!         _ => None,
//!     })
//!     .count();
//! assert_eq!(profiles, 2);
//! # Ok::<(), atomos_spa::Error>(())
//! ```

#![deny(unsafe_code)]

mod raw;

/// The fuzz workspace's way in: what a plugin hands a device's listener,
/// made from any bytes, heard as a device hears it (`read_spa_events`).
#[cfg(any(test, feature = "harness"))]
pub mod harness {
    /// The events a device's listener makes of what `input` describes: a
    /// sequence of the four callbacks of `struct spa_device_events`, each
    /// handed structures built from the input's bytes. A panic of the
    /// readers is resumed here, as a device resumes it after the call into
    /// SPA returned.
    #[must_use]
    pub fn heard(input: &[u8]) -> Vec<crate::Event> {
        crate::raw::harness::heard(input)
    }
}

use std::ffi::CStr;
use std::fmt;
use std::os::fd::BorrowedFd;

use atomos_pipewire::param::ParamId;
use atomos_pipewire::pod::{self, Text, Value};
use atomos_pipewire::properties::Properties;

/// The multiarch triplet of the target the crate is built for, as Debian
/// names the directory of its libraries: x86-64's alone, the one
/// architecture atomos's images are built for; any other target is refused
/// when the crate is built, so that no path of another architecture's is
/// guessed.
#[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
macro_rules! triplet {
    () => {
        "x86_64-linux-gnu"
    };
}

#[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
compile_error!("atomos-spa knows the directory of SPA's plugins for x86_64-linux-gnu alone");

/// The directory SPA's plugins are laid in by the image, Debian's
/// `libspa-0.2-modules`: the one place a plugin is loaded from, never one
/// the environment names.
pub const PLUGINS: &str = concat!("/usr/lib/", triplet!(), "/spa-0.2");

/// The multiarch triplet [`PLUGINS`] is below, the target's.
pub const TRIPLET: &str = triplet!();

/// A path below [`PLUGINS`], `relative` to it with its NUL, as a C string,
/// made when the crate is built.
const fn plugin(path: &'static str) -> &'static CStr {
    match CStr::from_bytes_with_nul(path.as_bytes()) {
        Ok(path) => path,
        Err(_) => panic!("a plugin's path holds one NUL, at its end"),
    }
}

/// SPA's support plugin's file.
const SUPPORT: &CStr = plugin(concat!(
    "/usr/lib/",
    triplet!(),
    "/spa-0.2/support/libspa-support.so\0"
));

/// ALSA's plugin's file.
const ALSA: &CStr = plugin(concat!(
    "/usr/lib/",
    triplet!(),
    "/spa-0.2/alsa/libspa-alsa.so\0"
));

/// The most bytes of one string a plugin hands over: a property's key or
/// value, an object's type or factory, a factory's name. A longer one is
/// not cut, but refused whole.
pub const MOST_STRING: usize = raw::MOST_STRING;

/// The most items of one dictionary a plugin hands over.
pub const MOST_ITEMS: u32 = raw::MOST_ITEMS;

/// The most events a device's queue holds between two drains
/// ([`Device::events`]).
pub const MOST_EVENTS: usize = raw::MOST_EVENTS;

/// The most bytes of one POD's body a plugin hands over: SPA's own bound,
/// `SPA_POD_MAX_SIZE` of PipeWire 1.6.
pub const MOST_POD: u32 = raw::MOST_POD;

/// A plugin of [`PLUGINS`] this crate loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plugin {
    /// SPA's support plugin, `support/libspa-support.so`: the system and
    /// the loop.
    Support,
    /// ALSA's plugin, `alsa/libspa-alsa.so`: the sound cards.
    Alsa,
}

impl Plugin {
    /// Its file, below [`PLUGINS`].
    #[must_use]
    pub fn path(self) -> &'static CStr {
        match self {
            Self::Support => SUPPORT,
            Self::Alsa => ALSA,
        }
    }
}

/// A status a plugin answered: a negative error number, as SPA's
/// functions return them (`spa/utils/result.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status(pub i32);

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error = std::io::Error::from_raw_os_error(self.0.saturating_neg());
        write!(formatter, "{} ({error})", self.0)
    }
}

/// Why a plugin could not be reached, or refused what it was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The C library's loader could not load the plugin (`dlopen(3)`).
    #[error("SPA's plugin {path} could not be loaded: {said}")]
    Load {
        /// The plugin's file.
        path: String,
        /// What `dlerror(3)` said.
        said: String,
    },
    /// The plugin holds no entry point, `spa_handle_factory_enum`.
    #[error("{path} is no SPA plugin: it holds no spa_handle_factory_enum")]
    NoEntryPoint {
        /// The plugin's file.
        path: String,
    },
    /// The plugin's entry point failed, named a factory that is none, or
    /// named more than 256.
    #[error("the factories of an SPA plugin could not be enumerated: {why}")]
    Enumeration {
        /// What went wrong.
        why: String,
    },
    /// No factory of the plugin has the name.
    #[error("the plugin has no factory {name}")]
    NoFactory {
        /// The name asked for.
        name: String,
    },
    /// A factory asked for a handle of no size, or of more than 16 MiB.
    #[error("the factory {factory} asks for a handle of {size} bytes")]
    Size {
        /// The factory.
        factory: String,
        /// The size it asked for.
        size: usize,
    },
    /// The factory refused to make its object (`spa_handle_factory_init`).
    #[error("the factory {factory} refused to make its object: {status}")]
    Refused {
        /// The factory.
        factory: String,
        /// What it answered.
        status: Status,
    },
    /// A handle offers no interface of the type, or one of a lower version
    /// than the binding calls (`spa_handle_get_interface`).
    #[error("the object offers no interface {kind} of version {version} or later")]
    Interface {
        /// The interface's type.
        kind: &'static str,
        /// The version the binding needs.
        version: u32,
    },
    /// An interface has no table of functions, or its table no member for
    /// the method (a null one).
    #[error("the interface {kind} does not implement {method}")]
    Unimplemented {
        /// The interface's type.
        kind: &'static str,
        /// The method.
        method: &'static str,
    },
    /// The method was called and failed.
    #[error("{method} failed: {status}")]
    Failed {
        /// The method.
        method: &'static str,
        /// What it answered.
        status: Status,
    },
    /// A property given to a plugin has no value, which a C string of a
    /// dictionary must have.
    #[error("the property {key} has no value")]
    Unvalued {
        /// The property's key, as UTF-8 where it is.
        key: String,
    },
    /// A value could not be written as a POD.
    #[error("the parameter could not be written: {0}")]
    Unwritable(pod::Error),
    /// Every sequence number has been used.
    #[error("the device's sequence numbers are exhausted")]
    Exhausted,
}

/// A sequence a method was asked under, which the events it answers carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sequence(i32);

impl Sequence {
    /// The sequence of the number `number`: what a stand-in for a device
    /// -- a test's card, which no plugin makes -- answers under. A device
    /// of SPA's numbers its own sequences.
    #[must_use]
    pub const fn new(number: i32) -> Self {
        Self(number)
    }

    /// Its number, as SPA's `seq`.
    #[must_use]
    pub const fn number(self) -> i32 {
        self.0
    }
}

/// What a device says of one of its parameters (`struct spa_param_info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(alias = "spa_param_info")]
pub struct ParamInfo {
    /// The parameter's identifier (`enum spa_param_type`).
    pub id: u32,
    /// Its flags (`SPA_PARAM_INFO_*`).
    pub flags: u32,
}

impl ParamInfo {
    /// Whether it can be enumerated (`SPA_PARAM_INFO_READ`).
    #[must_use]
    pub const fn readable(self) -> bool {
        self.flags & raw::PARAM_INFO_READ != 0
    }

    /// Whether it can be set (`SPA_PARAM_INFO_WRITE`).
    #[must_use]
    pub const fn writable(self) -> bool {
        self.flags & raw::PARAM_INFO_WRITE != 0
    }

    /// The bit a device flips where the parameter changed and its other
    /// flags did not (`SPA_PARAM_INFO_SERIAL`).
    #[must_use]
    pub const fn serial(self) -> bool {
        self.flags & raw::PARAM_INFO_SERIAL != 0
    }
}

/// A device's information, as far as it changed (`struct
/// spa_device_info`): each part present where its bit of the change mask
/// is set.
#[derive(Debug, Clone, PartialEq, Default)]
#[doc(alias = "spa_device_info")]
pub struct Info {
    /// Its flags (`SPA_DEVICE_CHANGE_MASK_FLAGS`).
    pub flags: Option<u64>,
    /// Its properties (`SPA_DEVICE_CHANGE_MASK_PROPS`).
    pub properties: Option<Properties>,
    /// Its parameters (`SPA_DEVICE_CHANGE_MASK_PARAMS`).
    pub params: Option<Vec<ParamInfo>>,
}

/// The kind of object a device offers (`struct
/// spa_device_object_info`'s `type`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A node, `Spa:Pointer:Interface:Node`: what a card's profile offers
    /// to play or capture through.
    Node,
    /// Any other type, as the plugin named it.
    Other(Text),
}

/// An object a device offers, as far as it changed (`struct
/// spa_device_object_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(alias = "spa_device_object_info")]
pub struct Object {
    /// Its kind.
    pub kind: Kind,
    /// The factory that makes it, `api.alsa.pcm.sink` and its kin.
    pub factory: Text,
    /// Its flags (`SPA_DEVICE_OBJECT_CHANGE_MASK_FLAGS`).
    pub flags: Option<u64>,
    /// Its properties (`SPA_DEVICE_OBJECT_CHANGE_MASK_PROPS`).
    pub properties: Option<Properties>,
}

/// What a plugin handed over that could not be read, with why: said, never
/// dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unreadable {
    /// A dictionary of more than [`MOST_ITEMS`] items.
    Items(u32),
    /// A string of more than [`MOST_STRING`] bytes.
    String,
    /// A dictionary's key, an object's type or factory, or a factory's
    /// name that is a null pointer.
    Null,
    /// More parameters than SPA defines.
    Params(u32),
    /// A POD whose body is larger than [`MOST_POD`].
    PodSize(u32),
    /// A POD that is not one, as `atomos-pipewire`'s reader says.
    Pod(pod::Error),
    /// A dictionary `atomos-pipewire` does not read as one.
    Properties,
    /// A result of a kind SPA does not define for a device.
    ResultKind(u32),
    /// A result for a sequence the binding never asked.
    Unasked(i32),
    /// Events past the queue's bound, [`MOST_EVENTS`], counted and not
    /// kept.
    Overflow(u64),
}

/// What a device said (`struct spa_device_events`).
#[derive(Debug, Clone, PartialEq)]
#[doc(alias = "spa_device_events")]
pub enum Event {
    /// Its information changed (`info`).
    Info(Info),
    /// A parameter it enumerated (`result` of `SPA_RESULT_TYPE_DEVICE_PARAMS`).
    Param {
        /// The sequence it answers.
        sequence: Sequence,
        /// The parameter's identifier.
        id: u32,
        /// Its index among the parameters of that identifier.
        index: u32,
        /// The index to enumerate from next.
        next: u32,
        /// The parameter.
        param: Value,
    },
    /// Every answer to a sequence has been said (`result` of a `sync`).
    Done {
        /// The sequence.
        sequence: Sequence,
    },
    /// A method of a sequence failed after it returned (`result` with a
    /// negative status).
    Failed {
        /// The sequence.
        sequence: Sequence,
        /// The status.
        status: Status,
    },
    /// An event of the device's, a POD (`event`): its volumes or its mute
    /// changed in its mixer.
    Event(Value),
    /// An object it offers was added or changed (`object_info`).
    Object {
        /// The object's identifier within the device.
        id: u32,
        /// The object.
        object: Object,
    },
    /// An object it offered is gone (`object_info` with none).
    Removed {
        /// The object's identifier within the device.
        id: u32,
    },
    /// What it said could not be read.
    Unreadable(Unreadable),
}

/// SPA's support plugin loaded, its system and its loop made.
#[derive(Debug)]
pub struct Host {
    /// The loop and what it was made with.
    raw: raw::Host,
}

impl Host {
    /// SPA's support plugin, [`Plugin::Support`], loaded, and its system
    /// (`support.system`) and its loop (`support.loop`) made.
    ///
    /// # Errors
    ///
    /// [`Error`], where the plugin cannot be loaded or a factory refuses.
    #[doc(alias = "spa_handle_factory_init")]
    pub fn new() -> Result<Self, Error> {
        raw::Host::new(Plugin::Support.path()).map(|raw| Self { raw })
    }

    /// The loop's descriptor (`spa_loop_control_get_fd`), readable where
    /// [`Host::dispatch`] has work: the caller's event loop waits on it.
    #[must_use]
    #[doc(alias = "spa_loop_control_get_fd")]
    pub fn descriptor(&self) -> BorrowedFd<'_> {
        self.raw.descriptor()
    }

    /// The loop's work done, without waiting: entered, iterated with a
    /// timeout of 0 and left, as PipeWire's own loop does it
    /// (`spa_loop_control_enter`, `_iterate`, `_leave`), so that what the
    /// cards' mixers and jacks said reaches their devices' events.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`], where the iteration failed.
    #[doc(alias = "spa_loop_control_iterate")]
    pub fn dispatch(&self) -> Result<(), Error> {
        self.raw.dispatch()
    }

    /// The names of the factories `plugin` offers
    /// (`spa_handle_factory_enum`).
    ///
    /// # Errors
    ///
    /// [`Error`], where the plugin cannot be loaded or enumerated.
    #[doc(alias = "spa_handle_factory_enum")]
    pub fn factories(&self, plugin: Plugin) -> Result<Vec<Text>, Error> {
        raw::factory_names(plugin.path())
    }

    /// A sound card's device, made by ALSA's plugin as the device of its
    /// card profiles, `api.alsa.acp.device`, with `properties` --
    /// `api.alsa.path` names the card, `hw:0` --, its loop this host's.
    ///
    /// # Errors
    ///
    /// [`Error`]: [`Error::Unvalued`] for a property without a value,
    /// [`Error::Refused`] where the plugin refuses the card, as it refuses
    /// one that is not there.
    #[doc(alias = "spa_device_add_listener")]
    pub fn card(&self, properties: &Properties) -> Result<Device, Error> {
        let mut items = Vec::with_capacity(properties.len());
        for (key, value) in properties.iter() {
            let Some(value) = value else {
                return Err(Error::Unvalued {
                    key: String::from_utf8_lossy(key.as_bytes()).into_owned(),
                });
            };
            items.push((terminated(key), terminated(value)));
        }
        self.raw
            .card(Plugin::Alsa.path(), &items)
            .map(|raw| Device { raw })
    }
}

/// A string's bytes with the NUL that ends them in C: a [`Text`] holds
/// none of its own.
fn terminated(text: &Text) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.as_bytes().len() + 1);
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(0);
    bytes
}

/// A sound card's device (`struct spa_device`), its handle cleared when
/// it is dropped.
#[derive(Debug)]
pub struct Device {
    /// The handle, its interface and its listener.
    raw: raw::Device,
}

impl Device {
    /// Every event the device said since the last call, in its order, the
    /// queue left empty: none is dropped unsaid. The queue holds
    /// [`MOST_EVENTS`]; past it -- a plugin that says without end between
    /// two drains -- what follows is counted, not kept, and said last as
    /// [`Unreadable::Overflow`] with the count.
    #[must_use]
    pub fn events(&self) -> Vec<Event> {
        self.raw.drain()
    }

    /// The device asked for `count` of its parameters `id` from the index
    /// `start` (`spa_device_enum_params`): each answers as an
    /// [`Event::Param`] of the sequence returned.
    ///
    /// # Errors
    ///
    /// [`Error`], where the method is not implemented or fails.
    #[doc(alias = "spa_device_enum_params")]
    pub fn enum_params(&self, id: ParamId, start: u32, count: u32) -> Result<Sequence, Error> {
        self.raw
            .enum_params(id.number(), start, count)
            .map(Sequence)
    }

    /// The device's parameter `id` set to `param` (`spa_device_set_param`):
    /// a profile chosen, a route's volumes set.
    ///
    /// # Errors
    ///
    /// [`Error`]: [`Error::Unwritable`] for a value that is no POD,
    /// [`Error::Failed`] where the device refuses it.
    #[doc(alias = "spa_device_set_param")]
    pub fn set_param(&self, id: ParamId, param: &Value) -> Result<(), Error> {
        self.raw.set_param(id.number(), param)
    }

    /// The device asked to answer once everything before has been
    /// answered (`spa_device_sync`): [`Event::Done`] of the sequence
    /// returned.
    ///
    /// # Errors
    ///
    /// [`Error`], where the method is not implemented or fails.
    #[doc(alias = "spa_device_sync")]
    pub fn sync(&self) -> Result<Sequence, Error> {
        self.raw.sync().map(Sequence)
    }
}

/// A dictionary's items read as `atomos-pipewire` reads every dictionary:
/// each key and its value, in their order, the same key twice kept twice.
fn properties(items: Vec<(Text, Option<Text>)>) -> Result<Properties, Unreadable> {
    let count = i32::try_from(items.len()).map_err(|_| Unreadable::Properties)?;
    let mut fields = Vec::with_capacity(1 + 2 * items.len());
    fields.push(Value::Int(count));
    for (key, value) in items {
        fields.push(Value::String(key));
        fields.push(value.map_or(Value::None, Value::String));
    }
    Properties::try_from(&Value::Struct(fields)).map_err(|_| Unreadable::Properties)
}

/// A POD's bytes, copied within the size its header says and padded to
/// eight, read by `atomos-pipewire`'s reader.
fn read(bytes: &[u8]) -> Result<Value, Unreadable> {
    pod::read(bytes).map_err(Unreadable::Pod)
}

#[cfg(test)]
mod tests {
    use atomos_pipewire::pod::{Text, Value};

    use super::{
        Error, MOST_POD, ParamInfo, Plugin, Status, Unreadable, properties, read, terminated,
    };

    fn text(bytes: &[u8]) -> Text {
        Text::new(bytes).expect("no zero")
    }

    /// The plugins are loaded from the one directory the image lays them
    /// in, by their absolute paths.
    #[test]
    fn the_plugins_are_loaded_from_the_directory_the_image_fixes() {
        for plugin in [Plugin::Support, Plugin::Alsa] {
            let path = plugin.path().to_str().expect("ASCII");
            assert!(path.starts_with(super::PLUGINS), "{path}");
            assert_eq!(
                std::path::Path::new(path).extension(),
                Some("so".as_ref()),
                "{path}"
            );
        }
        assert_eq!(super::PLUGINS, "/usr/lib/x86_64-linux-gnu/spa-0.2");
        assert_eq!(super::TRIPLET, "x86_64-linux-gnu");
        assert_eq!(MOST_POD, 1 << 20);
        assert_eq!(super::plugin("/a.so\0"), c"/a.so");
        assert_eq!(super::Sequence(4).number(), 4);
        assert_eq!(super::Sequence::new(5), super::Sequence(5));
    }

    /// A path of a NUL before its end is no plugin's: refused where it is
    /// made, which for the constants is the build.
    #[test]
    #[should_panic(expected = "a plugin's path holds one NUL, at its end")]
    fn a_path_of_a_nul_within_is_refused() {
        let _ = super::plugin("/a\0.so\0");
    }

    /// A dictionary's items are kept whole, in their order, a key twice
    /// kept twice and a value that is none kept as none; a string is
    /// handed to C with its one NUL after it.
    #[test]
    fn a_dictionary_is_read_losslessly_and_a_string_handed_with_its_nul() {
        let items = vec![
            (text(b"a"), Some(text(b"\xff\xfe"))),
            (text(b"a"), None),
            (text(b"b"), Some(text(b""))),
        ];
        let read = properties(items.clone()).expect("a dictionary");
        let back: Vec<(Text, Option<Text>)> = read
            .iter()
            .map(|(key, value)| (key.clone(), value.cloned()))
            .collect();
        assert_eq!(back, items);
        assert_eq!(terminated(&text(b"hw:0")), b"hw:0\0");
        assert_eq!(terminated(&text(b"")), b"\0");
    }

    /// A POD that is one is read, one that is not is said why.
    #[test]
    fn a_pod_is_read_by_the_one_reader_or_said_why_not() {
        let bytes = Value::Int(7).encode().expect("written");
        assert_eq!(read(&bytes), Ok(Value::Int(7)));
        assert!(matches!(read(&bytes[..4]), Err(Unreadable::Pod(_))));
    }

    /// A parameter's flags are read bit by bit, as `param.h` defines them.
    #[test]
    fn a_parameter_s_flags_are_read_bit_by_bit() {
        let info = ParamInfo {
            id: 9,
            flags: 0b111,
        };
        assert!(info.readable() && info.writable() && info.serial());
        let none = ParamInfo { id: 9, flags: 0 };
        assert!(!none.readable() && !none.writable() && !none.serial());
    }

    /// A status is said with the C library's words for its error number.
    #[test]
    fn a_status_is_said_with_its_error_s_words() {
        let said = Status(-2).to_string();
        assert!(said.starts_with("-2 ("), "{said}");
        assert!(said.contains("No such file"), "{said}");
        let refused = Error::Refused {
            factory: "api.alsa.acp.device".to_owned(),
            status: Status(-19),
        };
        assert!(refused.to_string().contains("api.alsa.acp.device"));
    }
}
