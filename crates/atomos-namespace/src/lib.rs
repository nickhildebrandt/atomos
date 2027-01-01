// SPDX-License-Identifier: Apache-2.0

//! One namespace for every name atomos coins
//! ([decision 0319](../../../docs/decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md),
//! the owner's Q-417): the project's domain, `atomos.ts13.de`, where a
//! format writes a name forward, and the same domain reversed,
//! `de.ts13.atomos`, where a format writes it in reverse-domain notation
//! -- a D-Bus name, a Varlink interface, a port of a virtual machine, an
//! item of its firmware's configuration.
//!
//! Both are spelled here once: the reverse domain's labels by one macro
//! that joins them by the separator it is given, a dot for a name and a
//! slash for its path ([`reverse_domain_path!`]). A name of atomos's own is
//! built from them rather than written: [`reverse_domain!`] makes the text of one as a
//! `&'static str` -- for a constant, a pattern, a file's name -- and
//! [`name!`] the typed [`ReverseDomainName`] the interfaces that serve or
//! own a name take, checked as it is compiled. A name a standard defines
//! (`org.varlink.service`, `org.freedesktop.login1`) is a
//! [`ReverseDomainName`] too, made by [`ReverseDomainName::standard`],
//! which names the standard and holds the name to its namespace. So an
//! interface atomos serves, and a name it asks a bus for, is within one of
//! the two by construction: there is no third way to make one. A name
//! Kubernetes qualifies by a prefix -- an extended resource, a label's key
//! -- is the forward domain, a slash and the name, made by
//! [`qualified_name!`] and held to Kubernetes' grammar as it is compiled
//! (decision 0386).
//!
//! A name a program reads where no constant is -- off a bus, from a
//! module's claim -- is held to the D-Bus specification's grammar of a bus
//! name in [`bus`], here once beside the bound [`LONGEST`] it shares with
//! a reverse-domain name, which every reader of a bus name asks (the
//! D-Bus client's and the owned objects'; CONTRIBUTING.md §5d rule 28).
//!
//! Beside them, the name the system goes by -- `atomos` in atomos's own
//! tree, a maker's own in an own atomos -- is one file of the tree, read
//! as the program is compiled ([`system`]).
//!
//! ```
//! use atomos_namespace::{REVERSE_DOMAIN, ReverseDomainName, Standard};
//!
//! const POWER: ReverseDomainName = atomos_namespace::name!("Power");
//! const SUBSCRIBE: &str = atomos_namespace::reverse_domain!("Power", "Subscribe");
//! const SERVICE: ReverseDomainName =
//!     ReverseDomainName::standard(Standard::Varlink, "org.varlink.service");
//!
//! assert_eq!(POWER.word(), "de.ts13.atomos.Power");
//! assert_eq!(SUBSCRIBE, "de.ts13.atomos.Power.Subscribe");
//! assert!(POWER.word().starts_with(REVERSE_DOMAIN));
//! assert_eq!(SERVICE.to_string(), "org.varlink.service");
//! ```
//!
//! A name outside its namespace, or not of the grammar, is no program:
//!
//! ```compile_fail
//! const BROKEN: atomos_namespace::ReverseDomainName = atomos_namespace::name!("9Power");
//! ```
//!
//! ```compile_fail
//! use atomos_namespace::{ReverseDomainName, Standard};
//!
//! const BORROWED: ReverseDomainName =
//!     ReverseDomainName::standard(Standard::FreeDesktop, "org.atomos.Power");
//! ```

#![forbid(unsafe_code)]

pub mod bus;

pub mod system;

use std::fmt;

/// The project's domain, where its website is: the namespace of a name a
/// format writes forward, a URI's host or a mailbox's domain.
pub const DOMAIN: &str = crate::domain!();

/// The text of a name of atomos's own written forward: each label before
/// a dot, then [`DOMAIN`] -- a host or a zone below the project's domain,
/// a `&'static str` made as the program is compiled. Without a label it is
/// the domain itself, its one spelling: `concat!` takes a literal or a
/// macro that expands to one, never a constant -- as [`qualified_name!`]
/// builds a name from it.
///
/// ```
/// assert_eq!(atomos_namespace::domain!(), "atomos.ts13.de");
/// assert_eq!(
///     atomos_namespace::domain!("versions", "threats"),
///     "versions.threats.atomos.ts13.de"
/// );
/// ```
#[macro_export]
macro_rules! domain {
    ($($label:literal),* $(,)?) => {
        concat!($($label, ".",)* "atomos.ts13.de")
    };
}

/// The URI of the project's website, `https://` and [`DOMAIN`], or of a
/// resource on it, its absolute path after: a `&'static str` made as the
/// program is compiled -- what a program names as its home, a format's
/// namespace URI, a client's product token.
///
/// ```
/// assert_eq!(atomos_namespace::website!(), "https://atomos.ts13.de");
/// assert_eq!(
///     atomos_namespace::website!("/ns/openraster"),
///     "https://atomos.ts13.de/ns/openraster"
/// );
/// ```
#[macro_export]
macro_rules! website {
    () => {
        concat!("https://", $crate::domain!())
    };
    ($path:literal) => {
        concat!("https://", $crate::domain!(), $path)
    };
}

/// [`DOMAIN`] in reverse-domain notation, its labels in the other order:
/// the namespace of a D-Bus name, a Varlink interface, a virtual machine's
/// port and its firmware's configuration item.
pub const REVERSE_DOMAIN: &str = crate::reverse_domain!();

/// The text of a name of atomos's own in reverse-domain notation:
/// [`REVERSE_DOMAIN`] and each part after a dot, a `&'static str` made as
/// the program is compiled -- for a constant, a `match` arm, a file
/// `include_str!` reads. Without a part it is the namespace itself, the
/// reverse domain's one spelling: `concat!` takes a literal or a macro
/// that expands to one, never a constant.
///
/// ```
/// assert_eq!(
///     atomos_namespace::reverse_domain!("Power", "ProfileNotOffered"),
///     "de.ts13.atomos.Power.ProfileNotOffered"
/// );
/// assert_eq!(
///     concat!("opt/", atomos_namespace::reverse_domain!(), "/claims"),
///     "opt/de.ts13.atomos/claims"
/// );
/// ```
#[macro_export]
macro_rules! reverse_domain {
    ($($part:literal),* $(,)?) => {
        concat!($crate::reverse_domain_labels!(".") $(, ".", $part)*)
    };
}

/// The reverse domain's labels, `de`, `ts13` and `atomos`, apart by the
/// separator given: their one spelling, which [`reverse_domain!`] joins by
/// a dot and [`reverse_domain_path!`] by a slash.
#[doc(hidden)]
#[macro_export]
macro_rules! reverse_domain_labels {
    ($separator:literal) => {
        concat!("de", $separator, "ts13", $separator, "atomos")
    };
}

/// The path of an object or a resource below the namespace: `/`, then
/// [`REVERSE_DOMAIN`]'s labels and each part, apart by `/` -- a D-Bus
/// object's path, a GResource's or a GSettings schema's, as the name the
/// same parts make is the interface's, the application's or the schema's.
/// A `&'static str` made as the program is compiled; without a part, the
/// namespace's own path.
///
/// ```
/// assert_eq!(
///     atomos_namespace::reverse_domain_path!("Clocks", "Alarms"),
///     "/de/ts13/atomos/Clocks/Alarms"
/// );
/// assert_eq!(atomos_namespace::reverse_domain_path!(), "/de/ts13/atomos");
/// ```
#[macro_export]
macro_rules! reverse_domain_path {
    ($($part:literal),* $(,)?) => {
        concat!("/", $crate::reverse_domain_labels!("/") $(, "/", $part)*)
    };
}

/// A name of atomos's own that Kubernetes qualifies by a prefix -- an
/// extended resource a device plugin advertises, a label's or an
/// annotation's key: [`DOMAIN`], a slash and the name, a `&'static str`
/// made and checked by [`qualified`] as the program is compiled, so
/// that a name Kubernetes' grammar refuses is no program.
///
/// ```
/// assert_eq!(atomos_namespace::qualified_name!("kvm"), "atomos.ts13.de/kvm");
/// ```
///
/// ```compile_fail
/// const BROKEN: &str = atomos_namespace::qualified_name!("-kvm");
/// ```
#[macro_export]
macro_rules! qualified_name {
    ($name:literal) => {
        const { $crate::qualified(concat!($crate::domain!(), "/", $name)) }
    };
}

/// The longest name after a qualified name's prefix, in bytes: Kubernetes'
/// bound (`validation.IsQualifiedName`, `qualifiedNameMaxLength`).
pub const LONGEST_QUALIFIED: usize = 63;

/// `text`, where it is [`DOMAIN`], a slash and a name of Kubernetes'
/// grammar of a qualified name's name part: 1 to [`LONGEST_QUALIFIED`]
/// bytes, ASCII letters and digits at both ends, and letters, digits, `-`,
/// `_` and `.` between (`validation.IsQualifiedName`). [`qualified_name!`]
/// makes `text` from [`DOMAIN`] and calls this in a constant.
///
/// # Panics
///
/// Where `text` is not such a name: a programming error, which in a
/// constant is the compiler's error.
#[must_use]
pub const fn qualified(text: &'static str) -> &'static str {
    let bytes = text.as_bytes();
    let prefix = DOMAIN.as_bytes();
    assert!(
        bytes.len() > prefix.len()
            && bytes[prefix.len()] == b'/'
            && same(bytes.split_at(prefix.len()).0, prefix),
        "a qualified name begins with atomos's domain and a slash"
    );
    let start = prefix.len() + 1;
    let length = bytes.len() - start;
    assert!(
        length >= 1 && length <= LONGEST_QUALIFIED,
        "a qualified name's name is 1 to 63 bytes long"
    );
    let mut index = start;
    while index < bytes.len() {
        let byte = bytes[index];
        let end = index == start || index == bytes.len() - 1;
        assert!(
            byte.is_ascii_alphanumeric() || (!end && matches!(byte, b'-' | b'_' | b'.')),
            "a qualified name's name is letters and digits, with `-`, `_` and `.` only between \
             them"
        );
        index += 1;
    }
    text
}

/// A [`ReverseDomainName`] of atomos's own: [`REVERSE_DOMAIN`] and each
/// part after a dot, checked by [`ReverseDomainName::atomos`] as the
/// program is compiled, so that a name the grammar refuses is no program.
///
/// ```
/// const LOCATION: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Location");
/// assert_eq!(LOCATION, "de.ts13.atomos.Location");
/// ```
#[macro_export]
macro_rules! name {
    ($($part:literal),+ $(,)?) => {
        const { $crate::ReverseDomainName::atomos($crate::reverse_domain!($($part),+)) }
    };
}

/// Where a Varlink service of atomos's own listens: the interface's name,
/// [`reverse_domain!`] of the parts after the program, in the program's
/// runtime directory -- `/run/<program>/<interface>`, as systemd's own
/// services listen at `/run/systemd/io.systemd.Hostname` -- the one path
/// the service binds or its socket unit listens at, and every client
/// connects to.
///
/// ```
/// assert_eq!(
///     atomos_namespace::varlink_socket!("atomos-power", "Power"),
///     "/run/atomos-power/de.ts13.atomos.Power"
/// );
/// ```
#[macro_export]
macro_rules! varlink_socket {
    ($program:literal, $($part:literal),+ $(,)?) => {
        concat!("/run/", $program, "/", $crate::reverse_domain!($($part),+))
    };
}

/// The longest name, in bytes: the D-Bus specification's bound on a bus
/// and an interface name.
pub const LONGEST: usize = 255;

/// The project's one contact address, wherever atomos needs one -- a
/// package's maintainer, `security.txt`'s contact, an API's `info.contact`
/// -- and no mailbox per purpose (the owner's F43, Q-420): a mailbox of the
/// domain [`DOMAIN`] is within.
pub const ADDRESS: &str = "info@ts13.de";

/// A standard whose names atomos serves, owns or asks for but does not
/// coin -- a specification, or the project that defines an interface
/// atomos implements or speaks to -- by the namespace its names are
/// within.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Standard {
    /// The Varlink specification: the service interface every Varlink
    /// service answers, `org.varlink.service`.
    Varlink,
    /// freedesktop.org's specifications and the services that implement
    /// them -- the bus itself, the notifications, the portals, the Secret
    /// Service, systemd's manager and logind -- `org.freedesktop`.
    FreeDesktop,
    /// GTK's and GLib's interfaces, the notifications GLib's
    /// applications send: `org.gtk`.
    Gtk,
    /// dconf's, the settings' store GLib's applications write to:
    /// `ca.desrt`.
    Dconf,
    /// `wpa_supplicant`'s, the wireless supplicant's: `fi.w1`.
    WpaSupplicant,
    /// BlueZ's, the Bluetooth stack's: `org.bluez`, which is also the name
    /// its service owns on the system bus.
    BlueZ,
    /// GNOME's, `org.gnome`: an interface or a settings schema foreign
    /// software calls or reads by GNOME's name alone -- an app asking the
    /// session manager to hold off the session's end, the shell asking an
    /// app's search provider, the desktop's interface settings. atomos never
    /// coins a name under it; each name is one [`Standard::names`] lists.
    Gnome,
    /// systemd's Varlink interfaces: `io.systemd`, among them
    /// `io.systemd.Metrics`, which every provider of a program's metrics
    /// serves (decision 0324).
    Systemd,
    /// sd-bus's, systemd's D-Bus library: `System.Error`, the errors it
    /// says an errno by (`System.Error.EBUSY`, `bus-error.c`), as logind
    /// answers a call it refuses with one.
    SdBus,
    /// QEMU's, the emulator's: `org.qemu`, its D-Bus display's interfaces,
    /// which the test kit tells a machine's monitors by, and the name the
    /// display owns on its bus.
    Qemu,
    /// The MPRIS D-Bus interface specification's, the media players':
    /// `org.mpris`, which the Bluetooth stack's media control calls a
    /// player by (`org.mpris.MediaPlayer2.Player`).
    Mpris,
    /// AT-SPI's, the accessibility interfaces of at-spi2-core: `org.a11y`,
    /// of which atomos names the accessibility bus's launcher alone,
    /// `org.a11y.Bus` ([`Standard::names`]), which a GTK program with
    /// AT-SPI asks its session bus for and nothing of atomos serves
    /// (D-20261226-1638): a test's stand-in owns it, to show that no
    /// program of a session asks it (attack-r62-1).
    AtSpi,
}

/// The names of AT-SPI's atomos names ([`Standard::AtSpi`]): the
/// accessibility bus's launcher alone.
const AT_SPI: [&str; 1] = ["org.a11y.Bus"];

/// The names of GNOME's atomos serves, asks for or reads, each because
/// foreign software calls or names it by that name ([`Standard::Gnome`]).
const GNOME: [&str; 9] = [
    "org.gnome.SessionManager",
    "org.gnome.SessionManager.EndSessionDialog",
    "org.gnome.SessionManager.GeneralError",
    "org.gnome.SessionManager.Inhibitor",
    "org.gnome.Shell.Screenshot",
    "org.gnome.Shell.SearchProvider2",
    "org.gnome.desktop.calendar",
    "org.gnome.desktop.interface",
    "org.gnome.desktop.privacy",
];

impl Standard {
    /// Every standard, in the order of their declarations.
    pub const EVERY: [Self; 12] = [
        Self::Varlink,
        Self::FreeDesktop,
        Self::Gtk,
        Self::Dconf,
        Self::WpaSupplicant,
        Self::BlueZ,
        Self::Gnome,
        Self::Systemd,
        Self::SdBus,
        Self::Qemu,
        Self::Mpris,
        Self::AtSpi,
    ];

    /// The namespace the standard's names are within.
    #[must_use]
    pub const fn namespace(self) -> &'static str {
        match self {
            Self::Varlink => "org.varlink",
            Self::FreeDesktop => "org.freedesktop",
            Self::Gtk => "org.gtk",
            Self::Dconf => "ca.desrt",
            Self::WpaSupplicant => "fi.w1",
            Self::BlueZ => "org.bluez",
            Self::Gnome => "org.gnome",
            Self::Systemd => "io.systemd",
            Self::SdBus => "System.Error",
            Self::Qemu => "org.qemu",
            Self::Mpris => "org.mpris",
            Self::AtSpi => "org.a11y",
        }
    }

    /// The names of the standard's atomos may serve, own or ask for, where
    /// they are listed rather than any within its namespace: GNOME's, whose
    /// namespace is no standard's of atomos's choosing but the name foreign
    /// software calls, and AT-SPI's, of which atomos names only the
    /// accessibility bus's launcher, which a test's stand-in owns.
    #[must_use]
    pub const fn names(self) -> Option<&'static [&'static str]> {
        match self {
            Self::Gnome => Some(&GNOME),
            Self::AtSpi => Some(&AT_SPI),
            Self::Varlink
            | Self::FreeDesktop
            | Self::Gtk
            | Self::Dconf
            | Self::WpaSupplicant
            | Self::BlueZ
            | Self::Systemd
            | Self::SdBus
            | Self::Qemu
            | Self::Mpris => None,
        }
    }
}

/// Why a text is not a name within a namespace: what a name made
/// otherwise panics with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Refusal {
    /// It is longer than [`LONGEST`] bytes.
    Long,
    /// It does not begin with the namespace and a dot.
    Outside,
    /// An element between its dots is empty, begins with other than an
    /// ASCII letter or an underscore, or holds other than ASCII letters,
    /// digits and underscores.
    Element,
    /// It is a standard's whose names are listed ([`Standard::names`]), and
    /// not one of them.
    Unlisted,
}

impl Refusal {
    /// What the refusal says, as a panic of the compiler's or a test's
    /// message.
    const fn said(self) -> &'static str {
        match self {
            Self::Long => "a reverse-domain name is at most 255 bytes long",
            Self::Outside => "a reverse-domain name begins with its namespace and a dot",
            Self::Element => {
                "a reverse-domain name's every element is a letter or an underscore, then \
                 letters, digits and underscores"
            }
            Self::Unlisted => {
                "a reverse-domain name of a standard whose names are listed is one of them"
            }
        }
    }
}

/// Whether `name` is a name within `namespace`: at most [`LONGEST`]
/// bytes, the namespace, a dot and at least one element more, each
/// element an ASCII letter or an underscore followed by ASCII letters,
/// digits and underscores -- the D-Bus specification's interface name,
/// which is a bus name too. A protocol whose names are narrower holds its
/// own to its rule beside this: a Varlink interface's has no underscore.
/// Where it is not, the [`Refusal`] of the first rule `name` breaks, in
/// that order.
const fn check(name: &str, namespace: &str) -> Result<(), Refusal> {
    let name = name.as_bytes();
    if name.len() > LONGEST {
        return Err(Refusal::Long);
    }
    if !begins_with_namespace(name, namespace.as_bytes()) {
        return Err(Refusal::Outside);
    }
    if !elements(name) {
        return Err(Refusal::Element);
    }
    Ok(())
}

/// Whether `text` is a name within `namespace`, as [`ReverseDomainName`]
/// takes one: how a name is read where it is no constant of a program but
/// a file's -- a Varlink description a crate ships, a socket unit's path --
/// and so cannot be made one as the program is compiled.
#[must_use]
pub const fn is_within(text: &str, namespace: &str) -> bool {
    check(text, namespace).is_ok()
}

/// Whether `one` and `other` are the same bytes: `==` of two byte strings
/// where a constant asks it, which the slices' own `==` cannot be yet -- a
/// name compared with a list of names as the program is compiled. Here
/// once for every crate that does so; a text is compared by its
/// `as_bytes()`.
///
/// ```
/// const LISTED: bool = atomos_namespace::same(b"Power", "Power".as_bytes());
///
/// assert!(LISTED);
/// assert!(!atomos_namespace::same(b"Power", b"Powers"));
/// ```
#[must_use]
pub const fn same(one: &[u8], other: &[u8]) -> bool {
    if one.len() != other.len() {
        return false;
    }
    let mut index = 0;
    while index < one.len() {
        if one[index] != other[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether `name` begins with `namespace` and a dot.
const fn begins_with_namespace(name: &[u8], namespace: &[u8]) -> bool {
    name.len() > namespace.len()
        && name[namespace.len()] == b'.'
        && same(name.split_at(namespace.len()).0, namespace)
}

/// Whether every element of `name` between its dots is an ASCII letter or
/// an underscore followed by ASCII letters, digits and underscores.
const fn elements(name: &[u8]) -> bool {
    let mut index = 0;
    let mut first = true;
    while index < name.len() {
        let byte = name[index];
        if byte == b'.' {
            if first {
                return false;
            }
            first = true;
        } else if first {
            if !byte.is_ascii_alphabetic() && byte != b'_' {
                return false;
            }
            first = false;
        } else if !byte.is_ascii_alphanumeric() && byte != b'_' {
            return false;
        }
        index += 1;
    }
    !first
}

/// A name in reverse-domain notation that atomos serves, owns or asks
/// for: one of atomos's own, within [`REVERSE_DOMAIN`] ([`name!`]), or
/// one a [`Standard`] defines, within its namespace
/// ([`ReverseDomainName::standard`]). Each is checked as it is made: at
/// most [`LONGEST`] bytes, its namespace, a dot and at least one element
/// more, each element an ASCII letter or an underscore followed by ASCII
/// letters, digits and underscores -- the D-Bus specification's interface
/// name, which is a bus name too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReverseDomainName(&'static str);

impl ReverseDomainName {
    /// `name`, one of atomos's own. [`name!`] makes `name` from
    /// [`REVERSE_DOMAIN`] and calls this in a constant.
    ///
    /// # Panics
    ///
    /// Where `name` is not a name within [`REVERSE_DOMAIN`]: a programming
    /// error, which in a constant is the compiler's error. So a name written
    /// whole, an app's identifier or a schema's, is held to the namespace
    /// as it is compiled, and one of the namespace before Q-417 is none:
    ///
    /// ```compile_fail,E0080
    /// const CLOCKS: atomos_namespace::ReverseDomainName =
    ///     atomos_namespace::ReverseDomainName::atomos("org.atomos.Clocks");
    /// ```
    #[must_use]
    pub const fn atomos(name: &'static str) -> Self {
        Self::within(name, REVERSE_DOMAIN)
    }

    /// `name`, one `standard` defines: a name within the standard's
    /// namespace, or the namespace itself, which a standard's service may
    /// own as its name on a bus (BlueZ's `org.bluez`) -- and, where the
    /// standard lists its names ([`Standard::names`]), one of them. atomos's
    /// own namespace is never a name by itself
    /// ([`ReverseDomainName::atomos`]).
    ///
    /// # Panics
    ///
    /// Where `name` is none of these: a programming error, which in a
    /// constant is the compiler's error.
    #[must_use]
    pub const fn standard(standard: Standard, name: &'static str) -> Self {
        if let Some(names) = standard.names() {
            let mut index = 0;
            while index < names.len() && !same(name.as_bytes(), names[index].as_bytes()) {
                index += 1;
            }
            assert!(index < names.len(), "{}", Refusal::Unlisted.said());
        }
        let namespace = standard.namespace();
        if same(name.as_bytes(), namespace.as_bytes()) {
            return Self(name);
        }
        Self::within(name, namespace)
    }

    /// `name`, where [`check`] takes it within `namespace`.
    const fn within(name: &'static str, namespace: &str) -> Self {
        match check(name, namespace) {
            Ok(()) => Self(name),
            Err(refusal) => panic!("{}", refusal.said()),
        }
    }

    /// The name's text, its word as the wire carries it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for ReverseDomainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl AsRef<str> for ReverseDomainName {
    fn as_ref(&self) -> &str {
        self.0
    }
}

impl PartialEq<str> for ReverseDomainName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for ReverseDomainName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        ADDRESS, DOMAIN, LONGEST, LONGEST_QUALIFIED, REVERSE_DOMAIN, Refusal, ReverseDomainName,
        Standard, check, is_within, qualified, same,
    };

    /// An element of the grammar: a letter or an underscore, then
    /// letters, digits and underscores.
    fn element() -> impl Strategy<Value = String> {
        "[A-Za-z_][A-Za-z0-9_]{0,15}"
    }

    /// Any text, or any text after the namespace, with its dot or without:
    /// every class of what begins a name.
    fn text() -> impl Strategy<Value = String> {
        prop_oneof![
            ".{0,64}",
            ".{0,64}".prop_map(|rest| format!("{REVERSE_DOMAIN}.{rest}")),
            ".{0,64}".prop_map(|rest| format!("{REVERSE_DOMAIN}{rest}")),
        ]
    }

    /// Verifies: REQ-NAMESPACE-1. Technique: partition, the one valid class.
    /// Oracle: specification, reverse-domain notation is the domain's labels
    /// in the other order.
    #[test]
    fn the_reverse_domain_is_the_domain_s_labels_in_the_other_order() {
        let reversed: Vec<&str> = DOMAIN.split('.').rev().collect();
        assert_eq!(reversed.join("."), REVERSE_DOMAIN);
        assert_eq!(REVERSE_DOMAIN, "de.ts13.atomos");
        assert_eq!(DOMAIN, "atomos.ts13.de");
    }

    /// Verifies: REQ-NAMESPACE-13. Technique: partition, the one address.
    /// Oracle: specification, Q-420's one mailbox, of the domain the
    /// project's domain is a label below.
    #[test]
    fn the_one_address_is_a_mailbox_of_the_domain_the_namespace_is_within() {
        let (mailbox, domain) = ADDRESS.split_once('@').expect("an address");
        assert_eq!(mailbox, "info");
        assert_eq!(DOMAIN.strip_suffix(domain), Some("atomos."));
    }

    /// Verifies: REQ-NAMESPACE-2. Technique: partition, each macro and the
    /// type's views of a name. Oracle: specification, the names decision
    /// 0319 lists.
    #[test]
    fn a_name_of_atomos_s_own_is_the_reverse_domain_and_its_parts() {
        const POWER: ReverseDomainName = name!("Power");
        assert_eq!(POWER.word(), "de.ts13.atomos.Power");
        assert_eq!(POWER, "de.ts13.atomos.Power");
        assert_eq!(&POWER, &ReverseDomainName::atomos("de.ts13.atomos.Power"));
        assert_eq!(POWER, *"de.ts13.atomos.Power");
        assert_eq!(POWER.to_string(), "de.ts13.atomos.Power");
        assert_eq!(POWER.as_ref(), "de.ts13.atomos.Power");
        assert_eq!(
            name!("SettingsDaemon", "Power").word(),
            "de.ts13.atomos.SettingsDaemon.Power"
        );
        assert_eq!(
            reverse_domain!("Login", "Begin"),
            "de.ts13.atomos.Login.Begin"
        );
        assert_eq!(reverse_domain!("testd"), "de.ts13.atomos.testd");
    }

    /// Verifies: REQ-NAMESPACE-3. Technique: exhaustive, every standard.
    /// Oracle: specification, each standard's own names.
    #[test]
    fn a_standard_s_name_is_within_its_namespace() {
        let mut every = Vec::new();
        for (standard, namespace, name) in [
            (Standard::Varlink, "org.varlink", "org.varlink.service"),
            (
                Standard::FreeDesktop,
                "org.freedesktop",
                "org.freedesktop.login1",
            ),
            (Standard::Gtk, "org.gtk", "org.gtk.Notifications"),
            (Standard::Dconf, "ca.desrt", "ca.desrt.dconf"),
            (Standard::WpaSupplicant, "fi.w1", "fi.w1.wpa_supplicant1"),
            (Standard::BlueZ, "org.bluez", "org.bluez.Adapter1"),
            (Standard::Gnome, "org.gnome", "org.gnome.SessionManager"),
            (Standard::Systemd, "io.systemd", "io.systemd.Metrics"),
            (Standard::SdBus, "System.Error", "System.Error.EBUSY"),
            (Standard::Qemu, "org.qemu", "org.qemu.Display1.Console"),
            (
                Standard::Mpris,
                "org.mpris",
                "org.mpris.MediaPlayer2.Player",
            ),
            (Standard::AtSpi, "org.a11y", "org.a11y.Bus"),
        ] {
            assert_eq!(standard.namespace(), namespace);
            assert_eq!(ReverseDomainName::standard(standard, name).word(), name);
            assert!(is_within(name, namespace) && !is_within(name, REVERSE_DOMAIN));
            every.push(standard);
        }
        assert_eq!(every, Standard::EVERY);
        // A standard's namespace is a name of the standard's by itself, as
        // BlueZ's service owns `org.bluez`, where it lists no names; atomos's
        // own is not.
        for standard in Standard::EVERY
            .into_iter()
            .filter(|standard| standard.names().is_none())
        {
            let namespace = standard.namespace();
            assert_eq!(
                ReverseDomainName::standard(standard, namespace).word(),
                namespace
            );
        }
        assert_eq!(check(REVERSE_DOMAIN, REVERSE_DOMAIN), Err(Refusal::Outside));
        // A text as long as the namespace but of other bytes is neither the
        // namespace nor a name within it.
        let refused =
            std::panic::catch_unwind(|| ReverseDomainName::standard(Standard::BlueZ, "org.blues"))
                .expect_err("refused");
        let said = refused
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| refused.downcast_ref::<&str>().copied());
        assert_eq!(said, Some(Refusal::Outside.said()));
        // A standard whose names are listed takes each of them, and refuses
        // another within its namespace and the namespace itself.
        for standard in [Standard::Gnome, Standard::AtSpi] {
            for listed in standard.names().expect("listed") {
                assert_eq!(
                    ReverseDomainName::standard(standard, listed).word(),
                    *listed
                );
            }
        }
        for (standard, unlisted) in [
            (Standard::Gnome, "org.gnome.Shell"),
            (Standard::Gnome, "org.gnome"),
            (Standard::AtSpi, "org.a11y.atspi.Registry"),
            (Standard::AtSpi, "org.a11y"),
        ] {
            let refused =
                std::panic::catch_unwind(|| ReverseDomainName::standard(standard, unlisted))
                    .expect_err("refused");
            let said = refused
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| refused.downcast_ref::<&str>().copied());
            assert_eq!(said, Some(Refusal::Unlisted.said()), "{unlisted}");
        }
    }

    /// Verifies: REQ-NAMESPACE-1. Technique: partition, the labels by each
    /// separator, the namespace's own path and a path of two parts. Oracle:
    /// specification, a D-Bus object path is the reverse domain's labels
    /// apart by `/`, as its name is apart by `.`.
    #[test]
    fn a_name_and_its_path_are_the_one_spelling_s_labels_apart_by_their_separator() {
        assert_eq!(reverse_domain_labels!("."), REVERSE_DOMAIN);
        assert_eq!(reverse_domain_labels!("/"), "de/ts13/atomos");
        assert_eq!(reverse_domain_path!(), "/de/ts13/atomos");
        assert_eq!(
            reverse_domain_path!("Clocks", "Alarms"),
            "/de/ts13/atomos/Clocks/Alarms"
        );
    }

    /// Verifies: REQ-NAMESPACE-1. Technique: partition, the domain alone,
    /// one label and two before it, the website and a resource on it.
    /// Oracle: specification, a host name's labels and RFC 3986's URI.
    #[test]
    fn a_name_written_forward_is_its_labels_then_the_domain() {
        assert_eq!(domain!(), DOMAIN);
        assert_eq!(domain!("threats"), "threats.atomos.ts13.de");
        assert_eq!(
            domain!("versions", "threats"),
            "versions.threats.atomos.ts13.de"
        );
        assert_eq!(website!(), "https://atomos.ts13.de");
        assert_eq!(
            website!("/ns/openraster"),
            "https://atomos.ts13.de/ns/openraster"
        );
    }

    /// Verifies: REQ-NAMESPACE-6. Technique: partition, a program's
    /// directory and an interface of one part and of two. Oracle:
    /// specification, decision 0319's sockets.
    #[test]
    fn a_varlink_socket_is_the_interface_s_name_in_the_program_s_runtime_directory() {
        assert_eq!(
            varlink_socket!("atomos-power", "Power"),
            "/run/atomos-power/de.ts13.atomos.Power"
        );
        assert_eq!(
            varlink_socket!("atomos-scand", "Scanner", "Printer"),
            "/run/atomos-scand/de.ts13.atomos.Scanner.Printer"
        );
    }

    /// Verifies: REQ-NAMESPACE-15. Technique: partition, boundary, the one
    /// valid class at its shortest and longest and every refused class.
    /// Oracle: specification, Kubernetes' `validation.IsQualifiedName`.
    #[test]
    fn a_qualified_name_is_the_domain_a_slash_and_a_name_of_kubernetes_grammar() {
        assert_eq!(domain!(), DOMAIN);
        assert_eq!(qualified_name!("kvm"), "atomos.ts13.de/kvm");
        let longest = format!("{DOMAIN}/a{}b", "-_.9".repeat(16).get(..61).expect("61"));
        for taken in [
            "atomos.ts13.de/k",
            "atomos.ts13.de/k8.s-v_1",
            longest.as_str(),
        ] {
            let leaked: &'static str = Box::leak(taken.to_owned().into_boxed_str());
            assert_eq!(qualified(leaked), taken);
        }
        let long = format!("{DOMAIN}/{}", "a".repeat(LONGEST_QUALIFIED + 1));
        let prefix = "a qualified name begins with atomos's domain and a slash";
        let length = "a qualified name's name is 1 to 63 bytes long";
        let grammar = "a qualified name's name is letters and digits, with `-`, `_` and `.` only \
                       between them";
        for (text, said) in [
            ("atomos.ts13.de", prefix),
            ("atomos.ts13.dekvm", prefix),
            ("atomos.ts13.org/kvm", prefix),
            ("kubevirt.io/kvm", prefix),
            ("atomos.ts13.de/", length),
            (long.as_str(), length),
            ("atomos.ts13.de/-kvm", grammar),
            ("atomos.ts13.de/kvm.", grammar),
            ("atomos.ts13.de/k/vm", grammar),
            ("atomos.ts13.de/k vm", grammar),
        ] {
            let leaked: &'static str = Box::leak(text.to_owned().into_boxed_str());
            let refused = std::panic::catch_unwind(|| qualified(leaked)).expect_err(text);
            let message = refused
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| refused.downcast_ref::<&str>().copied());
            assert_eq!(message, Some(said), "{text}");
        }
    }

    /// Verifies: REQ-NAMESPACE-2. Technique: partition, a name read where
    /// no constant is, within and without. Oracle: specification, the
    /// rules [`check`] holds a constant to.
    #[test]
    fn a_name_read_at_run_time_is_within_as_a_constant_is() {
        assert!(is_within("de.ts13.atomos.Forecasts", REVERSE_DOMAIN));
        assert!(!is_within("org.atomos.Forecasts", REVERSE_DOMAIN));
        assert!(!is_within("de.ts13.atomos.9Forecasts", REVERSE_DOMAIN));
        assert!(!is_within(
            &format!("{REVERSE_DOMAIN}.{}", "a".repeat(LONGEST)),
            REVERSE_DOMAIN
        ));
    }

    /// Verifies: REQ-NAMESPACE-2. Technique: partition, boundary, every
    /// invalid class once and the longest name. Oracle: specification, the
    /// D-Bus specification's rule for an interface name.
    #[test]
    fn each_rule_refuses_its_own_class() {
        let long = format!("{REVERSE_DOMAIN}.{}", "a".repeat(LONGEST));
        for (text, refusal) in [
            (long.as_str(), Refusal::Long),
            ("org.atomos.Power", Refusal::Outside),
            ("de.ts13.atomos", Refusal::Outside),
            ("de.ts13.atomosPower", Refusal::Outside),
            ("de.ts13.atomic.Power", Refusal::Outside),
            ("de.ts13.atomos.", Refusal::Element),
            ("de.ts13.atomos..Power", Refusal::Element),
            ("de.ts13.atomos.9Power", Refusal::Element),
            ("de.ts13.atomos.Power-Profiles", Refusal::Element),
            ("de.ts13.atomos.Power.", Refusal::Element),
        ] {
            assert_eq!(check(text, REVERSE_DOMAIN), Err(refusal), "{text}");
        }
        let longest = format!("{REVERSE_DOMAIN}.{}", "a".repeat(LONGEST - 15));
        assert_eq!(longest.len(), LONGEST);
        for text in [
            longest.as_str(),
            "de.ts13.atomos.power_profiles",
            "de.ts13.atomos._Power2",
        ] {
            assert_eq!(check(text, REVERSE_DOMAIN), Ok(()), "{text}");
        }
    }

    /// Verifies: REQ-NAMESPACE-2. Technique: exhaustive, every refusal.
    /// Oracle: specification, the rule each names.
    #[test]
    fn each_refusal_says_its_rule() {
        assert_eq!(
            Refusal::Long.said(),
            "a reverse-domain name is at most 255 bytes long"
        );
        assert_eq!(
            Refusal::Outside.said(),
            "a reverse-domain name begins with its namespace and a dot"
        );
        assert_eq!(
            Refusal::Element.said(),
            "a reverse-domain name's every element is a letter or an underscore, then letters, \
             digits and underscores"
        );
    }

    /// Verifies: REQ-NAMESPACE-2. Technique: partition, a name outside the
    /// namespace made where no constant is. Oracle: specification, Q-417's
    /// namespace.
    #[test]
    #[should_panic(expected = "a reverse-domain name begins with its namespace and a dot")]
    fn a_name_outside_the_namespace_is_a_programming_error() {
        let text: &'static str = "org.atomos.Power";
        let _ = ReverseDomainName::atomos(std::hint::black_box(text));
    }

    /// Verifies: REQ-NAMESPACE-3. Technique: partition, atomos's name given
    /// as a standard's. Oracle: specification, freedesktop.org's namespace.
    #[test]
    #[should_panic(expected = "a reverse-domain name begins with its namespace and a dot")]
    fn atomos_s_name_is_no_standard_s() {
        let text: &'static str = "de.ts13.atomos.Power";
        let _ = ReverseDomainName::standard(Standard::FreeDesktop, std::hint::black_box(text));
    }

    /// Verifies: REQ-NAMESPACE-17. Technique: partition -- equal, unequal
    /// at the first, a middle and the last byte, a prefix of the other
    /// either way, and both empty -- and boundary, the lengths one apart.
    /// Oracle: specification, the slices' own `==`.
    #[test]
    fn two_byte_strings_are_the_same_where_they_are_equal_and_as_long() {
        const IN_A_CONSTANT: [bool; 2] = [
            same(b"de.ts13.atomos", REVERSE_DOMAIN.as_bytes()),
            same(b"de.ts13.atomos", DOMAIN.as_bytes()),
        ];
        assert_eq!(IN_A_CONSTANT, [true, false]);
        for (one, other, wanted) in [
            (&b"Power"[..], &b"Power"[..], true),
            (b"", b"", true),
            (b"Power", b"power", false),
            (b"Power", b"Pewer", false),
            (b"Power", b"Powel", false),
            (b"Power", b"Powers", false),
            (b"Powers", b"Power", false),
            (b"", b"P", false),
        ] {
            assert_eq!(same(one, other), wanted, "{one:?} {other:?}");
            assert_eq!(same(one, other), one == other, "{one:?} {other:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NAMESPACE-2. Technique: property, every suffix of
        /// the grammar. Oracle: invariant, the name is the namespace and the
        /// suffix.
        #[test]
        fn every_suffix_of_the_grammar_is_a_name_within_the_namespace(
            elements in prop::collection::vec(element(), 1..5)
        ) {
            let text = format!("{REVERSE_DOMAIN}.{}", elements.join("."));
            prop_assert_eq!(check(&text, REVERSE_DOMAIN), Ok(()));
            prop_assert!(is_within(&text, REVERSE_DOMAIN));
            let leaked: &'static str = Box::leak(text.clone().into_boxed_str());
            prop_assert_eq!(ReverseDomainName::atomos(leaked).word(), text.as_str());
        }

        /// Verifies: REQ-NAMESPACE-17. Technique: property, any two byte
        /// strings, and one beside a copy of itself. Oracle: specification,
        /// the slices' own `==`.
        #[test]
        fn two_byte_strings_are_the_same_exactly_where_they_are_equal(
            one in prop::collection::vec(any::<u8>(), 0..8),
            other in prop::collection::vec(any::<u8>(), 0..8),
        ) {
            prop_assert_eq!(same(&one, &other), one == other);
            prop_assert!(same(&one, &one.clone()));
        }

        /// Verifies: REQ-NAMESPACE-2. Technique: property, arbitrary text.
        /// Oracle: invariant, a text is within the namespace only where it
        /// begins with it and a dot.
        #[test]
        fn a_text_is_within_the_namespace_only_where_it_begins_with_it(text in text()) {
            let begins = text
                .strip_prefix(REVERSE_DOMAIN)
                .is_some_and(|rest| rest.starts_with('.'));
            prop_assert_eq!(
                check(&text, REVERSE_DOMAIN) != Err(Refusal::Outside),
                begins || text.len() > LONGEST
            );
        }
    }
}
