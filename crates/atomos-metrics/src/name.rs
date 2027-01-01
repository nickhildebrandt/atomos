// SPDX-License-Identifier: Apache-2.0

//! The names a reading is made of, each checked as it is made: a metric
//! family's name -- the interface of the provider that answers it, as
//! Varlink names an interface, and the family's own name after it, as
//! `io.systemd.Metrics` names its families (`io.systemd.Manager.UnitsTotal`,
//! `io.systemd.Manager.FirmwareTimestamp.Realtime`) -- and a field's, a
//! label's, name. A constant is checked as the program is compiled
//! ([`crate::metric_name!`], [`crate::label_name!`]); a name read is checked
//! as it is read.
//!
//! - **A family lies under its provider's interface.** A provider names
//!   families under no interface but its own: a reading cannot speak in
//!   another provider's name.
//! - **A family a program declares ends in no histogram's member**
//!   (`Bucket`, `Count`, `Sum`): those are the names a histogram is written
//!   as and read back from ([`crate::histogram`]), and a family of its own
//!   so named would be read as one.
//! - **No field a receiver sets itself** ([`RESERVED`]): `machine` and
//!   `site`, which the project's ingest sets from the certificate a
//!   machine shows (grafana-dashboards §1.1); `job` and `instance`, which a
//!   Prometheus scrape sets; `object` and `value`, which the shipper
//!   gives a point's object and a text's value as; and `le`, which a
//!   histogram's bucket says its bound in ([`crate::histogram`]).
//!   A machine cannot write a series in another machine's name: a security
//!   invariant, held by the type.

use std::borrow::Cow;

use crate::histogram::{BUCKET, COUNT, SUM};

/// The field names no provider may write: those the receiver, or the
/// shipper's mapping, sets itself.
pub const RESERVED: [&str; 7] = [
    "machine", "site", "job", "instance", "object", "value", "le",
];

/// The field a histogram's bucket says its bound in, as Prometheus's
/// histograms say it ("less or equal"): written by [`crate::wire`] and
/// [`crate::text`] alone, and a subject's field of no other family: no
/// program names it, as it is [`RESERVED`].
pub(crate) const BOUND: LabelName = LabelName(Cow::Borrowed("le"));

/// The longest name, in bytes: a family's whole name, or a field's.
pub const LONGEST: usize = 255;

atomos_error::error! {
    /// Why a name is not one atomos reads or writes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// An empty name, or an empty part of one.
        #[error("a name, or a part of one, is empty")]
        Empty,
        /// A name longer than [`LONGEST`].
        #[error("a name is longer than {LONGEST} bytes")]
        Long,
        /// A name, or a part of one, that begins with other than a letter.
        #[error("a name begins with {found:?}, not a letter")]
        Initial {
            /// The first character.
            found: char,
        },
        /// A character a name may not hold: other than an ASCII letter, a
        /// digit, an underscore, and the dots between its parts -- in an
        /// interface's name a hyphen within a part, as Varlink allows.
        #[error("a name holds {found:?} at byte {at}, where it may not stand")]
        Character {
            /// The character.
            found: char,
            /// Where it is, counted from 0.
            at: usize,
        },
        /// A family's name that is not under the interface it is read from,
        /// or an interface's name of fewer than two parts.
        #[error("a family's name is not under its provider's interface")]
        Unplaced,
        /// A field name the receiver or the shipper sets itself
        /// ([`RESERVED`]).
        #[error("the field name {0:?} is the receiver's own")]
        Reserved(&'static str),
        /// A declared family's name that ends in a histogram's member: the
        /// name of one of the families a histogram is written as.
        #[error("a family's name ends in {0:?}, which names a histogram's family")]
        Member(&'static str),
    }
}

/// Whether `bytes[from..to]` is a part of an interface's name, as Varlink
/// has one: an ASCII letter, then ASCII letters, digits and hyphens, not
/// ending in a hyphen.
const fn interface_part(bytes: &[u8], from: usize, to: usize) -> Result<(), Error> {
    if from == to {
        return Err(Error::Empty);
    }
    if !bytes[from].is_ascii_alphabetic() {
        return Err(Error::Initial {
            found: bytes[from] as char,
        });
    }
    let mut at = from + 1;
    while at < to {
        if !(bytes[at].is_ascii_alphanumeric() || bytes[at] == b'-') {
            return Err(Error::Character {
                found: bytes[at] as char,
                at,
            });
        }
        at += 1;
    }
    if bytes[to - 1] == b'-' {
        return Err(Error::Character {
            found: '-',
            at: to - 1,
        });
    }
    Ok(())
}

/// Whether `bytes[from..to]` is a member's name: an ASCII letter, then
/// ASCII letters, digits and underscores.
const fn member(bytes: &[u8], from: usize, to: usize) -> Result<(), Error> {
    if from == to {
        return Err(Error::Empty);
    }
    if !bytes[from].is_ascii_alphabetic() {
        return Err(Error::Initial {
            found: bytes[from] as char,
        });
    }
    let mut at = from + 1;
    while at < to {
        if !(bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
            return Err(Error::Character {
                found: bytes[at] as char,
                at,
            });
        }
        at += 1;
    }
    Ok(())
}

/// Whether `bytes` is an interface's name: two parts or more, dotted.
const fn interface(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > LONGEST {
        return Err(Error::Long);
    }
    let (mut from, mut at, mut parts) = (0, 0, 0);
    while at <= bytes.len() {
        if at == bytes.len() || bytes[at] == b'.' {
            if let Err(error) = interface_part(bytes, from, at) {
                return Err(error);
            }
            parts += 1;
            from = at + 1;
        }
        at += 1;
    }
    if parts < 2 {
        return Err(Error::Unplaced);
    }
    Ok(())
}

/// Whether `name` is a family's name under `interface`: the interface, a
/// dot, and one member's name or more, dotted.
const fn family(name: &[u8], interface_name: &[u8]) -> Result<(), Error> {
    if let Err(error) = interface(interface_name) {
        return Err(error);
    }
    if name.len() > LONGEST {
        return Err(Error::Long);
    }
    let start = interface_name.len() + 1;
    if name.len() <= start || name[interface_name.len()] != b'.' {
        return Err(Error::Unplaced);
    }
    let mut at = 0;
    while at < interface_name.len() {
        if name[at] != interface_name[at] {
            return Err(Error::Unplaced);
        }
        at += 1;
    }
    let (mut from, mut at) = (start, start);
    while at <= name.len() {
        if at == name.len() || name[at] == b'.' {
            if let Err(error) = member(name, from, at) {
                return Err(error);
            }
            from = at + 1;
        }
        at += 1;
    }
    Ok(())
}

/// Whether `name` is a family's name a program declares under `interface`:
/// one whose last member is none of a histogram's.
const fn declared(name: &[u8], interface_name: &[u8]) -> Result<(), Error> {
    if let Err(error) = family(name, interface_name) {
        return Err(error);
    }
    let mut from = name.len();
    while name[from - 1] != b'.' {
        from -= 1;
    }
    let (_, last) = name.split_at(from);
    let members = [BUCKET, COUNT, SUM];
    let mut index = 0;
    while index < members.len() {
        if same(last, members[index].as_bytes()) {
            return Err(Error::Member(members[index]));
        }
        index += 1;
    }
    Ok(())
}

/// Whether `name` is a field's name, and none of [`RESERVED`].
const fn field(name: &[u8]) -> Result<(), Error> {
    if name.len() > LONGEST {
        return Err(Error::Long);
    }
    if let Err(error) = member(name, 0, name.len()) {
        return Err(error);
    }
    let mut index = 0;
    while index < RESERVED.len() {
        if same(name, RESERVED[index].as_bytes()) {
            return Err(Error::Reserved(RESERVED[index]));
        }
        index += 1;
    }
    Ok(())
}

/// Whether two byte strings are equal, as a constant compares them.
const fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut at = 0;
    while at < left.len() {
        if left[at] != right[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// Whether `name` is an interface's name, as Varlink has one: two dotted
/// parts or more, each an ASCII letter, then letters, digits and hyphens.
#[must_use]
pub fn is_interface(name: &str) -> bool {
    interface(name.as_bytes()).is_ok()
}

/// A metric family's name: its provider's interface, and its own name
/// after it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MetricName {
    name: Cow<'static, str>,
    interface: usize,
}

impl MetricName {
    /// The name `name`, under `interface`, as [`crate::metric_name!`]
    /// makes it, while the program is compiled.
    ///
    /// # Panics
    ///
    /// Where `name` is not a family's name under `interface`, or ends in a
    /// histogram's member ([`Error::Member`]): a programming error, which
    /// the macro turns into one the compiler reports.
    #[must_use]
    pub const fn constant(name: &'static str, interface: &'static str) -> Self {
        assert!(
            declared(name.as_bytes(), interface.as_bytes()).is_ok(),
            "a constant family's name is under its interface and ends in no histogram's member"
        );
        Self {
            name: Cow::Borrowed(name),
            interface: interface.len(),
        }
    }

    /// A name read from the provider of `interface`: a histogram's
    /// family's too, which the reader folds into the histogram.
    ///
    /// # Errors
    ///
    /// [`Error`] where `name` is no family's name under `interface`.
    pub fn read(interface: &str, name: &str) -> Result<Self, Error> {
        family(name.as_bytes(), interface.as_bytes())?;
        Ok(Self {
            name: Cow::Owned(name.to_owned()),
            interface: interface.len(),
        })
    }

    /// The whole name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }

    /// Its length in bytes, as a constant's is known while the program is
    /// compiled.
    #[must_use]
    pub(crate) const fn len(&self) -> usize {
        match &self.name {
            Cow::Borrowed(name) => name.len(),
            Cow::Owned(name) => name.len(),
        }
    }

    /// The interface it is under.
    #[must_use]
    pub fn interface(&self) -> &str {
        self.name.get(..self.interface).unwrap_or_default()
    }
}

/// A field's name, which a point's label is: one atomos reads, and none
/// the receiver or the shipper sets itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LabelName(Cow<'static, str>);

impl LabelName {
    /// The field name `name`, as [`crate::label_name!`] makes it, while the
    /// program is compiled.
    ///
    /// # Panics
    ///
    /// Where `name` is not one atomos writes, or is [`RESERVED`]: a
    /// programming error, which the macro turns into one the compiler
    /// reports.
    #[must_use]
    pub const fn constant(name: &'static str) -> Self {
        assert!(
            field(name.as_bytes()).is_ok(),
            "a constant field name is one atomos writes, and not the receiver's"
        );
        Self(Cow::Borrowed(name))
    }

    /// A field name read.
    ///
    /// # Errors
    ///
    /// [`Error`] where `name` is not one atomos reads, or is
    /// [`RESERVED`].
    pub fn read(name: &str) -> Result<Self, Error> {
        field(name.as_bytes())?;
        Ok(Self(Cow::Owned(name.to_owned())))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A metric family's name under its interface, an interface of atomos's
/// own built from its namespace (decision 0319) by the parts given before
/// the family's own, checked as the program is compiled: a family atomos
/// declares cannot be named outside it. The crate that names one depends
/// on atomos-namespace, whose macro builds the interface.
///
/// ```
/// const SPENT: atomos_metrics::name::MetricName =
///     atomos_metrics::metric_name!("Example", "Spent");
/// assert_eq!(SPENT.as_str(), "de.ts13.atomos.Example.Spent");
/// assert_eq!(SPENT.interface(), "de.ts13.atomos.Example");
/// ```
///
/// A name that is none does not compile:
///
/// ```compile_fail
/// const BAD: atomos_metrics::name::MetricName = atomos_metrics::metric_name!("Example", "9lives");
/// ```
#[macro_export]
macro_rules! metric_name {
    ($interface:literal, $name:literal) => {{
        const NAME: $crate::name::MetricName = $crate::name::MetricName::constant(
            concat!(::atomos_namespace::reverse_domain!($interface), ".", $name),
            ::atomos_namespace::reverse_domain!($interface),
        );
        NAME
    }};
}

/// A field's name, checked as the program is compiled.
///
/// ```
/// const CLASS: atomos_metrics::name::LabelName = atomos_metrics::label_name!("class");
/// assert_eq!(CLASS.as_str(), "class");
/// ```
///
/// A field the receiver sets itself does not compile:
///
/// ```compile_fail
/// const BAD: atomos_metrics::name::LabelName = atomos_metrics::label_name!("machine");
/// ```
#[macro_export]
macro_rules! label_name {
    ($name:literal) => {{
        const NAME: $crate::name::LabelName = $crate::name::LabelName::constant($name);
        NAME
    }};
}

#[cfg(test)]
mod tests {
    use super::{Error, LONGEST, LabelName, MetricName, RESERVED, declared, is_interface};

    /// Partition of a family's name against its interface: under it with
    /// one member or more (systemd 263's `FirmwareTimestamp.Realtime`
    /// among them); the interface alone, another interface's, a prefix
    /// that is not at a dot, and an interface of one part, not.
    #[test]
    fn a_family_lies_under_its_provider_s_interface() {
        for name in [
            "io.systemd.Manager.UnitsTotal",
            "io.systemd.Manager.FirmwareTimestamp.Realtime",
            "io.systemd.Manager.units_2",
        ] {
            let read = MetricName::read("io.systemd.Manager", name);
            assert_eq!(read.as_ref().map(MetricName::as_str), Ok(name));
            assert_eq!(
                read.as_ref().map(MetricName::interface),
                Ok("io.systemd.Manager")
            );
        }
        for (interface, name, refused) in [
            ("io.systemd.Manager", "io.systemd.Manager", Error::Unplaced),
            ("io.systemd.Manager", "io.systemd.Manager.", Error::Unplaced),
            (
                "io.systemd.Manager",
                "io.systemd.Network.Up",
                Error::Unplaced,
            ),
            (
                "io.systemd.Manager",
                "io.systemd.ManagerX.Up",
                Error::Unplaced,
            ),
            ("io", "io.Up", Error::Unplaced),
            (
                "io.systemd.Manager",
                "io.systemd.Manager.Up..Down",
                Error::Empty,
            ),
            (
                "io.systemd.Manager",
                "io.systemd.Manager.9lives",
                Error::Initial { found: '9' },
            ),
            (
                "io.systemd.Manager",
                "io.systemd.Manager.Up-Down",
                Error::Character { found: '-', at: 21 },
            ),
            (
                "io.systemd-.Manager",
                "io.systemd-.Manager.Up",
                Error::Character { found: '-', at: 10 },
            ),
            ("io..Manager", "io..Manager.Up", Error::Empty),
        ] {
            assert_eq!(MetricName::read(interface, name), Err(refused), "{name}");
        }
    }

    /// Boundary of a name's length: [`LONGEST`] bytes read, one more not.
    #[test]
    fn a_name_is_at_most_its_longest() {
        let interface = "de.ts13.atomos.Example";
        let longest = format!("{interface}.{}", "a".repeat(LONGEST - interface.len() - 1));
        assert!(MetricName::read(interface, &longest).is_ok());
        assert_eq!(
            MetricName::read(interface, &format!("{longest}a")),
            Err(Error::Long)
        );
        assert!(LabelName::read(&"a".repeat(LONGEST)).is_ok());
        assert_eq!(LabelName::read(&"a".repeat(LONGEST + 1)), Err(Error::Long));
        assert!(!is_interface(&format!("io.{}", "a".repeat(LONGEST))));
        assert!(is_interface("io.systemd.Manager"));
        assert!(!is_interface("io"));
    }

    /// Partition of a field's name: a letter, then letters, digits and
    /// underscores, and none the receiver sets itself.
    #[test]
    fn a_field_s_name_is_one_atomos_reads_and_not_the_receiver_s() {
        for name in ["state", "sub_state", "a9"] {
            assert_eq!(LabelName::read(name).map(|name| name.0), Ok(name.into()));
        }
        for (name, refused) in [
            ("", Error::Empty),
            ("_a", Error::Initial { found: '_' }),
            ("a-b", Error::Character { found: '-', at: 1 }),
            ("a.b", Error::Character { found: '.', at: 1 }),
            (
                "a\u{e9}",
                Error::Character {
                    found: '\u{c3}',
                    at: 1,
                },
            ),
        ] {
            assert_eq!(LabelName::read(name), Err(refused), "{name:?}");
        }
        assert_eq!(super::BOUND.as_str(), "le");
        for reserved in RESERVED {
            assert_eq!(LabelName::read(reserved), Err(Error::Reserved(reserved)));
        }
    }

    /// The constructors the macros call panic at a name that is none --
    /// which the macros turn into a compiler's error (their doc tests).
    #[test]
    fn a_constant_that_is_no_name_is_refused() {
        assert!(std::panic::catch_unwind(|| MetricName::constant("io.a.9", "io.a")).is_err());
        assert!(std::panic::catch_unwind(|| MetricName::constant("io.b.X", "io.a")).is_err());
        assert!(std::panic::catch_unwind(|| LabelName::constant("site")).is_err());
        assert_eq!(MetricName::constant("io.a.X", "io.a").as_str(), "io.a.X");
        for (name, member) in [
            ("io.a.H.Bucket", "Bucket"),
            ("io.a.H.Count", "Count"),
            ("io.a.Sum", "Sum"),
        ] {
            assert!(std::panic::catch_unwind(|| MetricName::constant(name, "io.a")).is_err());
            assert_eq!(
                declared(name.as_bytes(), b"io.a"),
                Err(Error::Member(member))
            );
            assert!(MetricName::read("io.a", name).is_ok());
            assert_ne!(atomos_error::said(&Error::Member(member)), "");
        }
        for unlike in ["io.a.Counts", "io.a.H.Bucket.X", "io.a.BucketCount"] {
            assert_eq!(declared(unlike.as_bytes(), b"io.a"), Ok(()));
        }
        // A name's length, a constant's and a read one's.
        assert_eq!(MetricName::constant("io.a.X", "io.a").len(), 6);
        assert_eq!(
            MetricName::read("io.a", "io.a.XY").map(|name| name.len()),
            Ok(7)
        );
        assert_eq!(LabelName::constant("class").as_str(), "class");
    }
}
