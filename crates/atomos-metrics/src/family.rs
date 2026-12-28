// SPDX-License-Identifier: Apache-2.0

//! A metric family as `io.systemd.Metrics` describes one (systemd 263,
//! `Describe`): a name, a description and a type -- and its metrics, as
//! `List` gives them: each an object and fields, unique within the family,
//! and its value. Three of the interface's four types are read and
//! written, and a histogram, which the interface carries as three counter
//! families (`crate::wire`), each in a form that cannot hold what the type
//! refuses:
//!
//! | Type | Its values | Held by |
//! | --- | --- | --- |
//! | counter | a total, never negative | [`Total`] |
//! | gauge | any finite number | [`Number`] |
//! | string | a text | `String` |
//! | histogram | a count a bucket, and the observations' sum | [`crate::histogram::Distribution`] |
//!
//! The fourth, `object` -- an arbitrary JSON object -- has no metric
//! OpenTelemetry carries, and is read as unshipped (`crate::wire`). A
//! family's metrics are a map from their [`Subject`]: two metrics of one
//! subject cannot be written down. A family of numbers says what they
//! measure, where its declaration names it: a [`Measure`], which
//! `io.systemd.Metrics` does not carry -- the shipper writes it as the
//! metric's unit where it knows the family's.

use std::collections::BTreeMap;

use atomos_catalogue::runtime::Measure;

use crate::histogram::Distribution;
use crate::name::{LabelName, MetricName};

/// A value: an integer of 64 bits, or a finite floating-point number --
/// JSON has no other. Two are equal where they are the same kind and the
/// same bits, so that a value read back is the value written, bit for bit.
#[derive(Debug, Clone, Copy)]
pub struct Number(Repr);

#[derive(Debug, Clone, Copy)]
enum Repr {
    Integer(i64),
    Real(f64),
}

impl PartialEq for Number {
    fn eq(&self, other: &Self) -> bool {
        match (self.0, other.0) {
            (Repr::Integer(left), Repr::Integer(right)) => left == right,
            (Repr::Real(left), Repr::Real(right)) => left.to_bits() == right.to_bits(),
            _ => false,
        }
    }
}

impl Eq for Number {}

impl From<bool> for Number {
    /// A state: 1 true, 0 false.
    fn from(state: bool) -> Self {
        Self(Repr::Integer(i64::from(state)))
    }
}

impl From<u32> for Number {
    fn from(count: u32) -> Self {
        Self(Repr::Integer(i64::from(count)))
    }
}

impl From<i64> for Number {
    fn from(value: i64) -> Self {
        Self(Repr::Integer(value))
    }
}

impl Number {
    /// `value`, where it is finite.
    #[must_use]
    pub fn real(value: f64) -> Option<Self> {
        value.is_finite().then_some(Self(Repr::Real(value)))
    }

    /// A count or a size of any width: the integer where it is one of 64
    /// bits, and the nearest floating-point number above that -- the count
    /// of addresses an IPv6 prefix holds can be 2^64 and more, and systemd
    /// says an unsigned 64-bit count.
    #[must_use]
    pub fn whole(value: u128) -> Self {
        i64::try_from(value).map_or_else(
            |_| {
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "beyond 2^63 a value is carried as a float by OpenTelemetry's double"
                )]
                let real = value as f64;
                Self(Repr::Real(real))
            },
            |integer| Self(Repr::Integer(integer)),
        )
    }

    /// The integer, where it is one.
    #[must_use]
    pub fn integer(self) -> Option<i64> {
        match self.0 {
            Repr::Integer(value) => Some(value),
            Repr::Real(_) => None,
        }
    }

    /// The floating-point number, where it is one.
    #[must_use]
    pub fn float(self) -> Option<f64> {
        match self.0 {
            Repr::Real(value) => Some(value),
            Repr::Integer(_) => None,
        }
    }

    /// The number as a double: an integer of 2^53 or more to the nearest
    /// one, as OpenTelemetry's sum of a histogram is a double.
    #[must_use]
    pub fn nearest(self) -> f64 {
        match self.0 {
            #[expect(
                clippy::cast_precision_loss,
                reason = "a double is what the number is carried as"
            )]
            Repr::Integer(value) => value as f64,
            Repr::Real(value) => value,
        }
    }

    /// Whether it is below zero.
    #[must_use]
    pub fn is_negative(self) -> bool {
        match self.0 {
            Repr::Integer(value) => value < 0,
            Repr::Real(value) => value < 0.0,
        }
    }
}

/// A counter's total: a number never negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Total(Number);

impl Total {
    /// `number` as a total, where it may be one.
    #[must_use]
    pub fn new(number: Number) -> Option<Self> {
        (!number.is_negative()).then_some(Self(number))
    }

    /// A count as a total: as [`Number::whole`] gives it, never negative.
    #[must_use]
    pub fn count(count: u128) -> Self {
        Self(Number::whole(count))
    }

    /// The number.
    #[must_use]
    pub fn number(self) -> Number {
        self.0
    }
}

/// A metric's fields: each name once, its value any text but the empty one
/// -- a field whose value is empty is no field, as OpenTelemetry's
/// attributes and the receiver's series take it, so that two subjects apart
/// only by one are one subject everywhere. In the order of their names,
/// which is the order they are written in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LabelSet(BTreeMap<LabelName, String>);

impl LabelSet {
    /// The empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The set with `name` said as `value`, in place of what it said; an
    /// empty `value` takes `name` out.
    #[must_use]
    pub fn with(mut self, name: LabelName, value: impl Into<String>) -> Self {
        let value = value.into();
        if value.is_empty() {
            self.0.remove(&name);
        } else {
            self.0.insert(name, value);
        }
        self
    }

    /// The value of `name`, taken out of the set, where it is there.
    pub(crate) fn taken(&mut self, name: &LabelName) -> Option<String> {
        self.0.remove(name)
    }

    /// Its fields, in the order of their names.
    pub fn iter(&self) -> impl Iterator<Item = (&LabelName, &str)> {
        self.0.iter().map(|(name, value)| (name, value.as_str()))
    }

    /// Whether it has no field.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromIterator<(LabelName, String)> for LabelSet {
    fn from_iter<T: IntoIterator<Item = (LabelName, String)>>(iter: T) -> Self {
        iter.into_iter()
            .fold(Self::new(), |set, (name, value)| set.with(name, value))
    }
}

/// What one metric of a family is of: the object -- a unit, a process, a
/// device, as systemd names one -- where it has one, and its fields.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Subject {
    /// The object, where the metric has one.
    pub object: Option<String>,
    /// Its fields.
    pub labels: LabelSet,
}

impl From<LabelSet> for Subject {
    /// The metric of no object, of `labels`.
    fn from(labels: LabelSet) -> Self {
        Self {
            object: None,
            labels,
        }
    }
}

/// A family's metrics, by its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Points {
    /// A counter's totals.
    Counter(BTreeMap<Subject, Total>),
    /// A gauge's values.
    Gauge(BTreeMap<Subject, Number>),
    /// A string's texts.
    Text(BTreeMap<Subject, String>),
    /// A histogram's readings.
    Histogram(BTreeMap<Subject, Distribution>),
}

impl Points {
    /// The type's name, as `io.systemd.Metrics` says it
    /// (`MetricFamilyType`), and `histogram` for a histogram, which the
    /// interface carries as counters.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Counter(_) => "counter",
            Self::Gauge(_) => "gauge",
            Self::Text(_) => "string",
            Self::Histogram(_) => "histogram",
        }
    }

    /// How many metrics the family has: of a histogram, how many subjects.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Counter(points) => points.len(),
            Self::Gauge(points) => points.len(),
            Self::Text(points) => points.len(),
            Self::Histogram(points) => points.len(),
        }
    }

    /// Whether the family has none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A metric family: its name, what it is, what its numbers measure where
/// that is known, and its metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Family {
    name: MetricName,
    description: String,
    measure: Option<Measure>,
    points: Points,
}

impl Family {
    /// A counter.
    #[must_use]
    pub fn counter(
        name: MetricName,
        description: impl Into<String>,
        totals: BTreeMap<Subject, Total>,
    ) -> Self {
        Self::of(name, description, Points::Counter(totals))
    }

    /// A gauge.
    #[must_use]
    pub fn gauge(
        name: MetricName,
        description: impl Into<String>,
        values: BTreeMap<Subject, Number>,
    ) -> Self {
        Self::of(name, description, Points::Gauge(values))
    }

    /// A string: a state, a version, said as text.
    #[must_use]
    pub fn text(
        name: MetricName,
        description: impl Into<String>,
        texts: BTreeMap<Subject, String>,
    ) -> Self {
        Self::of(name, description, Points::Text(texts))
    }

    /// A family of `points`, of which a histogram's are made by its
    /// declaration ([`crate::histogram::Histogram::family`]) and by the
    /// reader of its families.
    #[must_use]
    pub(crate) fn of(name: MetricName, description: impl Into<String>, points: Points) -> Self {
        Self {
            name,
            description: description.into(),
            measure: None,
            points,
        }
    }

    /// The family, its numbers of `measure`: a count of events, seconds,
    /// bytes. A string's family keeps none: its points are texts, shipped
    /// as a gauge of 1, and measure nothing.
    #[must_use]
    pub fn measured(self, measure: Measure) -> Self {
        let measure = match self.points {
            Points::Text(_) => None,
            Points::Counter(_) | Points::Gauge(_) | Points::Histogram(_) => Some(measure),
        };
        Self { measure, ..self }
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &MetricName {
        &self.name
    }

    /// What it is.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    /// What its numbers measure, where that is known.
    #[must_use]
    pub fn measure(&self) -> Option<Measure> {
        self.measure
    }

    /// Its metrics.
    #[must_use]
    pub fn points(&self) -> &Points {
        &self.points
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_catalogue::runtime::{Bytes, Measure};

    use super::{Family, LabelSet, Number, Points, Subject, Total};
    use crate::{label_name, metric_name};

    /// Partition of a value: an integer; a finite float, -0.0 apart from
    /// 0.0; no NaN, no infinity -- JSON carries none; a count beyond 64
    /// bits the nearest float.
    #[test]
    fn a_number_is_finite_and_equal_by_its_bits() {
        assert_eq!(Number::from(7_i64).integer(), Some(7));
        assert_eq!(Number::real(0.5).and_then(Number::float), Some(0.5));
        assert_ne!(Number::real(0.0), Number::real(-0.0));
        assert_ne!(Number::real(1.0), Some(Number::from(1_i64)));
        for refused in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(Number::real(refused), None);
        }
        assert_eq!(
            Number::whole(u128::from(u64::MAX >> 1)).integer(),
            Some(i64::MAX)
        );
        assert_eq!(
            Number::whole(u128::from(u64::MAX)).float(),
            Some(18_446_744_073_709_551_615.0)
        );
        assert_eq!(Number::from(true), Number::from(1_u32));
        assert_eq!(Number::from(false).integer(), Some(0));
    }

    /// Verifies: REQ-OBSERVE-381. Technique: partition. Oracle:
    /// specification -- a family says no measure until its declaration
    /// names one, and a string's family none at all; a number is a double,
    /// an integer to the nearest one.
    #[test]
    fn a_family_says_the_measure_its_declaration_names() {
        let family = Family::gauge(metric_name!("Example", "Size"), "", BTreeMap::new());
        assert_eq!(family.measure(), None);
        let measured = family.measured(Measure::Bytes(Bytes::Memory));
        assert_eq!(measured.measure(), Some(Measure::Bytes(Bytes::Memory)));
        assert_eq!(measured.name().as_str(), "de.ts13.atomos.Example.Size");
        let counted = Family::counter(metric_name!("Example", "Pushes"), "", BTreeMap::new());
        assert_eq!(
            counted.measured(Measure::Count).measure(),
            Some(Measure::Count)
        );
        let text = Family::text(metric_name!("Example", "State"), "", BTreeMap::new());
        assert_eq!(text.measured(Measure::Count).measure(), None);
        assert_eq!(Number::from(3_i64).nearest().to_bits(), 3.0_f64.to_bits());
        assert_eq!(
            Number::from(i64::MAX).nearest().to_bits(),
            9.223_372_036_854_776e18_f64.to_bits()
        );
        assert_eq!(Number::real(-0.5).map(Number::nearest), Some(-0.5));
    }

    /// Partition of a total: zero and above; below zero, not.
    #[test]
    fn a_total_is_never_negative() {
        assert!(Total::new(Number::from(0_i64)).is_some());
        assert!(Total::new(Number::from(-1_i64)).is_none());
        assert!(Total::new(Number::real(-0.5).unwrap_or(Number::from(-1_i64))).is_none());
        assert_eq!(Total::count(3).number(), Number::from(3_i64));
    }

    /// A family of each type says its type as the interface does, and
    /// keeps one metric a subject.
    #[test]
    fn a_family_keeps_one_metric_a_subject() {
        let name = metric_name!("Example", "State");
        let one = Subject::from(LabelSet::new().with(label_name!("class"), "a"));
        let other = Subject {
            object: Some("a.service".to_owned()),
            labels: one.labels.clone(),
        };
        let texts = BTreeMap::from([(one.clone(), "x".to_owned()), (other, "y".to_owned())]);
        let family = Family::text(name.clone(), "A state", texts);
        assert_eq!(family.points().type_name(), "string");
        assert_eq!(family.points().len(), 2);
        assert_eq!(family.description(), "A state");
        assert_eq!(family.name(), &name);
        let counter = Family::counter(name.clone(), "", BTreeMap::new());
        assert_eq!(counter.points().type_name(), "counter");
        assert!(counter.points().is_empty());
        assert_eq!(
            Family::gauge(name, "", BTreeMap::from([(one, Number::from(1_u32))]))
                .points()
                .type_name(),
            "gauge"
        );
        // An empty value is no field, made either way: one subject.
        let class = label_name!("class");
        assert_eq!(
            LabelSet::new()
                .with(class.clone(), "a")
                .with(class.clone(), ""),
            LabelSet::new()
        );
        assert_eq!(
            [
                (class.clone(), String::new()),
                (label_name!("kind"), "b".to_owned())
            ]
            .into_iter()
            .collect::<LabelSet>(),
            LabelSet::new().with(label_name!("kind"), "b")
        );
        assert!(matches!(
            Family::of(
                metric_name!("Example", "X"),
                "",
                Points::Gauge(BTreeMap::new())
            )
            .points(),
            Points::Gauge(_)
        ));
        let set: LabelSet = [
            (label_name!("b"), "2".to_owned()),
            (label_name!("a"), "1".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            set.iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(!set.is_empty());
        assert!(LabelSet::new().is_empty());
    }
}
