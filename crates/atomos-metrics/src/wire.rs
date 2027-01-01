// SPDX-License-Identifier: Apache-2.0

//! `io.systemd.Metrics` as its replies carry families (systemd 263,
//! `src/shared/varlink-io.systemd.Metrics.c`; [`DESCRIPTION`]): `Describe`
//! answers one reply a family -- `name`, `description`, `type` -- and
//! `List` one a metric -- `name`, `object` where it has one, `fields` where
//! it has any, `value` -- each reply but the last continued; a provider with
//! nothing answers `NoSuchMetric` alone.
//!
//! [`described`] and [`listed`] write those replies' parameters; [`read`]
//! reads them back as families, held to what the interface says and to
//! atomos's names ([`crate::name`]), and bounded ([`METRICS`], [`TEXT`]):
//! a reading is untrusted input. A field the interface does not define is
//! refused, not passed over: the interface is experimental in systemd 263,
//! and a version that changes it is to be noticed, not half read.
//!
//! The interface has no histogram and no unit (decision 0324 as amended on
//! 2026-12-27). A histogram `X` is written as three counter families, as
//! Prometheus's text writes one: `X.Bucket`, a metric a bucket of each
//! subject, its bound the field `le` -- the observations at or below it,
//! `+Inf` all of them -- `X.Count`, how many there were, and `X.Sum`,
//! their sum; [`read`] reads the three back as one family where all three
//! are described as counters, and refuses them where they are no
//! histogram. The members `Bucket`, `Count` and `Sum` of one name are a
//! histogram's. A family's [`crate::Family::measure`] is not carried: a
//! family read has none.

use std::collections::BTreeMap;

use atomos_json::{Map, Number as JsonNumber, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_varlink::message::Reply;
use atomos_varlink::service::Interface;

use crate::family::{Family, LabelSet, Number, Points, Subject, Total};
use crate::histogram::{self, BUCKET, Bounds, COUNT, Distribution, SUM};
use crate::name::{self, BOUND, LabelName, MetricName};
use crate::text::{bound, float};

/// The interface, systemd's (decision 0319's standard `io.systemd`): its
/// name, and its description, as systemd 263 (tag `v263`, commit
/// 43cffb16c8aa4da3a4511c8636e3ec925fab15c3) formats it for
/// `GetInterfaceDescription` -- the form atomos's providers answer, and
/// the one atomos reads.
pub const DEFINITION: Interface = Interface::new(
    ReverseDomainName::standard(Standard::Systemd, "io.systemd.Metrics"),
    include_str!("../data/io.systemd.Metrics.varlink"),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// The method that lists a provider's metrics.
pub const LIST: &str = "io.systemd.Metrics.List";

/// The method that describes its families.
pub const DESCRIBE: &str = "io.systemd.Metrics.Describe";

/// The error a provider with nothing to say answers.
pub const NO_SUCH_METRIC: &str = "io.systemd.Metrics.NoSuchMetric";

/// The most metrics, and the most families, one provider's reading holds:
/// systemd-report's own bound a source (`METRICS_PER_SOURCE_MAX`).
pub const METRICS: usize = 16384;

/// The longest text a reading holds, in bytes: a description, an object, a
/// field's value, a string's value.
pub const TEXT: usize = 4096;

atomos_error::error! {
    /// Why replies are no reading atomos reads.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Problem {
        /// A name that is none.
        #[error("{name:?} is no name atomos reads")]
        Name {
            /// What was said, cut to [`TEXT`].
            name: String,
            /// Why.
            #[source]
            why: name::Error,
        },
        /// A reply's parameter missing, or of another type than the
        /// interface's.
        #[error("a reply's {field} is not {expected}")]
        Mistyped {
            /// The parameter.
            field: &'static str,
            /// What it must be.
            expected: &'static str,
        },
        /// A parameter the interface does not define.
        #[error("a reply has {0:?}, which io.systemd.Metrics does not define")]
        Unknown(String),
        /// A type the interface does not define.
        #[error("{name} is of the type {found:?}, which io.systemd.Metrics does not define")]
        Type {
            /// The family.
            name: String,
            /// What it said.
            found: String,
        },
        /// A family described twice.
        #[error("{0} is described twice")]
        DescribedTwice(String),
        /// A metric of a family not described.
        #[error("{0} is listed and not described")]
        Undescribed(String),
        /// Two metrics of one family with one object and the same fields.
        #[error("{0} has two metrics of one object and fields")]
        Twice(String),
        /// A value that is not its family's type's.
        #[error("a value of {0} is not of its family's type")]
        Value(String),
        /// A counter's value below zero.
        #[error("a total of {0} is below zero")]
        Negative(String),
        /// A text longer than [`TEXT`].
        #[error("a text of {0} is longer than {TEXT} bytes")]
        Long(String),
        /// More than [`METRICS`] replies.
        #[error("more than {METRICS} replies")]
        Many,
        /// A reply after the last one.
        #[error("a reply came after the last one")]
        AfterEnd,
        /// An error answered in place of the replies.
        #[error("the provider answered the error {0}")]
        Failed(String),
        /// A histogram's three families that are no histogram.
        #[error("{name} is no histogram: {why}")]
        Histogram {
            /// The histogram's name.
            name: String,
            /// Why.
            why: Unfolded,
        },
    }
}

atomos_error::error! {
    /// Why a histogram's three families are no histogram.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unfolded {
        /// A bucket without the field `le`, or with one that is no bound as
        /// [`listed`] writes one: `+Inf`, or a finite number in the shortest
        /// form that reads back as it, as Prometheus's writers spell it.
        #[error("a bucket has no bound written as a bound is written")]
        Bound,
        /// A subject with no bucket beyond every bound (`le="+Inf"`).
        #[error("a subject has no bucket beyond every bound")]
        Beyond,
        /// A subject's bounds that are no histogram's.
        #[error("a subject's bounds are no histogram's: {0}")]
        Bounds(histogram::Problem),
        /// A subject with buckets and without a count or a sum, or the other
        /// way.
        #[error("a subject lacks its buckets, its count or its sum")]
        Unmatched,
        /// A bucket counting fewer than the one below it, or a count other
        /// than the last bucket's.
        #[error("its buckets do not add up to its count")]
        Unsummed,
        /// A count that is not whole, or more than 2^63 - 1.
        #[error("a count is not a whole number of observations")]
        Fractional,
    }
}

/// A provider's families, read: those that are shipped, and the names of
/// those that are not -- of the type `object`, which OpenTelemetry has no
/// metric for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Read {
    /// The families.
    pub families: Vec<Family>,
    /// The families not shipped.
    pub unshipped: Vec<MetricName>,
}

/// The replies to one call as they come: their parameters, and whether
/// the last came.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Replies {
    /// Each reply's parameters, in order.
    pub parameters: Vec<Map<String, Value>>,
    /// Whether the last came.
    pub ended: bool,
}

impl Replies {
    /// `reply` taken: whether it is the last.
    ///
    /// # Errors
    ///
    /// [`Problem::Failed`] where it is an error other than the empty
    /// answer, [`Problem::AfterEnd`], [`Problem::Many`].
    pub fn took(&mut self, reply: Reply) -> Result<bool, Problem> {
        if self.ended {
            return Err(Problem::AfterEnd);
        }
        if let Some(error) = reply.error {
            if error == NO_SUCH_METRIC && self.parameters.is_empty() {
                self.ended = true;
                return Ok(true);
            }
            return Err(Problem::Failed(cut(&error)));
        }
        if self.parameters.len() == METRICS {
            return Err(Problem::Many);
        }
        self.parameters.push(reply.parameters);
        self.ended = !reply.continues;
        Ok(self.ended)
    }
}

/// The name of the member `member` of the family `name`: a histogram's
/// buckets', count's or sum's.
fn member(name: &MetricName, member: &str) -> String {
    format!("{}.{member}", name.as_str())
}

/// `families` as `Describe` answers them, one reply's parameters a family,
/// a histogram's three.
#[must_use]
pub fn described(families: &[Family]) -> Vec<Map<String, Value>> {
    let mut replies = Vec::new();
    for family in families {
        let mut push = |name: String, description: String, kind: &str| {
            let mut parameters = Map::new();
            parameters.insert("name".to_owned(), name.into());
            parameters.insert("description".to_owned(), description.into());
            parameters.insert("type".to_owned(), kind.into());
            replies.push(parameters);
        };
        let name = family.name();
        if let Points::Histogram(_) = family.points() {
            push(
                member(name, BUCKET),
                family.description().to_owned(),
                "counter",
            );
            push(
                member(name, COUNT),
                format!(
                    "How many observations the histogram {} counted",
                    name.as_str()
                ),
                "counter",
            );
            push(
                member(name, SUM),
                format!(
                    "The sum of the observations the histogram {} counted",
                    name.as_str()
                ),
                "counter",
            );
        } else {
            push(
                name.as_str().to_owned(),
                family.description().to_owned(),
                family.points().type_name(),
            );
        }
    }
    replies
}

/// One `List` reply's parameters: the metric of `subject` in the family
/// `name`, of `value`, and the bound of a histogram's bucket where it is
/// one.
fn metric(name: &str, subject: &Subject, bound: Option<&str>, value: Value) -> Map<String, Value> {
    let mut parameters = Map::new();
    parameters.insert("name".to_owned(), name.into());
    if let Some(object) = &subject.object {
        parameters.insert("object".to_owned(), object.as_str().into());
    }
    if !subject.labels.is_empty() || bound.is_some() {
        let fields: Map<String, Value> = subject
            .labels
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.into()))
            .chain(bound.map(|bound| (BOUND.as_str().to_owned(), bound.into())))
            .collect();
        parameters.insert("fields".to_owned(), Value::Object(fields));
    }
    parameters.insert("value".to_owned(), value);
    parameters
}

/// `families` as `List` answers them, one reply's parameters a metric: of
/// a histogram, each bucket of each subject, then each subject's count,
/// then each subject's sum.
#[must_use]
pub fn listed(families: &[Family]) -> Vec<Map<String, Value>> {
    let mut replies = Vec::new();
    for family in families {
        let name = family.name().as_str();
        match family.points() {
            Points::Counter(totals) => {
                for (subject, total) in totals {
                    replies.push(metric(name, subject, None, number(total.number())));
                }
            }
            Points::Gauge(values) => {
                for (subject, value) in values {
                    replies.push(metric(name, subject, None, number(*value)));
                }
            }
            Points::Text(texts) => {
                for (subject, text) in texts {
                    replies.push(metric(name, subject, None, text.as_str().into()));
                }
            }
            Points::Histogram(readings) => {
                let buckets = member(family.name(), BUCKET);
                for (subject, reading) in readings {
                    for (limit, below) in reading.buckets() {
                        let limit = bound(limit);
                        replies.push(metric(&buckets, subject, Some(&limit), below.into()));
                    }
                }
                let count = member(family.name(), COUNT);
                for (subject, reading) in readings {
                    replies.push(metric(&count, subject, None, reading.count().into()));
                }
                let sum = member(family.name(), SUM);
                for (subject, reading) in readings {
                    replies.push(metric(&sum, subject, None, number(reading.sum().number())));
                }
            }
        }
    }
    replies
}

/// A value as JSON says it: an integer, or a float -- which is finite, as
/// [`Number::real`] makes it, and so a JSON number.
fn number(number: Number) -> Value {
    number.integer().map_or_else(
        || {
            number
                .float()
                .and_then(JsonNumber::from_f64)
                .map_or(Value::Null, Value::Number)
        },
        Value::from,
    )
}

/// `parameters` as the replies to one call: each continued but the last,
/// and `NoSuchMetric` alone where there are none, as systemd's providers
/// answer.
#[must_use]
pub fn replies(parameters: Vec<Map<String, Value>>) -> Vec<Reply> {
    if parameters.is_empty() {
        return vec![Reply::failed(NO_SUCH_METRIC, Map::new())];
    }
    let last = parameters.len() - 1;
    parameters
        .into_iter()
        .enumerate()
        .map(|(index, parameters)| Reply {
            parameters,
            continues: index != last,
            error: None,
        })
        .collect()
}

/// `text` cut to [`TEXT`] bytes at a character's boundary, for a problem's
/// words.
fn cut(text: &str) -> String {
    text[..text.floor_char_boundary(TEXT)].to_owned()
}

/// The string `field` of `parameters`, bounded.
fn text<'a>(
    parameters: &'a Map<String, Value>,
    field: &'static str,
    of: &str,
) -> Result<&'a str, Problem> {
    match parameters.get(field) {
        Some(Value::String(text)) if text.len() > TEXT => Err(Problem::Long(cut(of))),
        Some(Value::String(text)) => Ok(text),
        _ => Err(Problem::Mistyped {
            field,
            expected: "a string",
        }),
    }
}

/// Refuses a parameter of `parameters` that is not among `known`.
fn known(parameters: &Map<String, Value>, known: &[&str]) -> Result<(), Problem> {
    match parameters
        .keys()
        .find(|field| !known.contains(&field.as_str()))
    {
        Some(field) => Err(Problem::Unknown(cut(field))),
        None => Ok(()),
    }
}

/// A family's name read under `interface`.
fn name(interface: &str, name: &str) -> Result<MetricName, Problem> {
    MetricName::read(interface, name).map_err(|why| Problem::Name {
        name: cut(name),
        why,
    })
}

/// A family's metrics, as they are gathered.
struct Gathered {
    name: MetricName,
    description: String,
    points: Option<Listed>,
}

/// The metrics of a family of one of the interface's types but `object`,
/// as they are listed.
enum Listed {
    Counter(BTreeMap<Subject, Total>),
    Gauge(BTreeMap<Subject, Number>),
    Text(BTreeMap<Subject, String>),
}

impl From<Listed> for Points {
    fn from(listed: Listed) -> Self {
        match listed {
            Listed::Counter(totals) => Self::Counter(totals),
            Listed::Gauge(values) => Self::Gauge(values),
            Listed::Text(texts) => Self::Text(texts),
        }
    }
}

/// One `List` reply's subject: where it is a histogram's bucket
/// (`bounded`), its field `le` among its fields.
fn subject(parameters: &Map<String, Value>, of: &str, bounded: bool) -> Result<Subject, Problem> {
    let object = match parameters.get("object") {
        None | Some(Value::Null) => None,
        Some(_) => Some(text(parameters, "object", of)?.to_owned()),
    };
    let labels = match parameters.get("fields") {
        None | Some(Value::Null) => LabelSet::new(),
        Some(Value::Object(fields)) => {
            let mut labels = LabelSet::new();
            for (field, value) in fields {
                let label = if bounded && field == BOUND.as_str() {
                    BOUND
                } else {
                    LabelName::read(field).map_err(|why| Problem::Name {
                        name: cut(field),
                        why,
                    })?
                };
                let Value::String(value) = value else {
                    return Err(Problem::Mistyped {
                        field: "fields",
                        expected: "an object of strings",
                    });
                };
                if value.len() > TEXT {
                    return Err(Problem::Long(cut(of)));
                }
                labels = labels.with(label, value.as_str());
            }
            labels
        }
        Some(_) => {
            return Err(Problem::Mistyped {
                field: "fields",
                expected: "an object",
            });
        }
    };
    Ok(Subject { object, labels })
}

/// A number as JSON said it: an integer of 64 bits signed, an unsigned
/// one above them (systemd says counts unsigned) to the nearest float, or
/// a float.
fn read_number(value: &Value) -> Option<Number> {
    let Value::Number(number) = value else {
        return None;
    };
    number
        .as_i64()
        .map(Number::from)
        .or_else(|| {
            number
                .as_u64()
                .map(|value| Number::whole(u128::from(value)))
        })
        .or_else(|| number.as_f64().and_then(Number::real))
}

/// The families of the provider of `interface`, from the parameters of its
/// replies to `Describe` and to `List`.
///
/// # Errors
///
/// [`Problem`], at the first reply that is not one atomos reads.
pub fn read(
    interface: &str,
    described: &[Map<String, Value>],
    listed: &[Map<String, Value>],
) -> Result<Read, Problem> {
    if described.len() > METRICS || listed.len() > METRICS {
        return Err(Problem::Many);
    }
    // Each family described, by its place among those gathered.
    let mut places: BTreeMap<MetricName, usize> = BTreeMap::new();
    let mut gathered: Vec<Gathered> = Vec::new();
    let mut unshipped = Vec::new();
    for parameters in described {
        known(parameters, &["name", "description", "type"])?;
        let family = name(interface, text(parameters, "name", "a family's name")?)?;
        let description = text(parameters, "description", family.as_str())?;
        let found = text(parameters, "type", family.as_str())?;
        // An object's family has no points: no metric carries it.
        let points = match found {
            "counter" => Some(Listed::Counter(BTreeMap::new())),
            "gauge" => Some(Listed::Gauge(BTreeMap::new())),
            "string" => Some(Listed::Text(BTreeMap::new())),
            "object" => None,
            other => {
                return Err(Problem::Type {
                    name: family.as_str().to_owned(),
                    found: cut(other),
                });
            }
        };
        if places.contains_key(&family) {
            return Err(Problem::DescribedTwice(family.as_str().to_owned()));
        }
        if points.is_none() {
            unshipped.push(family.clone());
        }
        places.insert(family.clone(), gathered.len());
        gathered.push(Gathered {
            name: family,
            description: description.to_owned(),
            points,
        });
    }
    let mut histograms = histograms(interface, &mut gathered, &places)?;
    // Each histogram's three families, by their places: the histogram's
    // index and the family's among its three.
    let parts: BTreeMap<usize, (usize, usize)> = histograms
        .iter()
        .enumerate()
        .flat_map(|(index, histogram)| {
            histogram
                .places
                .iter()
                .enumerate()
                .map(move |(part, place)| (*place, (index, part)))
        })
        .collect();
    for parameters in listed {
        known(parameters, &["name", "object", "fields", "value"])?;
        let family = name(interface, text(parameters, "name", "a family's name")?)?;
        let Some(&place) = places.get(&family) else {
            return Err(Problem::Undescribed(family.as_str().to_owned()));
        };
        let part = parts.get(&place).copied();
        let totals = part.and_then(|(index, part)| histograms.get_mut(index)?.parts.get_mut(part));
        // Every place a name has is one of a family gathered.
        let points = &mut gathered[place].points;
        // A histogram's buckets carry their bound among their fields.
        let bounded = part.is_some_and(|(_, part)| part == 0);
        if !taken(parameters, family.as_str(), bounded, totals, points)? {
            return Err(Problem::Twice(family.as_str().to_owned()));
        }
    }
    // Each histogram at its buckets' place; its three families gathered
    // nothing.
    let mut folded = BTreeMap::new();
    for histogram in histograms {
        folded.insert(histogram.places[0], fold(histogram)?);
    }
    Ok(Read {
        families: gathered
            .into_iter()
            .enumerate()
            .filter_map(|(place, family)| {
                folded.remove(&place).or_else(|| {
                    family
                        .points
                        .map(|points| Family::of(family.name, family.description, points.into()))
                })
            })
            .collect(),
        unshipped,
    })
}

/// The metric of `parameters`, of the family `of`, taken among the
/// metrics of its histogram's family `totals` where it is one, else among
/// its family's `points`: whether its subject was not there before.
fn taken(
    parameters: &Map<String, Value>,
    of: &str,
    bounded: bool,
    totals: Option<&mut BTreeMap<Subject, Total>>,
    points: &mut Option<Listed>,
) -> Result<bool, Problem> {
    let subject = subject(parameters, of, bounded)?;
    let value = parameters.get("value").ok_or(Problem::Mistyped {
        field: "value",
        expected: "there",
    })?;
    let wrong = || Problem::Value(of.to_owned());
    if let Some(totals) = totals {
        return counted(totals, subject, value, of);
    }
    Ok(match points {
        None => true,
        Some(Listed::Counter(totals)) => counted(totals, subject, value, of)?,
        Some(Listed::Gauge(values)) => values
            .insert(subject, read_number(value).ok_or_else(wrong)?)
            .is_none(),
        Some(Listed::Text(texts)) => {
            let Value::String(text) = value else {
                return Err(wrong());
            };
            if text.len() > TEXT {
                return Err(Problem::Long(of.to_owned()));
            }
            texts.insert(subject, text.clone()).is_none()
        }
    })
}

/// `value`, a counter's total, taken as `subject`'s among `totals`: whether
/// the subject was not there before.
fn counted(
    totals: &mut BTreeMap<Subject, Total>,
    subject: Subject,
    value: &Value,
    of: &str,
) -> Result<bool, Problem> {
    let number = read_number(value).ok_or_else(|| Problem::Value(of.to_owned()))?;
    let total = Total::new(number).ok_or_else(|| Problem::Negative(of.to_owned()))?;
    Ok(totals.insert(subject, total).is_none())
}

/// A histogram among the families described, as its metrics are listed.
struct Folding {
    /// Its name.
    name: MetricName,
    /// What it is: its buckets' description.
    description: String,
    /// The places of its buckets', its count's and its sum's families.
    places: [usize; 3],
    /// Their metrics, in that order.
    parts: [BTreeMap<Subject, Total>; 3],
}

/// The histograms among the families `gathered`, in the order of their
/// buckets' places: every family `X.Bucket` described as a counter where
/// `X.Count` and `X.Sum` are too. Their three families are taken out of
/// `gathered`, which keeps their places. A histogram's name may name no
/// other family.
fn histograms(
    interface: &str,
    gathered: &mut [Gathered],
    places: &BTreeMap<MetricName, usize>,
) -> Result<Vec<Folding>, Problem> {
    let counter = |gathered: &[Gathered], name: &str| {
        let place = *places.get(&MetricName::read(interface, name).ok()?)?;
        matches!(gathered.get(place)?.points, Some(Listed::Counter(_))).then_some(place)
    };
    let mut found = Vec::new();
    for buckets in 0..gathered.len() {
        let Some(name) = gathered[buckets]
            .name
            .as_str()
            .strip_suffix(BUCKET)
            .and_then(|name| name.strip_suffix('.'))
            .and_then(|name| MetricName::read(interface, name).ok())
        else {
            continue;
        };
        let (Some(_), Some(count), Some(sum)) = (
            counter(gathered, gathered[buckets].name.as_str()),
            counter(gathered, &member(&name, COUNT)),
            counter(gathered, &member(&name, SUM)),
        ) else {
            continue;
        };
        if places.contains_key(&name) {
            return Err(Problem::DescribedTwice(name.as_str().to_owned()));
        }
        found.push(Folding {
            name,
            description: gathered[buckets].description.clone(),
            places: [buckets, count, sum],
            parts: Default::default(),
        });
    }
    for histogram in &found {
        for place in histogram.places {
            gathered[place].points = None;
        }
    }
    Ok(found)
}

/// A subject's buckets as they are read: those of a finite bound, each
/// with the observations at or below it, and the count beyond every bound.
#[derive(Default)]
struct Buckets {
    finite: Vec<(f64, u64)>,
    beyond: Option<u64>,
}

/// A bucket's upper bound.
#[derive(Debug, Clone, Copy)]
enum Limit {
    /// A finite bound.
    At(f64),
    /// Beyond every bound: `+Inf`.
    Beyond,
}

/// A bucket's bound as [`listed`] writes it: `+Inf` beyond every bound; a
/// finite number as [`float`] spells it, alone of its spellings.
fn read_bound(text: &str) -> Option<Limit> {
    if text == "+Inf" {
        return Some(Limit::Beyond);
    }
    let bound: f64 = text.parse().ok()?;
    (bound.is_finite() && float(bound) == text).then_some(Limit::At(bound))
}

/// A whole count of observations: a total that is an integer.
fn whole(total: Total) -> Option<u64> {
    u64::try_from(total.number().integer()?).ok()
}

/// The histogram `folding`, from its three families' metrics.
fn fold(folding: Folding) -> Result<Family, Problem> {
    let refused = |why| Problem::Histogram {
        name: folding.name.as_str().to_owned(),
        why,
    };
    let [buckets, counts, sums] = folding.parts;
    // Each subject's buckets: those of a finite bound, by their bound, and
    // the one beyond every bound, each with the observations at or below
    // it.
    let mut subjects: BTreeMap<Subject, Buckets> = BTreeMap::new();
    for (mut subject, total) in buckets {
        let limit = subject
            .labels
            .taken(&BOUND)
            .as_deref()
            .and_then(read_bound)
            .ok_or_else(|| refused(Unfolded::Bound))?;
        let below = whole(total).ok_or_else(|| refused(Unfolded::Fractional))?;
        let buckets = subjects.entry(subject).or_default();
        match limit {
            Limit::At(bound) => buckets.finite.push((bound, below)),
            Limit::Beyond => buckets.beyond = Some(below),
        }
    }
    if !subjects.keys().eq(counts.keys()) || !subjects.keys().eq(sums.keys()) {
        return Err(refused(Unfolded::Unmatched));
    }
    let mut readings = BTreeMap::new();
    let totals = counts.into_values().zip(sums.into_values());
    for ((subject, mut buckets), (count, sum)) in subjects.into_iter().zip(totals) {
        let all = buckets.beyond.ok_or_else(|| refused(Unfolded::Beyond))?;
        if whole(count).ok_or_else(|| refused(Unfolded::Fractional))? != all {
            return Err(refused(Unfolded::Unsummed));
        }
        buckets
            .finite
            .sort_by(|left, right| left.0.total_cmp(&right.0));
        let mut bounds = Vec::with_capacity(buckets.finite.len());
        let mut counted = Vec::with_capacity(buckets.finite.len() + 1);
        let mut below = 0_u64;
        for (bound, at) in buckets
            .finite
            .into_iter()
            .map(|(bound, at)| (Some(bound), at))
            .chain([(None, all)])
        {
            counted.push(
                at.checked_sub(below)
                    .ok_or_else(|| refused(Unfolded::Unsummed))?,
            );
            below = at;
            bounds.extend(bound);
        }
        let bounds = Bounds::new(bounds).map_err(|why| refused(Unfolded::Bounds(why)))?;
        // One count a bucket, adding up to the count of an i64's total.
        readings.insert(subject, Distribution::of(bounds, counted, sum));
    }
    Ok(Family::of(
        folding.name,
        folding.description,
        Points::Histogram(readings),
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_catalogue::runtime::Measure;
    use atomos_json::{Map, Value, json};

    use super::{
        DESCRIPTION, METRICS, NO_SUCH_METRIC, Problem, Read, Replies, TEXT, Unfolded, described,
        listed, read, replies,
    };
    use crate::family::{Family, LabelSet, Number, Points, Subject, Total};
    use crate::histogram::{self, Distribution, Histogram};
    use crate::name::{self, MetricName};
    use crate::{label_name, metric_name};

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(object) => object,
            _ => Map::new(),
        }
    }

    fn families() -> Vec<Family> {
        let class = label_name!("class");
        vec![
            Family::counter(
                metric_name!("Example", "Pushes"),
                "Pushes taken",
                BTreeMap::from([
                    (
                        Subject::from(LabelSet::new().with(class.clone(), "a")),
                        Total::count(3),
                    ),
                    (
                        Subject::from(LabelSet::new().with(class, "b")),
                        Total::count(u128::from(u64::MAX)),
                    ),
                ]),
            ),
            Family::gauge(
                metric_name!("Example", "Ratio"),
                "",
                BTreeMap::from([(
                    Subject::default(),
                    Number::real(-0.25).unwrap_or(Number::from(0_i64)),
                )]),
            ),
            Family::text(
                metric_name!("Example", "State"),
                "The state of each unit",
                BTreeMap::from([(
                    Subject {
                        object: Some("a.service".to_owned()),
                        labels: LabelSet::new(),
                    },
                    "active".to_owned(),
                )]),
            ),
        ]
    }

    /// The pinned description is systemd 263's: the interface, its type,
    /// both methods asking for more, and its error.
    #[test]
    fn the_description_is_systemd_263_s() {
        assert!(DESCRIPTION.starts_with("# Metrics APIs\ninterface io.systemd.Metrics\n"));
        for line in [
            "type MetricFamilyType(",
            "method List() -> (",
            "method Describe() -> (",
            "\tvalue: any\n",
            "error NoSuchMetric()\n",
        ] {
            assert!(DESCRIPTION.contains(line), "{line}");
        }
        assert_eq!(DESCRIPTION.matches("# [Requires 'more' flag]").count(), 2);
    }

    /// What is written reads back as it was.
    #[test]
    fn families_written_read_back_as_they_were() {
        let families = families();
        assert_eq!(
            read(
                "de.ts13.atomos.Example",
                &described(&families),
                &listed(&families)
            ),
            Ok(Read {
                families,
                unshipped: Vec::new(),
            })
        );
    }

    /// The replies as systemd 263's own providers shape them
    /// (`src/core/varlink-metrics.c`): dotted names, an object, string
    /// fields, unsigned counts, strings -- and a family of the type
    /// `object`, read as unshipped.
    #[test]
    fn replies_shaped_as_systemd_s_pid1_says_them_are_read() {
        let described = [
            json!({"name": "io.systemd.Manager.UnitActiveState", "description": "Per unit metric: active state", "type": "string"}),
            json!({"name": "io.systemd.Manager.NRestarts", "description": "Per unit metric: number of restarts", "type": "counter"}),
            json!({"name": "io.systemd.Manager.FirmwareTimestamp.Realtime", "description": "Timestamp", "type": "gauge"}),
            json!({"name": "io.systemd.Manager.Details", "description": "Opaque", "type": "object"}),
        ]
        .map(object);
        let listed = [
            json!({"name": "io.systemd.Manager.UnitActiveState", "object": "dev-hvc0.device", "value": "active"}),
            json!({"name": "io.systemd.Manager.UnitActiveState", "object": "a.service", "fields": {"sub_state": "running"}, "value": "active"}),
            json!({"name": "io.systemd.Manager.NRestarts", "object": "a.service", "value": 18_446_744_073_709_551_615_u64}),
            json!({"name": "io.systemd.Manager.FirmwareTimestamp.Realtime", "value": 1_766_500_000_000_000_u64}),
            json!({"name": "io.systemd.Manager.Details", "value": {"any": ["thing"]}}),
        ]
        .map(object);
        let read = read("io.systemd.Manager", &described, &listed);
        let Ok(Read {
            families,
            unshipped,
        }) = read
        else {
            panic!("{read:?}");
        };
        assert_eq!(
            unshipped,
            [
                MetricName::read("io.systemd.Manager", "io.systemd.Manager.Details")
                    .unwrap_or_else(|_| unreachable!(
                        "Details is a family's name under its interface"
                    ))
            ]
        );
        assert_eq!(
            families
                .iter()
                .map(|family| family.name().as_str())
                .collect::<Vec<_>>(),
            [
                "io.systemd.Manager.UnitActiveState",
                "io.systemd.Manager.NRestarts",
                "io.systemd.Manager.FirmwareTimestamp.Realtime"
            ]
        );
        assert_eq!(
            families
                .iter()
                .map(|family| family.points().len())
                .collect::<Vec<_>>(),
            [2, 1, 1]
        );
    }

    /// Replies that are not a reading, each refused with why: the
    /// interface's types and parameters, atomos's names, the bounds -- a
    /// name past them cut at a character's boundary.
    #[test]
    fn replies_that_are_no_reading_are_refused_with_why() {
        let interface = "de.ts13.atomos.Example";
        let gauge =
            object(json!({"name": "de.ts13.atomos.Example.X", "description": "", "type": "gauge"}));
        let long = "a".repeat(TEXT + 1);
        // A parameter's name of more than TEXT bytes whose last character
        // straddles the bound: said cut at the boundary before it.
        let wide = format!("a{}", "\u{e9}".repeat(TEXT / 2));
        let mut widened = gauge.clone();
        widened.insert(wide.clone(), Value::from(""));
        for (described, listed, refused) in [
            (
                vec![object(
                    json!({"name": "io.other.X.Y", "description": "", "type": "gauge"}),
                )],
                vec![],
                Problem::Name {
                    name: "io.other.X.Y".to_owned(),
                    why: name::Error::Unplaced,
                },
            ),
            (
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "description": "", "type": "histogram"}),
                )],
                vec![],
                Problem::Type {
                    name: "de.ts13.atomos.Example.X".to_owned(),
                    found: "histogram".to_owned(),
                },
            ),
            (
                vec![gauge.clone(), gauge.clone()],
                vec![],
                Problem::DescribedTwice("de.ts13.atomos.Example.X".to_owned()),
            ),
            (
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "description": "", "type": "gauge", "unit": "s"}),
                )],
                vec![],
                Problem::Unknown("unit".to_owned()),
            ),
            (
                vec![widened],
                vec![],
                Problem::Unknown(wide[..TEXT - 1].to_owned()),
            ),
            (
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "type": "gauge"}),
                )],
                vec![],
                Problem::Mistyped {
                    field: "description",
                    expected: "a string",
                },
            ),
            (
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "description": long, "type": "gauge"}),
                )],
                vec![],
                Problem::Long("de.ts13.atomos.Example.X".to_owned()),
            ),
            (vec![Map::new(); METRICS + 1], vec![], Problem::Many),
        ] {
            assert_eq!(
                read(interface, &described, &listed),
                Err(refused.clone()),
                "{refused}"
            );
            assert_ne!(atomos_error::said(&refused), "");
        }
    }

    /// Listings that are not a reading, each refused with why: the
    /// interface's values and fields, atomos's names, the bounds -- one
    /// subject listed twice, an empty field's value making no other.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of the partition of a listing, a case each"
    )]
    fn listings_that_are_no_reading_are_refused_with_why() {
        let interface = "de.ts13.atomos.Example";
        let gauge =
            object(json!({"name": "de.ts13.atomos.Example.X", "description": "", "type": "gauge"}));
        let counter = object(
            json!({"name": "de.ts13.atomos.Example.X", "description": "", "type": "counter"}),
        );
        let text = object(
            json!({"name": "de.ts13.atomos.Example.X", "description": "", "type": "string"}),
        );
        let long = "a".repeat(TEXT + 1);
        for (described, listed, refused) in [
            (
                vec![],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "value": 1}),
                )],
                Problem::Undescribed("de.ts13.atomos.Example.X".to_owned()),
            ),
            (
                vec![gauge.clone()],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "value": "1"}),
                )],
                Problem::Value("de.ts13.atomos.Example.X".to_owned()),
            ),
            (
                vec![gauge.clone()],
                vec![
                    object(json!({"name": "de.ts13.atomos.Example.X", "value": 1})),
                    object(json!({"name": "de.ts13.atomos.Example.X", "value": 2})),
                ],
                Problem::Twice("de.ts13.atomos.Example.X".to_owned()),
            ),
            // A field whose value is empty is no field: the same subject
            // as none, listed twice.
            (
                vec![gauge.clone()],
                vec![
                    object(
                        json!({"name": "de.ts13.atomos.Example.X", "fields": {"a": ""}, "value": 1}),
                    ),
                    object(json!({"name": "de.ts13.atomos.Example.X", "value": 2})),
                ],
                Problem::Twice("de.ts13.atomos.Example.X".to_owned()),
            ),
            (
                vec![gauge.clone()],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "fields": {"machine": "other"}, "value": 1}),
                )],
                Problem::Name {
                    name: "machine".to_owned(),
                    why: name::Error::Reserved("machine"),
                },
            ),
            (
                vec![gauge.clone()],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "fields": {"a": 1}, "value": 1}),
                )],
                Problem::Mistyped {
                    field: "fields",
                    expected: "an object of strings",
                },
            ),
            (
                vec![gauge.clone()],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "fields": ["a"], "value": 1}),
                )],
                Problem::Mistyped {
                    field: "fields",
                    expected: "an object",
                },
            ),
            (
                vec![gauge.clone()],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "object": 7, "value": 1}),
                )],
                Problem::Mistyped {
                    field: "object",
                    expected: "a string",
                },
            ),
            (
                vec![gauge.clone()],
                vec![object(json!({"name": "de.ts13.atomos.Example.X"}))],
                Problem::Mistyped {
                    field: "value",
                    expected: "there",
                },
            ),
            (
                vec![counter],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "value": -1}),
                )],
                Problem::Negative("de.ts13.atomos.Example.X".to_owned()),
            ),
            (
                vec![text.clone()],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "value": 1}),
                )],
                Problem::Value("de.ts13.atomos.Example.X".to_owned()),
            ),
            (
                vec![text],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "value": long}),
                )],
                Problem::Long("de.ts13.atomos.Example.X".to_owned()),
            ),
            (
                vec![gauge],
                vec![object(
                    json!({"name": "de.ts13.atomos.Example.X", "fields": {"a": long}, "value": 1}),
                )],
                Problem::Long("de.ts13.atomos.Example.X".to_owned()),
            ),
        ] {
            assert_eq!(
                read(interface, &described, &listed),
                Err(refused.clone()),
                "{refused}"
            );
            assert_ne!(atomos_error::said(&refused), "");
        }
    }

    /// A histogram of two subjects, of the bounds 0.5 and 10^6.
    fn histogram() -> Family {
        const SPENT: Histogram = Histogram::constant(
            metric_name!("Example", "Spent"),
            Measure::Seconds,
            &[0.5, 1_000_000.0],
        );
        let class = label_name!("class");
        let reading = |counts: &[u64], sum: Total| {
            Distribution::new(SPENT.bounds(), counts, sum)
                .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
        };
        let spent = Number::real(7.25)
            .and_then(Total::new)
            .unwrap_or(Total::count(0));
        SPENT.family(
            "Time spent",
            BTreeMap::from([
                (Subject::default(), reading(&[1, 0, 2], spent)),
                (
                    Subject {
                        object: Some("a.service".to_owned()),
                        labels: LabelSet::new().with(class, "b"),
                    },
                    reading(&[0, 0, 0], Total::count(0)),
                ),
            ]),
        )
    }

    /// Verifies: REQ-OBSERVE-382. Technique: boundary. Oracle: specification
    /// -- `histogram::BOUNDS`' arithmetic: a histogram of 20 bounds writes
    /// 23 metrics a subject, so 712 subjects are read and 713 pass the
    /// 16384 metrics of a reading.
    #[test]
    fn a_histogram_s_subjects_are_bounded_by_the_metrics_of_a_reading() {
        const TWENTY: Histogram = Histogram::constant(
            metric_name!("Example", "Twenty"),
            Measure::Seconds,
            &[
                1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0,
                16.0, 17.0, 18.0, 19.0, 20.0,
            ],
        );
        let twenty = TWENTY;
        let subjects = |many: u32| {
            let route = label_name!("route");
            let reading = Distribution::new(twenty.bounds(), &[0; 21], Total::count(0))
                .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
            (0..many)
                .map(|at| {
                    let subject = LabelSet::new().with(route.clone(), at.to_string());
                    (Subject::from(subject), reading.clone())
                })
                .collect::<BTreeMap<_, _>>()
        };
        let interface = "de.ts13.atomos.Example";
        let most = [twenty.family("Twenty bounds", subjects(712))];
        assert_eq!(listed(&most).len(), 712 * 23);
        // Read back as written, but for the measure, which the interface
        // does not carry.
        let read_back = read(interface, &described(&most), &listed(&most));
        let points = read_back.map(|read| {
            read.families
                .iter()
                .map(|family| family.points().clone())
                .collect::<Vec<_>>()
        });
        assert_eq!(points, Ok(vec![most[0].points().clone()]));
        let more = [twenty.family("Twenty bounds", subjects(713))];
        assert_eq!(
            read(interface, &described(&more), &listed(&more)),
            Err(Problem::Many)
        );
    }

    /// Verifies: REQ-OBSERVE-382. Technique: partition. Oracle:
    /// specification -- Prometheus's histogram as counters: a bucket a
    /// bound of each subject counting what is at or below it, `+Inf`
    /// counting all, then each count and each sum.
    #[test]
    fn a_histogram_is_three_counter_families_and_reads_back_as_one() {
        let families = vec![families()[0].clone(), histogram(), families()[1].clone()];
        let descriptions = described(&families);
        assert_eq!(
            descriptions[1..4].to_vec(),
            [
                json!({"name": "de.ts13.atomos.Example.Spent.Bucket", "description": "Time spent", "type": "counter"}),
                json!({"name": "de.ts13.atomos.Example.Spent.Count", "description": "How many observations the histogram de.ts13.atomos.Example.Spent counted", "type": "counter"}),
                json!({"name": "de.ts13.atomos.Example.Spent.Sum", "description": "The sum of the observations the histogram de.ts13.atomos.Example.Spent counted", "type": "counter"}),
            ]
            .map(object)
        );
        let metrics = listed(&families);
        assert_eq!(
            metrics[2..12].to_vec(),
            [
                json!({"name": "de.ts13.atomos.Example.Spent.Bucket", "fields": {"le": "0.5"}, "value": 1}),
                json!({"name": "de.ts13.atomos.Example.Spent.Bucket", "fields": {"le": "1e+06"}, "value": 1}),
                json!({"name": "de.ts13.atomos.Example.Spent.Bucket", "fields": {"le": "+Inf"}, "value": 3}),
                json!({"name": "de.ts13.atomos.Example.Spent.Bucket", "object": "a.service", "fields": {"class": "b", "le": "0.5"}, "value": 0}),
                json!({"name": "de.ts13.atomos.Example.Spent.Bucket", "object": "a.service", "fields": {"class": "b", "le": "1e+06"}, "value": 0}),
                json!({"name": "de.ts13.atomos.Example.Spent.Bucket", "object": "a.service", "fields": {"class": "b", "le": "+Inf"}, "value": 0}),
                json!({"name": "de.ts13.atomos.Example.Spent.Count", "value": 3}),
                json!({"name": "de.ts13.atomos.Example.Spent.Count", "object": "a.service", "fields": {"class": "b"}, "value": 0}),
                json!({"name": "de.ts13.atomos.Example.Spent.Sum", "value": 7.25}),
                json!({"name": "de.ts13.atomos.Example.Spent.Sum", "object": "a.service", "fields": {"class": "b"}, "value": 0}),
            ]
            .map(object)
        );
        // Read back in its place among the others, its measure not carried.
        let read_back = read("de.ts13.atomos.Example", &descriptions, &metrics);
        let expected: Vec<Family> = families
            .iter()
            .map(|family| {
                Family::of(
                    family.name().clone(),
                    family.description(),
                    family.points().clone(),
                )
            })
            .collect();
        assert_eq!(read_back.map(|read| read.families), Ok(expected));
        assert_eq!(histogram().measure(), Some(Measure::Seconds));
        // A histogram with no subject is its three families with no metric.
        let empty = Family::of(
            metric_name!("Example", "Empty"),
            "",
            Points::Histogram(BTreeMap::new()),
        );
        let empty = vec![empty];
        assert_eq!(listed(&empty), Vec::<Map<String, Value>>::new());
        assert_eq!(
            read("de.ts13.atomos.Example", &described(&empty), &[]).map(|read| read.families),
            Ok(empty)
        );
    }

    /// Verifies: REQ-OBSERVE-382. Technique: decision-table. Oracle:
    /// specification -- three families are a histogram where all three are
    /// counters named `X.Bucket`, `X.Count`, `X.Sum` and `X` is a family's
    /// name; else they are families as described, whose `le` a provider
    /// may not write.
    #[test]
    fn three_families_are_a_histogram_only_where_all_three_are_its_counters() {
        let interface = "de.ts13.atomos.Example";
        let family = |name: &str, kind: &str| {
            object(json!({"name": format!("{interface}.{name}"), "description": "", "type": kind}))
        };
        let metric = |name: &str, value: i64| {
            object(json!({"name": format!("{interface}.{name}"), "value": value}))
        };
        let names = |read: Result<Read, Problem>| {
            read.map(|read| {
                read.families
                    .iter()
                    .map(|family| {
                        (
                            family.name().as_str().to_owned(),
                            family.points().type_name(),
                        )
                    })
                    .collect::<Vec<_>>()
            })
        };
        // A gauge among the three, or one of them missing: no histogram.
        for kinds in [
            ["gauge", "counter", "counter"],
            ["counter", "gauge", "counter"],
            ["counter", "counter", "string"],
        ] {
            let described = [
                family("H.Bucket", kinds[0]),
                family("H.Count", kinds[1]),
                family("H.Sum", kinds[2]),
            ];
            assert_eq!(
                names(read(interface, &described, &[])),
                Ok(vec![
                    ("de.ts13.atomos.Example.H.Bucket".to_owned(), kinds[0]),
                    ("de.ts13.atomos.Example.H.Count".to_owned(), kinds[1]),
                    ("de.ts13.atomos.Example.H.Sum".to_owned(), kinds[2]),
                ]),
                "{kinds:?}"
            );
        }
        let partial = [family("H.Bucket", "counter"), family("H.Count", "counter")];
        assert_eq!(
            names(read(interface, &partial, &[metric("H.Bucket", 1)])),
            Ok(vec![
                ("de.ts13.atomos.Example.H.Bucket".to_owned(), "counter"),
                ("de.ts13.atomos.Example.H.Count".to_owned(), "counter"),
            ])
        );
        // Its bound is no field of a family that is no histogram's bucket.
        let bounded = object(
            json!({"name": format!("{interface}.H.Bucket"), "fields": {"le": "1"}, "value": 1}),
        );
        assert_eq!(
            read(interface, &partial, &[bounded]),
            Err(Problem::Name {
                name: "le".to_owned(),
                why: name::Error::Reserved("le"),
            })
        );
        // `Bucket` right under the interface names no histogram.
        let bare = [
            family("Bucket", "counter"),
            family("Count", "counter"),
            family("Sum", "counter"),
        ];
        assert_eq!(
            names(read(interface, &bare, &[])),
            Ok(vec![
                ("de.ts13.atomos.Example.Bucket".to_owned(), "counter"),
                ("de.ts13.atomos.Example.Count".to_owned(), "counter"),
                ("de.ts13.atomos.Example.Sum".to_owned(), "counter"),
            ])
        );
        // A histogram whose name another family has.
        let twice = [
            family("H", "gauge"),
            family("H.Bucket", "counter"),
            family("H.Count", "counter"),
            family("H.Sum", "counter"),
        ];
        assert_eq!(
            read(interface, &twice, &[]),
            Err(Problem::DescribedTwice(
                "de.ts13.atomos.Example.H".to_owned()
            ))
        );
        // The three in any order are one, at its buckets' place.
        let shuffled = [
            family("H.Sum", "counter"),
            family("G", "gauge"),
            family("H.Bucket", "counter"),
            family("H.Count", "counter"),
        ];
        assert_eq!(
            names(read(interface, &shuffled, &[])),
            Ok(vec![
                ("de.ts13.atomos.Example.G".to_owned(), "gauge"),
                ("de.ts13.atomos.Example.H".to_owned(), "histogram"),
            ])
        );
    }

    /// Verifies: REQ-OBSERVE-382. Technique: partition, boundary. Oracle:
    /// specification -- a histogram's three families that are no
    /// histogram, each refused with why.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of the partition of a histogram's listing, a case each"
    )]
    fn a_histogram_s_families_that_are_no_histogram_are_refused_with_why() {
        let interface = "de.ts13.atomos.Example";
        let described = ["Bucket", "Count", "Sum"].map(|member| {
            object(json!({"name": format!("{interface}.H.{member}"), "description": "", "type": "counter"}))
        });
        let bucket = |le: Option<&str>, value: Value| {
            let mut parameters =
                object(json!({"name": format!("{interface}.H.Bucket"), "value": value}));
            if let Some(le) = le {
                parameters.insert("fields".to_owned(), json!({"le": le}));
            }
            parameters
        };
        let count =
            |value: Value| object(json!({"name": format!("{interface}.H.Count"), "value": value}));
        let sum =
            |value: Value| object(json!({"name": format!("{interface}.H.Sum"), "value": value}));
        let unfolded = |why| Problem::Histogram {
            name: "de.ts13.atomos.Example.H".to_owned(),
            why,
        };
        let many: Vec<Map<String, Value>> = (0..=histogram::BOUNDS)
            .map(|bound| bucket(Some(&bound.to_string()), json!(0)))
            .chain([
                bucket(Some("+Inf"), json!(0)),
                count(json!(0)),
                sum(json!(0)),
            ])
            .collect();
        let well = vec![
            bucket(Some("1"), json!(1)),
            bucket(Some("+Inf"), json!(2)),
            count(json!(2)),
            sum(json!(1.5)),
        ];
        let folded = read(interface, &described, &well).map(|read| read.families);
        let Ok([family]) = folded.as_deref() else {
            panic!("{folded:?}");
        };
        let total = Number::real(1.5).and_then(Total::new);
        let reading = histogram::Bounds::new(vec![1.0]).and_then(|bounds| {
            Distribution::new(&bounds, &[1, 1], total.unwrap_or(Total::count(0)))
        });
        assert_eq!(family.name().as_str(), "de.ts13.atomos.Example.H");
        assert_eq!(
            Ok(family.points()),
            reading
                .map(|reading| Points::Histogram(BTreeMap::from([(Subject::default(), reading)])))
                .as_ref()
        );
        for (listed, refused) in [
            (
                vec![bucket(None, json!(1)), count(json!(1)), sum(json!(1))],
                unfolded(Unfolded::Bound),
            ),
            (
                vec![
                    bucket(Some("1.0"), json!(1)),
                    bucket(Some("+Inf"), json!(1)),
                    count(json!(1)),
                    sum(json!(1)),
                ],
                unfolded(Unfolded::Bound),
            ),
            (
                vec![
                    bucket(Some("inf"), json!(1)),
                    count(json!(1)),
                    sum(json!(1)),
                ],
                unfolded(Unfolded::Bound),
            ),
            (
                vec![bucket(Some("a"), json!(1)), count(json!(1)), sum(json!(1))],
                unfolded(Unfolded::Bound),
            ),
            (
                vec![bucket(Some("1"), json!(1)), count(json!(1)), sum(json!(1))],
                unfolded(Unfolded::Beyond),
            ),
            (
                vec![
                    bucket(Some("1"), json!(3)),
                    bucket(Some("+Inf"), json!(2)),
                    count(json!(2)),
                    sum(json!(1)),
                ],
                unfolded(Unfolded::Unsummed),
            ),
            (
                vec![
                    bucket(Some("+Inf"), json!(2)),
                    count(json!(3)),
                    sum(json!(1)),
                ],
                unfolded(Unfolded::Unsummed),
            ),
            (
                vec![
                    bucket(Some("+Inf"), json!(1.5)),
                    count(json!(1)),
                    sum(json!(1)),
                ],
                unfolded(Unfolded::Fractional),
            ),
            (
                vec![
                    bucket(Some("+Inf"), json!(1)),
                    count(json!(1.5)),
                    sum(json!(1)),
                ],
                unfolded(Unfolded::Fractional),
            ),
            (
                vec![bucket(Some("+Inf"), json!(1)), sum(json!(1))],
                unfolded(Unfolded::Unmatched),
            ),
            (
                vec![bucket(Some("+Inf"), json!(1)), count(json!(1))],
                unfolded(Unfolded::Unmatched),
            ),
            (
                vec![
                    bucket(Some("-1"), json!(0)),
                    bucket(Some("+Inf"), json!(0)),
                    count(json!(0)),
                    sum(json!(0)),
                ],
                unfolded(Unfolded::Bounds(histogram::Problem::Negative { at: 0 })),
            ),
            (
                vec![
                    bucket(Some("+Inf"), json!(0)),
                    count(json!(0)),
                    sum(json!(0)),
                ],
                unfolded(Unfolded::Bounds(histogram::Problem::Boundless)),
            ),
            (many, unfolded(Unfolded::Bounds(histogram::Problem::Many))),
            (
                vec![
                    bucket(Some("+Inf"), json!(1)),
                    bucket(Some("+Inf"), json!(1)),
                ],
                Problem::Twice("de.ts13.atomos.Example.H.Bucket".to_owned()),
            ),
            (
                vec![bucket(Some("+Inf"), json!(-1))],
                Problem::Negative("de.ts13.atomos.Example.H.Bucket".to_owned()),
            ),
            (
                vec![bucket(Some("+Inf"), json!("1"))],
                Problem::Value("de.ts13.atomos.Example.H.Bucket".to_owned()),
            ),
            (
                vec![object(
                    json!({"name": format!("{interface}.H.Count"), "fields": {"le": "1"}, "value": 1}),
                )],
                Problem::Name {
                    name: "le".to_owned(),
                    why: name::Error::Reserved("le"),
                },
            ),
        ] {
            assert_eq!(
                read(interface, &described, &listed),
                Err(refused.clone()),
                "{refused}"
            );
            assert_ne!(atomos_error::said(&refused), "");
        }
    }

    /// One call's replies: each continued but the last; none -- the
    /// provider's `NoSuchMetric` -- an empty answer; another error, a reply
    /// past the last, and one past the bound refused.
    #[test]
    fn a_call_s_replies_end_at_the_last() {
        let families = families();
        let mut replies_taken = Replies::default();
        let written = replies(listed(&families));
        let count = written.len();
        for (index, reply) in written.into_iter().enumerate() {
            assert_eq!(replies_taken.took(reply), Ok(index + 1 == count));
        }
        assert_eq!(
            replies_taken.took(replies(Vec::new()).remove(0)),
            Err(Problem::AfterEnd)
        );
        let mut empty = Replies::default();
        let none = replies(Vec::new());
        assert_eq!(none.len(), 1);
        assert_eq!(none[0].error.as_deref(), Some(NO_SUCH_METRIC));
        assert_eq!(empty.took(none[0].clone()), Ok(true));
        assert_eq!(empty.parameters, Vec::<Map<String, Value>>::new());
        let mut failed = Replies::default();
        assert_eq!(
            failed.took(atomos_varlink::message::Reply::failed(
                "io.systemd.System",
                Map::new()
            )),
            Err(Problem::Failed("io.systemd.System".to_owned()))
        );
        let mut many = Replies::default();
        let mut continued = atomos_varlink::message::Reply::new(Map::new());
        continued.continues = true;
        for _ in 0..METRICS {
            assert_eq!(many.took(continued.clone()), Ok(false));
        }
        assert_eq!(many.took(continued), Err(Problem::Many));
    }

    mod properties {
        //! Every family written reads back as it was, whatever its names,
        //! objects, fields and values; and any reply read is written back as
        //! it was read.

        use std::collections::BTreeMap;

        use atomos_json::{Map, Value};
        use proptest::prelude::*;

        use super::{described, listed, read};
        use crate::family::{Family, LabelSet, Number, Points, Subject, Total};
        use crate::histogram::{BUCKET, Bounds, COUNT, Distribution, SUM};
        use crate::name::{LabelName, MetricName, RESERVED};

        const INTERFACE: &str = "de.ts13.atomos.Example";

        fn subject() -> impl Strategy<Value = Subject> {
            (
                proptest::option::of("\\PC{1,12}"),
                proptest::collection::btree_map("[a-z][a-z0-9_]{0,6}", "\\PC{0,12}", 0..3),
            )
                .prop_map(|(object, fields)| Subject {
                    object,
                    labels: fields
                        .into_iter()
                        .filter(|(name, _)| !RESERVED.contains(&name.as_str()))
                        .filter_map(|(name, value)| Some((LabelName::read(&name).ok()?, value)))
                        .collect::<LabelSet>(),
                })
        }

        fn number() -> impl Strategy<Value = Number> {
            prop_oneof![
                any::<i64>().prop_map(Number::from),
                any::<f64>().prop_filter_map("finite", Number::real),
                any::<u64>().prop_map(|value| Number::whole(u128::from(value))),
            ]
        }

        /// A name a reply may carry: of the interface's families, another
        /// interface's, or none a name may be.
        fn any_name() -> impl Strategy<Value = Value> {
            prop_oneof![
                4 => prop_oneof![Just("A"), Just("B"), Just("C")]
                    .prop_map(|member| Value::from(format!("{INTERFACE}.{member}"))),
                1 => Just(Value::from("de.ts13.atomos.Other.A")),
                1 => "\\PC{0,8}".prop_map(Value::from),
                1 => any::<i64>().prop_map(Value::from),
            ]
        }

        /// Any JSON value a field or a metric's value may be, mostly of the
        /// kinds a reading carries.
        fn any_value() -> impl Strategy<Value = Value> {
            prop_oneof![
                3 => any::<i64>().prop_map(Value::from),
                2 => any::<u64>().prop_map(Value::from),
                2 => any::<f64>().prop_map(Value::from),
                2 => "\\PC{0,8}".prop_map(Value::from),
                1 => any::<bool>().prop_map(Value::from),
                1 => Just(Value::Null),
                1 => Just(Value::Array(Vec::new())),
            ]
        }

        /// A `Describe` reply's parameters, mostly as a provider writes them.
        fn description() -> impl Strategy<Value = Map<String, Value>> {
            (
                any_name(),
                prop_oneof![4 => "\\PC{0,12}".prop_map(Value::from), 1 => any_value()],
                prop_oneof![
                    Just(Value::from("counter")),
                    Just(Value::from("gauge")),
                    Just(Value::from("string")),
                    Just(Value::from("object")),
                    any_value(),
                ],
                proptest::option::of(("[a-z]{1,6}", any_value())),
            )
                .prop_map(|(name, description, kind, extra)| {
                    let mut parameters = Map::new();
                    parameters.insert("name".to_owned(), name);
                    parameters.insert("description".to_owned(), description);
                    parameters.insert("type".to_owned(), kind);
                    if let Some((key, value)) = extra {
                        parameters.insert(key, value);
                    }
                    parameters
                })
        }

        /// A `List` reply's parameters, mostly as a provider writes them.
        fn metric() -> impl Strategy<Value = Map<String, Value>> {
            (
                any_name(),
                proptest::option::of(prop_oneof![
                    3 => "\\PC{1,8}".prop_map(Value::from),
                    1 => any_value(),
                ]),
                proptest::option::of(proptest::collection::btree_map(
                    prop_oneof![
                        Just("class".to_owned()),
                        Just("machine".to_owned()),
                        "[a-zA-Z][a-zA-Z0-9_]{0,5}",
                        "\\PC{0,4}",
                    ],
                    any_value(),
                    0..3,
                )),
                any_value(),
            )
                .prop_map(|(name, object, fields, value)| {
                    let mut parameters = Map::new();
                    parameters.insert("name".to_owned(), name);
                    if let Some(object) = object {
                        parameters.insert("object".to_owned(), object);
                    }
                    if let Some(fields) = fields {
                        parameters.insert(
                            "fields".to_owned(),
                            Value::Object(fields.into_iter().collect()),
                        );
                    }
                    parameters.insert("value".to_owned(), value);
                    parameters
                })
        }

        /// A subject's reading of a histogram: bounds whole or fractional,
        /// counts that add up to no more than an `i64` counts.
        fn distribution() -> impl Strategy<Value = Distribution> {
            proptest::collection::vec(
                prop_oneof![
                    (0_u32..100).prop_map(f64::from),
                    atomos_testkit::floats::within(0.0..1e12_f64)
                ],
                1..6,
            )
            .prop_filter_map("bounds", |mut bounds| {
                bounds.sort_by(f64::total_cmp);
                bounds.dedup();
                Bounds::new(bounds).ok()
            })
            .prop_flat_map(|bounds| {
                let buckets = bounds.buckets();
                (
                    Just(bounds),
                    proptest::collection::vec(0..=u64::MAX >> 4, buckets),
                    number(),
                )
            })
            .prop_filter_map("a reading", |(bounds, counts, sum)| {
                Distribution::new(&bounds, &counts, Total::new(sum)?).ok()
            })
        }

        fn family() -> impl Strategy<Value = Family> {
            let points = prop_oneof![
                proptest::collection::btree_map(subject(), distribution(), 0..3)
                    .prop_map(Points::Histogram),
                proptest::collection::btree_map(subject(), number(), 0..4).prop_map(|values| {
                    Points::Counter(
                        values
                            .into_iter()
                            .filter_map(|(subject, value)| Some((subject, Total::new(value)?)))
                            .collect(),
                    )
                }),
                proptest::collection::btree_map(subject(), number(), 0..4).prop_map(Points::Gauge),
                proptest::collection::btree_map(subject(), "\\PC{0,12}", 0..4)
                    .prop_map(Points::Text),
            ];
            (
                "[A-Z][A-Za-z0-9_]{0,8}(\\.[A-Za-z][A-Za-z0-9_]{0,4})?",
                "\\PC{0,24}",
                points,
            )
                .prop_filter_map("a name", |(member, description, points)| {
                    // The members a histogram's families end in name no
                    // other family.
                    let last = member.rsplit('.').next().unwrap_or_default();
                    if [BUCKET, COUNT, SUM].contains(&last) {
                        return None;
                    }
                    let name =
                        MetricName::read(INTERFACE, &format!("{INTERFACE}.{member}")).ok()?;
                    Some(Family::of(name, description, points))
                })
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            #[test]
            fn every_family_written_reads_back_as_it_was(
                families in proptest::collection::vec(family(), 0..5)
            ) {
                let families: Vec<Family> = families
                    .into_iter()
                    .map(|family| (family.name().clone(), family))
                    .collect::<BTreeMap<_, _>>()
                    .into_values()
                    .collect();
                let read = read(INTERFACE, &described(&families), &listed(&families));
                prop_assert_eq!(read.map(|read| read.families), Ok(families));
            }

            #[test]
            fn any_replies_are_refused_or_read_again_the_same(
                described_replies in proptest::collection::vec(description(), 0..4),
                listed_replies in proptest::collection::vec(metric(), 0..6),
            ) {
                if let Ok(first) = read(INTERFACE, &described_replies, &listed_replies) {
                    let again = read(
                        INTERFACE,
                        &described(&first.families),
                        &listed(&first.families),
                    );
                    prop_assert_eq!(again.map(|read| read.families), Ok(first.families));
                }
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A problem's words longer than [`TEXT`] keep the longest
        /// beginning of them that is whole characters within the bound.
        /// Technique: property, texts about as long as the bound ending in
        /// any characters. Oracle: invariant.
        #[test]
        fn a_problem_s_words_keep_the_longest_whole_characters_within_the_bound(
            short in 0usize..8,
            tail in "\\PC{0,8}",
        ) {
            let text = format!("{}{tail}", "w".repeat(TEXT - short));
            let kept = super::cut(&text);
            proptest::prop_assert!(text.starts_with(&kept));
            proptest::prop_assert!(kept.len() <= TEXT);
            let next = text[kept.len()..].chars().next();
            proptest::prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > TEXT));
        }
    }
}
