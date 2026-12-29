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

use std::collections::BTreeMap;

use atomos_json::{Map, Number as JsonNumber, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_varlink::message::Reply;
use atomos_varlink::service::Interface;

use crate::family::{Family, LabelSet, Number, Points, Subject, Total};
use crate::name::{self, LabelName, MetricName};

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

/// Why replies are no reading atomos reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

/// `families` as `Describe` answers them, one reply's parameters a family.
#[must_use]
pub fn described(families: &[Family]) -> Vec<Map<String, Value>> {
    families
        .iter()
        .map(|family| {
            let mut parameters = Map::new();
            parameters.insert("name".to_owned(), family.name().as_str().into());
            parameters.insert("description".to_owned(), family.description().into());
            parameters.insert("type".to_owned(), family.points().type_name().into());
            parameters
        })
        .collect()
}

/// `families` as `List` answers them, one reply's parameters a metric.
#[must_use]
pub fn listed(families: &[Family]) -> Vec<Map<String, Value>> {
    let mut replies = Vec::new();
    for family in families {
        let mut push = |subject: &Subject, value: Value| {
            let mut parameters = Map::new();
            parameters.insert("name".to_owned(), family.name().as_str().into());
            if let Some(object) = &subject.object {
                parameters.insert("object".to_owned(), object.as_str().into());
            }
            if !subject.labels.is_empty() {
                let fields: Map<String, Value> = subject
                    .labels
                    .iter()
                    .map(|(name, value)| (name.as_str().to_owned(), value.into()))
                    .collect();
                parameters.insert("fields".to_owned(), Value::Object(fields));
            }
            parameters.insert("value".to_owned(), value);
            replies.push(parameters);
        };
        match family.points() {
            Points::Counter(totals) => {
                for (subject, total) in totals {
                    push(subject, number(total.number()));
                }
            }
            Points::Gauge(values) => {
                for (subject, value) in values {
                    push(subject, number(*value));
                }
            }
            Points::Text(texts) => {
                for (subject, text) in texts {
                    push(subject, text.as_str().into());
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
    points: Option<Points>,
}

/// One `List` reply's subject.
fn subject(parameters: &Map<String, Value>, of: &str) -> Result<Subject, Problem> {
    let object = match parameters.get("object") {
        None | Some(Value::Null) => None,
        Some(_) => Some(text(parameters, "object", of)?.to_owned()),
    };
    let labels = match parameters.get("fields") {
        None | Some(Value::Null) => LabelSet::new(),
        Some(Value::Object(fields)) => {
            let mut labels = LabelSet::new();
            for (field, value) in fields {
                let label = LabelName::read(field).map_err(|why| Problem::Name {
                    name: cut(field),
                    why,
                })?;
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
            "counter" => Some(Points::Counter(BTreeMap::new())),
            "gauge" => Some(Points::Gauge(BTreeMap::new())),
            "string" => Some(Points::Text(BTreeMap::new())),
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
    for parameters in listed {
        known(parameters, &["name", "object", "fields", "value"])?;
        let family = name(interface, text(parameters, "name", "a family's name")?)?;
        let Some(&place) = places.get(&family) else {
            return Err(Problem::Undescribed(family.as_str().to_owned()));
        };
        let of = family.as_str();
        let subject = subject(parameters, of)?;
        let value = parameters.get("value").ok_or(Problem::Mistyped {
            field: "value",
            expected: "there",
        })?;
        let wrong = || Problem::Value(of.to_owned());
        let points = gathered
            .get_mut(place)
            .and_then(|family| family.points.as_mut());
        let fresh = match points {
            None => true,
            Some(Points::Counter(totals)) => {
                let number = read_number(value).ok_or_else(wrong)?;
                let total = Total::new(number).ok_or_else(|| Problem::Negative(of.to_owned()))?;
                totals.insert(subject, total).is_none()
            }
            Some(Points::Gauge(values)) => values
                .insert(subject, read_number(value).ok_or_else(wrong)?)
                .is_none(),
            Some(Points::Text(texts)) => {
                let Value::String(text) = value else {
                    return Err(wrong());
                };
                if text.len() > TEXT {
                    return Err(Problem::Long(of.to_owned()));
                }
                texts.insert(subject, text.clone()).is_none()
            }
        };
        if !fresh {
            return Err(Problem::Twice(of.to_owned()));
        }
    }
    Ok(Read {
        families: gathered
            .into_iter()
            .filter_map(|family| {
                family
                    .points
                    .map(|points| Family::of(family.name, family.description, points))
            })
            .collect(),
        unshipped,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_json::{Map, Value, json};

    use super::{
        DESCRIPTION, METRICS, NO_SUCH_METRIC, Problem, Read, Replies, TEXT, described, listed,
        read, replies,
    };
    use crate::family::{Family, LabelSet, Number, Subject, Total};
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

        fn family() -> impl Strategy<Value = Family> {
            let points = prop_oneof![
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
