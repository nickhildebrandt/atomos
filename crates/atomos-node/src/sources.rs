// SPDX-License-Identifier: Apache-2.0

//! The machine's metrics as `atomos-node` reads them (roadmap M7.2): every
//! provider its settings name ([`crate::settings::Settings::sources`]) --
//! atomos's programs and systemd's own alike -- read at its socket in
//! `/run/systemd/report/` by `io.systemd.Metrics` ([`atomos_metrics`]),
//! and its families turned into OpenTelemetry's metrics:
//!
//! | `io.systemd.Metrics` | OTLP |
//! | --- | --- |
//! | a family's name | the metric's name, unaltered |
//! | its description | the metric's description |
//! | its type | the metric's metadata [`TYPE`], and its kind: a counter a monotonic cumulative sum, a gauge a gauge, a string a gauge of 1 whose attribute [`VALUE`] is the text |
//! | a metric's object | its data point's attribute [`OBJECT`] |
//! | a metric's fields | its data point's attributes, but where a value is empty |
//! | a metric | a data point at the moment of the reading -- the interface carries no time -- with no start time |
//!
//! The interface has no unit: a metric carries none. A string is carried
//! as OpenTelemetry's Prometheus compatibility carries an info's or a state
//! set's labels (<https://opentelemetry.io/docs/specs/otel/compatibility/prometheus_and_openmetrics/>),
//! a gauge of 1 with the text an attribute. A family of the type `object`
//! is no metric OTLP carries, and is not shipped.
//!
//! Each provider is a resource of its own, named by its interface as
//! `service.name`; nothing in it names the machine or its site, which the
//! project's ingest sets from the certificate the machine shows
//! (grafana-dashboards §1.1), and no provider can write a field that does
//! ([`atomos_metrics::name::RESERVED`]).

use std::collections::BTreeMap;

use atomos_metrics::{Family, LabelSet, Number as Value, Points, Subject, label_name, metric_name};

use crate::otlp::Scope;
use crate::otlp::Value as Attribute;
use crate::otlp::metrics::{Data, DataPoint, Metric, Number, Resource};
use crate::records::SCOPE;

/// The resource attribute naming the provider.
pub const SERVICE: &str = "service.name";

/// The metric's metadata key naming its type, as `io.systemd.Metrics`
/// says it.
pub const TYPE: &str = "io.systemd.metrics.type";

/// The data point's attribute that carries a metric's object.
pub const OBJECT: &str = "object";

/// The data point's attribute that carries a string's text.
pub const VALUE: &str = "value";

/// `atomos-node`'s own interface: the families it says of its reading.
pub const NODE: &str = "io.atomos.Node";

/// `families`, which the provider of `interface` answered, as a resource of
/// OpenTelemetry's, each data point taken at `now`, nanoseconds since 1970;
/// a family with no metric left out.
#[must_use]
pub fn resource(interface: &str, families: &[Family], now: u64) -> Resource {
    Resource {
        attributes: vec![(SERVICE.to_owned(), Attribute::String(interface.to_owned()))],
        scope: Scope {
            name: SCOPE.to_owned(),
            version: atomos_version::STATED.to_owned(),
        },
        metrics: families
            .iter()
            .filter(|family| !family.points().is_empty())
            .map(|family| metric(family, now))
            .collect(),
    }
}

/// `atomos-node`'s own families at a reading: whether each provider of
/// `answered` -- by its interface -- answered a reading.
#[must_use]
pub fn answered(answered: &BTreeMap<String, bool>) -> Vec<Family> {
    let values = answered
        .iter()
        .map(|(interface, answered)| {
            (
                Subject::from(LabelSet::new().with(label_name!("source"), interface.as_str())),
                Value::from(*answered),
            )
        })
        .collect();
    vec![Family::gauge(
        metric_name!("io.atomos.Node", "SourceAnswered"),
        "Whether each provider of metrics answered the reading in its time with a reading \
         atomos reads: 1 yes, 0 no",
        values,
    )]
}

/// A data point of `subject` at `now`: `extra` and the object before its
/// fields, of which none is empty ([`atomos_metrics::LabelSet`]).
fn point(subject: &Subject, extra: Option<(&str, &str)>, now: u64, value: Value) -> DataPoint {
    let mut attributes: Vec<(String, Attribute)> = Vec::new();
    if let Some((name, value)) = extra {
        attributes.push((name.to_owned(), Attribute::String(value.to_owned())));
    }
    if let Some(object) = &subject.object {
        attributes.push((OBJECT.to_owned(), Attribute::String(object.clone())));
    }
    attributes.extend(subject.labels.iter().map(|(name, value)| {
        (
            name.as_str().to_owned(),
            Attribute::String(value.to_owned()),
        )
    }));
    DataPoint {
        attributes,
        time_unix_nano: now,
        value: match (value.integer(), value.float()) {
            (Some(integer), _) => Number::Int(integer),
            (None, float) => Number::Double(float.unwrap_or_default()),
        },
    }
}

/// One family as a metric.
fn metric(family: &Family, now: u64) -> Metric {
    let data = match family.points() {
        Points::Counter(totals) => Data::Sum {
            monotonic: true,
            data_points: totals
                .iter()
                .map(|(subject, total)| point(subject, None, now, total.number()))
                .collect(),
        },
        Points::Gauge(values) => Data::Gauge(
            values
                .iter()
                .map(|(subject, value)| point(subject, None, now, *value))
                .collect(),
        ),
        Points::Text(texts) => Data::Gauge(
            texts
                .iter()
                .map(|(subject, text)| point(subject, Some((VALUE, text)), now, Value::from(true)))
                .collect(),
        ),
    };
    Metric {
        name: family.name().as_str().to_owned(),
        description: family.description().to_owned(),
        unit: String::new(),
        data,
        metadata: vec![(
            TYPE.to_owned(),
            Attribute::String(family.points().type_name().to_owned()),
        )],
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_metrics::{
        Family, LabelSet, Number as Value, Subject, Total, label_name, metric_name,
    };

    use super::{NODE, OBJECT, SERVICE, TYPE, VALUE, answered, resource};
    use crate::otlp::Value as Attribute;
    use crate::otlp::metrics::{Data, DataPoint, Metric, Number};

    fn string(text: &str) -> Attribute {
        Attribute::String(text.to_owned())
    }

    /// Each type as its metric: a counter a monotonic sum, a gauge a gauge,
    /// a string a gauge of 1 carrying its text; the object and the fields
    /// attributes, an empty field none; no unit; the provider the resource.
    #[test]
    fn each_type_is_its_metric() {
        let subject = Subject {
            object: Some("a.service".to_owned()),
            labels: LabelSet::new()
                .with(label_name!("class"), "push")
                .with(label_name!("empty"), ""),
        };
        let families = [
            Family::counter(
                metric_name!("io.atomos.Example", "Pushes"),
                "Pushes",
                BTreeMap::from([(subject.clone(), Total::count(3))]),
            ),
            Family::gauge(
                metric_name!("io.atomos.Example", "Ratio"),
                "A ratio",
                BTreeMap::from([(
                    Subject::default(),
                    Value::real(0.5).unwrap_or(Value::from(0_i64)),
                )]),
            ),
            Family::text(
                metric_name!("io.atomos.Example", "State"),
                "A state",
                BTreeMap::from([(subject, "active".to_owned())]),
            ),
            Family::gauge(
                metric_name!("io.atomos.Example", "None"),
                "",
                BTreeMap::new(),
            ),
        ];
        let resource = resource("io.atomos.Example", &families, 7);
        assert_eq!(
            resource.attributes,
            [(SERVICE.to_owned(), string("io.atomos.Example"))]
        );
        let attributes = vec![
            (OBJECT.to_owned(), string("a.service")),
            ("class".to_owned(), string("push")),
        ];
        let metadata = |kind: &str| vec![(TYPE.to_owned(), string(kind))];
        assert_eq!(
            resource.metrics,
            [
                Metric {
                    name: "io.atomos.Example.Pushes".to_owned(),
                    description: "Pushes".to_owned(),
                    unit: String::new(),
                    data: Data::Sum {
                        monotonic: true,
                        data_points: vec![DataPoint {
                            attributes: attributes.clone(),
                            time_unix_nano: 7,
                            value: Number::Int(3),
                        }],
                    },
                    metadata: metadata("counter"),
                },
                Metric {
                    name: "io.atomos.Example.Ratio".to_owned(),
                    description: "A ratio".to_owned(),
                    unit: String::new(),
                    data: Data::Gauge(vec![DataPoint {
                        attributes: Vec::new(),
                        time_unix_nano: 7,
                        value: Number::Double(0.5),
                    }]),
                    metadata: metadata("gauge"),
                },
                Metric {
                    name: "io.atomos.Example.State".to_owned(),
                    description: "A state".to_owned(),
                    unit: String::new(),
                    data: Data::Gauge(vec![DataPoint {
                        attributes: [(VALUE.to_owned(), string("active"))]
                            .into_iter()
                            .chain(attributes)
                            .collect(),
                        time_unix_nano: 7,
                        value: Number::Int(1),
                    }]),
                    metadata: metadata("string"),
                },
            ]
        );
    }

    /// The node's own family: one point a provider, 1 where it answered.
    #[test]
    fn whether_each_provider_answered_is_a_family_of_the_node_s() {
        let families = answered(&BTreeMap::from([
            ("io.atomos.Brake".to_owned(), true),
            ("io.atomos.FeedsSets".to_owned(), false),
        ]));
        let resource = resource(NODE, &families, 9);
        let Data::Gauge(points) = &resource.metrics[0].data else {
            panic!("{resource:?}");
        };
        assert_eq!(resource.metrics[0].name, "io.atomos.Node.SourceAnswered");
        assert_eq!(
            points
                .iter()
                .map(|point| (point.attributes.clone(), point.value))
                .collect::<Vec<_>>(),
            [
                (
                    vec![("source".to_owned(), string("io.atomos.Brake"))],
                    Number::Int(1)
                ),
                (
                    vec![("source".to_owned(), string("io.atomos.FeedsSets"))],
                    Number::Int(0)
                ),
            ]
        );
    }
}
