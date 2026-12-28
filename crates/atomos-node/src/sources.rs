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
//! | what its numbers measure, where the family says it | the metric's unit, as UCUM spells it ([`Measure::ucum`]) |
//! | its type | the metric's metadata [`TYPE`], and its kind: a counter a monotonic cumulative sum, a gauge a gauge, a string a gauge of 1 whose attribute [`VALUE`] is the text, a histogram -- three counter families on the interface, read as one ([`atomos_metrics::wire`]) -- a cumulative histogram of its explicit bounds |
//! | a metric's object | its data point's attribute [`OBJECT`] |
//! | a metric's fields | its data point's attributes, but where a value is empty |
//! | a metric | a data point at the moment of the reading -- the interface carries no time -- with no start time |
//!
//! The interface has no unit: a family read from it says no measure, and
//! its metric carries no unit until the one table of names (M7.57) gives
//! each family its measure; a family of the node's own says its measure
//! now. A string is carried as OpenTelemetry's Prometheus compatibility
//! carries an info's or a state set's labels
//! (<https://opentelemetry.io/docs/specs/otel/compatibility/prometheus_and_openmetrics/>),
//! a gauge of 1 with the text an attribute, and with no unit, whatever its
//! family measures. A family of the type `object` is no metric OTLP
//! carries, and is not shipped.
//!
//! Each provider is a resource of its own, named by its interface as
//! `service.name`; nothing in it names the machine or its site, which the
//! project's ingest sets from the certificate the machine shows
//! (grafana-dashboards §1.1), and no provider can write a field that does
//! ([`atomos_metrics::name::RESERVED`]).

use std::collections::BTreeMap;

use atomos_catalogue::runtime::Measure;
use atomos_metrics::histogram::Distribution;
use atomos_metrics::{Family, LabelSet, Number as Value, Points, Subject, label_name, metric_name};

use crate::otlp::Scope;
use crate::otlp::Value as Attribute;
use crate::otlp::metrics::{Data, DataPoint, HistogramDataPoint, Metric, Number, Resource};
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
pub const NODE: &str = atomos_namespace::reverse_domain!("Node");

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
        metric_name!("Node", "SourceAnswered"),
        "Whether each provider of metrics answered the reading in its time with a reading \
         atomos reads: 1 yes, 0 no",
        values,
    )]
}

/// The attributes of `subject`'s data point: `extra` and the object before
/// its fields, of which none is empty ([`atomos_metrics::LabelSet`]).
fn attributes(subject: &Subject, extra: Option<(&str, &str)>) -> Vec<(String, Attribute)> {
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
    attributes
}

/// A data point of `subject` at `now`, `extra` among its attributes.
fn point(subject: &Subject, extra: Option<(&str, &str)>, now: u64, value: Value) -> DataPoint {
    DataPoint {
        attributes: attributes(subject, extra),
        time_unix_nano: now,
        value: match (value.integer(), value.float()) {
            (Some(integer), _) => Number::Int(integer),
            (None, float) => Number::Double(float.unwrap_or_default()),
        },
    }
}

/// A histogram's data point of `subject` at `now`: its count, its sum, the
/// count of each bucket and their bounds.
fn distribution(subject: &Subject, now: u64, reading: &Distribution) -> HistogramDataPoint {
    HistogramDataPoint {
        attributes: attributes(subject, None),
        time_unix_nano: now,
        count: reading.count(),
        sum: Some(reading.sum().number().nearest()),
        bucket_counts: reading.counts().to_vec(),
        explicit_bounds: reading.bounds().as_slice().to_vec(),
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
        Points::Histogram(readings) => Data::Histogram(
            readings
                .iter()
                .map(|(subject, reading)| distribution(subject, now, reading))
                .collect(),
        ),
    };
    Metric {
        name: family.name().as_str().to_owned(),
        description: family.description().to_owned(),
        // A string's family keeps no measure (`Family::measured`).
        unit: family.measure().map_or_default(Measure::ucum).to_owned(),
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

    use atomos_catalogue::runtime::{Bytes, Measure};
    use atomos_metrics::histogram::{Distribution, Histogram};
    use atomos_metrics::{
        Family, LabelSet, Number as Value, Subject, Total, label_name, metric_name,
    };

    use super::{NODE, OBJECT, SERVICE, TYPE, VALUE, answered, resource};
    use crate::otlp::Value as Attribute;
    use crate::otlp::metrics::{Data, DataPoint, HistogramDataPoint, Metric, Number};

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
                metric_name!("Example", "Pushes"),
                "Pushes",
                BTreeMap::from([(subject.clone(), Total::count(3))]),
            ),
            Family::gauge(
                metric_name!("Example", "Ratio"),
                "A ratio",
                BTreeMap::from([(
                    Subject::default(),
                    Value::real(0.5).unwrap_or(Value::from(0_i64)),
                )]),
            ),
            Family::text(
                metric_name!("Example", "State"),
                "A state",
                BTreeMap::from([(subject, "active".to_owned())]),
            ),
            Family::gauge(metric_name!("Example", "None"), "", BTreeMap::new()),
        ];
        let resource = resource("de.ts13.atomos.Example", &families, 7);
        assert_eq!(
            resource.attributes,
            [(SERVICE.to_owned(), string("de.ts13.atomos.Example"))]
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
                    name: "de.ts13.atomos.Example.Pushes".to_owned(),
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
                    name: "de.ts13.atomos.Example.Ratio".to_owned(),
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
                    name: "de.ts13.atomos.Example.State".to_owned(),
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

    /// Verifies: REQ-OBSERVE-381, REQ-OBSERVE-382. Technique: partition.
    /// Oracle: specification -- a family's measure its metric's unit in
    /// UCUM, none for a string's; a histogram one OTLP histogram data point
    /// a subject: its count, its sum, each bucket's count and the bounds.
    #[test]
    fn a_measure_is_the_unit_and_a_histogram_one_point_a_subject() {
        static SPENT: Histogram = Histogram::constant(
            metric_name!("Example", "Spent"),
            Measure::Seconds,
            &[0.5, 2.0],
        );
        let subject = Subject {
            object: Some("a.service".to_owned()),
            labels: LabelSet::new().with(label_name!("route"), "/"),
        };
        let reading =
            Distribution::new(SPENT.bounds(), &[1, 0, 2], Total::count(7)).expect("a reading");
        let families = [
            SPENT.family("Time spent", BTreeMap::from([(subject.clone(), reading)])),
            Family::gauge(
                metric_name!("Example", "Held"),
                "Memory held",
                BTreeMap::from([(Subject::default(), Value::from(4_096_i64))]),
            )
            .measured(Measure::Bytes(Bytes::Memory)),
            Family::text(
                metric_name!("Example", "State"),
                "A state",
                BTreeMap::from([(Subject::default(), "on".to_owned())]),
            )
            .measured(Measure::Count),
        ];
        // A string's family refuses a measure: it keeps none to ship.
        assert_eq!(families[2].measure(), None);
        let resource = resource("de.ts13.atomos.Example", &families, 7);
        assert_eq!(
            resource
                .metrics
                .iter()
                .map(|metric| (metric.unit.as_str(), metric.metadata.clone()))
                .collect::<Vec<_>>(),
            [
                ("s", vec![(TYPE.to_owned(), string("histogram"))]),
                ("By", vec![(TYPE.to_owned(), string("gauge"))]),
                ("", vec![(TYPE.to_owned(), string("string"))]),
            ]
        );
        assert_eq!(
            resource.metrics[0].data,
            Data::Histogram(vec![HistogramDataPoint {
                attributes: vec![
                    (OBJECT.to_owned(), string("a.service")),
                    ("route".to_owned(), string("/")),
                ],
                time_unix_nano: 7,
                count: 3,
                sum: Some(7.0),
                bucket_counts: vec![1, 0, 2],
                explicit_bounds: vec![0.5, 2.0],
            }])
        );
        // A yes or a no measures nothing: no unit.
        let source = BTreeMap::from([("de.ts13.atomos.Brake".to_owned(), true)]);
        let node = super::resource(NODE, &answered(&source), 7);
        assert_eq!(node.metrics[0].unit, "");
    }

    /// The node's own family: one point a provider, 1 where it answered.
    #[test]
    fn whether_each_provider_answered_is_a_family_of_the_node_s() {
        let families = answered(&BTreeMap::from([
            ("de.ts13.atomos.Brake".to_owned(), true),
            ("de.ts13.atomos.FeedsSets".to_owned(), false),
        ]));
        let resource = resource(NODE, &families, 9);
        let Data::Gauge(points) = &resource.metrics[0].data else {
            panic!("{resource:?}");
        };
        assert_eq!(
            resource.metrics[0].name,
            "de.ts13.atomos.Node.SourceAnswered"
        );
        assert_eq!(
            points
                .iter()
                .map(|point| (point.attributes.clone(), point.value))
                .collect::<Vec<_>>(),
            [
                (
                    vec![("source".to_owned(), string("de.ts13.atomos.Brake"))],
                    Number::Int(1)
                ),
                (
                    vec![("source".to_owned(), string("de.ts13.atomos.FeedsSets"))],
                    Number::Int(0)
                ),
            ]
        );
    }
}
