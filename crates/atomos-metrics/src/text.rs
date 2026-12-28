// SPDX-License-Identifier: Apache-2.0

//! The families of a program that runs in a pod, written as Prometheus's
//! text exposition for the plane's scraper (decision 0278's declared
//! `metrics` endpoint; decision 0324 as amended on 2026-12-27): a pod has
//! no `/run/systemd/report/` to answer at, so its program renders the same
//! [`Family`] values the host's providers answer `io.systemd.Metrics`
//! with, through this one writer. No program writes text of its own.
//!
//! The form is Prometheus's text format 1.0.0 with names in UTF-8
//! (<https://prometheus.io/docs/instrumenting/exposition_formats/>), as
//! its [`CONTENT_TYPE`] says: a family's name has dots, so it is written
//! quoted inside the braces, `{"de.ts13.atomos.Example.Pushes",class="a"} 3`,
//! and in its `# HELP` and `# TYPE` lines. Each family's samples are the
//! series `atomos-node`'s mapping to OTLP makes of a host's family
//! (decision 0324 §6), so that one family is one series whichever way it
//! came, where the store keeps an OTLP metric's name as it is sent and
//! adds no suffix of its unit or type:
//!
//! | Family | Its samples |
//! | --- | --- |
//! | counter | `# TYPE counter`, one sample a subject, the name unsuffixed |
//! | gauge | `# TYPE gauge`, one sample a subject |
//! | string | `# TYPE gauge`, a sample of 1 a subject, its text the label `value` |
//! | histogram | `# TYPE histogram`, `<name>_bucket{le}` a bucket, `<name>_sum`, `<name>_count` |
//!
//! A subject's object is the label `object`, before its fields. A family
//! with no metric is not written. The text carries no unit: Prometheus's
//! text format has no line for one, and the `# UNIT` line of the
//! `OpenMetrics` format asks for a name that ends in the unit, which a
//! family's name under its interface does not. Nor does a counter's name
//! end in `_total`: the plane types and measures atomos's own families by
//! the one table of metric names, not by their names (decision 0278 §6 as
//! amended on 2026-12-28). That vmagent at the pinned `VictoriaMetrics` reads
//! the quoted names is shown by the writer's first user (roadmap M23.7).
//!
//! What the writer takes is typed: a name is a [`crate::name::MetricName`]
//! or a [`crate::name::LabelName`] -- letters, digits, `_`, `-` and dots
//! -- and a number is finite. What can hold any character -- a
//! description, an object, a field's value, a string's text -- is escaped
//! as the format escapes it: a backslash, a double quote in a quoted
//! string, and a line feed. The writer parses nothing; no fuzz target is
//! needed for it, and its escaping is held by a property test against a
//! reader of the format written apart from it (`tests/text.rs`).

use crate::family::{Family, Number, Points, Subject};
use crate::name::BOUND;

/// The media type of what [`written`] writes, as a scraper is answered
/// with it.
pub const CONTENT_TYPE: &str = "text/plain; version=1.0.0; charset=utf-8; escaping=allow-utf-8";

/// The label a string's text is said in, as `atomos-node` says it.
const VALUE: &str = "value";

/// The label a subject's object is said in, as `atomos-node` says it.
const OBJECT: &str = "object";

/// A label a sample has beside its subject's: its name and its value.
type Label<'a> = Option<(&'a str, &'a str)>;

/// A finite number in the shortest form that reads back as it, as Go's
/// `strconv.FormatFloat(value, 'g', -1, 64)` spells it -- the form of
/// Prometheus's own writers and of `le` in the stores that read them:
/// plain decimals from 10^-4 to below 10^6, else `d.ddde±XX`, the exponent
/// at least two digits.
pub(crate) fn float(value: f64) -> String {
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or_default();
    if (-4..6).contains(&exponent) {
        return format!("{value}");
    }
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("{mantissa}e{sign}{:02}", exponent.unsigned_abs())
}

/// A bound as a bucket's label `le` says it: `+Inf` beyond every bound.
pub(crate) fn bound(bound: Option<f64>) -> String {
    bound.map_or_else(|| "+Inf".to_owned(), float)
}

/// `text` as a quoted string of the format writes it: a backslash, a
/// double quote and a line feed escaped.
fn quoted(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out.push('"');
}

/// `text` as a `# HELP` line's text: a backslash and a line feed escaped.
fn help(out: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
}

/// A number as a sample's value: an integer as one, a float by [`float`].
fn value(number: Number) -> String {
    number.integer().map_or_else(
        || float(number.float().unwrap_or_default()),
        |integer| integer.to_string(),
    )
}

/// One sample: the series `name` of `subject`, `first` before its object
/// and `last` after its fields, of `value`.
fn sample(
    out: &mut String,
    name: &str,
    subject: &Subject,
    (first, last): (Label<'_>, Label<'_>),
    value: &str,
) {
    out.push('{');
    quoted(out, name);
    let labels = first
        .into_iter()
        .chain(subject.object.as_deref().map(|object| (OBJECT, object)))
        .chain(
            subject
                .labels
                .iter()
                .map(|(name, value)| (name.as_str(), value)),
        )
        .chain(last);
    for (label, text) in labels {
        out.push(',');
        out.push_str(label);
        out.push('=');
        quoted(out, text);
    }
    out.push_str("} ");
    out.push_str(value);
    out.push('\n');
}

/// `families` as Prometheus's text format 1.0.0 writes them, in their
/// order, each subject in its order.
#[must_use]
pub fn written(families: &[Family]) -> String {
    let mut out = String::new();
    for family in families.iter().filter(|family| !family.points().is_empty()) {
        let name = family.name().as_str();
        let kind = match family.points() {
            Points::Counter(_) => "counter",
            Points::Gauge(_) | Points::Text(_) => "gauge",
            Points::Histogram(_) => "histogram",
        };
        out.push_str("# HELP ");
        quoted(&mut out, name);
        out.push(' ');
        help(&mut out, family.description());
        out.push_str("\n# TYPE ");
        quoted(&mut out, name);
        out.push(' ');
        out.push_str(kind);
        out.push('\n');
        match family.points() {
            Points::Counter(totals) => {
                for (subject, total) in totals {
                    sample(
                        &mut out,
                        name,
                        subject,
                        (None, None),
                        &value(total.number()),
                    );
                }
            }
            Points::Gauge(values) => {
                for (subject, number) in values {
                    sample(&mut out, name, subject, (None, None), &value(*number));
                }
            }
            Points::Text(texts) => {
                for (subject, text) in texts {
                    sample(&mut out, name, subject, (Some((VALUE, text)), None), "1");
                }
            }
            Points::Histogram(readings) => {
                let (buckets, sum, count) = (
                    format!("{name}_bucket"),
                    format!("{name}_sum"),
                    format!("{name}_count"),
                );
                let field = BOUND;
                for (subject, reading) in readings {
                    for (limit, below) in reading.buckets() {
                        let limit = bound(limit);
                        let label = Some((field.as_str(), limit.as_str()));
                        sample(
                            &mut out,
                            &buckets,
                            subject,
                            (None, label),
                            &below.to_string(),
                        );
                    }
                    sample(
                        &mut out,
                        &sum,
                        subject,
                        (None, None),
                        &value(reading.sum().number()),
                    );
                    sample(
                        &mut out,
                        &count,
                        subject,
                        (None, None),
                        &reading.count().to_string(),
                    );
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_catalogue::runtime::Measure;

    use super::{CONTENT_TYPE, float, written};
    use crate::family::{Family, LabelSet, Number, Subject, Total};
    use crate::histogram::{Distribution, Histogram};
    use crate::{label_name, metric_name};

    /// Verifies: REQ-OBSERVE-383. Technique: boundary. Oracle: specification
    /// -- Go's `strconv.FormatFloat(v, 'g', -1, 64)`, which switches to an
    /// exponent below 10^-4 and from 10^6, its exponent of two digits at
    /// least.
    #[test]
    fn a_float_is_spelt_as_prometheus_s_writers_spell_it() {
        for (value, spelt) in [
            (0.0, "0"),
            (-0.0, "-0"),
            (1.0, "1"),
            (0.5, "0.5"),
            (0.0001, "0.0001"),
            (0.000_099_9, "9.99e-05"),
            (0.00001, "1e-05"),
            (999_999.0, "999999"),
            (1_000_000.0, "1e+06"),
            (123_456_789.0, "1.23456789e+08"),
            (-2.5, "-2.5"),
            (1e100, "1e+100"),
            (5e-324, "5e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
            (0.1 + 0.2, "0.30000000000000004"),
        ] {
            assert_eq!(float(value), spelt, "{value:e}");
            assert_eq!(spelt.parse::<f64>().map(f64::to_bits), Ok(value.to_bits()));
        }
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition. Oracle:
    /// specification -- the text format 1.0.0's lines, written out by hand:
    /// each kind of family once, a quoted name, an object, an escaped
    /// value and description, a family with no metric left out.
    #[test]
    fn each_family_is_written_as_the_text_format_says() {
        const DURATION: Histogram = Histogram::constant(
            metric_name!("Example", "Duration"),
            Measure::Seconds,
            &[0.25, 1_000_000.0],
        );
        let class = label_name!("class");
        let unit = Subject {
            object: Some("a.service".to_owned()),
            labels: LabelSet::new().with(class.clone(), "say \"hi\"\\\n"),
        };
        let reading = Distribution::new(
            DURATION.bounds(),
            &[1, 2, 0],
            Total::new(Number::real(0.75).unwrap_or(Number::from(0_i64)))
                .unwrap_or(Total::count(0)),
        );
        let Ok(reading) = reading else {
            panic!("{reading:?}");
        };
        let families = [
            Family::counter(
                metric_name!("Example", "Pushes"),
                "Pushes taken\\, and a second line\nhere",
                BTreeMap::from([
                    (Subject::default(), Total::count(3)),
                    (unit.clone(), Total::count(u128::from(u64::MAX))),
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
                "A state",
                BTreeMap::from([(unit.clone(), "active".to_owned())]),
            ),
            Family::gauge(metric_name!("Example", "None"), "Nothing", BTreeMap::new()),
            DURATION.family(
                "How long",
                BTreeMap::from([(Subject::from(LabelSet::new().with(class, "a")), reading)]),
            ),
        ];
        assert_eq!(
            written(&families),
            concat!(
                "# HELP \"de.ts13.atomos.Example.Pushes\" Pushes taken\\\\, and a second line\\nhere\n",
                "# TYPE \"de.ts13.atomos.Example.Pushes\" counter\n",
                "{\"de.ts13.atomos.Example.Pushes\"} 3\n",
                "{\"de.ts13.atomos.Example.Pushes\",object=\"a.service\",class=\"say \\\"hi\\\"\\\\\\n\"} 1.8446744073709552e+19\n",
                "# HELP \"de.ts13.atomos.Example.Ratio\" \n",
                "# TYPE \"de.ts13.atomos.Example.Ratio\" gauge\n",
                "{\"de.ts13.atomos.Example.Ratio\"} -0.25\n",
                "# HELP \"de.ts13.atomos.Example.State\" A state\n",
                "# TYPE \"de.ts13.atomos.Example.State\" gauge\n",
                "{\"de.ts13.atomos.Example.State\",value=\"active\",object=\"a.service\",class=\"say \\\"hi\\\"\\\\\\n\"} 1\n",
                "# HELP \"de.ts13.atomos.Example.Duration\" How long\n",
                "# TYPE \"de.ts13.atomos.Example.Duration\" histogram\n",
                "{\"de.ts13.atomos.Example.Duration_bucket\",class=\"a\",le=\"0.25\"} 1\n",
                "{\"de.ts13.atomos.Example.Duration_bucket\",class=\"a\",le=\"1e+06\"} 3\n",
                "{\"de.ts13.atomos.Example.Duration_bucket\",class=\"a\",le=\"+Inf\"} 3\n",
                "{\"de.ts13.atomos.Example.Duration_sum\",class=\"a\"} 0.75\n",
                "{\"de.ts13.atomos.Example.Duration_count\",class=\"a\"} 3\n",
            )
        );
        assert_eq!(written(&[]), "");
        assert!(CONTENT_TYPE.starts_with("text/plain; version=1.0.0;"));
    }
}
