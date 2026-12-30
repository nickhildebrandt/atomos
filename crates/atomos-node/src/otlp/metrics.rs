// SPDX-License-Identifier: Apache-2.0

//! OpenTelemetry's metrics as the shipper sends them: an
//! `ExportMetricsServiceRequest` (`metrics_service.proto`) of resources,
//! each with one scope and its metrics (`metrics.proto`), each metric a
//! gauge or a cumulative sum of numbers, or a cumulative histogram of
//! explicit buckets. [`Request::written`] writes one,
//! the body of a `POST` to `/v1/metrics`; [`read`] reads one back, for a
//! test's receiver and the round trip.
//!
//! A data point's start is never written: a sample the shipper takes knows
//! no time its count began, and OpenTelemetry's compatibility with
//! Prometheus leaves `start_time_unix_nano` unset for a sample without a
//! created time
//! (<https://opentelemetry.io/docs/specs/otel/compatibility/prometheus_and_openmetrics/>).
//! A sum is always cumulative, as a counter the kernel keeps is.
//!
//! The reader reads past a field the schema does not know, or that the
//! shipper does not write -- a schema's URL, a data point's start, its
//! exemplars and flags -- of any wire type but a group, as protobuf
//! requires, and merges a field of a message given twice as protobuf merges
//! it: the last of a scalar, both of a repeated field, a member of a
//! `oneof` given again merged into itself and the other member replacing
//! it. Of what the shipper does not send, it refuses a resource's second
//! scope's metrics, an exponential histogram, a summary, a metric with
//! neither a gauge, a sum nor a histogram, a sum or a histogram that is not
//! cumulative, a data point without its number, and an attribute as the
//! logs' reader refuses one. A histogram's data point is read as it is
//! said: its bucket counts are held neither to its bounds nor to its count,
//! and a sum not said is none -- the reader is a test's receiver, and what
//! it reads is compared with what was written.

use atomos_protobuf::Fields;

use super::request::{read_attribute, read_resource, read_scope};
use super::{
    Error, Scope, Value, attributes_len, fixed64_len, put_attributes, put_fixed64, put_resource,
    put_text, resource_len, text_len,
};

/// `AGGREGATION_TEMPORALITY_CUMULATIVE` of `metrics.proto`'s
/// `AggregationTemporality`: each data point counts from one fixed start.
const CUMULATIVE: u64 = 2;

/// One export (`ExportMetricsServiceRequest` of `metrics_service.proto`)
/// as the shipper sends it: its resources, in order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// Each resource with its metrics (`resource_metrics`, field 1).
    pub resources: Vec<Resource>,
}

/// One resource's metrics (`ResourceMetrics` of `metrics.proto`) with its
/// one scope's (`ScopeMetrics`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Resource {
    /// What the metrics come from -- a machine -- by its attributes
    /// (`ResourceMetrics.resource`, field 1; `Resource.attributes`,
    /// field 1).
    pub attributes: Vec<(String, Value)>,
    /// The scope that produced them (`ScopeMetrics.scope`, field 1).
    pub scope: Scope,
    /// The metrics, in order (`ScopeMetrics.metrics`, field 2).
    pub metrics: Vec<Metric>,
}

/// One metric (`Metric` of `metrics.proto`): what is measured, and its data
/// points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metric {
    /// Its name (`name`, field 1).
    pub name: String,
    /// What it measures, for a person (`description`, field 2).
    pub description: String,
    /// Its unit, as the Unified Code for Units of Measure writes it (`unit`,
    /// field 3).
    pub unit: String,
    /// Its data points, a gauge's or a sum's (the `oneof data`).
    pub data: Data,
    /// What else is known of the metric as a whole, in order (`metadata`,
    /// field 12).
    pub metadata: Vec<(String, Value)>,
}

/// A metric's data points and what they are (`Metric`'s `oneof data`): the
/// three of its five members atomos sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// A value sampled at a moment, free to rise and fall (`gauge`, field
    /// 5; `Gauge.data_points`, field 1).
    Gauge(Vec<DataPoint>),
    /// A running total, each data point counted from one start (`sum`,
    /// field 7; `Sum.aggregation_temporality`, field 2, cumulative).
    Sum {
        /// Whether it only ever grows, as a counter does
        /// (`Sum.is_monotonic`, field 3).
        monotonic: bool,
        /// Its data points (`Sum.data_points`, field 1).
        data_points: Vec<DataPoint>,
    },
    /// Counts of observations in explicit buckets, each data point counted
    /// from one start (`histogram`, field 9; `Histogram.data_points`, field
    /// 1; `.aggregation_temporality`, field 2, cumulative).
    Histogram(Vec<HistogramDataPoint>),
}

/// One sample of a histogram (`HistogramDataPoint` of `metrics.proto`).
///
/// Two are equal where their numbers are the same bits, as the wire
/// carries them.
#[derive(Debug, Clone)]
pub struct HistogramDataPoint {
    /// What tells it from the metric's other data points, in order
    /// (`attributes`, field 9).
    pub attributes: Vec<(String, Value)>,
    /// When it was taken, in nanoseconds since the Unix epoch; 0 for
    /// unknown (`time_unix_nano`, field 3, `fixed64`).
    pub time_unix_nano: u64,
    /// How many observations it counts (`count`, field 4, `fixed64`).
    pub count: u64,
    /// Their sum, where it is said (`sum`, field 5, an optional `double`).
    pub sum: Option<f64>,
    /// How many fell in each bucket, the last beyond every bound
    /// (`bucket_counts`, field 6, packed `fixed64`).
    pub bucket_counts: Vec<u64>,
    /// The buckets' upper bounds, each inclusive, in order
    /// (`explicit_bounds`, field 7, packed `double`).
    pub explicit_bounds: Vec<f64>,
}

impl PartialEq for HistogramDataPoint {
    fn eq(&self, other: &Self) -> bool {
        let bits = |values: &[f64]| {
            values
                .iter()
                .map(|value| value.to_bits())
                .collect::<Vec<_>>()
        };
        self.attributes == other.attributes
            && self.time_unix_nano == other.time_unix_nano
            && self.count == other.count
            && self.sum.map(f64::to_bits) == other.sum.map(f64::to_bits)
            && self.bucket_counts == other.bucket_counts
            && bits(&self.explicit_bounds) == bits(&other.explicit_bounds)
    }
}

impl Eq for HistogramDataPoint {}

/// One sample of a metric (`NumberDataPoint` of `metrics.proto`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPoint {
    /// What tells it from the metric's other data points, in order
    /// (`attributes`, field 7).
    pub attributes: Vec<(String, Value)>,
    /// When it was taken, in nanoseconds since the Unix epoch; 0 for
    /// unknown (`time_unix_nano`, field 3, `fixed64`).
    pub time_unix_nano: u64,
    /// Its value.
    pub value: Number,
}

/// A data point's value (`NumberDataPoint`'s `oneof value`).
///
/// Two are equal where they are the same member with the same bits, as
/// the wire carries them: a NaN equals itself, and 0.0 is not -0.0, so that
/// whatever is written reads back equal.
#[derive(Debug, Clone, Copy)]
pub enum Number {
    /// A whole number (`as_int`, field 6, `sfixed64`).
    Int(i64),
    /// A floating-point number (`as_double`, field 4, `double`).
    Double(f64),
}

impl Number {
    /// The member's field number in `NumberDataPoint`.
    fn number(self) -> u32 {
        match self {
            Self::Int(_) => 6,
            Self::Double(_) => 4,
        }
    }

    /// The eight bytes it is written as, as the little-endian number they
    /// are: an `sfixed64`'s two's complement, a `double`'s IEEE 754 bits.
    fn bits(self) -> u64 {
        match self {
            Self::Int(value) => value.cast_unsigned(),
            Self::Double(value) => value.to_bits(),
        }
    }
}

impl PartialEq for Number {
    fn eq(&self, other: &Self) -> bool {
        self.number() == other.number() && self.bits() == other.bits()
    }
}

impl Eq for Number {}

impl Request {
    /// The request in protobuf's binary encoding: the body of a `POST` to
    /// `/v1/metrics` with `Content-Type: application/x-protobuf`.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.written_len());
        for resource in &self.resources {
            resource.put(&mut out);
        }
        out
    }

    /// How many bytes [`Request::written`] gives, counted without writing.
    #[must_use]
    pub fn written_len(&self) -> usize {
        self.resources
            .iter()
            // ExportMetricsServiceRequest.resource_metrics = 1.
            .map(|resource| atomos_protobuf::delimited_len(1, resource.len()))
            .sum()
    }
}

impl Resource {
    /// How many bytes the `ResourceMetrics` takes, without its key and
    /// length.
    fn len(&self) -> usize {
        resource_len(&self.attributes) + atomos_protobuf::delimited_len(2, self.scope_metrics_len())
    }

    /// How many bytes the `ScopeMetrics` takes, without its key and length.
    fn scope_metrics_len(&self) -> usize {
        self.scope.len() + self.metrics.iter().map(Metric::written_len).sum::<usize>()
    }

    /// The resource appended as a `ResourceMetrics`, its fields in the
    /// order of their numbers as protobuf's own writers write them.
    fn put(&self, out: &mut Vec<u8>) {
        // ExportMetricsServiceRequest.resource_metrics = 1.
        atomos_protobuf::put_delimited_head(out, 1, self.len());
        // ResourceMetrics.resource = 1.
        put_resource(out, &self.attributes);
        // ResourceMetrics.scope_metrics = 2, written even when empty.
        atomos_protobuf::put_delimited_head(out, 2, self.scope_metrics_len());
        // ScopeMetrics.scope = 1.
        self.scope.put(out);
        // ScopeMetrics.metrics = 2.
        for metric in &self.metrics {
            metric.put(out);
        }
    }
}

impl Metric {
    /// How many bytes the metric takes in a request: its key, its length
    /// and the `Metric`. What a batcher adds up to stay under a bound; the
    /// lengths of the scope's and the resource's metrics around the
    /// metrics grow by a byte now and then as metrics are added, which
    /// [`Request::written_len`] counts.
    #[must_use]
    pub fn written_len(&self) -> usize {
        // ScopeMetrics.metrics = 2.
        atomos_protobuf::delimited_len(2, self.len())
    }

    /// How many bytes the `Metric` takes, without its key and length.
    fn len(&self) -> usize {
        text_len(1, &self.name)
            + text_len(2, &self.description)
            + text_len(3, &self.unit)
            + atomos_protobuf::delimited_len(self.data.number(), self.data.len())
            + attributes_len(12, &self.metadata)
    }

    /// The metric appended as a `Metric`, its fields in the order of their
    /// numbers.
    fn put(&self, out: &mut Vec<u8>) {
        // ScopeMetrics.metrics = 2.
        atomos_protobuf::put_delimited_head(out, 2, self.len());
        // Metric.name = 1, .description = 2, .unit = 3.
        put_text(out, 1, &self.name);
        put_text(out, 2, &self.description);
        put_text(out, 3, &self.unit);
        // Metric.gauge = 5 or .sum = 7, a member of a oneof: written even
        // when empty.
        self.data.put(out);
        // Metric.metadata = 12.
        put_attributes(out, 12, &self.metadata);
    }
}

impl Data {
    /// The member's field number in `Metric`.
    fn number(&self) -> u32 {
        match self {
            Self::Gauge(_) => 5,
            Self::Sum { .. } => 7,
            Self::Histogram(_) => 9,
        }
    }

    /// How many bytes the `Gauge`, the `Sum` or the `Histogram` takes,
    /// without its key and length.
    fn len(&self) -> usize {
        match self {
            // Histogram.data_points = 1; .aggregation_temporality = 2,
            // cumulative.
            Self::Histogram(data_points) => {
                data_points
                    .iter()
                    .map(|data_point| atomos_protobuf::delimited_len(1, data_point.len()))
                    .sum::<usize>()
                    + atomos_protobuf::key_len(2)
                    + atomos_protobuf::varint_len(CUMULATIVE)
            }
            // Gauge.data_points = 1.
            Self::Gauge(data_points) => data_points_len(data_points),
            // Sum.data_points = 1; .aggregation_temporality = 2, cumulative;
            // .is_monotonic = 3, omitted when false.
            Self::Sum {
                monotonic,
                data_points,
            } => {
                let monotonic = if *monotonic {
                    atomos_protobuf::key_len(3) + atomos_protobuf::varint_len(1)
                } else {
                    0
                };
                data_points_len(data_points)
                    + atomos_protobuf::key_len(2)
                    + atomos_protobuf::varint_len(CUMULATIVE)
                    + monotonic
            }
        }
    }

    /// The data appended as `gauge = 5`, `sum = 7` or `histogram = 9`.
    fn put(&self, out: &mut Vec<u8>) {
        atomos_protobuf::put_delimited_head(out, self.number(), self.len());
        match self {
            Self::Histogram(data_points) => {
                for data_point in data_points {
                    data_point.put(out);
                }
                atomos_protobuf::put_varint_field(out, 2, CUMULATIVE);
            }
            Self::Gauge(data_points) => put_data_points(out, data_points),
            Self::Sum {
                monotonic,
                data_points,
            } => {
                put_data_points(out, data_points);
                atomos_protobuf::put_varint_field(out, 2, CUMULATIVE);
                if *monotonic {
                    atomos_protobuf::put_varint_field(out, 3, 1);
                }
            }
        }
    }
}

/// How many bytes `data_points` take as `data_points = 1` of a `Gauge` or a
/// `Sum`, each with its key and length.
fn data_points_len(data_points: &[DataPoint]) -> usize {
    data_points
        .iter()
        .map(|data_point| atomos_protobuf::delimited_len(1, data_point.len()))
        .sum()
}

/// `data_points` appended as `data_points = 1`, in order.
fn put_data_points(out: &mut Vec<u8>, data_points: &[DataPoint]) {
    for data_point in data_points {
        data_point.put(out);
    }
}

impl DataPoint {
    /// How many bytes the `NumberDataPoint` takes, without its key and
    /// length.
    fn len(&self) -> usize {
        // NumberDataPoint.time_unix_nano = 3, omitted when 0; the value,
        // a member of a oneof, written even when 0: its key and eight bytes;
        // .attributes = 7.
        fixed64_len(3, self.time_unix_nano)
            + atomos_protobuf::key_len(self.value.number())
            + 8
            + attributes_len(7, &self.attributes)
    }

    /// The data point appended as a `NumberDataPoint`, its fields in the
    /// order of their numbers: the time, the value, the attributes.
    fn put(&self, out: &mut Vec<u8>) {
        // Gauge.data_points = 1, Sum.data_points = 1.
        atomos_protobuf::put_delimited_head(out, 1, self.len());
        // NumberDataPoint.time_unix_nano = 3.
        put_fixed64(out, 3, self.time_unix_nano);
        // NumberDataPoint.as_double = 4 or .as_int = 6.
        atomos_protobuf::put_fixed64(out, self.value.number(), self.value.bits());
        // NumberDataPoint.attributes = 7.
        put_attributes(out, 7, &self.attributes);
    }
}

impl HistogramDataPoint {
    /// How many bytes the `HistogramDataPoint` takes, without its key and
    /// length.
    fn len(&self) -> usize {
        // .time_unix_nano = 3 and .count = 4, omitted when 0; .sum = 5, an
        // optional double, written where it is said; .bucket_counts = 6 and
        // .explicit_bounds = 7, packed, omitted when empty; .attributes = 9.
        fixed64_len(3, self.time_unix_nano)
            + fixed64_len(4, self.count)
            + self.sum.map_or(0, |_| atomos_protobuf::key_len(5) + 8)
            + atomos_protobuf::packed_fixed64_len(6, self.bucket_counts.len())
            + atomos_protobuf::packed_fixed64_len(7, self.explicit_bounds.len())
            + attributes_len(9, &self.attributes)
    }

    /// The data point appended as a `HistogramDataPoint`, its fields in the
    /// order of their numbers.
    fn put(&self, out: &mut Vec<u8>) {
        // Histogram.data_points = 1.
        atomos_protobuf::put_delimited_head(out, 1, self.len());
        put_fixed64(out, 3, self.time_unix_nano);
        put_fixed64(out, 4, self.count);
        if let Some(sum) = self.sum {
            atomos_protobuf::put_fixed64(out, 5, sum.to_bits());
        }
        atomos_protobuf::put_packed_fixed64(out, 6, &self.bucket_counts);
        let bounds: Vec<u64> = self
            .explicit_bounds
            .iter()
            .map(|bound| bound.to_bits())
            .collect();
        atomos_protobuf::put_packed_fixed64(out, 7, &bounds);
        put_attributes(out, 9, &self.attributes);
    }
}

/// The bytes as a request of metrics.
///
/// # Errors
///
/// [`Error`] where the bytes are no protobuf -- cut, a varint too long, a
/// length past its message, a group, an undefined wire type, a field of the
/// wrong wire type, a string not UTF-8 -- or a request other than the
/// shipper writes: a resource's second scope's metrics, a metric with
/// neither a gauge, a sum nor a histogram or with an exponential histogram
/// or a summary, a sum or a histogram that is not cumulative, a data point
/// without its number, an attribute without a value or with one neither a
/// string nor bytes.
pub fn read(bytes: &[u8]) -> Result<Request, Error> {
    let mut request = Request::default();
    let mut fields = Fields::of(bytes, "the request");
    while let Some(field) = fields.next_field()? {
        // ExportMetricsServiceRequest.resource_metrics = 1.
        if field.number() == 1 {
            request.resources.push(read_resource_metrics(
                field.message("a resource's metrics")?,
            )?);
        }
    }
    Ok(request)
}

/// A `ResourceMetrics`.
fn read_resource_metrics(mut fields: Fields<'_>) -> Result<Resource, Error> {
    let mut resource = Resource::default();
    let mut seen = false;
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // ResourceMetrics.resource = 1.
            1 => read_resource(&field, &mut resource.attributes)?,
            // ResourceMetrics.scope_metrics = 2.
            2 => {
                if seen {
                    return Err(Error::Second {
                        what: "scope's metrics",
                        at: field.at(),
                    });
                }
                seen = true;
                read_scope_metrics(field.message("a scope's metrics")?, &mut resource)?;
            }
            _ => {}
        }
    }
    Ok(resource)
}

/// A `ScopeMetrics` read into `resource`.
fn read_scope_metrics(mut fields: Fields<'_>, resource: &mut Resource) -> Result<(), Error> {
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // ScopeMetrics.scope = 1.
            1 => read_scope(field.message("the scope")?, &mut resource.scope)?,
            // ScopeMetrics.metrics = 2.
            2 => resource
                .metrics
                .push(read_metric(field.message("a metric")?)?),
            _ => {}
        }
    }
    Ok(())
}

/// A metric's data as read so far: a member of its `oneof` given again is
/// merged into what it holds, the other member replaces it.
enum Reading {
    /// Neither a gauge nor a sum yet.
    Nothing,
    /// A gauge's data points.
    Gauge(Vec<DataPoint>),
    /// A sum.
    Sum(SumRead),
    /// A histogram.
    Histogram(HistogramRead),
}

/// A histogram as read so far.
struct HistogramRead {
    /// Its aggregation temporality: 0, unspecified, until the field is
    /// read.
    temporality: u64,
    /// Where the temporality is said: its field, or the histogram where it
    /// has none.
    temporality_at: usize,
    /// Its data points.
    data_points: Vec<HistogramDataPoint>,
}

/// A sum as read so far.
struct SumRead {
    /// Its aggregation temporality: 0, unspecified, until the field is
    /// read.
    temporality: u64,
    /// Where the temporality is said: its field, or the sum where it has
    /// none.
    temporality_at: usize,
    /// Whether it only ever grows.
    monotonic: bool,
    /// Its data points.
    data_points: Vec<DataPoint>,
}

/// A `Metric`.
fn read_metric(mut fields: Fields<'_>) -> Result<Metric, Error> {
    let start = fields.start();
    let mut name = String::new();
    let mut description = String::new();
    let mut unit = String::new();
    let mut data = Reading::Nothing;
    let mut metadata = Vec::new();
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // Metric.name = 1.
            1 => name = field.text("a metric's name")?,
            // Metric.description = 2.
            2 => description = field.text("a metric's description")?,
            // Metric.unit = 3.
            3 => unit = field.text("a metric's unit")?,
            // Metric.gauge = 5.
            5 => {
                let mut data_points = match data {
                    Reading::Gauge(data_points) => data_points,
                    Reading::Nothing | Reading::Sum(_) | Reading::Histogram(_) => Vec::new(),
                };
                read_gauge(field.message("a gauge")?, &mut data_points)?;
                data = Reading::Gauge(data_points);
            }
            // Metric.sum = 7.
            7 => {
                let mut sum = match data {
                    Reading::Sum(sum) => sum,
                    Reading::Nothing | Reading::Gauge(_) | Reading::Histogram(_) => SumRead {
                        temporality: 0,
                        temporality_at: field.at(),
                        monotonic: false,
                        data_points: Vec::new(),
                    },
                };
                read_sum(field.message("a sum")?, &mut sum)?;
                data = Reading::Sum(sum);
            }
            // Metric.histogram = 9.
            9 => {
                let mut histogram = match data {
                    Reading::Histogram(histogram) => histogram,
                    Reading::Nothing | Reading::Gauge(_) | Reading::Sum(_) => HistogramRead {
                        temporality: 0,
                        temporality_at: field.at(),
                        data_points: Vec::new(),
                    },
                };
                read_histogram(field.message("a histogram")?, &mut histogram)?;
                data = Reading::Histogram(histogram);
            }
            // The other members of Metric's oneof.
            10 => return Err(unheld_data(field.at(), "an exponential histogram")),
            11 => return Err(unheld_data(field.at(), "a summary")),
            // Metric.metadata = 12.
            12 => metadata.push(read_attribute(&field, "a metric's metadata")?),
            _ => {}
        }
    }
    let data = match data {
        Reading::Nothing => return Err(Error::Dataless { at: start }),
        Reading::Gauge(data_points) => Data::Gauge(data_points),
        Reading::Sum(sum) if sum.temporality == CUMULATIVE => Data::Sum {
            monotonic: sum.monotonic,
            data_points: sum.data_points,
        },
        Reading::Sum(sum) => {
            return Err(Error::UnheldTemporality {
                of: "a sum",
                at: sum.temporality_at,
                number: sum.temporality,
            });
        }
        Reading::Histogram(histogram) if histogram.temporality == CUMULATIVE => {
            Data::Histogram(histogram.data_points)
        }
        Reading::Histogram(histogram) => {
            return Err(Error::UnheldTemporality {
                of: "a histogram",
                at: histogram.temporality_at,
                number: histogram.temporality,
            });
        }
    };
    Ok(Metric {
        name,
        description,
        unit,
        data,
        metadata,
    })
}

/// The error for a metric's data of a type atomos does not send.
fn unheld_data(at: usize, kind: &'static str) -> Error {
    Error::UnheldData { at, kind }
}

/// A `Gauge`'s data points appended to `data_points`.
fn read_gauge(mut fields: Fields<'_>, data_points: &mut Vec<DataPoint>) -> Result<(), Error> {
    while let Some(field) = fields.next_field()? {
        // Gauge.data_points = 1.
        if field.number() == 1 {
            data_points.push(read_data_point(field.message("a data point")?)?);
        }
    }
    Ok(())
}

/// A `Sum` read into `sum`.
fn read_sum(mut fields: Fields<'_>, sum: &mut SumRead) -> Result<(), Error> {
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // Sum.data_points = 1.
            1 => sum
                .data_points
                .push(read_data_point(field.message("a data point")?)?),
            // Sum.aggregation_temporality = 2, an enum as a varint.
            2 => {
                sum.temporality = field.varint()?;
                sum.temporality_at = field.at();
            }
            // Sum.is_monotonic = 3, a bool as a varint: any but 0 is true.
            3 => sum.monotonic = field.varint()? != 0,
            _ => {}
        }
    }
    Ok(())
}

/// A `Histogram` read into `histogram`.
fn read_histogram(mut fields: Fields<'_>, histogram: &mut HistogramRead) -> Result<(), Error> {
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // Histogram.data_points = 1.
            1 => histogram
                .data_points
                .push(read_histogram_data_point(field.message("a data point")?)?),
            // Histogram.aggregation_temporality = 2, an enum as a varint.
            2 => {
                histogram.temporality = field.varint()?;
                histogram.temporality_at = field.at();
            }
            _ => {}
        }
    }
    Ok(())
}

/// A `HistogramDataPoint`: its repeated numbers packed or one a field.
fn read_histogram_data_point(mut fields: Fields<'_>) -> Result<HistogramDataPoint, Error> {
    let mut data_point = HistogramDataPoint {
        attributes: Vec::new(),
        time_unix_nano: 0,
        count: 0,
        sum: None,
        bucket_counts: Vec::new(),
        explicit_bounds: Vec::new(),
    };
    let mut bounds = Vec::new();
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // HistogramDataPoint.time_unix_nano = 3, .count = 4, fixed64.
            3 => data_point.time_unix_nano = field.fixed64()?,
            4 => data_point.count = field.fixed64()?,
            // HistogramDataPoint.sum = 5, an optional double.
            5 => data_point.sum = Some(f64::from_bits(field.fixed64()?)),
            // HistogramDataPoint.bucket_counts = 6, .explicit_bounds = 7.
            6 => field.fixed64s(&mut data_point.bucket_counts)?,
            7 => field.fixed64s(&mut bounds)?,
            // HistogramDataPoint.attributes = 9.
            9 => data_point
                .attributes
                .push(read_attribute(&field, "a data point's attribute")?),
            _ => {}
        }
    }
    data_point.explicit_bounds = bounds.into_iter().map(f64::from_bits).collect();
    Ok(data_point)
}

/// A `NumberDataPoint`.
fn read_data_point(mut fields: Fields<'_>) -> Result<DataPoint, Error> {
    let start = fields.start();
    let mut time_unix_nano = 0;
    let mut value = None;
    let mut attributes = Vec::new();
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // NumberDataPoint.time_unix_nano = 3, fixed64.
            3 => time_unix_nano = field.fixed64()?,
            // NumberDataPoint.as_double = 4, eight fixed bytes; the later
            // member of the oneof wins.
            4 => value = Some(Number::Double(f64::from_bits(field.fixed64()?))),
            // NumberDataPoint.as_int = 6, sfixed64: eight fixed bytes.
            6 => value = Some(Number::Int(field.fixed64()?.cast_signed())),
            // NumberDataPoint.attributes = 7.
            7 => attributes.push(read_attribute(&field, "a data point's attribute")?),
            _ => {}
        }
    }
    Ok(DataPoint {
        attributes,
        time_unix_nano,
        value: value.ok_or(Error::Valueless {
            within: "a data point",
            at: start,
        })?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_error::said;
    use proptest::collection::vec;
    use proptest::prelude::{Just, Strategy, any, prop_oneof, proptest};

    use super::{Data, DataPoint, HistogramDataPoint, Metric, Number, Request, Resource, read};
    use crate::otlp::{Error, Scope, Value};

    /// A length-delimited field: its key, its length, `inner`.
    fn run(key: u8, inner: &[u8]) -> Vec<u8> {
        let len = u8::try_from(inner.len()).expect("a length of one byte");
        assert!(len < 0x80, "a length of one byte");
        [&[key, len][..], inner].concat()
    }

    /// A request of one resource's one scope's one metric of `fields`,
    /// which begin at byte 6.
    fn metric(fields: &[u8]) -> Vec<u8> {
        run(0x0a, &run(0x12, &run(0x12, fields)))
    }

    /// A request of one metric, a gauge of one data point of `fields`,
    /// which begin at byte 10.
    fn data_point(fields: &[u8]) -> Vec<u8> {
        metric(&run(0x2a, &run(0x0a, fields)))
    }

    /// A data point `as_int = 6` of `value`, as eight fixed bytes.
    fn as_int(value: u8) -> Vec<u8> {
        run(0x0a, &[0x31, value, 0, 0, 0, 0, 0, 0, 0])
    }

    /// A metric holding `data` and nothing else.
    fn bare(data: Data) -> Metric {
        Metric {
            name: String::new(),
            description: String::new(),
            unit: String::new(),
            data,
            metadata: Vec::new(),
        }
    }

    /// A data point holding `value` and nothing else.
    fn point(value: Number) -> DataPoint {
        DataPoint {
            attributes: Vec::new(),
            time_unix_nano: 0,
            value,
        }
    }

    /// A request of one resource holding `metrics` and nothing else.
    fn holding(metrics: Vec<Metric>) -> Request {
        Request {
            resources: vec![Resource {
                metrics,
                ..Resource::default()
            }],
        }
    }

    /// The words `bytes` are refused with.
    fn refusal(bytes: &[u8]) -> String {
        said(&read(bytes).expect_err("refused"))
    }

    /// A small request: every field the shipper writes, once.
    fn small() -> Request {
        Request {
            resources: vec![Resource {
                attributes: vec![("host.name".to_owned(), Value::String("gw".to_owned()))],
                scope: Scope {
                    name: "atomos-node".to_owned(),
                    version: "1".to_owned(),
                },
                metrics: vec![
                    Metric {
                        name: "temp".to_owned(),
                        description: "t".to_owned(),
                        unit: "Cel".to_owned(),
                        data: Data::Gauge(vec![DataPoint {
                            time_unix_nano: 0x0102_0304_0506_0708,
                            ..point(Number::Double(1.5))
                        }]),
                        metadata: Vec::new(),
                    },
                    Metric {
                        name: "rx".to_owned(),
                        description: String::new(),
                        unit: "By".to_owned(),
                        data: Data::Sum {
                            monotonic: true,
                            data_points: vec![DataPoint {
                                attributes: vec![(
                                    "if".to_owned(),
                                    Value::String("eth0".to_owned()),
                                )],
                                ..point(Number::Int(-1))
                            }],
                        },
                        metadata: vec![("k".to_owned(), Value::String("v".to_owned()))],
                    },
                ],
            }],
        }
    }

    /// Technique: partition (a gauge and a monotonic sum, a double and an
    /// integer, a field present and one omitted, a length of two bytes).
    /// Oracle: specification -- the bytes derived by hand from protobuf's
    /// encoding guide and the field numbers of `metrics.proto`.
    #[test]
    fn a_small_request_is_written_byte_for_byte() {
        // A key is (number << 3) | wire type: 0x0a field 1 and 0x12 field 2
        // length-delimited, 0x19 field 3 fixed64, 0x21 field 4 fixed64
        // (double), 0x2a field 5 and 0x3a field 7 length-delimited, 0x31
        // field 6 fixed64 (sfixed64), 0x10 field 2 and 0x18 field 3
        // varints, 0x62 field 12 length-delimited; a length is the varint of
        // the bytes that follow, 130 two bytes (0x82 0x01).
        let expected: &[u8] = &[
            0x0a, 0x82, 0x01, // ExportMetricsServiceRequest.resource_metrics = 1, 130 bytes
            0x0a, 0x13, // ResourceMetrics.resource = 1, 19 bytes
            0x0a, 0x11, // Resource.attributes = 1, 17 bytes
            0x0a, 0x09, b'h', b'o', b's', b't', b'.', b'n', b'a', b'm', b'e', // key = 1
            0x12, 0x04, 0x0a, 0x02, b'g', b'w', // value = 2: string_value = 1
            0x12, 0x6b, // ResourceMetrics.scope_metrics = 2, 107 bytes
            0x0a, 0x10, // ScopeMetrics.scope = 1, 16 bytes
            0x0a, 0x0b, b'a', b't', b'o', b'm', b'o', b's', b'-', b'n', b'o', b'd',
            b'e', // name = 1
            0x12, 0x01, b'1', // version = 2
            0x12, 0x24, // ScopeMetrics.metrics = 2, 36 bytes
            0x0a, 0x04, b't', b'e', b'm', b'p', // Metric.name = 1
            0x12, 0x01, b't', // Metric.description = 2
            0x1a, 0x03, b'C', b'e', b'l', // Metric.unit = 3
            0x2a, 0x14, // Metric.gauge = 5, 20 bytes
            0x0a, 0x12, // Gauge.data_points = 1, 18 bytes
            0x19, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // time_unix_nano = 3, LE
            0x21, 0, 0, 0, 0, 0, 0, 0xf8, 0x3f, // as_double = 4: 1.5, 0x3ff8 << 48, LE
            0x12, 0x31, // ScopeMetrics.metrics = 2, 49 bytes
            0x0a, 0x02, b'r', b'x', // Metric.name = 1; no description
            0x1a, 0x02, b'B', b'y', // Metric.unit = 3
            0x3a, 0x1d, // Metric.sum = 7, 29 bytes
            0x0a, 0x17, // Sum.data_points = 1, 23 bytes; no time
            0x31, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // as_int = 6: -1
            0x3a, 0x0c, // NumberDataPoint.attributes = 7, 12 bytes
            0x0a, 0x02, b'i', b'f', // key = 1
            0x12, 0x06, 0x0a, 0x04, b'e', b't', b'h', b'0', // value = 2: string_value = 1
            0x10, 0x02, // Sum.aggregation_temporality = 2: CUMULATIVE
            0x18, 0x01, // Sum.is_monotonic = 3: true
            0x62, 0x08, // Metric.metadata = 12, 8 bytes
            0x0a, 0x01, b'k', // key = 1
            0x12, 0x03, 0x0a, 0x01, b'v', // value = 2: string_value = 1
        ];
        let request = small();
        assert_eq!(request.written(), expected);
        assert_eq!(request.written_len(), expected.len());
        let metrics = &request.resources[0].metrics;
        assert_eq!(metrics[0].written_len(), 2 + 0x24);
        assert_eq!(metrics[1].written_len(), 2 + 0x31);
    }

    /// Technique: boundary (no resource, an empty one, zeros, an empty
    /// gauge, a sum that is not monotonic). Oracle: specification -- proto3
    /// omits a scalar at its default and an unset message, and writes a
    /// member of a `oneof` whatever it holds (protobuf's language guide,
    /// "Default Values" and "Oneof").
    #[test]
    fn what_proto3_omits_is_not_written() {
        // No resource is no bytes at all.
        assert_eq!(Request::default().written(), Vec::<u8>::new());
        // An empty resource is its scope's metrics, empty: no resource, no
        // scope, no metrics.
        let empty = Request {
            resources: vec![Resource::default()],
        };
        assert_eq!(empty.written(), [0x0a, 0x02, 0x12, 0x00]);
        // Zeros: no name, no times, no attributes -- and the integer 0, the
        // double 0.0 and an empty gauge written, each a member of a oneof;
        // a sum's temporality written as the enum it is, not monotonic
        // omitted.
        let request = holding(vec![
            bare(Data::Gauge(vec![point(Number::Int(0))])),
            bare(Data::Sum {
                monotonic: false,
                data_points: vec![point(Number::Double(0.0))],
            }),
            bare(Data::Gauge(Vec::new())),
        ]);
        let expected = [
            0x0a, 0x26, 0x12, 0x24, // the resource's metrics, the scope's
            0x12, 0x0d, 0x2a, 0x0b, 0x0a, 0x09, // a metric, a gauge, a data point
            0x31, 0, 0, 0, 0, 0, 0, 0, 0, // as_int = 6: 0
            0x12, 0x0f, 0x3a, 0x0d, 0x0a, 0x09, // a metric, a sum, a data point
            0x21, 0, 0, 0, 0, 0, 0, 0, 0, // as_double = 4: 0.0
            0x10, 0x02, // aggregation_temporality = 2: CUMULATIVE
            0x12, 0x02, 0x2a, 0x00, // a metric, an empty gauge
        ];
        assert_eq!(request.written(), expected);
        assert_eq!(request.written_len(), expected.len());
    }

    /// Technique: partition (the same member and bits, a NaN, zero's two
    /// signs, the two members). Oracle: specification -- IEEE 754's bits as
    /// `metrics.proto`'s `double` carries them.
    #[test]
    fn a_number_equals_another_by_its_member_and_bits() {
        assert_eq!(Number::Double(f64::NAN), Number::Double(f64::NAN));
        assert_ne!(Number::Double(0.0), Number::Double(-0.0));
        assert_ne!(Number::Int(0), Number::Double(0.0));
        assert_eq!(Number::Int(-1), Number::Int(-1));
        assert_ne!(Number::Int(1), Number::Int(-1));
    }

    /// Technique: boundary (no bytes, one empty resource). Oracle:
    /// specification -- the encoding guide: an absent repeated field is
    /// empty, an empty message one at its defaults.
    #[test]
    fn no_bytes_read_as_no_resources() {
        assert_eq!(read(&[]), Ok(Request::default()));
        assert_eq!(
            read(&[0x0a, 0x00]),
            Ok(Request {
                resources: vec![Resource::default()]
            })
        );
    }

    /// Technique: partition (each wire type protobuf defines but a group,
    /// in each message). Oracle: specification -- the encoding guide, which
    /// has a reader skip a field it does not know, and `metrics.proto`'s
    /// fields the shipper does not write.
    #[test]
    fn unknown_fields_of_every_wire_type_are_read_past() {
        // Field 2 of the request in each wire type protobuf defines but a
        // group: a varint, eight fixed bytes, a run, four fixed bytes.
        let unknown = [
            0x10, 0x96, 0x01, // varint 150
            0x11, 1, 2, 3, 4, 5, 6, 7, 8, // fixed64
            0x12, 0x02, 0xff, 0xfe, // a run of two bytes, not UTF-8
            0x15, 1, 2, 3, 4, // fixed32
        ];
        let data_point = [
            &[0x11, 1, 2, 3, 4, 5, 6, 7, 8][..], // start_time_unix_nano = 2
            &[0x2a, 0x00],                       // exemplars = 5, empty
            &[0x40, 0x01],                       // flags = 8
            &[0x31, 0x2a, 0, 0, 0, 0, 0, 0, 0],  // as_int = 6: 42
        ]
        .concat();
        let metric_fields = [
            &[0x20, 0x01][..], // Metric field 4, reserved
            &run(0x2a, &[&run(0x0a, &data_point)[..], &[0x10, 0x01]].concat()),
        ]
        .concat();
        // A sum: cumulative, monotonic, and its field 4, which it has not.
        let sum_fields = run(
            0x3a,
            &[&as_int(7)[..], &[0x10, 0x02], &[0x18, 0x01], &[0x20, 0x01]].concat(),
        );
        let resource_metrics = [
            &run(0x1a, b"s")[..],      // ResourceMetrics.schema_url = 3
            &run(0x0a, &[0x10, 0x01]), // Resource.dropped_attributes_count = 2
            &run(
                0x12,
                &[
                    &run(0x0a, &[0x20, 0x01])[..], // scope: dropped count = 4
                    &run(0x12, &metric_fields),
                    &run(0x12, &sum_fields),
                    &run(0x1a, b"u"), // ScopeMetrics.schema_url = 3
                ]
                .concat(),
            ),
        ]
        .concat();
        let bytes = [&unknown[..], &run(0x0a, &resource_metrics)].concat();
        assert_eq!(
            read(&bytes),
            Ok(holding(vec![
                bare(Data::Gauge(vec![point(Number::Int(42))])),
                bare(Data::Sum {
                    monotonic: true,
                    data_points: vec![point(Number::Int(7))],
                }),
            ]))
        );
    }

    /// Technique: partition (a scalar given twice, a repeated field, the
    /// same member of a `oneof` given again, the other member after it).
    /// Oracle: specification -- the encoding guide's "Last One Wins" and
    /// merging of embedded messages, and its `oneof` rule.
    #[test]
    fn a_field_given_twice_is_merged_as_protobuf_merges() {
        let fields = [
            &run(0x0a, b"a")[..],                                // name
            &run(0x0a, b"b"),                                    // name again: the later wins
            &run(0x2a, &as_int(1)),                              // a gauge
            &run(0x2a, &as_int(2)),                              // a gauge again: merged
            &run(0x3a, &[0x10, 0x02]),                           // a sum, cumulative: replaces it
            &run(0x3a, &[as_int(3), vec![0x18, 0x02]].concat()), // merged: monotonic 2 is true
            &run(
                0x3a,
                &run(
                    0x0a,
                    // as_int, then as_double: the later member wins.
                    &[
                        0x31, 4, 0, 0, 0, 0, 0, 0, 0, 0x21, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f,
                    ],
                ),
            ),
        ]
        .concat();
        assert_eq!(
            read(&metric(&fields)),
            Ok(holding(vec![Metric {
                name: "b".to_owned(),
                ..bare(Data::Sum {
                    monotonic: true,
                    data_points: vec![point(Number::Int(3)), point(Number::Double(1.0))],
                })
            }]))
        );
        // A gauge after a sum replaces it.
        let fields = [&run(0x3a, &as_int(1))[..], &run(0x2a, &as_int(2))].concat();
        assert_eq!(
            read(&metric(&fields)),
            Ok(holding(vec![bare(Data::Gauge(vec![point(Number::Int(
                2
            ))]))]))
        );
        // Two resources are two, and a resource given twice its attributes
        // both.
        let attribute = |key: u8| {
            run(
                0x0a,
                &run(0x0a, &[0x0a, 0x01, key, 0x12, 0x03, 0x0a, 0x01, b'v']),
            )
        };
        let bytes = [
            &run(0x0a, &[attribute(b'a'), attribute(b'b')].concat())[..],
            &[0x0a, 0x00],
        ]
        .concat();
        let value = || Value::String("v".to_owned());
        assert_eq!(
            read(&bytes),
            Ok(Request {
                resources: vec![
                    Resource {
                        attributes: vec![("a".to_owned(), value()), ("b".to_owned(), value())],
                        ..Resource::default()
                    },
                    Resource::default(),
                ]
            })
        );
    }

    /// Technique: partition (each way bytes are no protobuf, in a message
    /// of its own). Oracle: specification -- the encoding guide's varints,
    /// lengths and fixed fields.
    #[test]
    fn what_is_no_protobuf_is_refused_where_it_is() {
        assert_eq!(
            refusal(&[0x0a]),
            "the request ends inside a varint begun at byte 1"
        );
        assert_eq!(
            refusal(&[0x0a, 0x03, 0x12, 0x05, 0x00]),
            "a resource's metrics has a length of 5 bytes at byte 3, where 1 remain"
        );
        assert_eq!(
            refusal(&data_point(&[0x19, 1, 2])),
            "a data point ends inside eight fixed bytes begun at byte 11"
        );
        assert_eq!(
            refusal(&metric(&[0x3a, 0x01, 0x10])),
            "a sum ends inside a varint begun at byte 9"
        );
        assert_eq!(
            refusal(&metric(&[0x2a, 0x01, 0x0b])),
            "a gauge has a group at byte 8 (wire type 3), which proto3 does not write"
        );
    }

    /// Technique: partition (each known field given in a wire type its
    /// schema does not give it). Oracle: specification -- the wire types
    /// `metrics.proto`'s field types have in the encoding guide.
    #[test]
    fn a_field_of_the_wrong_wire_type_is_refused() {
        assert_eq!(
            refusal(&data_point(&[0x30, 0x01])),
            "a data point has field 6 at byte 10 as a varint, where its schema has eight fixed \
             bytes"
        );
        assert_eq!(
            refusal(&data_point(&[0x25, 1, 2, 3, 4])),
            "a data point has field 4 at byte 10 as four fixed bytes, where its schema has eight \
             fixed bytes"
        );
        assert_eq!(
            refusal(&data_point(&[0x1a, 0x00])),
            "a data point has field 3 at byte 10 as a length-delimited run, where its schema has \
             eight fixed bytes"
        );
        assert_eq!(
            refusal(&metric(&run(0x3a, &[0x11, 1, 2, 3, 4, 5, 6, 7, 8]))),
            "a sum has field 2 at byte 8 as eight fixed bytes, where its schema has a varint"
        );
        assert_eq!(
            refusal(&metric(&run(0x3a, &[0x1a, 0x00]))),
            "a sum has field 3 at byte 8 as a length-delimited run, where its schema has a varint"
        );
        assert_eq!(
            refusal(&metric(&[0x28, 0x01])),
            "a metric has field 5 at byte 6 as a varint, where its schema has a length-delimited \
             run"
        );
        assert_eq!(
            refusal(&[0x08, 0x01]),
            "the request has field 1 at byte 0 as a varint, where its schema has a \
             length-delimited run"
        );
    }

    /// Technique: partition (each string of a metric). Oracle:
    /// specification -- proto3's `string`, which is UTF-8.
    #[test]
    fn a_string_that_is_not_utf8_is_refused_where_it_breaks() {
        for (key, what) in [(0x0a, "name"), (0x12, "description"), (0x1a, "unit")] {
            assert_eq!(
                refusal(&metric(&[key, 0x03, b'o', b'k', 0xc3])),
                format!("a metric's {what} is not UTF-8 from byte 10")
            );
        }
        assert_eq!(
            refusal(&metric(&[0x62, 0x03, 0x0a, 0x01, 0xff])),
            "an attribute's key is not UTF-8 from byte 10"
        );
    }

    /// Technique: partition (each kind of request the shipper does not
    /// write). Oracle: specification -- `metrics.proto`'s members and
    /// enum values atomos does not send.
    #[test]
    fn what_the_shipper_does_not_send_is_refused() {
        assert_eq!(
            refusal(&[0x0a, 0x04, 0x12, 0x00, 0x12, 0x00]),
            "the request has a second scope's metrics at byte 4, where the shipper writes one"
        );
        assert_eq!(
            refusal(&metric(&run(0x0a, b"m"))),
            "a metric at byte 6 holds neither a gauge, a sum nor a histogram"
        );
        for (key, kind) in [(0x52, "an exponential histogram"), (0x5a, "a summary")] {
            assert_eq!(
                refusal(&metric(&[0x2a, 0x00, key, 0x00])),
                format!(
                    "a metric at byte 8 is {kind}, where atomos sends a gauge, a sum or a \
                     histogram"
                )
            );
        }
        assert_eq!(
            refusal(&metric(&[0x4a, 0x00])),
            "a histogram has aggregation temporality 0 at byte 6, where atomos sends cumulative \
             (2)"
        );
        // Cumulative, then delta: the later wins, and is refused.
        assert_eq!(
            read(&metric(
                &[run(0x4a, &[0x10, 0x02]), run(0x4a, &[0x10, 0x01])].concat()
            )),
            Err(Error::UnheldTemporality {
                of: "a histogram",
                at: 12,
                number: 1
            })
        );
        assert_eq!(
            refusal(&data_point(&[0x19, 1, 2, 3, 4, 5, 6, 7, 8])),
            "a data point at byte 10 holds no value"
        );
        assert_eq!(
            refusal(&metric(&[0x3a, 0x00])),
            "a sum has aggregation temporality 0 at byte 6, where atomos sends cumulative (2)"
        );
        assert_eq!(
            read(&metric(&run(0x3a, &[0x10, 0x01]))),
            Err(Error::UnheldTemporality {
                of: "a sum",
                at: 8,
                number: 1
            })
        );
        // Cumulative, then delta: the later wins, and is refused.
        assert_eq!(
            read(&metric(
                &[run(0x3a, &[0x10, 0x02]), run(0x3a, &[0x10, 0x01])].concat()
            )),
            Err(Error::UnheldTemporality {
                of: "a sum",
                at: 12,
                number: 1
            })
        );
        assert_eq!(
            refusal(&data_point(&[
                0x31, 0, 0, 0, 0, 0, 0, 0, 0, 0x3a, 0x03, 0x0a, 0x01, b'k'
            ])),
            "a data point's attribute at byte 21 holds no value"
        );
        assert_eq!(
            refusal(&metric(&[0x62, 0x04, 0x12, 0x02, 0x10, 0x00])),
            "an attribute's value at byte 10 is a bool, where atomos sends a string, an \
             integer or bytes"
        );
    }

    /// Verifies: REQ-OBSERVE-382. Technique: partition. Oracle:
    /// specification -- `metrics.proto`'s `HistogramDataPoint`: its time and
    /// count `fixed64`, its sum an optional `double` written where it is
    /// said, even at 0, its bucket counts and bounds packed, its
    /// attributes field 9; read back packed and one value a field alike.
    #[test]
    fn a_histogram_is_written_as_metrics_proto_says_and_read_back() {
        let point = HistogramDataPoint {
            attributes: vec![("k".to_owned(), Value::String("v".to_owned()))],
            time_unix_nano: 1,
            count: 3,
            sum: Some(0.0),
            bucket_counts: vec![1, 2],
            explicit_bounds: vec![0.5],
        };
        let request = holding(vec![bare(Data::Histogram(vec![point.clone()]))]);
        let written = request.written();
        let fixed = |key: u8, value: u64| [&[key][..], &value.to_le_bytes()].concat();
        let point_bytes = [
            fixed(0x19, 1),
            fixed(0x21, 3),
            fixed(0x29, 0),
            vec![0x32, 16],
            1_u64.to_le_bytes().to_vec(),
            2_u64.to_le_bytes().to_vec(),
            vec![0x3a, 8],
            0.5_f64.to_bits().to_le_bytes().to_vec(),
            vec![0x4a, 0x08, 0x0a, 0x01, b'k', 0x12, 0x03, 0x0a, 0x01, b'v'],
        ]
        .concat();
        let histogram = [run(0x0a, &point_bytes), vec![0x10, 0x02]].concat();
        assert!(written.ends_with(&run(0x4a, &histogram)), "{written:02x?}");
        assert_eq!(read(&written), Ok(request));
        // Each repeated number one a field, as a writer may send them: the
        // same point.
        let unpacked = [
            fixed(0x19, 1),
            fixed(0x21, 3),
            fixed(0x29, 0),
            fixed(0x31, 1),
            fixed(0x31, 2),
            fixed(0x39, 0.5_f64.to_bits()),
            vec![0x4a, 0x08, 0x0a, 0x01, b'k', 0x12, 0x03, 0x0a, 0x01, b'v'],
            // flags = 10, which the shipper does not write, read past.
            vec![0x50, 0x01],
        ]
        .concat();
        // A field of the histogram the shipper does not write, read past.
        let read_back = read(&metric(&run(
            0x4a,
            &[run(0x0a, &unpacked), vec![0x10, 0x02, 0x18, 0x01]].concat(),
        )));
        let Ok(Request { resources }) = read_back else {
            panic!("{read_back:?}");
        };
        assert_eq!(
            resources[0].metrics[0].data,
            Data::Histogram(vec![point.clone()])
        );
        // A sum not said is not written, and none is read: a point of a
        // count alone, its time, buckets and bounds omitted as empty.
        let unsaid = HistogramDataPoint {
            attributes: Vec::new(),
            time_unix_nano: 0,
            count: 3,
            sum: None,
            bucket_counts: Vec::new(),
            explicit_bounds: Vec::new(),
        };
        assert_ne!(unsaid, point);
        let request = holding(vec![bare(Data::Histogram(vec![unsaid]))]);
        let written = request.written();
        let histogram = [run(0x0a, &fixed(0x21, 3)), vec![0x10, 0x02]].concat();
        assert!(written.ends_with(&run(0x4a, &histogram)), "{written:02x?}");
        assert_eq!(read(&written), Ok(request));
        // A packed run that ends inside a value.
        assert_eq!(
            refusal(&metric(&run(0x4a, &run(0x0a, &[0x32, 0x01, 0x00])))),
            "a data point ends inside eight fixed bytes begun at byte 12"
        );
    }

    /// Any value: a string, an integer or bytes.
    fn any_value() -> impl Strategy<Value = Value> {
        prop_oneof![
            any::<String>().prop_map(Value::String),
            any::<i64>().prop_map(Value::Int),
            vec(any::<u8>(), 0..8).prop_map(Value::Bytes),
        ]
    }

    /// Any attributes.
    fn any_attributes() -> impl Strategy<Value = Vec<(String, Value)>> {
        vec((any::<String>(), any_value()), 0..3)
    }

    /// Any text, empty as often as not.
    fn any_text() -> impl Strategy<Value = String> {
        prop_oneof![Just(String::new()), any::<String>()]
    }

    /// Any number: any integer, and a double of any bits -- NaNs of every
    /// payload, both infinities, both zeros, subnormals among them.
    fn any_number() -> impl Strategy<Value = Number> {
        prop_oneof![
            any::<i64>().prop_map(Number::Int),
            any::<u64>().prop_map(|bits| Number::Double(f64::from_bits(bits))),
        ]
    }

    /// Any data point.
    fn any_data_point() -> impl Strategy<Value = DataPoint> {
        (
            any_attributes(),
            prop_oneof![Just(0), any::<u64>()],
            any_number(),
        )
            .prop_map(|(attributes, time_unix_nano, value)| DataPoint {
                attributes,
                time_unix_nano,
                value,
            })
    }

    /// Any histogram's data point: doubles of any bits.
    fn any_histogram_data_point() -> impl Strategy<Value = HistogramDataPoint> {
        (
            any_attributes(),
            prop_oneof![Just(0), any::<u64>()],
            prop_oneof![Just(0), any::<u64>()],
            proptest::option::of(any::<u64>().prop_map(f64::from_bits)),
            vec(any::<u64>(), 0..4),
            vec(any::<u64>().prop_map(f64::from_bits), 0..4),
        )
            .prop_map(
                |(attributes, time_unix_nano, count, sum, bucket_counts, explicit_bounds)| {
                    HistogramDataPoint {
                        attributes,
                        time_unix_nano,
                        count,
                        sum,
                        bucket_counts,
                        explicit_bounds,
                    }
                },
            )
    }

    /// Any metric: a gauge, a sum or a histogram.
    fn any_metric() -> impl Strategy<Value = Metric> {
        let data = prop_oneof![
            vec(any_histogram_data_point(), 0..3).prop_map(Data::Histogram),
            vec(any_data_point(), 0..3).prop_map(Data::Gauge),
            (any::<bool>(), vec(any_data_point(), 0..3)).prop_map(|(monotonic, data_points)| {
                Data::Sum {
                    monotonic,
                    data_points,
                }
            }),
        ];
        (any_text(), any_text(), any_text(), data, any_attributes()).prop_map(
            |(name, description, unit, data, metadata)| Metric {
                name,
                description,
                unit,
                data,
                metadata,
            },
        )
    }

    /// Any resource.
    fn any_resource() -> impl Strategy<Value = Resource> {
        (
            any_attributes(),
            any_text(),
            any_text(),
            vec(any_metric(), 0..4),
        )
            .prop_map(|(attributes, name, version, metrics)| Resource {
                attributes,
                scope: Scope { name, version },
                metrics,
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Technique: property (any request the model holds). Oracle:
        /// relation -- the round trip, and the length counted equal to
        /// the bytes written.
        #[test]
        fn any_request_written_reads_back_as_itself(resources in vec(any_resource(), 0..3)) {
            let request = Request { resources };
            let written = request.written();
            proptest::prop_assert_eq!(written.len(), request.written_len());
            proptest::prop_assert_eq!(read(&written), Ok(request));
        }

        /// Technique: property (any bytes). Oracle: invariant -- CONTRIBUTING section 7: a
        /// reader panics on nothing, and what it reads, the writer writes
        /// to bytes it reads again as the same.
        #[test]
        fn any_bytes_read_as_a_request_or_are_refused(bytes in vec(any::<u8>(), 0..256)) {
            if let Ok(request) = read(&bytes) {
                proptest::prop_assert_eq!(read(&request.written()), Ok(request));
            }
        }
    }
}
