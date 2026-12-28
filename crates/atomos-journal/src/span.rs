// SPDX-License-Identifier: Apache-2.0

//! A span -- one piece of work, from its start to its end, within a trace
//! of work across components -- said as an entry of its own (decision 0352):
//! no second kind of record beside the journal's. Its identities are the
//! W3C Trace Context's (a trace of 16 bytes, a span of 8, written as
//! lower-case hexadecimal, as `traceparent` carries them), and its start and
//! duration fields of the technical class, in microseconds as journald
//! counts time; the entry carries them beside its message, whose text names
//! the work.
//!
//! **One sampling rule** for every program: a trace is kept whole or not at
//! all, by its identity alone, so that every component of it decides alike
//! without being told ([`sampled`]): the trace's last seven bytes -- the 56
//! bits W3C Trace Context Level 2 makes random -- read as a number, at or
//! above the threshold that leaves the share kept above it: the rule of
//! OpenTelemetry's `TraceIdRatioBased` sampler, so that a trace an
//! OpenTelemetry component keeps is kept here alike.

use std::num::NonZeroU64;
use std::time::{Duration, SystemTime};

use crate::entry::FieldName;
use crate::field::{Class, Field, FieldValue};

/// The trace a span is part of.
pub const TRACE: FieldName = FieldName::new("ATOMOS_TRACE_ID");

/// The span's own identity.
pub const SPAN: FieldName = FieldName::new("ATOMOS_SPAN_ID");

/// The span it is part of, where it is one's.
pub const PARENT: FieldName = FieldName::new("ATOMOS_PARENT_SPAN_ID");

/// When it started, in microseconds since the epoch.
pub const STARTED: FieldName = FieldName::new("ATOMOS_SPAN_START_USEC");

/// How long it took, in microseconds.
pub const TOOK: FieldName = FieldName::new("ATOMOS_SPAN_DURATION_USEC");

/// A trace's identity: 16 bytes, never all zero (W3C Trace Context §3.2.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceId([u8; 16]);

/// A span's identity: 8 bytes, never all zero (W3C Trace Context §3.2.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpanId([u8; 8]);

impl TraceId {
    /// The identity of `bytes`; none for sixteen zeros, which W3C Trace
    /// Context makes invalid.
    #[must_use]
    pub fn new(bytes: [u8; 16]) -> Option<Self> {
        (bytes != [0; 16]).then_some(Self(bytes))
    }
}

impl SpanId {
    /// The identity of `bytes`; none for eight zeros, which W3C Trace
    /// Context makes invalid.
    #[must_use]
    pub fn new(bytes: [u8; 8]) -> Option<Self> {
        (bytes != [0; 8]).then_some(Self(bytes))
    }
}

/// Bytes as lower-case hexadecimal, as `traceparent` writes them.
fn hexadecimal(bytes: &[u8], value: &mut String) {
    value.push_str(&atomos_hexadecimal::encode(bytes));
}

impl FieldValue for TraceId {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        hexadecimal(&self.0, value);
    }
}

impl FieldValue for SpanId {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        hexadecimal(&self.0, value);
    }
}

/// One span, ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// The trace it is part of.
    pub trace: TraceId,
    /// Its own identity.
    pub span: SpanId,
    /// The span it is part of, where it is one's.
    pub parent: Option<SpanId>,
    /// When it started.
    pub started: SystemTime,
    /// How long it took.
    pub took: Duration,
}

impl Span {
    /// Its fields, to be said with the entry whose message names the work:
    /// the trace, the span, its parent where it has one, its start and its
    /// duration.
    #[must_use]
    pub fn fields(&self) -> Vec<Field> {
        let mut fields = vec![Field::new(TRACE, &self.trace), Field::new(SPAN, &self.span)];
        if let Some(parent) = &self.parent {
            fields.push(Field::new(PARENT, parent));
        }
        fields.push(Field::new(STARTED, &self.started));
        fields.push(Field::new(TOOK, &self.took));
        fields
    }
}

/// How many bits of a trace's identity are random: its last seven bytes
/// (W3C Trace Context Level 2, its `random` flag).
const RANDOM_BITS: u32 = 56;

/// Whether the trace `trace` is kept, where one trace in `one_in` is: its
/// last seven bytes, read as a number, at or above the threshold that
/// leaves one in `one_in` of their values above it (OpenTelemetry's
/// threshold). The same answer for the same trace in every program; every
/// trace where `one_in` is one, none where it is more than the 2^56 values.
#[must_use]
pub fn sampled(trace: TraceId, one_in: NonZeroU64) -> bool {
    let mut random = [0; 8];
    random[1..].copy_from_slice(&trace.0[9..]);
    let drawn = u64::from_be_bytes(random);
    let values = 1_u64 << RANDOM_BITS;
    drawn >= values - values / one_in
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::time::{Duration, UNIX_EPOCH};

    use proptest::prelude::*;

    use super::{PARENT, RANDOM_BITS, SPAN, STARTED, Span, SpanId, TOOK, TRACE, TraceId, sampled};
    use crate::field::Class;

    /// W3C Trace Context's own example of `traceparent`'s identities.
    fn example() -> Span {
        let trace = TraceId::new([
            0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e,
            0x47, 0x36,
        ])
        .expect("a trace");
        let span = SpanId::new([0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]).expect("a span");
        Span {
            trace,
            span,
            parent: None,
            started: UNIX_EPOCH + Duration::from_micros(1_766_800_000_000_001),
            took: Duration::from_micros(2_500),
        }
    }

    #[test]
    fn a_span_is_said_as_its_identities_its_start_and_its_duration() {
        let span = example();
        let fields = span.fields();
        let said: Vec<(&str, &str)> = fields
            .iter()
            .map(|field| (field.name().word(), field.value()))
            .collect();
        assert_eq!(
            said,
            [
                (TRACE.word(), "4bf92f3577b34da6a3ce929d0e0e4736"),
                (SPAN.word(), "00f067aa0ba902b7"),
                (STARTED.word(), "1766800000000001"),
                (TOOK.word(), "2500"),
            ]
        );
        assert!(fields.iter().all(|field| field.class() == Class::Technical));
        let child = Span {
            parent: Some(span.span),
            span: SpanId::new([1, 2, 3, 4, 5, 6, 7, 8]).expect("a span"),
            ..span
        };
        let parent = child
            .fields()
            .into_iter()
            .find(|field| *field.name() == PARENT)
            .expect("the parent said");
        assert_eq!(parent.value(), "00f067aa0ba902b7");
    }

    #[test]
    fn an_identity_of_zeros_is_none() {
        assert_eq!(TraceId::new([0; 16]), None);
        assert_eq!(SpanId::new([0; 8]), None);
    }

    /// A trace whose random part is `random`, its first byte one so that
    /// it is never all zero.
    fn trace(random: u64) -> TraceId {
        let mut bytes = [0; 16];
        bytes[0] = 1;
        bytes[9..].copy_from_slice(&random.to_be_bytes()[1..]);
        TraceId::new(bytes).expect("a trace")
    }

    /// The boundaries (boundary-value analysis): at one in one every trace,
    /// the lowest and the highest random part; at one in two the upper
    /// half from its first value on; at one in the whole range only the
    /// highest value.
    #[test]
    fn every_trace_is_kept_where_one_in_one_is_and_the_bounds_hold() {
        let highest = (1_u64 << RANDOM_BITS) - 1;
        let half = 1_u64 << (RANDOM_BITS - 1);
        let one = NonZeroU64::MIN;
        assert!(sampled(trace(0), one) && sampled(trace(highest), one));
        let two = NonZeroU64::new(2).expect("two");
        assert!(!sampled(trace(0), two));
        assert!(!sampled(trace(half - 1), two));
        assert!(sampled(trace(half), two));
        assert!(sampled(trace(highest), two));
        let all = NonZeroU64::new(1 << RANDOM_BITS).expect("the range");
        assert!(!sampled(trace(highest - 1), all));
        assert!(sampled(trace(highest), all));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// The answer is the random part's alone -- the first nine bytes,
        /// which W3C Trace Context does not make random, change nothing --
        /// and a trace kept at a share is kept at every larger one: the
        /// rule is monotone.
        #[test]
        fn a_trace_kept_at_a_share_is_kept_at_every_larger_one(
            bytes in proptest::array::uniform16(any::<u8>()),
            first in proptest::array::uniform9(any::<u8>()),
            one_in in 1_u64..1_000_000,
        ) {
            prop_assume!(bytes != [0; 16]);
            let trace = TraceId::new(bytes).expect("a trace");
            let share = NonZeroU64::new(one_in).expect("not zero");
            let mut other = bytes;
            other[..9].copy_from_slice(&first);
            if let Some(other) = TraceId::new(other) {
                prop_assert_eq!(sampled(trace, share), sampled(other, share));
            }
            if sampled(trace, share) && one_in > 1 {
                let larger = NonZeroU64::new(one_in - 1).expect("not zero");
                prop_assert!(sampled(trace, larger));
            }
        }
    }
}
