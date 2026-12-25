// SPDX-License-Identifier: Apache-2.0

//! What a receiver answers an export with, read: an
//! `ExportLogsServiceResponse` (`logs_service.proto`), whose one field,
//! `partial_success` (1), says how many records it rejected
//! (`rejected_log_records`, 1, an `int64`) and why (`error_message`, 2).
//! Empty bytes accepted every record; the OTLP specification has a client
//! retry no partial success (<https://opentelemetry.io/docs/specs/otlp/#partial-success-1>).
//!
//! A field the schema does not know is read past, of any wire type but a
//! group, as protobuf requires; a `partial_success` given twice is merged.

use atomos_protobuf::Fields;

use super::{Answer, Error};

/// The bytes as an answer.
///
/// # Errors
///
/// [`Error`] where the bytes are no protobuf -- cut, a varint too long, a
/// length past its message, a group, an undefined wire type, a field of the
/// wrong wire type, a message not UTF-8 -- or the count of rejected records
/// is negative.
pub fn read(bytes: &[u8]) -> Result<Answer, Error> {
    let mut answer = Answer::default();
    let mut fields = Fields::of(bytes, "the answer");
    while let Some(field) = fields.next_field()? {
        // ExportLogsServiceResponse.partial_success = 1.
        if field.number() != 1 {
            continue;
        }
        let mut partial = field.message("the answer's partial success")?;
        while let Some(field) = partial.next_field()? {
            match field.number() {
                // ExportLogsPartialSuccess.rejected_log_records = 1, an int64:
                // a negative one is ten bytes of varint, its top bit set.
                1 => {
                    let varint = field.varint()?;
                    answer.rejected_log_records = if varint >> 63 == 0 {
                        varint
                    } else {
                        return Err(Error::NegativeCount {
                            at: field.at(),
                            count: varint.cast_signed(),
                        });
                    };
                }
                // ExportLogsPartialSuccess.error_message = 2.
                2 => answer.error_message = field.text("the answer's error message")?,
                _ => {}
            }
        }
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use atomos_error::said;
    use proptest::collection::vec;
    use proptest::prelude::{any, proptest};

    use super::read;
    use crate::otlp::{Answer, Error};

    #[test]
    fn empty_bytes_accept_every_record() {
        assert_eq!(read(&[]), Ok(Answer::default()));
        // A partial success left empty says the same.
        assert_eq!(read(&[0x0a, 0x00]), Ok(Answer::default()));
    }

    #[test]
    fn a_partial_success_says_how_many_and_why() {
        let bytes = [
            0x0a, 0x0b, // partial_success = 1, 11 bytes
            0x08, 0x96, 0x01, // rejected_log_records = 1: 150
            0x12, 0x06, b'b', b'a', b'd', b' ', b't', b's', // error_message = 2
        ];
        assert_eq!(
            read(&bytes),
            Ok(Answer {
                rejected_log_records: 150,
                error_message: "bad ts".to_owned(),
            })
        );
    }

    #[test]
    fn unknown_fields_are_read_past_and_a_second_part_merged() {
        let bytes = [
            0x12, 0x01, 0xff, // field 2 of the answer, unknown
            0x0a, 0x04, 0x08, 0x03, 0x18, 0x01, // rejected 3, and field 3 unknown
            0x0a, 0x03, 0x12, 0x01, b'w', // again: a message
        ];
        assert_eq!(
            read(&bytes),
            Ok(Answer {
                rejected_log_records: 3,
                error_message: "w".to_owned(),
            })
        );
    }

    #[test]
    fn what_is_no_answer_is_refused_where_it_is() {
        // -1 as an int64: ten bytes of varint.
        let mut negative = vec![0x0a, 0x0b, 0x08];
        negative.extend_from_slice(&[0xff; 9]);
        negative.push(0x01);
        assert_eq!(
            read(&negative),
            Err(Error::NegativeCount { at: 2, count: -1 })
        );
        assert_eq!(
            said(&read(&negative).expect_err("refused")),
            "the answer says -1 log records were rejected at byte 2, a negative count"
        );
        assert_eq!(
            said(&read(&[0x0a, 0x03, 0x12, 0x01, 0xc0]).expect_err("refused")),
            "the answer's error message is not UTF-8 from byte 4"
        );
        assert_eq!(
            said(&read(&[0x0a, 0x01, 0x08]).expect_err("refused")),
            "the answer's partial success ends inside a varint begun at byte 3"
        );
        assert_eq!(
            said(&read(&[0x0a, 0x02, 0x08]).expect_err("refused")),
            "the answer has a length of 2 bytes at byte 1, where 1 remain"
        );
        assert_eq!(
            said(&read(&[0x0a, 0x02, 0x0a, 0x00]).expect_err("refused")),
            "the answer's partial success has field 1 at byte 2 as a length-delimited run, \
             where its schema has a varint"
        );
        assert_eq!(
            said(&read(&[0x0b]).expect_err("refused")),
            "the answer has a group at byte 0 (wire type 3), which proto3 does not write"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_read_as_an_answer_or_are_refused(bytes in vec(any::<u8>(), 0..64)) {
            // §7: a reader panics on nothing.
            let _ = read(&bytes);
        }
    }
}
