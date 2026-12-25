// SPDX-License-Identifier: Apache-2.0

//! The messages of the hardware test harness (decision 0263), copied to a
//! machine for one run and in no image.

use super::Message;
use super::declaration::messages;

messages! {
    /// The hardware test harness measured a claim of the machine's hardware
    /// and recorded it: every record of the program.
    HARDWARE_CLAIM = Message {
        id: 0x7d7c_86db_3e45_46c5_a5ce_95cb_b7ef_a89f,
        name: "hardware-claim",
        subject: "A claim of the hardware measured on this machine",
        explanation: "The hardware test harness measured one claim of this \
                      machine's hardware -- sleep, the lid, power, heat, the \
                      GPU, the input's latency -- and recorded it here, beside \
                      what the machine's services said at the time. \
                      ATOMOS_CLAIM names the claim, ATOMOS_VERDICT says whether \
                      it held, failed, was unmet or invalid, or was recorded for \
                      its trend, ATOMOS_REQUIREMENTS names what it verifies, \
                      each ATOMOS_MEASURE_ field is a measure with its unit, and \
                      ATOMOS_RECORD is the record whole.",
        remedy: "Nothing, where it held or was recorded. Where it failed, read \
                 the record's evidence and the entries of the machine's \
                 services around it; where it was invalid, measure it again; \
                 where it was unmet, give the claim what it needs.",
        finding: None,
    };
}
