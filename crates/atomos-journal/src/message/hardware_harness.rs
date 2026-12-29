// SPDX-License-Identifier: Apache-2.0

//! The messages of the hardware test harness (decision 0263), copied to a
//! machine for one run and in no image.

use super::declaration::messages;

messages! {
    /// The hardware test harness measured a claim of the machine's hardware
    /// and recorded it: every record of the program.
    HARDWARE_CLAIM = {
        id: "hardware-claim",
        message_id: 0x7d7c_86db_3e45_46c5_a5ce_95cb_b7ef_a89f,
        kind: Operational,
        category: Test,
        title: "A claim of the hardware measured on this machine",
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

    /// The hardware test harness began or ended a step of a run -- a
    /// recording of the machine's displays, sleep or gestures -- and said so as
    /// it happened (decision 0263).
    HARDWARE_STEP = {
        id: "hardware-step",
        message_id: 0x4544_2b84_5293_4b0b_a8f9_1088_937d_b3d3,
        kind: Information,
        category: Build,
        title: "A step of a hardware measurement on this machine",
        explanation: "The hardware test harness began or ended one step of a \
                      run on this machine -- a recording of its displays, its \
                      sleep or its gestures -- and said so as it happened, so \
                      that the entries of the machine's services between a \
                      step's start and its end are read beside it. The record \
                      of the claim the step measured follows as a hardware-claim \
                      entry.",
        remedy: "Nothing: the entry marks a step. Where a step began and no end \
                 follows, the harness stopped within it; read its controller's \
                 output.",
        finding: None,
    };
}
