// SPDX-License-Identifier: Apache-2.0

//! The messages of the health part of the node agent,
//! `atomos-node-health` (roadmap M7.16, decision 0256 §6): the hardware
//! monitors' alarms and temperatures against their critical marks, and the
//! memory controllers' counts of corrected and uncorrected errors. Their
//! fields are the program's own (`atomos_node_health::verdict`).

use super::declaration::messages;

messages! {
    /// A memory controller's counts of errors can be read again after they
    /// could not be (roadmap M7.16).
    MEMORY_ERROR_COUNTS_READ_AGAIN = {
        id: "memory-error-counts-read-again",
        message_id: 0xf16c_96e4_2668_1fa8_ce90_8d0d_3759_bcd8,
        kind: Information,
        category: Build,
        title: "A memory controller's error counts can be read again",
        explanation: "The counts of corrected and uncorrected errors the \
                      kernel's EDAC keeps for a memory controller could not be \
                      read, and now can: ATOMOS_CONTROLLER names the \
                      controller, ATOMOS_CORRECTED and ATOMOS_UNCORRECTED its \
                      counts now. A rise since they were last read is said \
                      beside this entry.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A memory controller's counts of errors fell: somebody reset them
    /// (`reset_counters`), and what the health watch counts from is the new
    /// count (roadmap M7.16).
    MEMORY_ERROR_COUNTS_RESET = {
        id: "memory-error-counts-reset",
        message_id: 0x82b0_2d40_304f_5204_d5f3_a9f6_c451_6fb5,
        kind: Operational,
        category: Reliability,
        title: "A memory controller's error counts were reset",
        explanation: "The counts of corrected and uncorrected errors the \
                      kernel's EDAC keeps for a memory controller fell, which \
                      only a reset of them does: ATOMOS_CONTROLLER names the \
                      controller, ATOMOS_CORRECTED and ATOMOS_UNCORRECTED its \
                      counts now. The health watch counts from them on.",
        remedy: "Nothing, where an administrator reset them. Otherwise read \
                 the kernel's lines of the controller around this entry.",
        finding: None,
    };

    /// A memory controller's counts of errors cannot be read: what is not
    /// known is never said to be well (roadmap M7.16).
    MEMORY_ERROR_COUNTS_UNREAD = {
        id: "memory-error-counts-unread",
        message_id: 0x70f8_a52f_eebc_804c_7adf_7a4b_f902_259a,
        kind: Operational,
        category: Reliability,
        title: "A memory controller's error counts cannot be read",
        explanation: "The kernel's EDAC lists a memory controller whose counts \
                      of corrected and uncorrected errors cannot be read, or \
                      say what the kernel never writes: ATOMOS_CONTROLLER names \
                      the controller. Until they can be read, the health watch \
                      counts no error of it as none: its verdict names the \
                      controller unread, and the claim on the memory's errors \
                      fails.",
        remedy: "Read the kernel's lines of the controller and its EDAC \
                 driver around this entry; a driver that fails to read its \
                 hardware's counters says why there.",
        finding: None,
    };

    /// A sensor said past a limit is within it again (roadmap M7.16).
    SENSOR_WITHIN_LIMIT = {
        id: "sensor-within-limit",
        message_id: 0x2c52_4adf_5694_62f4_cd01_6a54_5112_2db7,
        kind: Information,
        category: Build,
        title: "A sensor is within its limit again",
        explanation: "A sensor the health watch said past a limit is within \
                      it again: its driver's alarm is down, or its temperature \
                      below the mark. ATOMOS_DEVICE, ATOMOS_CHIP, \
                      ATOMOS_ATTRIBUTE and ATOMOS_LABEL name it as its entry \
                      did.",
        remedy: "Nothing; where it keeps passing its limit and coming back, \
                 look at its cause as for the first entry.",
        finding: None,
    };

    /// Every sensor is within its limits again (roadmap M7.16).
    SENSORS_WITHIN_LIMITS = {
        id: "sensors-within-limits",
        message_id: 0x372e_6b2e_1c06_ad25_f4f8_c1c6_ac8c_b5c4,
        kind: Information,
        category: Build,
        title: "Every sensor is within its limits again",
        explanation: "No hardware monitor's driver has an alarm raised and no \
                      temperature is at a critical mark any more: every sensor \
                      the health watch said past a limit is back within it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The program was started with words; it takes none.
    HEALTH_WORDS_REFUSED = {
        id: "node-health-words-refused",
        message_id: 0xe7f6_dc9d_4a1a_479d_a40b_2593_6aa0_b018,
        kind: Operational,
        category: Build,
        title: "The health watch was started with words it does not take",
        explanation: "atomos-node-health is run as it is, without words, by its \
                      unit; it was started with some, and watched nothing.",
        remedy: "Start it as its unit does. Where a unit of atomos's started it \
                 so, the image and the program are of different builds: install \
                 the machine's image again.",
        finding: None,
    };

    /// The watch could not go on, and ended.
    HEALTH_STOPPED = {
        id: "node-health-stopped",
        message_id: 0xb17f_2e7b_2759_4982_a313_15b9_49e6_2d32,
        kind: Operational,
        category: Reliability,
        title: "The health watch stopped",
        explanation: "atomos-node-health could not go on watching the hardware \
                      monitors and the memory controllers, for the reason the \
                      entry says, and ended; its unit starts it again.",
        remedy: "Mend what the entry names. Until then nothing says a \
                 temperature past its mark or a memory error.",
        finding: None,
    };

    /// What stood when the watch last ran could not be read.
    HEALTH_MOMENT_UNREAD = {
        id: "node-health-moment-unread",
        message_id: 0x30e5_b603_411a_461f_9e86_0962_a70f_54e9,
        kind: Operational,
        category: Reliability,
        title: "What the health watch kept could not be read",
        explanation: "The health watch keeps what stood when it last looked, so \
                      that a restart says only what changed. What it kept could \
                      not be read, for the reason the entry says, and it says \
                      everything that stands anew.",
        remedy: "Nothing: the next entries say what stands.",
        finding: None,
    };

    /// What stands could not be kept for the next start.
    HEALTH_MOMENT_NOT_KEPT = {
        id: "node-health-moment-not-kept",
        message_id: 0xb3de_53ba_9117_4be2_8d57_c87b_4545_1b12,
        kind: Operational,
        category: Reliability,
        title: "What the health watch saw could not be kept",
        explanation: "The health watch could not keep what stands, for the \
                      reason the entry says; a restart says it all anew.",
        remedy: "Where the machine's storage is full or read-only, mend that.",
        finding: None,
    };

    // The runtime catalogue's checks the watch says as they are.
    => checks: [
        atomos_catalogue::runtime::entries::TEMPERATURE_HIGH,
        atomos_catalogue::runtime::entries::TEMPERATURE_LOW,
        atomos_catalogue::runtime::entries::FAN_ALARM,
        atomos_catalogue::runtime::entries::VOLTAGE_ALARM,
        atomos_catalogue::runtime::entries::CURRENT_ALARM,
        atomos_catalogue::runtime::entries::INTRUSION_DETECTED,
        atomos_catalogue::runtime::entries::SENSOR_ALARM,
        atomos_catalogue::runtime::entries::MEMORY_ERRORS_CORRECTED,
        atomos_catalogue::runtime::entries::MEMORY_ERRORS_UNCORRECTED,
    ];
}
