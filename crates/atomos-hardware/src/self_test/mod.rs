// SPDX-License-Identifier: Apache-2.0

//! A disk's self-test (roadmap M7.92): the commands that ask a disk whether
//! it is awake, whether it can test itself, how its last test went and
//! whether one runs, and that start one -- each built as the disk's own
//! standard says it -- and what the disk's answers mean. Nothing here sends
//! a command: the program that tests the disks atomos holds whole hands
//! each to the kernel (`atomos_syscall::passthrough`), and only for such a
//! disk (`atomos_pool_members::held`).
//!
//! | Disk | Standard | Commands |
//! | --- | --- | --- |
//! | ATA, on a SATA port or behind a USB bridge | ACS-4 (T13 INCITS 529), wrapped in SAT-4's ATA PASS-THROUGH (16) (T10 INCITS 491) | CHECK POWER MODE (`E5h`), SMART READ DATA (`B0h`/`D0h`), SMART EXECUTE OFF-LINE IMMEDIATE (`B0h`/`D4h`) |
//! | `NVMe`, a namespace of a controller on PCI Express | NVM Express Base Specification 2.3 | Identify Controller (`06h`, CNS `01h`), Get Log Page (`02h`) of the Device Self-test log (`06h`), Device Self-test (`14h`) |
//!
//! **A sleeping ATA disk is not woken**: CHECK POWER MODE is answered from
//! standby without spinning up (ACS-4 7.3), and a disk that says it is in
//! standby is asked nothing more. An `NVMe` controller changes its power
//! states by itself and is never in a state a command must not reach.
//!
//! **A test that runs is never cut short**: a disk that says a self-test is
//! running is not given another -- ATA's SMART EXECUTE OFF-LINE IMMEDIATE
//! aborts a running test to start the new one (ACS-4 7.48.5.2).

/// What a self-test is: SMART's short or extended self-test, the
/// Device Self-test's short or extended operation -- a few minutes of the
/// disk's own checks, or a read of its whole surface besides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The short self-test.
    Short,
    /// The extended self-test.
    Extended,
}

impl Kind {
    /// Both kinds, in their order.
    pub const ALL: [Self; 2] = [Self::Short, Self::Extended];

    /// Its name as a program's argument and a unit's name say it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Extended => "extended",
        }
    }

    /// The kind `word` names.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }

    /// The code both standards give it: ATA's SMART EXECUTE OFF-LINE
    /// IMMEDIATE subcommand in off-line mode (ACS-4 table 133, `01h` and
    /// `02h`), and the Device Self-test's Self-test Code (`NVMe` Base 2.3
    /// figure 175, `1h` and `2h`) alike.
    fn code(self) -> u8 {
        match self {
            Self::Short => 1,
            Self::Extended => 2,
        }
    }
}

/// How a disk's last self-test ended, as it says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It ended without error.
    Passed,
    /// It was cut short -- by the host, a reset, a format, a sanitize --
    /// which says nothing of the disk.
    Interrupted,
    /// It failed: the disk found an error in one of its elements.
    Failed,
}

/// What a disk says of its self-tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tests {
    /// One runs now.
    Running,
    /// None runs; the last ended so, or none is recorded.
    Idle(Option<Outcome>),
}

/// ATA's commands, each as SAT-4's ATA PASS-THROUGH (16), which libata and
/// a USB bridge that speaks SAT turn into the ATA command (SAT-4 12.2.2).
pub mod ata {
    use super::{Kind, Outcome, Tests};

    /// The length of a SAT command: sixteen bytes.
    pub const COMMAND: usize = 16;

    /// The length of SMART's data: one sector of 512 bytes.
    pub const SMART_DATA: usize = 512;

    /// `ATA PASS-THROUGH (16)`'s operation code.
    const PASS_THROUGH: u8 = 0x85;

    /// The SMART command (`B0h`), its subcommand in the features register.
    const SMART: u8 = 0xb0;

    /// CHECK POWER MODE (`E5h`).
    const CHECK_POWER_MODE: u8 = 0xe5;

    /// SMART READ DATA's subcommand (`D0h`).
    const READ_DATA: u8 = 0xd0;

    /// SMART EXECUTE OFF-LINE IMMEDIATE's subcommand (`D4h`).
    const EXECUTE_OFF_LINE_IMMEDIATE: u8 = 0xd4;

    /// What every SMART command carries in LBA bits 15:8 and 23:16: `4Fh`
    /// and `C2h` (ACS-4 7.48.1).
    const SMART_SIGNATURE: (u8, u8) = (0x4f, 0xc2);

    /// The protocol field of a command without data: Non-data (`3h`),
    /// placed in byte 1's bits 4:1 (SAT-4 table 152).
    const NON_DATA: u8 = 3 << 1;

    /// The protocol field of a command whose data comes from the disk by
    /// PIO: PIO Data-In (`4h`).
    const PIO_DATA_IN: u8 = 4 << 1;

    /// Byte 2 of a command without data that asks for the registers back:
    /// `CK_COND` set, `T_LENGTH` nought (SAT-4 12.2.2.3).
    const REGISTERS_BACK: u8 = 0x20;

    /// Byte 2 of a command whose sector of data comes from the disk:
    /// `T_DIR` from the device, `BYTE_BLOCK` in blocks, `T_LENGTH` in the
    /// count field (`02b`).
    const ONE_SECTOR_IN: u8 = 0x08 | 0x04 | 0x02;

    /// A SAT command of `command`, its `features`, `count`, `lba_low` and
    /// SMART's signature where `smart`, by `protocol` and `byte2`.
    fn pass_through(
        protocol: u8,
        byte2: u8,
        (command, features, count, lba_low): (u8, u8, u8, u8),
        smart: bool,
    ) -> [u8; COMMAND] {
        let mut out = [0u8; COMMAND];
        out[0] = PASS_THROUGH;
        out[1] = protocol;
        out[2] = byte2;
        out[4] = features;
        out[6] = count;
        out[8] = lba_low;
        if smart {
            (out[10], out[12]) = SMART_SIGNATURE;
        }
        out[14] = command;
        out
    }

    /// CHECK POWER MODE, its count register asked back: whether the disk
    /// is awake, answered without waking it.
    #[must_use]
    pub fn check_power_mode() -> [u8; COMMAND] {
        pass_through(NON_DATA, REGISTERS_BACK, (CHECK_POWER_MODE, 0, 0, 0), false)
    }

    /// SMART READ DATA: one sector of SMART's data, [`SMART_DATA`] bytes.
    #[must_use]
    pub fn smart_read_data() -> [u8; COMMAND] {
        pass_through(PIO_DATA_IN, ONE_SECTOR_IN, (SMART, READ_DATA, 1, 0), true)
    }

    /// SMART EXECUTE OFF-LINE IMMEDIATE of `kind`, in off-line mode: the
    /// test runs in the disk's background, and the command returns at once.
    #[must_use]
    pub fn smart_execute(kind: Kind) -> [u8; COMMAND] {
        pass_through(
            NON_DATA,
            0,
            (SMART, EXECUTE_OFF_LINE_IMMEDIATE, 0, kind.code()),
            true,
        )
    }

    /// Whether a disk is awake, as it answered CHECK POWER MODE.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Power {
        /// In standby: its platters stopped, which a command that reads
        /// its medium would spin up.
        Standby,
        /// Active or idle: a self-test starts on it as on any command.
        Awake,
    }

    /// What the count register says after CHECK POWER MODE (ACS-4 table
    /// 101): `00h` and `01h` standby, any other value active or idle.
    #[must_use]
    pub fn power(count: u8) -> Power {
        match count {
            0x00 | 0x01 => Power::Standby,
            _ => Power::Awake,
        }
    }

    /// The registers a command returned in its sense (SAT-4 12.2.5): the
    /// error, status and count registers, read from the ATA Status Return
    /// descriptor (`09h`) of descriptor-format sense, or from the
    /// information field of fixed-format sense with the additional sense
    /// code `00h`/`1Dh`, ATA PASS-THROUGH INFORMATION AVAILABLE. Nothing
    /// for sense that carries neither.
    #[must_use]
    pub fn returned(sense: &[u8]) -> Option<Registers> {
        match sense.first()? & 0x7f {
            0x72 | 0x73 => {
                let length = usize::from(*sense.get(7)?);
                let descriptors = sense.get(8..(8 + length).min(sense.len()))?;
                let mut at = 0;
                while let Some(&code) = descriptors.get(at) {
                    let size = usize::from(*descriptors.get(at + 1)?) + 2;
                    if code == 0x09 {
                        let descriptor = descriptors.get(at..at + size)?;
                        return Some(Registers {
                            error: *descriptor.get(3)?,
                            count: *descriptor.get(5)?,
                            status: *descriptor.get(13)?,
                        });
                    }
                    at += size;
                }
                None
            }
            0x70 | 0x71 => {
                let (code, qualifier) = (*sense.get(12)?, *sense.get(13)?);
                ((code, qualifier) == (0x00, 0x1d)).then_some(Registers {
                    error: *sense.get(3)?,
                    status: *sense.get(4)?,
                    count: *sense.get(6)?,
                })
            }
            _ => None,
        }
    }

    /// The registers an ATA command returned.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Registers {
        /// The error register.
        pub error: u8,
        /// The count register, bits 7:0.
        pub count: u8,
        /// The status register.
        pub status: u8,
    }

    impl Registers {
        /// Whether the command failed: the status register's ERROR bit
        /// (bit 0) or DEVICE FAULT bit (bit 5).
        #[must_use]
        pub fn failed(self) -> bool {
            self.status & 0x21 != 0
        }
    }

    /// What SMART's data says of the disk's self-tests.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SmartData {
        /// Whether the disk can run a self-test: the off-line data
        /// collection capability's bit 4 (byte 367).
        pub self_tests: bool,
        /// What its self-test execution status says (byte 363).
        pub tests: Tests,
    }

    /// SMART's data, `data`, read (ACS-4 table 132): nothing for data of
    /// another length, or whose checksum -- the last byte, which makes the
    /// sum of all 512 nought -- does not hold, or whose structure revision
    /// (bytes 0 and 1) is nought, which no disk writes.
    #[must_use]
    pub fn smart_data(data: &[u8]) -> Option<SmartData> {
        if data.len() != SMART_DATA
            || data.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0
            || data[..2] == [0, 0]
        {
            return None;
        }
        let execution = data[363];
        let tests = match execution >> 4 {
            0xf => Tests::Running,
            0x0 => Tests::Idle(Some(Outcome::Passed)),
            0x1 | 0x2 => Tests::Idle(Some(Outcome::Interrupted)),
            0x3..=0x8 => Tests::Idle(Some(Outcome::Failed)),
            _ => Tests::Idle(None),
        };
        Some(SmartData {
            self_tests: data[367] & 0x10 != 0,
            tests,
        })
    }
}

/// `NVMe`'s administrative commands, each as its opcode, the namespace it
/// names and its command dwords 10 to 15.
pub mod nvme {
    use super::{Kind, Outcome, Tests};

    /// Identify's data: 4096 bytes.
    pub const IDENTIFY: usize = 4096;

    /// The Device Self-test log's length: a header of four bytes and
    /// twenty results of twenty-eight (`NVMe` Base 2.3 figure 215).
    pub const SELF_TEST_LOG: usize = 4 + 20 * RESULT;

    /// One result of the Device Self-test log: 28 bytes (`NVMe` Base 2.3
    /// figure 216).
    const RESULT: usize = 28;

    /// The Self-test Codes of a result that records a device self-test
    /// (`NVMe` Base 2.3 figure 216, bits 7:4 of its byte 0): `1h`, short,
    /// and `2h`, extended. A Host-Initiated Refresh (`3h`) and a vendor's
    /// operation (`Eh`) share the log and are no self-test.
    const SELF_TEST_CODES: [u8; 2] = [0x1, 0x2];

    /// The Device Self-test Result of an unused entry (`NVMe` Base 2.3
    /// §5.2.12.1.7): the log holds no older result.
    const EMPTY: u8 = 0xf;

    /// The namespace identifier that names every namespace.
    pub const EVERY_NAMESPACE: u32 = 0xffff_ffff;

    /// An administrative command.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Command {
        /// Its opcode.
        pub opcode: u8,
        /// The namespace it names.
        pub namespace: u32,
        /// Its command dwords 10 to 15.
        pub dwords: [u32; 6],
    }

    /// Identify Controller: opcode `06h`, CNS `01h`, [`IDENTIFY`] bytes
    /// back.
    #[must_use]
    pub fn identify_controller() -> Command {
        Command {
            opcode: 0x06,
            namespace: 0,
            dwords: [0x01, 0, 0, 0, 0, 0],
        }
    }

    /// Get Log Page of the Device Self-test log (`06h`): its
    /// [`SELF_TEST_LOG`] bytes, counted in dwords less one in the Number of
    /// Dwords Lower field (bits 31:16 of dword 10), the log of the whole
    /// controller.
    #[must_use]
    pub fn self_test_log() -> Command {
        let dwords = u32::try_from(SELF_TEST_LOG / 4 - 1).unwrap_or(0);
        Command {
            opcode: 0x02,
            namespace: EVERY_NAMESPACE,
            dwords: [(dwords << 16) | 0x06, 0, 0, 0, 0, 0],
        }
    }

    /// Device Self-test of `kind` on the controller and the namespace
    /// `namespace` alone: opcode `14h`, its Self-test Code in dword 10's
    /// bits 3:0.
    #[must_use]
    pub fn self_test(kind: Kind, namespace: u32) -> Command {
        Command {
            opcode: 0x14,
            namespace,
            dwords: [u32::from(kind.code()), 0, 0, 0, 0, 0],
        }
    }

    /// Whether the controller whose Identify Controller data is
    /// `identify` runs a Device Self-test: the Optional Admin Command
    /// Support field's (bytes 257:256) bit 4. Nothing for data shorter
    /// than Identify's.
    #[must_use]
    pub fn self_tests(identify: &[u8]) -> Option<bool> {
        (identify.len() == IDENTIFY).then(|| identify[256] & 0x10 != 0)
    }

    /// What the Device Self-test log `log` says (`NVMe` Base 2.3 figures 215
    /// and 216): an operation running where its Current Device Self-test
    /// Operation (byte 0, bits 3:0) names one -- a self-test, a Host-Initiated
    /// Refresh or a vendor's, none of which a new test may cut short -- else
    /// how the last self-test ended: the newest result whose Self-test Code is
    /// a short or an extended self-test's (`1h` or `2h`), read past a refresh's
    /// and a vendor's, which another host or tool may have run since; none
    /// where no used entry is one. Nothing for a log of another length.
    #[must_use]
    pub fn tests(log: &[u8]) -> Option<Tests> {
        if log.len() != SELF_TEST_LOG {
            return None;
        }
        if log[0] & 0x0f != 0 {
            return Some(Tests::Running);
        }
        let last = log[4..]
            .as_chunks::<RESULT>()
            .0
            .iter()
            .map(|result| (result[0] >> 4, result[0] & 0x0f))
            .take_while(|(_, outcome)| *outcome != EMPTY)
            .find(|(code, _)| SELF_TEST_CODES.contains(code));
        Some(Tests::Idle(last.and_then(|(_, outcome)| match outcome {
            0x0 => Some(Outcome::Passed),
            0x1..=0x4 | 0x8 | 0x9 => Some(Outcome::Interrupted),
            0x5..=0x7 => Some(Outcome::Failed),
            _ => None,
        })))
    }

    /// The status a controller answers a Device Self-test with while one
    /// runs: Status Code Type `1h` (command specific), Status Code `1Dh`,
    /// Device Self-test in Progress, as the kernel returns the status
    /// field -- the code in bits 7:0, its type in bits 10:8.
    pub const IN_PROGRESS: u32 = (0x1 << 8) | 0x1d;

    /// Whether `status`, as the kernel returns it, says a self-test runs:
    /// [`IN_PROGRESS`], whatever its More and Do Not Retry bits say.
    #[must_use]
    pub fn in_progress(status: u32) -> bool {
        status & 0x7ff == IN_PROGRESS
    }
}

#[cfg(test)]
mod tests;
