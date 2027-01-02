// SPDX-License-Identifier: Apache-2.0

//! `memory-overwrite`: how long this start's firmware took before it handed
//! the machine to the boot loader, beside the TCG Memory Overwrite Request
//! as it keeps it now -- measurement 0583 (roadmap M4.332). A firmware that
//! honours the request overwrites all memory before it starts the boot
//! loader (TCG PC Client Platform Reset Attack Mitigation 1.2, section
//! 4.1.3). Every kernel atomos builds or takes sets it to `0x01` at every
//! start (`CONFIG_RESET_ATTACK_MITIGATION`), and atomos-init writes `0x11`
//! after it, `DisableAutoDetect` set (decision 0250), so that a firmware
//! that detects an orderly stop overwrites memory all the same (section
//! 3.3); so the firmware's time after a start that left the request so,
//! against one after a start whose request was cleared before its stop, is
//! what the overwrite costs this machine. On the test laptop the claim
//! reads only: nothing writes a firmware variable there but the image's
//! own start.
//!
//! - systemd-boot's `LoaderTimeInitUSec`: the microseconds from the
//!   processor's reset to the boot loader's own start, by the time-stamp
//!   counter -- the firmware's time, its overwrite of memory in it where it
//!   made one -- and `LoaderTimeExecUSec`, to the loader's hand-over to the
//!   kernel; systemd-boot leaves neither under a hypervisor (measurement
//!   0349).
//! - The request and its lock as the firmware keeps them now, as `capture
//!   variables` says them ([`crate::capture::variables::request`]): what
//!   this start wrote in it. What the start before left is not on the
//!   machine any more -- the firmware clears the request once it has
//!   overwritten memory, and the start sets it again -- and no record says
//!   it: the request is set at every start, and nothing of atomos clears
//!   it, so the start before left it set unless somebody cleared it by
//!   hand.
//! - The memory the firmware would overwrite, `MemTotal`.
//!
//! It writes nothing. Recorded, with no bound: run once after each start.
//! Unmet where the firmware keeps no request -- whether it overwrites memory
//! is then its own, which no request shows (section 3.1 item 3) -- or the
//! boot loader said no time.

use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::{EFIVARS, Value, Variables};

use crate::capture::variables::{lock, request};
use crate::closing::MEMINFO;
use crate::command::Settings;
use crate::machine::Machine;
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "memory-overwrite";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["M4.332", "0583", "0250"];

/// The claim asked of `machine`.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Record {
    let variables = Variables::at(machine.path(EFIVARS));
    let value = |variable: &Variable| variables.read(variable).ok().flatten();
    judged(&Read {
        init: value(&Variable::LOADER_TIME_INIT),
        exec: value(&Variable::LOADER_TIME_EXEC),
        request: value(&Variable::MEMORY_OVERWRITE_REQUEST),
        lock: value(&Variable::MEMORY_OVERWRITE_REQUEST_LOCK),
        meminfo: machine
            .text(MEMINFO)
            .map_err(|error| atomos_error::said(&error)),
    })
}

/// What the claim read: each variable's value where it is there and was
/// read, and the kernel's count of memory or why it was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// systemd-boot's `LoaderTimeInitUSec`.
    pub init: Option<Value>,
    /// systemd-boot's `LoaderTimeExecUSec`.
    pub exec: Option<Value>,
    /// The request.
    pub request: Option<Value>,
    /// The request's lock.
    pub lock: Option<Value>,
    /// [`MEMINFO`].
    pub meminfo: Result<String, String>,
}

/// The microseconds a loader's time variable's `value` says: a UTF-16 text
/// of decimal digits, as systemd writes it ([`Value::text`]); none where it
/// says no such number, and none where it says nought, which is no time,
/// as the boot's phases read it.
#[must_use]
pub fn microseconds(value: &Value) -> Option<i64> {
    let text = value.text()?;
    if text.is_empty() || !text.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|&micros| micros > 0)
}

/// The bytes `meminfo`'s `MemTotal` line counts, where it has one.
#[must_use]
pub fn memory(meminfo: &str) -> Option<i64> {
    let kibibytes: i64 = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?
        .trim()
        .strip_suffix(" kB")?
        .trim()
        .parse()
        .ok()?;
    kibibytes.checked_mul(1024)
}

/// The record of what was `read`.
#[must_use]
pub fn judged(read: &Read) -> Record {
    let mut measures = Vec::new();
    let mut evidence = vec![format!(
        "the Memory Overwrite Request {}, its lock {}",
        request(read.request.as_ref()),
        lock(read.lock.as_ref())
    )];
    if let Some(&[byte]) = read.request.as_ref().map(Value::data) {
        measures.push(Measure::new("request", i64::from(byte), Unit::Count));
    }
    let init = read.init.as_ref().and_then(microseconds);
    let exec = read.exec.as_ref().and_then(microseconds);
    match init {
        Some(init) => {
            measures.push(Measure::new("firmware", init, Unit::Microseconds));
            evidence.push(format!(
                "the firmware handed over to the boot loader {init} us after the reset"
            ));
        }
        None => evidence.push(format!(
            "the boot loader said no time of its start ({})",
            Variable::LOADER_TIME_INIT
        )),
    }
    match (init, exec) {
        (Some(init), Some(exec)) if exec >= init => {
            measures.push(Measure::new("loader", exec - init, Unit::Microseconds));
        }
        (Some(init), Some(exec)) => evidence.push(format!(
            "the boot loader's hand-over, {exec} us, is said before its start, {init} us"
        )),
        _ => {}
    }
    match read.meminfo.as_deref().map(memory) {
        Ok(Some(bytes)) => {
            measures.push(Measure::new("memory", bytes, Unit::Bytes));
            evidence.push(format!("the kernel counts {bytes} bytes of memory"));
        }
        Ok(None) => evidence.push(format!("{MEMINFO} says no MemTotal")),
        Err(why) => evidence.push(format!("{MEMINFO} was not read: {why}")),
    }
    let verdict = if read.request.is_none() {
        evidence.push(
            "the firmware keeps no Memory Overwrite Request: what it overwrites is its own"
                .to_owned(),
        );
        Verdict::Unmet
    } else if init.is_none() {
        Verdict::Unmet
    } else {
        Verdict::Recorded
    };
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use atomos_uefi_identifiers::Variable;
    use atomos_uefi_variables::{Attributes, EFIVARS, Value};

    use super::{MEMINFO, Read, judged, memory, microseconds, run};
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::record::{Measure, Unit, Verdict};

    /// A loader's time variable holding `text`, as systemd writes it.
    fn timed(text: &str) -> Value {
        Value::text_of(
            Attributes::BOOTSERVICE_ACCESS | Attributes::RUNTIME_ACCESS,
            text,
        )
    }

    /// A variable holding `data`, kept across a restart.
    fn held(data: &[u8]) -> Value {
        Value::new(Attributes::PERSISTENT_RUNTIME, data.to_vec())
    }

    /// What a start read whose request atomos wrote, systemd-boot's times
    /// `init` and `exec`.
    fn read(init: &str, exec: &str) -> Read {
        Read {
            init: Some(timed(init)),
            exec: Some(timed(exec)),
            request: Some(held(&[0x11])),
            lock: Some(held(&[0])),
            meminfo: Ok("MemTotal:       16303428 kB\nMemFree:  1 kB\n".to_owned()),
        }
    }

    /// Verifies: M4.332. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_loader_s_time_is_its_digits_to_a_nought() {
        assert_eq!(microseconds(&timed("2412345")), Some(2_412_345));
        assert_eq!(microseconds(&timed("1")), Some(1));
        assert_eq!(microseconds(&timed("0")), None);
        assert_eq!(microseconds(&timed("")), None);
        assert_eq!(microseconds(&timed("12a")), None);
        assert_eq!(microseconds(&timed("-12")), None);
        assert_eq!(microseconds(&timed("99999999999999999999")), None);
        // Read to its first nought, or its end: a lone surrogate is no
        // text, and no data no number.
        assert_eq!(microseconds(&held(&[b'7', 0, 0, 0, b'8', 0])), Some(7));
        assert_eq!(microseconds(&held(&[b'7', 0])), Some(7));
        assert_eq!(microseconds(&held(&[0x00, 0xd8, 0, 0])), None);
        assert_eq!(microseconds(&held(&[])), None);
    }

    /// Verifies: M4.332. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_memory_is_mem_total_in_bytes() {
        assert_eq!(memory("MemTotal:  2 kB\n"), Some(2048));
        assert_eq!(memory("MemFree:  2 kB\n"), None);
        assert_eq!(memory("MemTotal:  2 MB\n"), None);
        assert_eq!(memory("MemTotal:  two kB\n"), None);
        assert_eq!(memory("MemTotal:  9223372036854775807 kB\n"), None);
    }

    /// Verifies: M4.332. Technique: example. Oracle: specification.
    #[test]
    fn a_start_is_recorded_with_the_firmware_s_time_the_loader_s_and_the_request() {
        let record = judged(&read("2412345", "2600000"));
        assert_eq!(record.claim, "memory-overwrite");
        assert_eq!(record.verdict, Verdict::Recorded);
        assert_eq!(
            record.measures,
            [
                Measure::new("request", 0x11, Unit::Count),
                Measure::new("firmware", 2_412_345, Unit::Microseconds),
                Measure::new("loader", 187_655, Unit::Microseconds),
                Measure::new("memory", 16_694_710_272, Unit::Bytes),
            ]
        );
        assert_eq!(
            record.evidence,
            [
                "the Memory Overwrite Request 0x11: the firmware asked to overwrite memory at the \
                 next start, an orderly stop never detected by the firmware, its lock unlocked",
                "the firmware handed over to the boot loader 2412345 us after the reset",
                "the kernel counts 16694710272 bytes of memory",
            ]
        );
    }

    /// Verifies: M4.332. Technique: partition. Oracle: specification.
    #[test]
    fn a_firmware_without_the_request_or_a_loader_without_its_time_is_unmet() {
        let without = judged(&Read {
            request: None,
            lock: None,
            ..read("2412345", "2600000")
        });
        assert_eq!(without.verdict, Verdict::Unmet);
        assert_eq!(
            without.evidence.first().map(String::as_str),
            Some("the Memory Overwrite Request not there, its lock not there")
        );
        assert_eq!(
            without.evidence.last().map(String::as_str),
            Some("the firmware keeps no Memory Overwrite Request: what it overwrites is its own")
        );

        let untimed = judged(&Read {
            init: None,
            ..read("2412345", "2600000")
        });
        assert_eq!(untimed.verdict, Verdict::Unmet);
        assert!(
            untimed.evidence.contains(
                &"the boot loader said no time of its start \
                  (LoaderTimeInitUSec-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f)"
                    .to_owned()
            ),
            "{:?}",
            untimed.evidence
        );
        assert!(
            untimed
                .measures
                .iter()
                .all(|measure| measure.name != "firmware" && measure.name != "loader")
        );
    }

    /// Verifies: M4.332. Technique: boundary. Oracle: specification.
    #[test]
    fn a_hand_over_said_before_the_loader_s_start_is_no_loader_time() {
        let even = judged(&read("2412345", "2412345"));
        assert!(
            even.measures
                .contains(&Measure::new("loader", 0, Unit::Microseconds))
        );
        let before = judged(&read("2412345", "2412344"));
        assert_eq!(before.verdict, Verdict::Recorded);
        assert!(
            before
                .measures
                .iter()
                .all(|measure| measure.name != "loader")
        );
        assert!(
            before.evidence.contains(
                &"the boot loader's hand-over, 2412344 us, is said before its start, 2412345 us"
                    .to_owned()
            ),
            "{:?}",
            before.evidence
        );
    }

    /// Verifies: M4.332. Technique: example. Oracle: specification.
    #[test]
    fn the_claim_reads_the_machine_s_variables_and_memory() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let efivars = machine.path(EFIVARS);
        std::fs::create_dir_all(&efivars).expect("laid out");
        let read = read("2412345", "2600000");
        for (variable, value) in [
            (Variable::LOADER_TIME_INIT, &read.init),
            (Variable::LOADER_TIME_EXEC, &read.exec),
            (Variable::MEMORY_OVERWRITE_REQUEST, &read.request),
            (Variable::MEMORY_OVERWRITE_REQUEST_LOCK, &read.lock),
        ] {
            let value = value.as_ref().expect("laid");
            std::fs::write(efivars.join(variable.file_name()), value.bytes()).expect("written");
        }
        std::fs::create_dir_all(machine.path("/proc")).expect("laid out");
        let meminfo = read.meminfo.as_deref().expect("laid");
        std::fs::write(machine.path(MEMINFO), meminfo).expect("written");
        assert_eq!(run(&machine, &Settings::default()), judged(&read));

        let bare = tempfile::tempdir().expect("a directory");
        let record = run(&Machine::under(bare.path()), &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record
                .evidence
                .iter()
                .any(|line| line.starts_with(&format!("{MEMINFO} was not read: "))),
            "{:?}",
            record.evidence
        );
    }

    /// Verifies: M4.332. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_of_another_size_and_memory_unread_are_said_without_their_measures() {
        let record = judged(&Read {
            request: Some(held(&[1, 1])),
            exec: None,
            meminfo: Err("no such file".to_owned()),
            ..read("2412345", "2600000")
        });
        assert_eq!(record.verdict, Verdict::Recorded);
        assert_eq!(
            record.measures,
            [Measure::new("firmware", 2_412_345, Unit::Microseconds)]
        );
        assert_eq!(
            record.evidence,
            [
                "the Memory Overwrite Request unread, its lock unlocked".to_owned(),
                "the firmware handed over to the boot loader 2412345 us after the reset".to_owned(),
                format!("{MEMINFO} was not read: no such file"),
            ]
        );
        let without_total = judged(&Read {
            meminfo: Ok("MemFree: 1 kB\n".to_owned()),
            ..read("1", "2")
        });
        assert!(
            without_total
                .evidence
                .contains(&format!("{MEMINFO} says no MemTotal"))
        );
    }
}
