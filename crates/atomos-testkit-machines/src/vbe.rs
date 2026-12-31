// SPDX-License-Identifier: Apache-2.0

//! The writes to QEMU's standard VGA card's VBE registers, as QEMU's trace
//! keeps them where a machine is started to keep them
//! (`atomos_qemu::machine::Machine::traced`, `Event::VbeWrite`): each a line
//! `<pid>@<seconds>.<microseconds>:vga_vbe_write index 0x4, val 0x41`,
//! stamped by the host's clock as QEMU took the write.
//!
//! What a mode set of `bochs-drm` shows is read from them (Linux 6.12,
//! `drivers/gpu/drm/tiny/bochs.c`; QEMU 10.0, `hw/display/vga.c`): the
//! driver turns the display off (`ENABLE` 0), sets the mode, and turns it
//! on again without `VBE_DISPI_NOCLEARMEM` -- at which QEMU clears the
//! first screen of video memory, black --, then points the scanout at the
//! mode set's frame (`X_OFFSET`, `Y_OFFSET`, `bochs_hw_setbase`), once for
//! the display's enabling and once for the plane's update. Each flip after
//! it points the scanout at another frame. The black of the mode set lasts
//! from the clear until the scanout leaves the place the mode set's own
//! commit pointed it at: until the flip of the first frame drawn since.

use std::time::Duration;

/// The trace event of a write to a VBE register.
const EVENT: &str = "vga_vbe_write";

/// The register that turns the display on and off.
const ENABLE: u16 = 0x4;
/// The rows the display shows.
const YRES: u16 = 0x2;
/// The scanout's column in video memory.
const X_OFFSET: u16 = 0x8;
/// The scanout's row in video memory.
const Y_OFFSET: u16 = 0x9;
/// `ENABLE`'s bit of the display on.
const ENABLED: u16 = 0x01;
/// `ENABLE`'s bit that keeps video memory as it is where the display is
/// turned on.
const NO_CLEAR: u16 = 0x80;

/// One write to a VBE register, as QEMU's trace says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Write {
    /// When QEMU took it, by the host's clock: since the epoch.
    pub at: Duration,
    /// The register.
    pub index: u16,
    /// The value written.
    pub value: u16,
}

/// The writes `text` holds, in its order: every line of the trace's event,
/// any other line -- another message of QEMU's -- passed over.
#[must_use]
pub fn writes(text: &str) -> Vec<Write> {
    text.lines().filter_map(write).collect()
}

/// The write one line of the trace says; none where it says none.
fn write(line: &str) -> Option<Write> {
    let (stamp, rest) = line.split_once(':')?;
    let (_pid, stamp) = stamp.split_once('@')?;
    let (seconds, microseconds) = stamp.split_once('.')?;
    let rest = rest.strip_prefix(EVENT)?.strip_prefix(" index 0x")?;
    let (index, value) = rest.split_once(", val 0x")?;
    Some(Write {
        at: Duration::from_secs(seconds.parse().ok()?)
            .checked_add(Duration::from_micros(microseconds.parse().ok()?))?,
        index: u16::from_str_radix(index, 16).ok()?,
        value: u16::from_str_radix(value.trim_end(), 16).ok()?,
    })
}

/// How long the last mode set in `writes` showed its cleared screen: from
/// the write that turned the display on and cleared it to the first write
/// that pointed the scanout elsewhere than the mode set's own commit had --
/// the flip of the first frame since. None where no write cleared the
/// screen, where the mode set's frame lies past the cleared rows (its
/// picture is shown, not black), or where the scanout has not moved since:
/// a black not yet over.
#[must_use]
pub fn black_of_the_last_mode_set(writes: &[Write]) -> Option<Duration> {
    let mut on = false;
    let mut rows = 0;
    let mut cleared = None;
    for (place, write) in writes.iter().enumerate() {
        match write.index {
            ENABLE => {
                if write.value & ENABLED != 0 && !on && write.value & NO_CLEAR == 0 {
                    cleared = Some((place, rows));
                }
                on = write.value & ENABLED != 0;
            }
            YRES => rows = write.value,
            _ => {}
        }
    }
    let (place, rows) = cleared?;
    let clear = writes.get(place)?;
    let mut column = None;
    let mut its_own = None;
    for write in writes.get(place + 1..)? {
        match write.index {
            X_OFFSET => column = Some(write.value),
            Y_OFFSET => {
                let scanout = (column, write.value);
                match its_own {
                    None if write.value >= rows => return None,
                    None => its_own = Some(scanout),
                    Some(own) if own != scanout => {
                        return Some(write.at.saturating_sub(clear.at));
                    }
                    Some(_) => {}
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{Write, black_of_the_last_mode_set, writes};

    /// The writes of a mode set of `bochs-drm` at second `at` of 800 rows,
    /// its frame at row `frame`, as Linux 6.12 makes them: the display off,
    /// the mode, the display on -- the clear --, and the scanout pointed at
    /// the frame twice, by the display's enabling and the plane's update.
    fn mode_set(at: u64, frame: u16) -> String {
        [
            (0, 0x4, 0x0),
            (1, 0x3, 0x20),
            (2, 0x1, 0x500),
            (3, 0x2, 0x320),
            (4, 0x5, 0x0),
            (5, 0x6, 0x500),
            (6, 0x7, 0xccc),
            (7, 0x8, 0x0),
            (8, 0x9, 0x0),
            (9, 0x4, 0x41),
            (10, 0x6, 0x500),
            (11, 0x8, 0x0),
            (12, 0x9, frame),
            (13, 0x6, 0x500),
            (14, 0x8, 0x0),
            (15, 0x9, frame),
        ]
        .iter()
        .map(|(after, index, value)| scanned(at, *after, *index, *value))
        .collect()
    }

    /// One line of the trace: the write to `index` of `value`, `after`
    /// microseconds into second `at`.
    fn scanned(at: u64, after: u64, index: u16, value: u16) -> String {
        format!("664@{at}.{after:06}:vga_vbe_write index {index:#x}, val {value:#x}\n")
    }

    /// A flip `after` microseconds into second `at`: the scanout pointed
    /// at row `row`.
    fn flip(at: u64, after: u64, row: u16) -> String {
        [(0x6, 0x500), (0x8, 0x0), (0x9, row)]
            .iter()
            .enumerate()
            .map(|(step, (index, value))| {
                scanned(
                    at,
                    after + u64::try_from(step).expect("few"),
                    *index,
                    *value,
                )
            })
            .collect()
    }

    /// Technique: parsing of QEMU 10.0's lines, as one run on a build VM
    /// wrote them (2026-12-25). Oracle: each line's stamp, register and
    /// value; a line of another event -- a read -- passed over.
    #[test]
    fn a_trace_line_says_when_which_register_was_written_and_what() {
        let said = writes(
            "1387047@1798212865.972842:vga_vbe_write index 0x0, val 0xb0c0\n\
             1387047@1798212865.972900:vga_vbe_read index 0x4, val 0x41\n\
             1387047@1798212865.973062:vga_vbe_write index 0x4, val 0x2\n",
        );
        let seen: Vec<(u128, u16, u16)> = said
            .iter()
            .map(|Write { at, index, value }| (at.as_micros(), *index, *value))
            .collect();
        assert_eq!(
            seen,
            [
                (1_798_212_865_972_842, 0x0, 0xb0c0),
                (1_798_212_865_973_062, 0x4, 0x2)
            ]
        );
    }

    /// Technique: state transition through the writes of a boot -- the
    /// firmware's mode set, the compositor's, its flips. Oracle: the black
    /// lasts from the compositor's clear to the first flip away from its
    /// mode set's frame, the microsecond; the mode set's two pointings at
    /// its own frame end nothing; the firmware's earlier mode set is not
    /// the last.
    #[test]
    fn a_mode_set_is_black_from_its_clear_to_the_flip_of_the_next_frame() {
        let boot = format!(
            "{}{}{}{}",
            mode_set(3, 0),
            mode_set(10, 0),
            flip(10, 412_000, 800),
            flip(10, 430_000, 0)
        );
        let black = black_of_the_last_mode_set(&writes(&boot)).map(|black| black.as_micros());
        assert_eq!(black, Some(412_002 - 9));
        // A black not yet over: no flip since.
        let open = format!("{}{}", mode_set(3, 0), mode_set(10, 0));
        assert_eq!(black_of_the_last_mode_set(&writes(&open)), None);
    }

    /// Technique: equivalence classes of what a mode set shows. Oracle:
    /// no clear -- the display turned on without clearing, or never turned
    /// off --, and a frame past the cleared rows, show no black.
    #[test]
    fn a_mode_set_that_clears_nothing_it_shows_has_no_black() {
        let kept = mode_set(10, 0).replace("val 0x41\n", "val 0xc1\n");
        assert_eq!(
            black_of_the_last_mode_set(&writes(&format!("{kept}{}", flip(10, 400_000, 800)))),
            None,
            "turned on without clearing"
        );
        let elsewhere = format!("{}{}", mode_set(10, 800), flip(10, 400_000, 0));
        assert_eq!(
            black_of_the_last_mode_set(&writes(&elsewhere)),
            None,
            "its frame past the cleared rows"
        );
        assert_eq!(black_of_the_last_mode_set(&[]), None, "nothing written");
    }
}
