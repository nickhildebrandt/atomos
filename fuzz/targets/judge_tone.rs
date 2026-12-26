// SPDX-License-Identifier: Apache-2.0

//! The tone as the hardware harness's `tone` judges it (§7: every parser
//! boundary; decision 0263, roadmap M22.400): a monitor's samples, the
//! volume `wpctl get-volume` says and a playback stream's status, each as
//! the machine under test hands it over, the first byte choosing which.
//!
//! What is heard stays within the samples' own bounds, and with an audible
//! sink and a running stream it is a fault exactly where it is not the
//! tone; a volume read, written again as wpctl writes it, reads back as
//! itself; a stream's state is a word, and a wake judged with it and the
//! tone at an audible volume has a fault exactly where it is not
//! `RUNNING`, or is `SUSPENDED`.

use atomos_hardware_harness::claims::tone::{self, Heard, Stream, Volume};

/// The tone as a wake's monitor carries it.
const TONED: Heard = Heard {
    millihertz: 1_000_000,
    level: 353,
};

/// A stream of `state`.
fn stream(state: &str) -> [Stream; 1] {
    [Stream {
        path: "/proc/asound/card0/pcm0p/sub0/status".to_owned(),
        state: state.to_owned(),
    }]
}

/// One run: the rest of the input read as the first byte chooses, and
/// what reads held to what it says.
fn exercise(data: &[u8]) {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    match choice % 3 {
        0 => {
            let heard = tone::heard(&tone::little_endian(rest));
            assert!((0..=i64::from(tone::RATE) * 1_000).contains(&heard.millihertz));
            assert!((0..=1_000).contains(&heard.level), "{heard:?}");
            let faults = tone::faults(heard, "the sink", "Volume: 0.40", &stream("RUNNING"));
            assert_eq!(faults.is_empty(), heard.is_the_tone(), "{faults:?}");
        }
        1 => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            let Some(volume) = Volume::of(text) else {
                return;
            };
            let written = format!(
                "Volume: {}.{:03}{}",
                volume.thousandths / 1_000,
                volume.thousandths % 1_000,
                if volume.muted { " [MUTED]" } else { "" }
            );
            assert_eq!(Volume::of(&written), Some(volume), "{written}");
            let faults = tone::faults(TONED, "the sink", text, &stream("RUNNING"));
            assert_eq!(faults.is_empty(), volume.audible(), "{faults:?}");
        }
        _ => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            let Some(state) = tone::state(text) else {
                return;
            };
            assert!(!state.is_empty() && state.trim() == state, "{state:?}");
            let faults = tone::faults(TONED, "the sink", "Volume: 0.40", &stream(state));
            assert_eq!(faults.is_empty(), state == "RUNNING", "{faults:?}");
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("judge_tone: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
