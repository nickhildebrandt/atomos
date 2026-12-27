// SPDX-License-Identifier: GPL-3.0-or-later

//! An MP3 recording's frames, read by `atomos-sound-recorder-model` when
//! the Sound Recorder fills its Info frame, from a file in the person's
//! recordings directory, where anything may have written it while it
//! recorded (§7: every parser boundary). The reading ends in a stream or a
//! refusal, never in a panic or an allocation beyond a frame's; a stream
//! read and filled is finished in place, the file's length and every byte
//! behind the Info frame unchanged, and it reads back as it was, its
//! filled frame the same when filled again.

use std::io::Cursor;

use atomos_sound_recorder_model::mp3;

/// One run: the first header read, the bytes read as a stream, and a
/// stream read filled with samples its frames can hold, finished in a
/// copy, and read back.
fn exercise(data: &[u8]) {
    if let Some(first) = data.first_chunk::<4>().copied().and_then(mp3::frame) {
        assert!(first.length > 4 + first.side_information);
    }
    let Ok(stream) = mp3::read(&mut Cursor::new(data)) else {
        return;
    };
    assert!(stream.info.len() <= data.len());
    // Samples the frames hold behind the delay, and a padding the input's
    // length picks: within LAME's tag's twelve bits or beyond them.
    let held = u64::from(stream.frames) * stream.samples_each;
    let padding = u64::try_from(data.len() % 5000).unwrap_or(0);
    let samples = held.saturating_sub(mp3::ENCODER_DELAY + padding);
    let Ok(filled) = mp3::filled(&stream, samples) else {
        return;
    };
    assert_eq!(filled.len(), stream.info.len());
    let mut file = Cursor::new(data.to_vec());
    mp3::finish(&mut file, samples)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let finished = file.into_inner();
    assert_eq!(finished.len(), data.len(), "the file's length is kept");
    assert_eq!(finished[..filled.len()], filled[..], "the frame filled");
    assert_eq!(
        finished[filled.len()..],
        data[filled.len()..],
        "the frames behind it unchanged"
    );
    let again = mp3::read(&mut Cursor::new(&finished))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        (again.frames, again.bytes, again.seek_points, again.checksum),
        (
            stream.frames,
            stream.bytes,
            stream.seek_points,
            stream.checksum
        ),
        "the stream reads back as it was"
    );
    assert_eq!(
        mp3::filled(&again, samples).ok(),
        Some(filled),
        "a filled frame filled again is the same"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("finish_mp3: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
