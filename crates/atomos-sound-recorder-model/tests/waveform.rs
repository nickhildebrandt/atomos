// SPDX-License-Identifier: GPL-3.0-or-later

//! Where the waveform draws its bars: the recorder's, newest at the middle;
//! the player's, moved by its offset; the offset and the position each way;
//! and the recorder's peaks kept to what its width shows.

use atomos_sound_recorder_model::waveform::{
    self, Bar, GUTTER, Kind, Live, bars, capacity, clamped, length, offset, position,
};
use atomos_testkit::floats;
use proptest::prelude::*;

/// The middles of `bars`.
fn middles(bars: &[Bar]) -> Vec<f64> {
    bars.iter().map(|bar| bar.x).collect()
}

#[test]
fn the_recorder_draws_the_newest_peak_at_the_middle_and_older_ones_left() {
    let drawn = bars(Kind::Recorder, &[1.0, 0.5, 0.25, 0.0, 0.1], 20.0, 10.0, 0.0);
    // The middle is 10; bars at 10, 6 and 2, and none at or left of 0.
    assert_eq!(middles(&drawn), [10.0, 6.0, 2.0]);
    assert!(drawn.iter().all(|bar| bar.played));
    // A full peak reaches the whole height, clipped; half reaches it too
    // (upstream's bar is twice the peak times the height); a quarter, half.
    assert_eq!((drawn[0].top, drawn[0].height), (0.0, 10.0));
    assert_eq!((drawn[1].top, drawn[1].height), (0.0, 10.0));
    assert_eq!((drawn[2].top, drawn[2].height), (2.5, 5.0));
}

#[test]
fn the_player_draws_from_the_middle_moved_by_its_offset() {
    let peaks = [0.1_f32; 10];
    let start = bars(Kind::Player, &peaks, 20.0, 10.0, 0.0);
    // From the middle rightwards, to the right edge: 10, 14, 18.
    assert_eq!(middles(&start), [10.0, 14.0, 18.0]);
    assert_eq!(
        start.iter().map(|bar| bar.played).collect::<Vec<_>>(),
        [true, false, false]
    );
    // Played 14 pixels: the bars from 10 - 14 = -4 on, those right of the edge.
    let later = bars(Kind::Player, &peaks, 20.0, 10.0, -14.0);
    assert_eq!(middles(&later), [4.0, 8.0, 12.0, 16.0, 20.0]);
    assert_eq!(later.iter().filter(|bar| bar.played).count(), 2);
    // An offset beyond the end is held at the end.
    let end = bars(Kind::Player, &peaks, 20.0, 10.0, -1000.0);
    assert_eq!(middles(&end), [2.0, 6.0]);
    assert!(end.iter().all(|bar| bar.played));
    assert_eq!(bars(Kind::Player, &[], 20.0, 10.0, 0.0), Vec::new());
}

#[test]
fn the_offset_and_the_position_answer_each_other() {
    assert_eq!(length(25), 100.0);
    assert_eq!(offset(0.25, 25), -25.0);
    assert_eq!(offset(2.0, 25), -100.0);
    assert_eq!(offset(-1.0, 25), 0.0);
    assert_eq!(position(-25.0, 25), 0.25);
    assert_eq!(position(-500.0, 25), 1.0);
    assert_eq!(position(-10.0, 0), 0.0);
    assert_eq!(clamped(f64::NAN, 25), 0.0);
    assert_eq!(clamped(5.0, 25), 0.0);
}

#[test]
fn the_recorder_keeps_what_its_width_shows() {
    assert_eq!(capacity(100.0), 13);
    assert_eq!(capacity(-5.0), 1);
    let mut live = Live::new();
    for step in 0..20_u8 {
        live.push(f32::from(step) / 20.0, 4.0 * GUTTER);
    }
    // A width of 16 keeps 16 / 8 + 1 = 3, newest first.
    assert_eq!(live.peaks(), [0.95, 0.9, 0.85]);
    live.clear();
    assert_eq!(live.peaks(), Vec::<f32>::new());
    assert_eq!(waveform::BAR_WIDTH, 2.0);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_bar_is_inside_the_widget(
        peaks in proptest::collection::vec(floats::within(-1.0_f32..2.0), 0..300),
        width in floats::within(0.0_f64..2000.0),
        height in floats::within(0.0_f64..500.0),
        played in floats::within(-2.0_f64..3.0),
        recorder in any::<bool>(),
    ) {
        let kind = if recorder { Kind::Recorder } else { Kind::Player };
        let offset = offset(played, peaks.len());
        for bar in bars(kind, &peaks, width, height, offset) {
            prop_assert!(bar.x > 0.0 && bar.x <= width);
            prop_assert!(bar.top >= 0.0 && bar.height >= 0.0 && bar.top + bar.height <= height + 1e-9);
        }
    }

    #[test]
    fn a_position_survives_its_offset(played in floats::within(0.0_f64..=1.0), count in 1_usize..10_000) {
        let back = position(offset(played, count), count);
        prop_assert!((back - played).abs() < 1e-9);
    }
}
