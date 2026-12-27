// SPDX-License-Identifier: Apache-2.0

//! The judge of the black at a mode set ([`black_at_the_mode_set`]), held
//! to recorded timelines: the compositor's own time from the mode set's
//! commit's return to its first frame's flip decides against the bound
//! ([`BLACK_AT_THE_MODE_SET`]), and the black the pictures prove must fit
//! within that time and the commit's.

use std::time::Duration;

use super::desktop::{
    BLACK_AT_THE_MODE_SET, MODE_SET_SHOWN, Taken, black_at_the_mode_set, shown_after_the_mode_set,
};

/// Technique: decision table over a recorded timeline -- the pictures of
/// develop's red run of 2026-12-25 (clocktwomodes, dev21-03, QEMU's
/// standard VGA): the handover frame at 20.529 s, black at 20.707, 20.895
/// and 21.048 s, the handover frame again at 21.324 s, each picture asked
/// for as the one before was answered. The pictures prove a black of 188
/// ms at least and 795 ms at most; counted to the next picture, 617 ms,
/// the run failed its bound of 600.
/// Oracle: the compositor's time from the mode set's commit's return to
/// its first frame's flip decides, against the bound to the millisecond:
/// 412 ms clears the three black pictures, as does 600; 601 ms, over the
/// bound, clears none. The pictures' black must fit within that time and
/// the commit's: 188 ms in all clears, 187 does not; nor does no word at
/// all, nor a black the pictures never saw end, nor any black on a display
/// allowed none.
#[test]
fn the_black_at_the_mode_set_is_judged_by_the_compositor_s_clock() {
    let recorded = [
        recorded_picture(20_353, 20_529, false),
        recorded_picture(20_529, 20_707, true),
        recorded_picture(20_707, 20_895, true),
        recorded_picture(20_895, 21_048, true),
        recorded_picture(21_048, 21_324, false),
    ];
    let blacks = [20_707, 20_895, 21_048].map(Duration::from_millis).to_vec();
    assert_eq!(
        black_at_the_mode_set(
            &recorded,
            BLACK_AT_THE_MODE_SET,
            &said_at_the_mode_set(412, 190)
        ),
        blacks
    );
    assert_eq!(
        black_at_the_mode_set(
            &recorded,
            BLACK_AT_THE_MODE_SET,
            &said_at_the_mode_set(600, 190)
        ),
        blacks,
        "at the bound"
    );
    for over in [601, 700] {
        assert_eq!(
            black_at_the_mode_set(
                &recorded,
                BLACK_AT_THE_MODE_SET,
                &said_at_the_mode_set(over, 190)
            ),
            Vec::<Duration>::new(),
            "{over} ms"
        );
    }
    assert_eq!(
        black_at_the_mode_set(
            &recorded,
            BLACK_AT_THE_MODE_SET,
            &said_at_the_mode_set(100, 87)
        ),
        Vec::<Duration>::new(),
        "a window shorter than the pictures prove"
    );
    assert_eq!(
        black_at_the_mode_set(
            &recorded,
            BLACK_AT_THE_MODE_SET,
            &said_at_the_mode_set(100, 88)
        ),
        blacks,
        "a window as long as the pictures prove"
    );
    assert_eq!(
        black_at_the_mode_set(&recorded, BLACK_AT_THE_MODE_SET, "serving wayland-1\n"),
        Vec::<Duration>::new(),
        "no word"
    );
    assert_eq!(
        black_at_the_mode_set(
            &recorded[..4],
            BLACK_AT_THE_MODE_SET,
            &said_at_the_mode_set(412, 190)
        ),
        Vec::<Duration>::new(),
        "never seen to end"
    );
    assert_eq!(
        black_at_the_mode_set(&recorded, Duration::ZERO, &said_at_the_mode_set(412, 190)),
        Vec::<Duration>::new(),
        "a virtio GPU"
    );
    assert_eq!(
        shown_after_the_mode_set(&said_at_the_mode_set(412, 190)),
        Some((Duration::from_millis(412), Duration::from_millis(190)))
    );
}

/// A picture of a recorded timeline, black or not, asked for and answered
/// at those milliseconds after the machine started, after the compositor
/// said it serves.
fn recorded_picture(asked: u64, at: u64, black: bool) -> Taken {
    Taken {
        asked: Duration::from_millis(asked),
        at: Duration::from_millis(at),
        serving: true,
        revealed: black,
        kernel: None,
        black,
        cells: None,
        between: 0.0,
    }
}

/// The compositor's line ([`MODE_SET_SHOWN`]): its first frame since the
/// mode set flipped `after_the_return` milliseconds after the mode set's
/// commit returned, which took `commit`.
fn said_at_the_mode_set(after_the_return: u64, commit: u64) -> String {
    format!(
        "[   14.700000] atomos-compositor[573]: Virtual-1{MODE_SET_SHOWN}{after_the_return} ms \
         after the mode set's commit returned, which took {commit} ms\n"
    )
}

/// Technique: recorded timelines of this mend's own runs (2026-12-25).
/// Oracle: the compositor's time from the commit's return judged against
/// the bound, and the pictures' black within the commit's whole window,
/// clear the black pictures of runs whose black lay within it; a black the
/// pictures prove longer than that window is refused.
#[test]
fn the_black_at_the_mode_set_lies_within_the_mode_set_s_commit_and_its_redraw() {
    // This mend's run 16 (2026-12-25, atomos-build7): the handover frame
    // at 22.075 s, black at 22.238 and 22.411 s, the handover frame at
    // 22.589 s; the compositor flipped 466 ms after the mode set's commit
    // returned, the commit taking 190 ms, in which the frame was put where
    // the firmware's picture lay -- the handover frame on the screen before
    // the black. Counted from the commit's beginning, 656 ms, it failed;
    // from the return, 466 ms, it holds.
    let sixteen = [
        recorded_picture(21_914, 22_075, false),
        recorded_picture(22_075, 22_238, true),
        recorded_picture(22_238, 22_411, true),
        recorded_picture(22_411, 22_589, false),
    ];
    assert_eq!(
        black_at_the_mode_set(
            &sixteen,
            BLACK_AT_THE_MODE_SET,
            &said_at_the_mode_set(466, 190)
        ),
        [22_238, 22_411].map(Duration::from_millis).to_vec()
    );
    // This mend's run fin-11 (2026-12-25, atomos-build12): the handover
    // frame answered at 22.978 and 23.059 s, black at 23.142 to 23.538 s,
    // the handover frame at 23.618 s; the compositor flipped 343 ms after
    // the mode set's commit returned, the commit taking 257 ms. The run's
    // log keeps the answers alone; that judging the pictures against the
    // 343 ms alone refused them proves the last black one was asked after
    // 23.485 s -- here 41 ms after each answer, 23.500 s, a black of 358 ms
    // at least, which began before the commit returned: within the window
    // of 600 ms it clears, within one of 357 ms it would not.
    let eleven: Vec<Taken> = [
        (22_978, false),
        (23_059, false),
        (23_142, true),
        (23_223, true),
        (23_302, true),
        (23_382, true),
        (23_459, true),
        (23_538, true),
        (23_618, false),
    ]
    .windows(2)
    .map(|pair| recorded_picture(pair[0].0 + 41, pair[1].0, pair[1].1))
    .collect();
    assert_eq!(
        black_at_the_mode_set(
            &eleven,
            BLACK_AT_THE_MODE_SET,
            &said_at_the_mode_set(343, 257)
        ),
        [23_142, 23_223, 23_302, 23_382, 23_459, 23_538]
            .map(Duration::from_millis)
            .to_vec()
    );
    assert_eq!(
        black_at_the_mode_set(
            &eleven,
            BLACK_AT_THE_MODE_SET,
            &said_at_the_mode_set(343, 14)
        ),
        Vec::<Duration>::new(),
        "a black the pictures prove longer than the commit's window"
    );
}
