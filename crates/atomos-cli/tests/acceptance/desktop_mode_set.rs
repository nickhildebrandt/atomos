// SPDX-License-Identifier: Apache-2.0

//! The black at the compositor's mode set, judged on recorded timelines:
//! what QEMU's trace times against what the pictures of the screen prove,
//! and the compositor's own word of its first frame since -- the tests of
//! the judgement the desktop's machines are held to (`super::desktop`).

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
/// Oracle: the black QEMU's trace times from its clear to the next flip
/// decides, against the bound to the millisecond: 412 ms clears the three
/// black pictures, as does 600; 601 ms, over the bound, clears none. The
/// pictures' black must fit within it: 188 ms clears, 187 does not; nor
/// does no trace at all, nor a black the pictures never saw end, nor any
/// black on a display allowed none.
#[test]
fn the_black_at_the_mode_set_is_judged_by_qemu_s_own_events() {
    let recorded = [
        recorded_picture(20_353, 20_529, false),
        recorded_picture(20_529, 20_707, true),
        recorded_picture(20_707, 20_895, true),
        recorded_picture(20_895, 21_048, true),
        recorded_picture(21_048, 21_324, false),
    ];
    let blacks = [20_707, 20_895, 21_048].map(Duration::from_millis).to_vec();
    let judged = |taken: &[Taken], allowed: Duration, black: Option<u64>| {
        black_at_the_mode_set(taken, allowed, black.and_then(traced))
    };
    assert_eq!(judged(&recorded, BLACK_AT_THE_MODE_SET, Some(412)), blacks);
    assert_eq!(
        judged(&recorded, BLACK_AT_THE_MODE_SET, Some(600)),
        blacks,
        "at the bound"
    );
    for over in [601, 700] {
        assert_eq!(
            judged(&recorded, BLACK_AT_THE_MODE_SET, Some(over)),
            Vec::<Duration>::new(),
            "{over} ms"
        );
    }
    assert_eq!(
        judged(&recorded, BLACK_AT_THE_MODE_SET, Some(187)),
        Vec::<Duration>::new(),
        "a black shorter than the pictures prove"
    );
    assert_eq!(
        judged(&recorded, BLACK_AT_THE_MODE_SET, Some(188)),
        blacks,
        "a black as long as the pictures prove"
    );
    assert_eq!(
        judged(&recorded, BLACK_AT_THE_MODE_SET, None),
        Vec::<Duration>::new(),
        "no trace"
    );
    assert_eq!(
        judged(&recorded[..4], BLACK_AT_THE_MODE_SET, Some(412)),
        Vec::<Duration>::new(),
        "never seen to end"
    );
    assert_eq!(
        judged(&recorded, Duration::ZERO, Some(412)),
        Vec::<Duration>::new(),
        "a virtio GPU"
    );
}

/// Technique: boundary values of the pictures' black against the bound --
/// the review's case of 2026-12-25: a commit of 250 ms that clears the
/// screen early in it, and a flip 560 ms after its return, which the
/// compositor's time from the return alone held within 600 ms while the
/// pictures proved 700 ms of black.
/// Oracle: the black is QEMU's whole, from its clear, 810 ms: refused; and
/// a black the pictures prove past the bound is refused whatever the trace
/// says. This mend's run fin-11 (atomos-build12): black pictures from
/// 23.142 to 23.538 s, the last asked 41 ms after the answer before it,
/// 358 ms proven: cleared by a traced black of 400 ms, refused by one of
/// 357 ms, shorter than the pictures saw.
#[test]
fn the_black_at_the_mode_set_is_held_to_its_bound_by_what_the_pictures_prove_too() {
    // 700 ms of black proven: the first black picture answered at 10.000
    // s, the last asked at 10.700 s.
    let seven = [
        recorded_picture(9_800, 9_900, false),
        recorded_picture(9_900, 10_000, true),
        recorded_picture(10_700, 10_800, true),
        recorded_picture(10_800, 10_900, false),
    ];
    assert_eq!(
        black_at_the_mode_set(&seven, BLACK_AT_THE_MODE_SET, traced(810)),
        Vec::<Duration>::new(),
        "the whole black, from the clear"
    );
    assert_eq!(
        black_at_the_mode_set(&seven, BLACK_AT_THE_MODE_SET, traced(560)),
        Vec::<Duration>::new(),
        "the pictures prove past the bound"
    );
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
        black_at_the_mode_set(&eleven, BLACK_AT_THE_MODE_SET, traced(400)),
        [23_142, 23_223, 23_302, 23_382, 23_459, 23_538]
            .map(Duration::from_millis)
            .to_vec()
    );
    assert_eq!(
        black_at_the_mode_set(&eleven, BLACK_AT_THE_MODE_SET, traced(357)),
        Vec::<Duration>::new(),
        "a black the pictures prove longer than the trace's"
    );
}

/// The compositor's own line at the flip of its first frame since its mode
/// set ([`MODE_SET_SHOWN`]), read as the record says it.
#[test]
fn the_compositor_s_word_of_its_first_frame_since_the_mode_set_is_read() {
    let said = format!(
        "[   14.700000] atomos-compositor[573]: Virtual-1{MODE_SET_SHOWN}412 ms after the mode \
         set's commit returned, which took 190 ms\n"
    );
    assert_eq!(
        shown_after_the_mode_set(&said).map(|(after, took)| (after.as_millis(), took.as_millis())),
        Some((412, 190))
    );
    assert_eq!(shown_after_the_mode_set("serving wayland-1\n"), None);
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

/// The black QEMU's trace times where the compositor's mode set cleared
/// the screen at 30.000 s of the host's clock and its first frame since
/// was flipped `black` milliseconds after, the writes as Linux 6.12's
/// `bochs-drm` makes them on a screen of 800 rows.
fn traced(black: u64) -> Option<Duration> {
    let flipped = 30_000_002 + black * 1000;
    let writes = format!(
        "664@30.000000:vga_vbe_write index 0x4, val 0x0\n\
         664@30.000001:vga_vbe_write index 0x2, val 0x320\n\
         664@30.000002:vga_vbe_write index 0x4, val 0x41\n\
         664@30.000003:vga_vbe_write index 0x8, val 0x0\n\
         664@30.000004:vga_vbe_write index 0x9, val 0x0\n\
         664@{}.{:06}:vga_vbe_write index 0x8, val 0x0\n\
         664@{}.{:06}:vga_vbe_write index 0x9, val 0x320\n",
        flipped / 1_000_000,
        flipped % 1_000_000,
        flipped / 1_000_000,
        flipped % 1_000_000,
    );
    atomos_testkit::vbe::black_of_the_last_mode_set(&atomos_testkit::vbe::writes(&writes))
}
