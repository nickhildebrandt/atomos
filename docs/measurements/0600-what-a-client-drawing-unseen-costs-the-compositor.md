# 0600 -- What a client drawing unseen costs the compositor

**Date:** 2027-01-01
**Question:** How many frames does the compositor draw or find unchanged,
and how many bytes does it read, for each commit of a client drawing by its
own clock where nobody sees it -- covered by a window, on a workspace not
shown, minimised --, and for each commit of it seen whose damage nobody
sees? The budgets `unseen-frames-per-hidden-commit`,
`unseen-bytes-read-per-hidden-commit` and
`unseen-frames-per-hidden-damage-commit` of `ci/budgets.tsv` hold them at
0 (rules R22.29, roadmap M22.827; findings speed-r12-2 and speed-r23-1).
**Answer:** **None and none.** In the claim's last green run (run 5) the
cube committed 41,786 times seen only in its top rows, its damage beneath
the Text Editor, 36,868 times covered by the editor maximised, 35,324
times on a workspace not shown and 34,244 times minimised, each over two
intervals of ten seconds, and the compositor counted no frame and read no
byte for any of them; no frame was drawn or found unchanged at all in
those intervals. Seen in part beside the editor, the same cube was read
and drawn: 475,368,192 bytes and 624 frames over 3,303 commits in twenty
seconds.

## Input

The desktop machine of the acceptance tests (`acceptance::desktop`), built
by the QEMU claim
`unseen::a_client_drawing_by_its_own_clock_costs_no_frame_and_no_read_where_nobody_sees_it`
of atomos-cli (`acceptance::unseen`) on the block unseenreads' tree (base
1e482aeb1c7), with `vulkan-tools` and `mesa-vulkan-drivers` beside the
desktop's packages and the compositor started with `--frame-records` by the
test image's drop-in, so that it says `frames-attributed` every ten seconds
while anything draws. `ada` starts

    systemd-run --user --collect --unit=atomos-test-cube -p RuntimeMaxSec=1200 \
      vkcube --wsi wayland --present_mode 0 --incremental_present

-- `vkcube` in immediate mode on lavapipe, its buffers shared memory, no
frame callback waited for; from run 4 on, each present's region the six
eighths in the middle of its window (`--incremental_present`, which Mesa's
Wayland presentation turns into `wl_surface.damage_buffer`) -- and the
test, from run 4 on, first drags the editor, floating as it opened, over
all of the cube's window but its top 40 rows, then covers it with the
editor maximised (Super+Up), tiles the editor to the left half
(Super+Left), shows the next workspace (Super+Page Down), and minimises the
cube (Super+H); runs 1 to 3 had no damage phase and the whole window
damaged. Since cut 8 (decision 0352, laid after these runs) the
compositor says its attribution at debug, in the diagnostic record of a
machine whose image raises the desktop's detail, and no longer as a
catalogue's message asked by a word of its own: the claim builds such a
machine and reads the same fields there.
In each hidden phase the first `frames-attributed` entry after the phase
began is left out, and the next two are counted: the cube's source
(`claimed=""`: `vkcube` claims no application id) when not seen, its
commits, its frames (drawn and found unchanged, for its damage and its
callbacks) and its `read=` bytes; in the damage phase its source whether
seen or not, its commits, its frames for its damage and its bytes; and,
from run 4 on, in each hidden phase, the interval's frames drawn and found
unchanged that the attribution charges to no other client and not to the
pointer.

## Hardware

The QEMU guest of the desktop machine: two processors, software rendering
(lavapipe for the cube; the compositor, under `MemoryDenyWriteExecute`,
which refuses llvmpipe's compiled code, on softpipe), a VGA card, on the
build VMs (atomos-build19 and atomos-build11, Azure, 64 logical processors
each; runs 3 to 5 on atomos-build15). No time is measured: every figure is a
count the compositor made.

## Command

    vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- \
      unseen::a_client_drawing_by_its_own_clock_costs_no_frame_and_no_read_where_nobody_sees_it \
      --exact --nocapture

## Raw numbers

Run 1 (atomos-build19), read from the guest's journal kept with the run's
evidence (the claim itself stopped earlier, at the editor's focus):

| Interval | Cube seen | Commits | Frames | Bytes read |
| --- | --- | --- | --- | --- |
| cube alone on the screen | yes | 5,473 | 107 (105 drawn, 2 unchanged) | 106,491,008 |
| under the editor | no | 18,879 | 0 | 0 |
| under the editor | no | 18,624 | 0 | 0 |

Run 2 (atomos-build11), the claim's covered phase:

| Interval | Cube seen | Commits | Frames | Bytes read |
| --- | --- | --- | --- | --- |
| covered, first counted | no | 26,415 | 0 | 0 |
| covered, second counted | no | 30,989 | 0 | 0 |

Run 3 (atomos-build15), the claim green, every phase:

| Phase | Interval | Cube seen | Commits | Frames | Bytes read |
| --- | --- | --- | --- | --- | --- |
| covered | first | no | 23,951 | 0 | 0 |
| covered | second | no | 28,146 | 0 | 0 |
| seen in part | first | yes | 1,681 | 277 | 283,634,704 |
| seen in part | second | yes | 1,261 | 285 | 291,826,320 |
| workspace not shown | first | no | 24,809 | 0 | 0 |
| workspace not shown | second | no | 21,226 | 0 | 0 |
| minimised | first | no | 29,650 | 0 | 0 |
| minimised | second | no | 20,047 | 0 | 0 |

Run 4 (atomos-build15), red in the damage phase before it began (the
editor, unmaximised, floated at the maximised size, so the test could not
lay it over the cube); its covered phase, counted with the frames charged
to nothing:

| Interval | Cube seen | Commits | Frames | Bytes read | Frames drawn, unchanged |
| --- | --- | --- | --- | --- | --- |
| covered, first counted | no | 19,431 | 0 | 0 | 0, 0 |
| covered, second counted | no | 23,292 | 0 | 0 | 0, 0 |

Run 5 (atomos-build15), the claim green, every phase, the damage phase
first:

| Phase | Interval | Cube seen | Commits | Frames | Bytes read | Frames drawn, unchanged |
| --- | --- | --- | --- | --- | --- | --- |
| damage beneath the editor | first | no | 17,103 | 0 | 0 | 0, 0 |
| damage beneath the editor | second | no | 24,683 | 0 | 0 | 0, 0 |
| covered | first | no | 18,845 | 0 | 0 | 0, 0 |
| covered | second | no | 18,023 | 0 | 0 | 0, 0 |
| seen in part | first | yes | 1,876 | 284 | 216,353,472 | 284, 0 |
| seen in part | second | yes | 1,427 | 340 | 259,014,720 | 340, 0 |
| workspace not shown | first | no | 17,865 | 0 | 0 | 0, 0 |
| workspace not shown | second | no | 17,459 | 0 | 0 | 0, 0 |
| minimised | first | no | 17,367 | 0 | 0 | 0, 0 |
| minimised | second | no | 16,877 | 0 | 0 | 0, 0 |

The attribution says a source seen only where a frame was counted for it:
in the damage phase, where none was, the cube's source reads `seen=0`,
though its top rows were on the screen in both pictures of the phase.

In every hidden phase the screen below the bar was the same picture at the
phase's start, once still, and after its counts were read -- in the damage
phase the cube's top rows in its own colour above the editor, none of it
below --; the cube's
newest pixels moved on the screen once its workspace was shown again.

## Conclusion

A commit nobody sees costs the compositor no frame and no read: no frame
was drawn or found unchanged and no byte read for any of them, nor for a
commit of a window seen whose damage lies where nobody sees, and each
buffer it replaces is released at once, so a client in immediate mode
commits as fast as its own clock lets it -- 1,700 to 3,100 commits a
second here, against 140 to 550 seen, where each is read. Nothing else
was counted: the compositor's wake-ups, system calls and processor time
under a hidden client are not measured here. The presentation feedback
of a commit nobody sees asks no frame either: it is told `discarded` when
the next commit replaces it, or by the next frame composed for anything
else. Seen, the same client's buffers are read as before. The budgets
hold them at 0; a frame or a byte for a hidden commit, or a frame for
damage nobody sees, fails them, and so does a frame the heads drew or
found unchanged in a hidden phase that the attribution charged to no
other client and not to the pointer.
