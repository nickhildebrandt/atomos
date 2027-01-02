# 0226 -- The Document Scanner's pictures under load: a property never told

**Date:** 2026-12-23
**Question:** Why did the Document Scanner's `the_dark_style_is_drawn`
(310,663 pixels off, atomos-build15) and
`the_window_is_drawn_and_named_in_german` (216,020 pixels off,
atomos-build13) fail in floodresolver's stage 2 coverage runs and pass
alone, what was drawn differently, and does the mend hold under the same
load?
**Answer:** **A defect of the product, which a person sees: a page
turned or cropped was never told to its view.** The page item's rotation
and crop are GObject properties flagged `explicit_notify` with the setter
the `glib::Properties` derive writes, and that setter tells nothing; GObject
leaves the notification to it. The view, which measures and draws again on
each notification, kept the width GTK had measured -- and cached -- for the
page upright, and drew the crop only when something else redrew it. Any
layout at another height measured the page afresh; under load such a
layout, or a redraw, came now and then before the test's picture. Every
failing picture read back is one of those states, and the reference
pictures held the stale one. The setters now tell each change, once; the
references are blessed anew. Under one and the same load on one VM, the
failure rate went from 10 failed runs of 328 to none of 303; on a second
VM, none of 303 failed after the mend either.

**Not reproducible:** atomos-build8's first row, under the pinned load: its
script was lost with the lane's scratch directory.

## 1. Reproduced, with the pictures kept

The comparison kept no picture (section 4 changes that). The window tests
were built as the coverage stage builds them (`cargo llvm-cov show-env`,
continuous mode with `-runtime-counter-relocation`, the profile written
per process) and run whole, the binary of `tests/window.rs`, in a loop by
several processes at once on a build VM, each run's failure keeping its
log and its pictures (`ATOMOS_CI_RUN`).

**Hardware.** Azure Standard_D64ads_v7 Spot VMs (64 vCPUs of an AMD EPYC
9V45, 251 GiB), Debian 13, Linux 6.12.122+deb13-cloud-amd64, shared with
other lanes' gates: atomos-build8 (italynorth) and atomos-build15
(polandcentral).

**The lab, verbatim**, run in the checkout's root on the VM as `bash -c
"$(cat lab.sh)"`, at its defaults (4 workers, 40 minutes) for the
"before" row of atomos-build15 and with `RUNS=303` for the "after" rows.
"Before" is the base, 9e17afac89, with section 4's keeping of pictures
and nothing else of this block; "after" is this block's tree. The load is
the workspace's tests built again and again beside the loop, as a gate's
other stages build them:

```bash
# scannerload lab: the Document Scanner's window tests, instrumented as the
# coverage stage builds them, looped by WORKERS processes while the
# workspace is built again and again beside them (a gate's load); a failed
# run keeps its log and its pictures (ATOMOS_CI_RUN) under target/lab/.
# Run in the checkout's root as bash -c "$(cat scannerload-lab.sh)".
set -u
root=$PWD
out=$root/target/lab
rm -rf "$out"; mkdir -p "$out"
export CARGO_TARGET_DIR=$root/target/lab-build
eval "$(cargo llvm-cov show-env --sh)" || exit 1
export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
cargo test -p atomos-document-scanner --test window --no-run --message-format=json-render-diagnostics >"$out/messages.json" || exit 1
bin=$(python3 -I -c 'import json,sys
for l in open(sys.argv[1]):
    m=json.loads(l)
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])' "$out/messages.json")
echo "binary: $bin"
[ -x "$bin" ] || exit 1
WORKERS=${WORKERS:-4} MINUTES=${MINUTES:-40} RUNS=${RUNS:-0}
end=$(( $(date +%s) + MINUTES*60 ))
echo "workers=$WORKERS minutes=$MINUTES runs=$RUNS nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg)"
more() { [ "$(date +%s)" -lt "$end" ] && { [ "$RUNS" = 0 ] || [ "$(wc -l <"$out/status" 2>/dev/null || echo 0)" -lt "$RUNS" ]; }; }
# The load: the workspace built again and again, as a gate's other stages build it.
( while more; do rm -rf "$root/target/lab-load"; CARGO_TARGET_DIR="$root/target/lab-load" CARGO_BUILD_JOBS=56 nice -n 19 cargo build --workspace --tests -q >/dev/null 2>&1 || { echo "load build failed"; sleep 30; }; done; rm -rf "$root/target/lab-load" ) &
load=$!
worker() {
    local i=$1 n=0 rc run tmp
    while more; do
        n=$((n+1)); run=$out/w$i-r$n; mkdir -p "$run/prof"; tmp=$(mktemp -d /tmp/slab.XXXXXX)
        ( cd crates/atomos-document-scanner && LLVM_PROFILE_FILE="$run/prof/%p-%m%c.profraw" ATOMOS_CI_RUN="$run" TMPDIR="$tmp" \
            timeout 900 "$bin" ) >"$run/log" 2>&1
        rc=$?
        rm -rf "$run/prof" "$tmp"
        echo "$i $n $rc $(grep -E '^test result' "$run/log" | head -1) load=$(cut -d' ' -f1 /proc/loadavg)" >>"$out/status"
        if [ "$rc" = 0 ]; then rm -rf "$run"; else echo "FAILED w$i r$n rc=$rc: $(grep -E '^    [a-z_]+$' "$run/log" | tr -d ' ' | tr '\n' ' ')"; fi
        [ "$(awk '$3!=0' "$out/status" | wc -l)" -le 40 ] || break
    done
}
workers=()
for i in $(seq 1 "$WORKERS"); do worker "$i" & workers+=($!); done
wait "${workers[@]}"
wait "$load" 2>/dev/null
echo "runs: $(wc -l <"$out/status")  failed: $(awk '$3!=0' "$out/status" | wc -l)"
awk '$3!=0' "$out/status"
```

Each line of `target/lab/status` is one run: the worker, the run, the
exit code, libtest's summary and the load average at its end; each failed
run's directory keeps its log and, under `atomos-pictures/`, its pictures.

| VM | Load | Code | Runs | Failed |
|---|---|---|---|---|
| atomos-build8 | 6 processes, and 6 busy loops pinned with them to 6 CPUs (`taskset`), beside other lanes' gates (load up to 274) | before | 420 | 6 (1.4 %) |
| atomos-build15 | the lab above: 4 processes beside the build loop (load median 124, up to 219) | before | 328 | 10 (3.0 %) |
| atomos-build8 | the lab above (load median 141, up to 558) | after | 303 | 0 |
| atomos-build15 | the lab above (load median 161, up to 502) | after | 303 | 0 |

The comparison is atomos-build15's two rows: the same lab and load, 10 of
328 runs failed before the mend and none of 303 after; were the rate
still 3.0 %, 303 runs without a failure would come about once in more
than 9,000 (0.97^303). atomos-build8's first row ran under another load,
the pinned one, whose script was lost with the lane's scratch directory;
it shows the failure under a second load and is no baseline for that
VM's row after the mend.

The failures before, by test and by the pixels that differ:

| Test | Pixels | Runs | What the picture shows |
|---|---|---|---|
| `the_document_is_drawn_and_named` | 234,862 | 6 | the turned page laid out turned, at the full height (684 by 483), the second page pushed to the window's edge |
| `the_dark_style_is_drawn` | 310,663 | 4 | the same, dark: **the count of atomos-build15's red** |
| `the_window_is_drawn_and_named_in_german` | 234,862 | 3 | the same, in German |
| `the_document_is_drawn_and_named` | 216,020 | 1 | the turned page laid out turned, the second page's crop not drawn: **the count of atomos-build13's German red** |
| `the_window_is_drawn_and_named_in_german` | 82,997 | 1 | the turned page at its upright width, the second page's crop not drawn |
| `the_high_contrast_style_is_drawn` | 216,195 | 1 | the turned page laid out turned, high contrast |

Every picture of the rows with 234,862, 310,663 and 216,195 pixels that
was held to the references blessed after the mend differs from them in 0
pixels: the picture under load was the right one. The 216,020 one differs
from them in 27,785, the crop's dimming that was not drawn.

## 2. The cause, read from the running window

A probe on atomos-build14 -- lines of logging added to a copy of
`pages_are_turned_left_and_right`, which printed the page views' sizes and
a counter of the item's `notify` signals after each step; the copy was not
kept -- read:

- Before the mend, after `win.rotate-right`: **0 notifications**; the turned
  page's view 341 by 483, the upright width, for two seconds and more;
  `measure(Horizontal, 483)` answered 341 (GTK's size-request cache,
  which only a `queue_resize` clears), `measure(Horizontal, 482)` 683 --
  a layout at another height measures afresh. A `queue_resize` of the
  view by hand made it 684 by 483 at the next frame.
- After the mend: **1 notification**; the view 684 by 483 within the
  action's own turn of the main loop.

What the probe read is now asserted by the Document Scanner's tests
(section 3): `a_page_item_tells_each_change_once` counts the item's
notifications, and `pages_are_turned_left_and_right` holds the turned
page's view wider than high after the action; on the code before the mend
the first counts none and the second reads the upright width.

Why: `glib::Properties` passes `explicit_notify` on to the ParamSpec
(`G_PARAM_EXPLICIT_NOTIFY`), with which GObject's `set_property` sends no
`notify`; the setter the derive writes for a bare `set` stores the value
and calls nothing (glib-macros 0.22.11). `PageView::show` connects every
`notify` of its item to `queue_resize`, which also queues the draw. So
neither a turn nor a crop was told: the turn kept the cached width, and
the crop was drawn only when something else redrew the view. A person
turning a page saw it shrunk into its upright width until a layout at
another height, such as a resize of the window.

The event the test should have waited for is the item's notification;
there was none to wait for. No wait, retry or tolerance was added.

## 3. The mend

`crates/atomos-document-scanner/src/page_item/imp.rs`: each of the six
properties has a setter of its own, `set = Self::set_<name>`, that notifies
where the value changes, as every other `explicit_notify` property of the
desktop's crates already has. Tests: `a_page_item_tells_each_change_once`
(nothing told for the same page, `rotation` for a turn, the crop's five
for a crop, `has-crop` for none) and `pages_are_turned_left_and_right`,
which now holds the list's layout of each page, turned and upright. The
reference pictures of the document -- light, dark, German and high
contrast -- and their trees are blessed anew: the turned page fills the
height, and the list scrolls (its scrollbar joins the tree). The narrow
document's picture did not change: it is taken after the window is made
smaller, whose layout measures afresh.

The desktop's rulebook says it as R6.6. No other crate writes a bare `set`
beside `explicit_notify` (every one of the others names its setter), and
the desktop test kit's `properties` check, which every app's
`conformance` test makes last, holds the rule from now on: it changes
every such property an atomos type declares on the app's live objects --
its window, the widgets under it, its list models' items and the objects
of atomos types they hold -- and sets it back, the window drawing a frame
after each step as after a person's change, and says each that changed
untold, was told without a change, or made GLib or GTK warn. It makes
values of the kinds `glib::Properties` gives Rust's scalars; an object or
boxed property, and an object the window does not reach, are left to
their type's tests. On the code before the mend it says the page item's
`rotation` and crop properties (run on atomos-build15); the kit's own
tests hold it to a type of every kind whose setters keep the rule and one
whose setters do not. Across the thirteen apps whose window tests make
`conformance`, it found one thing more: the Text Editor's map, turned on
and off, makes GtkSourceView set an adjustment to a value that is not
finite, a GTK critical; the Text Editor asserts it as a departure, and
roadmap M0.270 owns its cause.

## 4. A failed comparison keeps its pictures

`atomos_desktop_testkit::picture::compare` keeps, for a comparison that
fails, the picture drawn, a copy of its reference and -- of one size --
where they differ (red where a channel differs by more than the
tolerance, the reference pale grey elsewhere), as
`<name>.drawn.png`, `<name>.reference.png` and `<name>.difference.png`
(Playwright's actual, expected and diff), in `atomos-pictures/<process
id>/` of the CI driver's run directory (`ATOMOS_CI_RUN`), which a gate
brings home with its evidence after a red run. The failure says where.
Outside a run of the driver nothing is written, and the failure says how
to keep them. CONTRIBUTING §5d rule 32 says so.

## 5. Left

Seen in this block and not mended in it, each a row of the roadmap's
M0.267 for the Document Scanner's owner:

- The list does not scroll to the page selected: after the turn, the
  cropped second page sits at the window's edge, mostly out of sight, and
  the reference pictures show it so.
- In the dark style, the crop button's icon is hardly visible.
- Two window tests, `without_a_documents_folder_the_save_dialog_picks_none`
  and `every_key_of_the_table_does_its_action`, log GTK's critical
  assertion of `gtk_box_remove` in the file chooser.

The German reference's English "New Document" is no new finding: the
port's `_New Document` waits for its translations as a row of
`crates/atomos-document-scanner/po/untranslated.tsv`.

- The other window tests' pictures differ only where their own causes
  are (measurements 0154, 0170 and 0210, roadmap M0.191); from now on each such red
  brings its pictures home.
