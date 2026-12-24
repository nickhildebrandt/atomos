#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The lid's resume of the test laptop, made the harness's recording again.

Run from the crate's directory: `python3 tests/fixtures/resume/make-fixtures.py`.

lid-capture.txt is the tracefs instance's trace of the lid's cycle of
2026-12-23 11:48 as measurement 0336 recorded it, unchanged: its events
beside those the harness's recorder enables (interrupts, the RTC's, a
wakeup source), and its two marks of the wall clock as the measurement's
script wrote them, `REALTIME <seconds>.<nanoseconds>`. lid.trace is what
the recorder would have written of that cycle: only the events it enables,
the marks in its words (`hardware-harness wall-clock <nanoseconds>`), and
the header's account the count of the events left. Every other line is the
kernel's, unchanged.
"""

import pathlib
import re

HERE = pathlib.Path(__file__).resolve().parent

# The events the recorder enables (src/resume/recorder.rs) and its marks.
KEPT = {
    "suspend_resume",
    "device_pm_callback_start",
    "device_pm_callback_end",
    "drm_vblank_event",
    "tracing_mark_write",
}
EVENT = re.compile(r"^\s*\S.*\[\d+\] \S+\s+\d+\.\d+: (\w+): ")
ACCOUNT = re.compile(r"^# entries-in-buffer/entries-written: \d+/\d+ ")
MARK = re.compile(r"tracing_mark_write: REALTIME (\d+)\.(\d{9})$")


def main() -> None:
    header, events = [], []
    for line in (HERE / "lid-capture.txt").read_text().splitlines():
        if line.startswith("#"):
            header.append(line)
            continue
        event = EVENT.match(line)
        if event is None or event.group(1) not in KEPT:
            continue
        mark = MARK.search(line)
        if mark is not None:
            wall = int(mark.group(1)) * 1_000_000_000 + int(mark.group(2))
            line = line[: mark.start()] + f"tracing_mark_write: hardware-harness wall-clock {wall}"
        events.append(line)
    count = len(events)
    header = [
        ACCOUNT.sub(f"# entries-in-buffer/entries-written: {count}/{count} ", line)
        for line in header
    ]
    (HERE / "lid.trace").write_text("\n".join(header + events) + "\n")


if __name__ == "__main__":
    main()
