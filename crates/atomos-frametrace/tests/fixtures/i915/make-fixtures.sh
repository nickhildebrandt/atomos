#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The i915 traces tests/i915.rs reads, taken from a `frames` capture of the
# test laptop (an HP EliteBook 650 G10, Raptor Lake's Iris Xe, its eDP
# panel at 60 Hz, Linux 6.12): the archive `cargo xtask hardware capture
# frames` keeps in the private archive (decision 0263), which the privacy
# check passed on the laptop. Only these members are taken, renamed for
# what they hold; nothing else of the capture is committed:
#
#   pointer-motion-100      the pointer-latency claim's 100 motions, its
#                           trace and the latency of each as the harness
#                           measured it on the laptop (.ns, a line each)
#   touchpad-motion-100     the same through libinput's touchpad path
#   idle                    the pointer claim's idle baseline
#   overview-run-2          the overview claim's second run
#   window-switcher-run-2   the window switcher claim's second run
#
# Beside them, first-frames.us is not taken from a capture: it holds the
# first frame of each of the 20 runs, a line each in microseconds, that the
# overview and window-switcher claims said in their records of 2026-12-22
# 07:53 and 07:54 UTC (measurement 0184, after the review), copied by hand
# from the evidence of the machine's trend.
#
#   sh make-fixtures.sh <capture-frames.tar>
#
# The capture of 2026-12-23 00:10 CET, on the image 20261222T2255Z, its
# claims run with their defaults (100 samples, 10 cycles).
set -eu
archive="$1"
here="$(cd "$(dirname "$0")" && pwd)"
take() {
    tar -xOf "$archive" "capture/frames/$1" >"$here/$2"
}
take pointer-latency/trace-1.trace pointer-motion-100.trace
take pointer-latency/latencies-1.ns pointer-motion-100.ns
take touchpad-latency/trace-1.trace touchpad-motion-100.trace
take touchpad-latency/latencies-1.ns touchpad-motion-100.ns
take pointer-latency/trace-0.trace idle.trace
take overview/trace-1.trace overview-run-2.trace
take window-switcher/trace-1.trace window-switcher-run-2.trace
