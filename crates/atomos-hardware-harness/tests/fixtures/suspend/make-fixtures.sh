#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The kernel's logs of the test laptop's sleeps that src/capture/timeline.rs's
# tests read, taken from two `suspend` captures of the test laptop (an HP
# EliteBook 650 G10, Raptor Lake, s2idle, Linux 6.12): the archives `cargo
# xtask hardware capture suspend` keeps in the private archive (decision
# 0263), which the privacy check passed on the laptop. Each is a cycle's
# `kmsg`, the records the capture keeps of a sleep and nothing else,
# renamed for the sleep it was since the laptop's boot; nothing else of the
# captures is committed:
#
#   sleep-5.kmsg   the capture of one cycle, the laptop's fifth sleep
#   sleep-6.kmsg   the capture of two cycles, its sixth
#   sleep-7.kmsg   and its seventh
#
#   sh make-fixtures.sh <capture of one cycle.tar> <capture of two.tar>
#
# The captures of 2026-12-23 19:27 and 19:29 CET, on the image whose
# digest begins f7665de32633, each cycle 30 seconds asleep (--seconds 30).
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
tar -xOf "$1" capture/suspend/1/kmsg >"$here/sleep-5.kmsg"
tar -xOf "$2" capture/suspend/1/kmsg >"$here/sleep-6.kmsg"
tar -xOf "$2" capture/suspend/2/kmsg >"$here/sleep-7.kmsg"
