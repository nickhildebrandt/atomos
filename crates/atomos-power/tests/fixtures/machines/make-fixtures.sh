#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Copies what atomos-power reads of a machine's sysfs into a directory named
# for the machine, beside this script: every file the knob model, the power
# supplies and the signs of held-back performance read, and nothing else.
# It reads and writes nothing of the machine but by reading; run it on the
# machine whose tree is to be a fixture:
#
#   sh make-fixtures.sh <name> [<sysfs>]
#
# hp-elitebook-650-g10 is the test laptop (Core i5 of Raptor Lake,
# intel_pstate, Linux 6.12), taken from its capture rather than on it: the
# hardware harness's `cargo xtask hardware capture power` keeps an archive
# of these files and more in the private archive (decision 0263), its
# batteries' serial numbers never in it; the script ran on that archive
# unpacked, its `sys` directory as <sysfs>.
#
# ryzen-8700g is this repository's development host (Debian 13, kernel
# 6.12, amd-pstate-epp, ppd's performance in force when it was taken). The
# build VM (Azure D64alds v7, an EPYC 9V45) lists no frequency policy, no
# platform profile and no supply, so its tree is empty and made by the
# tests; so are a second Intel laptop's and an older desktop's, after the
# kernel's ABI documents, since no such machine was at hand.
set -eu
name="$1"
sysfs="${2:-/sys}"
out="$(cd "$(dirname "$0")" && pwd)/$name"
rm -rf "$out"
mkdir -p "$out"
cd "$sysfs"
for file in \
    devices/system/cpu/cpufreq/boost \
    devices/system/cpu/cpufreq/policy*/scaling_driver \
    devices/system/cpu/cpufreq/policy*/scaling_governor \
    devices/system/cpu/cpufreq/policy*/scaling_available_governors \
    devices/system/cpu/cpufreq/policy*/energy_performance_preference \
    devices/system/cpu/cpufreq/policy*/energy_performance_available_preferences \
    devices/system/cpu/cpufreq/policy*/boost \
    devices/system/cpu/cpufreq/policy*/scaling_min_freq \
    devices/system/cpu/cpufreq/policy*/cpuinfo_min_freq \
    devices/system/cpu/cpufreq/policy*/amd_pstate_lowest_nonlinear_freq \
    devices/system/cpu/cpu*/power/energy_perf_bias \
    devices/system/cpu/intel_pstate/no_turbo \
    firmware/acpi/platform_profile \
    firmware/acpi/platform_profile_choices \
    devices/platform/thinkpad_acpi/dytc_lapmode \
    class/power_supply/*/uevent \
    class/power_supply/*/charge_control_start_threshold \
    class/power_supply/*/charge_control_end_threshold \
    class/power_supply/*/charge_behaviour \
    class/power_supply/*/charge_types \
    class/power_supply/*/charge_type; do
    [ -f "$file" ] || continue
    mkdir -p "$out/$(dirname "$file")"
    cat "$file" >"$out/$file"
done
