#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Copies what atomos-power reads of a machine's sysfs into a directory named
# for the machine, beside this script: every file the knob model, the power
# supplies and the signs of held-back performance read, and nothing else.
# It reads and writes nothing of the machine but by reading; run it on the
# machine whose tree is to be a fixture:
#
#   sh make-fixtures.sh <name> [<sysfs> [<listing> [<into>]]]
#
# The fixture is written to <into>/<name>, <into> this script's directory
# unless given. A supply's files are written below its device, where the
# kernel lays them: its class entry is a link there. Where the entries are
# no links -- an archive keeps none -- <listing> names each one's place: a
# listing of the class as QA's captures take it, a line
# `=== /sys/class/power_supply/<name> -> /sys/<its place>` for each. A
# supply that is no link and that no listing names is refused. The tests
# lay the links again, which git does not keep, and count only a supply
# whose device is part of the machine (atomos-device-place).
#
# hp-elitebook-650-g10 is the test laptop (Core i5 of Raptor Lake,
# intel_pstate, Linux 6.12), taken from its capture rather than on it: the
# hardware harness's `cargo xtask machine show power` keeps an archive
# of these files and more in the private archive (decision 0263), its
# batteries' serial numbers never in it; the script ran on that archive
# unpacked, its `sys` directory as <sysfs>, and (2027-01-01, the finding
# attack-r70-1) with QA's listing of the class of the same morning,
# 20261230T0643-power_supply.txt, as <listing>.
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
listing="${3:-}"
if [ -n "$listing" ]; then
    listing="$(cd "$(dirname "$listing")" && pwd)/$(basename "$listing")"
fi
out="$(cd "${4:-$(dirname "$0")}" && pwd)/$name"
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
    place="$file"
    case "$file" in
    class/power_supply/*)
        supply="${file#class/power_supply/}"
        entry="class/power_supply/${supply%%/*}"
        placed=""
        if [ -L "$entry" ]; then
            placed="$(cd "$entry" && pwd -P)"
            placed="${placed#"$(pwd -P)/"}"
        elif [ -n "$listing" ]; then
            placed="$(awk -v said="=== /sys/$entry -> /sys/" '
                { sub(/[ \t\r]+$/, "") }
                index($0, said) == 1 { print substr($0, length(said) + 1); exit }
            ' "$listing")"
        fi
        if [ -z "$placed" ]; then
            echo "make-fixtures.sh: $entry is no link to its device, and no listing names its place" >&2
            exit 1
        fi
        place="$placed/${supply#*/}"
        ;;
    esac
    mkdir -p "$out/$(dirname "$place")"
    cat "$file" >"$out/$place"
done
