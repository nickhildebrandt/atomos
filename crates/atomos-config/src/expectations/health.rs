// SPDX-License-Identifier: Apache-2.0

//! The claims about the machine's hardware every image makes (V5): on real
//! hardware `smartd` runs and watches every disk that answers SMART, and none
//! of them says it is failing; on a virtual machine `smartd` is left out, as
//! the owner decided (round 15), whose disks are the host's to watch. That it
//! runs under its ceiling is the hardening's claim, as for every daemon of
//! Debian's atomos confines. And every memory controller's error counters
//! are checked every day, and nought (Q-294); systemd keeps the hardware
//! watchdog, where there is one, which resets a hung machine; and the
//! temperatures and fans are watched against their limits, and within them.

use super::{
    Breaker, Check, Expectation, Level, Origin, Section, Why, dropped_in_sections, quoted,
};

/// `smartd`'s unit, as Debian names it.
pub(super) const UNIT: &str = "smartmontools.service";

/// `smartd` left out where it was meant to be: on a virtual machine, skipped
/// by its unit's own condition, and not running. A shell condition.
const SKIPPED: &str = "{ systemd-detect-virt --quiet && \
                       [ \"$(systemctl show --property=ConditionResult --value smartmontools.service)\" = no ] && \
                       [ \"$(systemctl show --property=ActiveState --value smartmontools.service)\" = inactive ]; }";

/// The check of the memory controllers' error counters.
const MEMORY_ERRORS: &str = "atomos-memory-errors";

/// systemd's manager, asked and told over the bus: the watchdog's time.
const MANAGER: &str = "busctl set-property org.freedesktop.systemd1 /org/freedesktop/systemd1 \
                       org.freedesktop.systemd1.Manager RuntimeWatchdogUSec t";

/// The service that watches the sensors.
const SENSORS: &str = "atomos-sensors.service";

/// What every image claims about its hardware's health.
pub(super) fn derive() -> Vec<Expectation> {
    let mut out = sensors().to_vec();
    out.push(watchdog());
    out.extend(memory());
    out.extend(disks());
    out
}

/// The temperatures and fans watched, and within their limits.
fn sensors() -> [Expectation; 2] {
    [
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {SENSORS}"),
                mends: format!("systemctl start {SENSORS}"),
            },
            id: "health:sensors_watched".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "systemctl".to_owned(),
                    "is-active".to_owned(),
                    "--quiet".to_owned(),
                    SENSORS.to_owned(),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::Hardware,
                "the machine's own sensors, which nothing on it changes short of the machine \
                 running too hot or a fan stopping",
            ),
            id: "health:sensors_within_limits".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // No critical alarm a sensor's driver raised -- a critical mark's,
            // a fan's, a temperature's own -- and no temperature at its
            // critical mark: what the service says at its critical level,
            // asked once. A high mark passed is the journal's warning, not
            // this; a machine with no sensors -- a virtual one -- has none.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "past=''; for alarm in /sys/class/hwmon/hwmon*/*_alarm; do \
                     [ -r \"$alarm\" ] || continue; read -r raised < \"$alarm\" || continue; \
                     [ \"$raised\" = 1 ] || continue; case \"${alarm##*/}\" in \
                     *_crit_alarm|*_lcrit_alarm|*_emergency_alarm|fan*_alarm|temp[0-9]_alarm|temp[0-9][0-9]_alarm) \
                     past=\"$past $alarm\" ;; esac; done; \
                     for input in /sys/class/hwmon/hwmon*/temp*_input; do \
                     critical=\"${input%_input}_crit\"; \
                     [ -r \"$input\" ] && [ -r \"$critical\" ] || continue; \
                     read -r reading < \"$input\" && read -r limit < \"$critical\" || continue; \
                     [ \"$reading\" -ge \"$limit\" ] 2>/dev/null && past=\"$past $input\"; done; \
                     [ -z \"$past\" ] || { echo \"past its limit:$past\"; exit 1; }"
                        .to_owned(),
                ],
            },
        },
    ]
}

/// systemd keeping the hardware watchdog.
fn watchdog() -> Expectation {
    Expectation {
        // The watchdog let go, by systemd, and kept again: the minute
        // in microseconds.
        breaker: Breaker::Commands {
            breaks: format!("{MANAGER} 0"),
            mends: format!("{MANAGER} 60000000"),
        },
        id: "health:watchdog".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("health"),
        // A minute asked for; and where the machine has a watchdog,
        // systemd has pinged it -- a machine with none goes on as it
        // would.
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "[ \"$(systemctl show --property=RuntimeWatchdogUSec --value)\" = 1min ] || \
                 { echo 'systemd keeps no watchdog'; exit 1; }; \
                 [ -e /dev/watchdog0 ] || exit 0; \
                 [ -n \"$(systemctl show --property=WatchdogLastPingTimestamp --value)\" ] || \
                 { echo 'the watchdog is there and systemd does not ping it'; exit 1; }"
                    .to_owned(),
            ],
        },
    }
}

/// The memory controllers' error counters, checked every day and nought.
fn memory() -> [Expectation; 2] {
    let timer = format!("{MEMORY_ERRORS}.timer");
    [
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {}", quoted(&timer)),
                mends: format!("systemctl start {}", quoted(&timer)),
            },
            id: "health:memory_errors_watched".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "systemctl".to_owned(),
                    "is-active".to_owned(),
                    "--quiet".to_owned(),
                    timer,
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Hardware,
                "the memory controllers' own count of the errors they met, which nothing short \
                 of failing memory raises",
            ),
            id: "health:memory_errors".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // The check run once, under its confinement, to its end: every
            // count nought, or no controller EDAC knows -- a virtual
            // machine's.
            check: Check::CommandSucceeds {
                argv: vec![
                    "systemctl".to_owned(),
                    "start".to_owned(),
                    format!("{MEMORY_ERRORS}.service"),
                ],
            },
        },
    ]
}

/// The disks that answer SMART, watched and healthy.
fn disks() -> [Expectation; 2] {
    [
        Expectation {
            breaker: failed_to_start(),
            id: "health:disks_watched".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // Skipped where it is meant to be; anywhere else running, and
            // every disk smartctl finds said by its run as one it took into
            // its list -- its own lines, by the run's id, so that a run before
            // it does not answer. A disk it could not open under its
            // confinement it says it could not.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "{SKIPPED} && exit 0; \
                         [ \"$(systemctl show --property=ActiveState --value {UNIT})\" = active ] || \
                         {{ echo 'smartd does not run'; exit 1; }}; \
                         run=$(systemctl show --property=InvocationID --value {UNIT}) && \
                         said=$({read}) && \
                         smartctl --scan | while read -r disk _; do \
                         printf '%s\\n' \"$said\" | grep -F -e \"Device: $disk,\" -e \"Device: $disk [\" \
                         | grep -qF 'Adding to \"monitor\" list' \
                         || {{ echo \"smartd does not watch $disk\"; exit 1; }}; done",
                        read = super::reading::read("-q -o cat _SYSTEMD_INVOCATION_ID=\"$run\""),
                    ),
                ],
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::Hardware,
                "each disk's own verdict on itself, which nothing on the machine changes short \
                 of the disk failing",
            ),
            id: "health:disks_healthy".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("health"),
            // Each disk asked for its health as smartctl finds it: failing
            // (8) or a figure past the point the maker says it fails at (16)
            // is a disk to replace. The rest of what smartctl's status says
            // -- a log with an old error in it -- is not.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "smartctl --scan | while read -r disk _ kind _; do \
                     smartctl -q silent -H -d \"$kind\" \"$disk\"; said=$?; \
                     [ $((said & 24)) -eq 0 ] || { echo \"$disk says it is failing\"; exit 1; }; done"
                        .to_owned(),
                ],
            },
        },
    ]
}

/// `smartd` started where it would not have been, and failing as it starts:
/// on a virtual machine and on hardware alike its claim no longer holds. A
/// drop-in where systemd reads it and nothing writes, taken away again, and
/// `smartd` started as it was.
fn failed_to_start() -> Breaker {
    dropped_in_sections(
        UNIT,
        &[
            (Section::Unit, "ConditionVirtualization=\n"),
            (Section::Service, "ExecStart=\nExecStart=/bin/false\n"),
        ],
        Some((
            &format!("{{ systemctl restart {UNIT} || true; }}"),
            &format!("systemctl restart {UNIT}"),
        )),
    )
}
