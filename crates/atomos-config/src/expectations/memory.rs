// SPDX-License-Identifier: Apache-2.0

//! The claims about what every image does with its memory: half of it is
//! compressed swap, zRAM with zstd, which the running kernel is asked about
//! -- not the file that asks for it (round 14, the system's defaults) -- and
//! every login bounded, asked from inside a login (Q-229).

use super::{Breaker, Check, Expectation, Level, Origin, Why};

/// The device the generator makes.
const DEVICE: &str = "/dev/zram0";

/// What every image claims about its memory.
pub(super) fn derive() -> Vec<Expectation> {
    let mut out = vec![
        Expectation {
            // systemd's own unit for it, stopped and started: what swaps to
            // the device is the unit's to say. Started on a device made new:
            // stopping the unit resets the device, except where something
            // still has it open -- and the generator does not make again a
            // device that is made, which a start right after a stop met in
            // 39 of 50 tries. Reset until it is, udev done with it, and the
            // start limit of the tries before forgotten: 0 of 50.
            breaker: Breaker::Commands {
                breaks: "systemctl stop dev-zram0.swap".to_owned(),
                mends: "for try in $(seq 1 20); do swapoff /dev/zram0 2>/dev/null; echo 1 > \
                        /sys/block/zram0/reset 2>/dev/null && break; sleep 0.5; done; udevadm \
                        settle; systemctl reset-failed systemd-zram-setup@zram0.service \
                        dev-zram0.swap; systemctl start dev-zram0.swap"
                    .to_owned(),
            },
            id: "memory:zram/swap".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // The device whole, as the kernel lists what it swaps to.
            check: Check::CommandSucceeds {
                argv: shell(&format!(
                    "swapon --noheadings --raw --show=NAME | grep -qx {DEVICE}"
                )),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::SetAtStart, MADE_AT_BOOT),
            id: "memory:zram/zstd".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // The kernel brackets the algorithm the device was made with.
            check: Check::FileContains {
                path: "/sys/block/zram0/comp_algorithm".to_owned(),
                needle: "[zstd]".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::SetAtStart, MADE_AT_BOOT),
            id: "memory:zram/half".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // Half of what the kernel says the machine has, within a percent
            // either way: the generator counts in mebibytes.
            check: Check::CommandSucceeds {
                argv: shell(
                    "size=$(cat /sys/block/zram0/disksize) && total=$(awk '/^MemTotal:/ { print \
                     $2 * 1024 }' /proc/meminfo) && share=$((size * 100 / total)) && [ \"$share\" \
                     -ge 49 ] && [ \"$share\" -le 51 ]",
                ),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::SetAtStart, LAID_AT_BOOT),
            id: "memory:upper".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // The writable layer, as the kernel answers for the root: half of
            // what the machine has, within a percent below -- below what it
            // needs to run (Q-229, measurement 0052).
            check: Check::CommandSucceeds {
                argv: shell(
                    "[ \"$(stat -f -c %T /)\" = overlayfs ] && share=$(( $(stat -f -c '%b * %S' /) * \
                     100 / $(awk '/^MemTotal:/ { print $2 * 1024 }' /proc/meminfo) )) && [ \
                     \"$share\" -ge 49 ] && [ \"$share\" -le 50 ]",
                ),
            },
        },
    ];
    out.extend(logins());
    out
}

/// Why the writable layer's bound is not broken.
const LAID_AT_BOOT: &str = "what atomos-init mounted the writable layer's own file system with,                             before the root it lies under: no path on the running machine                             reaches it to make it larger";

/// The account a login is opened for, to ask what a login has: every image
/// has it, and it is no account somebody logs in as.
const LOGIN: &str = "nobody";

/// Where the slice every login is in is counted.
const SLICE: &str = "/sys/fs/cgroup/user.slice";

/// What every login has (Q-229), each asked from inside one: a session that
/// `su` opens, through Debian's own session, as every login's is.
fn logins() -> Vec<Expectation> {
    let claim = |id: &str, breaks: String, mends: String, script: String| Expectation {
        breaker: Breaker::Commands { breaks, mends },
        id: format!("memory:logins/{id}"),
        level: Level::Three,
        origin: Origin::defaulted("memory"),
        check: Check::CommandSucceeds {
            argv: vec![
                "su".to_owned(),
                "-s".to_owned(),
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                script,
                LOGIN.to_owned(),
            ],
        },
    };
    // The share of the memory a number of bytes is, as a whole percentage.
    let share = |bytes: &str| {
        format!(
            "share=$(( ({bytes}) * 100 / $(awk '/^MemTotal:/ {{ print $2 * 1024 }}' \
             /proc/meminfo) ))"
        )
    };
    // A tmpfs of the login's own on it, a tenth of the memory: the machine's
    // `/tmp` and `/dev/shm` are tmpfs too, of half of it, under the login's.
    // The file system the directory is on, as the kernel answers for it --
    // not the mounts listed there, which are two.
    let own = |directory: &str| {
        format!(
            "[ \"$(stat -f -c %T {directory})\" = tmpfs ] && {} && [ \"$share\" -ge 9 ] && \
             [ \"$share\" -le 10 ]",
            share(&format!("$(stat -f -c '%b * %S' {directory})"))
        )
    };
    let library = "/usr/lib/x86_64-linux-gnu/security/pam_systemd.so";
    let each = "/etc/systemd/system/session-.scope.d/20-atomos-login.conf";
    let namespaces = "/etc/security/namespace.conf";
    // Its line taken out of the file and put back: a class, not a tab, which
    // ends a field of the claims' own lines.
    let line = |directory: &str| {
        (
            format!("sed -i 's|^{directory}[[:space:]]|#&|' {namespaces}"),
            format!("sed -i 's|^#\\({directory}[[:space:]]\\)|\\1|' {namespaces}"),
        )
    };
    let (tmp_breaks, tmp_mends) = line("/tmp");
    let (var_breaks, var_mends) = line("/var/tmp");
    let (shm_breaks, shm_mends) = line("/dev/shm");
    vec![
        // Taken away, the session is opened with nobody to tell: PAM's
        // `optional` goes on without the module.
        claim(
            "session",
            format!("mv {library} {library}.broken"),
            format!("mv {library}.broken {library}"),
            "grep -q '^0::/user.slice/user-[0-9]*.slice/session-' /proc/self/cgroup".to_owned(),
        ),
        claim("tmp", tmp_breaks, tmp_mends, own("/tmp")),
        claim("var_tmp", var_breaks, var_mends, own("/var/tmp")),
        claim("dev_shm", shm_breaks, shm_mends, own("/dev/shm")),
        // The login's own scope, as the kernel counts it: a fifth, no swap.
        // Broken by taking the drop-in away, which the next login's scope is
        // made without.
        claim(
            "each",
            format!("mv {each} {each}.broken && systemctl daemon-reload"),
            format!("mv {each}.broken {each} && systemctl daemon-reload"),
            format!(
                "scope=/sys/fs/cgroup$(sed 's/^0:://' /proc/self/cgroup) && max=$(cat \
                 \"$scope/memory.max\") && [ \"$max\" != max ] && {} && [ \"$share\" -ge 19 ] && [ \
                 \"$share\" -le 20 ] && [ \"$(cat \"$scope/memory.swap.max\")\" = 0 ]",
                share("$max")
            ),
        ),
        // systemd's own word for what the slice may hold, for a moment.
        claim(
            "bounded",
            "systemctl set-property --runtime user.slice MemoryMax=infinity".to_owned(),
            "systemctl set-property --runtime user.slice MemoryMax=25%".to_owned(),
            format!(
                "max=$(cat {SLICE}/memory.max) && [ \"$max\" != max ] && {} && [ \"$share\" -ge 24 ] \
                 && [ \"$share\" -le 25 ]",
                share("$max")
            ),
        ),
        claim(
            "no_swap",
            "systemctl set-property --runtime user.slice MemorySwapMax=infinity".to_owned(),
            "systemctl set-property --runtime user.slice MemorySwapMax=0".to_owned(),
            format!("[ \"$(cat {SLICE}/memory.swap.max)\" = 0 ]"),
        ),
    ]
}

/// Why what the device was made with is not broken.
const MADE_AT_BOOT: &str = "what the device was made with at boot, which only making it again \
                            changes: neither the generator's own service nor the kernel's \
                            reset made it again on a running machine, and all that was \
                            swapped to it would have to come back first";

fn shell(script: &str) -> Vec<String> {
    vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()]
}
