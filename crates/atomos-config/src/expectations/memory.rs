// SPDX-License-Identifier: Apache-2.0

//! The claims about what every image does with its memory: half of it is
//! compressed swap, zRAM with zstd, which the running kernel is asked about
//! -- not the file that asks for it (round 14, the system's defaults) -- and
//! every login bounded, asked from inside a login (Q-229).

use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin, Section, Why, dropped_in_sections};
use crate::memory::{SURVIVORS, Shares};
use crate::schema::Config;
use crate::seat::SeatSession;

/// The device the generator makes.
const DEVICE: &str = "/dev/zram0";

/// What every image claims about its memory, `config`'s logins held to the
/// shares it leads to.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = vec![
        Expectation {
            // systemd's own unit for it, stopped and started: what swaps to
            // the device is the unit's to say. Started on a device made new:
            // stopping the unit resets the device, except where something
            // still has it open -- and the generator does not make again a
            // device that is made, which a start right after a stop met in
            // 39 of 50 tries. Reset until it is, and udev done with it: 0 of
            // 50, with the start limit of the tries before forgotten, as the
            // daemon forgets it before every mend.
            //
            // Under a condition no machine meets while it is broken: every
            // start of a unit after sysinit.target pulls swap.target in and
            // this unit with it, and one that came right after the stop
            // swapped to the device again (NetworkManager's dispatcher,
            // 40 ms after it, 2026-12-24 and 2026-12-25). Masked instead,
            // the unit loses its device's name and cannot be stopped.
            breaker: dropped_in_sections(
                "dev-zram0.swap",
                &[(Section::Unit, "ConditionPathExists=!/\n")],
                Some((
                    "systemctl stop dev-zram0.swap",
                    "for try in $(seq 1 20); do swapoff /dev/zram0 2>/dev/null; echo 1 > \
                     /sys/block/zram0/reset 2>/dev/null && break; sleep 0.5; done; udevadm \
                     settle; systemctl start dev-zram0.swap",
                )),
            ),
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
    // What follows from the seat session is said to: the logins' bounds and
    // what is kept, there.
    let seat = SeatSession::of(config);
    let from = || seat.map_or_else(|| Origin::defaulted("memory"), SeatSession::origin);
    let shares = Shares::of(config);
    out.extend(logins(shares, &from));
    out.extend(services(shares, from()));
    out.extend(survivors(shares, from()));
    out.extend(
        seat.into_iter()
            .flat_map(|seat| accounts(config, seat, shares)),
    );
    out
}

/// What the accounts the seat session runs its programs as hold, each by
/// the id the plan gives the account (Q-125): what every login together
/// may, in memory and in swap, and as much protected -- not an account's
/// own quarter. Asked of systemd, which reads the slice's drop-ins whether
/// or not anything of the account runs -- the kernel has the slice only
/// while something does -- and, where the kernel has it, the kernel's own
/// values the same.
fn accounts(config: &Config, seat: SeatSession<'_>, shares: Shares) -> Vec<Expectation> {
    let planned = crate::accounts::planned(&config.users);
    seat.accounts()
        .into_iter()
        .filter_map(|account| {
            let uid = planned.get(&account.value)?;
            let unit = format!("user-{uid}.slice");
            let slice = format!("{SLICE}/{unit}");
            Some(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "systemctl set-property --runtime user-{uid}.slice MemoryMax={}%",
                        shares.account
                    ),
                    mends: format!(
                        "systemctl set-property --runtime user-{uid}.slice MemoryMax={}%",
                        shares.logins
                    ),
                },
                id: format!("memory:seat/{}", account.value),
                level: Level::Three,
                origin: Origin::placed(seat.accounts_field(), account),
                check: Check::CommandSucceeds {
                    argv: shell(&format!(
                        "max=$(systemctl show --value -p MemoryMax {unit}) && [ \"$max\" != \
                         infinity ] && {} && {} && swap=$(systemctl show --value -p \
                         MemorySwapMax {unit}) && [ \"$swap\" != infinity ] && {} && {} && \
                         low=$(systemctl show --value -p MemoryLow {unit}) && {} && {} && \
                         {RECURSIVE} && {{ [ ! -d {slice} ] || {{ [ \"$(cat {slice}/memory.max)\" \
                         = \"$max\" ] && [ \"$(cat {slice}/memory.swap.max)\" = \"$swap\" ] && [ \
                         \"$(cat {slice}/memory.low)\" = \"$low\" ]; }}; }}",
                        share("$max"),
                        is_share(shares.logins),
                        share("$swap"),
                        is_share(shares.logins_swapped),
                        share("$low"),
                        is_share(shares.logins_protected)
                    )),
                },
            })
        })
        .collect()
}

/// What each service that must survive is guaranteed, where the services
/// are (Q-229, measurement 0193): asked of the kernel for each one running
/// -- every instance of the consoles' templates among them, and
/// NetworkManager only where the machine has networks to run it for.
fn survivors(shares: Shares, origin: Origin) -> Option<Expectation> {
    let [first, ..] = SURVIVORS;
    let each: Vec<String> = SURVIVORS
        .iter()
        .map(|survivor| {
            let bytes = u64::from(survivor.mebibytes) << 20;
            let running = survivor.unit.replace("@.", "@*.");
            // A template's slice, where an instance made it, as much for each
            // that runs at once.
            let slice = survivor.slice.map_or_else(String::new, |slice| {
                let directory = format!("/sys/fs/cgroup/system.slice/{slice}");
                format!(
                    " && {{ [ ! -d '{directory}' ] || [ \"$(cat '{directory}/memory.min')\" = {} \
                     ]; }}",
                    bytes * u64::from(survivor.instances)
                )
            });
            format!(
                "for u in $(systemctl list-units --plain --no-legend --state=active '{running}' \
                 | cut -d' ' -f1); do cg=$(systemctl show --value -p ControlGroup \"$u\") && [ \
                 -n \"$cg\" ] && [ \"$(cat \"/sys/fs/cgroup$cg/memory.min\")\" = {bytes} ] || \
                 exit 1; done{slice}"
            )
        })
        .collect();
    (shares.services_guaranteed > 0).then(|| Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "systemctl set-property --runtime {} MemoryMin=0",
                first.unit
            ),
            mends: format!(
                "systemctl set-property --runtime {} MemoryMin={}M",
                first.unit, first.mebibytes
            ),
        },
        id: "memory:services/survivors".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: shell(&each.join(" && ")),
        },
    })
}

/// Whether the kernel lays what is kept for a slice on everything in it
/// (`memory_recursiveprot`, which systemd mounts the hierarchy with): the
/// pages are its units', never the slice's own, and without it what is kept
/// for the slice reaches none of them.
const RECURSIVE: &str = "grep -q memory_recursiveprot /proc/self/mountinfo";

/// Why the writable layer's bound is not broken.
const LAID_AT_BOOT: &str = "what atomos-init mounted the writable layer's own file system with,                             before the root it lies under: no path on the running machine                             reaches it to make it larger";

/// The account a login is opened for, to ask what a login has: every image
/// has it, and it is no account somebody logs in as.
const LOGIN: &str = "nobody";

/// Where the slice every login is in is counted.
const SLICE: &str = "/sys/fs/cgroup/user.slice";

/// Where the slice every service is in is counted.
const SERVICES: &str = "/sys/fs/cgroup/system.slice";

/// The share of the memory a number of bytes is, as a whole percentage, into
/// `share`.
fn share(bytes: &str) -> String {
    format!(
        "share=$(( ({bytes}) * 100 / $(awk '/^MemTotal:/ {{ print $2 * 1024 }}' /proc/meminfo) ))"
    )
}

/// That the share `share` computed of a control group's file is `whole`
/// percent of the memory: as systemd rounds it down to a page, or the
/// percent below.
fn is_share(whole: u8) -> String {
    format!(
        "[ \"$share\" -ge {} ] && [ \"$share\" -le {whole} ]",
        whole.saturating_sub(1)
    )
}

/// What the services are guaranteed (Q-229, measurement 0193), where
/// anything is: on a machine with a seat session.
fn services(shares: Shares, origin: Origin) -> Option<Expectation> {
    let guaranteed = shares.services_guaranteed;
    (guaranteed > 0).then(|| Expectation {
        breaker: Breaker::Commands {
            breaks: "systemctl set-property --runtime system.slice MemoryMin=0".to_owned(),
            mends: format!("systemctl set-property --runtime system.slice MemoryMin={guaranteed}%"),
        },
        id: "memory:services/guaranteed".to_owned(),
        level: Level::Three,
        origin,
        // The kernel's word for what is not reclaimed from the services, and
        // that it reaches every one of them.
        check: Check::CommandSucceeds {
            argv: shell(&format!(
                "min=$(cat {SERVICES}/memory.min) && [ \"$min\" != 0 ] && {} && {} && {RECURSIVE}",
                share("$min"),
                is_share(guaranteed)
            )),
        },
    })
}

/// What every login has (Q-229), each asked from inside one: a session that
/// `runuser -l` opens -- root's way into an account, which needs no
/// set-user-ID program (decision 0325) -- through Debian's sessions, as
/// every login's is.
/// `from` is what the logins' bounds follow from: the seat session, where
/// there is one.
fn logins(shares: Shares, from: &impl Fn() -> Origin) -> Vec<Expectation> {
    let claim = |id: &str, breaks: String, mends: String, script: String| Expectation {
        breaker: Breaker::Commands { breaks, mends },
        id: format!("memory:logins/{id}"),
        level: Level::Three,
        origin: if matches!(id, "bounded" | "swap" | "protected") {
            from()
        } else {
            Origin::defaulted("memory")
        },
        check: Check::CommandSucceeds {
            argv: in_a_login(LOGIN, script),
        },
    };
    // A tmpfs of the login's own on it, a tenth of the memory: the machine's
    // `/tmp` and `/dev/shm` are tmpfs too, of half of it, under the login's.
    // The file system the directory is on, as the kernel answers for it --
    // not the mounts listed there, which are two.
    let own = |directory: &str| {
        format!(
            "[ \"$(stat -f -c %T {directory})\" = tmpfs ] && {} && {}",
            share(&format!("$(stat -f -c '%b * %S' {directory})")),
            is_share(shares.directory)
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
                 \"$scope/memory.max\") && [ \"$max\" != max ] && {} && {} && [ \"$(cat \
                 \"$scope/memory.swap.max\")\" = 0 ]",
                share("$max"),
                is_share(shares.login)
            ),
        ),
        // systemd's own word for what the slice may hold, for a moment.
        claim(
            "bounded",
            "systemctl set-property --runtime user.slice MemoryMax=infinity".to_owned(),
            format!(
                "systemctl set-property --runtime user.slice MemoryMax={}%",
                shares.logins
            ),
            format!(
                "max=$(cat {SLICE}/memory.max) && [ \"$max\" != max ] && {} && {}",
                share("$max"),
                is_share(shares.logins)
            ),
        ),
        swapped(shares.logins_swapped, &claim),
        account(shares.account, &claim),
    ]
    .into_iter()
    .chain((shares.logins_protected > 0).then(|| {
        // What of the logins is protected from the machine's own work: the
        // kernel's best effort, `memory.low`.
        claim(
            "protected",
            "systemctl set-property --runtime user.slice MemoryLow=0".to_owned(),
            format!(
                "systemctl set-property --runtime user.slice MemoryLow={}%",
                shares.logins_protected
            ),
            format!(
                "low=$(cat {SLICE}/memory.low) && [ \"$low\" != 0 ] && {} && {} && {RECURSIVE}",
                share("$low"),
                is_share(shares.logins_protected)
            ),
        )
    }))
    .collect()
}

/// The login's account's slice: its logins and its own service manager
/// together, `account` percent of the memory, none of it in swap.
fn account(
    account: u8,
    claim: &impl Fn(&str, String, String, String) -> Expectation,
) -> Expectation {
    claim(
        "account",
        "systemctl set-property --runtime user-$(id -u nobody).slice MemoryMax=infinity".to_owned(),
        format!("systemctl set-property --runtime user-$(id -u nobody).slice MemoryMax={account}%"),
        format!(
            "slice={SLICE}/user-$(id -u).slice && max=$(cat \"$slice/memory.max\") && [ \
             \"$max\" != max ] && {} && {} && [ \"$(cat \"$slice/memory.swap.max\")\" = 0 ]",
            share("$max"),
            is_share(account)
        ),
    )
}

/// What of every login together may be in swap: none, or `swapped` percent
/// of the memory -- which systemd 257 reads a share of, not of the swap the
/// machine has as its manual says, so it is asked of the kernel as a share of
/// `MemTotal`.
fn swapped(
    swapped: u8,
    claim: &impl Fn(&str, String, String, String) -> Expectation,
) -> Expectation {
    let check = if swapped == 0 {
        format!("[ \"$(cat {SLICE}/memory.swap.max)\" = 0 ]")
    } else {
        format!(
            "max=$(cat {SLICE}/memory.swap.max) && [ \"$max\" != max ] && [ \"$max\" != 0 ] && \
             {} && {}",
            share("$max"),
            is_share(swapped)
        )
    };
    claim(
        "swap",
        "systemctl set-property --runtime user.slice MemorySwapMax=infinity".to_owned(),
        format!(
            "systemctl set-property --runtime user.slice MemorySwapMax={}",
            if swapped == 0 {
                "0".to_owned()
            } else {
                format!("{swapped}%")
            }
        ),
        check,
    )
}

/// Why what the device was made with is not broken.
const MADE_AT_BOOT: &str = "what the device was made with at boot, which only making it again \
                            changes: neither the generator's own service nor the kernel's \
                            reset made it again on a running machine, and all that was \
                            swapped to it would have to come back first";

/// `script`, run by `/bin/sh` in a login of `account` that `runuser -l`
/// opens: the memory module's stack for it opens the session through
/// Debian's sessions, every login's -- `pam_systemd` and what every login
/// has (Q-229) -- where `runuser` alone opens none.
pub(crate) fn in_a_login(account: &str, script: String) -> Argv {
    Argv::new(
        "runuser".to_owned(),
        vec![
            "-l".to_owned(),
            "-s".to_owned(),
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            script,
            account.to_owned(),
        ],
    )
}

fn shell(script: &str) -> Argv {
    Argv::from(["sh", "-c", script])
}
