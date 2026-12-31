// SPDX-License-Identifier: Apache-2.0

//! The claims about what every image does with its memory: half of it is
//! compressed swap, zRAM with zstd, which the running kernel is asked about
//! -- not the file that asks for it (round 14, the system's defaults) --,
//! every login bounded, asked from inside a login (Q-229), and memory in
//! transparent huge pages only where its program asked for them (decision
//! 0443), asked of the running kernel.

use super::reading::TESTD;
use super::{
    Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Section, Stopped, Why,
    dropped_in,
};
use crate::machine::Subsystem;
use crate::memory::{BUS_CONNECTIONS, BUS_QUEUE, BUS_UNIT, Protected, Shares, protected};
use crate::schema::Config;
use crate::seat::SeatSession;
use crate::state::UPPER_SHARE;

/// The device the generator makes.
const DEVICE: &str = "/dev/zram0";

/// What the kernel's command line of every image says of its memory,
/// after the words that harden it
/// ([`kernel_command_line`](super::kernel_command_line)), which these are
/// not: [`HUGE_PAGES_ASKED`], claimed by what the running kernel reports
/// (`memory:huge_pages_asked`). One list for every image: a machine's
/// line says nothing of its memory that another's does not.
pub const MEMORY_COMMAND_LINE: &[&str] = &[HUGE_PAGES_ASKED];

/// Anonymous memory in transparent huge pages only where its program
/// asked for them (decision 0443, measurement 0535): the kernel's mode
/// `madvise`, in force before the first process starts. A region is backed
/// by 2 MiB pages where its program advised it (`MADV_HUGEPAGE`, which
/// QEMU gives every guest's memory) or collapsed it (`MADV_COLLAPSE`), and
/// nowhere else -- not where a heap happens to grow into a 2 MiB range, which
/// under the kernel's default, `always`, put 20 to 28 MiB of the idle
/// desktop's processes in huge pages, a different set each boot, and no
/// measured workload ran faster for.
///
/// Every other setting of the kernel's huge pages stays its default, as
/// Linux 6.12 and 7.3 both give it (`Documentation/admin-guide/mm/transhuge.rst`):
/// defrag `madvise` -- only an advised region waits for compaction --,
/// khugepaged's `max_ptes_none` 511 -- an advised region collapses whole --,
/// every size below 2 MiB `never`, and shared memory `never`.
///
/// A word of the command line rather than a write to
/// [`HUGE_PAGES_SETTING`] at boot, which would leave every process started
/// before it the pages it had by then; and rather than the kernel's own
/// default built in (`TRANSPARENT_HUGEPAGE_MADVISE`), which the kernel the
/// images boot today, Debian's, does not have.
pub const HUGE_PAGES_ASKED: &str = "transparent_hugepage=madvise";

/// Where the running kernel says which anonymous memory it backs with
/// transparent huge pages: its three modes, the one in force bracketed.
pub const HUGE_PAGES_SETTING: &str = "/sys/kernel/mm/transparent_hugepage/enabled";

/// What the kernel brackets in [`HUGE_PAGES_SETTING`] where
/// [`HUGE_PAGES_ASKED`] is in force.
pub const HUGE_PAGES_IN_FORCE: &str = "[madvise]";

/// What every image claims about its memory, `config`'s logins held to the
/// shares it leads to.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let (swap, swapped_to) = Scripted::MemoryZramSwap.claim(
        "",
        shell(&format!(
            "swapon --noheadings --raw --show=NAME | grep -qx {DEVICE}"
        )),
    );
    let (half, halved) = Scripted::MemoryZramHalf.claim(
        "",
        shell(
            "size=$(cat /sys/block/zram0/disksize) && total=$(awk '/^MemTotal:/ { print \
             $2 * 1024 }' /proc/meminfo) && share=$((size * 100 / total)) && [ \"$share\" \
             -ge 49 ] && [ \"$share\" -le 51 ]",
        ),
    );
    let (upper, layer) = Scripted::MemoryUpper.claim(
        "",
        shell(&format!(
            "[ \"$(stat -f -c %T /)\" = overlayfs ] && share=$(( $(stat -f -c '%b * %S' /) * \
             100 / $(awk '/^MemTotal:/ {{ print $2 * 1024 }}' /proc/meminfo) )) && [ \
             \"$share\" -ge {least} ] && [ \"$share\" -le {UPPER_SHARE} ]",
            least = UPPER_SHARE - 1,
        )),
    );
    let mut out = vec![
        huge_pages_asked(),
        Expectation {
            // systemd's own unit for it, stopped and started: what swaps to
            // the device is the unit's to say. Started on a device made new:
            // stopping the unit resets the device, except where something
            // still has it open -- and the generator does not make again a
            // device that is made, which a start right after a stop met in
            // 39 of 50 tries. Reset until it is, and udev done with it: 0 of
            // 50, with the start limit of the tries before forgotten, as the
            // daemon forgets it before every mend. Held stopped while it is
            // asked: a unit's start that pulled the swap in swapped to the
            // device again 12 to 40 ms after the stop (2026-12-24, 2026-12-25).
            // The generator's setup of the device is held with it: the swap
            // requires it, so a start that pulled the held swap in started the
            // setup, which made the device anew and stayed active -- systemd
            // stops it for its `BindsTo=` on the swap only when it looks
            // again, which a start skipped does not make it do -- and the
            // mend's reset then left an active setup over an empty device,
            // which the swap's start found and could not swap to ("read swap
            // header failed"). Where systemd happened to stop the setup
            // between the mend's reload and that start, the start made the
            // device again: 1 run of 3 passed (2026-12-28).
            breaker: Breaker::Stopped(
                Stopped::units(
                    ["dev-zram0.swap", "systemd-zram-setup@zram0.service"],
                    Outcome::Otherwise,
                )
                .mended_first_by(
                    "for try in $(seq 1 20); do swapoff /dev/zram0 2>/dev/null; echo 1 > \
                 /sys/block/zram0/reset 2>/dev/null && break; sleep 0.5; done; udevadm settle",
                ),
            ),
            id: swap,
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // The device whole, as the kernel lists what it swaps to.
            check: Check::CommandSucceeds { argv: swapped_to },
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
            id: half,
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // Half of what the kernel says the machine has, within a percent
            // either way: the generator counts in mebibytes.
            check: Check::CommandSucceeds { argv: halved },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::SetAtStart, LAID_AT_BOOT),
            id: upper,
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // The writable layer, as the kernel answers for the root: its
            // share of what the machine has (`state::UPPER_SHARE`, half),
            // within a percent below -- below what it needs to run (Q-229,
            // measurement 0052).
            check: Check::CommandSucceeds { argv: layer },
        },
    ];
    // What follows from the seat session is said to: the logins' bounds and
    // what is kept, there.
    let seat = SeatSession::of(config);
    let from = || seat.map_or_else(|| Origin::defaulted("memory"), SeatSession::origin);
    let shares = Shares::of(config);
    out.extend(logins(shares, &from));
    out.extend(services(shares, from()));
    out.extend(survivors(shares, Subsystem::of(config), from()));
    out.extend(
        seat.into_iter()
            .flat_map(|seat| accounts(config, seat, shares)),
    );
    out.extend(protected(config).iter().map(protected_claim));
    out.push(bus_bounded());
    if let Some(pool) = config.pools.first().filter(|_| {
        protected(config)
            .iter()
            .any(|row| row.unit == crate::schema::storage::ZED)
    }) {
        out.push(zedlet_weighed(&pool.name.value));
    }
    out
}

/// Transparent huge pages only where a program asked for them
/// ([`HUGE_PAGES_ASKED`], decision 0443, REQ-MODULE-257): the running
/// kernel brackets `madvise` among its modes. Broken by writing `always`
/// there, which the kernel takes on a running machine for every fault and
/// every collapse after it, and mended by writing `madvise` back. The mend
/// gives the mode back, not what the window changed: a huge page faulted or
/// collapsed while it was open stays until its memory is freed, and each
/// write starts or keeps khugepaged and has the kernel raise
/// `min_free_kbytes` again to what khugepaged recommends
/// (`set_recommended_min_free_kbytes`, `mm/khugepaged.c`).
///
/// Level 2, the setting adopted, and no more: what it does -- no memory in
/// a huge page its program did not ask for -- would be read from every
/// mapping's `smaps`, a huge page in one without `hg` refused; but
/// `MADV_COLLAPSE`, which the decision allows, collapses a region without
/// setting `hg` on it, and the kernel enforces the rule itself once the
/// mode is in force. The desktop test reads its effect on every process of
/// its machine (decision 0443, Alternatives).
fn huge_pages_asked() -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("echo always > {HUGE_PAGES_SETTING}"),
            mends: format!("echo madvise > {HUGE_PAGES_SETTING}"),
            outcome: Outcome::Otherwise,
        },
        id: "memory:huge_pages_asked".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("memory"),
        check: Check::FileContains {
            path: HUGE_PAGES_SETTING.to_owned(),
            needle: HUGE_PAGES_IN_FORCE.to_owned(),
        },
    }
}

/// Where the zedlet of [`zedlet_weighed`] is laid: in zed's own directory,
/// run for every event (`all-`).
const ZEDLET: &str = "/etc/zfs/zed.d/all-atomos-weighed.sh";

/// What the zedlet writes: its own weight, in zed's runtime directory,
/// the one place its hardening lets it and its scripts write.
const ZEDLET_SAID: &str = "/run/zfs-zed/atomos-zedlet-weighs";

/// The claim that a script zed runs for a pool's event -- its child, out of
/// the killer's reach with it, as the protected list's table says -- weighs
/// -1000 as the kernel reads it (decision 0354; oomprotected's review, item
/// 6): a zedlet of the claim's own, laid for every event and zed's main
/// process told to read its zedlets again (`SIGHUP`), writes its own `oom_score_adj` as zed
/// runs it for the event a scrub of `pool` makes, and is taken away again.
/// Broken by zed's main process weighed as any process, which its next
/// child inherits.
fn zedlet_weighed(pool: &str) -> Expectation {
    let zed = crate::schema::storage::ZED;
    let main = format!("$(systemctl show -P MainPID {zed})");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("echo 0 > /proc/{main}/oom_score_adj"),
            mends: format!("echo -1000 > /proc/{main}/oom_score_adj"),
            outcome: Outcome::Otherwise,
        },
        id: format!("memory:protected_child/{zed}"),
        level: Level::Three,
        origin: Origin::defaulted("memory"),
        check: Check::CommandSucceeds {
            argv: shell(&format!(
                "rm -f {ZEDLET_SAID}; main=$(systemctl show -P MainPID {zed}) && [ \"$main\" \
                 -gt 0 ] && printf '#!/bin/sh\\ncat /proc/$$/oom_score_adj > {ZEDLET_SAID}\\n' > \
                 {ZEDLET} && chmod 0755 {ZEDLET} && kill -HUP \"$main\" || {{ echo \"{zed} has no \
                 main process to lay a zedlet for\"; exit 1; }}; i=0; while [ ! -s {ZEDLET_SAID} \
                 ] && [ \"$i\" -lt 5 ]; do timeout 20 zpool scrub -w '{pool}' >/dev/null 2>&1; \
                 i=$((i + 1)); [ -s {ZEDLET_SAID} ] || sleep 1; done; rm -f {ZEDLET}; kill -HUP \
                 \"$main\" 2>/dev/null; weighs=$(cat {ZEDLET_SAID} 2>/dev/null); [ \"$weighs\" = -1000 ] || {{ echo \
                 \"a zedlet zed ran for an event of {pool} weighed '$weighs', not -1000\"; exit 1; \
                 }}; echo \"a zedlet zed ran for an event of {pool} weighed -1000\""
            )),
        },
    }
}

/// The bus's limits, which atomos's file in its `system.d` sets.
const BUS_LIMITS: &str = "/etc/dbus-1/system.d/atomos-limits.conf";

/// What the sender sends the hoarder: eight queues' worth.
const HOARDED: u32 = 8 * BUS_QUEUE;

/// The claim that the bus, out of the killer's reach, keeps an account that
/// reads nothing no more than its limits let it, and serves the others
/// meanwhile (decision 0354, amended 2026-12-30): `nobody`, an account
/// every machine has, sent eight queues' worth it never reads, is kept at
/// most two -- its queue's limit, the socket's buffer and the one message
/// a queue takes beyond it --, another connection of its is answered
/// meanwhile (`atomos-testd bus-hoard`), and the bus admits no more of its
/// connections than an account's limit. Broken by the limits set aside and
/// the bus told to read its configuration again: it then keeps all of it,
/// and admits one more.
fn bus_bounded() -> Expectation {
    let kept = 2 * BUS_QUEUE;
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mv {BUS_LIMITS} /run/atomos-limits.conf && systemctl reload {BUS_UNIT}"
            ),
            mends: format!(
                "mv /run/atomos-limits.conf {BUS_LIMITS} && systemctl reload {BUS_UNIT}"
            ),
            outcome: Outcome::Otherwise,
        },
        id: "memory:bus_bounded".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("memory"),
        check: Check::CommandSucceeds {
            argv: shell(&format!(
                "said=$(setpriv --reuid=65534 --regid=65534 --clear-groups {TESTD} bus-hoard \
                 unix:path=/run/dbus/system_bus_socket {HOARDED} {BUS_CONNECTIONS}) || exit 1; \
                 echo \"$said\"; received=$(echo \"$said\" | sed -n 's/^received \\([0-9]*\\) \
                 of {HOARDED}$/\\1/p'); admitted=$(echo \"$said\" | sed -n 's/^admitted \
                 \\([0-9]*\\) of {BUS_CONNECTIONS}$/\\1/p'); [ -n \"$received\" ] && [ \
                 \"$received\" -gt 0 ] && [ \"$received\" -le {kept} ] || {{ echo \"the bus kept \
                 $received bytes of {HOARDED} for a connection that read none: more than {kept}\"; \
                 exit 1; }}; [ -n \"$admitted\" ] && [ \"$admitted\" -le {BUS_CONNECTIONS} ] || {{ \
                 echo \"the bus admitted $admitted connections of one account: more than \
                 {BUS_CONNECTIONS}\"; exit 1; }}"
            )),
        },
    }
}

/// What the bus's claim asks besides ([`protected_claim`]): that it starts
/// no program of its own, which would be out of the killer's reach with it
/// -- every service of the system bus's names the unit of systemd's it is
/// started as (`SystemdService=`), and PID 1 starts that at the unit's own
/// weight, never the bus's launcher at the bus's; but systemd's own name,
/// which PID 1 holds itself and whose file runs `/bin/false`, ending at
/// once, where the bus is asked to start it.
const STARTS_NONE: &str = "; for file in /usr/share/dbus-1/system-services/*.service \
                           /usr/lib/dbus-1/system-services/*.service \
                           /usr/local/share/dbus-1/system-services/*.service; do [ -e \
                           \"$file\" ] || continue; grep -q '^SystemdService=' \"$file\" || grep \
                           -qx 'Exec=/bin/false' \"$file\" || { echo \"$file names no unit of \
                           systemd's: the bus would start its program itself, out of the \
                           killer's reach\"; exit 1; }; done";

/// The claim that `protected`'s processes are out of the kernel's
/// out-of-memory killer's reach (decision 0354): its unit says the weight
/// the protected list gives it, and every process of its group -- its main
/// process, which must run, and each child it started -- weighs it, as the
/// kernel reads it (`oom_score_adj` of proc(5)). A template's, whose
/// instances run only while they work -- the update's writer, a push at a
/// time --, is asked of the unit systemd makes of it, its weight alone.
/// Broken by its main process weighed as any process -- the kernel's own
/// weight changed as root may change it, and given back -- or, for a
/// template, by its weight said as any unit's in a drop-in.
fn protected_claim(protected: &Protected) -> Expectation {
    let unit = &protected.unit;
    let weight = protected.weight();
    let said = |asked: &str| {
        format!(
            "said=$(systemctl show -P OOMScoreAdjust {asked}) && [ \"$said\" = {weight} ] || {{ \
             echo \"{asked} says OOMScoreAdjust=$said, not {weight}\"; exit 1; }}; "
        )
    };
    let (breaker, script) = if protected.template() {
        (
            dropped_in(unit, Section::Service, "OOMScoreAdjust=0\n"),
            said(&unit.replacen("@.service", "@claim.service", 1)),
        )
    } else {
        let main = format!("$(systemctl show -P MainPID {unit})");
        (
            Breaker::Commands {
                breaks: format!("echo 0 > /proc/{main}/oom_score_adj"),
                mends: format!("echo {weight} > /proc/{main}/oom_score_adj"),
                outcome: Outcome::Otherwise,
            },
            format!(
                "{}main=$(systemctl show -P MainPID {unit}) && [ \"$main\" -gt 0 ] || {{ echo \
                 \"{unit} has no main process\"; exit 1; }}; group=$(systemctl show -P \
                 ControlGroup {unit}); n=0; for pid in $(cat \"/sys/fs/cgroup$group/cgroup.procs\"); \
                 do weighs=$(cat \"/proc/$pid/oom_score_adj\" 2>/dev/null) || continue; [ \
                 \"$weighs\" = {weight} ] || {{ echo \"process $pid ($(cat /proc/$pid/comm \
                 2>/dev/null)) of {unit} weighs $weighs, not {weight}\"; exit 1; }}; n=$((n + 1)); \
                 done; echo \"{unit}: its $n processes weigh {weight}, its main process $main \
                 among them\"{}",
                said(unit),
                if unit == BUS_UNIT { STARTS_NONE } else { "" },
            ),
        )
    };
    Expectation {
        breaker,
        id: format!("memory:protected/{unit}"),
        level: Level::Three,
        origin: Origin::defaulted("memory"),
        check: Check::CommandSucceeds {
            argv: shell(&script),
        },
    }
}

/// What the accounts the seat session runs its programs as hold, each by
/// the id the plan gives the account (Q-125): what every login together
/// may, in memory and in swap, and as much protected -- not an account's
/// own quarter. Asked of systemd, which reads the slice's drop-ins whether
/// or not anything of the account runs -- the kernel has the slice only
/// while something does -- and, where the kernel has it, the kernel's own
/// values the same.
fn accounts(config: &Config, seat: SeatSession<'_>, shares: Shares) -> Vec<Expectation> {
    seat.accounts()
        .into_iter()
        .filter_map(|account| {
            let uid = crate::accounts::id_of(&config.users, &account.value)?;
            let unit = format!("user-{uid}.slice");
            let slice = format!("{SLICE}/{unit}");
            let (id, argv) = Scripted::MemorySeat.claim(
                &account.value,
                shell(&format!(
                    "max=$(systemctl show --value -p MemoryMax {unit}) && [ \"$max\" != \
                     infinity ] && {} && {} && swap=$(systemctl show --value -p \
                     MemorySwapMax {unit}) && [ \"$swap\" != infinity ] && {} && {} && \
                     low=$(systemctl show --value -p MemoryLow {unit}) && {} && {} && \
                     {recursive} && {{ [ ! -d {slice} ] || {{ [ \"$(cat {slice}/memory.max)\" \
                     = \"$max\" ] && [ \"$(cat {slice}/memory.swap.max)\" = \"$swap\" ] && [ \
                     \"$(cat {slice}/memory.low)\" = \"$low\" ]; }}; }}",
                    share("$max"),
                    is_share(shares.logins),
                    share("$swap"),
                    is_share(shares.logins_swapped),
                    share("$low"),
                    is_share(shares.logins_protected),
                    recursive = recursive(),
                )),
            );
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
                    outcome: Outcome::Otherwise,
                },
                id,
                level: Level::Three,
                origin: Origin::placed(seat.accounts_field(), account),
                check: Check::CommandSucceeds { argv },
            })
        })
        .collect()
}

/// What each service that must survive is guaranteed, where the services
/// are (Q-229, measurement 0193): asked of the kernel for each one running
/// -- the service that owns the links, `subsystem`'s, only where the
/// machine has networks to run it for.
fn survivors(shares: Shares, subsystem: Subsystem, origin: Origin) -> Option<Expectation> {
    let kept = crate::memory::survivors(subsystem);
    let [first, ..] = kept;
    let each: Vec<String> = kept
        .iter()
        .map(|survivor| {
            let bytes = u64::from(survivor.mebibytes) << 20;
            let running = survivor.unit;
            format!(
                "for u in $(systemctl list-units --plain --no-legend --state=active '{running}' \
                 | cut -d' ' -f1); do cg=$(systemctl show --value -p ControlGroup \"$u\") && [ \
                 -n \"$cg\" ] && [ \"$(cat \"/sys/fs/cgroup$cg/memory.min\")\" = {bytes} ] || \
                 exit 1; done"
            )
        })
        .collect();
    let (id, argv) = Scripted::MemoryServicesSurvivors.claim("", shell(&each.join(" && ")));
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
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    })
}

/// Whether the kernel lays what is kept for a slice on everything in it
/// (`memory_recursiveprot`, which systemd mounts the hierarchy with): the
/// pages are its units', never the slice's own, and without it what is kept
/// for the slice reaches none of them.
fn recursive() -> String {
    format!("grep -q memory_recursiveprot {}", atomos_mounts::MOUNTINFO)
}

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
    let (id, argv) = Scripted::MemoryServicesGuaranteed.claim(
        "",
        shell(&format!(
            "min=$(cat {SERVICES}/memory.min) && [ \"$min\" != 0 ] && {} && {} && {recursive}",
            share("$min"),
            is_share(guaranteed),
            recursive = recursive(),
        )),
    );
    (guaranteed > 0).then(|| Expectation {
        breaker: Breaker::Commands {
            breaks: "systemctl set-property --runtime system.slice MemoryMin=0".to_owned(),
            mends: format!("systemctl set-property --runtime system.slice MemoryMin={guaranteed}%"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        // The kernel's word for what is not reclaimed from the services, and
        // that it reaches every one of them.
        check: Check::CommandSucceeds { argv },
    })
}

/// What every login has (Q-229), each asked from inside one: a session that
/// `runuser -l` opens -- root's way into an account, which needs no
/// set-user-ID program (decision 0325) -- through Debian's sessions, as
/// every login's is.
/// `from` is what the logins' bounds follow from: the seat session, where
/// there is one.
fn logins(shares: Shares, from: &impl Fn() -> Origin) -> Vec<Expectation> {
    let claim = |facet: &str, breaks: String, mends: String, script: String| {
        let (id, argv) = Scripted::MemoryLogins.claim(facet, in_a_login(LOGIN, script));
        Expectation {
            breaker: Breaker::Commands {
                breaks,
                mends,
                outcome: Outcome::Otherwise,
            },
            id,
            level: Level::Three,
            origin: if matches!(facet, "bounded" | "swap" | "protected") {
                from()
            } else {
                Origin::defaulted("memory")
            },
            check: Check::CommandSucceeds { argv },
        }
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
                "low=$(cat {SLICE}/memory.low) && [ \"$low\" != 0 ] && {} && {} && {recursive}",
                share("$low"),
                is_share(shares.logins_protected),
                recursive = recursive(),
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
pub(crate) fn in_a_login(account: &str, script: String) -> Vec<String> {
    vec![
        "runuser".to_owned(),
        "-l".to_owned(),
        "-s".to_owned(),
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        script,
        account.to_owned(),
    ]
}

fn shell(script: &str) -> Vec<String> {
    vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()]
}
