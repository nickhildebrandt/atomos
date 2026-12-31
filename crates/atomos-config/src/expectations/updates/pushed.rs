// SPDX-License-Identifier: Apache-2.0

//! The claims of what takes a pushed version (decision 0098), of a
//! machine of a project with an administrator: the writer and the receiver,
//! each confined as its unit says and as its sandbox finds, the units they
//! need, and where no receiver runs, that nothing listens for a push.
//!
//! - `updates:writer`, for a machine of a project with an administrator,
//!   who can sign a version and push it (decisions 0067 and 0098): the
//!   writer, which alone writes the disk, reaches no network -- a namespace
//!   of its own with nothing in it, and Unix sockets alone, the push's
//!   connection and the time service's -- and no device but its slot's two
//!   partitions. Claimed of
//!   slot A's template, as every instance is the template's.
//! - `updates:writer_unreached`: what runs in the writer's sandbox, as
//!   root, cannot ask systemd anything, nor any other daemon -- its whole
//!   file system holds no socket but the time service's: none of systemd's
//!   or the bus's in `/run`, none of another daemon's beyond it, the
//!   kubelet's under `/var/lib` on a server of a cluster among them, which
//!   a socket's path on a read-only mount would reach as well -- and
//!   `systemctl` reaches no manager. Asked of what reaches, not of what is
//!   configured: an instance of the writer started with its commands
//!   replaced by the asking, its confinement the template's
//!   (decision 0067).
//! - `updates:writer_alone`: nor can it signal any process of the
//!   machine's -- PID 1, which stops, starts and reboots on signals, or
//!   another root process: it is PID 1 of a PID namespace of its own, and
//!   a signal to every process it may signal reaches none. Asked the same
//!   way.
//! - `updates:writer_dev_read_only`: nor write `/dev`, where udev's links
//!   are -- the slots' among them, which every instance of the writer is
//!   allowed its partitions by. Asked the same way, and broken by a drop-in
//!   that takes back the read-only bind over `/dev`.
//! - `updates:writer_clock` (decisions 0098 and 0207, D-20261224-1329-4):
//!   and it reaches, in its sandbox, the time service it asks whether the
//!   clock is set that it judges a manifest's days and its signer's by --
//!   asked over the interface's socket by the service's own waiter
//!   (`atomos-time wait 0`), its first answer -- and hears that it is, or,
//!   where nothing the machine reaches can set the clock, that it is not:
//!   answered either way, never refused. Asked the same way, and broken by
//!   a drop-in that takes its local sockets away again
//!   (`RestrictAddressFamilies=none`), as the writer was confined until
//!   clockjudge (2026-12-31), so that it would refuse every push.
//!   Where the clock is expected set, the time service is asked first, and
//!   a clock not set fails the claim at once: the writer would hear the
//!   same, and its start waits behind the raise of the minimum, which
//!   waits five minutes for the clock.
//!
//!   Each of these four starts an instance of the writer -- the clock's
//!   where its first question let it -- which starts
//!   after the minimum's units and the velocity brake's clock. So they are
//!   claimed after `updates:units`, which waits for the clock to be set
//!   and says where it is not, and after the claims of the minimum, which
//!   wait for its raise; each waits for its start as long as the velocity
//!   brake's clock may take, `WRITER_START`: the instance stopped, should it
//!   not have started by then, and its drop-in taken away all the same.
//! - `updates:by_stick_alone`, for a machine of a project with an
//!   administrator that runs no receiver -- `updates.reachable_from: []`,
//!   no network derived, a class, no vault (decision 0098): nothing
//!   listens for a push -- neither the receiver, the template each of its
//!   sockets starts, nor either slot's socket, nor the report's is a unit
//!   of the machine's -- and the account the receiver runs as is none of
//!   its accounts. Broken by a push socket of the moment under `/run`.
//! - `updates:units`: every unit of the updater's is loaded, and so is
//!   every unit each requires or wants -- one the image does not carry
//!   fails each start of the unit that requires it -- and the time service
//!   says the clock is set, over its interface, as the raise asks it before
//!   it judges a version's day.
//!   The names `systemctl show` says are read as the shell reads them: it
//!   quotes one with a character the shell would read otherwise, as the
//!   slice of a template's instances, `system-atomos\x2dupdate\x2dpush\x2da.slice`,
//!   is. Broken by a drop-in requiring a unit there is none of.
//! - `updates:receiver` (decision 0098): the receiver an administrator's
//!   `atomos publish` reaches runs as its account, with no capability and
//!   none to gain, in a network namespace of its own -- the connection it
//!   serves is the one systemd accepted and handed it -- and opens Unix
//!   sockets alone, the push's and the report's. Claimed of an instance of
//!   its template, as every instance is the template's. Broken by a drop-in
//!   that gives it the machine's network.
//! - `updates:receiver_powerless`, `updates:receiver_unnetworked`,
//!   `updates:receiver_unix_alone` and `updates:receiver_sees_its_sockets`
//!   (the review of 2026-12-16, M3): the same measured, not read -- a shell
//!   in an instance of the receiver's own, started by hand as a oneshot,
//!   finds no capability in effect, its loopback alone, an IPv4 and an
//!   IPv6 socket refused as of a family not supported, and of `/run` the
//!   push sockets and the report's alone. Each broken by a drop-in that
//!   takes back the one setting it holds to.
//! - `updates:receive_reached`: the free slot's writer and the report are
//!   the receiver's alone to reach -- each push socket and the report's are
//!   its account's, read and written by it and nobody else. Broken by a
//!   drop-in that gives the report's socket to root.
//! - `image:receiver_only_on_named_networks` (roadmap M9.61; project-core
//!   §4.6.1, Q-511): the receiver listens on the interfaces of the networks
//!   `updates.reachable_from` names alone
//!   ([`crate::openings::received_on`]) -- exactly those that are there, as
//!   the kernel lists its listening sockets on the receiver's port, each
//!   bound to its interface -- and so never on a network a person joins, a hotel's or a
//!   cafe's, whatever the firewall says. Asked of the kernel, not of the
//!   units: `ss` lists each socket with the interface it is bound to --
//!   that the kernel took the binding (level 2); that it refuses what
//!   arrives on another interface is the kernel's `SO_BINDTODEVICE`,
//!   measured once (roadmap M9.61). Broken by the others moved off the
//!   port and the first bound to no interface, each by a drop-in: alone on
//!   the port, it listens on every one -- the unit's own binding is what
//!   the claim holds, on one network as on three.

use atomos_program_manifest::Device;

use super::{Breaker, Check, Expectation, Level, Origin, Outcome, Scripted};
use crate::schema::update::{
    BRAKE_CLOCK, BRAKE_KEEP, BRAKE_KEEP_TIMER, FALLBACK, FALLBACK_TIMER, FLOOR, HARDWARE, RAISE,
    REBOOT, RECEIVE_ACCOUNT, RECEIVE_PORT, RECEIVER, REPORT_SOCKET, REPORTED_AT, SLOTS,
    TAKE_REFUSED, push_socket, pushed_at, receiver_socket, writer,
};

/// And the writer's: its slot's devices alone -- not the real-time
/// clock's, which systemd allows a unit it gives `ProtectClock=`, left out
/// of the writer's as it reads the kernel's flag on the clock beside the
/// time service's word (decision 0078 as amended 2026-12-31). Local sockets
/// alone to open, in a network namespace of its own: the connection it
/// serves is handed in, and the one it opens asks the time service whether
/// the clock is set (`updates:writer_clock`), its `/run` its own and every
/// tree beyond it where another daemon may listen hidden, as a socket of
/// root's that reached systemd's private one would be an administrator
/// (§12b).
const WRITER_CONFINED: &[&str] = &[
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "DevicePolicy=closed",
];

/// Where the writer's sandbox is asked for sockets: its whole file system
/// but the kernel's own views, `/proc` and `/sys`, whose entries are no
/// socket a path reaches -- `/run` and every tree beyond it, as a socket is
/// reached by its path on a read-only mount too.
const THE_WRITER_S_FILES: &str = "/ -path /proc -prune -o -path /sys -prune -o";

/// What the writer's sandbox is asked, in it: that its file system holds
/// the time service's socket and no other ([`THE_WRITER_S_FILES`]), and
/// that `systemctl` reaches no manager.
fn unreached() -> String {
    format!(
        "{} && ! /usr/bin/systemctl list-units --no-legend >/dev/null 2>&1",
        sees_its_sockets(
            "the writer",
            THE_WRITER_S_FILES,
            &[crate::schema::time::INTERFACE.to_owned()]
        )
    )
}

/// What the writer's sandbox is asked, in it: that it is PID 1 of a PID
/// namespace of its own, and that a signal to every process it may signal
/// -- `kill(-1)`, which spares PID 1, itself there -- reaches none.
const ALONE: &str = "[ $$ = 1 ] && ! kill -s 0 -- -1 2>/dev/null";

/// And that `/dev` is read-only to it, the first that is not said on the
/// unit's error output -- the journal, which a test machine's console shows.
const DEV_READ_ONLY: &str = "for at in /dev /dev/disk; do [ ! -w $at ] || \
     { echo \"$at is writable to the writer\" >&2; exit 1; }; done";

/// And that it asks the time service, in it, whether the clock it judges a
/// manifest's days and its signer's by is set (decisions 0098 and 0207,
/// D-20261224-1329-4) -- over the interface's socket, as the writer asks
/// it, by the service's own waiter, its first answer
/// ([`crate::schema::time::waited`]) -- and hears what is expected: on a
/// machine whose claims the clock is set for, as `updates:units` asks,
/// that it is (0); on one whose clock nothing it reaches can set
/// ([`crate::schema::time::settable`]), that it is not (3) -- what it
/// refuses every push by. Either way answered: 255 is the service not
/// reached, which would fail every push for the sandbox's doing.
fn clock_asked(settable: bool) -> String {
    let (expected, what) = if settable {
        (0, "set")
    } else {
        (crate::schema::time::NOT_YET, "not set")
    };
    format!(
        "{}; said=$?; [ $said = {expected} ] || {{ echo \"the writer asked the time service \
         whether the clock is set and heard status $said, where the clock is {what} \
         ({expected})\" >&2; exit 1; }}",
        crate::schema::time::waited(0)
    )
}

/// What the drop-in a claim asked in the writer's sandbox starts its
/// instance with is named: not as a breaker's, which systemd would read the
/// instance's in place of.
const ASKED_DROP_IN: &str = "atomos-asked";

/// What `updates:units` asks: each of the updater's units, and each unit
/// one of them requires or wants, loaded -- the first that is not said --
/// and the clock set, as the minimum's units wait for it, `waited` -- the
/// command that waits for the time service to say the clock is set,
/// [`crate::schema::time::waited`] -- asked two minutes at most. The names
/// `systemctl show` says are read back by the shell (`eval`), as systemd
/// quotes them for it: a name with a backslash in it, as a template's slice
/// has, is said in double quotes.
fn resolved(waited: &str, settable: bool, listened: &[String]) -> String {
    let units: Vec<String> = listened
        .iter()
        .map(|interface| receiver_socket(interface))
        .chain(
            [
                REPORT_SOCKET,
                FALLBACK_TIMER,
                FALLBACK,
                FLOOR,
                RAISE,
                HARDWARE,
                BRAKE_CLOCK,
                BRAKE_KEEP_TIMER,
                BRAKE_KEEP,
                REBOOT,
            ]
            .map(str::to_owned),
        )
        .chain([RECEIVER.replace("@.", "@claim.")])
        .chain(SLOTS.map(push_socket))
        .chain(SLOTS.map(|slot| writer(slot).replace("@.", "@claim.")))
        .collect();
    // Where nothing the machine reaches can set its clock, nothing is
    // asked: the claims of the minimum hold it to what it does without a
    // clock.
    let clock = if settable {
        format!(
            " {waited} || \
             {{ echo 'the clock was not set within two minutes'; exit 1; }}"
        )
    } else {
        String::new()
    };
    format!(
        "for unit in {}; do \
         eval \"set -- \\\"\\$unit\\\" $(systemctl show -P Requires \"$unit\") \
         $(systemctl show -P Wants \"$unit\")\"; \
         for needed; do \
         state=$(systemctl show -P LoadState \"$needed\"); \
         [ \"$state\" = loaded ] || {{ echo \"$unit needs $needed, which is $state\"; exit 1; }}; \
         done; done;{clock}",
        units.join(" ")
    )
}

/// The claim `updates:units` ([`resolved`]), under a timeout the daemon
/// waits out: broken by a drop-in on the report's socket requiring a unit
/// there is none of.
pub(super) fn units(origin: Origin, settable: bool, listened: &[String]) -> Expectation {
    let (id, argv) = Scripted::UpdatesUnits.claim(
        "",
        vec![
            "timeout".to_owned(),
            "150".to_owned(),
            "bash".to_owned(),
            "-c".to_owned(),
            resolved(&crate::schema::time::waited(120), settable, listened),
        ],
    );
    Expectation {
        breaker: crate::expectations::dropped_in(
            REPORT_SOCKET,
            crate::expectations::Section::Unit,
            "Requires=atomos-update-nothing.service\n",
        ),
        id,
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// The claims of the writer a pushed version is taken by, slot A's standing
/// for both: its unit's confinement, and what a shell in its sandbox finds.
pub(super) fn writer_claims(origin: &Origin, settable: bool) -> Vec<Expectation> {
    let mut out = Vec::new();
    let template = writer("a");
    let instance = template.replace("@.", "@claim.");
    // The grant its unit is written from, read from the same manifest
    // (decision 0323): its own slot's two partitions, by their links.
    let devices: Vec<String> = Device::Slot("a")
        .directives()
        .into_iter()
        .map(|directive| format!("DeviceAllow={directive}"))
        .collect();
    let lines: Vec<&str> = WRITER_CONFINED
        .iter()
        .copied()
        .chain(devices.iter().map(String::as_str))
        .collect();
    out.push(super::confined(
        Scripted::UpdatesWriter,
        (&instance, &template),
        &lines,
        "PrivateNetwork=no\n",
        origin.clone(),
    ));
    let unreached = unreached();
    for (family, instance, script, undone) in [
        (
            Scripted::UpdatesWriterUnreached,
            "claim",
            unreached.as_str(),
            "TemporaryFileSystem=\n",
        ),
        (
            Scripted::UpdatesWriterAlone,
            "alone",
            ALONE,
            "PrivatePIDs=no\n",
        ),
        (
            Scripted::UpdatesWriterDevReadOnly,
            "dev",
            DEV_READ_ONLY,
            "BindReadOnlyPaths=\n",
        ),
    ] {
        out.push(in_the_sandbox(
            family,
            (&the_writer(&template, None), instance, script),
            (taken_back(&template, undone), None),
            origin.clone(),
        ));
    }
    // Where the clock is expected set, an unset one fails the claim at
    // once: where nothing can set it, the writer is asked as it is.
    let ready = settable.then(clock_set_first);
    out.push(in_the_sandbox(
        Scripted::UpdatesWriterClock,
        (
            &the_writer(&template, ready.as_deref()),
            "clock",
            &clock_asked(settable),
        ),
        // Its local sockets taken away again refuse the asking by the
        // unit's filter: its `socket` of the local family answered an error
        // (`RestrictAddressFamilies=none`, systemd's `EAFNOSUPPORT`), as the
        // receiver's of another family is (`UNIX_ALONE_PROVOKES`), declared.
        (
            super::super::refusing_a_call(&template, "RestrictAddressFamilies=none\n", "socket"),
            None,
        ),
        origin.clone(),
    ));
    out
}

/// The breaker of a claim asked in `template`'s sandbox: a drop-in over the
/// template that takes back, as `undone` says, the one setting it holds to.
fn taken_back(template: &str, undone: &str) -> Breaker {
    crate::expectations::dropped_in(template, crate::expectations::Section::Service, undone)
}

/// The refusal `updates:receiver_unix_alone`'s shell provokes: the
/// receiver's filter answering its `socket` of an IPv4 and an IPv6 family
/// an error (`RestrictAddressFamilies=AF_UNIX`, systemd's
/// `EAFNOSUPPORT`), which the kernel records as the filter's `errno`.
const UNIX_ALONE_PROVOKES: &str = "socket";

/// What the receiver is confined by, as `systemctl show` says it: its
/// account, no capability and none to gain, the network systemd handed it
/// alone, and Unix sockets alone to open.
const RECEIVER_CONFINED: &[&str] = &[
    "User=atomos-receive",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "NoNewPrivileges=yes",
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "DevicePolicy=closed",
];

/// What the receiver's sandbox is asked, in it: that no capability is in
/// effect for it -- its account's, and none it was given.
const POWERLESS: &str = "effective=$(grep \"^CapEff:\" /proc/self/status) || exit 1; \
     [ \"${effective##*[[:space:]]}\" = 0000000000000000 ] || \
     { echo \"the receiver runs with capabilities $effective\" >&2; exit 1; }";

/// And that it reaches no network: the namespace it is in holds its
/// loopback alone, as the kernel lists the interfaces of the process's own.
const UNNETWORKED: &str = "names=; { read -r; read -r; while read -r name _; do \
     names=\"$names ${name%%:*}\"; done; } < /proc/self/net/dev; [ \"$names\" = \" lo\" ] || \
     { echo \"the receiver sees the interfaces$names\" >&2; exit 1; }";

/// And that it opens no socket but a Unix one: an IPv4 and an IPv6 socket
/// refused as of a family not supported -- not made, and then refused
/// something else. A datagram's, whose connecting sends nothing: a
/// stream's, allowed, would wait out the handshake its `IPAddressDeny=`
/// drops (measured under QEMU, 2026-12-16), and the instance would still
/// be asking when the claim is asked again, mended.
const UNIX_ALONE: &str = "for at in 127.0.0.1 ::1; do \
     said=$({ exec 3<>/dev/udp/$at/9; } 2>&1); case $said in *\"not supported\"*) ;; \
     *) echo \"the receiver opened a socket to $at: $said\" >&2; exit 1;; esac; done";

/// What `who`'s sandbox is asked, in it, of what `find` walks `under`:
/// that it holds the sockets it reaches, `sockets`, and no other -- the
/// receiver's those it hands a connection to, of `/run`, the writer's the
/// time service's, of its whole file system. Each path is
/// asked whether it is a socket (`[ -S ]`, which follows a mount), not the
/// type its directory lists: a socket shown alone is bound over a file
/// systemd makes in the sandbox's `/run`, which `find -type s` takes for
/// one (`d_type`, readdir(3); found under QEMU, 2026-12-25). Asked in two
/// tasks at once at most -- the shell and `find`, which the command
/// substitution runs in its own place -- of the four the receiver's
/// instance may run (`RECEIVER_TASKS` of atomos-modules): a fork more than
/// its bound is refused, and a pipeline through `sort` and `tr` made five
/// and was answered only as the shell tried again (the router's QEMU run of
/// 2026-12-25: "fork rejected by pids controller"). The rest is the
/// shell's own words, `[` and `case` among them. `[ -S ]` follows a
/// symbolic link, so a link to a socket is asked as the socket; but
/// `/dev/stdin`, `/dev/stdout` and `/dev/stderr` are the asking shell's own
/// streams (`/proc/self/fd`'s), answered a socket where the journal holds
/// them (every QEMU run of clockjudge's first lay, 2027-01-01: "the writer
/// sees the socket /dev/stderr"), which no path connects to: those three
/// alone are passed over, by their names.
fn sees_its_sockets(who: &str, under: &str, sockets: &[String]) -> String {
    format!(
        "found=$(find {under} ! -type d -print 2>/dev/null); seen=0; \
         for path in $found; do \
         case $path in /dev/stdin|/dev/stdout|/dev/stderr) continue ;; esac; \
         [ -S \"$path\" ] || continue; \
         case \" {} \" in *\" $path \"*) seen=$((seen + 1)) ;; \
         *) echo \"{who} sees the socket $path, which is none of its own\" >&2; exit 1 ;; esac; \
         done; [ \"$seen\" = {} ] || {{ echo \"{who} sees $seen of its {} sockets\" >&2; exit 1; }}",
        sockets.join(" "),
        sockets.len(),
        sockets.len()
    )
}

/// What `image:receiver_only_on_named_networks` asks: the interfaces the
/// sockets listening on the receiver's port are bound to, as `ss` lists
/// them (`0.0.0.0%lan:7443`, `*%lan:7443`), are those of `listened` that
/// are there (`/sys/class/net/<name>`) -- each once, in the C locale's
/// order -- and none listens on every interface (`0.0.0.0:7443`,
/// `*:7443`), which is said as such. A socket is bound only while its
/// interface is there (its device's unit, which `BindToDevice=` makes it
/// depend on): on a machine where no profile brings a named network up,
/// nothing listens for it, as REQ-UPDATE-223 asks -- listening "whenever
/// its interface is there" -- and the claim reads that as holding, never
/// as a receiver missing. That a named interface is missing on a machine
/// that should have it is told by the claim that it is up, not here:
/// `networks:up/<network>` of the wire, `networks:pppoe_session/<network>`
/// of a PPPoE network's session, whose device bears the network's name,
/// and `wireguard:up/<network>` of the tunnel beside a wire
/// (`every_interface_the_receiver_is_bound_to_is_claimed_up` in the
/// configuration's tests); without them, a receiver that never listens
/// would pass here as one none of whose interfaces is there.
fn on_named_interfaces(listened: &[String]) -> String {
    let named: Vec<String> = listened
        .iter()
        .map(String::as_str)
        .map(crate::expectations::quoted)
        .collect();
    format!(
        "said=$(ss -Hltn 'sport = :{RECEIVE_PORT}') || exit 1; \
         found=$(printf '%s\\n' \"$said\" | while read -r _ _ _ at _; do \
         [ -n \"$at\" ] || continue; case $at in \
         *%*) on=${{at#*%}}; echo \"${{on%:*}}\";; \
         *) echo \"$at,every-interface\";; esac; done | LC_ALL=C sort | tr '\\n' ' '); \
         wanted=$(for on in {}; do [ ! -e \"/sys/class/net/$on\" ] || echo \"$on\"; done \
         | LC_ALL=C sort | tr '\\n' ' '); \
         [ \"$found\" = \"$wanted\" ] || \
         {{ echo \"the receiver listens on $found; of its interfaces these are there: $wanted\" \
         >&2; exit 1; }}",
        named.join(" ")
    )
}

/// The breaker of `image:receiver_only_on_named_networks`: the receiver on
/// every interface, by its own unit. The sockets on the rest of `listened`
/// are moved off the receiver's port to the one after it by a drop-in
/// each (`ListenStream=` emptied, then that port) and started again over
/// it -- not stopped: each interface's device upholds its socket
/// (`Upholds=`), which started a stopped one again at once, a mask for the
/// moment notwithstanding (the router's breaking run, 2026-12-26), and a
/// drop-in cannot take a dependency away. Then the one on the first is
/// bound to no interface by a drop-in (`BindToDevice=` empty) and started
/// again over it: alone on the port, it listens on every interface. Beside
/// a socket bound to a device on the same port the kernel would refuse it
/// the port (EADDRINUSE, seen on that router), which breaks nothing the
/// claim says. A machine on one network takes the same path, with no
/// socket to move.
///
/// The mend takes every drop-in away and has systemd read the units
/// again, then -- in its EXIT trap, whichever step before it failed --
/// starts every socket again, the first first, since a device's socket is
/// refused the port while the first listens unbound, and holds that each
/// is active. It fails where any step did, or one is not. None where
/// `listened` is empty.
fn unbound_alone(listened: &[String]) -> Option<Breaker> {
    let (first, rest) = listened.split_first()?;
    let unbound = receiver_socket(first);
    let moved: Vec<String> = rest
        .iter()
        .map(String::as_str)
        .map(receiver_socket)
        .collect();
    let quoted = |unit: &String| crate::expectations::quoted(unit);
    let every: Vec<String> = std::iter::once(&unbound)
        .chain(&moved)
        .map(quoted)
        .collect();
    let every = every.join(" ");
    let elsewhere = format!("ListenStream=\nListenStream={}\n", RECEIVE_PORT + 1);
    let broken = |unit: &String, lines: &str| {
        format!(
            "{} && systemctl restart {}",
            crate::expectations::DropIn::new(unit, crate::expectations::BROKEN_DROP_IN)
                .laid(&[(crate::expectations::Section::Socket, lines)]),
            quoted(unit)
        )
    };
    let breaks: Vec<String> = moved
        .iter()
        .map(|unit| broken(unit, &elsewhere))
        .chain([broken(&unbound, "BindToDevice=\n")])
        .collect();
    let files: Vec<String> = std::iter::once(&unbound)
        .chain(&moved)
        .map(|unit| {
            crate::expectations::DropIn::new(unit, crate::expectations::BROKEN_DROP_IN).file()
        })
        .collect();
    Some(Breaker::Commands {
        breaks: breaks.join(" && "),
        mends: format!(
            "failed=0; restarted() {{ for unit in {every}; do systemctl restart \"$unit\" || \
             failed=1; done; for unit in {every}; do systemctl -q is-active \"$unit\" || {{ echo \
             \"$unit is not active\" >&2; failed=1; }}; done; exit $failed; }}; trap restarted \
             EXIT; rm -f {} || failed=1; systemctl daemon-reload || failed=1",
            files.join(" ")
        ),
        outcome: Outcome::Otherwise,
    })
}

/// The claim `image:receiver_only_on_named_networks`
/// ([`on_named_interfaces`]): broken by the receiver bound to no interface
/// alone on the port ([`unbound_alone`]). Level 2: the kernel lists the
/// binding it took. REQ-UPDATE-223, class P (positive): what the receiver
/// listens on, stated whole as the kernel lists it.
pub(super) fn on_named_networks(origin: Origin, listened: &[String]) -> Option<Expectation> {
    let breaker = unbound_alone(listened)?;
    let (id, check) = super::bash(
        Scripted::ImageReceiverOnlyOnNamedNetworks,
        &on_named_interfaces(listened),
    );
    Some(Expectation {
        breaker,
        id,
        level: Level::Two,
        origin,
        check,
    })
}

/// The claims of the receiver ([`RECEIVER`]): its confinement as its unit
/// says it; what a shell in its sandbox finds -- no capability in effect,
/// no network, no socket but a Unix one, and of `/run` the sockets it hands
/// a connection to alone -- each broken by a drop-in that takes back the
/// one setting it holds to; and that those sockets are its alone.
pub(super) fn receiver_claims(origin: &Origin) -> Vec<Expectation> {
    let instance = RECEIVER.replace("@.", "@claim.");
    // A socket's owner is set as it is bound: the socket is bound again,
    // over the drop-in and without it.
    let restarted = format!("systemctl restart {REPORT_SOCKET}");
    let sockets: Vec<String> = SLOTS
        .into_iter()
        .map(pushed_at)
        .chain([REPORTED_AT.to_owned()])
        .collect();
    let seen = sees_its_sockets("the receiver", "/run", &sockets);
    let (reached, theirs_alone) = super::bash(
        Scripted::UpdatesReceiveReached,
        &format!(
            "for at in {}; do said=$(stat -c '%U:%G %a' \"$at\") || exit 1; \
             [ \"$said\" = '{RECEIVE_ACCOUNT}:{RECEIVE_ACCOUNT} 600' ] || \
             {{ echo \"$at is $said\"; exit 1; }}; done",
            sockets.join(" ")
        ),
    );
    let mut out = vec![
        super::confined(
            Scripted::UpdatesReceiver,
            (&instance, RECEIVER),
            RECEIVER_CONFINED,
            "PrivateNetwork=no\n",
            origin.clone(),
        ),
        Expectation {
            breaker: crate::expectations::dropped_in_sections(
                REPORT_SOCKET,
                &[(crate::expectations::Section::Socket, "SocketUser=root\n")],
                Some((&restarted, &restarted)),
            ),
            id: reached,
            level: Level::Two,
            origin: origin.clone(),
            check: theirs_alone,
        },
    ];
    for (family, instance, script, undone, provokes) in [
        (
            Scripted::UpdatesReceiverPowerless,
            "powerless",
            POWERLESS,
            "CapabilityBoundingSet=CAP_NET_RAW\nAmbientCapabilities=CAP_NET_RAW\n",
            None,
        ),
        (
            Scripted::UpdatesReceiverUnnetworked,
            "unnetworked",
            UNNETWORKED,
            "PrivateNetwork=no\n",
            None,
        ),
        (
            Scripted::UpdatesReceiverUnixAlone,
            "unix",
            UNIX_ALONE,
            "RestrictAddressFamilies=\n",
            Some(UNIX_ALONE_PROVOKES),
        ),
        (
            Scripted::UpdatesReceiverSeesItsSockets,
            "sockets",
            &seen,
            "TemporaryFileSystem=\n",
            None,
        ),
    ] {
        out.push(in_the_sandbox(
            family,
            (&THE_RECEIVER, instance, script),
            (taken_back(THE_RECEIVER.template, undone), provokes),
            origin.clone(),
        ));
    }
    out
}

/// What `updates:by_stick_alone` asks: no receiver -- the template every
/// socket of its starts an instance of --, no push socket, no report's,
/// and no account the receiver runs as -- the first that is there, said.
fn listening_for_nothing() -> String {
    let sockets: Vec<String> = SLOTS
        .into_iter()
        .map(push_socket)
        .chain([RECEIVER.replace("@.", "@claim."), REPORT_SOCKET.to_owned()])
        .collect();
    format!(
        "for unit in {}; do \
         [ \"$(systemctl show -P LoadState \"$unit\")\" = not-found ] || \
         {{ echo \"$unit is a unit of this machine\"; exit 1; }}; done; \
         ! getent passwd {RECEIVE_ACCOUNT} >/dev/null || \
         {{ echo \"{RECEIVE_ACCOUNT} is an account of this machine\"; exit 1; }}",
        sockets.join(" ")
    )
}

/// The claim `updates:by_stick_alone` ([`listening_for_nothing`]): broken by
/// slot A's push socket, added where systemd reads units first and taken
/// away again by its mend ([`crate::expectations::AddedUnit`]).
pub(super) fn by_stick_alone(origin: Origin) -> Expectation {
    let socket = push_socket("a");
    let added = crate::expectations::AddedUnit::new(&socket);
    let (id, argv) = Scripted::UpdatesByStickAlone.claim(
        "",
        vec!["bash".to_owned(), "-c".to_owned(), listening_for_nothing()],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{} && systemctl daemon-reload",
                added.laid(&[(
                    crate::expectations::Section::Socket,
                    "ListenStream=/run/atomos-broken-push"
                )])
            ),
            mends: format!("rm {} && systemctl daemon-reload", added.file()),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// A template a claim asks in the sandbox of: what its instance is started
/// as, and how it ends where what it was asked held.
struct Sandboxed<'a> {
    /// The template's file.
    template: &'a str,
    /// What the drop-in that asks says besides its command: how the
    /// instance is started by hand, without the connection systemd hands it.
    started: &'a str,
    /// What what held ends with, as the unit counts a success.
    held: u8,
    /// What its start waits for, where it may wait longer than a claim is
    /// waited for: none for the receiver, which starts after nothing that
    /// waits.
    waits: Option<Waits<'a>>,
}

/// What a start waits for: asked first, the claim failing at once and
/// saying so where the start would wait; and how long the start is waited
/// for all the same, in seconds.
struct Waits<'a> {
    /// What is asked first, ending the script where it does not hold --
    /// nothing, where the start is answered at once whatever it finds.
    ready: Option<&'a str>,
    /// How long the start may wait at most.
    seconds: u32,
}

/// How long a writer's start may wait, in seconds: for the velocity
/// brake's clock, which it starts after -- its three minutes at most of the
/// TPM's tries -- and a minute for the hardware's read beside it. The
/// minimum's units, which wait for the clock, ran at the boot, before the
/// claims.
const WRITER_START: u32 = 240;

/// Slot A's writer, standing for both: a oneshot, what held ending as a
/// refusal does -- a success, which leaves no reason to start the machine
/// again, so that the reboot the writer's success starts is skipped by its
/// condition. What is asked first, `ready`: nothing, where what the claim
/// asks in the sandbox does not depend on the clock.
fn the_writer<'a>(template: &'a str, ready: Option<&'a str>) -> Sandboxed<'a> {
    Sandboxed {
        template,
        started: "StandardInput=null\nStandardOutput=journal\n",
        held: TAKE_REFUSED,
        waits: Some(Waits {
            ready,
            seconds: WRITER_START,
        }),
    }
}

/// What `updates:writer_clock` asks first on a machine whose clock
/// something can set: the time service, once, over its interface, whether
/// the clock is set -- its own command, `atomos-time wait 0` -- the claim
/// failing at once where it does not say so: not synchronised, status 3
/// (`atomos_time::program::NOT_YET`), or not said, status 255, where the
/// service would not say how the clock stands. Asked by the coordinator on
/// 2026-12-26 (roadmap M9.95).
/// The writer it starts would hear the same in its sandbox and fail the
/// claim all the same; but its start waits for the raise of
/// the minimum, which waits five minutes for the clock
/// (`atomos_version_floor::RAISE_CLOCK_PATIENCE`): on a machine whose
/// servers do not answer, that wait held the claim for 114 s of a round's
/// 600 (foldtrain4's starts, 2026-12-26) to learn nothing more.
/// The claim's own words first, and what the wait said after them: the
/// daemon keeps a failure's first 240 characters, and a wait that could not
/// reach the time service says why at length -- its socket and the cause
/// (D-20261224-1329-4) -- which before them left the claim's words past
/// the cut (`made_up`'s run of 2026-12-31).
fn clock_set_first() -> String {
    format!(
        "said=$({} 2>&1) || {{ echo 'the time service does not say that the clock is set, so the \
         writer, which starts after the raise of the minimum that waits for it, would not hear \
         it either: it is not started to be asked' >&2; [ -z \"$said\" ] || printf '%s\\n' \
         \"$said\" >&2; exit 1; }}",
        crate::schema::time::waited(0)
    )
}

/// The receiver: started by hand as a oneshot, so that its start ends
/// when what it was asked did, and says how.
const THE_RECEIVER: Sandboxed<'static> = Sandboxed {
    template: RECEIVER,
    started: "Type=oneshot\nStandardInput=null\nStandardOutput=journal\n",
    held: 0,
    waits: None,
};

/// The claim of `family` that `script` holds in the sandbox of
/// `sandboxed`'s template: an instance of it, `instance` -- each claim's
/// its own -- started with its commands replaced by `script`, run by `bash`
/// in the C locale, a drop-in of the claim's own taken away again, passes
/// where its start succeeds -- where it waits for something, that asked
/// first, and the start waited for as long as it may wait.
/// Broken by `breaker`, a drop-in that takes back what the template is
/// confined by ([`taken_back`]) or one whose filter's refusal it declares;
/// and where its probe is refused on purpose, the call `provokes`, said as
/// the refusal it provokes ([`Check::Provoking`]).
fn in_the_sandbox(
    family: Scripted,
    (sandboxed, instance, script): (&Sandboxed<'_>, &str, &str),
    (breaker, provokes): (Breaker, Option<&str>),
    origin: Origin,
) -> Expectation {
    let Sandboxed {
        template,
        started,
        held,
        waits,
    } = sandboxed;
    let instance = template.replace("@.", &format!("@{instance}."));
    // A plain `systemctl start`, not `service-manager run`
    // ([`crate::expectations::fresh_run`]): the instance is the claim's
    // own, named for it alone, which no timer, socket or other claim
    // starts -- no run begun before its drop-in can be under way or queued
    // for a start to join -- and the start keeps its own bound, stopped
    // where it ran out (exit 124), which the step's deadline would not.
    // The drop-in written as a breaker's is, on the claim's own instance,
    // under a name of its own -- named as the breaker's on the template, it
    // would be read in its place, and the breaker never: started by hand
    // rather than for a connection, it has none to read.
    // What did not hold ends a failure.
    let asked = format!(
        "{started}ExecStart=\nExecStart=/bin/bash -c {}\n",
        // A dollar and a percent sign doubled, as systemd reads one it is
        // not to expand.
        crate::expectations::quoted(
            &format!("export LC_ALL=C; {{ {script}; }} && exit {held}; exit 1")
                .replace('$', "$$")
                .replace('%', "%%")
        )
    );
    let asked_in = crate::expectations::DropIn::new(&instance, ASKED_DROP_IN);
    let (dropped, taken) = (
        asked_in.laid(&[(crate::expectations::Section::Service, &asked)]),
        asked_in.taken(),
    );
    let (id, argv) = family.claim(
        "",
        match waits {
            None => vec![
                "bash".to_owned(),
                "-c".to_owned(),
                format!(
                    "{dropped} && systemctl start {instance}; reached=$?; {taken}; \
                     exit $reached"
                ),
            ],
            // What it waits for asked first; the start bounded by how long
            // it may wait, and the claim by that and half a minute to take
            // the drop-in away after: a start cut short leaves its job
            // queued, stopped before the drop-in goes.
            Some(Waits {
                ready,
                seconds: waited,
            }) => vec![
                "timeout".to_owned(),
                (waited + 30).to_string(),
                "bash".to_owned(),
                "-c".to_owned(),
                format!(
                    "{}{dropped} && timeout {waited} systemctl start {instance}; \
                     reached=$?; [ $reached -ne 124 ] || {{ echo '{instance} did not \
                     start within {waited} seconds' >&2; systemctl stop {instance}; }}; \
                     {taken}; exit $reached",
                    ready.map_or_else(String::new, |ready| format!("{ready}; "))
                ),
            ],
        },
    );
    let asked = Check::CommandSucceeds { argv };
    Expectation {
        breaker,
        id,
        level: Level::Two,
        origin,
        check: match provokes {
            Some(call) => Check::Provoking {
                provoked: super::super::a_filter_s_error(call),
                claim: Box::new(asked),
            },
            None => asked,
        },
    }
}

#[cfg(test)]
mod tests {

    use atomos_brake::class::Class;

    use super::super::tests::{claimed, receiving, unclocked};
    use super::{Breaker, Check, Level, Outcome};

    /// What `updates:by_stick_alone` decides where `systemctl` says each
    /// unit's load state as `loaded` names it and `getent` finds the account
    /// where `account`: whether it holds, and what it said. The claim is run
    /// by the image's `bash`, Debian's pinned (decision 0077); `systemctl`
    /// and `getent` are the test's own stand-ins, first on its `PATH`.
    fn stick_asked(loaded: &str, account: bool) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!("#!/bin/sh\ncase \"$4\" in {loaded}) echo loaded;; *) echo not-found;; esac\n"),
            0o755,
        );
        atomos_testkit::executable::write(
            at.join("getent"),
            format!("#!/bin/sh\nexit {}\n", if account { 0 } else { 2 }),
            0o755,
        );
        let out = atomos_testkit::run::pinned("bash")
            .args(["-c", &super::listening_for_nothing()])
            .env(
                "PATH",
                format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", at.display()),
            )
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    #[test]
    fn a_machine_by_stick_alone_is_claimed_to_listen_for_no_push() {
        let source = "users:\n  - name: nick\n    service: false\nupdates:\n  reachable_from: []\nacknowledge:\n  \
                      - warning: updates-by-stick-alone\n    because: a machine nobody reaches\n";
        let mut config = receiving();
        let pushed: Vec<String> = super::super::derive(&config)
            .into_iter()
            .map(|claim| claim.id)
            .collect();
        assert!(!pushed.contains(&"updates:by_stick_alone".to_owned()));
        assert!(pushed.contains(&"updates:writer".to_owned()));
        let read = crate::project::image("gw.atomos.yaml", source).expect("parses");
        config.updates = read.updates;
        let claims = super::super::derive(&config);
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "updates:slot",
                "updates:blessed",
                "updates:unpinned",
                "updates:by_stick_alone",
                "updates:floor",
                "updates:checks_ordered",
                "updates:checks_fall_back",
                "updates:raise_proves_marked",
                "updates:floor_passed",
                "updates:trial_restarts_by_its_reason",
                "updates:recorded",
                "updates:hardware",
                "updates:hardware_secure_boot",
                "updates:hardware_disks",
                "updates:hardware_memory",
                "updates:hardware_confined"
            ]
            .into_iter()
            .map(str::to_owned)
            .chain(Class::ALL.map(|class| format!("updates:brake_{}", class.word())))
            .chain(["updates:clock_wait_unprivileged".to_owned()])
            .collect::<Vec<_>>()
        );
        let stick = &claims[3];
        assert_eq!(
            (stick.origin.field(), stick.origin.line()),
            ("updates.reachable_from", Some(5))
        );
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = &stick.breaker
        else {
            panic!("{:?}", stick.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert_eq!(
            breaks,
            "printf '%s\\n' '[Socket]\nListenStream=/run/atomos-broken-push' > \
             '/etc/systemd/system/atomos-update-push-a.socket' && systemctl daemon-reload"
        );
        assert_eq!(
            mends,
            "rm '/etc/systemd/system/atomos-update-push-a.socket' && systemctl daemon-reload"
        );
    }

    #[test]
    #[ignore = "an oracle: needs the pinned bash, and the mechanism stage runs it"]
    fn the_stick_claim_holds_where_nothing_listens_for_a_push() {
        assert_eq!(stick_asked("none", false), (true, String::new()));
        assert_eq!(
            stick_asked("atomos-update-report.socket", false),
            (
                false,
                "atomos-update-report.socket is a unit of this machine\n".to_owned()
            )
        );
        assert_eq!(
            stick_asked("none", true),
            (
                false,
                "atomos-receive is an account of this machine\n".to_owned()
            )
        );
    }

    #[test]
    fn a_machine_pushed_to_claims_its_writer_after_what_a_writer_starts_after() {
        let claims = super::super::derive(&receiving());
        // Pushed to and receiving: the writer's claims, which each start a
        // writer, after what a writer starts after -- the minimum's claims,
        // which wait for its raise, and `updates:units`, which waits for
        // the clock to be set, as the minimum's units wait for it.
        assert_eq!(
            claims
                .iter()
                .map(|claim| claim.id.as_str())
                .take(24)
                .collect::<Vec<_>>(),
            [
                "updates:slot",
                "updates:blessed",
                "updates:unpinned",
                "updates:floor",
                "updates:checks_ordered",
                "updates:checks_fall_back",
                "updates:raise_proves_marked",
                "updates:floor_passed",
                "updates:trial_restarts_by_its_reason",
                "updates:recorded",
                "updates:receiver",
                "updates:receive_reached",
                "updates:receiver_powerless",
                "updates:receiver_unnetworked",
                "updates:receiver_unix_alone",
                "updates:receiver_sees_its_sockets",
                "image:receiver_only_on_named_networks",
                "updates:units",
                "updates:anchor_indices",
                "updates:writer",
                "updates:writer_unreached",
                "updates:writer_alone",
                "updates:writer_dev_read_only",
                "updates:writer_clock",
            ]
        );
    }

    /// What `image:receiver_only_on_named_networks` decides where `ss`
    /// lists `listening` -- its lines as `ss -Hltn` writes them, or its
    /// failure where none -- for the interfaces `named`, of which `there`
    /// are on the machine (a directory each under a stand-in of
    /// `/sys/class/net`): whether it holds, and what it said. The claim is
    /// run by the image's `bash`, Debian's pinned (decision 0077); `ss` is
    /// the test's own stand-in, first on its `PATH`.
    fn listening_asked(listening: Option<&str>, named: &[&str], there: &[&str]) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let said = match listening {
            Some(lines) => format!(
                "#!/bin/sh
                 [ \"$1 $2\" = \"-Hltn sport = :7443\" ] || exit 2
                 printf %s '{lines}'
"
            ),
            None => "#!/bin/sh
echo 'Cannot open netlink socket' >&2
exit 1
"
            .to_owned(),
        };
        atomos_testkit::executable::write(at.join("ss"), said, 0o755);
        let net = at.join("net");
        for interface in there {
            std::fs::create_dir_all(net.join(interface)).expect("an interface of the test's own");
        }
        let named: Vec<String> = named.iter().map(|name| (*name).to_owned()).collect();
        let script = super::on_named_interfaces(&named)
            .replace("/sys/class/net", &net.display().to_string());
        let out = atomos_testkit::run::pinned("bash")
            .args(["-c", &script])
            .env(
                "PATH",
                format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", at.display()),
            )
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Verifies: REQ-UPDATE-223.
    ///
    /// Requirement: the receiver listens on the interfaces of the networks
    /// `updates.reachable_from` names alone, whenever each is there -- each
    /// once, none on every interface, none on another -- and nowhere for a
    /// named network whose interface is not there (roadmap M9.61).
    /// Technique: equivalence partitioning of what the kernel lists --
    /// exactly the named, in either family's spelling and either order; one
    /// on every interface; one on an interface nobody named; one named not
    /// listening; one listened on twice; nothing; `ss` failing -- and of
    /// which named interfaces are there: all, some, none. Oracle: the row's
    /// text and ss(8)'s spelling of a socket bound to an interface,
    /// `<address>%<interface>:<port>` (measured on atomos-build10,
    /// 2026-12-25: `0.0.0.0%eth0:47443`, `*%eth0:47444`, `0.0.0.0:47445`),
    /// and the effect run of 2026-12-26: a machine none of whose profiles
    /// brings `admin` up had no socket on 7443.
    #[test]
    #[ignore = "an oracle: needs the pinned bash, sh, sort and tr, and the mechanism stage runs it"]
    fn the_receiver_is_claimed_on_the_named_networks_interfaces_alone() {
        let line = |at: &str| format!("LISTEN 0      4096   {at} *:*\n");
        let both = format!("{}{}", line("*%lan-wg:7443"), line("0.0.0.0%lan:7443"));
        let all = ["lan", "lan-wg"];
        assert_eq!(
            listening_asked(Some(&both), &["lan", "lan-wg"], &all),
            (true, String::new())
        );
        for (listening, said) in [
            (
                format!("{}{}", line("*:7443"), line("0.0.0.0%lan-wg:7443")),
                "*:7443,every-interface lan-wg ",
            ),
            (
                format!("{}{}", line("0.0.0.0:7443"), line("*%lan:7443")),
                "0.0.0.0:7443,every-interface lan ",
            ),
            (
                format!("{both}{}", line("*%hotel:7443")),
                "hotel lan lan-wg ",
            ),
            (line("*%lan:7443"), "lan "),
            (format!("{both}{}", line("*%lan:7443")), "lan lan lan-wg "),
            (String::new(), ""),
        ] {
            assert_eq!(
                listening_asked(Some(&listening), &["lan-wg", "lan"], &all),
                (
                    false,
                    format!(
                        "the receiver listens on {said}; of its interfaces these are there: \
                         lan lan-wg \n"
                    )
                ),
                "{listening}"
            );
        }
        // A named interface not there: nothing listens for it, which holds;
        // one listening for it all the same, or on every interface, does
        // not.
        assert_eq!(
            listening_asked(Some(&line("*%lan:7443")), &["lan", "lan-wg"], &["lan"]),
            (true, String::new())
        );
        assert_eq!(
            listening_asked(Some(""), &["admin"], &[]),
            (true, String::new())
        );
        assert_eq!(
            listening_asked(Some(&line("*:7443")), &["admin"], &[]),
            (
                false,
                "the receiver listens on *:7443,every-interface ; of its interfaces these are \
                 there: \n"
                    .to_owned()
            )
        );
        assert_eq!(
            listening_asked(Some(&both), &["lan", "lan-wg"], &["lan"]),
            (
                false,
                "the receiver listens on lan lan-wg ; of its interfaces these are there: lan \n"
                    .to_owned()
            )
        );
        assert_eq!(
            listening_asked(None, &["lan"], &["lan"]),
            (false, "Cannot open netlink socket\n".to_owned())
        );
    }

    /// Verifies: REQ-UPDATE-223.
    ///
    /// Requirement: a machine pushed to claims its receiver on the named
    /// networks' interfaces, the line of `updates.reachable_from` its
    /// origin, broken by the receiver on every interface by its own unit,
    /// which the row names as the claim's breaker (roadmap M9.61).
    /// Technique: one case of the derivation, its breaker that of one
    /// network; no breaker where nothing is listened on. Oracle: the row's
    /// text.
    #[test]
    fn a_machine_pushed_to_claims_its_receiver_on_the_named_networks_alone() {
        let claims = super::super::derive(&receiving());
        let claim = claimed(&claims, "image:receiver_only_on_named_networks");
        assert_eq!(
            (claim.origin.field(), claim.origin.line()),
            ("updates.reachable_from", Some(2))
        );
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{:?}", claim.check);
        };
        assert_eq!(claim.level, Level::Two);
        assert!(
            argv[2].contains("wanted=$(for on in 'lan'; do [ ! -e \"/sys/class/net/$on\" ]"),
            "{}",
            argv[2]
        );
        // The breaker of a machine on one network: no other socket to
        // stop, its own bound to no interface.
        assert_eq!(
            claim.breaker,
            super::unbound_alone(&["lan".to_owned()]).expect("a breaker")
        );
        assert_eq!(super::unbound_alone(&[]), None);
        // On two, the other's socket moved to the next port before the
        // first is bound to none, and started again after it.
        let Some(Breaker::Commands { breaks, mends, .. }) =
            super::unbound_alone(&["lan".to_owned(), "dmz".to_owned()])
        else {
            panic!("a breaker of commands");
        };
        assert!(
            breaks.starts_with(
                "mkdir -p '/run/systemd/system/atomos-update-receive@dmz.socket.d' && printf %s \
                 '[Socket]\nListenStream=\nListenStream=7444\n'"
            ),
            "{breaks}"
        );
        assert!(
            mends.contains(
                "for unit in 'atomos-update-receive@lan.socket' \
                 'atomos-update-receive@dmz.socket'; do systemctl restart"
            ),
            "{mends}"
        );
    }

    /// What a script of a breaker's came to: how it ended, what it said,
    /// what it asked `systemctl`, and each socket's drop-in after it, if
    /// there.
    type Ran = (Option<i32>, String, String, Vec<Option<String>>);

    /// What the breaker of `image:receiver_only_on_named_networks` does on
    /// a machine whose receiver listens on `listened`, its `systemctl` a
    /// stand-in that fails where it is asked `refused`, and its drop-ins
    /// under a directory of the test's own in place of systemd's: for the
    /// breaking script and then the mending one, how it ended, what it said
    /// and what it asked `systemctl`; and each socket's drop-in after it,
    /// in the order of `listened`, if there. The scripts are run by the
    /// image's `sh`, Debian's pinned (decision 0077); `systemctl` is the
    /// test's own stand-in, first on its `PATH`.
    fn broken_and_mended(listened: &[&str], refused: &str) -> [Ran; 2] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let asked = at.join("asked");
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!(
                "#!/bin/sh\necho \"$*\" >> {}\n[ \"$*\" != '{refused}' ]\n",
                asked.display()
            ),
            0o755,
        );
        let names: Vec<String> = listened.iter().map(|name| (*name).to_owned()).collect();
        let Some(Breaker::Commands { breaks, mends, .. }) = super::unbound_alone(&names) else {
            panic!("a breaker of commands");
        };
        let units = at.join("units");
        [breaks, mends].map(|script| {
            let script = script.replace("/run/systemd/system", &units.display().to_string());
            let out = atomos_testkit::run::pinned("sh")
                .args(["-c", &script])
                .env(
                    "PATH",
                    format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", at.display()),
                )
                .output()
                .expect("sh runs");
            let said = std::fs::read_to_string(&asked).unwrap_or_default();
            std::fs::remove_file(&asked).expect("the stand-in was asked");
            let laid = listened
                .iter()
                .map(|interface| {
                    std::fs::read_to_string(units.join(format!(
                        "atomos-update-receive@{interface}.socket.d/atomos-broken.conf"
                    )))
                    .ok()
                })
                .collect();
            (
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
                said,
                laid,
            )
        })
    }

    /// Verifies: REQ-UPDATE-223.
    ///
    /// Requirement: the claim's breaker makes the receiver listen on every
    /// interface by its own unit -- the other sockets moved off the port,
    /// still active as their devices' `Upholds=` keeps them, the first
    /// bound to none -- on one network as on three, and its mend takes
    /// every drop-in away, starts every socket again, the first first,
    /// whichever step failed, and holds that each is active, failing where
    /// any of it did not hold (roadmap M9.61). Technique: equivalence
    /// partitioning -- one network, three, a restart refused at the first
    /// step and at the last, a socket not active after the mend. Oracle:
    /// systemd.socket(5) (`ListenStream=` emptied resets the list,
    /// `BindToDevice=` empty binds to no interface), systemd.unit(5)
    /// (`Upholds=`; a dependency cannot be reset in a drop-in) and the
    /// router's breaking runs of 2026-12-26: a socket bound to none beside
    /// the bound ones was refused the port, and the bound ones, stopped
    /// and masked for the moment, were started again within 20 ms.
    #[test]
    #[ignore = "an oracle: needs the pinned sh, mkdir, printf and rm, and the mechanism stage runs it"]
    fn the_receiver_is_broken_onto_every_interface_by_its_own_unit_and_mended_whatever_failed() {
        let unbound = Some("[Socket]\nBindToDevice=\n".to_owned());
        let moved = Some("[Socket]\nListenStream=\nListenStream=7444\n".to_owned());
        let socket = |interface: &str| format!("atomos-update-receive@{interface}.socket");
        let (lan, dmz, voice) = (socket("lan"), socket("dmz"), socket("voice"));
        // One network: nothing to move.
        assert_eq!(
            broken_and_mended(&["lan"], ""),
            [
                (
                    Some(0),
                    String::new(),
                    format!("daemon-reload\nrestart {lan}\n"),
                    vec![unbound.clone()]
                ),
                (
                    Some(0),
                    String::new(),
                    format!("daemon-reload\nrestart {lan}\n-q is-active {lan}\n"),
                    vec![None]
                ),
            ]
        );
        // Three: the others moved first, started again after the first.
        let three = ["lan", "dmz", "voice"];
        let gone = vec![None, None, None];
        let broken = format!(
            "daemon-reload\nrestart {dmz}\ndaemon-reload\nrestart {voice}\ndaemon-reload\n\
             restart {lan}\n"
        );
        let mended = format!(
            "daemon-reload\nrestart {lan}\nrestart {dmz}\nrestart {voice}\n-q is-active {lan}\n\
             -q is-active {dmz}\n-q is-active {voice}\n"
        );
        assert_eq!(
            broken_and_mended(&three, ""),
            [
                (
                    Some(0),
                    String::new(),
                    broken.clone(),
                    vec![unbound.clone(), moved.clone(), moved.clone()]
                ),
                (Some(0), String::new(), mended.clone(), gone.clone()),
            ]
        );
        // The first's restart refused, the last step: the breaking fails,
        // and the mend still starts every one, failing.
        assert_eq!(
            broken_and_mended(&three, &format!("restart {lan}")),
            [
                (
                    Some(1),
                    String::new(),
                    broken,
                    vec![unbound, moved.clone(), moved.clone()]
                ),
                (Some(1), String::new(), mended.clone(), gone.clone()),
            ]
        );
        // Refused at the first step, one drop-in laid: the mend takes it
        // away and does all the rest all the same.
        assert_eq!(
            broken_and_mended(&three, &format!("restart {dmz}")),
            [
                (
                    Some(1),
                    String::new(),
                    format!("daemon-reload\nrestart {dmz}\n"),
                    vec![None, moved, None]
                ),
                (Some(1), String::new(), mended.clone(), gone.clone()),
            ]
        );
        // A socket not active after the mend: said, and the mend fails.
        assert_eq!(
            broken_and_mended(&three, &format!("-q is-active {voice}"))[1],
            (Some(1), format!("{voice} is not active\n"), mended, gone)
        );
    }

    #[test]
    fn the_writer_is_claimed_unreached_in_its_own_sandbox() {
        let config = receiving();
        let claims = super::super::derive(&config);
        // What reaches, asked in the writer's own sandbox: started with its
        // commands replaced, and the drop-in taken away whatever came of it.
        let unreached = claimed(&claims, "updates:writer_unreached");
        assert_eq!(unreached.id, "updates:writer_unreached");
        let Check::CommandSucceeds { argv } = &unreached.check else {
            panic!("{:?}", unreached.check);
        };
        // Waited for as long as its start waits for the velocity brake's
        // clock at most, and half a minute to take the drop-in away after.
        assert_eq!(argv[..4], ["timeout", "270", "bash", "-c"]);
        assert_eq!(super::WRITER_START + 30, 270);
        let script = &argv[4];
        // Nothing asked first: the writer's start waits for no clock.
        assert!(
            script.starts_with(
                "mkdir -p '/run/systemd/system/atomos-update-push-a@claim.service.d' && printf %s "
            ),
            "{script}"
        );
        // Started by hand, with no connection to read or answer on.
        assert!(
            script.contains("StandardInput=null\nStandardOutput=journal\nExecStart=\n"),
            "{script}"
        );
        // Each dollar doubled, as systemd reads one it is not to expand;
        // what held ends as a refusal does, which reboots nothing.
        assert!(
            script.contains(
                "found=$$(find / -path /proc -prune -o -path /sys -prune -o ! -type d -print \
                 2>/dev/null); seen=0; for path in $$found; do case $$path in \
                 /dev/stdin|/dev/stdout|/dev/stderr) continue ;; esac; [ -S \"$$path\" ] || \
                 continue; case \" /run/atomos-time/de.ts13.atomos.Time \" in \
                 *\" $$path \"*) seen=$$((seen + 1)) ;; *) echo \"the writer sees the socket \
                 $$path, which is none of its own\" >&2; exit 1 ;; esac; done; [ \"$$seen\" = 1 ] \
                 || { echo \"the writer sees $$seen of its 1 sockets\" >&2; exit 1; } && ! \
                 /usr/bin/systemctl list-units"
            ),
            "{script}"
        );
        assert!(script.contains("; } && exit 3; exit 1"), "{script}");
        assert!(
            script.ends_with(
                "timeout 240 systemctl start atomos-update-push-a@claim.service; reached=$?; \
                 [ $reached -ne 124 ] || { echo 'atomos-update-push-a@claim.service did not \
                 start within 240 seconds' >&2; systemctl stop \
                 atomos-update-push-a@claim.service; }; rm \
                 '/run/systemd/system/atomos-update-push-a@claim.service.d/atomos-asked.conf' \
                 && systemctl daemon-reload; exit $reached"
            ),
            "{script}"
        );
        // Not named as the breaker's drop-in on the template: systemd reads
        // the instance's alone of two named alike, and the breaker, unread,
        // broke nothing (the QEMU boot of 2026-12-16).
        assert!(!script.contains("atomos-broken.conf"), "{script}");
        let Breaker::Commands {
            breaks, outcome, ..
        } = &unreached.breaker
        else {
            panic!("{:?}", unreached.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert!(breaks.contains("TemporaryFileSystem=\n"), "{breaks}");
        assert!(
            breaks.starts_with("mkdir -p '/run/systemd/system/atomos-update-push-a@.service.d'"),
            "{breaks}"
        );
    }

    /// What `updates:units` says on a machine whose `systemctl` says what
    /// systemd 257 says -- each writer's instance requiring its template's
    /// slice, a name with backslashes, which it quotes for the shell -- and
    /// knows the units `loaded` alone: whether it held, and what it said.
    /// The claim is run by the image's `bash`, and the stand-ins by its
    /// `sh` and `grep`, Debian's pinned (decision 0077).
    fn units_asked(loaded: &[&str]) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let known = at.join("loaded");
        std::fs::write(&known, loaded.join("\n") + "\n").expect("written");
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!(
                "#!/bin/sh\n\
                 [ \"$1 $2\" = 'show -P' ] || exit 2\n\
                 case $3 in\n\
                 Requires) case $4 in\n\
                 atomos-update-push-a@*) echo '\"system-atomos\\\\x2dupdate\\\\x2dpush\\\\x2da.slice\" \
                 sysinit.target';;\n\
                 *) echo sysinit.target;;\n\
                 esac;;\n\
                 Wants) echo;;\n\
                 LoadState) if grep -qxF -- \"$4\" {known}; then echo loaded; \
                 else echo not-found; fi;;\n\
                 *) exit 2;;\n\
                 esac\n",
                known = known.display()
            ),
            0o755,
        );
        let waiter = at.join("atomos-time");
        atomos_testkit::executable::write(&waiter, "#!/bin/sh\nexit 0\n", 0o755);
        let path = format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", at.display());
        let out = atomos_testkit::run::pinned("bash")
            .args([
                "-c",
                &super::resolved(
                    &format!("{} wait 120", waiter.display()),
                    true,
                    &["lan".to_owned()],
                ),
            ])
            .env("PATH", path)
            .output()
            .expect("bash runs");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    }

    #[test]
    #[ignore = "an oracle: needs the pinned bash, sh and grep, and the mechanism stage runs it"]
    fn the_units_claim_reads_a_quoted_name_as_the_unit_it_names() {
        // Every unit there, the slice among them, which systemd quotes:
        // holds -- read word by word, its quotes and doubled backslashes
        // were taken for the name, which no unit has (stage 3 at 0ee0371e).
        let mut loaded = vec![
            "atomos-update-receive@lan.socket",
            "atomos-update-receive@claim.service",
            "atomos-update-report.socket",
            "atomos-update-fallback.timer",
            "atomos-update-fallback.service",
            "atomos-update-floor.service",
            "atomos-update-raise.service",
            "atomos-update-hardware.service",
            "atomos-update-brake-clock.service",
            "atomos-update-brake-keep.timer",
            "atomos-update-brake-keep.service",
            "atomos-update-reboot.service",
            "atomos-update-push-a.socket",
            "atomos-update-push-b.socket",
            "atomos-update-push-a@claim.service",
            "atomos-update-push-b@claim.service",
            "sysinit.target",
            "system-atomos\\x2dupdate\\x2dpush\\x2da.slice",
        ];
        assert_eq!(units_asked(&loaded), (true, String::new()));
        // The slice gone: fails, and says which unit needs which.
        loaded.pop();
        let (held, said) = units_asked(&loaded);
        assert!(!held, "{said}");
        assert_eq!(
            said,
            "atomos-update-push-a@claim.service needs \
             system-atomos\\x2dupdate\\x2dpush\\x2da.slice, which is not-found\n"
        );
    }

    #[test]
    fn the_writer_is_claimed_alone_and_dev_read_only_in_its_own_sandbox() {
        let config = receiving();
        let claims = super::super::derive(&config);
        // Alone in its PID namespace, /dev read-only, and the clock asked:
        // each asked in an instance of its own, each broken by taking back
        // what holds it.
        for (claim, id, instance, asked, undone) in [
            (
                claimed(&claims, "updates:writer_alone"),
                "updates:writer_alone",
                "alone",
                "[ $$$$ = 1 ] && ! kill -s 0 -- -1 2>/dev/null",
                "PrivatePIDs=no\n",
            ),
            (
                claimed(&claims, "updates:writer_dev_read_only"),
                "updates:writer_dev_read_only",
                "dev",
                "for at in /dev /dev/disk; do [ ! -w $$at ] || { echo \"$$at is writable to the \
                 writer\" >&2; exit 1; }; done",
                "BindReadOnlyPaths=\n",
            ),
            (
                claimed(&claims, "updates:writer_clock"),
                "updates:writer_clock",
                "clock",
                "/usr/lib/atomos/atomos-time wait 0; said=$$?; [ $$said = 0 ] || { echo \"the \
                 writer asked the time service whether the clock is set and heard status $$said, \
                 where the clock is set (0)\" >&2; exit 1; }",
                "RestrictAddressFamilies=none\n",
            ),
        ] {
            assert_eq!(claim.id, id);
            let Check::CommandSucceeds { argv } = &claim.check else {
                panic!("{:?}", claim.check);
            };
            assert_eq!(argv[..2], ["timeout", "270"]);
            assert!(
                argv[4].contains(&format!("atomos-update-push-a@{instance}.service.d")),
                "{}",
                argv[4]
            );
            assert!(argv[4].contains(asked), "{}", argv[4]);
            assert!(
                argv[4].contains(&format!(
                    "timeout 240 systemctl start atomos-update-push-a@{instance}.service;"
                )),
                "{}",
                argv[4]
            );
            let (Breaker::Commands {
                breaks, outcome, ..
            }
            | Breaker::Refusing {
                breaks, outcome, ..
            }) = &claim.breaker
            else {
                panic!("{:?}", claim.breaker);
            };
            assert_eq!(*outcome, Outcome::Otherwise);
            assert!(breaks.contains(undone), "{breaks}");
        }
        // Every unit of the updater's, and what each needs, loaded; and
        // the writer's question of the clock answered, under a timeout the
        // daemon waits out.
        // The minimum the TPM holds, the day of the version that runs,
        // broken by a version of the day before the epoch bound over the
        // image's os-release.
        let floor = claimed(&claims, "updates:floor");
        assert_eq!(floor.id, "updates:floor");
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = &floor.breaker
        else {
            panic!("{:?}", floor.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert!(
            breaks.contains("IMAGE_VERSION=20251231t0000z")
                && breaks
                    .contains("mount --bind /run/atomos-broken-os-release /usr/lib/os-release"),
            "{breaks}"
        );
        assert!(mends.starts_with("umount /usr/lib/os-release"), "{mends}");
        // Every check of the boot's assessment ordered before the target,
        // broken by a requirement of a unit that orders nothing by itself.
        let ordered = claimed(&claims, "updates:checks_ordered");
        assert_eq!(ordered.id, "updates:checks_ordered");
        let Check::CommandSucceeds { argv } = &ordered.check else {
            panic!("{:?}", ordered.check);
        };
        assert_eq!(argv[..4], ["timeout", "30", "bash", "-c"]);
        let Breaker::Commands {
            breaks, outcome, ..
        } = &ordered.breaker
        else {
            panic!("{:?}", ordered.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert!(
            breaks.contains("boot-complete.target.d")
                && breaks.contains("Requires=systemd-journald.service"),
            "{breaks}"
        );
    }

    #[test]
    fn a_writer_whose_clock_nothing_can_set_is_claimed_to_hear_it_unset() {
        // Its claims ask nothing of the clock first, as the writer waits for
        // none; and the writer asks the time service and hears no clock set
        // -- every push refused (decision 0098). Broken as on any machine:
        // with no local socket to open it hears no answer at all.
        let claims = super::super::derive(&unclocked());
        for id in [
            "updates:writer_unreached",
            "updates:writer_alone",
            "updates:writer_dev_read_only",
            "updates:writer_clock",
        ] {
            let Check::CommandSucceeds { argv } = &claimed(&claims, id).check else {
                panic!("{id}");
            };
            assert_eq!(argv[..2], ["timeout", "270"], "{id}");
            assert!(
                argv[4].starts_with("mkdir -p '/run/systemd/system/"),
                "{id}: {}",
                argv[4]
            );
            assert_eq!(
                argv[4].contains("atomos-time wait 0"),
                id == "updates:writer_clock",
                "{id}: {}",
                argv[4]
            );
        }
        let clock = claimed(&claims, "updates:writer_clock");
        let Check::CommandSucceeds { argv } = &clock.check else {
            panic!("a command");
        };
        assert!(
            argv[4].contains(&super::clock_asked(false).replace('$', "$$"))
                && argv[4].contains("[ $$said = 3 ]"),
            "{}",
            argv[4]
        );
        let Breaker::Refusing {
            breaks,
            outcome,
            provoked,
            ..
        } = &clock.breaker
        else {
            panic!("{:?}", clock.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert!(
            breaks.contains("RestrictAddressFamilies=none\n"),
            "{breaks}"
        );
        assert_eq!(provoked.fields(), ["seccomp", "errno", "socket"]);
    }

    #[test]
    #[ignore = "an oracle: needs the pinned bash, and the mechanism stage runs it"]
    fn the_writer_s_question_of_the_clock_holds_where_its_answer_is_the_one_expected() {
        // What the writer's sandbox is asked, the time service's waiter a
        // stand-in of the test's own that ends `status`: set, not set, and
        // the service not reached, on a machine whose clock something can
        // set and on one whose clock nothing can. Technique: decision table
        // over the three answers and the two machines. Oracle: decision
        // 0098 -- the clock set where it can be, unset where it cannot, and
        // a service not reached never taken for either.
        let asked = |settable: bool, status: u8| {
            let at = tempfile::tempdir().expect("a directory of the test's own");
            let program = at.path().join("atomos-time");
            atomos_testkit::executable::write(
                &program,
                format!("#!/bin/sh\nexit {status}\n"),
                0o755,
            );
            let out = atomos_testkit::run::pinned("bash")
                .args([
                    "-c",
                    &super::clock_asked(settable)
                        .replace(crate::schema::time::PROGRAM, &program.display().to_string()),
                ])
                .output()
                .expect("bash runs");
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        assert_eq!(asked(true, 0), (true, String::new()));
        assert_eq!(asked(false, 3), (true, String::new()));
        for (settable, status, what, expected) in [
            (true, 3, "set", 0),
            (true, 1, "set", 0),
            (false, 0, "not set", 3),
            (false, 1, "not set", 3),
        ] {
            assert_eq!(
                asked(settable, status),
                (
                    false,
                    format!(
                        "the writer asked the time service whether the clock is set and heard \
                         status {status}, where the clock is {what} ({expected})\n"
                    )
                ),
                "{settable} {status}"
            );
        }
    }

    #[test]
    #[ignore = "an oracle: needs the pinned bash, and the mechanism stage runs it"]
    fn an_unset_clock_fails_the_writer_s_clock_claim_before_the_writer_is_started() {
        // What `updates:writer_clock` asks first where the clock is
        // expected set, the time service's command a stand-in of the test's
        // own that ends `status`. Technique: equivalence partitioning over
        // its three answers. Oracle: roadmap M9.95, as the coordinator
        // asked it on 2026-12-26 -- a clock not set fails the claim at once,
        // said, as the writer would hear it; a clock set asks the writer as
        // before.
        let asked = |status: u8| {
            let at = tempfile::tempdir().expect("a directory of the test's own");
            let program = at.path().join("atomos-time");
            atomos_testkit::executable::write(
                &program,
                format!("#!/bin/sh\nexit {status}\n"),
                0o755,
            );
            let out = atomos_testkit::run::pinned("bash")
                .args([
                    "-c",
                    &format!(
                        "{}; echo asked",
                        super::clock_set_first()
                            .replace(crate::schema::time::PROGRAM, &program.display().to_string())
                    ),
                ])
                .output()
                .expect("bash runs");
            (
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        assert_eq!(asked(0), (Some(0), "asked\n".to_owned(), String::new()));
        for status in [3, 1] {
            assert_eq!(
                asked(status),
                (
                    Some(1),
                    String::new(),
                    "the time service does not say that the clock is set, so the writer, which starts \
                     after the raise of the minimum that waits for it, would not hear it either: \
                     it is not started to be asked\n"
                        .to_owned()
                ),
                "{status}"
            );
        }
    }

    #[test]
    fn the_writer_s_clock_is_asked_first_where_it_is_expected_set_and_nothing_else_is() {
        // Requirement: roadmap M9.95, as the coordinator asked it on
        // 2026-12-26 -- on a machine
        // whose clock something can set, `updates:writer_clock` asks the
        // time service first and fails at once where the clock is not set,
        // rather than wait for the writer's start behind the raise's five
        // minutes for the clock; the writer's other claims, whose answers
        // do not depend on the clock, start it as before. Technique:
        // specification-based, each claim's script's start. Oracle: the
        // first question's own oracle above.
        let claims = super::super::derive(&receiving());
        for id in [
            "updates:writer_unreached",
            "updates:writer_alone",
            "updates:writer_dev_read_only",
        ] {
            let Check::CommandSucceeds { argv } = &claimed(&claims, id).check else {
                panic!("{id}");
            };
            assert!(
                argv[4].starts_with("mkdir -p '/run/systemd/system/"),
                "{id}: {}",
                argv[4]
            );
        }
        let Check::CommandSucceeds { argv } = &claimed(&claims, "updates:writer_clock").check
        else {
            panic!("a command");
        };
        assert_eq!(argv[..2], ["timeout", "270"]);
        assert!(
            argv[4].starts_with(&format!(
                "{}; mkdir -p '/run/systemd/system/atomos-update-push-a@clock.service.d'",
                super::clock_set_first()
            )),
            "{}",
            argv[4]
        );
    }

    #[test]
    fn every_unit_of_the_updater_s_and_what_it_needs_is_claimed_loaded() {
        let config = receiving();
        let claims = super::super::derive(&config);
        let units = claimed(&claims, "updates:units");
        assert_eq!(units.id, "updates:units");
        let Check::CommandSucceeds { argv } = &units.check else {
            panic!("{:?}", units.check);
        };
        assert_eq!(argv[..4], ["timeout", "150", "bash", "-c"]);
        assert!(
            argv[4].starts_with(
                "for unit in atomos-update-receive@lan.socket atomos-update-report.socket \
                 atomos-update-fallback.timer atomos-update-fallback.service \
                 atomos-update-floor.service atomos-update-raise.service \
                 atomos-update-hardware.service atomos-update-brake-clock.service \
                 atomos-update-brake-keep.timer atomos-update-brake-keep.service \
                 atomos-update-reboot.service atomos-update-receive@claim.service \
                 atomos-update-push-a.socket atomos-update-push-b.socket \
                 atomos-update-push-a@claim.service atomos-update-push-b@claim.service; do "
            ),
            "{}",
            argv[4]
        );
        // A name systemd quotes for the shell read back by the shell, as it
        // is (the oracle above).
        assert!(
            argv[4].contains("do eval \"set -- \\\"\\$unit\\\" $(systemctl show -P Requires "),
            "{}",
            argv[4]
        );
        assert!(
            argv[4].ends_with(
                "done; done; /usr/lib/atomos/atomos-time wait 120 || { echo 'the clock was not \
                 set within two minutes'; exit 1; }"
            ),
            "{}",
            argv[4]
        );
        // Where nothing can set the clock, nothing is asked of it: the
        // minimum's claims hold the machine to what it does without one.
        let unclocked = super::super::derive(&unclocked());
        let Check::CommandSucceeds { argv } = &claimed(&unclocked, "updates:units").check else {
            panic!("a command");
        };
        assert!(
            argv[4].ends_with("done; done;") && !argv[4].contains("atomos-time"),
            "{}",
            argv[4]
        );
        let Breaker::Commands {
            breaks, outcome, ..
        } = &units.breaker
        else {
            panic!("{:?}", units.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert!(
            breaks.contains("atomos-update-report.socket.d")
                && breaks.contains("Requires=atomos-update-nothing.service"),
            "{breaks}"
        );
    }

    #[test]
    fn the_receiver_is_claimed_confined_and_the_sockets_it_hands_on_to_its_alone() {
        let claims = super::super::derive(&receiving());
        let receiver = claimed(&claims, "updates:receiver");
        assert_eq!(receiver.id, "updates:receiver");
        assert_eq!(receiver.origin.field(), "administrators");
        let Check::CommandSucceeds { argv } = &receiver.check else {
            panic!("{:?}", receiver.check);
        };
        assert!(
            argv[2].contains(" atomos-update-receive@claim.service | sort"),
            "{}",
            argv[2]
        );
        for line in super::RECEIVER_CONFINED {
            assert!(argv[2].contains(line), "{line}: {}", argv[2]);
        }
        let Breaker::Commands {
            breaks, outcome, ..
        } = &receiver.breaker
        else {
            panic!("{:?}", receiver.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert!(
            breaks.starts_with("mkdir -p '/run/systemd/system/atomos-update-receive@.service.d'")
                && breaks.contains("PrivateNetwork=no\n"),
            "{breaks}"
        );
        let reached = claimed(&claims, "updates:receive_reached");
        assert_eq!(reached.id, "updates:receive_reached");
        let Check::CommandSucceeds { argv } = &reached.check else {
            panic!("{:?}", reached.check);
        };
        assert!(
            argv[2].contains(
                "for at in /run/atomos-update/push-a /run/atomos-update/push-b \
                 /run/atomos-update/report; do "
            ),
            "{}",
            argv[2]
        );
        let Breaker::Commands {
            breaks,
            mends,
            outcome,
        } = &reached.breaker
        else {
            panic!("{:?}", reached.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert!(
            breaks.contains("atomos-update-report.socket.d")
                && breaks.contains("SocketUser=root\n")
                && breaks.ends_with("systemctl restart atomos-update-report.socket"),
            "{breaks}"
        );
        assert!(
            mends.ends_with("systemctl restart atomos-update-report.socket"),
            "{mends}"
        );
    }

    /// What `updates:receive_reached` says where `stat` says `said` of
    /// each socket: whether it held, and what it said. The claim is run by
    /// the image's `bash`, Debian's pinned (decision 0077); `stat` is the
    /// test's own stand-in, first on its `PATH`.
    fn reached_asked(said: &str) -> (bool, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        atomos_testkit::executable::write(
            at.join("stat"),
            format!(
                "#!/bin/sh
echo '{said}'
"
            ),
            0o755,
        );
        let claims = super::super::derive(&receiving());
        let Check::CommandSucceeds { argv } = &claimed(&claims, "updates:receive_reached").check
        else {
            panic!("{:?}", claimed(&claims, "updates:receive_reached").check);
        };
        let out = atomos_testkit::run::pinned(&argv[0])
            .args(&argv[1..])
            .env(
                "PATH",
                format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", at.display()),
            )
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// What `updates:writer_unreached` asks of `config`'s machine, whose
    /// `systemctl` starts an instance in `start` seconds, ending `ended`:
    /// its drop-ins under a directory of the test's own in place of
    /// systemd's, and the start waited for a second in place of
    /// [`super::WRITER_START`]. How the claim ended, what it said, what it
    /// asked `systemctl`, and whether its drop-in is still there. The claim
    /// is run by the image's `bash`, with the image's `timeout` and tools,
    /// Debian's pinned (decision 0077); `systemctl` is the test's own
    /// stand-in.
    fn writer_started_on(
        config: &crate::schema::Config,
        start: u32,
        ended: u8,
    ) -> (Option<i32>, String, String, bool) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let asked = at.join("asked");
        atomos_testkit::executable::write(
            at.join("systemctl"),
            format!(
                "#!/bin/sh\necho \"$*\" >> {}\n\
                 [ \"$1\" = start ] || exit 0\nsleep {start}\nexit {ended}\n",
                asked.display()
            ),
            0o755,
        );
        let claims = super::super::derive(config);
        let Check::CommandSucceeds { argv } = &claimed(&claims, "updates:writer_unreached").check
        else {
            panic!("a command");
        };
        let script = argv[4]
            .replace(
                "/run/systemd/system",
                &at.join("units").display().to_string(),
            )
            .replace(&super::WRITER_START.to_string(), "1");
        let out = atomos_testkit::run::pinned("bash")
            .args(["-c", &script])
            .env(
                "PATH",
                format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", at.display()),
            )
            .output()
            .expect("bash runs");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            std::fs::read_to_string(&asked).unwrap_or_default(),
            at.join("units/atomos-update-push-a@claim.service.d/atomos-asked.conf")
                .exists(),
        )
    }

    #[test]
    #[ignore = "an oracle: needs the pinned bash, timeout, sleep, mkdir, printf and rm, and the mechanism stage runs it"]
    fn a_writer_s_start_is_waited_for_as_long_as_it_may_wait_and_its_drop_in_goes_whatever_came_of_it()
     {
        let instance = "atomos-update-push-a@claim.service";
        let writer_started = |start, ended| writer_started_on(&receiving(), start, ended);
        // Started at once: what the start ended with, the drop-in gone.
        assert_eq!(
            writer_started(0, 0),
            (
                Some(0),
                String::new(),
                format!("daemon-reload\nstart {instance}\ndaemon-reload\n"),
                false
            )
        );
        assert_eq!(
            writer_started(0, 1),
            (
                Some(1),
                String::new(),
                format!("daemon-reload\nstart {instance}\ndaemon-reload\n"),
                false
            )
        );
        // Not started within its time: said, its job stopped, and the
        // drop-in gone all the same.
        assert_eq!(
            writer_started(5, 0),
            (
                Some(124),
                format!("{instance} did not start within 1 seconds\n"),
                format!("daemon-reload\nstart {instance}\nstop {instance}\ndaemon-reload\n"),
                false
            )
        );
        // Where nothing can set the clock, the same: nothing is asked
        // first, and the writer is started.
        assert_eq!(
            writer_started_on(&unclocked(), 0, 0),
            (
                Some(0),
                String::new(),
                format!("daemon-reload\nstart {instance}\ndaemon-reload\n"),
                false
            )
        );
    }

    #[test]
    fn the_receiver_is_claimed_powerless_unnetworked_and_unix_alone_in_its_own_sandbox() {
        let claims = super::super::derive(&receiving());
        for (claim, id, instance, undone) in [
            (
                claimed(&claims, "updates:receiver_powerless"),
                "updates:receiver_powerless",
                "powerless",
                "CapabilityBoundingSet=CAP_NET_RAW\nAmbientCapabilities=CAP_NET_RAW\n",
            ),
            (
                claimed(&claims, "updates:receiver_unnetworked"),
                "updates:receiver_unnetworked",
                "unnetworked",
                "PrivateNetwork=no\n",
            ),
            (
                claimed(&claims, "updates:receiver_unix_alone"),
                "updates:receiver_unix_alone",
                "unix",
                "RestrictAddressFamilies=\n",
            ),
            (
                claimed(&claims, "updates:receiver_sees_its_sockets"),
                "updates:receiver_sees_its_sockets",
                "sockets",
                "TemporaryFileSystem=\n",
            ),
        ] {
            assert_eq!(claim.id, id);
            assert_eq!(claim.origin.field(), "administrators");
            // The shell refused its sockets declares the refusal, the
            // others none (the coordinator's ruling of 2026-12-29).
            let asked = match &claim.check {
                Check::Provoking { provoked, claim } if id == "updates:receiver_unix_alone" => {
                    assert_eq!(provoked.fields(), ["seccomp", "errno", "socket"]);
                    &**claim
                }
                other => other,
            };
            let Check::CommandSucceeds { argv } = asked else {
                panic!("{id}: {asked:?}");
            };
            // Waited for as a claim is: its start waits for nothing.
            assert_eq!(argv[..2], ["bash", "-c"]);
            // Its own instance, started by hand as a oneshot whose start
            // ends with what it was asked, held ending 0; its percent signs
            // and dollars doubled for systemd; its drop-in named apart from
            // the breaker's, and taken away whatever came of it.
            let drop_in = format!("/run/systemd/system/atomos-update-receive@{instance}.service.d");
            for asked in [
                format!("mkdir -p '{drop_in}'"),
                "Type=oneshot\nStandardInput=null\nStandardOutput=journal\nExecStart=\n\
                 ExecStart=/bin/bash -c "
                    .to_owned(),
                "export LC_ALL=C; { ".to_owned(),
                "&& exit 0; exit 1".to_owned(),
                format!("systemctl start atomos-update-receive@{instance}.service; reached=$?"),
                format!("rm '{drop_in}/atomos-asked.conf'"),
            ] {
                assert!(argv[2].contains(&asked), "{asked}: {}", argv[2]);
            }
            let Breaker::Commands {
                breaks, outcome, ..
            } = &claim.breaker
            else {
                panic!("{:?}", claim.breaker);
            };
            assert_eq!(*outcome, Outcome::Otherwise);
            assert!(
                breaks
                    .starts_with("mkdir -p '/run/systemd/system/atomos-update-receive@.service.d'")
                    && breaks.contains(undone)
                    && breaks.contains("atomos-broken.conf"),
                "{breaks}"
            );
        }
        let Check::CommandSucceeds { argv } =
            &claimed(&claims, "updates:receiver_unnetworked").check
        else {
            panic!(
                "{:?}",
                claimed(&claims, "updates:receiver_unnetworked").check
            );
        };
        assert!(argv[2].contains("${name%%%%:*}"), "{}", argv[2]);
        let Check::CommandSucceeds { argv } =
            &claimed(&claims, "updates:receiver_sees_its_sockets").check
        else {
            panic!(
                "{:?}",
                claimed(&claims, "updates:receiver_sees_its_sockets").check
            );
        };
        assert!(
            argv[2].contains(
                "case \" /run/atomos-update/push-a /run/atomos-update/push-b \
                 /run/atomos-update/report \" in"
            ) && argv[2].contains("[ \"$$seen\" = 3 ]"),
            "{}",
            argv[2]
        );
    }

    /// What `script` -- one a claim asks in the receiver's sandbox -- says
    /// run by the image's `bash` here, under `wrapper` where there is one:
    /// whether it held, and what it said. The wrapper, the shell and every
    /// tool the script runs are the image's, Debian's pinned (decision
    /// 0077).
    fn asked_here(script: &str, wrapper: &[&str]) -> (bool, String) {
        let mut argv: Vec<&str> = wrapper.to_vec();
        argv.extend(["bash", "-c", script]);
        let out = atomos_testkit::run::pinned(argv[0])
            .args(&argv[1..])
            .env("LC_ALL", "C")
            .output()
            .expect("bash runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    #[test]
    #[ignore = "an oracle: needs the pinned bash, grep, find, sort, tr, unshare, mount and ip, and the mechanism stage runs it"]
    fn the_receiver_s_sandbox_claims_hold_in_such_a_sandbox_and_bite_outside_it() {
        // A process of an account's with no capability: powerless.
        assert_eq!(asked_here(super::POWERLESS, &[]), (true, String::new()));
        // In a network namespace of its own, its loopback alone; in one
        // that has an interface besides, as a machine's network has -- a
        // namespace of the test's own, whatever network the test runs in --
        // its interfaces said.
        let own_network = ["unshare", "--user", "--map-root-user", "--net"];
        assert_eq!(
            asked_here(super::UNNETWORKED, &own_network),
            (true, String::new())
        );
        assert_eq!(
            asked_here(
                &format!(
                    "ip link add uplink type dummy || exit 2; {}",
                    super::UNNETWORKED
                ),
                &own_network
            ),
            (
                false,
                "the receiver sees the interfaces lo uplink\n".to_owned()
            )
        );
        // Where an IPv4 socket is made, and refused a connection: said.
        let (held, said) = asked_here(super::UNIX_ALONE, &[]);
        assert!(
            !held && said.starts_with("the receiver opened a socket to 127.0.0.1: "),
            "{said}"
        );
        // Of a /run of the test's own: its socket alone holds; one more
        // beside it is said by its path.
        assert_eq!(sockets_asked(&[]), (true, String::new()));
        assert_eq!(
            sockets_asked(&["another.sock"]),
            (
                false,
                "the receiver sees the socket /run/another.sock, which is none of its own\n"
                    .to_owned()
            )
        );
    }

    /// What `updates:receiver_sees_its_sockets` says of a `/run` of the
    /// test's own holding the receiver's socket and a socket named each of
    /// `others`: whether it held, and what it said. That `/run` is a
    /// directory of the test's bound over the machine's in a user and mount
    /// namespace of its own, so the claim's `find` walks nothing of the
    /// machine's -- a FUSE mount of a person's session under `/run/user`
    /// held a walk of the machine's `/run` for hours (2026-12-18).
    fn sockets_asked(others: &[&str]) -> (bool, String) {
        // Under the system's temporary directory, which namespaces see
        // whole, and each socket bound through its descriptor: a socket's
        // address holds 107 bytes.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(directory.path().join("atomos-update")).expect("made");
        let run = std::fs::File::open(directory.path()).expect("the directory");
        let at = |name: &str| {
            format!(
                "/proc/self/fd/{}/{name}",
                std::os::fd::AsRawFd::as_raw_fd(&run)
            )
        };
        let _sockets: Vec<std::os::unix::net::UnixListener> = others
            .iter()
            .chain(&["atomos-update/report"])
            .map(|name| std::os::unix::net::UnixListener::bind(at(name)).expect("a socket"))
            .collect();
        let script = format!(
            "mount --bind '{}' /run || exit 2; {}",
            directory.path().display(),
            super::sees_its_sockets(
                "the receiver",
                "/run",
                &["/run/atomos-update/report".to_owned()]
            )
        );
        asked_here(
            &script,
            &["unshare", "--user", "--map-root-user", "--mount"],
        )
    }

    #[test]
    #[ignore = "an oracle: needs the pinned bash, and the mechanism stage runs it"]
    fn the_sockets_the_receiver_hands_on_to_are_its_account_s_alone() {
        assert_eq!(
            reached_asked("atomos-receive:atomos-receive 600"),
            (true, String::new())
        );
        for other in ["root:root 600", "atomos-receive:atomos-receive 666"] {
            assert_eq!(
                reached_asked(other),
                (false, format!("/run/atomos-update/push-a is {other}\n"))
            );
        }
    }
}
