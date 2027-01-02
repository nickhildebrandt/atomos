// SPDX-License-Identifier: Apache-2.0

//! The hub's half of a backup's receivers on real ZFS (Q-454, the
//! coordinator's addendum of 2026-12-29 16:22 and its ruling of 2026-12-30
//! 05:10, 7): `keeper`, booted beside the machine it pulls by `atomos test`
//! of the backed-up project, asked four tests of its own, each a claim its
//! daemon runs as root -- a hub takes no root shell -- which lays on the
//! hub's own pool what a machine could send it and reads what the hub made
//! of it:
//!
//! - a volume sent with its `volmode=full` as a property (`zfs send -p`),
//!   received by the account the hub pulls the machine as, below that
//!   machine's part of what the hub received: a volume of no device --
//!   `volmode` `none`, inherited from what the hub received, which the
//!   account has no power to set -- the kernel's block events watched from
//!   before the receive;
//! - the breaker of it: the same, the received tree's own `volmode` left
//!   out, inherited from the pool -- a device the kernel adds and udev names
//!   -- mended at once;
//! - the hub's thinning, which takes away what a pull refused, whatever its
//!   type: a volume in a generation's place and a descendant below a
//!   generation, laid by root in a part of the test's own named as no
//!   machine can be, gone once `atomos-backup-thin.service` ran, the sealed
//!   generation beside them kept;
//! - the thinning by construction (attack-r28-2): what a captured machine's
//!   streams could name, received by the account the hub pulls `files` as
//!   -- a snapshot whose name holds a space, and descendants named `x
//!   <the hub's pool>` and `x -r` -- each taken away by its full name, the
//!   part of `files` said not thinned whole and the unit failed, while a
//!   second part beside it, of sealed generations, is thinned as its
//!   keeping says and loses nothing else.

use std::path::{Path, PathBuf};

use atomos_backup_endpoint_interface::RECEIVED;
use atomos_backup_moment::keeping::SETTINGS;
use atomos_config::schema::backup::{RECEIVED_AT, THIN_UNIT};
use atomos_modules::backup::programs::SOURCES;
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::{
    PLANE, atomos_test_told, held_when_first_told, image_at_most, prober,
};
use crate::acceptance::projects::BACKED_UP;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};

/// The machine the hub pulls, whose part of what the hub received the
/// volume is received into.
const FILES: &str = "files";

/// The tests of the hub's own, by their names: each a claim `tests:<name>`.
const NO_DEVICE: &str = "a-volume-received-below-the-hub-s-tree-is-no-device";
const DEVICE_WITHOUT_VOLMODE: &str = "a-volume-is-a-device-where-the-hub-s-tree-has-no-volmode";
const THINNED: &str = "the-thinning-takes-away-a-volume-and-a-descendant-refused";
const MISNAMED: &str = "the-thinning-takes-away-what-a-machine-misnamed";

/// What every script of the hub's own reads first: the backup's settings --
/// `holding`, the pool the hub holds what it received in -- and the machine's
/// source -- `account`, the account the hub pulls it as. Then where the
/// volume is made, received and laid.
const SOURCED: &str = r". @SETTINGS@
. @SOURCES@/@FILES@
received=$holding/@RECEIVED@
target=$received/@FILES@/data/atomos-hub-volume
made=$holding/atomos-hub-volume-made
work=/run/atomos-hub-volume
watching=
";

/// What takes away all the volume's script made, whatever it reached: the
/// watch of the kernel's events, the volume made and the one received --
/// once udev let go of either, which it holds a while after a device came --
/// and the directory of the stream. A refusal, said and the script ended 1.
const OVER: &str = r#"over() {
    [ -z "$watching" ] || kill "$watching" 2>/dev/null
    watching=
    for gone in "$target" "$made"; do
        tries=0
        while zfs list -H -o name "$gone" >/dev/null 2>&1 && [ "$tries" -lt 20 ]; do
            udevadm settle
            zfs destroy -r "$gone" >/dev/null 2>&1 || sleep 0.5
            tries=$((tries + 1))
        done
    done
    rm -rf "$work"
}
refused() {
    echo "$*" >&2
    over
    exit 1
}
"#;

/// The volume made by root on the hub's own pool -- in the clear where the
/// pool lets one be, under the pool's key where not -- with a partition
/// table of one partition and `volmode=full`, sent with that property
/// (`zfs send -p`) and taken away again; then received by the account the
/// hub pulls the machine as, as its pull receives, the kernel's block events
/// watched from before the receive to after udev settled. What the kernel
/// made of it: `kind`, `volmode` and its source, `seen` -- the zd devices
/// the kernel added meanwhile -- and `node`, whether udev named one.
const RECEIVED_BY_THE_PULL: &str = r#"over
mkdir -p "$work" || refused "no directory for the stream"
{ zfs create -s -V 16M -o volmode=full -o encryption=off "$made" 2>/dev/null ||
    zfs create -s -V 16M -o volmode=full "$made"; } || refused "no volume could be made"
udevadm settle
{ head -c 446 /dev/zero
  printf '\000\000\000\000\203\000\000\000\000\010\000\000\000\020\000\000'
  head -c 48 /dev/zero
  printf '\125\252'; } > "$work/table"
dd if="$work/table" of="/dev/zvol/$made" bs=512 count=1 conv=fsync 2>/dev/null ||
    refused "no partition table could be written to $made"
zfs snapshot "$made@atomos-hub" && zfs send -p "$made@atomos-hub" > "$work/stream" ||
    refused "$made could not be sent"
udevadm settle
tries=0
until zfs destroy -r "$made" 2>/dev/null; do
    tries=$((tries + 1))
    [ "$tries" -lt 20 ] || refused "$made stays busy"
    sleep 0.5
done
udevadm settle
blocks=$(ls /sys/block | grep -c '^zd' || true)
udevadm monitor --kernel --subsystem-match=block > "$work/seen" 2>&1 &
watching=$!
sleep 1
said=$(setpriv --reuid="$(id -u "$account")" --regid="$(id -g "$account")" --clear-groups -- \
    zfs receive -u "$target" < "$work/stream" 2>&1) || true
udevadm settle
sleep 1
kill "$watching" 2>/dev/null
wait "$watching" 2>/dev/null
watching=
kind=$(zfs get -H -o value type "$target" 2>/dev/null) || kind=nothing
volmode=$(zfs get -H -o value,source volmode "$target" 2>/dev/null | tr '\t' ' ')
seen=$(grep -c ' add .*/zd' "$work/seen" || true)
node=no
[ ! -e "/dev/zvol/$target" ] || node=yes
[ "$kind" = volume ] ||
    refused "$account received the volume as $kind, not as a volume: $said"
"#;

/// The test that a volume received below the hub's tree is no device.
const NO_DEVICE_SCRIPT: &str = r#"[ "$volmode" = "none inherited from $received" ] ||
    refused "$target holds volmode $volmode, not none inherited from $received"
[ "$seen" = 0 ] || refused "the kernel added $seen zd devices as $target was received"
[ "$node" = no ] || refused "udev named /dev/zvol/$target"
[ "$(ls /sys/block | grep -c '^zd' || true)" = "$blocks" ] ||
    refused "the kernel holds more zd devices than before $target was received"
over
echo "$target was received as a volume of no device: volmode none, inherited from $received"
"#;

/// Its breaker: the received tree's own `volmode` left out before the
/// receive -- inherited from the pool, whose default makes a volume a
/// device -- and given back whatever the script reaches; the test holds
/// where the kernel added a device and udev named it.
const DEVICE_WITHOUT_VOLMODE_SCRIPT: &str = r#"[ "$kind" = volume ] || refused "nothing to judge"
for waited in 1 2 3 4 5 6 7 8 9 10; do
    [ "$node" = no ] || break
    sleep 1
    [ ! -e "/dev/zvol/$target" ] || node=yes
done
[ "$seen" != 0 ] || refused "the kernel added no zd device with the tree's volmode left out: $volmode"
[ "$node" = yes ] || refused "udev named no /dev/zvol/$target with the tree's volmode left out"
mended
over
echo "with $received's volmode left out, $target was a device ($seen added), as the pool's default makes it"
"#;

/// The breaker's own step: the received tree's `volmode` left out before
/// the receive, and set again however the script ends.
const WITHOUT_VOLMODE: &str = r#"mended() {
    zfs set volmode=none "$received"
    udevadm settle
}
trap mended EXIT
zfs inherit volmode "$received" || refused "$received's volmode could not be left out"
"#;

/// The thinning's test: a part of the test's own below what the hub
/// received, named as no machine can be -- a machine's name is of `a-z`,
/// `0-9` and `-` alone -- and in it, as a pull lays a machine's dataset, a
/// sealed generation with a descendant below it, a volume in a
/// generation's place and, where the pool lets one be, a dataset in the
/// clear in one; once the thinning ran, the descendant, the volume and the
/// dataset in the clear gone, and the sealed generation kept.
const THINNED_SCRIPT: &str = r#". @SETTINGS@
top=$holding/@RECEIVED@/atomos_hub_refused
part=$top/pool/data
key=/run/atomos_hub_refused.key
over() {
    zfs destroy -r "$top" >/dev/null 2>&1
    rm -f "$key"
}
refused() {
    echo "$*" >&2
    over
    exit 1
}
over
head -c 32 /dev/urandom > "$key" || refused "no key"
zfs create -u -p "$part" || refused "$part could not be made"
zfs create -u -o encryption=on -o keyformat=raw -o "keylocation=file://$key" "$part/atomos-2" ||
    refused "no sealed generation could be made"
zfs create -u "$part/atomos-2/below" || refused "no descendant could be made"
zfs create -s -V 16M "$part/atomos-3" || refused "no volume could be made"
clear=no
! zfs create -u -o encryption=off "$part/atomos-1" 2>/dev/null || clear=yes
systemctl start @THIN_UNIT@ || refused "@THIN_UNIT@ failed"
left=" $(zfs list -H -o name -t all -r "$part" | tr '\n' ' ') "
case $left in *" $part/atomos-2 "*) ;; *) refused "the thinning took the sealed generation: $left" ;; esac
case $left in *" $part/atomos-2/below "*) refused "the thinning left the descendant: $left" ;; esac
case $left in *" $part/atomos-3 "*) refused "the thinning left the volume: $left" ;; esac
if [ "$clear" = yes ]; then
    case $left in *" $part/atomos-1 "*) refused "the thinning left the dataset in the clear: $left" ;; esac
fi
over
echo "the thinning took away the descendant and the volume (a dataset in the clear made: $clear) and kept the sealed generation"
"#;

/// The thinning's test by construction (attack-r28-2): streams made by root
/// on the hub's pool and sent raw -- a snapshot named with a space, and a
/// tree whose descendants are named `x <the hub's pool>` and `x -r`, the
/// tree in the clear (a recursive stream of a sealed one carries its local
/// properties, which that account may not set) -- each
/// received by the account the hub pulls `files` as, below a dataset of
/// `files`' part; beside it a part of the test's own, named as no machine
/// can be, of an earlier sealed generation past keeping and a current one
/// whose older snapshot is past keeping too. Once the thinning ran -- and
/// failed, saying the part of `files` -- each misnamed one is gone, the
/// hub's pool and the other part stand, the other part thinned as its
/// keeping says: its earlier generation gone, the current one's older
/// snapshot gone, its newest kept.
const MISNAMED_SCRIPT: &str = r#". @SETTINGS@
. @SOURCES@/@FILES@
received=$holding/@RECEIVED@
parent=$received/@FILES@/data/atomos-misnamed
other=$received/atomos_hub_other
data=$other/pool/data
made=$holding/atomos-hub-misnamed-made
key=/run/atomos_hub_misnamed.key
work=/run/atomos-hub-misnamed
over() {
    for gone in "$parent" "$other" "$made"; do zfs destroy -r "$gone" >/dev/null 2>&1; done
    rm -rf "$work" "$key"
    systemctl reset-failed @THIN_UNIT@ 2>/dev/null || true
}
refused() {
    echo "$*" >&2
    over
    exit 1
}
as_the_pull() {
    setpriv --reuid="$(id -u "$account")" --regid="$(id -g "$account")" --clear-groups -- "$@"
}
over
mkdir -p "$work" && head -c 32 /dev/urandom > "$key" || refused "no key"
sealed="-o encryption=on -o keyformat=raw -o keylocation=file://$key"
zfs create -u "$made" && zfs create -u $sealed "$made/spaced" &&
    zfs snapshot "$made/spaced@atomos-20261230T120000Z x" &&
    zfs send -w "$made/spaced@atomos-20261230T120000Z x" > "$work/spaced" ||
    refused "no stream of a snapshot named with a space could be made"
zfs create -u "$made/tree" && zfs create -u "$made/tree/x $holding" &&
    zfs create -u "$made/tree/x -r" && zfs snapshot -r "$made/tree@atomos-20261230T130000Z" &&
    zfs send -R -w "$made/tree@atomos-20261230T130000Z" > "$work/tree" ||
    refused "no stream of the descendants could be made"
zfs create -u -p "$parent" || refused "$parent could not be made"
said=$(as_the_pull zfs receive -u "$parent/atomos-20261230T120000Z" < "$work/spaced" 2>&1) ||
    refused "$account could not receive the snapshot named with a space: $said"
said=$(as_the_pull zfs receive -u "$parent/atomos-20261230T130000Z" < "$work/tree" 2>&1) ||
    refused "$account could not receive the descendants: $said"
zfs create -u -p "$data" && zfs create -u $sealed "$data/atomos-1" &&
    zfs snapshot "$data/atomos-1@atomos-1" && zfs create -u $sealed "$data/atomos-2" &&
    zfs snapshot "$data/atomos-2@atomos-0" && zfs snapshot "$data/atomos-2@atomos-2" &&
    zfs set @RECEIVED_AT@=1 "$data/atomos-1@atomos-1" "$data/atomos-2@atomos-0" ||
    refused "the other part could not be laid"
for one in "$parent/atomos-20261230T120000Z@atomos-20261230T120000Z x" \
    "$parent/atomos-20261230T130000Z/x $holding" "$parent/atomos-20261230T130000Z/x -r"; do
    zfs list -H -o name "$one" >/dev/null 2>&1 || refused "$one was not received"
done
cursor=$(journalctl -n 0 --show-cursor --quiet | sed -n 's/^-- cursor: //p')
! systemctl start @THIN_UNIT@ || refused "@THIN_UNIT@ ended well beside what a machine misnamed"
# journald takes a unit's output in on its own time, its last lines with
# the unit and no invocation (measurement 0523): read by the unit after a
# cursor taken before the start, and asked again until it holds the run's
# last word, for at most 20 s.
asked=0
while :; do
    journalctl --sync
    told=$(journalctl -q -o cat _SYSTEMD_UNIT=@THIN_UNIT@ --after-cursor="$cursor")
    case $told in *"what the thinning could not destroy is said above"*) break ;; esac
    asked=$((asked + 1))
    [ "$asked" -lt 20 ] || refused "the thinning's journal holds not its last word after 20 s: $told"
    sleep 1
done
case $told in *"the part of the machine @FILES@ is not thinned whole"*) ;;
    *) refused "the thinning did not say the part of @FILES@: $told" ;; esac
zfs list -H -o name "$holding" >/dev/null 2>&1 || refused "the hub's pool is gone"
for one in "$parent/atomos-20261230T120000Z@atomos-20261230T120000Z x" \
    "$parent/atomos-20261230T130000Z/x $holding" "$parent/atomos-20261230T130000Z/x -r"; do
    ! zfs list -H -o name "$one" >/dev/null 2>&1 || refused "the thinning left $one: $told"
done
left=" $(zfs list -H -o name -t all -r "$data" | tr '\n' '|') "
case $left in *"|$data/atomos-2@atomos-2|"*) ;; *) refused "the thinning took the other part's newest: $left" ;; esac
case $left in *"|$data/atomos-2|"*) ;; *) refused "the thinning took the other part's current generation: $left" ;; esac
case $left in *"$data/atomos-1"*) refused "the thinning left the other part's earlier generation: $left" ;; esac
case $left in *"$data/atomos-2@atomos-0"*) refused "the thinning left the other part's snapshot past keeping: $left" ;; esac
over
echo "the thinning took away a snapshot named with a space and descendants named x $holding and x -r by their full names, said the part of @FILES@, and thinned the other part as its keeping says"
"#;

/// `script` with the backup's names put in.
fn with_the_backup_s_names(script: &str) -> String {
    script
        .replace("@SETTINGS@", SETTINGS)
        .replace("@SOURCES@", SOURCES)
        .replace("@RECEIVED@", RECEIVED)
        .replace("@FILES@", FILES)
        .replace("@THIN_UNIT@", THIN_UNIT)
        .replace("@RECEIVED_AT@", RECEIVED_AT)
}

/// Where a test's script lies on the hub while it is asked: laid by the
/// test daemon just before, and taken away after.
const LAID: &str = "/run/hub-tests";

/// The entry of the machine's `tests:` that runs the script `name.sh` as
/// root by `sh` -- a script of the project's `tests/`, which the daemon lays
/// below [`LAID`]: an argument of a program a machine's file names holds no
/// line's end.
fn a_test_s_entry(name: &str) -> String {
    format!(
        "  - name: {name}\n    command: [/bin/sh, {LAID}/{name}.sh]\n    timeout: 5min\n    \
         files:\n      - from: tests/{name}.sh\n        to: {LAID}/{name}.sh\n        mode: \
         \"0700\"\n"
    )
}

/// The four tests of the hub's own, each by its name and its script.
fn the_hub_s_tests() -> [(&'static str, String); 4] {
    [
        (
            NO_DEVICE,
            with_the_backup_s_names(
                &[SOURCED, OVER, RECEIVED_BY_THE_PULL, NO_DEVICE_SCRIPT].concat(),
            ),
        ),
        (
            DEVICE_WITHOUT_VOLMODE,
            with_the_backup_s_names(
                &[
                    SOURCED,
                    OVER,
                    WITHOUT_VOLMODE,
                    RECEIVED_BY_THE_PULL,
                    DEVICE_WITHOUT_VOLMODE_SCRIPT,
                ]
                .concat(),
            ),
        ),
        (THINNED, with_the_backup_s_names(THINNED_SCRIPT)),
        (MISNAMED, with_the_backup_s_names(MISNAMED_SCRIPT)),
    ]
}

/// The backed-up project copied into `at`, `keeper` given the hub's tests of
/// its own, and its vault made.
fn tested_at(at: &Path) -> PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    for file in [
        atomos_config::project::FILE,
        "keeper.atomos.yaml",
        "files.atomos.yaml",
    ] {
        std::fs::copy(Path::new(BACKED_UP).join(file), at.join(file)).expect("the fixture");
    }
    let keeper = at.join("keeper.atomos.yaml");
    let fixture = std::fs::read_to_string(&keeper).expect("the fixture");
    assert!(
        !fixture.contains("\ntests:\n"),
        "the hub has no tests of its own yet"
    );
    let tests = at.join("tests");
    std::fs::create_dir_all(&tests).expect("a directory for the hub's scripts");
    let mut entries = String::new();
    for (name, script) in the_hub_s_tests() {
        std::fs::write(tests.join(format!("{name}.sh")), script).expect("the script");
        entries.push_str(&a_test_s_entry(name));
    }
    std::fs::write(&keeper, format!("{fixture}\ntests:\n{entries}"))
        .expect("the hub, with its tests");
    admitted(at.as_os_str());
    at.to_owned()
}

#[test]
fn a_hub_receives_a_volume_as_no_device_and_its_thinning_takes_away_what_a_pull_refused() {
    // The hub, which runs the plane, and the machine it pulls, held to no
    // floor, each tested with the other beside it, and the prober.
    let _machines = qemu::declared(
        Machines::of(1, PLANE, Display::OF_A_MACHINE)
            .and(Machines::of(1, image_at_most(), Display::OF_A_MACHINE))
            .and(prober()),
    );
    // Requirement: the coordinator's addendum to restorecheckshape
    // (2026-12-29 16:22) on the hub -- `volmode=none` on what it received,
    // its breaker a stream carrying `volmode=full` with that left out, and
    // the hub's own privileged step taking away what it refused, every type
    // -- built on a real hub by tests of its own its daemon runs as root
    // (the ruling of 2026-12-30 05:10, 7). Technique: fault injection on
    // real ZFS: the streams a machine could send, laid by root on the hub
    // as its pull receives them -- a volume carrying `volmode=full` received
    // by the account the hub pulls the machine as -- and what a pull
    // refused laid in a part of the test's own. Oracle: the kernel's block
    // events and udev's nodes (none for a volume of `volmode=none`,
    // `zvol_create_minors()`), ZFS's own list after the thinning unit ran.
    // The breaker: the received tree's `volmode` left out, which makes the
    // same volume a device -- asked as a test of its own, which holds
    // where it does. The rest of the project's claims are asked as every
    // `atomos test` asks them; their breakers are the other test's
    // (`a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole`).
    let at = workspace();
    let project = tested_at(&at.join("backed-up"));
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &[
            "--yes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    for test in [NO_DEVICE, DEVICE_WITHOUT_VOLMODE, THINNED, MISNAMED] {
        let claim = format!("tests:{test}");
        assert_eq!(
            held_when_first_told(&said, &claim),
            1,
            "{claim} did not hold at the first asking:\n{said}"
        );
    }
}
