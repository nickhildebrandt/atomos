// SPDX-License-Identifier: Apache-2.0

//! The backup's programs (Q-454), as the image carries them below
//! `/usr/lib/atomos`: POSIX shell, each run by one unit as one account, with
//! the powers of ZFS's that account was given and nothing else. Their
//! placeholders, `@NAME@`, are filled by [`program`] from the schema's names.
//! The check of what a restore fetched and the moment markers' directories
//! are atomos-backup's, in Rust (crates/atomos-backup), the form
//! 02-backupport ports these into.

use atomos_backup_endpoint_interface::RECEIVED;
use atomos_backup_moment::SNAPSHOT_PREFIX;
use atomos_backup_moment::keeping::{
    DATASETS, LOCAL_KEEP_DAYS, MOMENT, MOMENT_MARKER, NAMESPACE, ORDERED, ORDERS, PLACED, REFUSED,
    RESTORED, SETTINGS, SIGNED, STAGING,
};
use atomos_config::schema::backup::{
    BOOKMARK_DAYS, BROKEN_CHAIN, CONFIRMED, DATASETS_SENT, ENDPOINT_ACCOUNT, HEADROOM, KEPT_WHOLE,
    NAME_UNJUDGED, NOTHING_TO_FETCH, PORT, PULLED, RECEIVED_AT, RECEIVES, REPLACED,
    RESTORE_ACCOUNT, RESTORES, SENDS, SNAPSHOT_ACCOUNT, SNAPSHOTS, SNAPSHOTTED, TAKEN_AT,
    THIN_ACCOUNT, THINS,
};
use atomos_cryptography::policy::SSH;
use atomos_time::program::{JUMPED, TRUSTED, UNTRUSTED};

use chain::{CHAINED, JUDGED, NAMED_AHEAD_AT_MOST};
use delegation::DELEGATION;
use shared::REACHED;

mod chain;
mod delegation;
mod shared;

/// Where a hub keeps what it knows of each machine it pulls, a file each,
/// named for the machine: its address, its pools and the account it is
/// received as.
pub const SOURCES: &str = "/etc/atomos/backup/sources";

/// The host keys of the endpoints this machine reaches, each under its
/// address and port, as the SSH client checks them.
pub const KNOWN_HOSTS: &str = "/etc/atomos/backup/known_hosts";

/// What takes, bookmarks, signs and thins a pool's snapshots, given the
/// pool.
pub const SNAPSHOT_PROGRAM: &str = "/usr/lib/atomos/snapshot-a-pool";

/// The endpoint's one program, and its account's shell: what a key that
/// logs in there may ask for.
pub const ENDPOINT_PROGRAM: &str = "/usr/lib/atomos/send-a-backup";

/// What pulls a machine's backups to its hub, given the machine.
pub const PULL_PROGRAM: &str = "/usr/lib/atomos/pull-a-backup";

/// What thins what a hub received.
pub const THIN_PROGRAM: &str = "/usr/lib/atomos/thin-the-backups";

/// What fetches a pool's backups of one moment back from the hub, given the
/// pool and `newest` or `ordered`.
pub const FETCH_PROGRAM: &str = "/usr/lib/atomos/fetch-a-restore";

/// What carries out a pool's restore order as the machine starts, given the
/// pool.
pub const RESTORE_PROGRAM: &str = "/usr/lib/atomos/restore-a-pool";

/// What takes away what a fetch left, given the pool.
pub const RELEASE_PROGRAM: &str = "/usr/lib/atomos/release-a-restore";

/// What grants the backup's accounts their powers over ZFS.
pub const DELEGATION_PROGRAM: &str = "/usr/lib/atomos/delegate-the-backup";

/// Every program, where the image carries it and what it is.
pub const PROGRAMS: [(&str, &str); 8] = [
    (SNAPSHOT_PROGRAM, SNAPSHOT),
    (ENDPOINT_PROGRAM, ENDPOINT),
    (PULL_PROGRAM, PULL),
    (THIN_PROGRAM, THIN),
    (FETCH_PROGRAM, FETCH),
    (RESTORE_PROGRAM, RESTORE),
    (RELEASE_PROGRAM, RELEASE),
    (DELEGATION_PROGRAM, DELEGATION),
];

/// The credential the endpoint is given its host key under.
pub const HOST: &str = "host";

/// The credential a unit that logs in elsewhere is given its key under, a
/// check its pool's key (atomos-backup's own name of it), and the
/// snapshots the key they sign with.
pub const KEY: &str = "key";

/// What a list of the backup's is, line by line, as an extended regular
/// expression: a snapshot, its GUID and its signature or `-`; or, from a
/// machine, a bookmark and its GUID.
const LISTED: &str = r"^[a-z][a-z0-9-]*/[a-z][a-z0-9-]*(@@PREFIX@[0-9]{8}T[0-9]{6}Z [0-9]+ (-|[A-Za-z0-9+/=]+)|#@PREFIX@[0-9]{8}T[0-9]{6}Z [0-9]+)$";

/// What holds a list read from another machine to [`LISTED`], and says
/// which machine sent what no list is.
const GRAMMAR: &str = r#"grammar() {
    lines=$(printf '%s\n' "$2" | grep -c . || true)
    [ "$(printf '%s\n' "$2" | grep -cE '@LISTED@' || true)" = "$lines" ] ||
        { echo "<3>$1 listed what no backup's list is"; exit 1; }
}"#;

/// What every program that puts a fetched dataset to use holds it to first:
/// encrypted, its own encryption root, under a raw key, as every dataset
/// atomos makes on a pool is, and no property received with it -- so that a
/// hub, which may send anything, can never hand a machine a dataset in the
/// clear, one under a key atomos would not have made, or one that mounts
/// elsewhere or with other options than the live one, to be put in its place.
const SEALED: &str = r#"sealed() {
    [ "$(zfs get -H -o value encryption "$1")" != off ] &&
        [ "$(zfs get -H -o value encryptionroot "$1")" = "$1" ] &&
        [ "$(zfs get -H -o value keyformat "$1")" = raw ] &&
        [ -z "$(zfs get -H -o property -s received all "$1" | grep -vxE 'encryption|encryptionroot|keyformat|keylocation|pbkdf2iters|pbkdf2salt' || true)" ]
}"#;

/// What every receiver holds a received dataset to, given the dataset:
/// a filesystem -- never a volume, whose blocks the kernel and udev would
/// read as a disk's (attack-r5-2), though `volmode=none` above it keeps
/// them from a device --, with no descendant, every snapshot named as a
/// backup's is -- a stream names them, and a name with a space would be
/// split by a reader of the list (attack-r28-2) --, and sealed
/// ([`SEALED`]).
const WHOLE: &str = r#"whole() {
    [ "$(zfs get -H -o value type "$1")" = filesystem ] &&
        [ "$(zfs list -H -o name -r -t filesystem,volume "$1" | grep -c .)" = 1 ] &&
        [ -z "$(zfs list -H -o name -t snapshot -d 1 "$1" | sed 's/^[^@]*@//' | grep -vxE '@PREFIX@[0-9]{8}T[0-9]{6}Z' || true)" ] &&
        sealed "$1"
}"#;

/// What the check (atomos-backup) marked of a pool's restore order, given
/// the pool: `<order> <moment> <name>=<guid>...`, each dataset it found
/// whole with the GUID it read, in the order its list names them -- kept
/// on the pool's own dataset, where only root sets a property, never below
/// [`STAGING`], where the account that fetched may. A dataset it refused is
/// not named.
const MARK: &str = r#"mark() {
    zfs get -H -o value -s local @ORDERED@ "$1" 2>/dev/null || true
}"#;

/// What a pool's restore order put in place so far, given the pool and
/// the order: `<moment> <name>...` from the pool's record ([`PLACED`]),
/// nothing where the record is another order's or there is none.
const PLACED_DATASETS: &str = r#"placed() {
    set -- "$2" $(zfs get -H -o value -s local @PLACED@ "$1" 2>/dev/null || true)
    [ "$#" -ge 3 ] && [ "$1" = "$2" ] || return 0
    shift 2
    echo "$*"
}"#;

/// Whether the pool's check refused a dataset for a restore order, given
/// the pool, the order and the dataset: what its record of refusals
/// ([`REFUSED`]) says.
const REFUSED_DATASETS: &str = r#"refused_for() {
    record=$(zfs get -H -o value -s local @REFUSED@ "$1" 2>/dev/null || true)
    case $record in "$2 | $3: "*|"$2 | "*" | $3: "*) return 0 ;; esac
    return 1
}"#;

/// The datasets of a pool a restore puts back, from its list: those of the
/// pool's key. The early key's it lists -- the journal's and a cluster
/// member's k3s's -- are sent to the hub, and never put back: a pool made
/// anew holds them made anew.
const RESTORED_DATASETS: &str = r#"restored() {
    while read -r name _ key; do
        case $name in '#'*|'') continue ;; esac
        [ "$key" != pool ] || echo "$name"
    done < "@DATASETS@/$1"
}"#;

/// What says whether the pool's restore order is still to be carried out:
/// it prints `<kind> <order> <moment>` where the image carries an order the
/// pool has not carried out -- a restore it has not put in place, a
/// confirmation of one whose replaced datasets it has not destroyed.
const PENDING: &str = r#"pending() {
    [ -f "@ORDERS@/$1" ] || return 0
    read -r kind order moment < "@ORDERS@/$1" || true
    case $kind in
        restore) done=$(zfs get -H -o value -s local @RESTORED@ "$1" 2>/dev/null || true) ;;
        confirm) done=$(zfs get -H -o value -s local @CONFIRMED@ "$1" 2>/dev/null || true) ;;
        *) echo "<3>@ORDERS@/$1 is no restore order" >&2; exit 1 ;;
    esac
    [ "$done" = "$order" ] || echo "$kind $order ${moment:-}"
}"#;

/// What takes a pool's snapshots (Q-454), given the pool: nothing where the
/// moment's name is a bookmark's already -- a clock that stood back -- as
/// such a snapshot could be neither bookmarked nor signed, said as an
/// error; else each dataset of the pool's key given its [`MOMENT_MARKER`]
/// first by `atomos-backup moment`, through the directory its mark made
/// immutable -- one whose marker cannot be written, a dataset full or a
/// directory not the backup's, said and snapshotted all the same, so that a
/// restore refuses it alone, and the run fails once it is done; every
/// dataset its list names snapshotted by one `zfs snapshot`, at one moment,
/// under a name of the moment; each bookmarked, and signed with the
/// machine's own key
/// (SSHSIG, [`NAMESPACE`]) over its machine, its name and its GUID, the
/// signature kept in [`SIGNED`]; and then, by the time the time service
/// trusts alone (`atomos-time trusted`, decision 0207) -- none where none is
/// trusted, or where the clock jumped ahead in this boot, when nothing is
/// destroyed and the name is said, at the warning level, to say no moment
/// they were taken at, as the clock that gave it is none the time service
/// trusts -- each snapshot dated ([`TAKEN_AT`]) and, of each dataset,
/// the snapshots older than the machine keeps and the bookmarks older than
/// a hub keeps destroyed: never the newest, and never one a send holds. A
/// snapshot dated by no trusted time is dated by the first trusted run, and
/// kept from then; a bookmark, which takes no property of a user's, is aged
/// by its creation.
const SNAPSHOT: &str = r#"#!/bin/sh
# Written by atomos: takes a pool's snapshots, all at one moment, bookmarks
# and signs them, and destroys what is past keeping (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -eu
pool=$1
. @SETTINGS@
list="@DATASETS@/$pool"
name="@PREFIX@$(date -u +%Y%m%dT%H%M%SZ)"
set --
while read -r dataset _ _; do
    case $dataset in '#'*|'') continue ;; esac
    set -- "$@" "$pool/$dataset@$name"
done < "$list"
[ "$#" -gt 0 ] || { echo "<3>the pool $pool lists no dataset to back up"; exit 1; }
# Started twice in one second -- by its timer and by hand -- it finds the
# moment taken already, by the one command that takes every dataset's.
if zfs list -H -o name "$1" >/dev/null 2>&1; then
    echo "<5>the datasets of $pool are snapshotted @$name already"
    exit 0
fi
# A moment a bookmark holds already, its snapshot thinned: the clock stood
# back to it. Taken, the snapshot could be neither bookmarked nor signed --
# the chain a hub goes on by, and what makes a backup this machine's --
# so none is taken, and the next run names another moment.
for one; do
    if zfs list -H -p -o name,guid -t bookmark -d 1 "${one%@*}" | grep -q "^${one%@*}#$name	"; then
        echo "<3>the clock names the datasets of $pool @$name, a moment a bookmark of ${one%@*} holds already: it stood back, and nothing is snapshotted"
        exit 1
    fi
done
# Each dataset a restore puts back marked with the moment first, inside its
# encrypted data, where ZFS's MACs cover the marker with the rest: a hub
# that sends a snapshot back under a later one's name or GUID cannot make it
# name that moment. atomos-backup writes each marker in place, through the
# directory nobody renames, held to being the backup's and never through a
# link; one it cannot write -- its dataset full, its directory not the
# backup's -- it says, and that dataset alone is held back.
unmarked=
@BACKUP@ moment "$pool" "$name" || unmarked=yes
ended() {
    [ -z "$unmarked" ] || { echo "<3>a snapshot of $pool @$name carries no moment marker, as said: a restore refuses that dataset alone"; exit 1; }
    exit 0
}
# Every dataset at one moment: ZFS takes the snapshots one command names
# atomically, each service's data as it stood together with every other's.
zfs snapshot "$@"
for one; do
    zfs bookmark "$one" "${one%@*}#$name"
    guid=$(zfs get -H -p -o value guid "$one")
    signed=$(printf '%s\n' "@NAMESPACE@ $machine $one $guid" |
        ssh-keygen -q -Y sign -f "$CREDENTIALS_DIRECTORY/@KEY@" -n @NAMESPACE@ | sed '1d;$d' | tr -d '\n')
    zfs set "@SIGNED@=$signed" "$one"
done
echo "the datasets of $pool @$name @SNAPSHOTTED@, and each bookmarked and signed"
# By the time the time service trusts alone, never the clock as it stands:
# none trusted, or the clock jumped ahead in this boot, and nothing is dated
# or destroyed -- the time service says why.
trusted=0
now=$(@TIME@ @TRUSTED@) || trusted=$?
case $trusted in
    0) ;;
    @UNTRUSTED@|@JUMPED@)
        echo "<4>the datasets of $pool are named @$name by a clock the time service does not trust: the name says no moment they were taken at, and they carry no @TAKEN_AT@ until a trusted run dates them"
        ended ;;
    *) echo "<3>@TIME@ @TRUSTED@ ended $trusted: nothing is dated or destroyed"; exit 1 ;;
esac
for one; do zfs set "@TAKEN_AT@=$now" "$one"; done
past() {
    kind=$1 days=$2 of=$3 mark=$4
    newest=$(zfs list -H -o name -t "$kind" -s createtxg -d 1 "$of" | grep -F "${mark}@PREFIX@" | tail -n 1 || true)
    zfs list -H -p -o name,creation,@TAKEN_AT@ -t "$kind" -s createtxg -d 1 "$of" |
    while read -r one created taken; do
        case $one in *"${mark}@PREFIX@"*) ;; *) continue ;; esac
        if [ "$kind" = snapshot ]; then
            case $taken in
                ''|*[!0-9]*)
                    zfs set "@TAKEN_AT@=$now" "$one"
                    echo "$one had no trusted time it was taken at: dated now, kept from now"
                    continue ;;
            esac
            created=$taken
        fi
        [ "$one" != "$newest" ] && [ $((now - created)) -gt $((days * 86400)) ] || continue
        if said=$(zfs destroy "$one" 2>&1); then
            echo "$one is past keeping, and destroyed"
        else
            echo "<4>$one is past keeping and stays: $said"
        fi
    done
}
while read -r dataset _ _; do
    case $dataset in '#'*|'') continue ;; esac
    past snapshot @LOCAL_KEEP@ "$pool/$dataset" @
    past bookmark @BOOKMARK_KEEP@ "$pool/$dataset" '#'
done < "$list"
ended
"#;

/// The endpoint's one program (Q-454), the account's shell: run by `sshd`
/// as `-c <scope>`, the scope its key's `authorized_keys` line forces --
/// `own`, the machine's own datasets, for its hub; `returned <machine>`,
/// what the hub holds of that machine, for the machine -- with what the
/// client asked in `SSH_ORIGINAL_COMMAND`. It answers two requests and
/// refuses everything else: `list`, each backup snapshot of the scope's
/// datasets with its GUID and its signature, oldest first, and on a machine
/// each bookmark with its GUID; and `send <pool>/<dataset> <snapshot>
/// [<guid>]`, that snapshot as a raw stream, whole or from the bookmark --
/// or else the snapshot -- whose GUID is given, held while it is sent and
/// let go however the send ends. Datasets are named as the machine names
/// them, `<pool>/<dataset>`, in either scope.
const ENDPOINT: &str = r#"#!/bin/sh
# Written by atomos: the backup endpoint's one program, and its account's
# shell -- sends a dataset's snapshots raw, and nothing else (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
# Run by sshd as a login's shell, with the PATH it gives every account,
# which has no sbin: where zfs is.
PATH=$PATH:/usr/sbin
refused() { echo "refused: $*" >&2; exit 2; }
[ "$#" -eq 2 ] && [ "$1" = -c ] || refused "a login, where only a key's forced scope runs"
scope=$2
request=${SSH_ORIGINAL_COMMAND:-}
. @SETTINGS@
@SEALED@
# The datasets the scope reaches, as the machine names them, and where they
# are on this one: a machine's own, a snapshot a level below each; what a
# hub received of one, in its generations below each.
case $scope in
    own)
        root= depth="-d 1"
        datasets() {
            set +f
            for list in @DATASETS@/*; do
                [ -f "$list" ] || continue
                while read -r name _ _; do
                    case $name in '#'*|'') continue ;; esac
                    echo "${list##*/}/$name"
                done < "$list"
            done
        } ;;
    "returned "*)
        machine=${scope#returned }
        case $machine in ''|*[!a-z0-9-]*) refused "a scope of no machine" ;; esac
        root="$holding/@RECEIVED@/$machine/" depth=-r
        datasets() {
            zfs list -H -o name -t filesystem -d 2 "${root%/}" | sed -n "s|^$root\([^/]*/[^/]*\)$|\1|p"
        } ;;
    *) refused "a scope it does not have" ;;
esac
known() {
    for one in $(datasets); do [ "$one" != "$1" ] || return 0; done
    return 1
}
set -- $request
case ${1:-} in
    list)
        [ "$#" -eq 1 ] || refused "list takes nothing"
        for one in $(datasets); do
            zfs list -H -p -o name,guid,@SIGNED@ -t snapshot -s createtxg $depth "$root$one" |
            while read -r snapshot guid signed; do
                case ${snapshot#*@} in @PREFIX@*) echo "$one@${snapshot#*@} $guid $signed" ;; esac
            done
            [ -n "$root" ] ||
            zfs list -H -p -o name,guid -t bookmark -s createtxg -d 1 "$one" |
            while read -r mark guid; do
                case ${mark#*#} in @PREFIX@*) echo "$one#${mark#*#} $guid" ;; esac
            done
        done ;;
    send)
        [ "$#" -eq 3 ] || [ "$#" -eq 4 ] || refused "send takes a dataset, a snapshot and a GUID"
        dataset=$2 snapshot=$3 from=${4:-}
        known "$dataset" || refused "$dataset is no dataset of the scope"
        case $snapshot in @PREFIX@*) ;; *) refused "$snapshot is no snapshot of the backup's" ;; esac
        case $snapshot in *[!a-zA-Z0-9-]*) refused "$snapshot is no snapshot of the backup's" ;; esac
        case $from in *[!0-9]*) refused "$from is no GUID" ;; esac
        if [ -n "$root" ]; then
            [ -z "$from" ] || refused "a backup is sent back whole"
            here=$(zfs list -H -o name -t snapshot -s createtxg -r "$root$dataset" | grep -F "@$snapshot" | tail -n 1 || true)
            [ "${here#*@}" = "$snapshot" ] || refused "no backup of $dataset is $snapshot"
            # Nothing sent back from what the hub refused as it received
            # it, and its thinning takes away.
            sealed "${here%@*}" || refused "the backup of $dataset as of $snapshot is not sealed"
        else
            here="$dataset@$snapshot"
        fi
        base=
        if [ -n "$from" ]; then
            # The bookmark first: it is there as long as a hub keeps a
            # backup, where the snapshot is thinned after two weeks.
            base=$( { zfs list -H -p -o name,guid -t bookmark -d 1 "$dataset"
                      zfs list -H -p -o name,guid -t snapshot -d 1 "$dataset"; } |
                while read -r one guid; do [ "$guid" != "$from" ] || { echo "$one"; break; }; done)
            [ -n "$base" ] || { echo "no snapshot or bookmark of $dataset is $from: send it whole" >&2; exit 3; }
        fi
        tag="atomos-send-$$"
        zfs hold "$tag" "$here"
        # Let go however it ends: a send cut short, a client gone, a signal.
        trap 'zfs release "$tag" "$here" >/dev/null 2>&1 || true' EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 141' PIPE
        trap 'exit 143' TERM
        if [ -n "$base" ]; then
            zfs send -w -i "$base" "$here"
        else
            zfs send -w "$here"
        fi ;;
    *) refused "${1:-nothing} is no request it answers" ;;
esac
"#;

/// What pulls a machine's backups to its hub (Q-454), given the machine:
/// what its endpoint lists, held to the grammar a list has; the datasets it
/// lists kept as its word for what it sends ([`DATASETS_SENT`], on the
/// hub's part of the machine), each one it listed before and lists no more
/// said once, at the warning level; then, of each dataset -- none the
/// project does not back up of the machine, and none whose place in the
/// hub's tree is not there, which the import of the hub's pool makes once,
/// apart, from the project, and nothing here makes anew, empty: said as an
/// error, the pull ended failed (the owner's D-20261225-0413-3; the
/// coordinator's decision 5 of 2026-12-30 on madeonce) --, by the chain of
/// its snapshots and never by a name: every
/// snapshot the machine took after the one the dataset's newest generation
/// goes on from -- in the order it took them, the order of its bookmarks
/// (`createtxg`), each snapshot placed by the bookmark of its GUID -- a step
/// each from the one before, from its bookmark where the machine thinned the
/// snapshot, into that generation: the whole one ([`WHOLE`]) the hub
/// received last, never the one of the latest name, and never one it
/// refused. One whose name the generation holds already, of an earlier
/// snapshot -- a clock that stood back named it -- is not received, said as
/// an error, and the next goes on from the one before it: the chain never
/// stops at it. The newest whole into a generation of its own -- named for
/// it, and for its GUID besides where an earlier one has its name -- where
/// the hub holds none, said as a warning (the machine's first, or the
/// earlier generations lost), or where the machine holds neither the
/// snapshot nor the bookmark the newest generation goes on from: a pool
/// made anew, a restore -- a break, said as an error, the earlier
/// generation's newest held first under [`BROKEN_CHAIN`] so that nothing of
/// it is thinned while no person decided the break (the owner's
/// D-20261225-0413-3; built in the shell as the coordinator's ruling 8 of
/// 2026-12-27 names it, which 02-backupport ports) -- the pull's own end
/// says what it pulled, whatever breaks stand: given `undecided` after the
/// machine, the program pulls nothing and says each break no person has
/// decided below the machine, ending failed while one stands, as the
/// machine's unit of its own does after each pull (the coordinator's
/// decision 6 of 2026-12-30 on madeonce). A generation is one received
/// whole ([`WHOLE`]); what the machine sent as no backup is -- a volume, a
/// dataset in the clear, one with descendants -- is refused, naming the
/// machine, never pulled onto, and taken away by the hub's thinning, the
/// receiving account holding no `destroy`. Each received without `-F`, held
/// to it, to the GUID it was listed with and to being no clone, given the
/// time the hub received it -- the time its time service trusts
/// (`atomos-time trusted`), none where none is trusted -- and the signature
/// it was listed with, its name judged against that time where it is
/// trusted and the clock did not jump
/// ([`JUDGED`]), else marked to be judged ([`NAME_UNJUDGED`]) by the first
/// pull of the machine's that trusts one; and the newest held -- every
/// other hold of the pull's let go, so that keeping thins an earlier
/// generation whole.
const PULL: &str = r#"#!/bin/sh
# Written by atomos: pulls a machine's backups, raw, to this hub (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
. @SETTINGS@
machine=$1
. "@SOURCES@/$machine"
@REACHED@
@GRAMMAR@
@SEALED@
@WHOLE@
@BROKEN@
@THERE@
@JUDGED@
below="$holding/@RECEIVED@/$machine"
# Every break no person has decided yet, said: failed while one stands,
# what the machine's health shows -- the pull's own end stays its own.
if [ "${2:-}" = undecided ]; then
    undecided=$(undecided "$below")
    [ -n "$undecided" ] || { echo "no break of what $machine sent waits for a person"; exit 0; }
    for snapshot in $undecided; do
        echo "<3>${snapshot%@*}, an earlier generation of what $machine sent, @KEPT_WHOLE@ broke after ${snapshot#*@}: nothing of it is thinned until a person lets it age out, releasing the hold @BROKEN_CHAIN@ of $snapshot"
    done
    exit 1
fi
connect "$address" ||
    { echo "<3>$machine is not reached at $address: nothing is pulled, and what this hub holds of it stays as it is"; exit 1; }
listed=$(reach "$address" list)
grammar "$machine" "$listed"
# A machine that has taken no snapshot yet has nothing to pull: said, and no
# fault of the pull's -- how old the newest backup is says the rest.
printf '%s\n' "$listed" | grep -q @ || { echo "<5>$machine lists no snapshot yet: nothing to pull"; exit 0; }
# The datasets the machine sends, as it lists them: its word, kept with what
# this hub holds of it, which the hub's claim judges by. One it listed
# before and lists no more is said here, once: a machine taken over must
# not end its backups unseen.
sent=$(printf '%s\n' "$listed" | sed -n 's/@.*//p' | sort -u | tr '\n' ' ')
sent=${sent% }
for dataset in $sent; do
    case " $pools " in *" ${dataset%/*} "*) ;; *) echo "<3>$machine listed $dataset, of no pool it has"; exit 1 ;; esac
done
# The machine's part of the tree, the import's to make, once: nothing of the
# machine is pulled or kept where it is not there.
there "$below" || exit 1
was=$(zfs get -H -o value -s local @DATASETS_SENT@ "$below" 2>/dev/null || true)
for dataset in $was; do
    case " $sent " in *" $dataset "*) ;; *) echo "<4>$machine no longer lists $dataset: what this hub holds of it is kept, and judged current no more" ;; esac
done
[ "$sent" = "$was" ] || zfs set "@DATASETS_SENT@=$sent" "$below"
for dataset in $sent; do
    parent="$below/$dataset"
    case " $tree " in *" $parent "*) ;; *) echo "<3>$machine listed $dataset, which the project does not back up of it: nothing of it is received"; exit 1 ;; esac
    # Its place in the tree, the import's to make, once: where it is not
    # there, nothing of the machine is pulled -- never a first pull into a
    # tree made anew, empty.
    there "$parent" || exit 1
    snapshots=$(printf '%s\n' "$listed" | sed -n "s|^$dataset@\([^ ]*\) \(.*\)$|\1 \2|p")
    marks=$(printf '%s\n' "$listed" | sed -n "s|^$dataset#\([^ ]*\) \([0-9]*\)$|\1 \2|p")
    # The newest generation, the one the hub received last, and the
    # snapshot it goes on from, the last received into it: by the order
    # the hub received them in, never by a name -- and among the whole ones
    # alone: one the pull refused is never the one the chain goes on from.
    generation=$(zfs list -H -o name -t filesystem -s createtxg -d 1 "$parent" | grep -vxF "$parent" |
        while read -r one; do whole "$one" && echo "$one" || true; done | tail -n 1)
    have=
    if [ -n "$generation" ]; then
        newest=$(zfs list -H -p -o name,guid -t snapshot -s createtxg -d 1 "$generation" | tail -n 1)
        have=${newest##*	}
    fi
    step() {
        snapshot=$1 guid=$2 signed=$3
        reach "$address" "send $dataset $snapshot $have" | zfs receive -u "$generation"
        here="$generation@$snapshot"
        whole "$generation" ||
            { echo "<3>$machine sent $generation as no backup is -- a volume, a dataset in the clear or under another key, or one with descendants: refused, and thinned away"; exit 1; }
        [ "$(zfs get -H -p -o value guid "$here")" = "$guid" ] ||
            { echo "<3>$here is not the snapshot $machine listed"; exit 1; }
        [ "$(zfs get -H -o value origin "$generation")" = - ] ||
            { echo "<3>$generation is a clone: $machine sent what no backup is"; exit 1; }
        trusted=0
        now=$(@TIME@ @TRUSTED@) || trusted=$?
        case $trusted in
            0) zfs set "@RECEIVED_AT@=$now" "$here" ;;
            @JUMPED@) zfs set "@RECEIVED_AT@=$now" "$here"; zfs set "@NAME_UNJUDGED@=yes" "$here" ;;
            @UNTRUSTED@) zfs set "@NAME_UNJUDGED@=yes" "$here" ;;
            *) echo "<3>@TIME@ @TRUSTED@ ended $trusted: $here is not dated"
               zfs set "@NAME_UNJUDGED@=yes" "$here" ;;
        esac
        [ "$signed" = - ] || zfs set "@SIGNED@=$signed" "$here"
        zfs hold atomos-newest "$here"
        zfs list -H -o name,userrefs -t snapshot -r "$parent" |
        while read -r held count; do
            [ "$held" != "$here" ] && [ "$count" -gt 0 ] || continue
            zfs release atomos-newest "$held" >/dev/null 2>&1 || true
        done
        have=$guid
        echo "the dataset $dataset of $machine @PULLED@ $snapshot"
        [ "$trusted" != 0 ] || judged "$snapshot" "$machine took $dataset@$snapshot" "$now" "this hub"
    }
    afresh() {
        set -- $(printf '%s\n' "$snapshots" | tail -n 1)
        generation="$parent/$1" have=
        # A name an earlier generation has -- a clock that stood back named
        # the snapshot the new one begins with -- and the new one is named
        # for its GUID besides.
        if zfs list -H -o name "$generation" >/dev/null 2>&1; then
            generation="$parent/$1-$2"
            echo "<4>an earlier generation of the backups of $dataset of $machine is named $1: the new one is $generation"
        fi
        step "$@"
    }
    if [ -z "$have" ]; then
        echo "<4>$parent holds no generation of what $machine sent: one begins, whole -- the machine's first, or the earlier ones are lost"
        afresh
    elif ! printf '%s\n%s\n' "$snapshots" "$marks" | grep -q "^[^ ]* $have\( \|$\)"; then
        # Held before the new generation is received: a pull cut short in
        # between leaves the earlier one held, never thinned unheld.
        since=${newest%%	*}
        broken "$since" || zfs hold @BROKEN_CHAIN@ "$since"
        echo "<3>$machine holds neither the snapshot nor the bookmark the backups of $dataset go on from: a new generation begins, whole, beside $generation, which @KEPT_WHOLE@ broke"
        afresh
    else
        # What the machine took after the snapshot the generation goes on
        # from, in its order: the base's place among its bookmarks, and of
        # each snapshot listed -- in the order it took them -- the place of
        # its own bookmark, or its place after the base itself.
        base=$(printf '%s\n' "$marks" | grep -n " $have$" | cut -d: -f1 | head -n 1)
        newer=$(printf '%s\n' "$snapshots" | {
            after=
            while read -r snapshot guid signed; do
                if [ "$guid" = "$have" ]; then after=yes; continue; fi
                if [ -z "$after" ] && [ -n "$base" ]; then
                    at=$(printf '%s\n' "$marks" | grep -n " $guid$" | cut -d: -f1 | head -n 1)
                    [ -n "$at" ] ||
                        echo "<4>$machine lists $dataset@$snapshot ($guid) and no bookmark of it: where it lies after the snapshot the backups go on from is unknown, and it is not received" >&2
                    [ -z "$at" ] || [ "$at" -le "$base" ] || after=yes
                fi
                [ -z "$after" ] || echo "$snapshot $guid $signed"
            done
        })
        if [ -z "$newer" ]; then
            echo "the dataset $dataset of $machine @PULLED@ its newest already"
        else
            printf '%s\n' "$newer" | while read -r snapshot guid signed; do
                if zfs list -H -o name "$generation@$snapshot" >/dev/null 2>&1; then
                    echo "<3>$machine took $dataset@$snapshot ($guid) after the snapshot $generation goes on from, under a name an earlier snapshot there holds: it is not received, and the next goes on from the one before it"
                    continue
                fi
                step "$snapshot" "$guid" "$signed"
            done
        fi
    fi
    # What was received while no time was trusted, judged once one is.
    unjudged=$(zfs list -H -o name,@NAME_UNJUDGED@ -t snapshot -s createtxg -r "$parent" | grep -v '	-$' || true)
    [ -n "$unjudged" ] || continue
    trusted=0
    now=$(@TIME@ @TRUSTED@) || trusted=$?
    [ "$trusted" = 0 ] || continue
    printf '%s\n' "$unjudged" | while IFS='	' read -r one _; do
        judged "${one#*@}" "$machine took $dataset@${one#*@}" "$now" "this hub"
        zfs inherit @NAME_UNJUDGED@ "$one"
    done
done
"#;

/// What tells whether a snapshot carries [`BROKEN_CHAIN`]
/// (`broken <snapshot>`), and lists each snapshot below a dataset that
/// does (`undecided <dataset>`): asked of the snapshots held at all alone,
/// which a hub's are but the newest of each generation and those.
const BROKEN: &str = r#"broken() {
    zfs holds -H "$1" | while read -r _ tag _; do echo "$tag"; done | grep -qx @BROKEN_CHAIN@
}
undecided() {
    zfs list -H -o name,userrefs -t snapshot -r "$1" | while read -r snapshot count; do
        [ "$count" -gt 0 ] && broken "$snapshot" && echo "$snapshot" || true
    done
}"#;

/// What thins what a hub received (Q-454): of each machine's each dataset,
/// the snapshots the hub received longer ago than it keeps -- by the time
/// its time service trusts alone, [`RECEIVED_AT`], never the machine's, and
/// nothing where none is trusted or the clock jumped ahead in this boot --
/// destroyed: never the newest of the newest generation -- the sealed one
/// the hub received last (`createtxg`), never the one of the latest name --
/// which a hold keeps besides and the next pull continues from; an earlier
/// generation thinned whole, and destroyed once it holds nothing. A
/// snapshot received while no time was trusted is dated now, and kept from
/// now. What a machine sent as no backup is, the pull refused, and the
/// receiving account cannot destroy, is taken away first, whatever its type
/// and whatever the time: every descendant below a generation, and a volume
/// or a dataset in the clear in a generation's place -- never a
/// generation's history for a property a later stream could change, which
/// is said and kept -- and a generation or a snapshot under a name no pull
/// gives, which a machine's stream chose, taken away by its full name and
/// said at the error's priority. Each machine's part is thinned in a
/// statement of its own, every list read line by line and nothing
/// destroyed but by a full name below that part (attack-r28-2: a name with
/// a space ended every later machine's thinning, and a descendant named
/// `x <pool>` could have the hub destroy its whole pool). A part that
/// cannot be thinned whole -- a destroy refused, a hold, a clone, a name a
/// stream chose -- holds back nothing but itself: it is said at the error's
/// priority naming the machine, every other machine is thinned all the
/// same, and the run ends 1 once done (attack-r22-3: one captured machine
/// stopped every other's thinning, their shares filling).
/// Nothing of a generation whose newest carries [`BROKEN_CHAIN`] is
/// thinned, said: the last copy of what a machine lost is not let go by
/// keeping before a person decided the break (D-20261225-0413-3, built in
/// the shell as the coordinator's ruling 8 of 2026-12-27 names it).
const THIN: &str = r#"#!/bin/sh
# Written by atomos: thins what this hub received, by its keeping (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
. @SETTINGS@
@SEALED@
@BROKEN@
received="$holding/@RECEIVED@"
# A part that could not be thinned whole holds back nothing but itself:
# said at the error's priority with the machine it is of, every other
# thinned all the same, and the run ends 1 once it is done (attack-r22-3).
failed=
trusted=0
now=$(@TIME@ @TRUSTED@) || trusted=$?
# A name a pull gives below a machine's part: the backup's prefix, then
# letters, digits and `-` alone. Every other a machine's stream chose.
named() {
    case $1 in @PREFIX@*) ;; *) return 1 ;; esac
    case $1 in *[!A-Za-z0-9-]*) return 1 ;; esac
}
# Nothing destroyed but by its full name, read whole, below the part of
# the machine being thinned: never a word of a name, never another's.
destroy() {
    case $2 in "$part/"?*) ;; *) echo "$2 lies outside the part of $machine, and is not destroyed"; return 1 ;; esac
    if [ "$1" = -r ]; then zfs destroy -r "$2"; else zfs destroy "$2"; fi
}
# What a pull refused, whatever the time: every descendant below a
# generation, and a volume or a dataset in the clear in a generation's
# place, taken away -- never a generation's history for a property a later
# stream could change, which is said, never pulled onto, and aged out by
# the time with the rest. One that cannot be taken away now is said, and
# the next is.
gone() {
    if said=$(destroy -r "$1" 2>&1); then
        echo "<4>$1, $2, is taken away"
    else
        echo "<3>$1 of the machine $machine, $2, stays until the next thinning: $said"
        bad=yes
    fi
}
# One machine's part, by the machine's name: each list read line by line.
thin_part() {
    machine=$1 part="$received/$1" bad=
    parents=$(zfs list -H -o name -t filesystem -d 2 "$part")
    while IFS= read -r parent; do
        [ -n "$parent" ] && [ "$parent" != "$part" ] || continue
        case ${parent#"$part/"} in */*) ;; *) continue ;; esac
        children=$(zfs list -H -o name -t filesystem,volume -d 1 "$parent")
        while IFS= read -r refused; do
            [ -n "$refused" ] && [ "$refused" != "$parent" ] || continue
            below=$(zfs list -H -o name -t filesystem,volume -d 1 "$refused")
            while IFS= read -r one; do
                [ -n "$one" ] && [ "$one" != "$refused" ] || continue
                gone "$one" "which a pull received below a generation and refused"
            done <<EOF
$below
EOF
            if ! named "${refused#"$parent/"}"; then
                gone "$refused" "under a name no pull gives a generation"
                bad=yes
                continue
            fi
            if [ "$(zfs get -H -o value type "$refused")" != filesystem ] ||
                [ "$(zfs get -H -o value encryption "$refused")" = off ]; then
                gone "$refused" "which a pull received and refused as no backup"
                continue
            elif ! sealed "$refused"; then
                echo "<4>$refused is not sealed: never pulled onto, aged out with the rest, and the pull goes on in a generation of its own"
            fi
            snapshots=$(zfs list -H -o name -t snapshot -d 1 "$refused")
            while IFS= read -r one; do
                [ -n "$one" ] || continue
                ! named "${one#*@}" || continue
                if said=$(destroy "" "$one" 2>&1); then
                    echo "<3>$one of the machine $machine, under a name no backup has, is taken away"
                else
                    echo "<3>$one of the machine $machine, under a name no backup has, stays until the next thinning: $said"
                fi
                bad=yes
            done <<EOF
$snapshots
EOF
        done <<EOF
$children
EOF
        [ "$trusted" = 0 ] || continue
        # In the order the hub received them in, never by a name: the
        # current generation is the sealed one received last. One not sealed
        # is never it.
        generations=$(zfs list -H -o name -t filesystem -s createtxg -d 1 "$parent")
        current=
        while IFS= read -r one; do
            [ -n "$one" ] && [ "$one" != "$parent" ] || continue
            ! sealed "$one" || current=$one
        done <<EOF
$generations
EOF
        while IFS= read -r generation; do
            [ -n "$generation" ] && [ "$generation" != "$parent" ] || continue
            snapshots=$(zfs list -H -o name -t snapshot -s createtxg -d 1 "$generation")
            newest=$(printf '%s\n' "$snapshots" | tail -n 1)
            if [ -n "$newest" ] && broken "$newest"; then
                echo "<4>$generation @KEPT_WHOLE@ broke after it, and no person has decided the break: nothing of it is thinned"
                continue
            fi
            while IFS= read -r snapshot; do
                [ -n "$snapshot" ] || continue
                [ "$generation" != "$current" ] || [ "$snapshot" != "$newest" ] || continue
                received_at=$(zfs get -H -p -o value -s local @RECEIVED_AT@ "$snapshot" 2>/dev/null || true)
                case $received_at in
                    ''|*[!0-9]*)
                        zfs set "@RECEIVED_AT@=$now" "$snapshot"
                        echo "$snapshot had no received time: dated now, kept from now"
                        continue ;;
                esac
                [ $((now - received_at)) -gt $((keep * 86400)) ] || continue
                if said=$(destroy "" "$snapshot" 2>&1); then
                    echo "$snapshot is past keeping, and destroyed"
                else
                    echo "<3>$snapshot of the machine $machine is past keeping and stays: $said"
                    bad=yes
                fi
            done <<EOF
$snapshots
EOF
            if [ "$generation" != "$current" ] && [ -z "$(zfs list -H -o name -t snapshot -d 1 "$generation")" ]; then
                if said=$(destroy "" "$generation" 2>&1); then
                    echo "$generation, an earlier generation, holds nothing more, and is destroyed"
                else
                    echo "<3>$generation, an earlier generation of the machine $machine, holds nothing more and stays: $said"
                    bad=yes
                fi
            fi
        done <<EOF
$generations
EOF
    done <<EOF
$parents
EOF
    [ -z "$bad" ]
}
# Each machine's part a statement of its own, `-e` in force within it: a
# fault of one -- a name its stream chose, a destroy refused -- ends that
# part alone, said with the machine's name; a `( ... ) || ...` would turn
# `-e` off within it, so the status is read after.
machines=$(zfs list -H -o name -t filesystem -d 1 "$received")
while IFS= read -r one; do
    [ -n "$one" ] && [ "$one" != "$received" ] || continue
    set +e
    ( set -e; thin_part "${one#"$received/"}" )
    ended=$?
    set -e
    [ "$ended" = 0 ] || {
        echo "<3>the part of the machine ${one#"$received/"} is not thinned whole: what holds it back is said above; every other machine's is thinned"
        failed=yes
    }
done <<EOF
$machines
EOF
case $trusted in
    0) echo "what $holding holds is thinned to $keep days" ;;
    @UNTRUSTED@|@JUMPED@) ;;
    *) echo "<3>@TIME@ @TRUSTED@ ended $trusted: nothing is dated or destroyed"; failed=yes ;;
esac
[ -z "$failed" ] || { echo "<3>what the thinning could not destroy is said above, by machine; every other was thinned"; exit 1; }
"#;

/// What fetches a pool's backups back from the hub (Q-454), given the pool
/// and `newest`, `ordered` -- the moment the pool's restore order names,
/// where the image carries one not carried out yet, and nothing where it
/// carries none -- or a moment: what an earlier fetch left taken away, once
/// the hub answered with its list; then of the moments the hub holds a backup of each of the pool's datasets at,
/// the one asked, the same for every dataset, each received whole below the
/// pool's [`STAGING`] -- whose `volmode=none` keeps a volume from a device
/// -- and held to being received whole ([`WHOLE`]) and to the GUID it was
/// listed with, and the moment and each signature kept beside it for the
/// check. `newest` is the machine's own newest that the hub holds, by the
/// chain and never by a name ([`CHAINED`]): the newest moment its bookmarks
/// hold that the hub lists of every dataset with the bookmark's GUID, each
/// later one the machine took said at the warning level -- a hub that is
/// late, or withholds them; where no bookmark of the machine's confirms one
/// -- a pool made anew -- the last the hub lists, in the order it received
/// them in, said unconfirmed at the warning level. A moment asked by name
/// is taken as named. Whichever moment it is, where its name lies after the
/// time the machine's time service trusts, said at the warning level
/// ([`JUDGED`]). Each dataset is fetched alone: one that is not what it is
/// held to is said naming the hub, destroyed whole -- a volume, a descendant
/// too -- and the next fetched; one whose receive fails, which leaves
/// nothing, is said and the next fetched; the check then refuses that one
/// alone. Nothing is destroyed for a connection that failed: where it cannot
/// be made, or ends, the fetch ends failed there ([`REACHED`]). Where the hub holds no moment of every dataset
/// yet, it ends [`NOTHING_TO_FETCH`]; where it fetched none, 1.
const FETCH: &str = r##"#!/bin/sh
# Written by atomos: fetches a pool's backups of one moment back from the
# hub, beside the pool (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
pool=$1 asked=$2
. @SETTINGS@
@REACHED@
@GRAMMAR@
@JUDGED@
@PENDING@
@MARK@
@RESTORED_DATASETS@
@SEALED@
@WHOLE@
@PLACED_DATASETS@
already=
if [ "$asked" = ordered ]; then
    pended=$(pending "$pool")
    set -- $pended
    [ "${1:-}" = restore ] || { echo "the pool $pool has no restore order to fetch for"; exit 0; }
    order=$2 asked=$3
    marked=$(mark "$pool")
    [ "${marked%% *}" != "$order" ] ||
        { echo "the backups of $pool are fetched and checked for the restore $order already"; exit 0; }
    # In place in part at an earlier start: the datasets left, as of the
    # moment the others are, so that the pool is restored to one moment.
    done=$(placed "$pool" "$order")
    if [ -n "$done" ]; then
        set -- $done
        asked=${1#@PREFIX@}
        shift
        already=" $* "
    fi
fi
connect "$hub" ||
    { echo "<3>the hub is not reached at $hub: nothing of $pool is fetched, and what an earlier fetch left stays as it is"; exit 1; }
listed=$(reach "$hub" list)
grammar "the hub" "$listed"
# What an earlier fetch left goes once the hub answered, never before.
@RELEASE_PROGRAM@ "$pool"
names=$(for name in $(restored "$pool"); do
    case $already in *" $name "*) ;; *) echo "$name" ;; esac
done | tr '\n' ' ')
first=${names%% *}
if [ -z "$first" ] && [ -n "$already" ]; then
    echo "every dataset of $pool is in place for the restore $order: its record follows as the machine starts"
    exit 0
fi
[ -n "$first" ] || { echo "<3>the pool $pool lists no dataset a restore puts back"; exit 1; }
# One moment for the whole pool: one at which the hub holds every dataset,
# in the order it lists them, the order it received them in -- a name it
# holds twice, a clock having given it again, at its last place.
moments=$(printf '%s\n' "$listed" | awk -v pool="$pool" -v names="$names" '
BEGIN { count = split(names, dataset, " "); first = pool "/" dataset[1] }
{ split($1, at, "@") }
at[2] == "" { next }
{ has[at[1] " " at[2]] = 1 }
at[1] == first { last[at[2]] = NR; order[NR] = at[2] }
END {
    for (i = 1; i <= NR; i++) {
        if (!(i in order) || last[order[i]] != i) continue
        whole = 1
        for (d = 1; d <= count; d++) if (!((pool "/" dataset[d] " " order[i]) in has)) { whole = 0; break }
        if (whole) print order[i]
    }
}')
[ -n "$moments" ] || { echo "<4>the hub holds no moment at which it holds every dataset of $pool yet"; exit @NOTHING_TO_FETCH@; }
confirmed=
if [ "$asked" = newest ]; then
    mine=$(for name in $names; do
        { zfs list -H -p -o name,guid -t bookmark -s createtxg -d 1 "$pool/$name" 2>/dev/null || true; } | grep -F "#@PREFIX@" || true
    done)
    chained=$({ printf '%s\n' "$listed"; echo --; printf '%s\n' "$mine"; } | @CHAINED@)
    moment=$(printf '%s\n' "$chained" | head -n 1)
    if [ -n "$moment" ]; then
        confirmed=yes
        later=$(printf '%s\n' "$chained" | sed -n 2p)
        [ -z "$later" ] ||
            echo "<4>the hub holds no backup of every dataset of $pool as of $(printf '%s' "$later" | sed 's/@PREFIX@//g'), which this machine took later: the newest it holds, ${moment#@PREFIX@}, is fetched, and atomos restore --at names another"
    else
        moment=$(printf '%s\n' "$moments" | tail -n 1)
        echo "<4>no bookmark this machine keeps of $pool confirms a moment the hub holds: the last the hub received, ${moment#@PREFIX@}, is fetched, unconfirmed by this machine"
        kept=$(printf '%s\n' "$mine" | sed -n "s|^$pool/$first#@PREFIX@\([0-9TZ]*\)	.*|\1|p" | tail -n 1)
        [ -z "$kept" ] ||
            echo "<4>this machine took $pool as of $kept the latest, by its bookmarks, and the hub lists none of what they hold: a hub that withholds every one chooses the moment fetched, and atomos restore --at names another"
    fi
else
    moment="@PREFIX@$asked"
    printf '%s\n' "$moments" | grep -qx "$moment" || {
        echo "<3>the hub holds no backup of every dataset of $pool as of $asked; it holds them as of: $(printf '%s\n' "$moments" | sed 's/@PREFIX@//' | tr '\n' ' ')"
        exit 1
    }
fi
refused() {
    echo "<3>$1"
    if zfs list -H -o name "$fetched" >/dev/null 2>&1; then
        zfs destroy -r "$fetched"
        echo "$fetched is taken away whole"
    fi
}
got=0
for name in $names; do
    if [ -n "$confirmed" ]; then
        guid=$(printf '%s\n' "$mine" | sed -n "s|^$pool/$name#$moment	\([0-9]*\)$|\1|p")
        line=$(printf '%s\n' "$listed" | grep "^$pool/$name@$moment $guid " | tail -n 1)
    else
        line=$(printf '%s\n' "$listed" | grep "^$pool/$name@$moment " | tail -n 1)
    fi
    set -- $line
    guid=$2 signed=$3
    fetched="$pool/@STAGING@/$name"
    # Kept as fetched at an earlier start, for the order it waits for.
    if [ "$(zfs get -H -p -o value guid "$fetched@$moment" 2>/dev/null || true)" = "$guid" ]; then
        echo "$fetched stays as it was fetched as of ${moment#@PREFIX@}"
        got=$((got + 1))
        continue
    fi
    if zfs list -H -o name "$fetched" >/dev/null 2>&1; then
        refused "$fetched, kept from an earlier fetch, is not the snapshot the hub listed as of ${moment#@PREFIX@}"
    fi
    # A receive that failed left nothing, and nothing is taken away for it:
    # the connection may have ended, which says nothing of any data.
    if ! reach "$hub" "send $pool/$name $moment" | zfs receive -u "$fetched"; then
        connected "$hub" ||
            { echo "<3>the connection to the hub ended before $pool/$name was fetched whole: the fetch ends, and what was fetched stays as it is"; exit 1; }
        echo "<3>the hub sent $pool/$name as of ${moment#@PREFIX@} as nothing that could be received"
        continue
    fi
    if ! whole "$fetched"; then
        refused "the hub sent $pool/$name as of ${moment#@PREFIX@} as no backup is -- a volume, a dataset in the clear or under another key, or one with descendants"
        continue
    fi
    if [ "$(zfs get -H -p -o value guid "$fetched@$moment")" != "$guid" ]; then
        refused "$fetched@$moment is not the snapshot the hub listed"
        continue
    fi
    [ "$signed" = - ] || zfs set "@SIGNED@=$signed" "$fetched@$moment"
    got=$((got + 1))
done
[ "$got" -gt 0 ] || { echo "<3>nothing of $pool was fetched from the hub as of ${moment#@PREFIX@}"; exit 1; }
zfs set "@MOMENT@=$moment" "$pool/@STAGING@"
echo "the datasets of $pool are fetched from the hub as of ${moment#@PREFIX@}"
trusted=0
now=$(@TIME@ @TRUSTED@) || trusted=$?
[ "$trusted" != 0 ] || judged "$moment" "the backups of $pool are fetched as of ${moment#@PREFIX@}" "$now" "this machine"
"##;

/// What carries out a pool's restore order as the machine starts (Q-300,
/// Q-454), given the pool, before anything of the pool's key is loaded or
/// mounted: nothing where the image carries no order, or the pool carried it
/// out; for a restore whose backups were fetched and checked for it, of each
/// dataset the check found whole -- those its mark names -- the live
/// dataset's own properties given to the one fetched, the live one moved
/// below [`REPLACED`] -- never mounted -- and the fetched one, received
/// whole with no descendant, renamed into its place and recorded put in
/// place ([`PLACED`], with the moment), refused while an earlier restore's
/// replaced datasets are kept unconfirmed; for a confirmation, what that
/// restore replaced destroyed. A dataset the check refused, or whose slow
/// read it stopped, is not put in place: it is said with the check's reason
/// ([`REFUSED`]), and the order stays pending for it -- fetched and checked
/// again as of the same moment at the next start, and put in place at the
/// start after -- while the services of the datasets in place start now. A
/// later pass that refuses, or whose command fails before it moves a dataset
/// aside, once datasets are in place spends the mark as such a pass does, so
/// that the key holds back only what it moved aside and did not record
/// (REQ-ZFS-21); one whose command fails while a dataset stands between its
/// rename aside, or its rename into place, and its record keeps the mark, so
/// that the next start takes that dataset up where it was. Taken up again
/// where a start cut short left it: each step is one ZFS command; a dataset
/// renamed into its place and not yet recorded is known by its snapshot's
/// GUID and recorded then; and the order is recorded carried out
/// ([`RESTORED`]) once every dataset is in place, before the check's mark,
/// the fetch's moment and the records are taken away, so that a stop at any
/// step leaves either an order not yet recorded, whose next start takes it
/// up where it was and records it, or one recorded, which [`PENDING`] reads
/// alone. A mark left beside the record is read only behind [`PENDING`],
/// once a later order is pending, whose order it does not name, and the next
/// check marks anew. A moment left beside it is read only by a check a
/// person starts (atomos-backup's, given `asked`, which reads no order),
/// which finds nothing below the staging as of it and fails saying so; the
/// release at the next start takes it away.
const RESTORE: &str = r#"#!/bin/sh
# Written by atomos: carries out a pool's restore order before its datasets
# are mounted (Q-300, Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
pool=$1
@SEALED@
@WHOLE@
@PENDING@
@MARK@
@RESTORED_DATASETS@
@PLACED_DATASETS@
pended=$(pending "$pool")
set -- $pended
[ "$#" -gt 0 ] || exit 0
kind=$1 order=$2
replaced="$pool/@REPLACED@"
if [ "$kind" = confirm ]; then
    if zfs list -H -o name "$replaced" >/dev/null 2>&1; then
        zfs destroy -r "$replaced"
        echo "what the restore $order replaced in $pool is destroyed, as confirmed"
    fi
    zfs set "@CONFIRMED@=$order" "$pool"
    exit 0
fi
staged="$pool/@STAGING@"
# Why the check refused a dataset for this order, where it did.
refusal() {
    record=$(zfs get -H -o value -s local @REFUSED@ "$pool" 2>/dev/null || true)
    case $record in
        "$order | $1: "*|"$order | "*" | $1: "*) rest=${record#*"| $1: "}; echo "${rest%% | *}" ;;
        *) echo "it was not fetched, or its read was stopped before it ended" ;;
    esac
}
done=$(placed "$pool" "$order")
in_place=" ${done#* } "
# The datasets the order still waits for, of those put in place so far.
left_of() {
    left=
    for name in $(restored "$pool"); do
        case $1 in *" $name "*) ;; *) left="$left $name" ;; esac
    done
    echo "$left"
}
set -- $(mark "$pool")
if [ "${1:-}" = "$order" ]; then
    # A refusal, or a command that failed before it moved a dataset aside --
    # the copy of the live one's properties among them --, once the order
    # put datasets in place at an earlier start, spends the check's mark as
    # the end of a pass does: those in place are recorded and their services
    # start, and the rest is fetched and checked again at a later start. One
    # that failed while a dataset stands between its rename aside, or its
    # rename into place, and its record (`moving`) keeps the mark, so that
    # the next start's restore takes that dataset up where it was, with what
    # was fetched, as after a stop; a stop by SIGKILL runs no trap: the mark
    # stays, and the key waits for the next start's restore (REQ-ZFS-21).
    moving=
    if [ -n "$done" ]; then
        trap 'ended=$?; if [ "$ended" -ne 0 ] && [ -z "$moving" ]; then zfs inherit @ORDERED@ "$pool" || true; fi; exit "$ended"' EXIT
    fi
    moment=$2
    shift 2
    [ -z "$done" ] || [ "${done%% *}" = "$moment" ] ||
        { echo "<3>the restore $order of $pool put datasets in place as of ${done%% *}, and its check marked others as of $moment: nothing more is put in place"; exit 1; }
    # The GUID the check read of each dataset it found whole: `<name>=<guid>`.
    checked=" $* "
    checked_of() {
        case $checked in
            *" $1="*) rest=${checked#*" $1="}; echo "${rest%% *}" ;;
        esac
    }
    if zfs list -H -o name "$replaced" >/dev/null 2>&1; then
        earlier=$(zfs get -H -o value -s local @ORDERED@ "$replaced" 2>/dev/null || true)
        if [ "$earlier" != "$order" ] && [ -n "$(zfs list -H -o name -t filesystem -d 1 "$replaced" | tail -n +2)" ]; then
            echo "<3>$replaced still keeps what the restore $earlier replaced: confirm it first (atomos restore --confirm), and the restore $order follows"
            exit 1
        fi
    else
        zfs create -u -o canmount=off -o mountpoint=none "$replaced"
    fi
    zfs set "@ORDERED@=$order" "$replaced"
    for name in $(restored "$pool"); do
        case $in_place in *" $name "*) continue ;; esac
        guid=$(checked_of "$name")
        [ -n "$guid" ] || continue
        if zfs list -H -o name "$staged/$name" >/dev/null 2>&1; then
            whole "$staged/$name" || { echo "<3>$staged/$name is not encrypted under a key of its own, a filesystem with no descendant: nothing is put in place"; exit 1; }
            # What the check read whole, and nothing since: the snapshot of
            # its GUID, and no later one received onto it.
            newest=$(zfs list -H -o name -t snapshot -s createtxg -d 1 "$staged/$name" | tail -n 1)
            [ "$newest" = "$staged/$name@$moment" ] && [ "$(zfs get -H -p -o value guid "$newest")" = "$guid" ] ||
                { echo "<3>$staged/$name is not what the check read whole for the restore $order: nothing is put in place"; exit 1; }
        elif ! zfs list -H -o name "$replaced/$name" >/dev/null 2>&1 ||
            [ "$(zfs get -H -p -o value guid "$pool/$name@$moment" 2>/dev/null || true)" != "$guid" ]; then
            # Put in place by a stop before its record: the live one moved
            # aside, and the one there of the GUID read. A live dataset of
            # that GUID alone is no proof: the one the backup was taken of
            # holds the snapshot too (atomos-pools-model's `restoring`).
            echo "<3>nothing of $pool/$name was fetched for the restore $order"
            exit 1
        fi
    done
    placed_now=${done:-$moment}
    for name in $(restored "$pool"); do
        live="$pool/$name"
        case $in_place in *" $name "*) continue ;; esac
        guid=$(checked_of "$name")
        if [ -z "$guid" ]; then
            echo "<4>$live stays as it is, and the restore $order waits for it: $(refusal "$name")"
            continue
        fi
        if zfs list -H -o name "$staged/$name" >/dev/null 2>&1; then
            if zfs list -H -o name "$live" >/dev/null 2>&1; then
                zfs get -H -p -o property,value -s local all "$live" |
                while IFS='	' read -r property value; do
                    case $property in encryption*|keyformat|keylocation|keystatus|pbkdf2*|atomos:*) continue ;; esac
                    zfs set "$property=$value" "$staged/$name"
                done
                moving=$name
                zfs rename "$live" "$replaced/$name"
            fi
            moving=$name
            # Never mounted, where a stop came between its rename and this too.
            if zfs list -H -o name "$replaced/$name" >/dev/null 2>&1; then
                zfs set canmount=off "$replaced/$name"
            fi
            zfs rename "$staged/$name" "$live"
            echo "the dataset $name of $pool is its backup as of ${moment#@PREFIX@} now"
        fi
        # Recorded once in place: a stop before this leaves it known by the
        # live one moved aside and the GUID of its snapshot, and recorded at
        # the next start.
        moving=$name
        placed_now="$placed_now $name"
        zfs set "@PLACED@=$order $placed_now" "$pool"
        moving=
    done
    left=$(left_of " ${placed_now#* } ")
    if [ -n "$left" ]; then
        # The mark is spent: what is left is fetched and checked again.
        zfs inherit @ORDERED@ "$pool"
        echo "<4>the restore $order of $pool is in place but for$left, which a later start puts in place; what it replaced is kept in $replaced until it is confirmed"
        exit 0
    fi
else
    left=$(left_of "$in_place")
    # Every dataset in place, its record cut short by a stop: recorded
    # now. Otherwise the order waits, each dataset left said with why.
    if [ -z "$done" ] || [ -n "$left" ]; then
        echo "<5>the restore $order of $pool waits: its backups are not fetched and checked for it yet"
        for name in $left; do
            [ -z "$done" ] || echo "<4>$pool/$name waits for the restore $order: $(refusal "$name")"
        done
        exit 0
    fi
fi
# Recorded carried out first: a stop after it leaves the order done, one
# before it the order taken up again at the next start, and recorded then.
zfs set "@RESTORED@=$order" "$pool"
zfs inherit @ORDERED@ "$pool"
zfs inherit @MOMENT@ "$staged"
zfs inherit @PLACED@ "$pool"
zfs inherit @REFUSED@ "$pool"
echo "the restore $order of $pool is in place; what it replaced is kept in $replaced until it is confirmed"
"#;

/// What takes away what a fetch left below a pool's [`STAGING`], given the
/// pool: everything, of every type -- a volume a hub sent too --, but what
/// was fetched and checked for a restore order the image carries and the
/// pool has not carried out.
const RELEASE: &str = r#"#!/bin/sh
# Written by atomos: takes away what a fetch of a pool's backups left
# (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
pool=$1
@PENDING@
@MARK@
@PLACED_DATASETS@
@REFUSED_DATASETS@
staged="$pool/@STAGING@"
pended=$(pending "$pool")
set -- $pended
marked=$(mark "$pool")
if [ "${1:-}" = restore ] && [ "${marked%% *}" = "$2" ]; then
    echo "what was fetched for the restore $2 of $pool stays until it is put in place"
    exit 0
fi
# A restore order in place in part: what was fetched for a dataset it
# waits for, as of the moment the others are in place, stays for the next
# check -- a filesystem its check did not refuse; the rest is fetched anew.
order= kept=
if [ "${1:-}" = restore ]; then
    order=$2
    done=$(placed "$pool" "$order")
    if [ -n "$done" ] && [ "$(zfs get -H -o value -s local @MOMENT@ "$staged" 2>/dev/null || true)" = "${done%% *}" ]; then
        kept=yes
    fi
fi
for fetched in $(zfs list -H -o name -t filesystem,volume -d 1 "$staged" | tail -n +2); do
    name=${fetched##*/}
    if [ -n "$kept" ] && [ "$(zfs get -H -o value type "$fetched")" = filesystem ] &&
        ! refused_for "$pool" "$order" "$name"; then
        echo "$fetched stays: the restore $order of $pool waits for it"
        continue
    fi
    zfs destroy -r "$fetched"
    echo "$fetched is taken away"
done
[ -n "$kept" ] || zfs inherit @MOMENT@ "$staged"
"#;

/// What tells whether a dataset of a hub's tree is there (`there
/// <dataset>`), and says it as an error where it is not: the import of the
/// hub's pool makes each once
/// ([`Holding::tree`](atomos_config::schema::backup::Holding::tree)), and
/// nothing of the backup's makes one anew, empty (the owner's
/// D-20261225-0413-3).
const THERE: &str = r#"there() {
    zfs list -H -o name "$1" >/dev/null 2>&1 && return 0
    echo "<3>$1, which the import of its pool makes once, is not there: nothing is received below it, and it is not made anew, empty, as though nothing had ever been"
    return 1
}"#;

/// A program of the backup's, its placeholders filled.
#[must_use]
pub fn program(text: &str) -> String {
    text.replace("@REACHED@", REACHED)
        .replace("@GRAMMAR@", GRAMMAR)
        .replace("@BROKEN@", BROKEN)
        .replace("@THERE@", THERE)
        .replace("@JUDGED@", JUDGED)
        .replace("@CHAINED@", CHAINED)
        .replace("@AHEAD@", &NAMED_AHEAD_AT_MOST.to_string())
        .replace("@LISTED@", LISTED)
        .replace("@WHOLE@", WHOLE)
        .replace("@SEALED@", SEALED)
        .replace("@PENDING@", PENDING)
        .replace("@MARK@", MARK)
        .replace("@RESTORED_DATASETS@", RESTORED_DATASETS)
        .replace("@DATASETS_SENT@", DATASETS_SENT)
        .replace("@PLACED_DATASETS@", PLACED_DATASETS)
        .replace("@REFUSED_DATASETS@", REFUSED_DATASETS)
        .replace("@PLACED@", PLACED)
        .replace("@REFUSED@", REFUSED)
        .replace("@DATASETS@", DATASETS)
        .replace("@HEADROOM@", &HEADROOM.to_string())
        .replace("@SETTINGS@", SETTINGS)
        .replace("@SOURCES@", SOURCES)
        .replace("@ORDERS@", ORDERS)
        .replace("@KNOWN_HOSTS@", KNOWN_HOSTS)
        .replace("@RELEASE_PROGRAM@", RELEASE_PROGRAM)
        .replace("@RECEIVED_AT@", RECEIVED_AT)
        .replace("@TAKEN_AT@", TAKEN_AT)
        .replace("@NAME_UNJUDGED@", NAME_UNJUDGED)
        .replace("@TIME@", atomos_programs::TIME.path)
        .replace("@BACKUP@", atomos_programs::BACKUP.path)
        .replace("@TRUSTED@", TRUSTED)
        .replace("@JUMPED@", &JUMPED.to_string())
        .replace("@UNTRUSTED@", &UNTRUSTED.to_string())
        .replace("@RECEIVED@", RECEIVED)
        .replace("@POOLS@", atomos_programs::POOLS.path)
        .replace("@STAGING@", STAGING)
        .replace("@REPLACED@", REPLACED)
        .replace("@SIGNED@", SIGNED)
        .replace("@MOMENT_MARKER@", MOMENT_MARKER)
        .replace("@MOMENT@", MOMENT)
        .replace("@NOTHING_TO_FETCH@", &NOTHING_TO_FETCH.to_string())
        .replace("@ORDERED@", ORDERED)
        .replace("@RESTORED@", RESTORED)
        .replace("@CONFIRMED@", CONFIRMED)
        .replace("@NAMESPACE@", NAMESPACE)
        .replace("@PREFIX@", SNAPSHOT_PREFIX)
        .replace("@SNAPSHOTTED@", SNAPSHOTTED)
        .replace("@PULLED@", PULLED)
        .replace("@BROKEN_CHAIN@", BROKEN_CHAIN)
        .replace("@KEPT_WHOLE@", KEPT_WHOLE)
        .replace("@LOCAL_KEEP@", &LOCAL_KEEP_DAYS.to_string())
        .replace("@BOOKMARK_KEEP@", &BOOKMARK_DAYS.to_string())
        .replace("@PORT@", &PORT.to_string())
        .replace("@KEX@", SSH.key_exchange)
        .replace("@CIPHERS@", SSH.ciphers)
        .replace("@MACS@", SSH.macs)
        .replace("@HOST_KEY@", SSH.key)
        .replace("@KEY@", KEY)
        .replace(
            "@ACCOUNTS@",
            &[
                ENDPOINT_ACCOUNT,
                SNAPSHOT_ACCOUNT,
                THIN_ACCOUNT,
                RESTORE_ACCOUNT,
            ]
            .join(" "),
        )
        .replace("@ENDPOINT_ACCOUNT@", ENDPOINT_ACCOUNT)
        .replace("@SNAPSHOT_ACCOUNT@", SNAPSHOT_ACCOUNT)
        .replace("@THIN_ACCOUNT@", THIN_ACCOUNT)
        .replace("@RESTORE_ACCOUNT@", RESTORE_ACCOUNT)
        .replace("@SENDS@", &SENDS.to_string())
        .replace("@SNAPSHOTS@", &SNAPSHOTS.to_string())
        .replace("@RECEIVES@", &RECEIVES.to_string())
        .replace("@THINS@", &THINS.to_string())
        .replace("@RESTORES@", &RESTORES.to_string())
}

#[cfg(test)]
mod tests;
