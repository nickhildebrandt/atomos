// SPDX-License-Identifier: Apache-2.0

//! The backup's programs (Q-454), as the image carries them below
//! `/usr/lib/atomos`: POSIX shell, each run by one unit as one account, with
//! the powers of ZFS's that account was given and nothing else. Their
//! placeholders, `@NAME@`, are filled by [`program`] from the schema's names.

use atomos_backup_moment::SNAPSHOT_PREFIX;
use atomos_config::expectations::{SSH_CIPHERS, SSH_KEX, SSH_MACS};
use atomos_config::schema::backup::{
    ALLOWED_SIGNERS, BOOKMARK_DAYS, CONFIRMED, DATASETS, ENDPOINT_ACCOUNT, LOCAL_KEEP_DAYS,
    MARKED_MOMENT, MARKER_DIRECTORY, MOMENT, MOMENT_MARKER, NAMESPACE, NOTHING_TO_FETCH, ORDERED,
    ORDERS, PORT, PULLED, READ_WHOLE, RECEIVED, RECEIVED_AT, RECEIVES, REPLACED, RESTORE_ACCOUNT,
    RESTORED, RESTORES, SENDS, SETTINGS, SIGNED, SNAPSHOT_ACCOUNT, SNAPSHOTS, SNAPSHOTTED, STAGING,
    TAKEN_AT, THIN_ACCOUNT, THINS,
};
use atomos_time::program::{JUMPED, TRUSTED, UNTRUSTED};

/// Where a hub keeps what it knows of each machine it pulls, a file each,
/// named for the machine: its address, its pools and the account it is
/// received as.
pub const SOURCES: &str = "/etc/atomos/backup/sources";

/// The host keys of the endpoints this machine reaches, each under its
/// address and port, as the SSH client checks them.
pub const KNOWN_HOSTS: &str = "/etc/atomos/backup/known_hosts";

/// What makes the directories of a pool's moment markers, given the pool.
pub const MARK_PROGRAM: &str = "/usr/lib/atomos/mark-a-pool";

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

/// What checks what was fetched, given the pool and `asked` or `ordered`.
pub const CHECK_PROGRAM: &str = "/usr/lib/atomos/check-a-restore";

/// What carries out a pool's restore order as the machine starts, given the
/// pool.
pub const RESTORE_PROGRAM: &str = "/usr/lib/atomos/restore-a-pool";

/// What takes away what a fetch left, given the pool.
pub const RELEASE_PROGRAM: &str = "/usr/lib/atomos/release-a-restore";

/// What grants the backup's accounts their powers over ZFS.
pub const DELEGATION_PROGRAM: &str = "/usr/lib/atomos/delegate-the-backup";

/// Every program, where the image carries it and what it is.
pub const PROGRAMS: [(&str, &str); 10] = [
    (MARK_PROGRAM, MARKERS),
    (SNAPSHOT_PROGRAM, SNAPSHOT),
    (ENDPOINT_PROGRAM, ENDPOINT),
    (PULL_PROGRAM, PULL),
    (THIN_PROGRAM, THIN),
    (FETCH_PROGRAM, FETCH),
    (CHECK_PROGRAM, CHECK),
    (RESTORE_PROGRAM, RESTORE),
    (RELEASE_PROGRAM, RELEASE),
    (DELEGATION_PROGRAM, DELEGATION),
];

/// Where the order check leaves word that it marked what it checked for
/// the order, below its runtime directory: what the restart waits for.
pub const MARKED: &str = "/run/atomos-restore";

/// The credential the endpoint is given its host key under.
pub const HOST: &str = "host";

/// The credential a unit that logs in elsewhere is given its key under, a
/// check its pool's key, and the snapshots the key they sign with.
pub const KEY: &str = "key";

/// What every program of the backup's reaches an endpoint with: OpenSSH's
/// client, told nothing but what this says -- the key, the one host key it
/// accepts for the address, and no agent, no forwarding, no prompt -- and
/// reading nothing of its own input (`-n`), which is the list a program's
/// loop reads.
const REACHED: &str = r#"reach() {
    ssh -n -T -F /dev/null -p @PORT@ -i "$CREDENTIALS_DIRECTORY/@KEY@" -o IdentitiesOnly=yes \
        -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=@KNOWN_HOSTS@ \
        -o GlobalKnownHostsFile=/dev/null -o ForwardAgent=no -o ForwardX11=no \
        -o ClearAllForwardings=yes -o ServerAliveInterval=30 -o KexAlgorithms=@KEX@ \
        -o Ciphers=@CIPHERS@ -o MACs=@MACS@ -o HostKeyAlgorithms=ssh-ed25519 \
        "@ENDPOINT_ACCOUNT@@$1" "$2"
}"#;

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

/// What the check marked of a pool's restore order, given the pool:
/// `<order> <moment> <guid>...`, the GUID of each dataset it read whole, in
/// the order its list names them -- kept on the pool's own dataset, where
/// only root sets a property, never below [`STAGING`], where the account
/// that fetched may.
const MARK: &str = r#"mark() {
    zfs get -H -o value -s local @ORDERED@ "$1" 2>/dev/null || true
}"#;

/// The datasets of a pool a restore puts back, from its list: those of the
/// pool's key. The early key's -- the journal and the device vault -- are
/// sent to the hub, and never put back: a pool made anew has another early
/// key, under which they would not open.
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

/// What makes the directory of each [`MOMENT_MARKER`] of a pool, given the
/// pool, run as the snapshots' account right before each of its snapshots:
/// made anew -- its own, so that it writes the marker there -- wherever
/// anything else stands in its place: a directory a service's own start
/// gave its account, as systemd gives a state directory whose root is not
/// its account's everything below it; or a link, which is removed and never
/// followed.
const MARKERS: &str = r#"#!/bin/sh
# Written by atomos: makes the directory of each moment marker of a pool the
# snapshots' account's own (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
pool=$1
while read -r name path key; do
    case $name in '#'*|'') continue ;; esac
    [ "$key" = pool ] || continue
    directory="$path/@MARKER_DIRECTORY@"
    kept=$(stat -c '%F %U %a' "$directory" 2>/dev/null || true)
    [ "$kept" != "directory @SNAPSHOT_ACCOUNT@ 755" ] || continue
    rm -rf -- "$directory"
    mkdir -m 0755 "$directory"
    echo "$directory is made for the moment marker of $pool/$name"
done < "@DATASETS@/$pool"
"#;

/// What takes a pool's snapshots (Q-454), given the pool: each dataset of
/// the pool's key given its [`MOMENT_MARKER`] first; every dataset its list
/// names snapshotted by one `zfs snapshot`, at one moment, under a name of
/// the moment; each bookmarked, and signed with the machine's own key
/// (SSHSIG, [`NAMESPACE`]) over its machine, its name and its GUID, the
/// signature kept in [`SIGNED`]; and then, by the time the time service
/// trusts alone (`atomos-time trusted`, decision 0207) -- none where none is
/// trusted, or where the clock jumped ahead in this boot, when nothing is
/// destroyed -- each snapshot dated ([`TAKEN_AT`]) and, of each dataset,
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
# Each dataset a restore puts back marked with the moment first, inside its
# encrypted data, where ZFS's MACs cover the marker with the rest: a hub
# that sends a snapshot back under a later one's name or GUID cannot make it
# name that moment.
while read -r dataset path key; do
    case $dataset in '#'*|'') continue ;; esac
    [ "$key" = pool ] || continue
    printf '%s\n' "@NAMESPACE@ $machine $pool/$dataset@$name" > "$path/@MOMENT_MARKER@" ||
        { echo "<3>the moment marker of $pool/$dataset cannot be written in $path: nothing is snapshotted"; exit 1; }
done < "$list"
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
    @UNTRUSTED@|@JUMPED@) exit 0 ;;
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
/// what its endpoint lists, held to the grammar a list has; then, of each
/// dataset, every snapshot newer than the hub's newest, a step each from the
/// one before -- from its bookmark where the machine thinned the snapshot --
/// into the dataset's newest generation, and the newest whole into a
/// generation of its own where the hub holds none, or where the machine
/// holds neither the snapshot nor the bookmark the newest generation goes on
/// from: a pool made anew, a restore. Each received without `-F`, held to
/// the GUID it was listed with and to being no clone, given the time the
/// hub received it -- the time its time service trusts (`atomos-time
/// trusted`), none where none is trusted -- and the signature it was listed
/// with, and the newest
/// held -- every other hold of the pull's let go, so that keeping thins an
/// earlier generation whole.
const PULL: &str = r#"#!/bin/sh
# Written by atomos: pulls a machine's backups, raw, to this hub (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
. @SETTINGS@
machine=$1
. "@SOURCES@/$machine"
@REACHED@
@GRAMMAR@
below="$holding/@RECEIVED@/$machine"
listed=$(reach "$address" list)
grammar "$machine" "$listed"
# A machine that has taken no snapshot yet has nothing to pull: said, and no
# fault of the pull's -- how old the newest backup is says the rest.
printf '%s\n' "$listed" | grep -q @ || { echo "<5>$machine lists no snapshot yet: nothing to pull"; exit 0; }
for dataset in $(printf '%s\n' "$listed" | sed -n 's/@.*//p' | sort -u); do
    case " $pools " in *" ${dataset%/*} "*) ;; *) echo "<3>$machine listed $dataset, of no pool it has"; exit 1 ;; esac
    parent="$below/$dataset"
    zfs list -H -o name "$parent" >/dev/null 2>&1 || zfs create -u -p "$parent"
    snapshots=$(printf '%s\n' "$listed" | sed -n "s|^$dataset@\([^ ]*\) \(.*\)$|\1 \2|p")
    marks=$(printf '%s\n' "$listed" | sed -n "s|^$dataset#\([^ ]*\) \([0-9]*\)$|\1 \2|p")
    generation=$(zfs list -H -o name -t filesystem -s name -d 1 "$parent" | tail -n +2 | tail -n 1)
    have= since=
    if [ -n "$generation" ]; then
        newest=$(zfs list -H -p -o name,guid -t snapshot -s createtxg -d 1 "$generation" | tail -n 1)
        have=${newest##*	} since=${newest%%	*}
        since=${since#*@}
    fi
    step() {
        snapshot=$1 guid=$2 signed=$3
        reach "$address" "send $dataset $snapshot $have" | zfs receive -u "$generation"
        here="$generation@$snapshot"
        [ "$(zfs get -H -p -o value guid "$here")" = "$guid" ] ||
            { echo "<3>$here is not the snapshot $machine listed"; exit 1; }
        [ "$(zfs get -H -o value origin "$generation")" = - ] ||
            { echo "<3>$generation is a clone: $machine sent what no backup is"; exit 1; }
        trusted=0
        now=$(@TIME@ @TRUSTED@) || trusted=$?
        case $trusted in
            0|@JUMPED@) zfs set "@RECEIVED_AT@=$now" "$here" ;;
            @UNTRUSTED@) ;;
            *) echo "<3>@TIME@ @TRUSTED@ ended $trusted: $here is not dated" ;;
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
    }
    whole() {
        set -- $(printf '%s\n' "$snapshots" | tail -n 1)
        generation="$parent/$1" have=
        step "$@"
    }
    if [ -z "$have" ]; then
        whole
        continue
    fi
    if ! printf '%s\n%s\n' "$snapshots" "$marks" | grep -q "^[^ ]* $have\( \|$\)"; then
        echo "<4>$machine holds neither the snapshot nor the bookmark the backups of $dataset go on from: a new generation begins, whole"
        whole
        continue
    fi
    newer=$(printf '%s\n' "$snapshots" | while read -r snapshot guid signed; do
        [ "$snapshot" \> "$since" ] && echo "$snapshot $guid $signed" || true
    done)
    [ -n "$newer" ] || { echo "the dataset $dataset of $machine @PULLED@ its newest already"; continue; }
    printf '%s\n' "$newer" | while read -r snapshot guid signed; do step "$snapshot" "$guid" "$signed"; done
done
"#;

/// What thins what a hub received (Q-454): of each machine's each dataset,
/// the snapshots the hub received longer ago than it keeps -- by the time
/// its time service trusts alone, [`RECEIVED_AT`], never the machine's, and
/// nothing where none is trusted or the clock jumped ahead in this boot --
/// destroyed: never the newest of the newest generation, which a hold keeps
/// besides and the next pull continues from; an earlier generation thinned
/// whole, and destroyed once it holds nothing. A snapshot received while no
/// time was trusted is dated now, and kept from now.
const THIN: &str = r#"#!/bin/sh
# Written by atomos: thins what this hub received, by its keeping (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
. @SETTINGS@
trusted=0
now=$(@TIME@ @TRUSTED@) || trusted=$?
case $trusted in
    0) ;;
    @UNTRUSTED@|@JUMPED@) exit 0 ;;
    *) echo "<3>@TIME@ @TRUSTED@ ended $trusted: nothing is dated or destroyed"; exit 1 ;;
esac
for parent in $(zfs list -H -o name -t filesystem -d 3 "$holding/@RECEIVED@"); do
    case ${parent#"$holding/@RECEIVED@/"} in */*/*) ;; *) continue ;; esac
    generations=$(zfs list -H -o name -t filesystem -s name -d 1 "$parent" | tail -n +2)
    current=$(printf '%s\n' "$generations" | tail -n 1)
    for generation in $generations; do
        newest=$(zfs list -H -o name -t snapshot -s createtxg -d 1 "$generation" | tail -n 1)
        for snapshot in $(zfs list -H -o name -t snapshot -s createtxg -d 1 "$generation"); do
            [ "$generation" != "$current" ] || [ "$snapshot" != "$newest" ] || continue
            received=$(zfs get -H -p -o value -s local @RECEIVED_AT@ "$snapshot")
            case $received in
                ''|*[!0-9]*)
                    zfs set "@RECEIVED_AT@=$now" "$snapshot"
                    echo "$snapshot had no received time: dated now, kept from now"
                    continue ;;
            esac
            [ $((now - received)) -gt $((keep * 86400)) ] || continue
            if said=$(zfs destroy "$snapshot" 2>&1); then
                echo "$snapshot is past keeping, and destroyed"
            else
                echo "<4>$snapshot is past keeping and stays: $said"
            fi
        done
        if [ "$generation" != "$current" ] && [ -z "$(zfs list -H -o name -t snapshot -d 1 "$generation")" ]; then
            zfs destroy "$generation"
            echo "$generation, an earlier generation, holds nothing more, and is destroyed"
        fi
    done
done
echo "what $holding holds is thinned to $keep days"
"#;

/// What fetches a pool's backups back from the hub (Q-454), given the pool
/// and `newest`, or `ordered` -- the moment the pool's restore order names,
/// where the image carries one not carried out yet, and nothing where it
/// carries none: what an earlier fetch left taken away; then of every
/// moment the hub holds a backup of each of the pool's datasets at, the one
/// asked, the same for every dataset, each received whole below the pool's
/// [`STAGING`] and held to the GUID it was listed with, and the moment and
/// each signature kept beside it for the check. Where the hub holds no
/// moment of every dataset yet, it ends [`NOTHING_TO_FETCH`].
const FETCH: &str = r#"#!/bin/sh
# Written by atomos: fetches a pool's backups of one moment back from the
# hub, beside the pool (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
pool=$1 asked=$2
. @SETTINGS@
@REACHED@
@GRAMMAR@
@PENDING@
@MARK@
@RESTORED_DATASETS@
if [ "$asked" = ordered ]; then
    pended=$(pending "$pool")
    set -- $pended
    [ "${1:-}" = restore ] || { echo "the pool $pool has no restore order to fetch for"; exit 0; }
    order=$2 asked=$3
    marked=$(mark "$pool")
    [ "${marked%% *}" != "$order" ] ||
        { echo "the backups of $pool are fetched and checked for the restore $order already"; exit 0; }
fi
@RELEASE_PROGRAM@ "$pool"
listed=$(reach "$hub" list)
grammar "the hub" "$listed"
names=$(restored "$pool")
count=$(printf '%s\n' "$names" | grep -c . || true)
[ "$count" -gt 0 ] || { echo "<3>the pool $pool lists no dataset a restore puts back"; exit 1; }
# One moment for the whole pool: one at which the hub holds every dataset.
moments=$(for name in $names; do
    printf '%s\n' "$listed" | sed -n "s|^$pool/$name@\(@PREFIX@[0-9TZ]*\) .*|\1|p" | sort -u
done | sort | uniq -c | sed -n "s|^ *$count ||p")
[ -n "$moments" ] || { echo "<4>the hub holds no moment at which it holds every dataset of $pool yet"; exit @NOTHING_TO_FETCH@; }
if [ "$asked" = newest ]; then
    moment=$(printf '%s\n' "$moments" | tail -n 1)
else
    moment="@PREFIX@$asked"
    printf '%s\n' "$moments" | grep -qx "$moment" || {
        echo "<3>the hub holds no backup of every dataset of $pool as of $asked; it holds them as of: $(printf '%s\n' "$moments" | sed 's/@PREFIX@//' | tr '\n' ' ')"
        exit 1
    }
fi
for name in $names; do
    set -- $(printf '%s\n' "$listed" | sed -n "s|^$pool/$name@$moment \([0-9]*\) \(.*\)$|\1 \2|p" | head -n 1)
    guid=$1 signed=$2
    fetched="$pool/@STAGING@/$name"
    reach "$hub" "send $pool/$name $moment" | zfs receive -u "$fetched"
    [ "$(zfs get -H -p -o value guid "$fetched@$moment")" = "$guid" ] ||
        { echo "<3>$fetched@$moment is not the snapshot the hub listed"; exit 1; }
    [ "$signed" = - ] || zfs set "@SIGNED@=$signed" "$fetched@$moment"
done
zfs set "@MOMENT@=$moment" "$pool/@STAGING@"
echo "the datasets of $pool are fetched from the hub as of ${moment#@PREFIX@}"
"#;

/// What the check ([`CHECK_PROGRAM`]) does first, before it loads any key:
/// of each dataset below the pool's [`STAGING`] that is its own encryption
/// root and whose key is available -- one a check cut short left loaded --
/// the key let go of, and said.
pub const UNLOADED_FIRST: &str = r#"zfs list -H -o name,encryptionroot,keystatus -t filesystem -r "$staged" |
while IFS='	' read -r left root status; do
    [ "$left" = "$root" ] && [ "$status" = available ] || continue
    zfs unload-key "$left"
    echo "the key of $left, loaded before this check began, is let go of"
done"#;

/// What checks what [`FETCH`] fetched (Q-454), given the pool and `asked`,
/// or `ordered` -- where the image carries a restore order not carried out
/// yet, what was fetched for it, and nothing where it carries none. Each
/// dataset held to being sealed (`SEALED`); to being a snapshot this
/// machine took -- its GUID one a bookmark of the live dataset has, how far
/// behind the newest said, or, where the dataset keeps no bookmark of the
/// backup's, a pool made anew, its signature by the machine's own key; and
/// read whole: the pool's key loaded into it, its snapshot mounted
/// read-only in the unit's own mount namespace, its [`MOMENT_MARKER`] held
/// to naming the moment asked, and every file read, which
/// verifies the MAC of every block, the key let go again however the
/// program ends. A stop ends it by `SIGKILL` -- its unit's, as the first
/// process of a PID namespace of its own -- which ends the mount with the
/// namespace and leaves the key loaded: every check lets go first of each
/// key loaded below [`STAGING`] -- an encryption root's whose key is
/// available ([`UNLOADED_FIRST`]) -- so that a key stays loaded at most
/// until the next check reads, or the machine stops. Nothing else reads
/// what was fetched: the pool's key, which alone opens it, is the check's,
/// and the account that fetches holds no `load-key` ([`RESTORES`]) and is
/// refused every call that mounts.
/// For the order, the fetching account's powers over [`STAGING`] taken
/// back, what it checked marked on the pool's own dataset ([`MARK`]), and
/// word left in [`MARKED`] for the restart.
const CHECK: &str = r#"#!/bin/sh
# Written by atomos: checks the backups fetched back from the hub, each a
# snapshot this machine took, read whole with the pool's key (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
pool=$1 asked=$2
. @SETTINGS@
@SEALED@
@PENDING@
@MARK@
@RESTORED_DATASETS@
if [ "$asked" = ordered ]; then
    pended=$(pending "$pool")
    set -- $pended
    [ "${1:-}" = restore ] || { echo "the pool $pool has no restore order to check for"; exit 0; }
    order=$2
    marked=$(mark "$pool")
    [ "${marked%% *}" != "$order" ] ||
        { echo "the backups of $pool are checked for the restore $order already"; exit 0; }
fi
staged="$pool/@STAGING@"
moment=$(zfs get -H -o value -s local @MOMENT@ "$staged" 2>/dev/null || true)
case $moment in @PREFIX@*) ;; *) echo "<3>nothing of $pool was fetched"; exit 1 ;; esac
# A key a check cut short left loaded, let go of before this one loads
# any: its unit is stopped by SIGKILL, which runs no trap, and ZFS loads
# no key twice. What it had mounted went with its unit's mount namespace,
# which ends with its last process.
@UNLOADED_FIRST@
loaded= mounted=
let_go() {
    [ -z "$mounted" ] || umount "$mounted"
    [ -z "$loaded" ] || zfs unload-key "$loaded"
    mounted= loaded=
}
trap let_go EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
read_whole=
for name in $(restored "$pool"); do
    fetched="$staged/$name" live="$pool/$name"
    snapshot="$fetched@$moment"
    zfs list -H -o name "$snapshot" >/dev/null 2>&1 || { echo "<3>nothing of $live was fetched as of ${moment#@PREFIX@}"; exit 1; }
    sealed "$fetched" || { echo "<3>$fetched is not encrypted under a key of its own: no backup of this machine's"; exit 1; }
    guid=$(zfs get -H -p -o value guid "$snapshot")
    marks=$( { zfs list -H -p -o name,guid -t bookmark -s createtxg -d 1 "$live" 2>/dev/null || true; } | grep -F '#@PREFIX@' || true)
    position=
    [ -z "$marks" ] || position=$(printf '%s\n' "$marks" | grep -n "	$guid$" | cut -d: -f1 | head -n 1)
    if [ -n "$position" ]; then
        behind=$(( $(printf '%s\n' "$marks" | grep -c .) - position ))
        known="a bookmark of $live has its GUID, $behind snapshots behind the newest"
    else
        # No bookmark of the live dataset's has the GUID: a pool made anew,
        # which may have taken snapshots of its own since, or one that lost
        # its bookmarks. Its own signature, over its name, the moment and
        # the GUID, is what makes it this machine's then.
        if [ -n "$marks" ]; then
            unknown="no bookmark of $live has its GUID"
        else
            unknown="$live keeps no bookmark"
        fi
        signed=$(zfs get -H -o value -s local @SIGNED@ "$snapshot" 2>/dev/null || true)
        case $signed in ''|-|*[!A-Za-z0-9+/=]*) echo "<3>the hub sent $live as of ${moment#@PREFIX@} as a snapshot this machine never took: $unknown, and the hub sent its backup unsigned"; exit 1 ;; esac
        signature=$(mktemp)
        { echo '-----BEGIN SSH SIGNATURE-----'; printf '%s\n' "$signed" | fold -w 70; echo '-----END SSH SIGNATURE-----'; } > "$signature"
        printf '%s\n' "@NAMESPACE@ $machine $live@$moment $guid" |
            ssh-keygen -q -Y verify -f @ALLOWED_SIGNERS@ -I "$machine" -n @NAMESPACE@ -s "$signature" >/dev/null ||
            { echo "<3>the hub sent $live as of ${moment#@PREFIX@} as a snapshot this machine never took: $unknown, and it is under no signature of this machine's"; exit 1; }
        known="$unknown, and this machine's signature holds its GUID"
    fi
    zfs load-key -L "file://$CREDENTIALS_DIRECTORY/@KEY@" "$fetched"
    loaded=$fetched
    at=$(mktemp -d)
    mount -t zfs -o ro "$snapshot" "$at"
    mounted=$at
    # The moment it is: the marker the snapshot took with the data, under
    # the MACs a hub cannot forge -- never the name or the GUID the hub
    # sent it under. Read as a file of the snapshot's own, never through a
    # link out of it, and said only as far as it is a marker.
    marker="$at/@MOMENT_MARKER@" marked=
    [ -L "${marker%/*}" ] || [ -L "$marker" ] || [ ! -f "$marker" ] ||
        marked=$(head -c 512 "$marker" | head -n 1)
    case $marked in
        "@NAMESPACE@ $machine $live@$moment") ;;
        "@NAMESPACE@ "*) echo "<3>the hub sent $live as of ${moment#@PREFIX@} as a snapshot of another moment: its moment marker names ${marked#@NAMESPACE@ }"; exit 1 ;;
        *) echo "<3>the hub sent $live as of ${moment#@PREFIX@} without the moment marker every snapshot of it carries"; exit 1 ;;
    esac
    files=$(find "$at" -xdev -type f | grep -c . || true)
    find "$at" -xdev -type f -exec cat -- {} + >/dev/null
    let_go
    read_whole="$read_whole $guid"
    echo "the dataset $name of $pool restores as of ${moment#@PREFIX@}, @MARKED_MOMENT@: $files @READ_WHOLE@, every block's MAC held; $known"
done
if [ "$asked" = ordered ]; then
    # What was read whole, beyond the reach of the account that fetched it:
    # its powers over what it fetched taken back until the next start, and
    # each GUID marked where only root marks.
    zfs unallow -r -u @RESTORE_ACCOUNT@ "$staged"
    zfs set "@ORDERED@=$order $moment$read_whole" "$pool"
    : > "@MARKED@/$pool"
    echo "the backups of $pool as of ${moment#@PREFIX@} are fetched and checked for the restore $order: the machine starts again to put them in place"
fi
"#;

/// What carries out a pool's restore order as the machine starts (Q-300,
/// Q-454), given the pool, before anything of the pool's key is loaded or
/// mounted: nothing where the image carries no order, or the pool carried it
/// out; for a restore whose backups were fetched and checked for it, each
/// live dataset's own properties given to the one fetched, the live one
/// moved below [`REPLACED`] -- never mounted -- and the fetched one renamed
/// into its place, refused while an earlier restore's replaced datasets are
/// kept unconfirmed; for a confirmation, what that restore replaced
/// destroyed. Taken up again where a start cut short left it: each step is
/// one ZFS command, and the order is recorded carried out ([`RESTORED`])
/// before the check's mark and the fetch's moment are taken away, so that a
/// stop at any step leaves either an order not yet recorded, whose next
/// start takes it up where it was and records it, or one recorded, which
/// [`PENDING`] reads alone. A mark left beside the record is read only
/// behind [`PENDING`], once a later order is pending, whose order it does
/// not name, and the next check marks anew. A moment left beside it is
/// read only by a check a person starts ([`CHECK`] given `asked`, which
/// reads no [`PENDING`]), which finds nothing below the staging as of it
/// and fails saying so; the release at the next start takes it away.
const RESTORE: &str = r#"#!/bin/sh
# Written by atomos: carries out a pool's restore order before its datasets
# are mounted (Q-300, Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
pool=$1
@SEALED@
@PENDING@
@MARK@
@RESTORED_DATASETS@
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
set -- $(mark "$pool")
[ "${1:-}" = "$order" ] ||
    { echo "<5>the restore $order of $pool waits: its backups are not fetched and checked for it yet"; exit 0; }
moment=$2
shift 2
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
    checked=${1:-}
    [ "$#" -eq 0 ] || shift
    if zfs list -H -o name "$staged/$name" >/dev/null 2>&1; then
        sealed "$staged/$name" || { echo "<3>$staged/$name is not encrypted under a key of its own: nothing is put in place"; exit 1; }
        # What the check read whole, and nothing since: the snapshot of its
        # GUID, and no later one received onto it.
        newest=$(zfs list -H -o name -t snapshot -s createtxg -d 1 "$staged/$name" | tail -n 1)
        [ "$newest" = "$staged/$name@$moment" ] && [ "$(zfs get -H -p -o value guid "$newest")" = "$checked" ] ||
            { echo "<3>$staged/$name is not what the check read whole for the restore $order: nothing is put in place"; exit 1; }
    elif ! zfs list -H -o name "$replaced/$name" >/dev/null 2>&1; then
        echo "<3>nothing of $pool/$name was fetched for the restore $order"
        exit 1
    fi
done
for name in $(restored "$pool"); do
    live="$pool/$name"
    zfs list -H -o name "$staged/$name" >/dev/null 2>&1 || continue
    if zfs list -H -o name "$live" >/dev/null 2>&1; then
        zfs get -H -p -o property,value -s local all "$live" |
        while IFS='	' read -r property value; do
            case $property in encryption*|keyformat|keylocation|keystatus|pbkdf2*|atomos:*) continue ;; esac
            zfs set "$property=$value" "$staged/$name"
        done
        zfs rename "$live" "$replaced/$name"
    fi
    # Never mounted, where a stop came between its rename and this too.
    if zfs list -H -o name "$replaced/$name" >/dev/null 2>&1; then
        zfs set canmount=off "$replaced/$name"
    fi
    zfs rename "$staged/$name" "$live"
    echo "the dataset $name of $pool is its backup as of ${moment#@PREFIX@} now"
done
# Recorded carried out first: a stop after it leaves the order done, one
# before it the order taken up again at the next start, and recorded then.
zfs set "@RESTORED@=$order" "$pool"
zfs inherit @ORDERED@ "$pool"
zfs inherit @MOMENT@ "$staged"
echo "the restore $order of $pool is in place; what it replaced is kept in $replaced until it is confirmed"
"#;

/// What takes away what a fetch left below a pool's [`STAGING`], given the
/// pool: everything, but what was fetched and checked for a restore order
/// the image carries and the pool has not carried out.
const RELEASE: &str = r#"#!/bin/sh
# Written by atomos: takes away what a fetch of a pool's backups left
# (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
pool=$1
@PENDING@
@MARK@
staged="$pool/@STAGING@"
pended=$(pending "$pool")
set -- $pended
marked=$(mark "$pool")
if [ "${1:-}" = restore ] && [ "${marked%% *}" = "$2" ]; then
    echo "what was fetched for the restore $2 of $pool stays until it is put in place"
    exit 0
fi
for fetched in $(zfs list -H -o name -t filesystem -d 1 "$staged" | tail -n +2); do
    zfs destroy -r "$fetched"
    echo "$fetched is taken away"
done
zfs inherit @MOMENT@ "$staged"
"#;

/// What grants the backup's accounts their powers over ZFS as the machine
/// starts (Q-454): what any of them held taken back first, so that a power
/// the image no longer grants is gone; a hold a send left -- a send cut
/// short by a crash -- let go; then the datasets the backup needs made where
/// they are not -- never mounted -- and each account given its powers where
/// it needs them and nowhere else. On a hub, each machine's part bounded by
/// a quota, its share of nine tenths of the pool, so that one machine that
/// sends without end fills its own share and nobody else's. Its arguments
/// are what the build wrote: `machine <pool>...` for a machine backed up,
/// `hub <pool>` for a hub, whose machines are the files below
/// [`SOURCES`].
const DELEGATION: &str = r#"#!/bin/sh
# Written by atomos: grants the backup's accounts their powers over ZFS, and
# nothing more (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
made() {
    dataset=$1; shift
    zfs list -H -o name "$dataset" >/dev/null 2>&1 || zfs create -u "$@" "$dataset"
}
taken_back() {
    for account in @ACCOUNTS@; do zfs unallow -r -u "$account" "$1"; done
}
sends_let_go() {
    zfs list -H -o name,userrefs -t snapshot -r "$1" |
    while read -r snapshot count; do
        [ "$count" -gt 0 ] || continue
        zfs holds -H "$snapshot" | while read -r _ tag _; do
            case $tag in
                atomos-send-*) zfs release "$tag" "$snapshot"; echo "$snapshot is let go of by $tag, a send that ended before it" ;;
            esac
        done
    done
}
role=$1; shift
case $role in
    machine)
        for pool; do
            taken_back "$pool"
            sends_let_go "$pool"
            made "$pool/@STAGING@" -o canmount=off -o mountpoint=none
            while read -r name _ _; do
                case $name in '#'*|'') continue ;; esac
                # Local and descendent: ZFS holds a snapshot's powers to
                # those its dataset grants its descendents.
                zfs allow -u @ENDPOINT_ACCOUNT@ @SENDS@ "$pool/$name"
                zfs allow -u @SNAPSHOT_ACCOUNT@ @SNAPSHOTS@ "$pool/$name"
            done < "@DATASETS@/$pool"
            zfs allow -u @RESTORE_ACCOUNT@ @RESTORES@ "$pool/@STAGING@"
            echo "the backup's accounts hold their powers over $pool"
        done ;;
    hub)
        pool=$1
        set +f
        sources=$(for file in @SOURCES@/*; do [ -f "$file" ] && echo "$file"; done)
        set -f
        count=$(printf '%s\n' "$sources" | grep -c . || true)
        for file in $sources; do (. "$file"; zfs unallow -r -u "$account" "$pool"); done
        taken_back "$pool"
        made "$pool/@RECEIVED@" -o canmount=off -o mountpoint=none -o readonly=on
        sends_let_go "$pool/@RECEIVED@"
        usable=$(( $(zfs get -H -p -o value used "$pool") + $(zfs get -H -p -o value available "$pool") ))
        share=$(( usable * 9 / 10 / (count > 0 ? count : 1) ))
        for file in $sources; do
            machine=${file##*/}
            (
                . "$file"
                made "$pool/@RECEIVED@/$machine" -o canmount=off
                zfs set "quota=$share" "$pool/@RECEIVED@/$machine"
                for held in $pools; do made "$pool/@RECEIVED@/$machine/$held" -o canmount=off; done
                zfs allow -u "$account" @RECEIVES@ "$pool/@RECEIVED@/$machine"
                echo "$machine is received as $account, below a quota of $share bytes"
            )
        done
        zfs allow -u @THIN_ACCOUNT@ @THINS@ "$pool/@RECEIVED@"
        zfs allow -d -u @ENDPOINT_ACCOUNT@ @SENDS@ "$pool/@RECEIVED@"
        echo "the hub's accounts hold their powers over $pool/@RECEIVED@" ;;
    *) echo "<3>$role is neither machine nor hub"; exit 2 ;;
esac
"#;

/// A program of the backup's, its placeholders filled.
#[must_use]
pub fn program(text: &str) -> String {
    text.replace("@REACHED@", REACHED)
        .replace("@GRAMMAR@", GRAMMAR)
        .replace("@LISTED@", LISTED)
        .replace("@SEALED@", SEALED)
        .replace("@PENDING@", PENDING)
        .replace("@MARK@", MARK)
        .replace("@RESTORED_DATASETS@", RESTORED_DATASETS)
        .replace("@UNLOADED_FIRST@", UNLOADED_FIRST)
        .replace("@DATASETS@", DATASETS)
        .replace("@SETTINGS@", SETTINGS)
        .replace("@SOURCES@", SOURCES)
        .replace("@ORDERS@", ORDERS)
        .replace("@ALLOWED_SIGNERS@", ALLOWED_SIGNERS)
        .replace("@KNOWN_HOSTS@", KNOWN_HOSTS)
        .replace("@MARKED@", MARKED)
        .replace("@RELEASE_PROGRAM@", RELEASE_PROGRAM)
        .replace("@RECEIVED_AT@", RECEIVED_AT)
        .replace("@TAKEN_AT@", TAKEN_AT)
        .replace("@TIME@", atomos_programs::TIME.path)
        .replace("@TRUSTED@", TRUSTED)
        .replace("@JUMPED@", &JUMPED.to_string())
        .replace("@UNTRUSTED@", &UNTRUSTED.to_string())
        .replace("@RECEIVED@", RECEIVED)
        .replace("@STAGING@", STAGING)
        .replace("@REPLACED@", REPLACED)
        .replace("@SIGNED@", SIGNED)
        .replace("@MOMENT_MARKER@", MOMENT_MARKER)
        .replace("@MARKER_DIRECTORY@", MARKER_DIRECTORY)
        .replace("@MARKED_MOMENT@", MARKED_MOMENT)
        .replace("@MOMENT@", MOMENT)
        .replace("@NOTHING_TO_FETCH@", &NOTHING_TO_FETCH.to_string())
        .replace("@ORDERED@", ORDERED)
        .replace("@RESTORED@", RESTORED)
        .replace("@CONFIRMED@", CONFIRMED)
        .replace("@NAMESPACE@", NAMESPACE)
        .replace("@READ_WHOLE@", READ_WHOLE)
        .replace("@PREFIX@", SNAPSHOT_PREFIX)
        .replace("@SNAPSHOTTED@", SNAPSHOTTED)
        .replace("@PULLED@", PULLED)
        .replace("@LOCAL_KEEP@", &LOCAL_KEEP_DAYS.to_string())
        .replace("@BOOKMARK_KEEP@", &BOOKMARK_DAYS.to_string())
        .replace("@PORT@", &PORT.to_string())
        .replace("@KEX@", SSH_KEX)
        .replace("@CIPHERS@", SSH_CIPHERS)
        .replace("@MACS@", SSH_MACS)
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
        .replace("@SENDS@", SENDS)
        .replace("@SNAPSHOTS@", SNAPSHOTS)
        .replace("@RECEIVES@", RECEIVES)
        .replace("@THINS@", THINS)
        .replace("@RESTORES@", RESTORES)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Output;

    use super::{PROGRAMS, program};

    /// The stand-ins every machine of a test runs its programs against:
    /// `ssh`, `ssh-keygen`, `date`, `mount`, `umount` and `atomos-time`.
    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/backup");

    /// The model of `zfs` they run against, which the testkit holds to what
    /// OpenZFS answered (`atomos_testkit::zfs_answers`).
    const ZFS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atomos-testkit/data/zfs-answers/model/zfs"
    );

    /// A key as the build reads one from beside the project, the model's
    /// signing key's first line.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    /// A moment of the test's, 2026-12-15 at two in the morning, UTC, as
    /// seconds and as a snapshot names it.
    const MONDAY: (u64, &str) = (1_797_300_000, "20261215T020000Z");

    /// A machine of stand-ins in a directory of its own: every program of
    /// the backup's, its paths moved below the directory.
    struct Machine {
        /// Its directory.
        directory: tempfile::TempDir,
        /// Whether its programs run over the pinned environment, in a
        /// namespace of their own: what they find in `/usr/bin` once a
        /// stand-in is taken away is then the image's, Debian's, never the
        /// machine's (decision 0077).
        pinned: bool,
    }

    impl Machine {
        /// A machine whose settings are `settings`.
        fn new(settings: &str) -> Self {
            let directory = tempfile::Builder::new()
                .prefix("atomos-backup-")
                .tempdir()
                .expect("a directory of the test's own");
            let machine = Self {
                directory,
                pinned: false,
            };
            let at = machine.at();
            for each in [
                "bin",
                "etc/datasets",
                "etc/sources",
                "etc/restore",
                "keys",
                "run",
                "tmp",
                "far",
                "content",
            ] {
                std::fs::create_dir_all(at.join(each)).expect("made");
            }
            for (name, from) in [
                ("zfs", Path::new(ZFS).to_owned()),
                ("ssh", Path::new(FIXTURES).join("ssh")),
                ("ssh-keygen", Path::new(FIXTURES).join("ssh-keygen")),
                ("date", Path::new(FIXTURES).join("date")),
                ("mount", Path::new(FIXTURES).join("mount")),
                ("umount", Path::new(FIXTURES).join("umount")),
                ("atomos-time", Path::new(FIXTURES).join("atomos-time")),
            ] {
                let text = std::fs::read(from).expect("a stand-in");
                atomos_testkit::executable::write(at.join("bin").join(name), text, 0o755);
            }
            for (path, text) in PROGRAMS {
                let name = path.rsplit('/').next().expect("a name");
                atomos_testkit::executable::write(
                    at.join("bin").join(name),
                    machine.moved(&program(text)),
                    0o755,
                );
            }
            machine.write("etc/settings", settings);
            machine.write(
                "etc/allowed_signers",
                &format!("files namespaces=\"atomos-backup\" {KEY}\n"),
            );
            machine.write("keys/key", &format!("{KEY}\n"));
            machine.write("calls", "");
            machine.write("now", &MONDAY.0.to_string());
            machine.write("moment", MONDAY.1);
            machine
        }

        /// Its directory.
        fn at(&self) -> &Path {
            self.directory.path()
        }

        /// `text` with every path it reads on a machine moved below this one.
        fn moved(&self, text: &str) -> String {
            let at = self.at().display();
            text.replace("/etc/atomos/backup/", &format!("{at}/etc/"))
                .replace("/usr/lib/atomos/", &format!("{at}/bin/"))
                .replace("/run/atomos-restore", &format!("{at}/run"))
        }

        /// `text` written as `path` below it.
        fn write(&self, path: &str, text: &str) {
            std::fs::write(self.at().join(path), text).expect("written");
        }

        /// The time it is, as seconds and as a snapshot names it.
        fn when(&self, (seconds, moment): (u64, &str)) {
            self.write("now", &seconds.to_string());
            self.write("moment", moment);
        }

        /// What its time service answers `atomos-time trusted` with from
        /// now on: `status`, telling `told` -- nothing where it is `None`.
        /// Until a test says, its clock is trusted.
        fn trusts(&self, status: u8, told: Option<u64>) {
            let told = told.map_or_else(|| "-".to_owned(), |told| told.to_string());
            self.write("trusted", &format!("{status} {told}\n"));
        }

        /// `program` of the backup's run with `arguments`, what the client
        /// asked being `asked`. Where the machine is [`Machine::pinned`],
        /// the pinned environment's `env` starts it, and gives it its
        /// variables once the namespace is made: the stand-ins' `mount`,
        /// first on its `PATH`, would otherwise be the one asked to lay the
        /// environment over the machine's.
        fn run(&self, program: &str, arguments: &[&str], asked: Option<&str>) -> Output {
            let mut variables: Vec<(&str, std::ffi::OsString)> = vec![
                (
                    "PATH",
                    format!("{}:/usr/bin:/bin", self.at().join("bin").display()).into(),
                ),
                ("S", self.at().into()),
                ("TMPDIR", self.at().join("tmp").into()),
                ("CREDENTIALS_DIRECTORY", self.at().join("keys").into()),
            ];
            if let Some(asked) = asked {
                variables.push(("SSH_ORIGINAL_COMMAND", asked.into()));
            }
            let path = self.at().join("bin").join(program);
            let mut command = if self.pinned {
                let words = atomos_testkit::oracle::words("env");
                let mut command = atomos_testkit::run::cleared(&words[0]);
                command.args(&words[1..]);
                command.args(variables.into_iter().map(|(name, value)| {
                    let mut assignment = std::ffi::OsString::from(format!("{name}="));
                    assignment.push(value);
                    assignment
                }));
                command.arg(path);
                command
            } else {
                let mut command = atomos_testkit::run::cleared(path);
                command.envs(variables);
                command
            };
            command.args(arguments).output().expect("ran")
        }

        /// The model of `zfs` asked `arguments`, which it answers.
        fn zfs(&self, arguments: &[&str]) -> String {
            let said = self.run("zfs", arguments, None);
            assert!(said.status.success(), "zfs {arguments:?}: {}", told(&said));
            String::from_utf8_lossy(&said.stdout).into_owned()
        }

        /// Whether the model holds `name`.
        fn holds(&self, name: &str) -> bool {
            self.run("zfs", &["list", "-H", "-o", "name", name], None)
                .status
                .success()
        }

        /// A property of `name`, as `zfs get` says its value.
        fn property(&self, name: &str, property: &str) -> String {
            self.zfs(&["get", "-H", "-p", "-o", "value", property, name])
                .trim_end()
                .to_owned()
        }

        /// What its stand-ins were asked, a line each.
        fn calls(&self) -> String {
            std::fs::read_to_string(self.at().join("calls")).expect("read")
        }

        /// `zfs` refusing to be called with `arguments`, saying `why`.
        fn fails(&self, arguments: &str, why: &str) {
            let key: String = arguments
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            std::fs::create_dir_all(self.at().join("fails")).expect("made");
            std::fs::write(self.at().join("fails").join(key), why).expect("written");
        }

        /// `other` reached at `host`, its endpoint forcing `scope`.
        fn reaches(&self, host: &str, other: &Self, scope: &str) {
            self.write(
                &format!("far/{host}"),
                &format!("{} {scope}\n", other.at().display()),
            );
        }
    }

    /// What a program said, both of its outputs.
    fn told(output: &Output) -> String {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    /// The machine `files`, its hub at 10.9.0.2: its pool `data`, with
    /// `srv` of the pool's key -- mounted below the machine's directory,
    /// the directory of its moment marker made -- and `atomos-journal` of
    /// the early key's, each encrypted under a raw key of its own, and the
    /// restore's dataset.
    fn files() -> Machine {
        let machine = Machine::new("machine=files\nkeep=90\nhub=10.9.0.2\n");
        let srv = machine.at().join("srv");
        std::fs::create_dir_all(srv.join(".atomos-backup")).expect("made");
        machine.write(
            "etc/datasets/data",
            &format!(
                "srv {} pool\natomos-journal /var/log/journal early\n",
                srv.display()
            ),
        );
        machine.zfs(&["create", "data"]);
        for name in ["srv", "atomos-journal"] {
            let dataset = format!("data/{name}");
            machine.zfs(&[
                "create",
                "-o",
                "encryption=aes-256-gcm",
                "-o",
                "keyformat=raw",
                "-o",
                &format!("encryptionroot={dataset}"),
                &dataset,
            ]);
        }
        machine.zfs(&["set", &format!("mountpoint={}", srv.display()), "data/srv"]);
        machine.zfs(&["create", "-o", "canmount=off", "data/atomos-restore"]);
        machine
    }

    /// The hub `keeper` at 10.9.0.2, whose pool `backups` holds what it
    /// pulls of `files` at 10.9.0.20, received as `atomos-receive-1`; and
    /// each reaching the other.
    fn site() -> (Machine, Machine) {
        let machine = files();
        let hub = Machine::new("machine=keeper\nkeep=90\nholding=backups\n");
        hub.write(
            "etc/sources/files",
            "address=10.9.0.20\npools=\"data\"\naccount=atomos-receive-1\n",
        );
        hub.zfs(&[
            "create",
            "-o",
            "used=1000",
            "-o",
            "available=9000",
            "backups",
        ]);
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        hub.reaches("10.9.0.20", &machine, "own");
        machine.reaches("10.9.0.2", &hub, "returned files");
        (machine, hub)
    }

    /// The machine's snapshots taken at `when`.
    fn snapshotted(machine: &Machine, when: (u64, &str)) {
        machine.when(when);
        let taken = machine.run("snapshot-a-pool", &["data"], None);
        assert!(taken.status.success(), "{}", told(&taken));
    }

    /// The hub's pull of `files`, which is to succeed: what it said.
    fn pulled(hub: &Machine) -> String {
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert!(pull.status.success(), "{}", told(&pull));
        told(&pull)
    }

    /// A day later than `when`, as seconds and as a snapshot names it.
    fn days_after(
        (seconds, _): (u64, &str),
        days: u64,
        moment: &'static str,
    ) -> (u64, &'static str) {
        (seconds + days * 86_400, moment)
    }

    mod snapshots {
        use atomos_time::program::{JUMPED, UNTRUSTED};

        use super::{MONDAY, days_after, files, snapshotted, told};

        /// The machine's first snapshot of `srv`, taken at [`MONDAY`].
        const FIRST: &str = "data/srv@atomos-20261215T020000Z";

        /// Verifies: M10.54, decision 0207. Technique: state transition (trusted,
        /// untrusted, jumped, trusted again). Oracle: the ruling's three sentences
        /// and decision 0295's longer, never shorter.
        #[test]
        fn nothing_is_dated_or_destroyed_by_a_clock_the_time_service_does_not_trust() {
            // The coordinator's ruling of 2026-12-27 (coretech-r22): the
            // snapshots dated by the trusted time, and thinned by it alone.
            // Oracle: the snapshots and bookmarks left (`zfs list`), the
            // dates they carry, and what the run says.
            let machine = files();
            snapshotted(&machine, MONDAY);
            assert_eq!(
                machine.property(FIRST, "atomos:backup-taken"),
                MONDAY.0.to_string()
            );
            // The clock ten years ahead, no time trusted: the snapshots are
            // taken, nothing is dated, nothing destroyed, the time service's
            // word passed on to the journal.
            let decade = days_after(MONDAY, 3652, "20361215T020000Z");
            machine.trusts(UNTRUSTED, None);
            machine.when(decade);
            let taken = machine.run("snapshot-a-pool", &["data"], None);
            assert!(taken.status.success(), "{}", told(&taken));
            assert!(
                told(&taken).contains("<4>atomos-time: the stand-in's answer, 5"),
                "{}",
                told(&taken)
            );
            let untrusted = "data/srv@atomos-20361215T020000Z";
            assert!(machine.holds(FIRST) && machine.holds(untrusted));
            assert_eq!(machine.property(untrusted, "atomos:backup-taken"), "-");
            assert!(!told(&taken).contains("destroyed"), "{}", told(&taken));
            // Trusted, but the clock jumped in this boot: the same, and
            // nothing dated by a time that jumped.
            machine.trusts(JUMPED, Some(decade.0));
            snapshotted(&machine, days_after(MONDAY, 3653, "20361216T020000Z"));
            let jumped = "data/srv@atomos-20361216T020000Z";
            assert!(machine.holds(FIRST) && machine.holds(jumped));
            assert_eq!(machine.property(jumped, "atomos:backup-taken"), "-");
            // A time trusted again, a day after Monday, the machine's clock
            // still ten years ahead: what has no date is dated now and kept
            // from now, said; the first, a day old by its date, stays.
            let tuesday = days_after(MONDAY, 1, "20261216T020000Z").0;
            machine.trusts(0, Some(tuesday));
            machine.when(days_after(MONDAY, 3654, "20361217T020000Z"));
            let taken = machine.run("snapshot-a-pool", &["data"], None);
            assert!(taken.status.success(), "{}", told(&taken));
            for one in [untrusted, jumped, "data/srv@atomos-20361217T020000Z"] {
                assert_eq!(
                    machine.property(one, "atomos:backup-taken"),
                    tuesday.to_string(),
                    "{one}"
                );
            }
            for one in [untrusted, jumped] {
                assert!(
                    told(&taken).contains(&format!(
                        "{one} had no trusted time it was taken at: dated now, kept from now\n"
                    )),
                    "{}",
                    told(&taken)
                );
            }
            assert!(machine.holds(FIRST));
            // Fourteen days after that, the machine's clock set right: the
            // first, fifteen days old by its date, is past keeping; those
            // dated a day after it are fourteen days old, and kept.
            machine.trusts(0, Some(tuesday + 14 * 86_400));
            snapshotted(&machine, days_after(MONDAY, 15, "20261230T020000Z"));
            assert!(!machine.holds(FIRST), "past keeping by its date");
            assert!(machine.holds(untrusted) && machine.holds(jumped));
            // Its bookmark, a hub's to continue from, is kept as long as a
            // hub keeps a backup.
            assert!(machine.holds("data/srv#atomos-20261215T020000Z"));
            // The time service ending as it never answers -- not there, or
            // killed: a fault, said and failed on; the snapshot taken,
            // nothing dated or destroyed, however old the clock says.
            machine.trusts(1, Some(tuesday + 400 * 86_400));
            machine.when(days_after(MONDAY, 400, "20280119T020000Z"));
            let taken = machine.run("snapshot-a-pool", &["data"], None);
            assert!(!taken.status.success(), "{}", told(&taken));
            assert!(
                told(&taken)
                    .contains("/atomos-time trusted ended 1: nothing is dated or destroyed"),
                "{}",
                told(&taken)
            );
            let faulted = "data/srv@atomos-20280119T020000Z";
            assert!(machine.holds(faulted) && machine.holds(untrusted) && machine.holds(jumped));
            assert_eq!(machine.property(faulted, "atomos:backup-taken"), "-");
        }

        /// Verifies: M10.54, decision 0207. Technique: equivalence classes (a clock
        /// ahead, a clock behind). Oracle: the ruling: the trusted time, never the
        /// clock as it stands.
        #[test]
        fn a_snapshot_is_aged_by_its_trusted_date_and_never_by_the_clock_it_was_taken_by() {
            // The machine's clock ten years ahead as it takes a snapshot,
            // its time service trusting the true time: ZFS's creation says
            // 2036, its date Monday -- and fifteen days on, by the trusted
            // time, it is past keeping, which its creation would never say.
            let machine = files();
            machine.trusts(0, Some(MONDAY.0));
            snapshotted(&machine, days_after(MONDAY, 3652, "20261215T020000Z"));
            assert_eq!(
                machine.property(FIRST, "creation"),
                days_after(MONDAY, 3652, "").0.to_string()
            );
            // The other way: the next taken by a clock set back to 2015,
            // dated by the trusted time -- kept for its days, however old
            // its creation -- while the first is past keeping by its date.
            let behind = "data/srv@atomos-20261230T020000Z";
            machine.trusts(0, Some(MONDAY.0 + 15 * 86_400));
            snapshotted(&machine, (1_450_000_000, "20261230T020000Z"));
            assert!(!machine.holds(FIRST), "past keeping by its date");
            assert_eq!(machine.property(behind, "creation"), "1450000000");
            machine.trusts(0, Some(MONDAY.0 + 16 * 86_400));
            snapshotted(&machine, days_after(MONDAY, 16, "20261231T020000Z"));
            assert!(machine.holds(behind));
        }

        /// Verifies: M10.54, decision 0207. Technique: state transition. Oracle:
        /// the brief's item 2 on bookmarks.
        #[test]
        fn a_bookmark_holds_no_date_of_its_own_and_is_aged_by_its_creation_on_a_trusted_run_alone()
        {
            // A bookmark takes no user property (OpenZFS's `zfs set` opens
            // file systems, volumes and snapshots alone): aged by its
            // creation, and only where a time is trusted and the clock has
            // not jumped. The first taken by a clock in 2015, its date
            // Monday: its bookmark's creation is past a hub's longest
            // keeping.
            let machine = files();
            machine.trusts(0, Some(MONDAY.0));
            snapshotted(&machine, (1_450_000_000, "20261215T020000Z"));
            let old = "data/srv#atomos-20261215T020000Z";
            assert_eq!(machine.property(old, "creation"), "1450000000");
            for (status, time, moment) in [
                (UNTRUSTED, None, "20261216T020000Z"),
                (JUMPED, Some(MONDAY.0 + 86_400), "20261217T020000Z"),
            ] {
                machine.trusts(status, time);
                snapshotted(&machine, (MONDAY.0 + 86_400, moment));
                assert!(machine.holds(old), "{status}");
            }
            machine.trusts(0, Some(MONDAY.0 + 2 * 86_400));
            machine.when(days_after(MONDAY, 2, "20261218T020000Z"));
            let taken = machine.run("snapshot-a-pool", &["data"], None);
            assert!(taken.status.success(), "{}", told(&taken));
            assert!(!machine.holds(old), "past keeping by its creation");
            assert!(
                told(&taken).contains(&format!("{old} is past keeping, and destroyed")),
                "{}",
                told(&taken)
            );
        }

        #[test]
        fn every_dataset_is_snapshotted_at_one_moment_bookmarked_signed_and_thinned_but_the_newest()
        {
            let machine = files();
            snapshotted(&machine, MONDAY);
            let srv = "data/srv@atomos-20261215T020000Z";
            let journal = "data/atomos-journal@atomos-20261215T020000Z";
            // One `zfs snapshot` for both: one moment.
            assert!(
                machine
                    .calls()
                    .contains(&format!("zfs snapshot {srv} {journal}")),
                "{}",
                machine.calls()
            );
            assert_eq!(
                machine.property(srv, "createtxg"),
                machine.property(journal, "createtxg")
            );
            for (snapshot, bookmark) in [
                (srv, "data/srv#atomos-20261215T020000Z"),
                (journal, "data/atomos-journal#atomos-20261215T020000Z"),
            ] {
                assert_eq!(
                    machine.property(bookmark, "guid"),
                    machine.property(snapshot, "guid")
                );
                // Signed over the machine, the snapshot and its GUID.
                let signed = machine.property(snapshot, "atomos:backup-signed");
                assert!(signed.len() > 40 && !signed.contains('\n'), "{signed}");
            }
            assert!(machine.calls().contains("ssh-keygen -q -Y sign -f"));
            // Fifteen days on: the first snapshot is past keeping, its
            // bookmark is not; the newest stays whatever its age.
            let later = days_after(MONDAY, 15, "20261230T020000Z");
            let held = "data/srv@atomos-20261215T020000Z";
            machine.zfs(&["hold", "atomos-send-7", held]);
            snapshotted(&machine, later);
            let again = machine.run("snapshot-a-pool", &["data"], None);
            assert!(
                again.status.success()
                    && told(&again).contains(
                        "<5>the datasets of data are snapshotted @atomos-20261230T020000Z already"
                    ),
                "the same moment twice: {}",
                told(&again)
            );
            assert!(machine.holds(held), "a held snapshot stays");
            assert!(!machine.holds(journal), "past keeping");
            assert!(machine.holds("data/atomos-journal#atomos-20261215T020000Z"));
            assert!(machine.holds("data/atomos-journal@atomos-20261230T020000Z"));
            machine.zfs(&["release", "atomos-send-7", held]);
        }

        #[test]
        fn the_moment_is_marked_inside_each_dataset_a_restore_puts_back_before_the_one_snapshot() {
            let machine = files();
            snapshotted(&machine, MONDAY);
            let taken = |snapshot: &str| {
                machine
                    .at()
                    .join("content")
                    .join(snapshot.replace('/', "%"))
            };
            assert_eq!(
                std::fs::read_to_string(
                    taken("data/srv@atomos-20261215T020000Z").join(".atomos-backup/moment")
                )
                .expect("the marker the snapshot took"),
                "atomos-backup files data/srv@atomos-20261215T020000Z\n"
            );
            // The early key's datasets are never put back: nothing marks them.
            assert!(!taken("data/atomos-journal@atomos-20261215T020000Z").exists());
            // Nowhere to write the marker: nothing is snapshotted.
            std::fs::remove_dir_all(machine.at().join("srv/.atomos-backup")).expect("removed");
            machine.when(days_after(MONDAY, 1, "20261216T020000Z"));
            let refused = machine.run("snapshot-a-pool", &["data"], None);
            assert_eq!(refused.status.code(), Some(1));
            assert!(
                told(&refused).contains("<3>the moment marker of data/srv cannot be written in"),
                "{}",
                told(&refused)
            );
            assert!(!machine.holds("data/srv@atomos-20261216T020000Z"));
        }

        #[test]
        fn the_marker_s_directory_is_made_its_own_anew_and_a_link_in_its_place_never_followed() {
            let machine = files();
            let directory = machine.at().join("srv/.atomos-backup");
            std::fs::remove_dir(&directory).expect("removed");
            let elsewhere = machine.at().join("elsewhere");
            std::fs::create_dir(&elsewhere).expect("made");
            std::fs::write(elsewhere.join("kept"), "").expect("written");
            std::os::unix::fs::symlink(&elsewhere, &directory).expect("linked");
            let marked = machine.run("mark-a-pool", &["data"], None);
            assert!(marked.status.success(), "{}", told(&marked));
            assert!(
                told(&marked)
                    .contains("/srv/.atomos-backup is made for the moment marker of data/srv"),
                "{}",
                told(&marked)
            );
            let made = std::fs::symlink_metadata(&directory).expect("there");
            assert!(made.is_dir(), "a directory, no link");
            assert_eq!(
                std::os::unix::fs::PermissionsExt::mode(&made.permissions()) & 0o7777,
                0o755
            );
            assert!(
                elsewhere.join("kept").exists(),
                "where the link led is left alone"
            );
            // A directory a service's start gave its account, with what is
            // in it: made anew. The early key's datasets are given none.
            std::fs::write(directory.join("moment"), "stale\n").expect("written");
            let marked = machine.run("mark-a-pool", &["data"], None);
            assert!(marked.status.success(), "{}", told(&marked));
            assert!(!directory.join("moment").exists());
            assert_eq!(told(&marked).matches("is made for").count(), 1);
        }

        #[test]
        fn a_pool_that_lists_no_dataset_is_not_snapshotted() {
            let machine = files();
            machine.write("etc/datasets/data", "# nothing\n");
            let taken = machine.run("snapshot-a-pool", &["data"], None);
            assert_eq!(taken.status.code(), Some(1));
            assert!(told(&taken).contains("lists no dataset to back up"));
        }
    }

    mod endpoint {
        use super::{MONDAY, days_after, files, snapshotted, told};

        #[test]
        fn it_lists_snapshots_signed_and_bookmarks_and_sends_one_raw_held_from_a_bookmark() {
            let machine = files();
            snapshotted(&machine, MONDAY);
            snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
            let listed = machine.run("send-a-backup", &["-c", "own"], Some("list"));
            assert!(listed.status.success(), "{}", told(&listed));
            let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
            let first = machine.property("data/srv@atomos-20261215T020000Z", "guid");
            assert!(
                listed.contains(&format!("data/srv@atomos-20261215T020000Z {first} ")),
                "{listed}"
            );
            assert!(
                listed.contains(&format!("data/srv#atomos-20261215T020000Z {first}\n")),
                "{listed}"
            );
            assert!(
                listed.lines().all(|line| !line.ends_with(" -")),
                "every snapshot signed: {listed}"
            );
            // From the GUID: the bookmark, held while it is sent.
            let sent = machine.run(
                "send-a-backup",
                &["-c", "own"],
                Some(&format!("send data/srv atomos-20261216T020000Z {first}")),
            );
            assert!(sent.status.success(), "{}", told(&sent));
            assert!(String::from_utf8_lossy(&sent.stdout).starts_with(&format!(
                "stream atomos-20261216T020000Z {} {first} aes-256-gcm raw",
                machine.property("data/srv@atomos-20261216T020000Z", "guid")
            )));
            let calls = machine.calls();
            for call in [
                "zfs hold atomos-send-",
                "zfs send -w -i data/srv#atomos-20261215T020000Z data/srv@atomos-20261216T020000Z",
                "zfs release atomos-send-",
            ] {
                assert!(calls.contains(call), "{call}: {calls}");
            }
            assert_eq!(
                machine.property("data/srv@atomos-20261216T020000Z", "userrefs"),
                "0"
            );
        }

        #[test]
        fn a_send_cut_short_lets_its_hold_go_and_an_unknown_base_is_sent_whole() {
            let machine = files();
            snapshotted(&machine, MONDAY);
            let snapshot = "data/srv@atomos-20261215T020000Z";
            machine.fails(&format!("send -w {snapshot}"), "a send cut short");
            let sent = machine.run(
                "send-a-backup",
                &["-c", "own"],
                Some("send data/srv atomos-20261215T020000Z"),
            );
            assert!(!sent.status.success());
            assert_eq!(machine.property(snapshot, "userrefs"), "0", "let go");
            let unknown = machine.run(
                "send-a-backup",
                &["-c", "own"],
                Some("send data/srv atomos-20261215T020000Z 424242"),
            );
            assert_eq!(unknown.status.code(), Some(3), "{}", told(&unknown));
            assert!(told(&unknown).contains("send it whole"));
        }

        #[test]
        fn it_refuses_a_login_a_scope_and_a_request_it_does_not_have() {
            let machine = files();
            snapshotted(&machine, MONDAY);
            for (arguments, asked, said) in [
                (vec!["-l"], None, "a login"),
                (
                    vec!["-c", "everything"],
                    Some("list"),
                    "a scope it does not have",
                ),
                (
                    vec!["-c", "returned ../x"],
                    Some("list"),
                    "a scope of no machine",
                ),
                (vec!["-c", "own"], Some("list all"), "list takes nothing"),
                (
                    vec!["-c", "own"],
                    Some("receive data/srv"),
                    "no request it answers",
                ),
                (vec!["-c", "own"], Some(""), "nothing is no request"),
                (vec!["-c", "own"], Some("send data/srv"), "send takes"),
                (
                    vec!["-c", "own"],
                    Some("send data/vault atomos-20261215T020000Z"),
                    "no dataset of the scope",
                ),
                (
                    vec!["-c", "own"],
                    Some("send data/srv yesterday"),
                    "no snapshot of the backup's",
                ),
                (
                    vec!["-c", "own"],
                    Some("send data/srv atomos-2026;x"),
                    "no snapshot of the backup's",
                ),
                (
                    vec!["-c", "own"],
                    Some("send data/srv atomos-20261215T020000Z 12x"),
                    "is no GUID",
                ),
            ] {
                let refused = machine.run("send-a-backup", &arguments, asked);
                assert_eq!(
                    refused.status.code(),
                    Some(2),
                    "{asked:?}: {}",
                    told(&refused)
                );
                assert!(told(&refused).contains(said), "{said}: {}", told(&refused));
            }
            assert!(!machine.calls().contains("zfs send"), "nothing sent");
        }
    }

    mod pulls {
        use atomos_time::program::{JUMPED, UNTRUSTED};

        use super::{MONDAY, days_after, pulled, site, snapshotted, told};

        /// Where the hub keeps `files`'s `srv`.
        const PARENT: &str = "backups/atomos-backups/files/data/srv";

        #[test]
        fn a_hub_pulls_whole_then_step_by_step_from_bookmarks_and_holds_its_newest_alone() {
            let (machine, hub) = site();
            snapshotted(&machine, MONDAY);
            let said = pulled(&hub);
            assert!(
                said.contains(
                    "the dataset data/srv of files is backed up as of atomos-20261215T020000Z"
                ),
                "{said}"
            );
            let generation = format!("{PARENT}/atomos-20261215T020000Z");
            let first = format!("{generation}@atomos-20261215T020000Z");
            assert_eq!(
                hub.property(&first, "guid"),
                machine.property("data/srv@atomos-20261215T020000Z", "guid")
            );
            assert_eq!(
                hub.property(&first, "atomos:backup-received"),
                MONDAY.0.to_string()
            );
            assert_eq!(
                hub.property(&first, "atomos:backup-signed"),
                machine.property("data/srv@atomos-20261215T020000Z", "atomos:backup-signed")
            );
            assert_eq!(hub.property(&first, "userrefs"), "1", "held");
            // Two more, the first thinned on the machine: from its bookmark.
            snapshotted(&machine, days_after(MONDAY, 15, "20261230T020000Z"));
            snapshotted(&machine, days_after(MONDAY, 16, "20261231T020000Z"));
            assert!(!machine.holds("data/srv@atomos-20261215T020000Z"));
            let said = pulled(&hub);
            assert!(said.contains("as of atomos-20261231T020000Z"), "{said}");
            assert!(machine.calls().contains(
                "zfs send -w -i data/srv#atomos-20261215T020000Z data/srv@atomos-20261230T020000Z"
            ));
            assert!(machine.calls().contains(
                "zfs send -w -i data/srv#atomos-20261230T020000Z data/srv@atomos-20261231T020000Z"
            ));
            for (snapshot, held) in [
                ("atomos-20261215T020000Z", "0"),
                ("atomos-20261230T020000Z", "0"),
                ("atomos-20261231T020000Z", "1"),
            ] {
                assert_eq!(
                    hub.property(&format!("{generation}@{snapshot}"), "userrefs"),
                    held,
                    "{snapshot}"
                );
            }
            assert!(!hub.calls().contains("receive -F"), "never rolled back");
            // Nothing newer: nothing received.
            let said = pulled(&hub);
            assert!(said.contains("its newest already"), "{said}");
        }

        #[test]
        fn a_chain_the_machine_broke_begins_a_new_generation_and_lets_the_old_one_go() {
            let (machine, hub) = site();
            snapshotted(&machine, MONDAY);
            pulled(&hub);
            // The pool made anew: neither snapshot nor bookmark is left.
            machine.zfs(&["destroy", "-r", "data/srv"]);
            machine.zfs(&[
                "create",
                "-o",
                "encryption=aes-256-gcm",
                "-o",
                "keyformat=raw",
                "-o",
                "encryptionroot=data/srv",
                "data/srv",
            ]);
            snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
            let said = pulled(&hub);
            assert!(
                said.contains("<4>files holds neither the snapshot nor the bookmark"),
                "{said}"
            );
            let old = format!("{PARENT}/atomos-20261215T020000Z@atomos-20261215T020000Z");
            let new = format!("{PARENT}/atomos-20261216T020000Z@atomos-20261216T020000Z");
            assert_eq!(hub.property(&new, "userrefs"), "1");
            assert_eq!(
                hub.property(&old, "userrefs"),
                "0",
                "the old generation is kept by keeping alone"
            );
        }

        #[test]
        fn a_list_that_is_none_a_snapshot_that_is_another_and_a_clone_fail_the_pull() {
            let (machine, hub) = site();
            snapshotted(&machine, MONDAY);
            for listed in [
                "data/srv@atomos-20261215T020000Z 12 -\ndata/srv@atomos-x 13 -\n",
                "data/srv@atomos-20261215T020000Z 12 sig;rm\n",
                "tank/srv@atomos-20261215T020000Z 12 -\n",
            ] {
                hub.write("far/10.9.0.20.listed", listed);
                let pull = hub.run("pull-a-backup", &["files"], None);
                assert_eq!(pull.status.code(), Some(1), "{listed}: {}", told(&pull));
                assert!(
                    told(&pull).starts_with("<3>files listed "),
                    "{}",
                    told(&pull)
                );
            }
            hub.write(
                "far/10.9.0.20.listed",
                "data/srv@atomos-20261215T020000Z 12 -\n",
            );
            let pull = hub.run("pull-a-backup", &["files"], None);
            assert_eq!(pull.status.code(), Some(1));
            assert!(
                told(&pull).contains("is not the snapshot files listed"),
                "{}",
                told(&pull)
            );
            std::fs::remove_file(hub.at().join("far/10.9.0.20.listed")).expect("removed");
            hub.zfs(&[
                "destroy",
                "-r",
                &format!("{PARENT}/atomos-20261215T020000Z"),
            ]);
            pulled(&hub);
            hub.zfs(&[
                "set",
                "origin=backups/elsewhere@x",
                &format!("{PARENT}/atomos-20261215T020000Z"),
            ]);
            snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
            let pull = hub.run("pull-a-backup", &["files"], None);
            assert_eq!(pull.status.code(), Some(1));
            assert!(told(&pull).contains("is a clone"), "{}", told(&pull));
            // A machine that took no snapshot yet: nothing to pull, no fault.
            hub.write("far/10.9.0.20.listed", "");
            let pull = hub.run("pull-a-backup", &["files"], None);
            assert!(pull.status.success());
            assert!(told(&pull).contains("<5>files lists no snapshot yet"));
        }

        #[test]
        fn the_hub_thins_by_its_own_clock_never_the_newest_and_an_earlier_generation_whole() {
            let (machine, hub) = site();
            snapshotted(&machine, MONDAY);
            pulled(&hub);
            snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
            hub.when(days_after(MONDAY, 1, "20261216T020000Z"));
            pulled(&hub);
            let generation = format!("{PARENT}/atomos-20261215T020000Z");
            // The machine dated its snapshot ten years ahead: the hub thins
            // by when it received it.
            hub.zfs(&[
                "set",
                "creation=2112000000",
                &format!("{generation}@atomos-20261215T020000Z"),
            ]);
            hub.when(days_after(MONDAY, 91, "20270316T020000Z"));
            let thinned = hub.run("thin-the-backups", &[], None);
            assert!(thinned.status.success(), "{}", told(&thinned));
            assert!(
                !hub.holds(&format!("{generation}@atomos-20261215T020000Z")),
                "past keeping"
            );
            assert!(
                hub.holds(&format!("{generation}@atomos-20261216T020000Z")),
                "the newest"
            );
            // A snapshot that says no time it was received -- received
            // while none was trusted -- dated now and kept from now, said.
            let snapshot = format!("{generation}@atomos-20261216T020000Z");
            hub.zfs(&["release", "atomos-newest", &snapshot]);
            hub.zfs(&["create", &format!("{PARENT}/atomos-20270316T020000Z")]);
            hub.zfs(&["inherit", "atomos:backup-received", &snapshot]);
            let thinned = hub.run("thin-the-backups", &[], None);
            assert!(
                told(&thinned).contains(&format!(
                    "{snapshot} had no received time: dated now, kept from now\n"
                )),
                "{}",
                told(&thinned)
            );
            assert!(hub.holds(&snapshot));
            assert_eq!(
                hub.property(&snapshot, "atomos:backup-received"),
                days_after(MONDAY, 91, "").0.to_string()
            );
            // An earlier generation, its snapshots past keeping, destroyed whole.
            hub.zfs(&[
                "set",
                &format!("atomos:backup-received={}", MONDAY.0),
                &snapshot,
            ]);
            let thinned = hub.run("thin-the-backups", &[], None);
            assert!(
                told(&thinned)
                    .contains("an earlier generation, holds nothing more, and is destroyed"),
                "{}",
                told(&thinned)
            );
            assert!(!hub.holds(&generation));
            assert!(told(&thinned).ends_with("is thinned to 90 days\n"));
        }

        /// Verifies: M10.54, decision 0207. Technique: state transition. Oracle:
        /// the ruling's three sentences, item 3 of its brief.
        #[test]
        fn a_hub_dates_what_it_receives_by_the_trusted_time_and_thins_nothing_by_a_clock_it_does_not_trust()
         {
            // The coordinator's ruling of 2026-12-27 (coretech-r22), on the
            // hub. Oracle: the snapshots left, the dates they carry and what
            // each run says.
            let (machine, hub) = site();
            // Received while no time is trusted: no date.
            snapshotted(&machine, MONDAY);
            hub.trusts(UNTRUSTED, None);
            pulled(&hub);
            let generation = format!("{PARENT}/atomos-20261215T020000Z");
            let first = format!("{generation}@atomos-20261215T020000Z");
            assert_eq!(hub.property(&first, "atomos:backup-received"), "-");
            // Received while the clock jumped: dated by the time trusted,
            // as the jump holds back thinning alone.
            snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
            let jumped = days_after(MONDAY, 1, "").0;
            hub.trusts(JUMPED, Some(jumped));
            pulled(&hub);
            let second = format!("{generation}@atomos-20261216T020000Z");
            assert_eq!(
                hub.property(&second, "atomos:backup-received"),
                jumped.to_string()
            );
            // Ten years on, but nothing trusted, or the clock jumped: nothing
            // destroyed, nothing dated, the time service's word said.
            snapshotted(&machine, days_after(MONDAY, 2, "20261217T020000Z"));
            hub.trusts(0, Some(days_after(MONDAY, 2, "").0));
            pulled(&hub);
            for (status, time) in [
                (UNTRUSTED, None),
                (JUMPED, Some(days_after(MONDAY, 3652, "").0)),
            ] {
                hub.trusts(status, time);
                let thinned = hub.run("thin-the-backups", &[], None);
                assert!(thinned.status.success(), "{}", told(&thinned));
                assert!(
                    told(&thinned)
                        .contains(&format!("<4>atomos-time: the stand-in's answer, {status}")),
                    "{}",
                    told(&thinned)
                );
                assert!(!told(&thinned).contains("destroyed"));
                assert!(hub.holds(&first) && hub.holds(&second));
                assert_eq!(hub.property(&first, "atomos:backup-received"), "-");
            }
            // Trusted again, a hundred days on: the one without a date dated
            // now and kept from now; the one dated, past keeping, destroyed.
            let later = days_after(MONDAY, 100, "").0;
            hub.trusts(0, Some(later));
            let thinned = hub.run("thin-the-backups", &[], None);
            assert!(thinned.status.success(), "{}", told(&thinned));
            assert!(
                told(&thinned).contains(&format!(
                    "{first} had no received time: dated now, kept from now\n"
                )),
                "{}",
                told(&thinned)
            );
            assert_eq!(
                hub.property(&first, "atomos:backup-received"),
                later.to_string()
            );
            assert!(hub.holds(&first));
            assert!(!hub.holds(&second), "past keeping by its date");
            // The time service ending as it never answers: a fault, said;
            // what was received is kept and held, with no date.
            snapshotted(&machine, days_after(MONDAY, 101, "20270326T020000Z"));
            hub.trusts(1, Some(days_after(MONDAY, 101, "").0));
            let said = pulled(&hub);
            let faulted = format!("{generation}@atomos-20270326T020000Z");
            assert!(
                said.contains(&format!(
                    "/atomos-time trusted ended 1: {faulted} is not dated"
                )),
                "{said}"
            );
            assert!(hub.holds(&faulted));
            assert_eq!(hub.property(&faulted, "atomos:backup-received"), "-");
        }
    }

    /// The site after two snapshots of the machine's, a day apart, both
    /// pulled: what the machine fetches back is there to fetch.
    fn backed_up() -> (Machine, Machine) {
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        pulled(&hub);
        snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
        pulled(&hub);
        (machine, hub)
    }

    /// The machine's fetch of `asked`, which is to succeed: what it said.
    fn fetched(machine: &Machine, asked: &str) -> String {
        let fetch = machine.run("fetch-a-restore", &["data", asked], None);
        assert!(fetch.status.success(), "{}", told(&fetch));
        told(&fetch)
    }

    mod restores {
        use atomos_config::schema::backup::{MOMENT, ORDERED, RESTORED};

        use super::super::{CHECK, RESTORE};
        use super::{Machine, backed_up, fetched, program, told};

        /// The file of the order `line` -- a pool's line, as `atomos restore`
        /// writes it -- as the build lays it in the image, which the programs
        /// read.
        fn carried(line: &str) -> String {
            crate::backup::order_file(
                &atomos_config::schema::backup::Order::read(line).expect("an order"),
            )
        }

        /// What the machine fetched of `srv`, at `moment`.
        fn fetched_at(moment: &str) -> String {
            format!("data/atomos-restore/srv@atomos-{moment}")
        }

        #[test]
        fn a_fetch_takes_one_moment_for_the_whole_pool_the_newest_or_the_one_asked() {
            let (machine, hub) = backed_up();
            let said = fetched(&machine, "newest");
            assert!(
                said.contains("are fetched from the hub as of 20261216T020000Z"),
                "{said}"
            );
            let snapshot = fetched_at("20261216T020000Z");
            assert_eq!(
                machine.property(&snapshot, "guid"),
                machine.property("data/srv@atomos-20261216T020000Z", "guid")
            );
            assert_eq!(
                machine.property("data/atomos-restore", "atomos:restore-moment"),
                "atomos-20261216T020000Z"
            );
            assert!(machine.property(&snapshot, "atomos:backup-signed").len() > 40);
            // The early key's datasets are never fetched.
            assert!(!machine.holds("data/atomos-restore/atomos-journal"));
            // An earlier moment, the one before taken away first.
            let said = fetched(&machine, "20261215T020000Z");
            assert!(
                said.contains("data/atomos-restore/srv is taken away"),
                "{said}"
            );
            assert!(machine.holds(&fetched_at("20261215T020000Z")));
            // One the hub holds no backup of every dataset at.
            machine.write(
                "etc/datasets/data",
                "srv /srv pool\nnotes /srv/notes pool\n",
            );
            hub.zfs(&[
                "create",
                "-p",
                "backups/atomos-backups/files/data/notes/atomos-20261216T020000Z",
            ]);
            hub.zfs(&["snapshot", "backups/atomos-backups/files/data/notes/atomos-20261216T020000Z@atomos-20261216T020000Z"]);
            let fetch = machine.run("fetch-a-restore", &["data", "20261215T020000Z"], None);
            assert_eq!(fetch.status.code(), Some(1));
            assert!(
                told(&fetch).contains("holds no backup of every dataset of data as of 20261215T020000Z; it holds them as of: 20261216T020000Z"),
                "{}",
                told(&fetch)
            );
            let said = fetched(&machine, "newest");
            assert!(said.contains("as of 20261216T020000Z"), "{said}");
            hub.zfs(&["destroy", "-r", "backups/atomos-backups/files/data/notes"]);
            // Nothing to fetch yet, which a later pull changes: said apart
            // from a fetch refused.
            let fetch = machine.run("fetch-a-restore", &["data", "newest"], None);
            assert_eq!(
                fetch.status.code(),
                Some(i32::from(atomos_config::schema::backup::NOTHING_TO_FETCH))
            );
            assert!(
                told(&fetch)
                    .contains("holds no moment at which it holds every dataset of data yet"),
                "{}",
                told(&fetch)
            );
        }

        #[test]
        fn a_fetch_held_to_what_the_hub_listed_and_a_tampered_stream_refused() {
            let (machine, _hub) = backed_up();
            machine.write("far/10.9.0.2.tampered", "");
            let fetch = machine.run("fetch-a-restore", &["data", "newest"], None);
            assert!(!fetch.status.success());
            assert!(told(&fetch).contains("invalid stream"), "{}", told(&fetch));
            std::fs::remove_file(machine.at().join("far/10.9.0.2.tampered")).expect("removed");
            let listed = machine.run("ssh", &["atomos-backup@10.9.0.2", "list"], None);
            let listed = String::from_utf8_lossy(&listed.stdout).replace(
                &machine.property("data/srv@atomos-20261216T020000Z", "guid"),
                "77",
            );
            machine.write("far/10.9.0.2.listed", &listed);
            let fetch = machine.run("fetch-a-restore", &["data", "newest"], None);
            assert_eq!(fetch.status.code(), Some(1));
            assert!(
                told(&fetch).contains("is not the snapshot the hub listed"),
                "{}",
                told(&fetch)
            );
        }

        #[test]
        fn a_check_takes_only_what_this_machine_took_and_reads_it_whole_with_the_pool_s_key() {
            let (machine, _hub) = backed_up();
            fetched(&machine, "20261215T020000Z");
            let snapshot = fetched_at("20261215T020000Z");
            let content = machine
                .at()
                .join("content")
                .join(snapshot.replace('/', "%"));
            std::fs::create_dir_all(content.join("notes")).expect("made");
            std::fs::write(content.join("notes/ledger"), "1\n").expect("written");
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert!(check.status.success(), "{}", told(&check));
            assert!(
                told(&check).contains("the dataset srv of data restores as of 20261215T020000Z, its moment marker names it: 2 files read whole, every block's MAC held; a bookmark of data/srv has its GUID, 1 snapshots behind the newest"),
                "{}",
                told(&check)
            );
            let calls = machine.calls();
            for call in [
                "zfs load-key -L file://",
                "mount -t zfs -o ro data/atomos-restore/srv@",
                "umount ",
                "zfs unload-key data/atomos-restore/srv",
            ] {
                assert!(calls.contains(call), "{call}: {calls}");
            }
            // A block whose MAC does not hold: refused, and the key let go.
            std::fs::write(content.with_extension("torn"), "").expect("written");
            let before = machine.calls().matches("unload-key").count();
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert!(!check.status.success(), "{}", told(&check));
            assert_eq!(machine.calls().matches("unload-key").count(), before + 1);
            std::fs::remove_file(content.with_extension("torn")).expect("removed");
            // A snapshot no bookmark of the live dataset has the GUID of,
            // though it keeps others -- a pool made anew that has snapshotted
            // since: taken by the machine's own signature, and by nothing
            // less.
            machine.zfs(&["destroy", "data/srv#atomos-20261215T020000Z"]);
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert!(check.status.success(), "{}", told(&check));
            assert!(
                told(&check).contains("files read whole, every block's MAC held; no bookmark of data/srv has its GUID, and this machine's signature holds its GUID"),
                "{}",
                told(&check)
            );
            let other =
                machine.property("data/srv@atomos-20261216T020000Z", "atomos:backup-signed");
            for (signed, refused) in [
                (other.as_str(), "it is under no signature of this machine's"),
                ("-", "the hub sent its backup unsigned"),
            ] {
                machine.zfs(&["set", &format!("atomos:backup-signed={signed}"), &snapshot]);
                let check = machine.run("check-a-restore", &["data", "asked"], None);
                assert_eq!(check.status.code(), Some(1), "{}", told(&check));
                assert!(
                    told(&check).contains(&format!("<3>the hub sent data/srv as of 20261215T020000Z as a snapshot this machine never took: no bookmark of data/srv has its GUID, and {refused}")),
                    "{}",
                    told(&check)
                );
            }
        }

        /// Requirement: a check cut short -- its unit's stop is `SIGKILL`,
        /// which runs no trap -- never stops the next one. Technique: fault
        /// injection, the state such a cut leaves laid by hand: the key of
        /// what it read still loaded. Oracle: OpenZFS loads no key twice
        /// (`atomos_testkit::zfs_answers`: "Key already loaded").
        #[test]
        fn a_check_lets_go_first_of_a_key_a_check_cut_short_left_loaded() {
            let (machine, _hub) = backed_up();
            fetched(&machine, "20261215T020000Z");
            let staged = "data/atomos-restore/srv";
            let cut_short = |machine: &Machine| {
                machine.zfs(&["load-key", "-L", "file:///run/key", staged]);
                assert_eq!(machine.property(staged, "keystatus"), "available");
            };
            cut_short(&machine);
            machine.write("calls", "");
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert!(check.status.success(), "{}", told(&check));
            assert!(
                told(&check).contains(&format!(
                    "the key of {staged}, loaded before this check began, is let go of\n"
                )),
                "{}",
                told(&check)
            );
            assert!(
                told(&check).contains("the dataset srv of data restores as of 20261215T020000Z"),
                "{}",
                told(&check)
            );
            assert_eq!(machine.property(staged, "keystatus"), "unavailable");
            // Let go of before anything is loaded, and only the key that was
            // loaded, an encryption root's: the staging, which holds none of
            // its own, and the pool are never asked to let one go.
            let calls = machine.calls();
            let unloaded: Vec<&str> = calls
                .lines()
                .filter(|call| {
                    call.starts_with("zfs unload-key ") || call.starts_with("zfs load-key ")
                })
                .collect();
            assert_eq!(
                unloaded,
                [
                    format!("zfs unload-key {staged}"),
                    format!(
                        "zfs load-key -L file://{}/keys/key {staged}",
                        machine.at().display()
                    ),
                    format!("zfs unload-key {staged}"),
                ],
                "{calls}"
            );
            // Nothing left loaded: nothing let go of first, nothing said.
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert!(check.status.success(), "{}", told(&check));
            assert!(
                !told(&check).contains("loaded before this check began"),
                "{}",
                told(&check)
            );
            // The breaker: without its first step the check fails at its
            // load, as ZFS refuses a key loaded already.
            cut_short(&machine);
            atomos_testkit::executable::write(
                machine.at().join("bin/check-without-the-first-unload"),
                machine.moved(&program(&CHECK.replacen("@UNLOADED_FIRST@\n", "", 1))),
                0o755,
            );
            let check = machine.run("check-without-the-first-unload", &["data", "asked"], None);
            assert!(!check.status.success(), "{}", told(&check));
            assert!(
                told(&check).contains(&format!("Key already loaded for '{staged}'")),
                "{}",
                told(&check)
            );
            assert!(!told(&check).contains("restores as of"), "{}", told(&check));
        }

        #[test]
        fn an_older_backup_handed_back_under_a_newer_name_or_guid_is_refused_by_its_moment_marker()
        {
            let (machine, hub) = backed_up();
            // The hub renames its copy of Monday's snapshot to Tuesday's
            // name: listed and sent with Monday's GUID, which a bookmark of
            // the machine's has.
            let generation = "backups/atomos-backups/files/data/srv/atomos-20261215T020000Z";
            let tuesday = format!("{generation}@atomos-20261216T020000Z");
            hub.zfs(&["release", "atomos-newest", &tuesday]);
            hub.zfs(&["destroy", &tuesday]);
            hub.zfs(&[
                "rename",
                &format!("{generation}@atomos-20261215T020000Z"),
                &tuesday,
            ]);
            let refused = |machine: &Machine| {
                fetched(machine, "newest");
                let check = machine.run("check-a-restore", &["data", "asked"], None);
                assert_eq!(check.status.code(), Some(1), "{}", told(&check));
                assert!(
                    !told(&check).contains("files read whole"),
                    "{}",
                    told(&check)
                );
                told(&check)
            };
            let said = refused(&machine);
            assert!(
                said.contains("<3>the hub sent data/srv as of 20261216T020000Z as a snapshot of another moment: its moment marker names files data/srv@atomos-20261215T020000Z"),
                "{said}"
            );
            // And under Tuesday's GUID besides, which the stream says and
            // no MAC covers.
            let guid = machine.property("data/srv@atomos-20261216T020000Z", "guid");
            hub.write(
                &format!("z/{}/guid", tuesday.replace('/', "%")),
                &format!("{guid}\n"),
            );
            let said = refused(&machine);
            assert!(
                said.contains("its moment marker names files data/srv@atomos-20261215T020000Z"),
                "{said}"
            );
            // No marker at all, or a link in its place: no moment is proven.
            let content = machine
                .at()
                .join("content")
                .join(fetched_at("20261216T020000Z").replace('/', "%"))
                .join(".atomos-backup");
            for planted in [false, true] {
                fetched(&machine, "newest");
                std::fs::remove_file(content.join("moment")).expect("removed");
                if planted {
                    std::os::unix::fs::symlink(
                        machine.at().join("etc/settings"),
                        content.join("moment"),
                    )
                    .expect("linked");
                }
                let check = machine.run("check-a-restore", &["data", "asked"], None);
                assert_eq!(check.status.code(), Some(1));
                assert!(
                    told(&check).contains("without the moment marker every snapshot of it carries"),
                    "{}",
                    told(&check)
                );
            }
        }

        #[test]
        fn a_pool_that_lost_its_bookmarks_takes_back_what_its_own_signature_holds() {
            let (machine, _hub) = backed_up();
            fetched(&machine, "newest");
            for mark in ["20261215T020000Z", "20261216T020000Z"] {
                machine.zfs(&["destroy", &format!("data/srv#atomos-{mark}")]);
            }
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert!(check.status.success(), "{}", told(&check));
            assert!(
                told(&check).contains("this machine's signature holds its GUID"),
                "{}",
                told(&check)
            );
            let snapshot = fetched_at("20261216T020000Z");
            // Another machine's signature, and none.
            let other =
                machine.property("data/srv@atomos-20261215T020000Z", "atomos:backup-signed");
            machine.zfs(&["set", &format!("atomos:backup-signed={other}"), &snapshot]);
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert_eq!(check.status.code(), Some(1));
            assert!(
                told(&check).contains("under no signature of this machine's"),
                "{}",
                told(&check)
            );
            machine.zfs(&["set", "atomos:backup-signed=-", &snapshot]);
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert!(
                told(&check).contains("the hub sent its backup unsigned"),
                "{}",
                told(&check)
            );
        }

        #[test]
        fn a_dataset_in_the_clear_under_another_root_or_key_or_with_a_property_of_its_own_is_neither_checked_nor_restored()
         {
            for (property, value) in [
                ("encryption", "off"),
                ("encryptionroot", "data/atomos-restore"),
                ("keyformat", "passphrase"),
                ("mountpoint", "/etc"),
            ] {
                let (machine, _hub) = backed_up();
                fetched(&machine, "newest");
                machine.zfs(&[
                    "set",
                    &format!("{property}={value}"),
                    "data/atomos-restore/srv",
                ]);
                if property == "mountpoint" {
                    // Received with the stream, which a raw send never carries.
                    machine.write("z/data%atomos-restore%srv/s.mountpoint", "received\n");
                }
                let check = machine.run("check-a-restore", &["data", "asked"], None);
                assert_eq!(check.status.code(), Some(1), "{property}");
                assert!(
                    told(&check).contains("is not encrypted under a key of its own"),
                    "{}",
                    told(&check)
                );
                machine.write(
                    "etc/restore/data",
                    &carried("restore data 20261216T100000Z newest"),
                );
                machine.zfs(&[
                    "set",
                    "atomos:restore-order=20261216T100000Z atomos-20261216T020000Z",
                    "data",
                ]);
                let restore = machine.run("restore-a-pool", &["data"], None);
                assert_eq!(restore.status.code(), Some(1), "{property}");
                assert!(
                    told(&restore).contains("nothing is put in place"),
                    "{}",
                    told(&restore)
                );
                assert!(machine.holds("data/srv"), "the live dataset stays");
            }
            let (machine, _hub) = backed_up();
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert!(
                told(&check).contains("<3>nothing of data was fetched"),
                "{}",
                told(&check)
            );
        }

        #[test]
        fn an_order_file_that_holds_no_order_fails_every_program_that_reads_it_and_is_said() {
            let (machine, _hub) = backed_up();
            // The order beneath a comment, as the build laid it until M10.43
            // found it: no order, never "no order to carry out".
            machine.write(
                "etc/restore/data",
                &format!(
                    "# Written by atomos\n{}",
                    carried("restore data 20261216T100000Z newest")
                ),
            );
            for (program, arguments) in [
                ("fetch-a-restore", &["data", "ordered"][..]),
                ("check-a-restore", &["data", "ordered"]),
                ("restore-a-pool", &["data"]),
                ("release-a-restore", &["data"]),
            ] {
                let ran = machine.run(program, arguments, None);
                assert_eq!(ran.status.code(), Some(1), "{program}: {}", told(&ran));
                assert!(
                    told(&ran).contains("<3>") && told(&ran).contains("/data is no restore order"),
                    "{program}: {}",
                    told(&ran)
                );
            }
            assert!(!machine.at().join("run/data").exists(), "nothing marked");
        }

        #[test]
        fn a_restore_order_is_fetched_checked_and_marked_where_only_root_marks() {
            let (machine, _hub) = backed_up();
            // No order: nothing done, nothing fetched.
            for program in ["fetch-a-restore", "check-a-restore"] {
                let ran = machine.run(program, &["data", "ordered"], None);
                assert!(
                    ran.status.success() && told(&ran).contains("has no restore order"),
                    "{}",
                    told(&ran)
                );
            }
            let nothing = machine.run("restore-a-pool", &["data"], None);
            assert!(nothing.status.success() && nothing.stdout.is_empty());
            machine.write(
                "etc/restore/data",
                &carried("restore data 20261216T100000Z 20261215T020000Z"),
            );
            // Not fetched yet: the restore waits.
            let waits = machine.run("restore-a-pool", &["data"], None);
            assert!(
                told(&waits).contains("<5>the restore 20261216T100000Z of data waits"),
                "{}",
                told(&waits)
            );
            let said = fetched(&machine, "ordered");
            assert!(said.contains("as of 20261215T020000Z"), "{said}");
            let check = machine.run("check-a-restore", &["data", "ordered"], None);
            assert!(check.status.success(), "{}", told(&check));
            assert!(told(&check).contains("the machine starts again to put them in place"));
            assert!(
                machine.at().join("run/data").exists(),
                "word left for the restart"
            );
            // Marked where only root marks, with the GUID it read whole, and
            // the account that fetched left without its powers over it.
            let checked =
                machine.property("data/atomos-restore/srv@atomos-20261215T020000Z", "guid");
            assert_eq!(
                machine.property("data", "atomos:restore-order"),
                format!("20261216T100000Z atomos-20261215T020000Z {checked}")
            );
            assert!(
                machine
                    .calls()
                    .contains("zfs unallow -r -u atomos-restore data/atomos-restore")
            );
            // Received onto after the check: refused, until it is again what was read.
            machine.zfs(&[
                "snapshot",
                "data/atomos-restore/srv@atomos-20261215T030000Z",
            ]);
            let refused = machine.run("restore-a-pool", &["data"], None);
            assert_eq!(refused.status.code(), Some(1));
            assert!(
                told(&refused)
                    .contains("is not what the check read whole for the restore 20261216T100000Z"),
                "{}",
                told(&refused)
            );
            assert!(
                machine.holds("data/srv") && !machine.holds("data/atomos-replaced/srv"),
                "nothing put in place"
            );
        }

        /// A machine whose order restores `data` as of Monday, fetched and
        /// checked, and its hub.
        fn checked() -> (Machine, Machine) {
            let (machine, hub) = backed_up();
            machine.write(
                "etc/restore/data",
                &carried("restore data 20261216T100000Z 20261215T020000Z"),
            );
            fetched(&machine, "ordered");
            let check = machine.run("check-a-restore", &["data", "ordered"], None);
            assert!(check.status.success(), "{}", told(&check));
            (machine, hub)
        }

        #[test]
        fn a_checked_restore_is_put_in_place_as_the_machine_starts_and_confirmed_once() {
            let (machine, _hub) = checked();
            // Marked: neither fetched nor checked again, and kept by the release.
            assert!(fetched(&machine, "ordered").contains("already"));
            let check = machine.run("check-a-restore", &["data", "ordered"], None);
            assert!(
                told(&check).contains("checked for the restore 20261216T100000Z already"),
                "{}",
                told(&check)
            );
            let release = machine.run("release-a-restore", &["data"], None);
            assert!(
                told(&release).contains("stays until it is put in place"),
                "{}",
                told(&release)
            );
            // As the machine starts: in place, what it replaces kept aside.
            let live_guid = machine.property("data/srv", "guid");
            let restore = machine.run("restore-a-pool", &["data"], None);
            assert!(restore.status.success(), "{}", told(&restore));
            assert!(
                told(&restore).contains("the restore 20261216T100000Z of data is in place"),
                "{}",
                told(&restore)
            );
            assert!(machine.holds("data/srv@atomos-20261215T020000Z"));
            assert!(
                !machine.holds("data/srv@atomos-20261216T020000Z"),
                "the backup as of the moment asked"
            );
            assert_eq!(
                machine.property("data/srv", "mountpoint"),
                machine.at().join("srv").display().to_string(),
                "its own properties"
            );
            assert_eq!(
                machine.property("data/atomos-replaced/srv", "guid"),
                live_guid
            );
            assert_eq!(
                machine.property("data/atomos-replaced/srv", "canmount"),
                "off"
            );
            assert!(
                machine.holds("data/atomos-journal"),
                "the early key's are not put back"
            );
            assert_eq!(
                machine.property("data", "atomos:restored"),
                "20261216T100000Z"
            );
            // Carried out: nothing again.
            let again = machine.run("restore-a-pool", &["data"], None);
            assert!(
                again.status.success() && again.stdout.is_empty(),
                "{}",
                told(&again)
            );
            // A second restore waits for the first one's confirmation.
            machine.write(
                "etc/restore/data",
                &carried("restore data 20261217T100000Z newest"),
            );
            fetched(&machine, "ordered");
            assert!(
                machine
                    .run("check-a-restore", &["data", "ordered"], None)
                    .status
                    .success()
            );
            let refused = machine.run("restore-a-pool", &["data"], None);
            assert_eq!(refused.status.code(), Some(1));
            assert!(
                told(&refused).contains(
                    "still keeps what the restore 20261216T100000Z replaced: confirm it first"
                ),
                "{}",
                told(&refused)
            );
            // Confirmed: what it replaced destroyed, once.
            machine.write(
                "etc/restore/data",
                &carried("confirm data 20261216T100000Z"),
            );
            let confirmed = machine.run("restore-a-pool", &["data"], None);
            assert!(
                told(&confirmed).contains("is destroyed, as confirmed"),
                "{}",
                told(&confirmed)
            );
            assert!(!machine.holds("data/atomos-replaced"));
            assert_eq!(
                machine.property("data", "atomos:restore-confirmed"),
                "20261216T100000Z"
            );
            let again = machine.run("restore-a-pool", &["data"], None);
            assert!(again.status.success() && again.stdout.is_empty());
        }

        #[test]
        fn a_restore_cut_short_is_taken_up_where_it_was_left() {
            let (machine, _hub) = backed_up();
            machine.write("etc/datasets/data", "srv /srv pool\nnotes /notes pool\n");
            machine.zfs(&[
                "create",
                "-o",
                "encryption=aes-256-gcm",
                "-o",
                "keyformat=raw",
                "-o",
                "encryptionroot=data/notes",
                "data/notes",
            ]);
            let mut mark = "20261216T100000Z atomos-20261216T020000Z".to_owned();
            for name in ["srv", "notes"] {
                let staged = format!("data/atomos-restore/{name}");
                machine.zfs(&[
                    "create",
                    "-o",
                    "encryption=aes-256-gcm",
                    "-o",
                    "keyformat=raw",
                    "-o",
                    &format!("encryptionroot={staged}"),
                    &staged,
                ]);
                machine.zfs(&["snapshot", &format!("{staged}@atomos-20261216T020000Z")]);
                mark = format!(
                    "{mark} {}",
                    machine.property(&format!("{staged}@atomos-20261216T020000Z"), "guid")
                );
            }
            machine.zfs(&[
                "set",
                "atomos:restore-moment=atomos-20261216T020000Z",
                "data/atomos-restore",
            ]);
            machine.zfs(&["set", &format!("atomos:restore-order={mark}"), "data"]);
            machine.write(
                "etc/restore/data",
                &carried("restore data 20261216T100000Z newest"),
            );
            machine.fails(
                "rename data/atomos-restore/notes data/notes",
                "the machine stopped",
            );
            let cut = machine.run("restore-a-pool", &["data"], None);
            assert!(!cut.status.success());
            std::fs::remove_dir_all(machine.at().join("fails")).expect("removed");
            let taken_up = machine.run("restore-a-pool", &["data"], None);
            assert!(taken_up.status.success(), "{}", told(&taken_up));
            assert!(
                machine.holds("data/atomos-replaced/srv")
                    && machine.holds("data/atomos-replaced/notes")
            );
            assert!(
                !machine.holds("data/atomos-restore/srv")
                    && !machine.holds("data/atomos-restore/notes")
            );
        }

        /// One of the restore's last records, before it says it is in place.
        #[derive(Clone, Copy)]
        enum Record {
            /// The order recorded carried out on the pool.
            Restored,
            /// The check's mark taken away from the pool.
            Ordered,
            /// The fetch's moment taken away from the pool's staging.
            Moment,
        }

        /// The restore's lines of `records`, in their order.
        fn lines(records: &[Record]) -> String {
            records
                .iter()
                .map(|record| match record {
                    Record::Restored => format!("zfs set \"{RESTORED}=$order\" \"$pool\"\n"),
                    Record::Ordered => format!("zfs inherit {ORDERED} \"$pool\"\n"),
                    Record::Moment => format!("zfs inherit {MOMENT} \"$staged\"\n"),
                })
                .collect()
        }

        /// The restore's own order of its last records: carried out first,
        /// then the check's mark and the fetch's moment taken away.
        const RECORDED_FIRST: [Record; 3] = [Record::Restored, Record::Ordered, Record::Moment];

        /// The order of the same records until 2026-12-26: the mark and the
        /// moment taken away before the order is recorded carried out.
        const RECORDED_LAST: [Record; 3] = [Record::Ordered, Record::Moment, Record::Restored];

        /// A machine whose restore of `data` as of Monday was fetched and
        /// checked, then stopped at the call `stopped`, as a stop ends the
        /// unit, by SIGKILL: what it had done stays, and nothing after it is
        /// done. The machine, its hub, and the GUIDs of the live dataset and
        /// of the snapshot the check read whole.
        fn stopped_at(stopped: &str) -> (Machine, Machine, String, String) {
            let (machine, hub) = checked();
            let live = machine.property("data/srv", "guid");
            let read_whole =
                machine.property("data/atomos-restore/srv@atomos-20261215T020000Z", "guid");
            machine.fails(stopped, "the machine stopped");
            let cut = machine.run("restore-a-pool", &["data"], None);
            assert_eq!(cut.status.code(), Some(1), "{}", told(&cut));
            assert!(told(&cut).contains("the machine stopped"), "{}", told(&cut));
            std::fs::remove_dir_all(machine.at().join("fails")).expect("removed");
            (machine, hub, live, read_whole)
        }

        #[test]
        fn a_restore_stopped_once_it_is_recorded_is_found_carried_out_and_left_alone_at_the_next_start()
         {
            let (machine, _hub, live, read_whole) = stopped_at("inherit atomos:restore-order data");
            // Stopped right after the record: the check's mark and the
            // fetch's moment are left beside it.
            assert_eq!(
                machine.property("data", "atomos:restored"),
                "20261216T100000Z"
            );
            assert!(
                machine
                    .property("data", "atomos:restore-order")
                    .starts_with("20261216T100000Z atomos-20261215T020000Z "),
                "{}",
                machine.property("data", "atomos:restore-order")
            );
            assert_eq!(
                machine.property("data/atomos-restore", "atomos:restore-moment"),
                "atomos-20261215T020000Z"
            );
            // The next start: the order is carried out, and the restore says
            // nothing and does nothing.
            let next = machine.run("restore-a-pool", &["data"], None);
            assert!(next.status.success(), "{}", told(&next));
            assert_eq!(told(&next), "");
            assert_eq!(
                machine.property("data/srv@atomos-20261215T020000Z", "guid"),
                read_whole
            );
            assert_eq!(machine.property("data/atomos-replaced/srv", "guid"), live);
            // Nor are the order's fetch and check started for it again, and
            // the release takes the fetch's moment away.
            for program in ["fetch-a-restore", "check-a-restore"] {
                let ran = machine.run(program, &["data", "ordered"], None);
                assert!(
                    ran.status.success() && told(&ran).contains("has no restore order"),
                    "{}",
                    told(&ran)
                );
            }
            let release = machine.run("release-a-restore", &["data"], None);
            assert!(release.status.success(), "{}", told(&release));
            assert_eq!(
                machine.property("data/atomos-restore", "atomos:restore-moment"),
                "-"
            );
        }

        #[test]
        fn a_restore_stopped_right_before_its_record_is_taken_up_and_recorded_at_the_next_start() {
            let (machine, _hub, live, read_whole) =
                stopped_at("set atomos:restored=20261216T100000Z data");
            // Stopped right before the record: in place, and not recorded.
            assert_eq!(
                machine.property("data/srv@atomos-20261215T020000Z", "guid"),
                read_whole
            );
            assert_eq!(machine.property("data", "atomos:restored"), "-");
            // The next start runs it again from its first step, moves
            // nothing twice, and records it.
            let again = machine.run("restore-a-pool", &["data"], None);
            assert!(again.status.success(), "{}", told(&again));
            assert_eq!(
                told(&again),
                "the restore 20261216T100000Z of data is in place; what it replaced is kept in \
                 data/atomos-replaced until it is confirmed\n"
            );
            assert_eq!(
                machine.property("data", "atomos:restored"),
                "20261216T100000Z"
            );
            assert_eq!(
                machine.property("data/srv@atomos-20261215T020000Z", "guid"),
                read_whole
            );
            assert_eq!(machine.property("data/atomos-replaced/srv", "guid"), live);
            assert_eq!(machine.property("data", "atomos:restore-order"), "-");
            assert_eq!(
                machine.property("data/atomos-restore", "atomos:restore-moment"),
                "-"
            );
        }

        #[test]
        fn a_dataset_kept_aside_by_a_restore_stopped_right_after_its_move_is_never_mounted() {
            let (machine, _hub, live, read_whole) =
                stopped_at("set canmount=off data/atomos-replaced/srv");
            // Stopped between the live dataset's move aside and its
            // `canmount`: moved, with no `canmount` of its own yet, and the
            // backup not yet in its place.
            assert_eq!(machine.property("data/atomos-replaced/srv", "guid"), live);
            assert!(!machine.holds("data/srv"));
            assert_eq!(
                machine.property("data/atomos-restore/srv@atomos-20261215T020000Z", "guid"),
                read_whole
            );
            // The next start takes it up there: never mounted, and the
            // backup in its place.
            let again = machine.run("restore-a-pool", &["data"], None);
            assert!(again.status.success(), "{}", told(&again));
            assert_eq!(
                machine.property("data/atomos-replaced/srv", "canmount"),
                "off"
            );
            assert_eq!(
                machine.property("data/srv@atomos-20261215T020000Z", "guid"),
                read_whole
            );
            assert_eq!(
                machine.property("data", "atomos:restored"),
                "20261216T100000Z"
            );
        }

        #[test]
        fn the_former_order_of_the_records_leaves_a_restore_stopped_between_them_never_recorded() {
            // The breaker: the check's mark and the fetch's moment taken
            // away before the order is recorded carried out, as the restore
            // did until 2026-12-26, and the same stop -- right before the
            // record -- lands between them.
            let (machine, _hub) = checked();
            let own = program(RESTORE);
            let recorded_first = lines(&RECORDED_FIRST);
            assert!(own.contains(&recorded_first), "{own}");
            let former = own.replace(&recorded_first, &lines(&RECORDED_LAST));
            atomos_testkit::executable::write(
                machine.at().join("bin/restore-a-pool"),
                machine.moved(&former),
                0o755,
            );
            machine.fails(
                "set atomos:restored=20261216T100000Z data",
                "the machine stopped",
            );
            let cut = machine.run("restore-a-pool", &["data"], None);
            assert_eq!(cut.status.code(), Some(1), "{}", told(&cut));
            std::fs::remove_dir_all(machine.at().join("fails")).expect("removed");
            // At every start after it the restore waits for a check it had
            // taken the mark of away.
            for _ in 0..2 {
                let waits = machine.run("restore-a-pool", &["data"], None);
                assert!(waits.status.success(), "{}", told(&waits));
                assert_eq!(
                    told(&waits),
                    "<5>the restore 20261216T100000Z of data waits: its backups are not \
                     fetched and checked for it yet\n"
                );
            }
            // Fetched and checked for it again, it is refused at every start
            // after: what it would keep aside is kept aside already.
            fetched(&machine, "ordered");
            let check = machine.run("check-a-restore", &["data", "ordered"], None);
            assert!(check.status.success(), "{}", told(&check));
            for _ in 0..2 {
                let refused = machine.run("restore-a-pool", &["data"], None);
                assert_eq!(refused.status.code(), Some(1), "{}", told(&refused));
                assert!(
                    told(&refused).contains("dataset already exists"),
                    "{}",
                    told(&refused)
                );
            }
            assert_eq!(machine.property("data", "atomos:restored"), "-");
        }

        #[test]
        fn a_release_takes_away_what_a_fetch_left() {
            let (machine, _hub) = backed_up();
            fetched(&machine, "newest");
            let release = machine.run("release-a-restore", &["data"], None);
            assert!(release.status.success(), "{}", told(&release));
            assert!(!machine.holds("data/atomos-restore/srv"));
            assert_eq!(
                machine.property("data/atomos-restore", "atomos:restore-moment"),
                "-"
            );
        }
    }

    mod delegation {
        use super::{Machine, files, site, told};

        #[test]
        fn a_machine_s_accounts_get_their_powers_back_anew_and_a_send_s_hold_is_let_go() {
            let machine = files();
            machine.zfs(&["snapshot", "data/srv@atomos-20261215T020000Z"]);
            machine.zfs(&["hold", "atomos-send-41", "data/srv@atomos-20261215T020000Z"]);
            machine.zfs(&["hold", "keep", "data/srv@atomos-20261215T020000Z"]);
            let delegated = machine.run("delegate-the-backup", &["machine", "data"], None);
            assert!(delegated.status.success(), "{}", told(&delegated));
            assert!(told(&delegated).contains("is let go of by atomos-send-41"));
            assert_eq!(
                machine.property("data/srv@atomos-20261215T020000Z", "userrefs"),
                "1",
                "another's hold stays"
            );
            let calls = machine.calls();
            let first_grant = calls.find("zfs allow").expect("granted");
            for account in [
                "atomos-backup",
                "atomos-snapshot",
                "atomos-thin",
                "atomos-restore",
            ] {
                let taken = calls
                    .find(&format!("zfs unallow -r -u {account} data"))
                    .expect(account);
                assert!(
                    taken < first_grant,
                    "{account} taken back before anything is granted"
                );
            }
            for grant in [
                "zfs allow -u atomos-backup hold,release,send:encrypted data/srv",
                "zfs allow -u atomos-snapshot bookmark,destroy,mount,snapshot,userprop data/atomos-journal",
                "zfs allow -u atomos-restore create,destroy,mount,receive:append,userprop data/atomos-restore",
            ] {
                assert!(calls.contains(grant), "{grant}: {calls}");
            }
            assert!(
                !calls.contains(" send data") && !calls.contains(",receive,"),
                "{calls}"
            );
        }

        #[test]
        fn a_hub_bounds_each_machine_by_its_share_and_grants_it_its_own_part_alone() {
            let (_machine, hub) = site();
            assert_eq!(
                hub.property("backups/atomos-backups/files", "quota"),
                "9000"
            );
            assert_eq!(hub.property("backups/atomos-backups", "readonly"), "on");
            let calls = hub.calls();
            for call in [
                "zfs unallow -r -u atomos-receive-1 backups",
                "zfs allow -u atomos-receive-1 create,hold,mount,receive:append,release,userprop backups/atomos-backups/files",
                "zfs allow -u atomos-thin destroy,mount,userprop backups/atomos-backups",
                "zfs allow -d -u atomos-backup hold,release,send:encrypted backups/atomos-backups",
            ] {
                assert!(calls.contains(call), "{call}: {calls}");
            }
            // The thinning's powers, exactly those named and granted once
            // (the coordinator's ruling of 2026-12-27 on `userprop`): none
            // more beside them, none granted by another call.
            let thinning: Vec<&str> = calls
                .lines()
                .filter(|call| call.starts_with("zfs allow ") && call.contains(" atomos-thin "))
                .collect();
            assert_eq!(
                thinning,
                ["zfs allow -u atomos-thin destroy,mount,userprop backups/atomos-backups"]
            );
            let neither = Machine::new("machine=x\n");
            let said = neither.run("delegate-the-backup", &["both"], None);
            assert_eq!(said.status.code(), Some(2));
            assert!(told(&said).contains("is neither machine nor hub"));
        }
    }

    mod signatures {

        use super::{MONDAY, days_after, fetched, pulled, site, snapshotted, told};

        #[test]
        #[ignore = "an oracle: needs the pinned ssh-keygen and env, and the mechanism stage runs it"]
        fn openssh_verifies_the_signature_a_snapshot_carries_and_refuses_one_changed() {
            let (mut machine, hub) = site();
            // OpenSSH's own `ssh-keygen` in the stand-in's place -- the
            // image's, Debian's, pinned, which the machine's programs find
            // once they run over the environment -- and a key of its making
            // that the machine signs with.
            std::fs::remove_file(machine.at().join("bin/ssh-keygen")).expect("removed");
            machine.pinned = true;
            let key = machine.at().join("keys/key");
            std::fs::remove_file(&key).expect("removed");
            let made = atomos_testkit::run::pinned("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C", "files", "-f"])
                .arg(&key)
                .status()
                .expect("unshare runs");
            assert!(made.success());
            let public = std::fs::read_to_string(key.with_extension("pub")).expect("read");
            let public: Vec<&str> = public.split_whitespace().take(2).collect();
            machine.write(
                "etc/allowed_signers",
                &format!("files namespaces=\"atomos-backup\" {}\n", public.join(" ")),
            );
            snapshotted(&machine, MONDAY);
            pulled(&hub);
            snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
            pulled(&hub);
            fetched(&machine, "newest");
            for mark in ["20261215T020000Z", "20261216T020000Z"] {
                machine.zfs(&["destroy", &format!("data/srv#atomos-{mark}")]);
            }
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert!(check.status.success(), "{}", told(&check));
            assert!(told(&check).contains("this machine's signature holds its GUID"));
            // One character of it changed: refused.
            let snapshot = "data/atomos-restore/srv@atomos-20261216T020000Z";
            let signed = machine.property(snapshot, "atomos:backup-signed");
            let middle = signed.len() / 2;
            let flipped = if &signed[middle..=middle] == "A" {
                "B"
            } else {
                "A"
            };
            let changed = format!("{}{flipped}{}", &signed[..middle], &signed[middle + 1..]);
            machine.zfs(&["set", &format!("atomos:backup-signed={changed}"), snapshot]);
            let check = machine.run("check-a-restore", &["data", "asked"], None);
            assert_eq!(check.status.code(), Some(1), "{}", told(&check));
            assert!(told(&check).contains("under no signature of this machine's"));
        }
    }
}
