#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# runs3.sh <label> <short> <count> [first]: one of the four tests, alone, in the
# release profile, <count> times one after the other on this build machine, from
# the root of the checkout it lies in, each run's log and its record kept in
# ${TMPDIR:-/tmp}/timedebts2-measure/<label>-<short>-<n>/.
set -u
label=$1 short=$2 count=$3 first=${4:-1}
case $short in
  answered) name=answered::the_names_a_router_answers_of_its_neighbour_fail_from_its_network_while_broken ;;
  desk) name=a_desk_trusts_the_instance_s_root_until_its_member_and_link_are_set_aside ;;
  link) name=a_link_follows_the_dialling_end_to_its_next_way_out_and_back ;;
  manual) name=every_page_of_the_manual_with_steps_for_stage_3_is_followed_as_written ;;
  *) echo "unknown test $short"; exit 2 ;;
esac
cd "$(git rev-parse --show-toplevel)" || exit 2
M=${TMPDIR:-/tmp}/timedebts2-measure
mkdir -p "$M"
host=$(hostname)
for n in $(seq "$first" "$count"); do
  out=$M/$label-$short-$n; mkdir -p "$out"
  echo "$(date '+%F %T') $label-$short-$n start on $host" >> "$M/runs.log"
  cargo test --locked --release -p atomos-cli --features qemu --test qemu -- --exact "$name" --nocapture \
    > "$out/run.log" 2>&1
  rc=$?
  echo "$(date '+%F %T') $label-$short-$n rc=$rc on $host $(grep -E 'test result:' "$out/run.log" | tail -1)" >> "$M/runs.log"
  rec=$PWD/target/release/qemu-records
  leaf=${name}
  if [ -d "$rec" ]; then
    (cd "$rec" && tar -cz */"$leaf") > "$out/record.tgz" 2>"$out/record.err"
    echo "$(date '+%F %T') $label-$short-$n record from $host:$rec rc=$?" >> "$M/runs.log"
  else
    echo "$(date '+%F %T') $label-$short-$n no record dir found on $host" >> "$M/runs.log"
  fi
done
