# SPDX-License-Identifier: Apache-2.0
D=$CARGO_TARGET_DIR/chD/strace
for i in 1 2 3; do
 echo "== trace $i: tids and their calls over the whole run"
 awk '{print $1}' $D/trace.$i | sort | uniq -c | sort -rn | head -8
 main=$(grep -m1 "prlimit64(0, RLIMIT_NOFILE, {rlim_cur=" $D/trace.$i | awk '{print $1}')
 echo "test thread $main; calls of other threads that open or close, by tid, with their last time:"
 grep -v "^$main " $D/trace.$i | grep -E "close\(|openat\(|memfd_create|dup|socketpair|eventfd2|pipe2|socket\(|accept4|F_DUPFD" | awk '{c[$1]++; t[$1]=$2; l[$1]=$0} END{for(k in c) print k, c[k], t[k], substr(l[k],1,160)}'
 grep -m1 "prlimit64(0, RLIMIT_NOFILE, {rlim_cur=" $D/trace.$i | awk '{print "lowered at", $2}'
done
