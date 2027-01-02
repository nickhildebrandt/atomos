# SPDX-License-Identifier: Apache-2.0
D=$CARGO_TARGET_DIR/chD/strace
first=$(head -1 $D/stack.1 | awk '{print $1}')
main=$(grep -m1 "prlimit64(0, RLIMIT_NOFILE, {rlim_cur=" $D/stack.1 | awk '{print $1}')
grep -m1 "prlimit64(0, RLIMIT_NOFILE, {rlim_cur=" $D/stack.1 | awk '{print "lowered", $2}'
awk -v m="$main" -v f="$first" '
/^[0-9]/ { if (cur != "") print cur " | " frames; cur=""; frames=""; n=0; if ($1 != m && $1 != f && $3 ~ /^close/) cur=$1" "$2" "$3; next }
cur != "" && n < 6 && $0 !~ /libc\.so|ld-linux/ { sub(/^ > /,""); frames = frames " <- " substr($0, 1, 110); n++ }
END { if (cur != "") print cur " | " frames }' $D/stack.1 | head -40
