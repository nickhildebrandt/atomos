# SPDX-License-Identifier: Apache-2.0
set -u
PE=$(cargo test --locked -p atomos-compositor --test prompt_exhausted --no-run --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*"' | sed 's/"executable":"//;s/"$//' | tail -1)
T=a_question_whose_end_cannot_be_received_is_refused_alone
D=$CARGO_TARGET_DIR/chD/strace; rm -rf "$D"; mkdir -p "$D"
echo "=== with an inherited descriptor at 50: ten runs"; f=0; for i in $(seq 10); do "$PE" --exact $T 50</dev/null >"$D/hole.$i" 2>&1 || f=$((f+1)); done; echo "failed $f of 10"; grep -m3 "left\|right" "$D/hole.1"
echo "=== traced"
for i in 1 2 3; do
strace -f -qq -tt -e trace=openat,close,memfd_create,dup,dup2,dup3,fcntl,prlimit64,recvmsg,socketpair,eventfd2,timerfd_create,pidfd_open,epoll_create1,pipe2,socket,accept4,ioctl -o "$D/trace.$i" "$PE" --exact $T >"$D/out.$i" 2>&1; echo "exit $?"
# tids and names
for t in /dev/null; do :; done
awk '/prlimit64\(0, RLIMIT_NOFILE, \{rlim_cur=[0-9]+,/{p++} p==1{print} /prlimit64\(0, RLIMIT_NOFILE, \{rlim_cur=[0-9]+, rlim_max=.*\}, NULL\)/{ }' "$D/trace.$i" | head -60
echo "--- lines between the lowering and the restoring, by pid:"
awk 'BEGIN{p=0} /prlimit64\(0, RLIMIT_NOFILE, \{rlim_cur=/{p++; print; next} p==1{print}' "$D/trace.$i" | awk '{print $1}' | sort | uniq -c
echo "--- all fd closes and opens in the last 300 ms before the lowering, by pid:"
grep -n "prlimit64(0, RLIMIT_NOFILE, {rlim_cur=" "$D/trace.$i" | head -2
done
