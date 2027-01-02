# SPDX-License-Identifier: Apache-2.0
PE=$(cargo test --locked -p atomos-compositor --test prompt_exhausted --no-run --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*"' | sed 's/"executable":"//;s/"$//' | tail -1)
D=$CARGO_TARGET_DIR/chD/strace
strace -f -qq -k -tt -e trace=close,clone3,clone,prlimit64 -o $D/stack.1 "$PE" --exact a_question_whose_end_cannot_be_received_is_refused_alone >/dev/null 2>&1; echo "exit $?"
main=$(grep -m1 "prlimit64(0, RLIMIT_NOFILE, {rlim_cur=" $D/stack.1 | awk '{print $1}')
echo "main $main"
awk -v m="$main" '/^[0-9]/{show = ($1 != m && $3 ~ /^close/)} show' $D/stack.1 | grep -v "libc.so\|unexpected_backtracing_error" | head -80
