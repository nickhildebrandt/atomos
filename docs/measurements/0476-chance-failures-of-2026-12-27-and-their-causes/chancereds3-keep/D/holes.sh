# SPDX-License-Identifier: Apache-2.0
set -u
git show HEAD:crates/atomos-compositor/tests/prompt_exhausted.rs > crates/atomos-compositor/tests/prompt_exhausted.rs
python3 - <<'PY' || exit 7
import sys
p='crates/atomos-compositor/tests/prompt_exhausted.rs'
s=open(p).read()
a='    let before = getrlimit(Resource::Nofile).expect("the limit");\n'
assert a in s
s=s.replace(a,a+'''    let snap = |tag: &str| -> String {
        let mut v: Vec<String> = std::fs::read_dir("/proc/self/fd").unwrap().filter_map(|e| e.ok())
            .map(|e| format!("{}->{}", e.file_name().to_string_lossy(), std::fs::read_link(e.path()).map(|p| p.display().to_string()).unwrap_or_default())).collect();
        v.sort_by_key(|x| x.split("->").next().unwrap().parse::<u32>().unwrap_or(0));
        let t: Vec<String> = std::fs::read_dir("/proc/self/task").unwrap().filter_map(|e| e.ok())
            .map(|e| std::fs::read_to_string(e.path().join("comm")).unwrap_or_default().trim().to_owned()).collect();
        format!("{tag}: fds {v:?} threads {t:?}")
    };
    let s1 = snap("before");
''',1)
b='    setrlimit(Resource::Nofile, before).expect("restored");\n    assert_eq!(\n        world.session.take_said(),'
assert b in s
s=s.replace(b,'''    setrlimit(Resource::Nofile, before).expect("restored");
    let s2 = snap("after");
    let said_now = world.session.take_said();
    if said_now.is_empty() { panic!("DIAG\\n{s1}\\n{s2}"); }
    assert_eq!(
        said_now,''',1)
open(p,'w').write(s)
print("patched")

PY
sed -i 's|    let said_now = world.session.take_said();|    eprintln!("ALWAYS {s1}\\n{s2}");\n    let said_now = world.session.take_said();|' crates/atomos-compositor/tests/prompt_exhausted.rs
grep -n "ALWAYS" crates/atomos-compositor/tests/prompt_exhausted.rs
PE=$(cargo test --locked -p atomos-compositor --test prompt_exhausted --no-run --message-format=json 2>/dev/null | grep -o '"executable":"[^"]*"' | sed 's/"executable":"//;s/"$//' | tail -1)
echo "program $PE"
echo "=== as started here"; "$PE" --exact a_question_whose_end_cannot_be_received_is_refused_alone --nocapture 2>&1 | grep -v "^$" | head -20; echo "exit ${PIPESTATUS[0]}"
echo "=== with an inherited descriptor at 9 (3 to 8 free)"; "$PE" --exact a_question_whose_end_cannot_be_received_is_refused_alone --nocapture 9</dev/null 2>&1 | grep -v "^$" | head -20
echo "=== twenty with fd 9"; f=0; for i in $(seq 20); do "$PE" --exact a_question_whose_end_cannot_be_received_is_refused_alone 9</dev/null >/dev/null 2>&1 || f=$((f+1)); done; echo "failed $f of 20"
echo "=== twenty without"; f=0; for i in $(seq 20); do "$PE" --exact a_question_whose_end_cannot_be_received_is_refused_alone >/dev/null 2>&1 || f=$((f+1)); done; echo "failed $f of 20"
