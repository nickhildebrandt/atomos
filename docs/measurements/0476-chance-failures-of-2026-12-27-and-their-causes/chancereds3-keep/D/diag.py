# SPDX-License-Identifier: Apache-2.0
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
