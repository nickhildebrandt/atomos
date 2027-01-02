#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Strand A's temporary diagnosis of the sound test (never staged): the
# stand-in marks a read of a client accepted in the same turn of its loop.
import sys
root = sys.argv[1]
p = root + '/crates/atomos-settingsd/tests/common/sound.rs'
s = open(p).read()
s = s.replace('''/// The server's loop.
fn serve(''', '''pub(crate) static STALE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The server's loop.
fn serve(''', 1)
old = '''        if accepting && let Ok((stream, _)) = listener.accept() {'''
assert old in s
s = s.replace(old, '''        let mut accepted_now = false;
        if accepting && let Ok((stream, _)) = listener.accept() {
            accepted_now = true;''')
old = '''            let mut chunk = [0; 4096];
            match stream.read(&mut chunk) {'''
assert old in s
s = s.replace(old, '''            let mut chunk = [0; 4096];
            if accepted_now {
                STALE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            match stream.read(&mut chunk) {''')
open(p, 'w').write(s)
p = root + '/crates/atomos-settingsd/tests/sound.rs'
s = open(p).read()
old = '''    // Its server gone before it wrote: the write fails.
    played.end();
    awaited("the server gone", || hung_up(&connection));'''
assert old in s
s = s.replace(old, '''    // Its server gone before it wrote: the write fails.
    played.end();
    let deadline = Instant::now() + std::time::Duration::from_secs(10);
    while !hung_up(&connection) {
        assert!(Instant::now() < deadline, "DIAG never hung up: stale reads {}", common::sound::STALE.load(std::sync::atomic::Ordering::SeqCst));
        common::pause();
    }
    println!("DIAG passed: stale reads {}", common::sound::STALE.load(std::sync::atomic::Ordering::SeqCst));''')
open(p, 'w').write(s)
