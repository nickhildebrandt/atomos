// SPDX-License-Identifier: Apache-2.0

//! An object of the XDP ingress program, as `atomos-ingress` reads it before
//! it loads it (§7: every parser boundary, decision 0086, roadmap M5.159):
//! the ELF relocatable file clang makes of a BPF program. The object an
//! image ships is the one its digest pins, and the reader is held to any
//! input all the same. A program read has instructions of eight bytes
//! each, and each of its map references names a map the object defines,
//! at an instruction it has.

/// One run: the bytes as an object.
fn exercise(data: &[u8]) {
    let Ok(object) = atomos_ingress::xdp::object::read(data) else {
        return;
    };
    for program in &object.programs {
        for reference in &program.references {
            assert!(
                reference.instruction + 1 < program.instructions.len(),
                "a reference past its program's last load"
            );
            assert!(
                object.maps.iter().any(|map| map.name == reference.map),
                "a reference to a map the object does not define"
            );
        }
        let relocated = program
            .relocated(|_| Some(3))
            .expect("every map has a descriptor here");
        assert_eq!(relocated.len(), program.instructions.len());
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_xdp_object: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
