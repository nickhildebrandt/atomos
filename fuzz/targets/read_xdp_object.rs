// SPDX-License-Identifier: Apache-2.0

//! An object of the XDP ingress program, as `atomos-ingress` reads it before
//! it loads it (§7: every parser boundary, decision 0086, roadmap M5.159):
//! the ELF relocatable file clang makes of a BPF program. The object an
//! image ships is the one its digest pins, and the reader is held to any
//! input all the same. A program read has instructions of eight bytes
//! each, and each of its map references names a map the object defines,
//! at an instruction it has.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
