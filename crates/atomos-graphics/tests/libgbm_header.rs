// SPDX-License-Identifier: Apache-2.0

//! The hand declarations of libgbm in `src/raw/mod.rs` held to Mesa's `gbm.h`
//! (decision 0113, amendment of 2026-12-22): bindgen, the pinned
//! `bindgen-cli` of `ci/tools.tsv`, generates exactly the functions, the
//! union and the flags -- a buffer's uses and a mapping's transfer --
//! `raw/mod.rs` declares from the header Debian's
//! `libgbm-dev` installs, and each declaration is compared with bindgen's,
//! type by type and in order. Technique: differential testing against the
//! reference generator; oracle: bindgen's output. A declaration that drifts
//! from the header -- a parameter's width, a pointer that should be a
//! value, a union member moved, a field of the import's structure, the
//! import's kind -- fails the test.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The header the declarations are held to, as `libgbm-dev` installs it.
const HEADER: &str = "/usr/include/gbm.h";

/// The functions `raw/mod.rs` declares, and nothing else of the header.
const FUNCTIONS: [&str; 19] = [
    "gbm_create_device",
    "gbm_device_destroy",
    "gbm_surface_create",
    "gbm_surface_destroy",
    "gbm_surface_has_free_buffers",
    "gbm_surface_lock_front_buffer",
    "gbm_surface_release_buffer",
    "gbm_bo_get_width",
    "gbm_bo_get_height",
    "gbm_bo_get_stride",
    "gbm_bo_get_handle",
    "gbm_bo_get_fd",
    "gbm_bo_create",
    "gbm_bo_destroy",
    "gbm_bo_map",
    "gbm_bo_unmap",
    "gbm_bo_import",
    "gbm_bo_get_plane_count",
    "gbm_bo_get_handle_for_plane",
];

/// The constants of the header's own `#define`s `raw/mod.rs` passes: the
/// import's kind.
const DEFINES: [&str; 1] = ["GBM_BO_IMPORT_FD_MODIFIER"];

/// The flags `raw/mod.rs` passes, by their names in the header: a buffer's
/// uses, and a mapping's transfer.
const FLAGS: [&str; 4] = [
    "GBM_BO_USE_SCANOUT",
    "GBM_BO_USE_RENDERING",
    "GBM_BO_USE_LINEAR",
    "GBM_BO_TRANSFER_READ_WRITE",
];

/// A function's parameter types and its return type, written as `raw/mod.rs`
/// writes them.
type Signature = (Vec<String>, String);

/// The text `src/raw/mod.rs` holds.
fn raw_source() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/raw/mod.rs");
    std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "{} could not be read: {}",
            path.display(),
            atomos_error::said(&error)
        )
    })
}

/// What bindgen generates of `HEADER` for `FUNCTIONS`, the union and the
/// flags, and nothing else -- a failure, never a skip, where bindgen or the
/// header is missing (`cargo xtask setup` installs both).
fn generated() -> String {
    let functions = format!("^({})$", FUNCTIONS.join("|"));
    let said = Run::new("bindgen")
        .args([HEADER, "--no-layout-tests", "--allowlist-function"])
        .args([functions.as_str()])
        .args(["--allowlist-type", "gbm_bo_flags"])
        .args(["--allowlist-type", "gbm_bo_transfer_flags"])
        .args(["--allowlist-type", "gbm_import_fd_modifier_data"])
        .args(["--allowlist-var", "GBM_BO_IMPORT_FD_MODIFIER"])
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "bindgen, which ci/tools.tsv names for the tests, did not run: {}",
                atomos_error::said(&error)
            )
        });
    assert!(
        said.status.success(),
        "bindgen failed on {HEADER}: {}",
        String::from_utf8_lossy(&said.stderr)
    );
    String::from_utf8(said.stdout).expect("bindgen writes UTF-8")
}

/// `text` with every run of white space one space.
fn collapsed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A type as `raw/mod.rs` writes it: the header's opaque structures are
/// `c_void` behind their pointers, the union is `GbmBufferHandle`, C's
/// `int` is `c_int`, and an array's length is a bare number.
fn normalised(kind: &str) -> String {
    let mut kind = kind
        .trim()
        .replace("::std::os::raw::", "")
        .replace("usize]", "]")
        .replace("pub ", "");
    for opaque in ["gbm_device", "gbm_surface", "gbm_bo"] {
        kind = kind.replace(&format!("*mut {opaque}"), "*mut c_void");
    }
    kind.replace("gbm_bo_handle", "GbmBufferHandle")
}

/// Every `fn name(parameters) -> return;` of `text`, by name.
fn functions_of(text: &str) -> BTreeMap<String, Signature> {
    collapsed(text)
        .split(';')
        .filter_map(|item| {
            let declared = &item[item.find("fn ")? + 3..];
            let (name, rest) = declared.split_once('(')?;
            let (parameters, returned) = rest.rsplit_once(')')?;
            let parameters = parameters
                .split(',')
                .filter(|parameter| !parameter.trim().is_empty())
                .map(|parameter| {
                    normalised(
                        parameter
                            .split_once(':')
                            .map_or(parameter, |(_, kind)| kind),
                    )
                })
                .collect();
            let returned = returned
                .trim()
                .strip_prefix("->")
                .map_or_else(|| "()".to_owned(), normalised);
            Some((name.trim().to_owned(), (parameters, returned)))
        })
        .collect()
}

/// The extern block of `raw/mod.rs` that `#[link(name = "gbm")]` heads.
fn gbm_block(raw: &str) -> &str {
    let start = raw
        .find("#[link(name = \"gbm\")]")
        .expect("raw.rs links libgbm");
    let block = &raw[start..];
    &block[..=block.find("\n}").expect("the block ends")]
}

/// The member types of the union `name` heads in `text`, in order.
fn union_members(text: &str, name: &str) -> Vec<String> {
    let start = text
        .find(&format!("union {name} {{"))
        .unwrap_or_else(|| panic!("no union {name}"));
    let body = &text[start..];
    let body = &body[body.find('{').expect("opened") + 1..body.find('}').expect("closed")];
    body.split(',')
        .filter_map(|member| member.split_once(':'))
        .map(|(_, kind)| normalised(kind))
        .collect()
}

/// The field names and types of the structure `name` heads in `text`, in
/// order.
fn struct_fields(text: &str, name: &str) -> Vec<String> {
    let start = text
        .find(&format!("struct {name} {{"))
        .unwrap_or_else(|| panic!("no struct {name}"));
    let body = &text[start..];
    let body = &body[body.find('{').expect("opened") + 1..body.find('}').expect("closed")];
    body.split(",\n")
        .filter_map(|field| field.split_once(':'))
        .map(|(field, kind)| {
            let field = field.trim().trim_start_matches("pub ");
            format!("{field}: {}", normalised(kind.trim_end_matches(',')))
        })
        .collect()
}

/// The value of the constant whose name ends in `name` in `text`, its
/// expression a number -- decimal, or hexadecimal after `0x` -- or
/// `a << b`.
fn constant(text: &str, name: &str) -> u64 {
    let text = collapsed(text);
    let start = text
        .find(&format!("{name}:"))
        .unwrap_or_else(|| panic!("no constant {name}"));
    let value = &text[start..];
    let value =
        value[value.find('=').expect("a value") + 1..value.find(';').expect("an end")].trim();
    let number = |digits: &str| {
        let digits = digits.trim();
        digits.strip_prefix("0x").map_or_else(
            || digits.parse::<u64>().expect("a decimal number"),
            |hexadecimal| u64::from_str_radix(hexadecimal, 16).expect("a hexadecimal number"),
        )
    };
    value.split_once("<<").map_or_else(
        || number(value),
        |(base, shift)| number(base) << number(shift),
    )
}

/// What differs between the declarations of `raw` and bindgen's
/// `generated`: one line a difference, none where they agree.
fn differences(raw: &str, generated: &str) -> Vec<String> {
    let declared = functions_of(gbm_block(raw));
    let reference = functions_of(generated);
    let mut said = Vec::new();
    for name in FUNCTIONS {
        match (declared.get(name), reference.get(name)) {
            (Some(ours), Some(header)) if ours == header => {}
            (ours, header) => said.push(format!("{name}: raw.rs {ours:?}, gbm.h {header:?}")),
        }
    }
    for name in declared.keys() {
        if !FUNCTIONS.contains(&name.as_str()) {
            said.push(format!("{name}: declared in raw.rs, not held to gbm.h"));
        }
    }
    let ours = union_members(raw, "GbmBufferHandle");
    let header = union_members(generated, "gbm_bo_handle");
    if ours != header {
        said.push(format!(
            "union gbm_bo_handle: raw.rs {ours:?}, gbm.h {header:?}"
        ));
    }
    let ours = struct_fields(raw, "GbmImportFdModifierData");
    let header = struct_fields(generated, "gbm_import_fd_modifier_data");
    if ours != header {
        said.push(format!(
            "struct gbm_import_fd_modifier_data: raw.rs {ours:?}, gbm.h {header:?}"
        ));
    }
    for define in DEFINES {
        let (ours, header) = (constant(raw, define), constant(generated, define));
        if ours != header {
            said.push(format!("{define}: raw.rs {ours}, gbm.h {header}"));
        }
    }
    for flag in FLAGS {
        let (ours, header) = (
            constant(raw, flag),
            constant(generated, &format!("_{flag}")),
        );
        if ours != header {
            said.push(format!("{flag}: raw.rs {ours}, gbm.h {header}"));
        }
    }
    said
}

#[test]
fn the_hand_declarations_of_libgbm_are_bindgen_s_of_gbm_h() {
    let generated = generated();
    let raw = raw_source();
    assert_eq!(
        functions_of(&generated).len(),
        FUNCTIONS.len(),
        "bindgen generated other functions than raw.rs declares:\n{generated}"
    );
    assert_eq!(differences(&raw, &generated), Vec::<String>::new());
}

#[test]
fn a_declaration_that_drifts_from_gbm_h_is_found() {
    // The same comparison of a raw.rs changed in each of the ways the test
    // is to catch: a parameter's width, a return type, a union member, a
    // flag's value, and a function the header does not hold.
    let generated = generated();
    let raw = raw_source();
    let drifts = [
        (
            "        flags: u32,\n    ) -> *mut c_void;\n    fn gbm_surface_destroy",
            "        flags: u64,\n    ) -> *mut c_void;\n    fn gbm_surface_destroy",
            "gbm_surface_create",
        ),
        (
            "fn gbm_bo_get_fd(buffer: *mut c_void) -> c_int;",
            "fn gbm_bo_get_fd(buffer: *mut c_void) -> u32;",
            "gbm_bo_get_fd",
        ),
        ("    s64: i64,\n", "    s64: i32,\n", "union gbm_bo_handle"),
        (
            "GBM_BO_USE_RENDERING: u32 = 1 << 2;",
            "GBM_BO_USE_RENDERING: u32 = 1 << 3;",
            "GBM_BO_USE_RENDERING",
        ),
        (
            "fn gbm_bo_get_fd(buffer: *mut c_void) -> c_int;",
            "fn gbm_bo_get_fd(buffer: *mut c_void) -> c_int;\n    fn gbm_bo_write(buffer: *mut c_void);",
            "gbm_bo_write",
        ),
        (
            "    num_fds: u32,\n",
            "    num_fds: u64,\n",
            "struct gbm_import_fd_modifier_data",
        ),
        (
            "GBM_BO_IMPORT_FD_MODIFIER: u32 = 0x5504;",
            "GBM_BO_IMPORT_FD_MODIFIER: u32 = 0x5503;",
            "GBM_BO_IMPORT_FD_MODIFIER",
        ),
    ];
    for (written, drifted, named) in drifts {
        assert_eq!(
            raw.matches(written).count(),
            1,
            "{written} is in raw.rs once"
        );
        let said = differences(&raw.replacen(written, drifted, 1), &generated);
        assert!(
            said.iter().any(|line| line.starts_with(named)),
            "{drifted} not found: {said:?}"
        );
    }
}
