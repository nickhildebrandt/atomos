# SPDX-License-Identifier: Apache-2.0
bin=$(nice -n 19 cargo test --locked -p atomos-text-editor --test window --no-run 2>&1 | grep -o 'Executable tests/window.rs ([^)]*)' | sed 's/.*(//; s/)//')
"$PWD/$bin" --exact probe_document_outlives_window 2>&1 | grep -E "PROBE|test |panicked|error"
