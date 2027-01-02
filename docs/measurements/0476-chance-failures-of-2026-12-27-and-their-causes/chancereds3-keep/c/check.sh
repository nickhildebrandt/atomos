# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname)"
cargo clippy --locked -p atomos-files -p atomos-files-model -p atomos-files-thumbnailer -p atomos-clocks --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(warning|error)|-->|^\s+Finished" | head -60
echo "CLIPPY_EXIT=${PIPESTATUS[0]}"
cargo test --locked -p atomos-files-model --test thumbnail 2>&1 | grep -E "^test result|FAILED|panicked" ; echo "MODEL_EXIT=${PIPESTATUS[0]}"
cargo test --locked -p atomos-files-thumbnailer --test thumbnails 2>&1 | grep -E "^test result|FAILED|panicked|asker" ; echo "THUMB_EXIT=${PIPESTATUS[0]}"
for t in browsing_reads_a_folder_again_once_it_changed earlier_versions_are_listed_by_day_restored_beside_the_file_and_put_in_its_place; do
cargo test --locked -p atomos-files --test window -- $t 2>&1 | grep -E "^test |test result|panicked|left:|right:" | head; echo "WIN_EXIT=${PIPESTATUS[0]}"
done
# The new assertion against the base's window code (src only), then the tree's back.
git diff HEAD -- crates/atomos-files/src/window > /tmp/c-window-src.diff
git apply -R /tmp/c-window-src.diff && echo "base window src applied"
cargo test --locked -p atomos-files --test window -- browsing_reads_a_folder_again_once_it_changed 2>&1 | grep -E "^test |test result|panicked|left|right" | head; echo "BASE_WATCHED_EXIT=${PIPESTATUS[0]}"
git apply /tmp/c-window-src.diff && echo "tree restored"; rm -f /tmp/c-window-src.diff
git diff --stat HEAD -- crates/atomos-files/src/window | tail -1
