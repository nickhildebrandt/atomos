# SPDX-License-Identifier: Apache-2.0
set -u
d=$XDG_RUNTIME_DIR/measuredshare-probe; rm -rf "$d"; mkdir -p "$d"; chmod 1777 "$d"
echo "share: $d"
run() { systemd-run --user --wait --pipe --quiet --collect "$@" sh -c "echo x > $d/f && echo WROTE || echo REFUSED" 2>&1 | tr '\n' ' '; }
for line in "" "ProtectSystem=strict" "TemporaryFileSystem=/run" "ProtectSystem=strict TemporaryFileSystem=/run" "InaccessiblePaths=$XDG_RUNTIME_DIR" "ReadOnlyPaths=/run"; do
  args=(); for p in $line; do args+=(-p "$p"); done
  rm -f "$d/f"
  a=$(run "${args[@]}" -p ReadWritePaths=-$d)
  rm -f "$d/f"
  b=$(run "${args[@]}" -p BindPaths=-$d)
  printf '%-55s ReadWritePaths: %-12s BindPaths: %s\n' "[$line]" "$a" "$b"
done
echo "missing source: $(systemd-run --user --wait --pipe --quiet --collect -p ProtectSystem=strict -p BindPaths=-$d-none true 2>&1; echo rc=$?)"
rm -rf "$d"
