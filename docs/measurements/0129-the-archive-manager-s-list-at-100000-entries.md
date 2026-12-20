# 0129 — The Archive Manager's list at 100,000 entries

**Date:** 2026-12-20
**Question:** What do the interim Archive Manager's new list operations
(M12.18) cost on an archive of 100,000 entries -- a folder entered, every
file listed, a search of the whole archive, the narrow list's line under
each name, hidden files shown and hidden -- and does writing the narrow
line for every row belong on the path every listing takes?
**Answer:** **In a debug build on the development machine, entering a
folder of 100 files costs about 25 ms, listing all 100,000 files about
2.6 s, a search of the whole archive that finds 10,000 files about 0.3 s,
and turning the list narrow about 0.4 s. Writing the narrow line for
100,000 rows costs about 0.4 s, and it was written twice on every listing,
wide or narrow (as the rows changed and as the columns were arranged):
0.85 s of the 3.5 s that listing every file took. It is now written only
while the window is narrow, which took that listing to 2.6 s. The cost
that remains is upstream's: one GObject a row, its type guessed from its
name.** Release-build numbers on a build
VM are not taken yet (below).

## Input

An archive made by the window tests' own writer (`made_of`, the engine's
`writing::create`, plain tar): one folder `big/` holding 1,000 folders
`d0000` to `d0999`, each holding 100 one-byte files -- 98 named
`fNNN.txt` and two named `.hiddenNNN`, the hidden ones -- so 100,000
files, 2,000 of them hidden, and 1,001 folders.

## Hardware and software

- AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), 64 GB, NVMe, Linux
  6.12.121+deb13-amd64 (Debian 13), Rust 1.100.1.
- GTK 4.18, libadwaita 1.7, on the test kit's headless display
  (decision 0104).
- **A debug build** (`cargo test`'s profile): the numbers are upper
  bounds and their ratios matter, not their size. The machine's disk was
  full while this ran, which left no room for a release build.

## Method

A test of the window test target (`tests/window.rs`), kept out of the
tree: it builds the input under the target's scratch directory, opens it
in a window of the app, and times each step five times, each step and its
reverse as one run, the main loop run until idle (`settled`) before the
clock stops. The window is wide (960 by 480) unless the step makes it
narrow.

```rust
fn timed(label: &str, out: &mut Vec<String>, mut step: impl FnMut()) {
    let mut runs = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        step();
        settled();
        runs.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    out.push(format!("{label}\t{runs:?}"));
}
// folder_of_100:      go_to_location("/big/d0500"), then "/big/d0501"
// all_files_100k:     win.list-mode all-files, then as-folder
// search_whole_f05:   set_query("f05") at the archive's top (10,000 hits), then ""
// narrow_toggle_100k: in the all-files list, set_narrow(true), then false
// hidden_toggle_100k: in the all-files list, win.show-hidden twice
```

Run with `nice -n 19 cargo test -p atomos-archive-manager --test window
-- measure_0129`, the harness registered in `tests/window.rs`.

## Raw numbers

Milliseconds per run, each run a step and its reverse. "Before" writes
the narrow line on every listing; "after" only while the window is
narrow (`Window::described`).

| Step | Before | After |
|---|---|---|
| folder of 100, entered twice | 50.7, 58.0, 59.9, 59.3, 57.5 | 45.6, 50.8, 51.5, 50.9, 50.7 |
| every file listed, and the folder again | 3554.9, 3474.0, 3510.9, 3491.7, 3515.9 | 2711.2, 2628.2, 2644.8, 2624.0, 2638.8 |
| search of the whole archive, and its end | 397.4, 400.8, 404.7, 398.1, 396.7 | 324.6, 323.5, 323.1, 330.9, 329.1 |
| narrow list on and off, 100,000 rows | 849.7, 845.2, 855.7, 858.8, 863.3 | 444.9, 449.5, 456.0, 451.1, 452.1 |
| hidden files shown and hidden, 100,000 rows | 6127.4, 6071.2, 6671.4, 6239.1, 6209.3 | 5319.5, 5216.6, 5376.6, 5483.6, 5301.8 |

Once: writing the archive 2,375 ms; opening it 790 ms; the process's
resident memory 38 MB more once it was open, and 236 MB more at the end,
the all-files list of 100,000 rows still held.

## Conclusion

- Writing the narrow line belongs to going narrow, not to every listing:
  done always, it was a quarter of every large listing's time. The window
  writes it only while narrow, and for every row when it turns narrow.
- What remains is one `Item` a row, its type and icon guessed from its
  name by GIO (`g_content_type_guess`), as upstream built one
  `GtkListStore` row a file. Showing hidden files lists the rows again;
  when these runs were taken it also rebuilt the sidebar's folder tree.
  Since the sidebar is the kit's (K9), it filters its items instead and
  reads nothing (the review of 2026-12-20), so the figures above hold a
  rebuild the window no longer does; they were not taken again. A model
  that makes rows lazily, as GNOME Files does for a folder, is the Files
  port's to build (M12.32); the interim app keeps upstream's shape.
- Still open: the same run in a release build on a build VM, and the
  start-up time and memory against File Roller 44.8 that M12.10 asks for;
  both wait for a VM run that is not a gate.
