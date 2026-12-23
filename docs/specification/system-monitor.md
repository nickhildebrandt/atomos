# Specification: the System Monitor

The requirements of the System Monitor -- its model
(`atomos-system-monitor-model`) and its window (`atomos-system-monitor`),
the port of GNOME System Monitor ([the port's
page](../desktop/ports/system-monitor.md)) -- each once, with a stable
identifier that is never reused (decision 0259; CONTRIBUTING §7a). A test
names the requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-MONITOR-<n>`.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-MONITOR-1 | If a process ends while the System Monitor reads it -- its directory or a file of it gone (`ENOENT`), or a file opened or read through its directory after it ended (`ESRCH`) -- or the kernel does not show it to the reader (`EACCES`, `EPERM`), then the System Monitor shall leave that process out of the sample and shall read the rest of the machine; any other answer of the kernel shall refuse the sample, naming the file. | [The port's page](../desktop/ports/system-monitor.md), §10.1 F2 | in force | reliability | major | test: decision-table, fault-injection -- `a_process_that_ended_or_is_hidden_is_passed_over_and_no_other` (`src/reader.rs`); `a_process_that_ended_while_it_was_read_is_passed_over`, `a_process_the_kernel_does_not_show_is_passed_over`, `a_file_the_reader_cannot_read_is_refused_with_its_path` (`tests/reader.rs`) |
| REQ-MONITOR-2 | If a descriptor of a process is closed between the listing of the process's `fd` and the reading of its link, then the System Monitor shall leave that descriptor out of the process's open files and shall list the others. | Derived from REQ-MONITOR-1 (the process goes on while it is read); [the port's page](../desktop/ports/system-monitor.md), §3 (`/proc/<pid>/fd/<n>`) | in force | reliability | major | test: fault-injection, partition -- `a_descriptor_closed_since_the_listing_is_left_out_and_the_rest_are_read` (`src/reader.rs`) |
