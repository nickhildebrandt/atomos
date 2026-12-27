# Specification: a person's directories

The requirements of the one reader of a person's directories,
`atomos-directories` (roadmap M22.621; CONTRIBUTING §5d rule 28): the
base directories of the XDG Base Directory Specification 0.8 as the
environment's variables name them, and the user directories of
xdg-user-dirs as `user-dirs.dirs` (user-dirs.dirs(5)) names them -- each
once, with a stable identifier that is never reused (decision 0259). A test
names the requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-DIRECTORIES-<n>`. A place found wrongly puts a person's
files, a program's state or its journal key where nobody looks for them,
visibly and recoverably, and `user-dirs.dirs` is the person's own file,
inside their trust: the integrity level is major.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-DIRECTORIES-1 | When a program asks for the person's configuration, data, state or cache directory, atomos-directories shall answer the path `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME` or `XDG_CACHE_HOME` names where that is an absolute path, and otherwise `.config`, `.local/share`, `.local/state` or `.cache` beneath an absolute `HOME`, as the XDG Base Directory Specification 0.8 says. | M22.621 | in force | functional.correctness | major | test: partition, property |
| REQ-DIRECTORIES-2 | If `HOME` is unset, empty or not an absolute path, then atomos-directories shall answer no home and refuse every base directory whose own variable names no absolute path, naming that variable and `HOME`, and ask no account database in their place. | M22.621; the coordinator's ruling on the directories review (2026-12-27, finding 1 (a)) | in force | reliability.fault-tolerance | major | test: partition, property |
| REQ-DIRECTORIES-3 | If `XDG_RUNTIME_DIR` is unset, empty or not an absolute path, then atomos-directories shall refuse the runtime directory, naming the variable, and give it no default. | M22.621 | in force | reliability.fault-tolerance | major | test: partition, property |
| REQ-DIRECTORIES-4 | When a program searches the system's data or configuration directories, atomos-directories shall answer the absolute entries of `XDG_DATA_DIRS` or `XDG_CONFIG_DIRS` in their order, or `/usr/local/share` and `/usr/share`, or `/etc/xdg`, where the variable holds none, each list after the person's own data or configuration directory. | M22.621 | in force | functional.correctness | major | test: partition, property |
| REQ-DIRECTORIES-5 | When `user-dirs.dirs` is read, atomos-directories shall take each line `XDG_<NAME>_DIR="<value>"` of the eight directories xdg-user-dirs knows as POSIX `sh` sources it, `$HOME` at the value's start the one expansion, the later of two lines for one directory deciding. | M22.621 | in force | compatibility.interoperability | major | test: partition, boundary, syntax, property, differential |
| REQ-DIRECTORIES-6 | If a line of `user-dirs.dirs` is neither blank, a comment nor an assignment of REQ-DIRECTORIES-5's form whose value is `$HOME`, `$HOME/<path>` or an absolute path, then atomos-directories shall refuse that line, naming its number and why, and read every other line. | M22.621 | in force | functional.correctness | major | test: partition, syntax, property, metamorphic, differential |
| REQ-DIRECTORIES-7 | If `user-dirs.dirs` is larger than 64 KiB, is no regular file, or is there and cannot be read, then atomos-directories shall refuse it whole, naming the file and why. | M22.621 | in force | reliability.fault-tolerance | major | test: partition, boundary, fault-injection |
