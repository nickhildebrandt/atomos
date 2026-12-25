# Specification: image

IMAGE covers the image's formats and what the files of an image say of each
other. Its first rows (roadmap M15.62) are about the second part, as the
composition (decision 0264) draws it:
- the one ELF reader (`atomos_elf`, a crate of its own since roadmap
  M15.133): what a program or a library asks of the loader, its dlopen
  notes and its interface, and a section by its name;
- the loader's search for each library;
- a script's interpreter line, read as the kernel reads it;
- a unit's command lines, read as systemd reads them;
- the edges drawn from all of these (`atomos-engine`'s `edges`).

The disk's layout and the encoders' rows are owed (see the inventory).

A misread here is critical for what the loader reads. A library missed
leaves the init or a service unable to start, and the image does not boot
or does not work. The readings the composition alone draws from are major:
they fail a build visibly, or keep a file too many.

Each requirement is written once, with an identifier never given twice
(decision 0259 section 1; CONTRIBUTING §7a rule 1). Its row gives:
- its source and that source's newest amendment;
- its status;
- its quality key;
- its integrity level;
- the techniques that verify it.

A test names the requirement it verifies in the first line of its doc
comment, `Verifies: REQ-IMAGE-<n>`. The page is read by the repository's
rules §7a.1 and §7a.2 (`atomos-conformance`). The levels of the modules
that implement it are the README's.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-IMAGE-1 | The ELF reader shall read a program or a library only through its program headers and its dynamic section, as the kernel and glibc's loader read them -- its interpreter (`PT_INTERP`), its own name (`DT_SONAME`), the libraries it needs (`DT_NEEDED`) in their order, its `DT_RUNPATH` and its `DT_RPATH`, the last of a tag given twice -- and shall refuse, naming why, a file that is no ELF64 object for x86-64, program headers of another size than 56 bytes, and anything they point at outside the file or a loaded segment. | [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md), amended 2026-12-24; M15.62 | in force | functional.correctness | critical | test: partition, boundary, differential |
| REQ-IMAGE-2 | Where an ELF file carries dlopen notes (owner `FDO`, type `0x407c0c0a`), the reader shall give every note of every `PT_NOTE` segment in order, each dependency with its sonames in the order they are tried, its feature, its description and its priority (`recommended` where none is said), pass by the keys the specification does not name, and refuse a description that is not a NUL-ended JSON array of objects each naming at least one soname, none a path. | [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md), amended 2026-12-24; M15.62 | in force | functional.correctness | major | test: partition, syntax, differential |
| REQ-IMAGE-3 | The reader shall give every dynamic symbol an ELF file defines or takes, counted as its `DT_GNU_HASH` or `DT_HASH` counts them, with its name, version (hidden or not, weak or not), type, binding, visibility and size, together with the versions the file defines and their parents, the versions it requires of each library and whether it takes `dlopen` or `dlmopen`, and shall refuse a version index or a name its tables do not hold and a chain of versions longer than its bytes hold, each chain ending at its entry whose next is zero. | M15.62 | in force | functional.correctness | major | test: partition, boundary, differential |
| REQ-IMAGE-4 | The build shall find what the loader loads to start a program as glibc's loader finds it: the interpreter first, then each library breadth first and once, a need met by an object already loaded under its own name, the name it was asked for or the interpreter's path (the first loaded keeping a name), else in the `DT_RPATH` of each object up the chain that loaded the asking one where that one has no `DT_RUNPATH`, then in its `DT_RUNPATH` with `$ORIGIN` the directory of the object (of the program, where it really is), then in the loader's directories, a file of another class or machine passed by and any other file the loader cannot read ending the search. | [0061](../decisions/0061-the-system-on-partitions-of-its-own.md), amended 2026-12-20; M15.62 | in force | functional.correctness | critical | test: state-transition, partition, differential |
| REQ-IMAGE-5 | If the loader's search reaches a directory relative to the working directory, one naming `$LIB` or `$PLATFORM`, or a copy of a library for some processors under `glibc-hwcaps`, which only the running machine decides, then the build shall refuse the program, naming the directory or the copy. | [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md), amended 2026-12-24; M15.62 | in force | functional.correctness | critical | test: partition, boundary |
| REQ-IMAGE-6 | The build shall read a script's interpreter line as Linux's `binfmt_script` reads the first 256 bytes of a file -- after `#!` and any blanks the interpreter up to a blank or a NUL, the rest of the line without the blanks at its ends as one argument, a name those bytes do not end refused -- and, where the interpreter is `env`, take as the program the one GNU `env` runs, its argument split into words only where `-S` hands a string, its options read as getopt reads them up to the first other word, and `-` and each `NAME=VALUE` after them passed by. | [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md), amended 2026-12-24; M15.62 | in force | functional.correctness | major | test: partition, boundary |
| REQ-IMAGE-7 | The build shall read each `Exec*` line of a service's or a socket's unit and of their drop-ins as systemd reads it, its continuations joined, its prefixes taken off, the specifiers the image determines resolved and a variable as the program taken as written, shall find a program named without a path in the first directory of systemd's search holding a file of that name anyone may run, and shall say a line only the machine decides, never judge it. | [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md), amended 2026-12-24; M15.62 | in force | functional.correctness | major | test: partition, syntax |
| REQ-IMAGE-8 | The build shall draw every edge a file of a tree says (`DT_NEEDED`, `PT_INTERP`, a `#!` line, a unit's `Exec*` lines, its dlopen notes) through the composition's grammar with its evidence, and shall say, never draw, what a file does not determine: an ELF file it cannot read, a name no path spells, a program nowhere, a line only the machine decides, a feature of several notes one of which has alternatives or whose notes differ in priority, a note of alternatives that names no feature, and notes of a file no component holds. | [0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md), amended 2026-12-24; M15.62 | in force; not met until M15.66 | functional.completeness | major | test: partition, scenario |
| REQ-IMAGE-325 | When a section is asked for by its name, the ELF reader shall find it through the section headers alone -- of a relocatable object, a program or a library for x86-64 -- the first section of that name that holds bytes in the file (one of `SHT_NOBITS` passed by), its count and the index of the table of names taken from the first section header where the file header says `SHN_XINDEX` or a count of none, and shall answer none for a file without section headers or without a table of their names; it shall refuse, naming why, a core dump or a file of no type, section headers of another size than 64 bytes or past the file, a table of names or a name past its section, and a section's bytes past the file. | M15.71; M15.133 | in force | functional.correctness | major | test: partition, boundary, property |
| REQ-IMAGE-341 | When udev adds a sound card's control device on a machine whose configuration names the `audio` hardware category, the machine shall run `alsactl init` -- for that card, or for every card where the device is an AMD ACP digital microphone's -- as the program of the drivers module's udev rule. | M4.165 | in force | functional.correctness | major | test: decision-table, partition |
| REQ-IMAGE-342 | The package facility shall have dpkg leave out alsa-utils' udev rule `90-alsa-restore.rules`, its units `alsa-restore.service` and `alsa-state.service`, and their links in `sound.target.wants`. | M4.165 | in force | functional.correctness | major | test: partition |
