# Specification: the settings a program is handed

The requirements of the one line form the build hands a program its
settings in -- a line for each, its name, a space, its value --
`atomos-setting-lines` and every service's settings read and written
through it ([decision 0367](../decisions/0367-the-settings-a-program-is-handed.md)),
each once, with a stable identifier that is never reused (decision 0259).
A test names the requirement it verifies in the first line of its doc
comment, as `Verifies: REQ-SETTINGLINES-<n>`. The velocity brake's limits
are read in this form, and a limit misread raises the brake's threshold
unseen: the form's reading is critical; that a setting said many times
comes in the file's order, which no limit depends on, is major, and so is
each service's type, the brake's limits held critical by their own
requirements (REQ-UPDATE-94, REQ-UPDATE-105).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SETTINGLINES-1 | If a file of settings holds a line that is not UTF-8, holds a control character -- a carriage return, a tab, any character Unicode classes `Cc`, in a comment too -- or is a last line no line feed ends, then the reader shall refuse the file at the number of the first such line in the file's order. | [0367](../decisions/0367-the-settings-a-program-is-handed.md) | in force | functional.correctness | critical | test: partition, boundary, property |
| REQ-SETTINGLINES-2 | The reader shall take an empty line and a line beginning with `#` as saying nothing, and every other line as a name of lower-case ASCII letters, digits and `_` beginning with a letter, one space, and a value that is not empty and neither begins nor ends with a space, refusing at its number a line that is not. | [0367](../decisions/0367-the-settings-a-program-is-handed.md) | in force | functional.correctness | critical | test: partition, boundary, property |
| REQ-SETTINGLINES-3 | When a program asks for a setting told once, the reader shall hand over the one line that says it, refuse naming it where no line does, and refuse at the second line where two do; when a program asks for a setting told at most once, the reader shall hand over none where no line says it, the one line where one does, and refuse at the second line where two do. | [0367](../decisions/0367-the-settings-a-program-is-handed.md) | in force | functional.correctness | critical | test: decision-table |
| REQ-SETTINGLINES-4 | When a program asks for a setting said any number of times, the reader shall hand over every line that says it, in the order of the file. | [0367](../decisions/0367-the-settings-a-program-is-handed.md) | in force | functional.correctness | major | test: partition, property |
| REQ-SETTINGLINES-5 | If a file of settings holds a line of a setting its program did not ask for, then the reader shall refuse the file at the first such line, naming the line's number and the setting's name. | [0367](../decisions/0367-the-settings-a-program-is-handed.md) | in force | security.integrity | critical | test: partition |
| REQ-SETTINGLINES-6 | The writer shall write a setting as its name, a space, its value and a line feed, and a comment as `# ` and its text and a line feed, and shall refuse a name, a value or a comment the reader would not read back as written, naming it. | [0367](../decisions/0367-the-settings-a-program-is-handed.md) | in force | functional.correctness | critical | test: partition, boundary, property |
| REQ-SETTINGLINES-7 | Each program handed its settings in this form -- the dynamic DNS client, the threat feeds' fetcher and loader, the location service, the node agent, the updater and the velocity brake -- shall read them through one type of its own that the build writes them by (the location service's by no module yet, roadmap M12.65), every value of which, written, reads back as itself, and whose writer shall refuse every value its own reader would refuse or read as another. | [0367](../decisions/0367-the-settings-a-program-is-handed.md) | in force | functional.correctness | major | test: partition, property |
