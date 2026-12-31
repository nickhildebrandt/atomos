# Modified for atomos (the atomos Shell, aosh) on 2026-12-31: a command not
# found is answered from the familiar file, and no other system's handler is
# looked for (GPLv2 2(a) notice).
### Command-not-found handlers
# This can be overridden by defining a new fish_command_not_found function

# The familiar file, $__fish_data_dir/familiar, names atomos's way for a
# command of another system that atomos does not ship (D-20261223-0338).
# This file is its one reader; the table of familiar commands writes it.
# Each of its lines is three fields, a tab between each:
#
#   COMMAND	FORM	MESSAGE
#
# - COMMAND: the command's name as it is typed, the handler's first
#   argument;
# - FORM: a regular expression, as `string match -r` reads one, matched
#   against the command's arguments, each followed by the character U+001F
#   (the unit separator); empty, it matches every invocation of the command;
# - MESSAGE: the line printed, the rest of the line.
#
# The first line whose command is the one typed and whose form matches
# answers, so a command's lines stand most specific first and its line of
# the empty form last. An invocation one of whose arguments holds U+001F
# itself is answered by an empty form alone. A line that begins with `#`
# says nothing. Where no line answers, or there is no familiar file, the
# command is unknown.
#
# What is wrong in the file is said, never mended: a line of the command
# with no message is named and passed over, a form that is no regular
# expression is passed over after `string match` has said why, and a
# familiar file that cannot be read is said by the redirection's error.

function fish_command_not_found
    __fish_familiar $__fish_data_dir/familiar $argv
    or __fish_default_command_not_found_handler $argv
end

# Print the answer of the familiar file `file` to the command line `command`
# and the rest of $argv; fail where the file has none.
function __fish_familiar -a file command
    test -e $file
    or return 1
    # A line that begins with `#` names no command.
    string match -q -- '#*' $command
    and return 1
    set -l lines (string match -r -- '^'"$(string escape --style=regex -- $command)"'\t.*' <$file)
    or return 1
    set -l arguments $argv[3..]
    set -l subject "$(string join -- \x1f $arguments '')"
    set -l separators (string match -- "*"\x1f"*" $arguments)
    for line in $lines
        set -l fields (string split -m 2 -- \t $line)
        if test -z "$fields[3]"
            printf 'aosh: %s: the line of %s gives no message\n' $file (string escape -- $command) >&2
            continue
        end
        if test -n "$fields[2]"
            set -q separators[1]
            and continue
            string match -rq -- $fields[2] $subject
            or continue
        end
        printf '%s\n' $fields[3] >&2
        return 0
    end
    return 1
end
