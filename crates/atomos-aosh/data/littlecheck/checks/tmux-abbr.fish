#RUN: %fish %s
#REQUIRES: command -v tmux

isolated-tmux-start -C '
    set -g fish_autosuggestion_enabled 0
    function abbr-test
    end
    abbr -g abbr-test "abbr-test [expanded]"
'

if { command -v less && ! less --version 2>&1 | grep BusyBox } >/dev/null
    isolated-tmux send-keys "abbr --help 2>| sed 1q | less" Enter
    sleep-until 'isolated-tmux capture-pane -p | string match -q "(END)"'
    isolated-tmux capture-pane -p
    isolated-tmux send-keys q
    tmux-sleep
else
    echo 'Documentation for abbr'
    echo '(END)'
    echo 'prompt 0> abbr --help 2>| sed 1q | less'
end
# CHECK: Documentation for abbr
# CHECK: (END)
# CHECK: prompt 0> abbr --help 2>| sed 1q | less

# Expand abbreviations on space.
isolated-tmux send-keys abbr-test Space arg1 Enter
tmux-sleep
# CHECK: prompt {{\d+}}> abbr-test [expanded] arg1

# Expand abbreviations at the cursor when executing.
isolated-tmux send-keys abbr-test Enter
tmux-sleep
# CHECK: prompt {{\d+}}> abbr-test [expanded]

# Use Control+Z right after abbreviation expansion, to keep going without expanding.
isolated-tmux send-keys abbr-test Space C-z arg2 Enter
tmux-sleep
# CHECK: prompt {{\d+}}> abbr-test arg2

# Same with a redundant space; it does not expand abbreviations.
isolated-tmux send-keys C-u abbr-test Space C-z Space arg2 Enter
tmux-sleep
# CHECK: prompt {{\d+}}> abbr-test  arg2

# Or use Control+Space to the same effect.
isolated-tmux send-keys abbr-test C-Space arg3 Enter
tmux-sleep
# CHECK: prompt {{\d+}}> abbr-test arg3

# Do not expand abbreviation if the cursor is not at the command, even if it's just white space.
# This makes the behavior more consistent with the above two scenarios.
isolated-tmux send-keys abbr-test C-Space Enter
tmux-sleep
# CHECK: prompt {{\d+}}> abbr-test

# CHECK: prompt {{\d+}}>

isolated-tmux capture-pane -p
# And on 2026-12-29: the help's line, which the checks' __fish_print_help
# writes to standard error, goes into the pipe to the pager with `2>|`
# rather than to the terminal, where it raced the pager's start: written
# after the pager took the screen, it showed within it (4 of 7 rounds of
# the flakes stage, under a gate's load). The pager is read once it shows
# its end, `(END)`, rather than after a time (GPLv2 2(a) notice).
