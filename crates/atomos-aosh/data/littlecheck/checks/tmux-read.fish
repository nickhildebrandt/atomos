#RUN: fish=%fish %fish %s
#REQUIRES: command -v tmux
#REQUIRES: test -z "$CI"

printf >?$__fish_config_dir/functions/fish_greeting.fish %s \
'function fish_greeting
    set -l name (read)
    echo hello $name
end
'

isolated-tmux-start

isolated-tmux send-keys name Enter 'echo foo' Enter
tmux-wait-for 'read> name' 'hello name' 'prompt 0> echo foo' foo 'prompt 1>'
isolated-tmux capture-pane -p
# CHECK: read> name
# CHECK: hello name
# CHECK: prompt 0> echo foo
# CHECK: foo
# CHECK: prompt 1>

isolated-tmux send-keys C-l 'SHELL_WELCOME=hello $fish -ic "read --prompt-str=R"' Enter
tmux-wait-for 'prompt 1> SHELL_WELCOME=hello $fish -ic "read --prompt-str=R"' R
isolated-tmux send-keys C-c
tmux-wait-for 'prompt 1> SHELL_WELCOME=hello $fish -ic "read --prompt-str=R"' R 'prompt 2>'
isolated-tmux capture-pane -p
# CHECK: prompt 1> SHELL_WELCOME=hello $fish -ic "read --prompt-str=R"
# CHECK: R
# CHECK: prompt 2>

# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: each screen
# is read, and the inner Shell's read interrupted, once the screen shows
# what comes before (tmux-wait-for), rather than after a time: under a
# gate's load the inner Shell started later than the time, and the
# interrupt came before its read (1 of 7 rounds of the flakes stage)
# (GPLv2 2(a) notice).
