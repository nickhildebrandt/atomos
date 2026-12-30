#RUN: %fish %s
#REQUIRES: command -v tmux

isolated-tmux-start \; \
    set-option -gw window-active-style 'bg=#f0f0f0' \; \
    send-keys ' cat -v' Enter
sleep-until 'isolated-tmux capture-pane -p | string match -q "prompt 0>  cat -v"'
isolated-tmux capture-pane -p
# CHECK:  cat -v
# CHECK: prompt 0>  cat -v

# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the screen is
# read once the Shell shows its prompt with the line typed, rather than
# after a time. The keys are sent with the session's start, so the start's
# own wait for a first non-empty screen ends at their echo, before the
# Shell's prompt: under a gate's load the prompt came later than the wait
# (1 of 7 rounds of the flakes stage) (GPLv2 2(a) notice).
