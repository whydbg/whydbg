Output docs/rewind.gif
# Recorded in Docker: docker build -t whydbg-vhs -f docs/demo.Dockerfile docs
# then from the repo root:
#   docker run --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
#     -v "$PWD":/vhs -w /vhs whydbg-vhs vhs docs/rewind.tape
Set Shell "bash"
Set FontSize 15
Set Width 1240
Set Height 940
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms

Hide
Type "cd /vhs && gcc -g -O0 -w -o /tmp/u examples/uaf.c && cd /tmp && export PS1='$ ' && clear" Enter
Sleep 1s
Show

Type "# a use-after-free. record the run, then rewind to the free - no re-run." Enter
Sleep 700ms
Type "gdb -q -nx -ex 'set debuginfod enabled off' -ex 'set pagination off' -ex 'set confirm off' -x /vhs/src/whydbg/gdbinit.py /tmp/u" Enter
Sleep 1.6s
Type "why hints line" Enter
Sleep 500ms
Type "break main" Enter
Sleep 500ms
Type "run" Enter
Sleep 1.4s
Type "why record on" Enter
Sleep 1.2s
Type "continue" Enter
Sleep 4s
Type "# why rewind walks the SAME run backwards to every write of the block" Enter
Sleep 700ms
Type "why rewind" Enter
Sleep 9s
