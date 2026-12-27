Output docs/diff.gif
# Recorded in Docker: docker build -t whydbg-vhs -f docs/demo.Dockerfile docs && run vhs docs/diff.tape from the repo root
Set Shell "bash"
Set FontSize 14
Set Width 1200
Set Height 560
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 42ms

Hide
Type "echo 'source /work/src/whydbg/gdbinit.py' > ~/.gdbinit && gcc -g -O0 -w -o /tmp/dd /work/tests/integration/diff_demo.c && printf '5\n' >/tmp/good.in && printf '1\n' >/tmp/crash.in && cd /tmp && export PS1='$ ' && clear" Enter
Sleep 1s
Show

Type "gdb -q ./dd" Enter
Sleep 1.3s
Type "run < crash.in" Enter
Sleep 1.6s
Type "shell clear" Enter
Sleep 300ms
Type "# n=1 crashes. n=5 does not. where do they split?" Enter
Sleep 500ms
Type "why diff < good.in" Enter
Sleep 7s
