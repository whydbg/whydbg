Output docs/func.gif
# Recorded in Docker: docker build -t whydbg-vhs -f docs/demo.Dockerfile docs && run vhs docs/func.tape from the repo root
Set Shell "bash"
Set FontSize 13
Set Width 1400
Set Height 820
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 42ms

Hide
Type "echo 'source /work/src/whydbg/gdbinit.py' > ~/.gdbinit && gcc -O0 -w -o /tmp/items /work/tests/integration/struct_demo.c && strip /tmp/items && cd /tmp && export PS1='$ ' && clear" Enter
Sleep 1s
Show

Type "# a stripped binary, no source, no symbols" Enter
Sleep 500ms
Type "gdb -q ./items" Enter
Sleep 1.3s
Type "run > /dev/null" Enter
Sleep 1.8s
Type "shell clear" Enter
Sleep 300ms
Type "why func --trace" Enter
Sleep 7s
Type "shell clear" Enter
Sleep 300ms
Type "# recover the struct layout from memory" Enter
Sleep 500ms
Type "why struct $x0" Enter
Sleep 7s
