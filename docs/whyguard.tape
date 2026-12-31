Output docs/whyguard.gif
# Recorded in Docker: docker build -t whydbg-vhs -f docs/demo.Dockerfile docs
# then: docker run --rm -v "$PWD":/work -w /work whydbg-vhs vhs docs/whyguard.tape
Set Shell "bash"
Set FontSize 14
Set Width 1280
Set Height 820
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 42ms

Hide
Type "echo 'source /work/src/whydbg/gdbinit.py' > ~/.gdbinit && gcc -g -O0 -w -o /tmp/session /work/tests/integration/whyguard_demo.c && cd /tmp && export PS1='$ ' && clear" Enter
Sleep 1s
Show

Type "# this binary writes 8 bytes past a 16-byte malloc, then exits 0." Enter
Sleep 500ms
Type "# no crash, no rebuild, no ASan -- a normal run sees nothing." Enter
Sleep 900ms
Type "./session; echo exit=$?" Enter
Sleep 1.8s

Type "# now under whydbg's guard-page allocator, same binary:" Enter
Sleep 700ms
Type "gdb -q ./session" Enter
Sleep 1.5s

Type "why guard preload" Enter
Sleep 1.8s
Type "run" Enter
Sleep 3.2s
Sleep 1.5s
