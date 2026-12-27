#!/bin/sh
# All web tests, side by side. Needs node 22, Chrome and a python with fastapi and uvicorn (PYTHON=...).
# FROM=8200 moves the ports, when another copy is running.
cd "$(dirname "$0")" || exit 1
F=${FROM:-8100}
node contrast.mjs & a=$!
node screens.mjs full $((F+1)) & b=$!
node flows.mjs $((F+5)) 1/2 & c=$!
node flows.mjs $((F+9)) 2/2 & g=$!
node extras.mjs $((F+6)) 1/3 & d=$!
node extras.mjs $((F+7)) 2/3 & e=$!
node extras.mjs $((F+8)) 3/3 & f=$!
wait $a; r=$?; wait $b || r=1; wait $c || r=1; wait $d || r=1; wait $e || r=1; wait $f || r=1; wait $g || r=1
node screens.mjs empty $((F+2)) & a=$!
node screens.mjs fail $((F+3)) & b=$!
node screens.mjs viewer $((F+4)) & c=$!
wait $a || r=1; wait $b || r=1; wait $c || r=1
node humano.mjs $((F+10)) || r=1      # a clumsy person, on the real API; alone, because it measures time
exit $r
