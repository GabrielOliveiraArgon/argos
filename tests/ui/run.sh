#!/bin/sh
# All web tests, side by side. Needs node 22, Chrome and a python with fastapi and uvicorn (PYTHON=...).
cd "$(dirname "$0")" || exit 1
node contrast.mjs & a=$!
node screens.mjs full 8101 & b=$!
node flows.mjs 8105 & c=$!
wait $a; r=$?; wait $b || r=1; wait $c || r=1
node screens.mjs empty 8102 & a=$!
node screens.mjs fail 8103 & b=$!
node screens.mjs viewer 8104 & c=$!
wait $a || r=1; wait $b || r=1; wait $c || r=1
exit $r
