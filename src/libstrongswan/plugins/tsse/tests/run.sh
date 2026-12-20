#!/bin/sh
set -eu
cd "$(dirname "$0")"
build=$(realpath "${1:?supply the strongSwan build directory}")
lib=$build/src/libstrongswan/.libs
binary=$(mktemp)
trap 'rm -f "$binary"' EXIT
cc -O1 -g -include "$build/config.h" -UNDEBUG -I../../.. -I/usr/local/include/tsse \
   -fsanitize=address,undefined -fno-omit-frame-pointer -no-pie \
   test_parallel.c ../tsse_sm2_sw.c -L"$lib" -Wl,-rpath,"$lib" -lstrongswan \
   -L/usr/local/lib -Wl,-rpath,/usr/local/lib -ltsse -lusdm -pthread -o "$binary"
timeout 30 "$binary"
