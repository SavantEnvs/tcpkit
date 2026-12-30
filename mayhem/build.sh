#!/usr/bin/env bash
#
# mayhem/build.sh — builds (1) tcpkit and its test suites with NORMAL flags (for mayhem/test.sh), and
# (2) the sanitized libFuzzer harnesses + -standalone reproducers. Re-runnable and offline: libpcap
# comes from the image's apt libpcap-dev, Lua is the copy vendored in deps/lua.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

SRC="${SRC:-/mayhem}"
cd "$SRC"
B="$SRC/mayhem/build"          # gitignored by mayhem/.gitignore
mkdir -p "$B"

# ---- (1) test build, project's NORMAL flags -------------------------------------------------------
# src/Makefile hardcodes CC=gcc, so override it on the command line. Stash the binary, then clean.
make -C src CC="$CC" OPTIMIZATION="-O2 $COVERAGE_FLAGS" -j"$MAYHEM_JOBS"
cp src/tcpkit "$B/tcpkit"
make -C tests CC="$CC" SANITIZE= -j"$MAYHEM_JOBS" test_hashtable test_protocol test_stats test_packet
for t in test_hashtable test_protocol test_stats test_packet; do cp "tests/$t" "$B/$t"; done
make -C src clean

# ---- (2) fuzz build: Lua (vendored) from source, sanitized, out of tree ---------------------------
# UBSan `alignment` is relaxed (everything else stays halting): libpcap hands packet_handler a buffer
# whose IPv4 header sits 14 bytes into it after an Ethernet header, so `(struct ip *)(packet + 14)`
# is 2-byte misaligned on EVERY Ethernet frame, which would abort every input. Benign on x86/arm64.
# Lua stays uninstrumented for coverage (only sanitized). -fsanitize=fuzzer-no-link puts SanCov on the fuzzed code; without it only the harness files count.
FUZZ="$SANITIZER_FLAGS -fno-sanitize=alignment $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
L="$B/lua"; mkdir -p "$L"
LUA_SRCS="lapi lcode lctype ldebug ldo ldump lfunc lgc llex lmem lobject lopcodes lparser lstate lstring ltable ltm lundump lvm lzio strbuf lauxlib lbaselib lbitlib lcorolib ldblib liolib lmathlib loslib lstrlib ltablib loadlib linit lua_cjson"
for f in $LUA_SRCS; do
  $CC $SANITIZER_FLAGS -fno-sanitize=alignment $DEBUG_FLAGS -O1 -DLUA_COMPAT_ALL -c "deps/lua/src/$f.c" -o "$L/$f.o" &
  while [ "$(jobs -r | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
done
wait
rm -f "$L/liblua.a"
ar rcs "$L/liblua.a" $(for f in $LUA_SRCS; do echo "$L/$f.o"; done)

# tcpkit sources the harnesses link (everything but the CLI/server glue and sniffer.c, which
# fuzz_pcap #includes because its packet_handler is static).
P="$B/proj"; mkdir -p "$P"
for f in packet protocol hashtable stats cJSON log lua dumper; do
  $CC $FUZZ -O1 -Isrc -Ideps/lua/src -c "src/$f.c" -o "$P/$f.o" &
  while [ "$(jobs -r | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
done
wait

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

build() {  # build <name> <extra objs/libs...>
  local name=$1; shift
  $CC $FUZZ -O1 -Isrc -Ideps/lua/src "mayhem/$name.c" "$@" "$B/lsan_off.o" $LIB_FUZZING_ENGINE \
      -lpcap -lm -ldl -lpthread -o "$SRC/$name"
  $CC $FUZZ -O1 -Isrc -Ideps/lua/src "mayhem/$name.c" "$@" "$B/lsan_off.o" "$B/standalone_main.o" \
      -lpcap -lm -ldl -lpthread -o "$SRC/$name-standalone"
}
# fuzz_pcap and fuzz_packet #include sniffer.c, so they must not also link sniffer.o.
build fuzz_pcap "$P/packet.o" "$P/protocol.o" "$P/hashtable.o" "$P/stats.o" "$P/cJSON.o" "$P/log.o" "$P/lua.o" "$P/dumper.o" "$B/lua/liblua.a"
build fuzz_formatters "$P/protocol.o"
build fuzz_packet "$P/packet.o" "$P/protocol.o" "$P/hashtable.o" "$P/stats.o" "$P/cJSON.o" "$P/log.o" "$P/lua.o" "$P/dumper.o" "$B/lua/liblua.a"
