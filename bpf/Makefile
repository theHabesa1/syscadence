# Builds the eBPF objects that internal/sensor embeds.
#
#   make -C bpf            both architectures
#   make -C bpf amd64      one architecture
#   make -C bpf check      build into CHECK_DIR and compare with committed objects
#
# Needs clang 12 or later, llvm-strip and the libbpf headers. On Ubuntu 24.04:
#   sudo apt-get install clang-18 llvm-18 libbpf-dev linux-libc-dev
# CI uses clang 18. Another version gives a working object with other bytes, so
# commit objects that were built with clang 18.

CLANG ?= clang-18
STRIP ?= llvm-strip-18
OUT   ?= ../internal/sensor/objects
CHECK_DIR ?= .check

# -idirafter: Debian and Ubuntu keep asm/types.h in a directory that clang does
# not search when the target is bpf. The BPF program itself is 64-bit
# little-endian on both architectures, so the host's copy is right for both.
# -mcpu=v2 leaves out 32-bit arithmetic, which old verifiers bound less well.
# The compilation directory is fixed so that builds are reproducible.
CFLAGS = -target bpfel -mcpu=v2 -O2 -g -Wall \
	-fdebug-compilation-dir=. \
	-idirafter /usr/include/$(shell uname -m)-linux-gnu

SOURCES = syscadence.bpf.c records.h kernel_types.h

.PHONY: all amd64 arm64 check

all: amd64 arm64
amd64: $(OUT)/syscadence.amd64.o
arm64: $(OUT)/syscadence.arm64.o

$(OUT)/syscadence.amd64.o: ARCH = x86
$(OUT)/syscadence.arm64.o: ARCH = arm64

# llvm-strip -g drops DWARF and keeps the BTF that the loader needs.
$(OUT)/syscadence.%.o: $(SOURCES) Makefile
	mkdir -p $(OUT)
	$(CLANG) $(CFLAGS) -D__TARGET_ARCH_$(ARCH) -c syscadence.bpf.c -o $@
	$(STRIP) -g $@

# An object that is not committed is skipped: building from source is fine.
check:
	$(MAKE) --no-print-directory -B OUT=$(CHECK_DIR) all
	@for arch in amd64 arm64; do \
		o=../internal/sensor/objects/syscadence.$$arch.o; \
		if [ ! -s "$$o" ]; then \
			echo "$$o is not committed"; \
		elif cmp "$$o" "$(CHECK_DIR)/syscadence.$$arch.o"; then \
			echo "$$o is up to date"; \
		else \
			echo "$$o is out of date: run make -C bpf"; exit 1; \
		fi; \
	done
