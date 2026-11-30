CLANG   ?= clang
# Debian and Ubuntu install bpftool in /usr/sbin, which is not on a normal
# user's PATH.
BPFTOOL ?= $(shell command -v bpftool 2>/dev/null || echo /usr/sbin/bpftool)
CC      ?= cc
CFLAGS  ?= -g -O2 -Wall -Wextra

ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/' \
	-e 's/ppc64le/powerpc/' -e 's/riscv64/riscv/' -e 's/s390x/s390/')
OUT := build

ifneq ($(MAKECMDGOALS),clean)
ifneq ($(shell pkg-config --exists libbpf 2>/dev/null && echo ok),ok)
$(error libbpf development files not found. \
	Debian/Ubuntu: apt install build-essential pkg-config clang libbpf-dev bpftool. \
	Arch: pacman -S base-devel clang libbpf bpf)
endif
endif

LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf 2>/dev/null)
LIBBPF_LIBS   := $(shell pkg-config --libs libbpf 2>/dev/null)

PREFIX  ?= /usr/local
UNITDIR ?= /etc/systemd/system

.PHONY: all clean install check
all: conntrace

# End-to-end test in a throwaway VM (no root needed); see tests/run.sh.
check:
	tests/run.sh host

# conntrace.service expects the binary in /usr/local/bin (the default PREFIX).
install: conntrace conntrace-map conntrace.service conntrace.logrotate
	install -Dm755 conntrace $(DESTDIR)$(PREFIX)/bin/conntrace
	install -Dm755 conntrace-map $(DESTDIR)$(PREFIX)/bin/conntrace-map
	install -Dm644 conntrace.service $(DESTDIR)$(UNITDIR)/conntrace.service
	install -Dm644 conntrace.logrotate $(DESTDIR)/etc/logrotate.d/conntrace

$(OUT):
	mkdir -p $@

# Kernel type definitions, generated from the running kernel's BTF. Point
# VMLINUX_BTF at another kernel's BTF file to build against that one instead.
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux

$(OUT)/vmlinux.h: | $(OUT)
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

$(OUT)/conntrace.bpf.o: conntrace.bpf.c conntrace.h $(OUT)/vmlinux.h
	$(CLANG) -g -O2 -Wall -Wno-missing-declarations -target bpf -D__TARGET_ARCH_$(ARCH) \
		-I$(OUT) $(LIBBPF_CFLAGS) -c $< -o $@

$(OUT)/conntrace.skel.h: $(OUT)/conntrace.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

SRCS := conntrace.c dns.c tls.c container.c
HDRS := conntrace.h dns.h tls.h container.h

conntrace: $(SRCS) $(HDRS) $(OUT)/conntrace.skel.h
	$(CC) $(CFLAGS) -I$(OUT) $(LIBBPF_CFLAGS) $(SRCS) -o $@ $(LIBBPF_LIBS)

clean:
	rm -rf $(OUT) conntrace
