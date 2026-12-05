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

.PHONY: all clean install uninstall check deb
all: conntrace

# Debian package, written to dist/; see build-deb.sh.
deb:
	./build-deb.sh

# End-to-end test in a throwaway VM (no root needed); see tests/run.sh.
check:
	tests/run.sh host

# conntrace.service names the binary in /usr/local/bin (the default PREFIX);
# the installed copy points at wherever the binary actually went.
install: conntrace conntrace-map conntrace.service conntrace.logrotate
	install -Dm755 conntrace $(DESTDIR)$(PREFIX)/bin/conntrace
	install -Dm755 conntrace-map $(DESTDIR)$(PREFIX)/bin/conntrace-map
	install -d $(DESTDIR)$(UNITDIR)
	sed 's|/usr/local/bin/|$(PREFIX)/bin/|' conntrace.service > $(DESTDIR)$(UNITDIR)/conntrace.service
	chmod 644 $(DESTDIR)$(UNITDIR)/conntrace.service
	install -Dm644 conntrace.logrotate $(DESTDIR)/etc/logrotate.d/conntrace

# Removes what "make install" put there; stop the service first. The Debian
# package installs elsewhere (/usr), so do this before switching to it.
uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/conntrace $(DESTDIR)$(PREFIX)/bin/conntrace-map \
		$(DESTDIR)$(UNITDIR)/conntrace.service $(DESTDIR)/etc/logrotate.d/conntrace

$(OUT):
	mkdir -p $@

# Kernel type definitions, generated from the running kernel's BTF. Point
# VMLINUX_BTF at another kernel's BTF file to build against that one instead.
# Or set VMLINUX_H to a ready-made header (Debian ships one in linux-bpf-dev).
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux
VMLINUX_H ?=

$(OUT)/vmlinux.h: | $(OUT)
ifneq ($(VMLINUX_H),)
	cp $(VMLINUX_H) $@
else
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@
endif

$(OUT)/conntrace.bpf.o: conntrace.bpf.c conntrace.h $(OUT)/vmlinux.h
	$(CLANG) -g -O2 -Wall -Wno-missing-declarations -target bpf -D__TARGET_ARCH_$(ARCH) \
		-I$(OUT) $(LIBBPF_CFLAGS) -c $< -o $@

$(OUT)/conntrace.skel.h: $(OUT)/conntrace.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

SRCS := conntrace.c dns.c tls.c container.c
HDRS := conntrace.h dns.h tls.h container.h

conntrace: $(SRCS) $(HDRS) $(OUT)/conntrace.skel.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -I$(OUT) $(LIBBPF_CFLAGS) $(SRCS) -o $@ $(LDFLAGS) $(LIBBPF_LIBS)

clean:
	rm -rf $(OUT) conntrace dist
