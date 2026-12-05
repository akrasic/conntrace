#!/bin/bash
# End-to-end test of conntrace: boot a throwaway QEMU VM, run conntrace in it
# as root against known traffic, and check what it logged.
#
#   tests/run.sh host             this machine's kernel and toolchain
#   tests/run.sh debian           Debian 13's kernel, clang and libbpf
#   tests/run.sh deb              the binary from dist/conntrace_*.deb (make deb),
#                                 on Debian 13's kernel
#   tests/run.sh debian capdrop   ... with only the systemd unit's capabilities
#   tests/run.sh debian many      ... stress: 3000 sockets open before start
#   tests/run.sh debian minimal   ... every optional feature switched off
#   tests/run.sh debian text      ... print the human-readable table
#
# Needs qemu-system-x86_64 with KVM, a static-capable gcc, and for "debian"
# Docker (to build with Debian's toolchain and fetch Debian's kernel). No root.
# Downloads and build products are kept in tests/.cache; delete it to refetch.
set -eu
T=$(cd "$(dirname "$0")" && pwd); P=$(dirname "$T"); C="$T/.cache"
target=${1:-host}; mode=${2:-}
stage="$C/stage-$target"; root="$C/root-$target"; log="$C/$target${mode:+-$mode}.log"
image=conntrace-test:trixie
rm -rf "$stage" "$root"; mkdir -p "$stage/lib" "$stage/modules" "$C"

boot() {	# boot <kernel> <root dir> <extra kernel args> [extra qemu args...]
	local kernel=$1 dir=$2 args=$3; shift 3
	(cd "$dir" && find . | cpio -o -H newc 2>/dev/null | gzip -1) > "$dir.cpio.gz"
	timeout 240 qemu-system-x86_64 -enable-kvm -cpu host -m 1024 -smp 2 -nographic -no-reboot \
		-nodefaults -serial stdio -display none -kernel "$kernel" -initrd "$dir.cpio.gz" \
		-append "console=ttyS0 rdinit=/init panic=-1 quiet loglevel=3 $args" "$@"
	rm -f "$dir.cpio.gz"
}

with_libs() {	# copy a host binary's shared libraries into the stage
	for l in $(ldd "$1" | awk '/=> \//{print $3}'); do cp -L "$l" "$stage/lib/"; done
}

modules() {	# modules <modules dir>: nf_tables and what it needs, unpacked, in load order
	local dir=$1 mod line dep name
	for mod in $FW_MODULES; do
		line=$(grep -E "^kernel/[^:]*/$mod\.ko[^:]*:" "$dir/modules.dep" || true)
		[ -n "$line" ] || continue	# built in
		for dep in $(echo "${line#*:}" | tr ' ' '\n' | tac) "${line%%:*}"; do
			name=$(basename "$dep"); name=${name%%.ko*}.ko
			[ -f "$stage/modules/$name" ] && continue
			case $dep in
			*.zst) zstd -dcq "$dir/$dep" > "$stage/modules/$name" ;;
			*.xz) xz -dc "$dir/$dep" > "$stage/modules/$name" ;;
			*.gz) gzip -dc "$dir/$dep" > "$stage/modules/$name" ;;
			*) cp "$dir/$dep" "$stage/modules/$name" ;;
			esac
			echo "$name" >> "$stage/modules/order"
		done
	done
}
# crc32c_generic is not a listed dependency, but libcrc32c (which nf_tables
# needs on some kernels) refuses to load without a crc32c implementation.
FW_MODULES="crc32c_generic nf_tables"

case $target in
host)
	make -C "$P" > "$C/build-host.log" 2>&1 || { cat "$C/build-host.log"; exit 1; }
	cp "$P/conntrace" "$stage/"; with_libs "$P/conntrace"
	cp -L /lib64/ld-linux-x86-64.so.2 "$stage/lib/"
	if nft=$(command -v nft); then cp "$nft" "$stage/nft"; with_libs "$nft"; fi
	kernel=/usr/lib/modules/$(uname -r)/vmlinuz
	modules "/usr/lib/modules/$(uname -r)"
	;;
debian|deb)
	D="$C/debian"; mkdir -p "$D"
	docker image inspect $image > /dev/null 2>&1 || docker build -q -t $image "$T" > /dev/null
	if [ ! -f "$D/linux-image.deb" ]; then
		echo "fetching Debian's kernel package..." >&2
		docker run --rm -v "$D:/out" $image sh -c '
			set -e; cd /tmp
			apt-get update -qq
			pkg=$(apt-cache depends linux-image-amd64 | awk "/Depends: linux-image/{print \$2; exit}")
			apt-get download -qq "$pkg" && mv linux-image-*.deb /out/linux-image.deb
			chown '"$(id -u):$(id -g)"' /out/linux-image.deb'
		rm -rf "$D/vmlinuz" "$D/vmlinux.btf" "$D/modules"
	fi
	if [ ! -f "$D/modules/modules.dep" ]; then
		docker run --rm -v "$D:/out" $image sh -c '
			set -e; cd /tmp; dpkg-deb -x /out/linux-image.deb x
			ver=$(ls x/usr/lib/modules); depmod -b x/usr "$ver"
			cp x/boot/vmlinuz-* /out/vmlinuz
			m=x/usr/lib/modules/$ver; rm -rf /out/modules; mkdir -p /out/modules
			for mod in '"$FW_MODULES"'; do
				for f in $(grep -E "^kernel/[^:]*/$mod\.ko" $m/modules.dep | tr -d :); do
					mkdir -p /out/modules/$(dirname $f); cp $m/$f /out/modules/$f
				done
			done
			cp $m/modules.dep /out/modules/; echo "$ver" > /out/version
			chown -R '"$(id -u):$(id -g)"' /out'
	fi
	if [ ! -s "$D/vmlinux.btf" ]; then
		# The kernel's type information is not in the package; ask the kernel itself.
		mkdir -p "$C/btfroot"; gcc -O1 -static -o "$C/btfroot/init" "$T/btfdump.c"
		boot "$D/vmlinuz" "$C/btfroot" "" -debugcon "file:$D/vmlinux.btf" > /dev/null
		rm -rf "$C/btfroot"
	fi
	if [ "$target" = deb ]; then
		pkg=$(ls -t "$P"/dist/conntrace_*.deb 2>/dev/null | head -1)
		[ -n "$pkg" ] || { echo "no package in dist/: run make deb first" >&2; exit 1; }
		echo "testing $(basename "$pkg")" >&2
		build="dpkg-deb --fsys-tarfile /pkg.deb | tar -xO ./usr/bin/conntrace > conntrace && chmod +x conntrace"
	else
		pkg=/dev/null
		build="PATH=/usr/local/bin:/usr/bin:/bin make VMLINUX_BTF=/deb/vmlinux.btf"
	fi
	docker run --rm -v "$P:/src:ro" -v "$D:/deb:ro" -v "$stage:/out" -v "$pkg:/pkg.deb:ro" \
		-e BUILD="$build" $image sh -c '
		cp -r /src /build && cd /build && rm -rf build conntrace tests/.cache dist
		libs() { for l in $(ldd "$1" | awk "/=> \\//{print \$3}"); do cp -L "$l" /out/lib/; done; }
		sh -c "$BUILD" > /out/build.log 2>&1; rc=$?
		if [ $rc -eq 0 ]; then
			cp conntrace /out/ && libs conntrace && cp /usr/sbin/nft /out/nft && libs /usr/sbin/nft
			cp -L /lib64/ld-linux-x86-64.so.2 /out/lib/
		fi
		chown -R '"$(id -u):$(id -g)"' /out; exit $rc' || { cat "$stage/build.log"; exit 1; }
	grep -i "warning" "$stage/build.log" >&2 || true
	kernel="$D/vmlinuz"
	modules "$D/modules"
	;;
*)
	sed -n '2,17p' "$0"; exit 2 ;;
esac

gcc -O1 -static -pthread -o "$stage/init" "$T/init.c"
mkdir -p "$root/usr/lib" "$root/lib64" "$root/sys/fs/cgroup"
cp "$stage/init" "$stage/conntrace" "$T/rules.nft" "$root/"
[ -f "$stage/nft" ] && cp "$stage/nft" "$root/"
cp "$stage"/lib/* "$root/usr/lib/"; cp "$stage/lib/ld-linux-x86-64.so.2" "$root/lib64/"; ln -s usr/lib "$root/lib"
[ -f "$stage/modules/order" ] && cp -r "$stage/modules" "$root/"

# Console output, then the files the test driver dumped (see put() in init.c).
boot "$kernel" "$root" "${mode:+ct_$mode} ${CT_KARGS:-}" -debugcon "file:$log.files" > "$log" 2>&1 || true
cat "$log.files" >> "$log"; rm -f "$log.files"
rm -rf "$root"
python3 "$T/check.py" "$log"
