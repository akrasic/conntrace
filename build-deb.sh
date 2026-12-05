#!/bin/sh
# Build the conntrace Debian package into dist/.
#
#   ./build-deb.sh            on Debian or Ubuntu: build here
#                             anywhere else: build in a Docker container
#   ./build-deb.sh docker     always build in a container
#
# The container is Debian 13 by default; DEB_IMAGE=debian:forky (or an Ubuntu
# image) builds for another release. A native build needs the packages in
# debian/control: sudo apt build-dep .
#
# The version is the first line of debian/changelog.
set -eu
P=$(cd "$(dirname "$0")" && pwd)
out=${DEB_OUT:-$P/dist}
mode=${1:-auto}

if [ "$mode" = auto ]; then
	if command -v dpkg-buildpackage > /dev/null 2>&1; then mode=native; else mode=docker; fi
fi

case $mode in
native)
	# dpkg-buildpackage writes next to the source tree, so build a copy:
	# that keeps the results together and the working tree clean.
	work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
	mkdir -p "$work/conntrace" "$out"
	tar -C "$P" --anchored --exclude=./.git --exclude=./build --exclude=./conntrace \
		--exclude=./dist --exclude=./tests/.cache -cf - . | tar -C "$work/conntrace" -xf -
	(cd "$work/conntrace" && dpkg-buildpackage -b -us -uc)
	cp "$work"/*.deb "$out/"
	echo; ls -l "$out"/*.deb
	;;
docker)
	base=${DEB_IMAGE:-debian:trixie}
	image=conntrace-deb:$(echo "$base" | tr -c 'a-zA-Z0-9.\n' -)
	# Rebuilt only when the base image or the build dependencies change.
	docker build -q -t "$image" -f - "$P/debian" > /dev/null <<-DOCKERFILE
		FROM $base
		COPY control /tmp/pkg/debian/control
		RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get build-dep -y -qq \
			--no-install-recommends /tmp/pkg > /dev/null && rm -rf /var/lib/apt/lists/*
	DOCKERFILE
	mkdir -p "$out"
	docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e DEB_OUT=/out \
		-v "$P:/src:ro" -v "$out:/out" "$image" /src/build-deb.sh native
	;;
*)
	sed -n '2,12p' "$0"; exit 2 ;;
esac
