# Debian 13 build environment for tests/run.sh: what a user of the target
# machine would install to build conntrace, plus nft for the firewall test.
FROM debian:trixie
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        build-essential pkg-config clang libbpf-dev bpftool nftables kmod >/dev/null 2>&1
