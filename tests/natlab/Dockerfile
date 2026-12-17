FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends g++ clang make cmake ninja-build rsync ca-certificates iproute2 iptables conntrack procps iputils-ping tcpdump && rm -rf /var/lib/apt/lists/*
