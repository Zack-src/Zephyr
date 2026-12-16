#!/usr/bin/env bash
# Runs the NAT lab in a privileged Docker container (Docker Desktop or Linux). From the repository root:
#   tests/natlab/run.sh cone symmetric punch
# It builds the probe binaries in the container first (about a minute), into build/natlab-bin/.
set -e
here=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$here/build/natlab-bin"
if [ ! -x "$here/build/natlab-bin/zephyr_rendezvous" ] || [ -n "${REBUILD:-}" ]; then
    MSYS_NO_PATHCONV=1 docker run --rm -v "$here:/src:ro" -v "$here/build/natlab-bin:/out" zephyr-ci bash -c \
      'rsync -a --exclude build --exclude .git --exclude bench/results --exclude vs --exclude .vs /src/ /work/ && cd /work && make -j"$(nproc)" probe rendezvous >/tmp/m.log 2>&1 && cp build/make/release/bin/zephyr_* /out/'
fi
MSYS_NO_PATHCONV=1 docker run --rm --privileged -e WAN_MTU -e PROBE_ARGS -v "$here/tests/natlab:/lab:ro" -v "$here/build/natlab-bin:/out:ro" zephyr-ci bash /lab/natlab.sh "$@"
