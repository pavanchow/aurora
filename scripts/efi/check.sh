#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
if [[ $# == 0 ]]; then
    scratch=$(mktemp -d)
    trap 'rm -rf -- "$scratch"' EXIT
    "$here/build.sh" "$scratch/images"
    set -- --prebuilt "$scratch/images"
fi
if [[ ( $# != 2 && $# != 3 ) || $1 != --prebuilt ]]; then
    echo "usage: $0 [--prebuilt DIRECTORY [NEW-SCREEN.ppm]]" >&2
    exit 2
fi
shift
python3 -B -m unittest discover -v -s "$here"
python3 -Bu "$here/gate.py" "$@"
