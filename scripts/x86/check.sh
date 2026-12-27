#!/usr/bin/env bash
# Linux gate. Optionally consume the three unsigned images built on a separate machine.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
if [[ $# == 0 ]]; then
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    images="$work/images"
    "$here/build.sh" "$images"
elif [[ $# == 2 && $1 == --prebuilt ]]; then
    images=$2
else
    echo "usage: $0 [--prebuilt DIRECTORY]" >&2
    exit 2
fi
python3 -B -m unittest discover -v -s "$here"
python3 -Bu "$here/gate.py" "$images"
