#!/usr/bin/env bash
set -euo pipefail

# Run in the private build directory. No installers execute.
umask 077
test -f bench.exe && test -f guest.elf || { echo 'run check.sh first' >&2; exit 1; }
fetch_der(){
    curl -fsS --proto '=https' "https://secure.globalsign.com/cacert/$1.crt" -o "$1.crt"
    printf '%s  %s.crt\n' "$2" "$1" | shasum -a 256 -c -
}
fetch_der gstpmroot f27bf02c6e00c73d915eeb6a6a2f5fbf0c31ae0393149e6b5c31e41b113841c3
fetch_der stmtpmekroot f8e37a86b689a20a6cc0c40cc3f81fb130fa9f44ce7ffa60d62590aaf87273a9
fetch_der stmtpmekint05 870fc181411d24c81e84ec45cd9bcc87b41253342ed688eee6d9139b31b44002
installer=qemu-w64-setup-20261218.exe
base=https://qemu.weilnetz.de/w64
if [[ ! -e $installer ]]; then
    curl -fsS --proto '=https' "$base/$installer" -o "$installer" ||
        curl -fsS --proto '=https' "$base/2026/$installer" -o "$installer"
fi
sha=ce9e978ccf715a9cb987c7097ce7e99eb60567af771672eb215895943e89e3e0fa86dafa21394cd4dcfcb9b3f796515c43daa3dd1bef8983917bcc0466a6d2c8
printf '%s  %s\n' "$sha" "$installer" | shasum -a 512 -c -
mkdir runtime
7z x -oruntime "$installer" qemu-system-aarch64.exe '*.dll'
COPYFILE_DISABLE=1 tar -cf runtime.tar runtime
