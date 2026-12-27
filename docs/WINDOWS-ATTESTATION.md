# A Windows TPM, an Aurora guest and a separate Mac verifier

**29.11 and 29.14 remain partial.** On 2026-12-26 the Mac approved an
AArch64 guest on Windows, verified a fresh physical TPM quote before
execution and checked a second quote bound to a guest public key before
sending an encrypted synthetic token. No Ubuntu, WSL, dual-boot change,
TPM provisioning or firmware update was required. See the
[recorded checks and artifact digests](windows-attestation.log).

The TPM quotes **host** measurements. Windows supplies transcript digests
covering the approved launch and guest key as qualifying data. A dishonest
Windows host or QEMU can fabricate an observation, replace the public key
or read guest RAM. The test therefore trusts both, the collector, the local serial
connection, Windows system libraries, the Mac, the separate provisioning
path and the authenticated transport. It establishes no protected guest
identity or hardware guarantee of erasure. The test accepts no user
credential. Only 32 fresh random test bytes can be released.

## What the verifier checks

1. An operator pins the expected device separately. The [Mac verifier](../scripts/winattest/verifier.go)
   checks the exact DER fingerprint of the RSA endorsement certificate,
   its critical TPM directory-name fields, EK usage, validity and chain
   through ST Intermediate 05, ST Root and the GlobalSign TPM root.
   The [CA pins](../scripts/winattest/evidence.go) come from the endpoints
   in [ST TN1330](https://www.st.com/resource/en/technical_note/tn1330-st-trusted-platform-module-tpm-endorsement-key-ek-certificates-stmicroelectronics.pdf).
   There is no online revocation lookup. This narrow profile rejects
   other vendors and chains.
2. The [Windows collector](../scripts/winattest/pcp_windows.go) requests
   an unnamed ephemeral restricted RSA signing key from Microsoft Platform
   Crypto Provider. It explicitly selects RSASSA with SHA-256. The Mac checks
   creation evidence and uses a fresh MakeCredential challenge. Windows must
   prove successful ActivateCredential with an HMAC. This ties the attestation
   key to the enrolled endorsement key. Neither TPM private key crosses
   the wire. There is no operation to create an NV index, update a PCR or
   change ownership.
3. A fresh challenge binds the request, activation exchange and exact log.
   The Mac verifies the quote signature, type and exact SHA-256 PCR
   selection **0, 2, 4, 7**. It replays the selected
   [Windows boot events](https://learn.microsoft.com/en-us/troubleshoot/windows-client/windows-security/decode-measured-boot-logs-to-track-pcr-changes),
   checks measured Secure Boot variables, their digests, the authorizing
   certificate in `db` and one PCR 4 EFI application digest. It verifies
   the PE Authenticode signature of a separately copied boot manager,
   checks the signer's direct signature under the pinned authority and
   rejects the image hash if listed in the measured `dbx`. This is not
   a complete UEFI revocation implementation. It does not trust a filename
   in event metadata.
4. Enrollment records the verified EK hash, the four PCR values as a
   digest and the exact EFI reference hash. Enrollment runs without a VM.
   Launch requires exact equality to that earlier record. The reference
   comes from this installation, independently of the quote exchange.
   The firmware and option-ROM measurements are observed values, without
   OEM reference measurements. Updating the boot path can require a new
   reviewed profile.
5. On a launch, the [issuer](../scripts/winattest/issuer.go) signs a fixed
   Ed25519 plan. It covers the enrolled profile, sequence, issuer, collector
   executable, QEMU executable and all bundled DLLs, fixed arguments,
   Aurora ELF, physical load digest and workload. Under an issuer lock,
   the Mac records the latest approved sequence and plan digest in a
   durable file. Each new approval must increase the sequence. A missing
   file, lower sequence or alternate plan fails closed. Restoring the Mac
   from a snapshot can also restore an older approval. An interrupted
   update can leave a pending file or an orphan plan requiring operator
   review.
6. The [collector](../scripts/winattest/collector_windows.go) checks the
   signature against the separately installed issuer key and recomputes
   the plan before spawning QEMU. TCG runs with one vCPU, 512 MiB, no guest
   NIC or disk. QMP uses private process pipes. The guest UART uses one
   ephemeral loopback connection. The [observer](../scripts/winattest/guest/qmp.go)
   checks prelaunch, entry PC and every byte of three PT_LOAD segments
   including zero-fill. The first quote binds the request and signed plan.
   Only a fresh Mac resume signature over the first exchange allows a second
   load check and `cont`. The TPM never inspects those bytes itself.
7. The [opt-in guest](../kernel/src/attested_session.rs) starts a session,
   requires emulated RNDR and generates a fresh X25519 key. There is no
   shell or network workload. The same TPM key quotes the same PCRs
   with a digest covering the first exchange, the second Mac nonce and
   the session public key. The verifier checks TPM continuity between the
   two quotes. Only then does it seal a synthetic token with
   [Go HPKE](https://pkg.go.dev/crypto/hpke). Aurora accepts one bounded line
   within 45 seconds, opens [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)
   base mode with X25519, HKDF-SHA256 and ChaCha20-Poly1305, and returns
   HMAC-SHA256 of the 32-byte transcript digest under the token.
   The same digest is the HPKE info. Base mode gives no sender authentication
   to the guest. Successful confirmation demonstrates key possession
   within the trusted-host model. The default build has no such interface.
8. A rejected session quote takes the empty-envelope path. The guest
   reports denial and shuts down. A bad proof is detected **after**
   ciphertext delivery. Neither a wipe progress line nor a QEMU exit
   independently measures memory. Loss of transport or forced termination
   gives no cleanup guarantee.

### A limit on the measured Windows boot

The bench used Windows 10, an ST TPM 2.0 and the Microsoft Windows
Production PCA 2011 boot authority. The current `db` contained the exact
[2011 DER](https://www.microsoft.com/pkiops/certs/MicWinProPCA2011_2011-10-19.crt)
and lacked the [Windows UEFI CA 2023 DER](https://github.com/microsoft/secureboot_objects/blob/main/PreSignedObjects/DB/Certificates/windows%20uefi%20ca%202023.der).
That 2011 authority expired on 2026-10-19. Existing boot managers can
still start, and [future servicing requires the replacement](https://support.microsoft.com/en-us/servicing/os/secure-boot/2026/10/kb5132953-windows-production-ca-2011-expiration-bootloader-updates).
The Mac checks the image signature under the measured legacy authority.
A separate read of `Get-SecureBootUEFI -Name db` parsed each EFI
signature list, selected X.509 entries and compared SHA-256 over each DER
after its 16-byte owner GUID against the two Microsoft downloads. This
inventory concerns the current database, distinct from the quoted boot
events. The experiment makes no current Web PKI, timestamp, patch-level
or general device-health claim. This fixture pins that one legacy profile.
Do not downgrade another device to reproduce it.

## Reproduce

Use a Mac with Go 1.27.3, the Rust version and bare-metal target in
[experiments.json](../scripts/experiments.json), Python 3, QEMU,
`shasum`, `curl` and `7z`. Choose a **new** private directory outside the
checkout. No hardware is needed for the first command. It runs Go tests
under the race detector, starts both guest builds and cross-builds Win64
binaries. The Mac experimental CI job runs only this part.

```sh
src="$PWD/scripts/winattest"
LAB="$HOME/aurora-lab-$(date -u +%Y%m%dT%H%M%SZ)"
GOTOOLCHAIN=go1.27.3 "$src/check.sh" "$LAB"
cd "$LAB"
"$src/materials.sh"
./bench init
```

[materials.sh](../scripts/winattest/materials.sh) checks the three CA
digests and a pinned SHA-512 of the [Windows QEMU distribution](https://www.qemu.org/download/).
It extracts only the AArch64 executable and DLLs with no machine-wide
install. Keep `issuer.key`, `high-water`, the plan files, references and
baseline on the Mac. Copy **only** `bench.exe`, `issuer.pub`, `guest.elf`
and `runtime.tar` into a fresh private working directory on Windows over
a trusted provisioning channel. Run `tar -xf runtime.tar` there.

In an independently authenticated Windows administrative session confirm
the expected machine and use the following read-only PowerShell commands.
Keep the fingerprint private. Use the SHA-256 DER digest as the sole
ASCII line in `ek.sha256` on the Mac. Copy the named EFI file privately to
`bootmgfw.efi` on the Mac and compare its full hash to the displayed value.

```powershell
Confirm-SecureBootUEFI
(Get-Tpm).TpmReady
$certs = (Get-TpmEndorsementKeyInfo -HashAlgorithm SHA256).ManufacturerCertificates
$ek = @($certs | Where-Object { $_.Issuer -match 'STM TPM EK Intermediate CA 05' })
if ($ek.Count -ne 1) { throw 'Unexpected EK count' }
[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($ek[0].RawData)).Replace('-', '').ToLowerInvariant()
$efi = Join-Path $env:SystemRoot 'Boot\EFI\bootmgfw.efi'
(Get-AuthenticodeSignature $efi).Status
(Get-FileHash $efi -Algorithm SHA256).Hash
```

Require both booleans true and status `Valid`. Use a private authenticated
transport executable `./collector` on the Mac that starts exactly
`bench.exe collect` in the Windows working directory for each invocation.
Forward binary stdin and stdout, propagate exit status, disable terminal
allocation and keep diagnostics on stderr. The collector opens no remote
listener. The wire carries identifying boot data. Do not log it.

```sh
./bench enroll ./collector
./bench approve 7
./bench approve 8
if ./bench run 7 ./collector >rollback.log 2>&1; then
    echo "unexpected acceptance of retired plan" >&2
    exit 1
fi
grep -Fx 'verifier stopped: rollback or unapproved sequence' rollback.log || exit 1
./bench run 8 ./collector
AURORA_COLLECTOR=./collector ./bench.test -test.v -test.timeout 15m -test.run '^TestHardware$'
```

Inspect the chosen artifacts before approval. The workload label describes
the intended test. It cannot establish the semantics of an arbitrary ELF.
The hardware test uses the enrolled working directory and active plan. Its
[test-only interposer](../scripts/winattest/hardware_test.go) changes messages
in memory. A missing `AURORA_COLLECTOR` skips the hardware test, so require
the named subtests in the transcript. For separate Windows QEMU checks,
stage `base.elf`, `guest.test.exe` and `protocol.test.exe` beside the other
files and use PowerShell in that directory.

```powershell
$env:AURORA_ELF = '.\base.elf'
$env:ATTESTED_ELF = '.\guest.elf'
$env:QEMU = '.\runtime\qemu-system-aarch64.exe'
.\guest.test.exe -test.v
.\protocol.test.exe -test.v
```

Keep all private inputs outside the repository. Remove the temporary
Windows directory after the trial and confirm that the test processes
have exited.

## Results and review

The [14 live trials](windows-attestation.log) had two successful releases
with distinct keys, eight early refusals without an observed guest key,
three rejected session bindings and one rejected guest proof. All 11
pre-release controls recorded zero attempted ciphertext bytes. The three
session refusals also recorded guest denial and shutdown. The proof
control sent the full 80-byte envelope. Absence of a returned key by
itself cannot prove that a remote CPU never ran.

A clean export reproduced the guest, collector and runtime digests on
the same Mac. A second QMP implementation read all three segments twice
in each guest before execution. The session guest measured 5,361,568
bytes and the default guest measured 5,401,020 bytes. The measurement
covers those loaded ranges only. Separate guest trials rejected missing
RNDR and a 45-second input timeout. The default kernel's full-RAM canary
check ran separately on the Mac. No test here boots Aurora through a
physical firmware trust anchor or establishes a Raspberry Pi measurement.
