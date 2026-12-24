# Board bring-up notes

Status: **exploratory only**. Aurora still has no supported physical-board
target and the hardware-rooted rows in
[`HARDWARE-SECURITY.md`](HARDWARE-SECURITY.md) stay unchanged.

## Raspberry Pi 4 / BCM2711 probe (QEMU raspi4b)

On QEMU 11.1.2 the `raspi4b` machine requires `-m 2048`. In a disposable
worktree, changing only the PL011 base from `0x0900_0000` to `0xfe20_1000` let
the kernel print its banner and reach:

```
[boot] GICv2 up, generic timer at 100 Hz
[boot] scheduler ready with 3 tasks
[boot] interrupts enabled
```

and then stall before the first timer-driven task output. This is useful
because it separates the early boot work from the console.

The probe then tried the BCM2711 GIC-400 distributor and CPU-interface bases
(`0xff84_1000`, `0xff84_2000`), mapped the peripheral block as Device memory,
and tried enabling both GIC groups. None produced a timer interrupt. That
worktree was deleted, so none of this is a board-support claim.

QEMU's `raspi4b` model also reports no PL031 RTC; the kernel correctly reports
`[rtc] PL031 absent` and would reject secure HTTPS date checks. The QEMU
machine did not provide a device tree through `-machine dumpdtb`, so the probe
is based on fixed addresses rather than parsed firmware data.

The next actionable question is the BCM2711 interrupt path: which exception
level the boot enters, how the GIC views PPIs without security extensions, and
whether the generic-timer PPI 30 is being delivered. The board also needs an
RTC (or an explicit time policy), network, shutdown and cache/MMU evidence
before the status table could move.

The honest acceptance rule remains: a named board must pass the full boot,
isolation, wipe and fault gates on real hardware before "real ARM64 hardware
support" or "hardware-rooted security" is marked implemented.
