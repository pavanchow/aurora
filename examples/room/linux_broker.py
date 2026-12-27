# image.build supplies the AH01 TLS helper and imports before this entry point.
NAMES = (b"left", b"right", b"note", b"compare", b"health", b"finish")


def read_exact(length):
    data = bytearray()
    while len(data) < length:
        chunk = os.read(0, length - len(data))
        check(chunk)
        data.extend(chunk)
    return bytes(data)


def serve(packet, reply):
    magic, inspect, reserved, port = struct.unpack_from(">4sBBH", packet)
    check(magic in (b"AR03", b"AR04") and inspect == 1 and not reserved and port)
    newer = magic == b"AR04"
    names = (*NAMES[:3], b"newer", *NAMES[4:]) if newer else NAMES
    check(packet[176:180] == bytes((1, 1, 0, 2)) and max(packet[180:182]) <= 1)
    calls, steps, memory = struct.unpack_from(">BBH", packet, 182)
    check((calls == 24 or (newer and calls == 11)) and (steps, memory) == (64, 4096))
    ids = [packet[i:i+16].hex().encode() for i in range(64, 160, 16)]
    check(len(set(ids)) == 6 and b"0" * 32 not in ids)
    check(all(32 <= c < 127 for c in packet[162:176]))
    emit(b"SEALED")
    comparison = health = None
    for spent in range(calls + 1 if newer else calls):
        command = read_exact(1)
        if command == b"C":
            ids.clear()
            emit(b"CANCELLED")
            check(read_exact(1) == b"W")
            return
        check(command == b"P")
        count = read_exact(1)[0]
        check(1 <= count <= 64)
        line = read_exact(count)
        if spent == calls:
            ids.clear()
            emit(b"BUDGET CALLS")
            check(read_exact(1) == b"W")
            return
        fields = line.split(b" ", 2)
        answer = b"DENIED"
        if line == b"INSPECT":
            answer = b"CAPS" + b"".join(b" " + k + b"=" + v
                                         for k, v in zip(names, ids) if v)
        elif len(fields) >= 2 and fields[1] in ids:
            slot = ids.index(fields[1])
            if fields[0] == b"READ" and len(fields) == 2 and slot < 3:
                ids[slot] = None
                answer = (b"NOTE " + packet[162:176] if slot == 2
                          else b"VERSION %d" % packet[160 + slot])
            elif slot == 3 and fields[0] == b"COMPUTE" and len(fields) == 2 and not any(ids[:2]):
                ids[3] = None
                if newer:
                    comparison = b"NEWER" if packet[160] < packet[161] else b"NOT_NEWER"
                else:
                    comparison = b"MATCH" if packet[160] == packet[161] else b"DIFFER"
                answer = b"KINDLING " + comparison
            elif slot == 4 and line == b"REQUEST " + ids[4] + b" HEALTH":
                ids[4] = None
                health = query(port, memoryview(packet)[8:40], reply)
                packet[8:40] = bytes(32)
                answer = b"HEALTH " + health
            elif slot == 5 and comparison and health:
                result = comparison + b" " + health
                if line == b"FINISH " + ids[5] + b" " + result:
                    ids.clear()
                    emit(b"DENIED" if any(packet[180:182]) else b"FINAL " + result)
                    check(read_exact(1) == b"W")
                    return
        emit(answer)
    raise ValueError


def main():
    packet, reply = bytearray(186), bytearray(513)
    with mmap.mmap(-1, 4096) as page:
        try:
            with open("/dev/vport0p1", "rb", buffering=0) as setup:
                emit(b"UNPROVISIONED")
                offset = 0
                while offset < len(packet):
                    count = setup.readinto(memoryview(packet)[offset:])
                    check(count)
                    offset += count
            page[:24] = memoryview(packet)[40:64]
            packet[40:64] = bytes(24)
            serve(packet, reply)
        finally:
            packet[:] = bytes(len(packet))
            page[:] = bytes(4096)
            reply[:] = bytes(len(reply))


try:
    main()
except Exception:
    emit(b"ABORT")
    os._exit(1)
