import io
import unittest

if __package__:
    from .relay import exchange
else:
    from relay import exchange


def frame(blob):
    return len(blob).to_bytes(4, "big") + blob


class Duplex(io.BytesIO):
    def __init__(self, raw):
        super().__init__(raw)
        self.sent = bytearray()

    def write(self, data):
        self.sent.extend(data)
        return len(data)


class ByteRelay(unittest.TestCase):
    def test_release_and_denial(self):
        for box, proof in ((bytes(80), bytes(32)), (b"", b"")):
            challenge = frame(bytes(32)) + frame(box)
            response = frame(bytes(33)) + frame(proof) + frame(b"receipt")
            guest = Duplex(response)
            out = io.BytesIO()
            exchange(io.BytesIO(challenge), out, guest)
            self.assertEqual(guest.sent, challenge)
            self.assertEqual(out.getvalue(), response)

    def test_incomplete_or_extra_is_not_success(self):
        response = frame(bytes(33)) + frame(b"") + frame(b"receipt")
        for bad in (response[:-1], response + b"!", bytes.fromhex("ffffffff"), b""):
            with self.assertRaises(ValueError):
                exchange(io.BytesIO(frame(bytes(32)) + frame(b"")), io.BytesIO(), Duplex(bad))


if __name__ == "__main__":
    unittest.main()
