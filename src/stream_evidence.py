"""Small, bounded TCP segment windows used only by the offline capture analyzer."""
from dataclasses import dataclass, field
from struct import unpack

WINDOW_BYTES = 512
WINDOW_SEGMENTS = 4


@dataclass
class SegmentWindow:
    """Collect at most four consistent segments around one candidate frame."""

    pieces: dict[int, int] = field(default_factory=dict)
    segments: int = 0

    def append(self, sequence: int, payload: bytes) -> bytes:
        if not payload or len(payload) > WINDOW_BYTES or sequence + len(payload) > 2**32:
            self.clear()
            return b""
        if self.segments >= WINDOW_SEGMENTS:
            self.clear()
        if self.pieces and (max(max(self.pieces) + 1, sequence + len(payload))
                            - min(min(self.pieces), sequence) > WINDOW_BYTES):
            self.clear()
        for offset, byte in enumerate(payload, sequence):
            if self.pieces.get(offset, byte) != byte:
                self.clear()
                return b""
        self.pieces.update(enumerate(payload, sequence))
        self.segments += 1
        first, last = min(self.pieces), max(self.pieces)
        if last - first + 1 != len(self.pieces):
            return b""
        return bytes(self.pieces[offset] for offset in range(first, last + 1))

    def clear(self):
        self.pieces.clear()
        self.segments = 0


def ua_tcp_frame(frame):
    """Recognize the fixed UA TCP HEL/ACK envelopes without retaining URLs or identities."""
    if len(frame) < 28 or int.from_bytes(frame[4:8], "little") != len(frame):
        return None
    version, receive, send, _, _ = unpack("<IIIII", frame[8:28])
    if version != 0 or not 8_192 <= receive <= 16_777_216 or not 8_192 <= send <= 16_777_216:
        return None
    if frame[:4] == b"ACKF" and len(frame) == 28:
        return "ack"
    if frame[:4] == b"HELF" and len(frame) >= 32:
        size = int.from_bytes(frame[28:32], "little")
        if 11 <= size <= 256 and len(frame) == 32 + size and frame[32:].startswith(b"opc.tcp://"):
            return "hello"
    return None


def mqtt311_frame(frame):
    """Recognize the clean MQTT 3.1.1 session used by the loopback lab."""
    if len(frame) == 4 and frame[:3] == bytes((0x20, 2, 0)) and frame[3] == 0:
        return "ack"
    if not 14 <= len(frame) <= 64 or frame[0] != 0x10 or frame[1] != len(frame) - 2:
        return None
    if frame[2:10] != b"\x00\x04MQTT\x04\x02":
        return None
    identifier_length = int.from_bytes(frame[12:14], "big")
    return "hello" if identifier_length == len(frame) - 14 and identifier_length else None
