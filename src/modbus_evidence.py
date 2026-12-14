"""Bounded decoding of complete Modbus TCP basic Device Identification frames."""
from dataclasses import dataclass
from struct import unpack


@dataclass(frozen=True)
class BasicIdentity:
    transaction: int
    unit: int
    objects: tuple[tuple[int, str], ...] = ()


def _identity_pdu(frame: bytes):
    if not 11 <= len(frame) <= 260:
        return None
    transaction, protocol, length = unpack("!HHH", frame[:6])
    if protocol or length != len(frame) - 6 or frame[7:10] != b"\x2b\x0e\x01":
        return None
    return transaction, frame[6], frame[10:]


def basic_request(frame: bytes) -> BasicIdentity | None:
    header = _identity_pdu(frame)
    if header is not None and header[2] == b"\x00":
        return BasicIdentity(header[0], header[1])
    return None


def basic_response(frame: bytes) -> BasicIdentity | None:
    header = _identity_pdu(frame)
    if header is None:
        return None
    transaction, unit, payload = header
    if (len(payload) < 10 or payload[0] not in {1, 2, 3, 0x81, 0x82, 0x83}
            or payload[1:4] != bytes((0, 0, 3))):
        return None
    index = 4
    objects = []
    for expected in range(3):
        if index + 2 > len(payload):
            return None
        identifier, length = payload[index:index + 2]
        index += 2
        value = payload[index:index + length]
        if (identifier != expected or not 1 <= length <= 80 or len(value) != length
                or any(byte < 32 or byte > 126 for byte in value)):
            return None
        objects.append((identifier, value.decode("ascii")))
        index += length
    if index != len(payload):
        return None
    return BasicIdentity(transaction, unit, tuple(objects))
