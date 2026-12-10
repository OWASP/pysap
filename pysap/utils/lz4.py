"""Dependency-free LZ4 block codec for HANA packet compression.

HANA uses raw LZ4 blocks, without the LZ4 frame header or block-size prefix.
"""


class LZ4BlockError(ValueError):
    """Invalid or oversized LZ4 block."""


def _read_length(data, position, length):
    if length != 15:
        return length, position
    while True:
        if position >= len(data):
            raise LZ4BlockError("truncated LZ4 length")
        extra = data[position]
        position += 1
        length += extra
        if extra != 255:
            return length, position


def decompress_block(data, expected_length):
    """Return a raw LZ4 block, requiring exactly *expected_length* bytes."""
    if expected_length < 0:
        raise LZ4BlockError("negative LZ4 output length")
    if not data:
        raise LZ4BlockError("empty LZ4 block")
    result = bytearray()
    position = 0
    while position < len(data):
        token = data[position]
        position += 1
        literal_length, position = _read_length(data, position, token >> 4)
        if literal_length > len(data) - position or literal_length > expected_length - len(result):
            raise LZ4BlockError("LZ4 literal exceeds input or output")
        result.extend(data[position:position + literal_length])
        position += literal_length
        if position == len(data):
            break
        if len(data) - position < 2:
            raise LZ4BlockError("truncated LZ4 offset")
        offset = data[position] | data[position + 1] << 8
        position += 2
        if not offset or offset > len(result):
            raise LZ4BlockError("invalid LZ4 match offset")
        match_length, position = _read_length(data, position, token & 15)
        match_length += 4
        if match_length > expected_length - len(result):
            raise LZ4BlockError("LZ4 match exceeds output")
        pattern = result[-offset:]
        result.extend((pattern * ((match_length + offset - 1) // offset))[:match_length])
    if len(result) != expected_length:
        raise LZ4BlockError("LZ4 output length mismatch")
    return bytes(result)


def _write_length(output, length):
    while length >= 255:
        output.append(255)
        length -= 255
    output.append(length)


def compress_block(data):
    """Encode a raw LZ4 block, keeping the final five bytes as literals."""
    data = bytes(data)
    result = bytearray()
    seen = {}
    position = 0
    anchor = 0
    limit = len(data) - 12
    while position <= limit:
        if position and position % 65536 == 0:
            seen.clear()
        sequence = data[position:position + 4]
        previous = seen.get(sequence)
        seen[sequence] = position
        if previous is None or position - previous > 65535:
            position += 1
            continue
        end = position + 4
        while end < len(data) - 5 and data[end] == data[previous + end - position]:
            end += 1
        literal_length = position - anchor
        match_length = end - position - 4
        result.append((min(literal_length, 15) << 4) | min(match_length, 15))
        if literal_length >= 15:
            _write_length(result, literal_length - 15)
        result.extend(data[anchor:position])
        result.extend((position - previous).to_bytes(2, "little"))
        if match_length >= 15:
            _write_length(result, match_length - 15)
        position = end
        anchor = end
        for index in range(max(0, end - 3), end):
            if index + 4 <= len(data):
                seen[data[index:index + 4]] = index
    literal_length = len(data) - anchor
    result.append(min(literal_length, 15) << 4)
    if literal_length >= 15:
        _write_length(result, literal_length - 15)
    result.extend(data[anchor:])
    return bytes(result)
