# sha1, implementaion by Muhammad Ali


def sha1(data: bytes) -> bytes:
    length = len(data) * 8
    buf = bytearray(data)

    # step: padding
    buf.append(0x80) # always append a 1 bit followed by seven 0 bits
    # pad with 0 bytes so length in bytes so it is 64 less than a multiple of 512
    buf.extend(b"\x00" * ((56 - (len(buf) % 64)) % 64))

    # step: append length
    # length is appended in big-endian order (64b / 8B)
    buf.extend((length & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big"))
    
    # more steps
    
    return b''