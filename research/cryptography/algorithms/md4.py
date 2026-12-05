# https://www.rfc-editor.org/info/rfc1320
# md4, implementation by Muhammad Ali

MSK = 0xFFFFFFFF

# part 2: 48 constants (3 rounds of 16, as defined in md4 spec)
T: tuple[int, ...] = tuple(
    [0x00000000] * 16 +
    [0x5A827999] * 16 +
    [0x6ED9EBA1] * 16
) # there is no sin() here as compared to md5

# rotations and offset (s) of rotl per scramble, as defined by md4 standard
shifts: tuple[int, ...] = tuple(
    [3, 7, 11, 19] * 4 +
    [3, 5, 9, 13] * 4 +
    [3, 9, 11, 15] * 4
) # there are 48 shifts instead of 64

# md4 is quite similar to md5, which is why we reuse the older code
# for the md5 code, refer to the md5.py in this folder
def md4(data: bytes) -> bytes:
    length = len(data) * 8
    buf = bytearray(data)

    # ! STEP 1 & 2: padding
    buf.append(0x80)
    buf.extend(b"\x00" * ((56 - (len(buf) % 64)) % 64))
    buf.extend((length & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))

    # ! STEP 3: its the same md buffer
    a: int = 0x67452301
    b: int = 0xefcdab89
    c: int = 0x98badcfe
    d: int = 0x10325476

    # ! STEP 4
    # divide buf into 32-bit (4-byte) integer chunks
    M: list[int] = [
        int.from_bytes(buf[idx : idx + 4], "little")
        for idx in range(0, len(buf), 4)
    ]

    for blk in range(0, len(M), 16):
        # for each 512-bit block
        X = M[blk : blk + 16]
        # store previous values
        aa, bb, cc, dd = a, b, c, d

        # phase 1: use F, read in order 0..15
        for step in range(16):
            o = d ^ (b & (c ^ d))
            temp = (a + o + X[step] + T[step]) & MSK
            s = shifts[step]
            a, b, c, d = d, ((temp << s) | (temp >> (32 - s))) & MSK, b, c

        # phase 2: use G, read column-wise
        for step in range(16, 32):
            o = (b & c) | (b & d) | (c & d)
            k = ((step & 3) << 2) | ((step - 16) >> 2)
            temp = (a + o + X[k] + T[step]) & MSK
            s = shifts[step]
            a, b, c, d = d, ((temp << s) | (temp >> (32 - s))) & MSK, b, c

        # phase 3: use H, read in bit-reversed index order
        for step in range(32, 48):
            o = b ^ c ^ d
            k = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[step - 32] # random numbers defined by the md4 spec
            temp = (a + o + X[k] + T[step]) & MSK
            s = shifts[step]
            a, b, c, d = d, ((temp << s) | (temp >> (32 - s))) & MSK, b, c

        # finally, add the initial values aa, bb, cc, dd back into the scrambled result
        a = (a + aa) & MSK
        b = (b + bb) & MSK
        c = (c + cc) & MSK
        d = (d + dd) & MSK

    # step 5, join everything and send back
    return b"".join(x.to_bytes(4, "little") for x in (a, b, c, d))
