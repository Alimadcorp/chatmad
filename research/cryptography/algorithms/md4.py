# https://www.rfc-editor.org/info/rfc1320
# md4, implementation by Muhammad Ali

from math import sin

MSK = 0xFFFFFFFF

# part 2: create 64 integers and assign them this way (as defined in md4 spec)
T: tuple[int, ...] = tuple(int((1 << 32) * abs(sin(r + 1))) for r in range(64))

# rotations and offset (s) of rotl per scramble, as defined by md4 standard
shifts: tuple[int, ...] = tuple(
    [7, 12, 17, 22] * 4 +
    [5, 9, 14, 20] * 4 +
    [4, 11, 16, 23] * 4 +
    [6, 10, 15, 21] * 4
)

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
            a, b, c, d = d, (b + ((temp << s) | (temp >> (32 - s)))) & MSK, b, c

        # phase 2: use G, read while jumping by 5s (mod 16)
        for step in range(16, 32):
            o = c ^ (d & (b ^ c))
            k = (5 * step + 1) & 15
            temp = (a + o + X[k] + T[step]) & MSK
            s = shifts[step]
            a, b, c, d = d, (b + ((temp << s) | (temp >> (32 - s)))) & MSK, b, c

        # phase 3: use H, read while jumping by 3s (mod 16)
        for step in range(32, 48):
            o = b ^ c ^ d
            k = (3 * step + 5) & 15
            temp = (a + o + X[k] + T[step]) & MSK
            s = shifts[step]
            a, b, c, d = d, (b + ((temp << s) | (temp >> (32 - s)))) & MSK, b, c

        # phase 4: use I, jump of 7s (mod 16)
        for step in range(48, 64):
            o = c ^ (b | (~d & MSK))
            k = (7 * step) & 15
            temp = (a + o + X[k] + T[step]) & MSK
            s = shifts[step]
            a, b, c, d = d, (b + ((temp << s) | (temp >> (32 - s)))) & MSK, b, c

        # finally, add the initial values aa, bb, cc, dd back into the scrambled result
        a = (a + aa) & MSK
        b = (b + bb) & MSK
        c = (c + cc) & MSK
        d = (d + dd) & MSK

    # step 5, join everything and send back
    return b"".join(x.to_bytes(4, "little") for x in (a, b, c, d))
