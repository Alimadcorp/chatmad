# https://www.rfc-editor.org/info/rfc1321
# md5, implementation by Muhammad Ali

from math import sin

MSK = 0xFFFFFFFF

# part 2: create 64 integers and assign them this way (as defined in md5 spec)
T: tuple[int, ...] = tuple(int((1 << 32) * abs(sin(r + 1))) for r in range(64))

# rotations and offset (s) of rotl per scramble, as defined by md5 standard
shifts: tuple[int, ...] = tuple(
    [7, 12, 17, 22] * 4 +
    [5, 9, 14, 20] * 4 +
    [4, 11, 16, 23] * 4 +
    [6, 10, 15, 21] * 4
)

def md5(data: bytes) -> bytes:
    length = len(data) * 8
    buf = bytearray(data)

    # ! STEP 1: padding
    buf.append(0x80) # always append a 1 bit followed by seven 0 bits
    # pad with 0 bytes so length in bytes becomes congruent to 56 (448 bits), modulo 64
    buf.extend(b"\x00" * ((56 - (len(buf) % 64)) % 64))

    # ! STEP 2: append length
    # length is appended in little-endian order (64b / 8B)
    buf.extend((length & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))

    # ! STEP 3: initialize MD buffer
    # a WORD is 32 bits long
    # four 4-WORD buffer is introduced (little endian)
    # their values, as per pre defined in MD5 specs:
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
            # there are 4 functions F, G, H, I for scrambling
            # read https://www.rfc-editor.org/info/rfc1321/#section-3.4 for info
            o = d ^ (b & (c ^ d)) # this is F(B, C, D)
            temp = (a + o + X[step] + T[step]) & MSK
            s = shifts[step]
            a, b, c, d = d, (b + ((temp << s) | (temp >> (32 - s)))) & MSK, b, c

        # phase 2: use G, read while jumping by 5s (mod 16)
        for step in range(16, 32):
            o = c ^ (d & (b ^ c)) # this is G(B, C, D)
            k = (5 * step + 1) & 15
            temp = (a + o + X[k] + T[step]) & MSK
            s = shifts[step]
            a, b, c, d = d, (b + ((temp << s) | (temp >> (32 - s)))) & MSK, b, c

        # phase 3: use H, read while jumping by 3s (mod 16)
        for step in range(32, 48):
            o = b ^ c ^ d # this is H(B, C, D)
            k = (3 * step + 5) & 15
            temp = (a + o + X[k] + T[step]) & MSK
            s = shifts[step]
            a, b, c, d = d, (b + ((temp << s) | (temp >> (32 - s)))) & MSK, b, c

        # phase 4: use I, jump of 7s (mod 16)
        for step in range(48, 64):
            o = c ^ (b | (~d & MSK)) # this is I(B, C, D)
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
