# https://www.rfc-editor.org/info/rfc3174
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
    
    # the sha1 spec defines 4 functions too!
    # and theres a number K for each of the 4
    # all ints here are 32 bit integers
    MSK: int = 0xFFFFFFFF # mask for 32 bit integer
    def f(t: int, B: int, C: int, D: int) -> int:
        val: int = 0
        k : int = 0
        if 0 <= t <= 19:
            k = 0x5A827999
            val = ((B & C) | ((~B & MSK) & D))
        elif 20 <= t <= 39:
            k = 0x6ED9EBA1
            val = (B ^ C ^ D)
        elif 40 <= t <= 59:
            k = 0x8F1BBCDC
            val = (B & C) | (B & D) | (C & D)
        elif 60 <= t <= 79:
            k = 0xCA62C1D6
            val = (B ^ C ^ D)
        return (val + k) & MSK
    
    # before beginning we define 5 H blocks:
    h0: int = 0x67452301
    h1: int = 0xEFCDAB89
    h2: int = 0x98BADCFE
    h3: int = 0x10325476
    h4: int = 0xC3D2E1F0
    
    # a one-bit rotate to the left
    def S(x: int, n: int = 1) -> int:
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF
    
    # now we process each block!
    M: list[int] = [
        int.from_bytes(buf[idx : idx + 4], "big")
        for idx in range(0, len(buf), 4)
    ]

    # we have implemented method 1 here
    # refer to https://www.rfc-editor.org/info/rfc3174/#section-6.1
    for blk in range(0, len(M), 16):
        # M(i) is M[blk] to M[blk + 16]
        # W[0..15] is all those indices of the M
        W = M[blk : blk + 16]
        for t in range(16, 80): # generate more blocks to become 5-WORD long
            W.append(S(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16]))
        # define 5 vars
        a, b, c, d, e = h0, h1, h2, h3, h4
        for t in range(80): # scrambling part 2
            temp = (S(a, 5) + f(t, b, c, d) + e + W[t]) & MSK
            e = d; d = c; c = S(b, 30); b = a; a = temp
        # add them all to the blocks!
        h0, h1, h2, h3, h4 = ((h + x) & MSK for h, x in zip((h0, h1, h2, h3, h4), (a, b, c, d, e)))
    
    return b''.join(x.to_bytes(4, 'big') for x in [h0, h1, h2, h3, h4])
