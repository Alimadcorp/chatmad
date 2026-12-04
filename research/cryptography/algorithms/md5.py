from bitarray import BitArray  # pyright: ignore[reportImplicitRelativeImport]
from math import sin

# -----------------------------
# --- Main code begins here ---

# https://www.rfc-editor.org/info/rfc1321
def md5(i: BitArray) -> bytes:
    length = len(i)

    # ! STEP 1: padding
    i.append(1) # always append a 1
    # now, "0" bits are appended so that the length in bits becomes congruent to 448, modulo 512
    while len(i) % 512 != 448: # at most 512 iterations will run
        i.append(0)
    # this will always give output of 448 bits long

    # ! STEP 2: append length
    # length is appended in little-endian order (reverse the bytes of an integer)
    # it is always 64b (8B) long, after adding this, message length becomes 512
    for _ in range(8): # run for 8 bytes, ignore if its larger than that
        byte: int = length & 0xFF # take the last byte, append it first
        length >>= 8 # right shift by a byte so next iteration = next byte
        i.append(bytes([byte])) # byte is an int, convert it to bytes object and append

    # ! STEP 3: initialize MD buffer
    # a WORD is 32 bits long
    # four 4-WORD buffer is introduced (little endian)
    # their valuss, as per pre defined in MD5 specs:
    a: int = 0x67452301
    b: int = 0xefcdab89
    c: int = 0x98badcfe
    d: int = 0x10325476

    # ! STEP 4
    # part 1:
    # four functions that take three inputs each, one output each
    # all 3 inputs are 32 bit, output is also 32 bit (integers)
    # the functions are as per defined by MD5 spec (order may be different)
    # we also define a 1 WORD mask because we are not using uint32 while flipping
    MSK = 0xFFFFFFFF
    def F(X: int, Y: int, Z: int) -> int:
        return ((X & Y) | ((~X & MSK) & Z)) & MSK
    def G(X: int, Y: int, Z: int) -> int:
        return ((X & Z) | ((~Z & MSK) & Y)) & MSK
    def H(X: int, Y: int, Z: int) -> int:
        return X ^ Y ^ Z
    def I(X: int, Y: int, Z: int) -> int:
        return (Y ^ (X | (~Z & MSK))) & MSK

    # part 2: create 64 integers and assign them this way
    T: list[int] = [0] * 64
    # as defined in md5 spec
    for r in range(64):
        T[r] = int((1 << 32) * abs(sin(r+1))) # 1 << 32 is just a fast way to write 2^32
    
    # left-rotation (circular bit shift):
    # rotl shifts bits of x, s times to the left, so that the bits that get removed
    # to the left get added back from the right
    def rotl(x: int, s: int) -> int:
        return ((x << s) | (x >> (32 - s))) & MSK
    
    # divide i into 32-bit (4-byte) integer chunks
    _i = i.to_bytes()
    M: list[int] = [
        int.from_bytes(_i[idx: idx + 4], "little")
        for idx in range(0, len(_i), 4)
    ]
    N: int = len(M) # total number of 32-bit chunks

    # rotations and offset (s) of rotl per scramble, as defined by md5 standard
    shifts: list[int] = (
        [7, 12, 17, 22] * 4 +
        [5, 9, 14, 20] * 4 +
        [4, 11, 16, 23] * 4 +
        [6, 10, 15, 21] * 4
    )

    for blk in range(N // 16):
        # for each 512-bit block
        X: list[int] = [M[blk * 16 + j] for j in range(16)]
        # store previous values
        aa, bb, cc, dd = a, b, c, d

        # scramble. (as defined in md5 standard)
        for step in range(64):
            o: int = 0; k: int = 0
            if step < 16:
                # phase 1: use F, read in order 0..15
                o = F(b, c, d)
                k = step
            elif step < 32:
                # phase 2: use G, read while jumping by 5s (mod 16) we mod coz wrap around
                o = G(b, c, d)
                k = (5 * step + 1) % 16
            elif step < 48:
                # phase 3: use H, read while jumping by 3s (mod 16)
                o = H(b, c, d)
                k = (3 * step + 5) % 16
            else:
                # phase 4: use I, jump of 7s (mod 16)
                o = I(b, c, d)
                k = (7 * step) % 16

            # a + output of current scramble + random chunk of input X[k] + sine constant T[step]
            temp: int = (a + o + X[k] + T[step]) & MSK
            _a: int = (b + rotl(temp, shifts[step])) & MSK
            # rotate the variables
            a, b, c, d = d, _a, b, c

        # finally, add the initial values aa, bb, cc, dd back into the scrambled result
        a = (a + aa) & MSK
        b = (b + bb) & MSK
        c = (c + cc) & MSK
        d = (d + dd) & MSK

    # step 5, join everythin and send back
    return b"".join(x.to_bytes(4, "little") for x in (a, b, c, d))

# --- Main code ends here ---
# ---------------------------
