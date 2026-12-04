#!/usr/bin/env python3

# Written December 4, 2026 by Muhammad Ali
# This is not homework
# a file that exposes md5(), sha1(), sha256(), sha512(), sha3(size=224|256|384|512), ntlm(), des(), and wpa()
# a re implementation of all the algorithms
# Ts gon be fun :>

# Helpful functions / classes

# No libraries except sys, typing and math will be used
from math import sin
from typing import override

class BitArray:
    def __init__(self, bits: str = "") -> None:
        self.bits: list[int] = [int(b) for b in bits]
    def append(self, val: int | bytes | "BitArray") -> None:
        if isinstance(val, int):
            self.bits.append(val)
        elif isinstance(val, BitArray):
            self.bits.extend(val.bits)
        else:
            self.bits.extend(BitArray.from_bytes(val).bits)
    def copy(self) -> "BitArray":
        new_arr = BitArray()
        new_arr.bits = self.bits.copy()
        return new_arr
    def __getitem__(self, i: int) -> int:
        return self.bits[i]
    def __setitem__(self, i: int, val: int) -> None:
        self.bits[i] = int(val)
    def __len__(self) -> int:
        return len(self.bits)
    @override
    def __str__(self) -> str:
        return "".join(str(b) for b in self.bits)
    @classmethod
    def from_bytes(cls, data: bytes) -> "BitArray":
        return cls("".join(f"{byte:08b}" for byte in data))
    def to_bytes(self) -> bytes:
        pad = (-len(self.bits)) % 8
        bits = self.bits + [0] * pad
        out = bytearray()
        for i in range(0, len(bits), 8):
            byte = 0
            for b in bits[i : i + 8]:
                byte = (byte << 1) | b
            out.append(byte)
        return bytes(out)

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
    # their valies, as per pre defined in MD5 specs:
    a: int = 0x67452301
    b: int = 0xefcdab89
    c: int = 0x98badcfe
    d: int = 0x10325476

    # ! STEP 4
    # okay so here's the big picture of what we are actually doing:
    # imagine throwing your message into a blender with 4 magic numbers (a, b, c, d).
    # we want to shred, mix, and fold your message into those 4 numbers so violently
    # that changing even a single comma in your message produces a completely unrecognizable smoothie,
    # and nobody can look at the smoothie and figure out what ingredients went in.

    # part 1: the bit-shredders (nonlinear mixing functions)
    # if we only used normal addition (+), someone could do basic algebra backwards to reverse-engineer your password.
    # so we need messy, one-way bitwise logic gates that smash three 32-bit numbers together into one.
    # python numbers grow infinitely big, so MSK (32 ones in binary: 1111...1111) acts like a pair of scissors
    # that chops off any overflow past 32 bits, forcing python to behave like old-school 32-bit hardware.
    MSK = 0xFFFFFFFF
    def F(X: int, Y: int, Z: int) -> int:
        # acts like an "if-else" selector for every single bit:
        # wherever X has a 1, pick the bit from Y. wherever X has a 0, pick the bit from Z.
        return ((X & Y) | ((~X & MSK) & Z)) & MSK
    def G(X: int, Y: int, Z: int) -> int:
        # same idea as F, just using Z as the chooser instead of X so patterns can't repeat
        return ((X & Z) | ((~Z & MSK) & Y)) & MSK
    def H(X: int, Y: int, Z: int) -> int:
        # pure parity/difference check (XOR): outputs 1 only if an odd number of inputs have a 1 at that spot.
        # super sensitive—flipping a single input bit guarantees the output bit flips too.
        return X ^ Y ^ Z
    def I(X: int, Y: int, Z: int) -> int:
        # another chaotic twist combining OR, NOT, and XOR to destroy any remaining symmetry from earlier rounds
        return (Y ^ (X | (~Z & MSK))) & MSK

    # part 2: creating 64 "random-looking" noise constants
    # why use sine waves in cryptography? because the designer wanted 64 chaotic, unpredictable numbers
    # without anyone accusing him of sneaking a secret backdoor into hand-picked numbers.
    # taking abs(sin(1)), abs(sin(2))... and multiplying by 2^32 grabs the messy decimal digits of sine
    # and turns them into 64 completely unrelated 32-bit integers ("nothing up my sleeve" numbers).
    T: list[int] = [0] * 64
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

def main() -> None:
    phrase = b"bananas are amazing"
    md = md5(BitArray.from_bytes(phrase))
    GREEN = "\033[92m"
    RED = "\033[91m"
    RESET = "\033[0m"
    calc = md.hex()
    exp = expected["md5"]
    print(f"Calculated MD5: {calc}")
    print(f"Expected MD5:   {exp}")
    if calc == exp: print(f"{GREEN}Matched!{RESET}")
    else: print(f"{RED}Mismatched{RESET}")
    diff: str = "".join(
        f"{GREEN}{c}{RESET}" if c == e else f"{RED}{c}{RESET}"
        for c, e in zip(calc, exp)
    )
    print(f"Diff:           {diff}")

# For cross checking:
# Input Phrase: bananas are amazing

expected: dict[str, str] = {
    "md5": "d8b1f5e472677b231b1687d98cec9faf",
    "sha1": "48618ce3c83edf804db774b0877d171695f9044b",
    "sha256": (
        "c1bb6fd65f3a4f95f6ee1fa22c0a01ec292ca29a5090cfc873cc0415c0e278a8"
    ),
    "sha512": (
        "8086bb745767a43b0fbe96574e3ca9374afb353a03b083ffca260a016f48f500"
        "5567d24e77a60deb79ff6b170ab3be06571d9c0f4c0ec1a859421f01e9b23d81"
    ),
    "sha3_224": "7fae8aab50beb759cfb4f5bcd4544859449004055c5bb84cef52565d",
    "sha3_256": (
        "00767dda1147d3217f7def8f6049e588beaf0ce042cfc41112da61d6b04034be"
    ),
    "sha3_384": (
        "e4d92901cf44d4bd708f7f73ce86009d29237db5c800acd0dea7d3072f5cd8a4"
        "0a9354492257f977b78cbc656839c234"
    ),
    "sha3_512": (
        "4afa538b798b95e3b819e8c8f07072b21b04cdd2e5f976099c47e6f58bdc6e38"
        "750a887a4297e96d627a821babf282a29c53918f418506bc5a9cbb564fb6cc7a"
    ),
    "ntlm": "f06a8774b2f5fc18988838e67cfd1495",
    "des": "1456e5a52133183bbed6d0865564c9b36a57620d04242ee2",
    "wpa": "38edc454e7d4bd2f063fa62c35068c8d0b0948c130950d77d1deb466c9e82082",
}

if __name__ == "__main__":
    main()

