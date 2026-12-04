#!/usr/bin/env python3

# Written December 4, 2026 by Muhammad Ali
# This is not homework
# A file that exposes md5(), sha1(), sha256(), sha512(), sha3(size=224|256|384|512), ntlm(), des(), and wpa()
# A re implementation of all the algorithms
# No libraries except sys, typing and math will be used
# Ts gon be fun :>

# Helpful functions / classes

from typing import override

class BitArray:
    def __init__(self, bits: str="") -> None:
        self.bits: list[int] = [int(b) for b in bits]

    def append(self, bit: int) -> None:
        self.bits.append(int(bit))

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

# --- Main code begins here ---

# https://www.rfc-editor.org/info/rfc1321
def md5(i: BitArray) -> bytes:
    length = len(i)
    
    # step 1: padding
    i.append(1) # always append a 1
    # now, "0" bits are appended so that the length in bits becomes congruent to 448, modulo 512
    while len(i) % 512 != 448: # at most 512 iterations will run
        i.append(0)
    
    # step 2: append length
    
    return b''

# --- Main code ends here ---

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
    if calc == exp: print(f"{GREEN}MATCH{RESET}")
    else: print(f"{RED}MISMATCH{RESET}")
    diff: str = "".join(
        f"{GREEN}{c}{RESET}" if c == e else f"{RED}{c}{RESET}"
        for c, e in zip(calc, exp)
    )
    print(f"Diff:           {diff}")


if __name__ == "__main__":
    main()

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

