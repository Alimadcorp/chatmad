#!/usr/bin/env python3
# pyright: reportImplicitRelativeImport=false

# Written December 4, 2026 by Muhammad Ali
# This is not homework
# a file that uses md5(), sha1(), sha256(), sha512(), sha3(size=224|256|384|512), ntlm(), and wpa()
# a re implementation of all the algorithms
# read the files inside algorithms folder for more
# Ts gon be fun :>

# Helpful functions / classes

# No libraries except time and math will be used

from typing import Callable
import time

# the ones we wrote
from algorithms.md4 import md4
from algorithms.md5 import md5
from algorithms.ntlm import ntlm
from algorithms.sha1 import sha1
from algorithms.sha2 import sha2, sha256, sha512

functions: dict[str, Callable[..., bytes]] = {
    "md4": md4,
    "md5": md5,
    "ntlm": ntlm,
    "sha1": sha1,
    "sha2": sha2,
    "sha256": sha256,
    "sha512": sha512
}

def main() -> None:
    phrase = b"bananas are amazing"
    # phrase = ""
    target = "sha512"

    start = time.perf_counter()
    out = functions[target](phrase)
    elapsed_ms = (time.perf_counter() - start) * 1000
    x = functions[target](out)
    for _ in range(int(1E3 - 2)): # do a thousand more :yum:
        x = functions[target](x)

    GREEN = "\033[92m"
    RED = "\033[91m"
    RESET = "\033[0m"
    calc = out.hex()
    exp = expected[target]
    print(f"Calculated {target.upper()}: {calc}")
    print(f"Expected {target.upper()}:   {exp}")
    print(f"Time taken:     {elapsed_ms:.4f} ms")
    print(f"Time/1000:      {((time.perf_counter() - start) * 1000):.4f} ms")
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
    "md4": "e5e805ffd5070c4043af48068a906413", # verified
    "md5": "d8b1f5e472677b231b1687d98cec9faf", # verified
    "sha1": "48618ce3c83edf804db774b0877d171695f9044b", # verified
    "sha256": ( # verified
        "c1bb6fd65f3a4f95f6ee1fa22c0a01ec292ca29a5090cfc873cc0415c0e278a8"
    ),
    "sha512": ( # verified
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
    "ntlm": "f06a8774b2f5fc18988838e67cfd1495", # verified
    "wpa": "38edc454e7d4bd2f063fa62c35068c8d0b0948c130950d77d1deb466c9e82082",
}

# gng im not doing the rest ts is fun but i gotta move on now :sobson:

if __name__ == "__main__":
    main()
