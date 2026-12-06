#!/usr/bin/env python3

# Written December 6th, 2026
# by Muhammad Ali

# usage:
# ./aes.py -encrypt <file> <output>
# ./aes.py -decrypt <file> <output>

import argparse
import time
from algorithms.sha2 import sha256,sha512  # pyright: ignore[reportImplicitRelativeImport]

# encrypted file asn: aes.asn1

# two pads as defined in the HMAC spec, https://www.rfc-editor.org/info/rfc2104/#section-2
IPAD = 0x36
OPAD = 0x5C


def hmac_sha256(text: bytes, k: bytes) -> bytes:
    # text is the input
    # k is a shared secret
    # H is the cryptographic hash function, in this case sha256
    H = sha256
    # B is the byte length of block size of the function, in case of sha256:
    B = 512 // 8
    # L is the byte length of the output of the function, in our case:
    L = 256 // 8
    # we require k's length to be lower than B
    # and if not,
    if len(k) > B:
        # we hash it, and use the L byte string output
        k = H(k)[:L] # :L takes only up to the Lth byte
    ipad = int.from_bytes(bytes([IPAD]) * B) # repeated B times
    opad = int.from_bytes(bytes([OPAD]) * B)
    K = int.from_bytes(k)
    
    # now the main function as defined in rfc2104:
    return H(bytes([K ^ opad]) + (H(bytes([K ^ ipad]) + text)))

def PBKDF2(PRF, password, salt, iter, kLen) -> bytes:
    # PRF - psuedo random function (hmac func)
    # salt - random 64 bytes
    # kLen: desired length of key
    # WPA2 uses: PBKDF(HMAC-SHA1, keyphrase, ssid, 4096, 256)

def encrypt(file: str, output: str) -> None:
    key = input("[?] Enter key: ")
    iter = 0
    start = time.perf_counter()
    # perform stuff here
    elapsed = time.perf_counter() - start
    print(f"[+] Benchmark: {iter} PBKDF2 iterations in {int(elapsed * 1000)}ms")

def decrypt(file: str, output: str) -> None:
    key: str = input("[?] Enter key: ")
    # perform stuff here

class arg(argparse.Namespace):
    encrypt: str | None = None
    decrypt: str | None = None

def main() -> None:
    parser = argparse.ArgumentParser(description="AES file encryption/decryption tool")
    group = parser.add_mutually_exclusive_group(required=True)
    
    _ = group.add_argument("-encrypt", nargs=2, metavar=("file", "output"))
    _ = group.add_argument("-decrypt", nargs=2, metavar=("file", "output"))
    
    args = parser.parse_args(namespace=arg())

    if args.encrypt:
        file, output = args.encrypt
        encrypt(file, output)
    elif args.decrypt:
        file, output = args.decrypt
        decrypt(file, output)

if __name__ == "__main__":
    main()
