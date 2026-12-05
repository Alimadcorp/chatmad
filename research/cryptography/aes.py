#!/usr/bin/env python3

# Written December 6th, 2026
# by Muhammad Ali

# usage:
# ./aes.py -encrypt <file> <output>
# ./aes.py -decrypt <file> <output>

import argparse
import time

# encrypted file asn: aes.asn1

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
