#!/usr/bin/env python3

# Written December 4, 2026 by Muhammad Ali
# All tests passed
# https://www.youtube.com/watch?v=olAKK6HM21c&list=PLVv9b6bkrQuBZo7N6qQpI5zaYSCjkVxq3&index=2

import os, sys

# Task 01: One-Time Pad

# requirement:
# ./otp.py encrypt datafile datafile.key datafile.encrypted
# ./otp.py decrypt datafile.encrypted datafile.key datafile.plain

def bi(b: bytes) -> int:
    # convert b (bytes datatype) to integer
    i:int = 0 # start w/ 0
    for x in reversed(b):
        i <<= 8
        i |= x # add integer value of current byte to the total
    return i

def ib(i: int, length: int) -> bytes:
    # convert i (integer) back to bytes
    # length specifies in how many bytes the integer should be encoded
    b = b''
    for _ in range(length):
        b += bytes([i & 0xFF])
        i >>= 8
    return b
    
def encrypt(pfile: str, kfile: str, cfile: str) -> None: # p - input, k - key, c - output
    with open(pfile, "rb") as f: # "rb" is read bytes
        message = f.read()
        length = len(message)
    try:
        with open(kfile, "rb") as f:
            key = f.read()
    except FileNotFoundError:
        key = b''
    if len(key) != length:
        key = os.urandom(length)
        with open(kfile, "wb") as f:
            _ = f.write(key)
    # take key and message as integer:
    message = bi(message)
    key = bi(key)
    # the whole encryption:
    output = message ^ key
    with open(cfile, "wb") as f: # "wb" is write bytes
        _ = f.write(ib(output, length))

def decrypt(cfile: str, kfile: str, pfile: str): # encrypted, key, output
    with open(cfile, "rb") as f:
        enc = f.read()
        length = len(enc)
    with open(kfile, "rb") as f:
        key = f.read()
    enc = bi(enc)
    key = bi(key)
    enc ^= key
    with open(pfile, "wb") as f:
        _ = f.write(ib(enc, length))

if len(sys.argv) != 5 or sys.argv[1] not in ['encrypt', 'decrypt']:
    print("Incorrect usage")
    sys.exit(1)
elif sys.argv[1] == 'encrypt':
    encrypt(sys.argv[2], sys.argv[3], sys.argv[4])
else:
    decrypt(sys.argv[2], sys.argv[3], sys.argv[4])
