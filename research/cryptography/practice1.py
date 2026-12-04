#!/usr/bin/env python3
import os, sys

# Task 01: One-Time Pad

# requirement:
# ./otp.py encrypt datafile datafile.key datafile.encrypted
# ./otp.py decrypt datafile.encrypted datafile.key datafile.plain

def bi(b):
    # convert b (bytes datatype) to integer
    i = 0 # start w/ 0
    for x in reversed(b):
        i <<= 8
        i |= x # add integer value of current byte to the total
    return i

def ib(i, length):
    # convert i (integer) back to bytes
    # length specifies in how many bytes the integer should be encoded
    b = b''
    for _ in range(length):
        b += bytes([i & 0xFF])
        i >>= 8
    return b
    
def encrypt(pfile, kfile, cfile): # p - input, k - key, c - output
    with open(pfile, "rb") as f: # "rb" is read bytes
        message = f.read()
    try:
        with open(kfile, "xb") as f:
            key = f.read()
    except FileExistsError:
        key = ib(os.urandom(len(message)))
        f.write(key)
    
    
    
    with open(cfile, "wb") as f: # "wb" is write bytes
        f.write(output)

def decrypt(cfile, kfile, pfile):
    pass

if len(sys.argv != 5):
    print("Incorrect usage")
    sys.exit(1)
elif sys.argv[1] == 'encrypt':
    encrypt(sys.argv[2], sys.argv[3], sys.argv[4])
elif sys.argv[1] == 'decrypt':
    decrypt(sys.argv[2], sys.argv[3], sys.argv[4])
else:
    print("Incorrect usage")
    sys.exit(1)
