#!/usr/bin/env python3
import os, sys

# Task 01: One-Time Pad

# requirement:
# ./otp.py encrypt datafile datafile.key datafile.encrypted
# ./otp.py decrypt datafile.encrypted datafile.key datafile.plain

def bi(b):
    # b - bytes to encode as an integer
    
    return i

def ib(i, length):
    # i - an integer to encode as bytes
    # length - specifies in how many bytes the integer should be encoded
    b = b''
    return b
    
def encrypt(pfile, kfile, cfile):
    pass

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
