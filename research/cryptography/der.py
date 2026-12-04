#!/usr/bin/env python3

# Written December 4, 2026 by Muhammad Ali
# All tests passed
# https://www.youtube.com/watch?v=olAKK6HM21c&list=PLVv9b6bkrQuBZo7N6qQpI5zaYSCjkVxq3&index=3

import sys

# Task 02: ASN.1 DER encoder

# requirement:
# ./der.py outfile.out

def bi(b: bytes) -> int:
    # convert b (bytes datatype, MSB) to integer
    i = 0 # start w/ 0
    for x in b:
        i <<= 8
        i |= x # add integer value of current byte to the total
    return i

def ib(i: int) -> bytes:
    # convert i (integer) back to bytes (MSB)
    if i == 0: return b'\x00'
    b = b''
    while i > 0:
        b = bytes([i & 0xFF]) + b # prepend bytes
        i >>= 8
    return b

def l(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    length_length = (length.bit_length() + 7) // 8 # amount of bytes needed to represent length
    length_bytes = length.to_bytes(length_length, "big") # integer to bytes
    return bytes([0x80 | length_length]) + length_bytes

def boolean(boolean: bool) -> bytes:
    tag = b'\x01' # 00 0 00001
    length = l(1)
    value = b'\xff' if boolean else b'\x00'
    return tag + length + value

def integer(i: int) -> bytes:
    if i < 0: 
        i *= -1
        print("NEGATIVE INTEGER PROVIDED: " + str(i))
    tag = b'\x02' # 00 0 00010
    by = ib(i)
    value = (b'\x00' if by[0] & 0x80 else b'') + by
    length = l(len(value))
    return tag + length + value

def bitstr(bitstr: str):
    tag = 0x03 # 00 0 00011
    bits = len(bitstr)
    padding = (8 - (bits % 8)) % 8
    integer = 0
    for s in bitstr:
        integer <<= 1
        integer |= s == '1'
    integer <<= padding
    length = (bits + padding) // 8
    value = bytes([padding]) + (ib(integer).rjust(length, b'\x00') if length > 0 else b'')
    length = l(len(value))
    return bytes([tag]) + length + value

def octet(octets: bytes):
    tag = 0x04 # 00 0 00100
    length = l(len(octets))
    return bytes([tag]) + length + octets

def null():
    return bytes([0x05, 0x00]) # 00 0 00101 + length of 0


def oidc(string: str) -> list[int]:
    return [int(x) for x in string.split(".")]

def oid(oid: list[int] | str) -> bytes:
    tag = 0x06 # 00 0 00110
    if isinstance(oid, str):
        oid = oidc(oid)
    if len(oid) < 2:
        print("Invalid OID")
        return bytes(0)
    # first byte:
    value = b''
    for component in [40 * oid[0] + oid[1]] + oid[2:]:
        bits = component.bit_length()
        arr: list[int] = []
        while bits > 0:
            arr.insert(0, (component & 0x7F) | 0x80)
            component >>= 7
            bits -= 7
        if not arr:
            arr.append(0)
        arr[-1] ^= 0x80 # flip first bit of last byte
        value += bytes(arr)
    return bytes([tag]) + l(len(value)) + value

def seq(der: bytes):
    tag = 0x30 # 00 1 10000
    return bytes([tag]) + l(len(der)) + der


def set_(der: bytes):
    tag = 0x31 # 00 1 10001
    return bytes([tag]) + l(len(der)) + der


def string(string: str):
    tag = 0x0C # 00 0 01100
    return bytes([tag]) + l(len(string)) + string.encode()

def time(time: str):
    tag = 0x17 # 00 0 10111
    return bytes([tag]) + l(len(time)) + time.encode()

def exptag(der: bytes, tag: int) -> bytes:
    if tag > 30:
        print("tag > 30 in explicit tagging")
        return der
    exp_tag = 0xA0 | tag # 10 1 xxxxx
    return bytes([exp_tag]) + l(len(der)) + der

def main():
    if len(sys.argv) != 2:
        print("Specify output file")
        sys.exit(1)
    
    # der: bytes = exptag(seq(null()), 5)
    # der = oid([int(x) for x in "1.2.840".split('.')])
    # boolean(True) + integer(140) + bitstr('010101')
    der = exptag(seq(set_(integer(5)+exptag(integer(200), 2)+exptag(integer(65407), 11))+boolean(True)+bitstr("111")+octet(b"\x00\x01" + b"\x02" * 49)+null()+oid([1, 2, 840, 113549, 1])+string("hello.")+time("250223010900Z")), 0)

    with open(sys.argv[1], "wb") as f:
        _ = f.write(der)

if __name__ == "__main__":
    main()
