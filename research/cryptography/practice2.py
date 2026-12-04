#!/usr/bin/env python3

# Written December 4, 2026 by Muhammad Ali
# All tests passed
# https://www.youtube.com/watch?v=olAKK6HM21c&list=PLVv9b6bkrQuBZo7N6qQpI5zaYSCjkVxq3&index=3

import sys

# Task 02: ASN.1 DER encoder

# requirement:
# ./practice2.py outfile.out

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

def asn1_len(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    length_length = (length.bit_length() + 7) // 8 # amount of bytes needed to represent length
    length_bytes = length.to_bytes(length_length, "big") # integer to bytes
    return bytes([0x80 | length_length]) + length_bytes

def asn1_boolean(boolean: bool) -> bytes:
    tag = b'\x01' # 00 0 00001
    length = asn1_len(1)
    value = b'\xff' if boolean else b'\x00'
    return tag + length + value

def asn1_integer(i: int) -> bytes:
    if i < 0: 
        i *= -1
        print("NEGATIVE INTEGER PROVIDED: " + str(i))
    tag = b'\x02' # 00 0 00010
    by = ib(i)
    value = (b'\x00' if by[0] & 0x80 else b'') + by
    length = asn1_len(len(value))
    return tag + length + value

def asn1_bitstring(bitstr: str):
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
    length = asn1_len(len(value))
    return bytes([tag]) + length + value

def asn1_octetstring(octets: bytes):
    tag = 0x04 # 00 0 00100
    length = asn1_len(len(octets))
    return bytes([tag]) + length + octets

def asn1_null():
    return bytes([0x05, 0x00]) # 00 0 00101 + length of 0

def asn1_objectidentifier(oid: list[int]):
    if len(oid) < 2:
        print("Invalid OID")
        return bytes(0)
    tag = 0x06 # 00 0 00110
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
    return bytes([tag]) + asn1_len(len(value)) + value

def asn1_sequence(der: bytes):
    tag = 0x30 # 00 1 10000
    return bytes([tag]) + asn1_len(len(der)) + der


def asn1_set(der: bytes):
    tag = 0x31 # 00 1 10001
    return bytes([tag]) + asn1_len(len(der)) + der


def asn1_utf8string(string: str):
    tag = 0x0C # 00 0 01100
    return bytes([tag]) + asn1_len(len(string)) + string.encode()

def asn1_utctime(time: str):
    tag = 0x17 # 00 0 10111
    return bytes([tag]) + asn1_len(len(time)) + time.encode()

def asn1_tag_explicit(der: bytes, tag: int) -> bytes:
    if tag > 30:
        print("tag > 30 in explicit tagging")
        return der
    exp_tag = 0xA0 | tag # 10 1 xxxxx
    return bytes([exp_tag]) + asn1_len(len(der)) + der

def main():
    if len(sys.argv) != 2:
        print("Specify output file")
        sys.exit(1)
    
    # der: bytes = asn1_tag_explicit(asn1_sequence(asn1_null()), 5)
    # der = asn1_objectidentifier([int(x) for x in "1.2.840".split('.')])
    # asn1_boolean(True) + asn1_integer(140) + asn1_bitstring('010101')
    der = asn1_tag_explicit(asn1_sequence(asn1_set(asn1_integer(5)+asn1_tag_explicit(asn1_integer(200), 2)+asn1_tag_explicit(asn1_integer(65407), 11))+asn1_boolean(True)+asn1_bitstring("111")+asn1_octetstring(b"\x00\x01" + b"\x02" * 49)+asn1_null()+asn1_objectidentifier([1, 2, 840, 113549, 1])+asn1_utf8string("hello.")+asn1_utctime("250223010900Z")), 0)

    with open(sys.argv[1], "wb") as f:
        _ = f.write(der)

if __name__ == "__main__":
    main()
