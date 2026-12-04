#!/usr/bin/env python3
import sys

# Task 02: ASN.1 DER encoder

# requirement:
# ./practice2.py outfile.out

def asn1_len(content):
    length = len(content)
    if length < 128:
        return bytes([length])
    length_length = (length.bit_length() + 7) // 8 # amount of bytes needed to represent length
    length_bytes = length.to_bytes(length_length, "big") # integer to bytes
    return bytes([0x80 | length_length]) + length_bytes


def asn1_boolean(boolean):
    """Encode a boolean value (tag 0x01)."""
    raise NotImplementedError


def asn1_integer(i):
    """Encode an integer value (tag 0x02)."""
    raise NotImplementedError


def asn1_bitstring(bitstr):
    """Encode a bit string (tag 0x03)."""
    raise NotImplementedError


def asn1_octetstring(octets):
    """Encode an octet string (tag 0x04)."""
    raise NotImplementedError


def asn1_null():
    """Encode a NULL value (tag 0x05)."""
    raise NotImplementedError


def asn1_objectidentifier(oid):
    """Encode an Object Identifier / OID (tag 0x06)."""
    raise NotImplementedError


def asn1_sequence(der):
    """Encode a SEQUENCE of already DER-encoded elements (tag 0x30)."""
    raise NotImplementedError


def asn1_set(der):
    """Encode a SET of already DER-encoded elements (tag 0x31)."""
    raise NotImplementedError


def asn1_utf8string(utf8bytes):
    """Encode a UTF8String (tag 0x0C)."""
    raise NotImplementedError


def asn1_utctime(time: str):
    """Encode a UTCTime string (tag 0x17)."""
    raise NotImplementedError


def asn1_tag_explicit(der, tag: int):
    """Wrap already DER-encoded bytes in a context-specific explicit tag."""
    raise NotImplementedError


def main():
    if len(sys.argv) != 2:
        print(f"Specify output file")
        sys.exit(1)

    set_elements = b"".join([
        asn1_integer(5),
        asn1_tag_explicit(asn1_integer(200), 2),
        asn1_tag_explicit(asn1_integer(65407), 11),
    ])

    seq_elements = b"".join([
        asn1_set(set_elements),
        asn1_boolean(True),
        asn1_bitstring("110"),
        asn1_octetstring(b"\x00\x01" + b"\x02" * 49),
        asn1_null(),
        asn1_objectidentifier([1, 2, 840, 113549, 1]),
        asn1_utf8string(b"hello."),
        asn1_utctime("250223010900Z"),
    ])

    der = asn1_tag_explicit(asn1_sequence(seq_elements), 0)

    with open(sys.argv[1], "wb") as f:
        f.write(der)
