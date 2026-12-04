#!/usr/bin/env python3

# Written December 4, 2026 by Muhammad Ali
# All tests passed
# https://www.youtube.com/watch?v=olAKK6HM21c&list=PLVv9b6bkrQuBZo7N6qQpI5zaYSCjkVxq3&index=4

import argparse
import hashlib
import hmac
import sys
from typing import cast, Protocol
from pyasn1.codec.der.decoder import decode as asn1decode
import der  # pyright: ignore[reportImplicitRelativeImport]

# ---- NOTES ----

# term "hash" = "digest" = "fingerprint" = "checksum"
# MD5       128b - collision in 2^24.1 - chosen prefix collision in 2^39 - preimage & second preimage in 2^123.4
# SHA-1     160b - coll: 2^61 - prefix: 2^63
# SHA-256   256b
# SHA-512   512b
# SHA-3     224/256/384/512b
# NTLM
# DES
# WPA/WPA2

# bcrypt/scrypt are more RAM expensive

# Standardized construction: HASH DRBG (NIST SP 800-90)

# Task 03: Hashing

# requirement:
# ./hash.py -mac <filename> << key, writes to filename.hmac

# ./hash.py -verify <filename> << key, reads from filename.hmac

# classes to prevent linter errors
class Asn1Node(Protocol):
    def __getitem__(self, index: int) -> "Asn1Node":
        ...
    def __bytes__(self) -> bytes:
        ...

class arg(argparse.Namespace):
    mac: str | None = None
    verify: str | None = None

def main() -> None:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    _ = group.add_argument("-mac", metavar="filename")
    _ = group.add_argument("-verify", metavar="filename")
    args = parser.parse_args(namespace=arg())
    if args.mac:
        key = input("[?] Enter key: ")
        h = hmac.new(key.encode(), digestmod=hashlib.sha256)
        with open(args.mac, "rb") as f:
            while chunk := f.read(512):
                h.update(chunk)
        print("[+] Calculated HMAC-SHA256: " + h.hexdigest())
        with open(args.mac + ".hmac", "wb") as f:
            asm1: bytes = der.seq(der.seq(der.oid("2.16.840.1.101.3.4.2.1") + der.null()) + der.octet(h.digest()))
            _ = f.write(asm1)
        print("[+] Written to file " + args.mac)
        pass
    elif args.verify:
        oids: dict[str, str] = {
            "1.2.840.113549.2.5": "md5",
            "1.2.840.113549.2.6": "md5",
            "1.3.14.3.2.26": "sha1",
            "1.3.6.1.5.5.8.1.2": "sha1",
            "2.16.840.1.101.3.4.2.1": "sha256",
        }
        print("[+] Reading HMAC DigestInfo from " + args.verify + ".hmac")
        fname = "Unknown Hash"
        stored_digest = b''
        with open(args.verify + ".hmac", "rb") as f:
            data: bytes = f.read()
            raw_decoded: tuple[Asn1Node, bytes] = cast(tuple[Asn1Node, bytes], asn1decode(data))
            decoded: Asn1Node = raw_decoded[0]
            foid: str = str(decoded[0][0])
            fname: str = oids[foid]
            stored_digest: bytes = bytes(decoded[1])
        print("[+] Stored " + fname.upper() + ": " + stored_digest.hex())
        key: str = input("[?] Enter key: ")
        calculated_digest = b''
        calc = hmac.new(key.encode(), digestmod=fname)
        with open(args.verify, "rb") as f:
            while chunk := f.read(512):
                calc.update(chunk)
        calculated_digest = calc.digest()
        print("[+] Calculated " + fname.upper() + ": " + calculated_digest.hex())
        print("[!] HMAC verification " + ("successful" if (hmac.compare_digest(stored_digest, calculated_digest)) else "failed"))
    else:
        print("Usage -mac|-verify <filename>")
        sys.exit(1)

if __name__ == "__main__": 
    main()
