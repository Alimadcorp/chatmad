#!/usr/bin/env python3

# Written December 4, 2026 by Muhammad Ali
# No tests passed
# https://www.youtube.com/watch?v=olAKK6HM21c&list=PLVv9b6bkrQuBZo7N6qQpI5zaYSCjkVxq3&index=4

import sys, hashlib, argparse
import research.cryptography.der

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
# ./hmac.py -mac <filename> << key, writes to filename.hmac

# ./hmac.py -verify <filename> << key, reads from filename.hmac

class arg(argparse.Namespace):
    mac: str | None = None
    verify: str | None = None

def main() -> None:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    _ = parser.add_argument("-mac", metavar='filename')
    _ = parser.add_argument("-verify", metavar='filename')
    args = parser.parse_args(namespace=arg())
    if args.mac:
        pass
    elif args.verify:
        pass
    else:
        print("Usage -mac|-verify <filename>")
        sys.exit(1)
