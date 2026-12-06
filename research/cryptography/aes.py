#!/usr/bin/env python3

# Written December 6th, 2026
# by Muhammad Ali

# usage:
# ./aes.py -encrypt <file> <output>
# ./aes.py -decrypt <file> <output>

import argparse
import os
import time
from algorithms.sha2 import sha256,sha512  # pyright: ignore[reportImplicitRelativeImport]

# encrypted file asn: aes.asn1

# two pads as defined in the HMAC spec, https://www.rfc-editor.org/info/rfc2104/#section-2
IPAD = 0x36
OPAD = 0x5C

# the output file while encrypting and input while decrypting follows the aes.asn format, with the raw data appended to the asn1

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
    if len(k) < B:
        # zero-pad k to match B's length
        k = k + (bytes([0x00]) * (B - len(k)))
    ipad = bytes(b ^ IPAD for b in k)
    opad = bytes(b ^ OPAD for b in k)
    
    # now the main function as defined in rfc2104:
    return H(opad + H(ipad + text))

# newer than this: scrypt, Argon2id
def PBKDF2(PRF, password, salt, iter, kLen, hLen) -> bytes:
    # PRF - psuedo random function (hmac func)
    # salt - random 64 bytes
    # kLen: desired length of key
    # WPA2 uses: PBKDF(HMAC-SHA1, keyphrase, ssid, 4096, 256)
    return b''
    
def aes_cbc(data: bytes, key: bytes, iv: bytes) -> bytes:
    return b''

def encrypt(file: str, output: str) -> None:
    key = input("[?] Enter key: ")
    iter = 0
    start = time.perf_counter()
    s = os.urandom(8)
    iv = os.urandom(16)
    while True:
        iter += 1
        # perform stuff here
        _ = PBKDF2(hmac_sha256, "testing1234567", s, 1, 48, 32)
        elapsed = time.perf_counter() - start
        if elapsed > 1.0: break
    print(f"[+] Benchmark: {iter} PBKDF2 iterations in {int(elapsed * 1000)}ms")

    dk = PBKDF2(hmac_sha256, key, s, iter, 48, 32)
    aes_key = dk[:16] # first 16 bytes
    hmac_key = dk[16:] # rest of 32 bytes
    
    data = b''
    with open(file, 'rb') as f:
        data = f.read()
    # apply PKCS #5/7 padding:
    pad_len = 16 - (len(data) % 16)
    data += (bytes([pad_len]) * pad_len)

    cipher = aes_cbc(data, aes_key, iv)
    # cipher = aes.new(aes_key, MODE_ECB)
    # cipher.encrypt(strxor(file, iv))
    # strxor(cipher.decrypt(file), iv)
    # pkcs#05 padding
    # calculate the MAC on ciphertext
    # prepend IV to ciphertext when calculating MAC
    # use hmac.compare_digest(mac_calculated, mac_from_der)
    
    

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
