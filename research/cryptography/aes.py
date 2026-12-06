#!/usr/bin/env python3

# Written December 6th, 2026
# by Muhammad Ali

# usage:
# ./aes.py -encrypt <file> <output>
# ./aes.py -decrypt <file> <output>

import argparse
import hmac
import math
import os
import time
from typing import Callable
from algorithms.sha2 import sha256  # pyright: ignore[reportImplicitRelativeImport]
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# encrypted file asn: aes.asn1

# two pads as defined in the HMAC spec, https://www.rfc-editor.org/info/rfc2104/#section-2
IPAD = 0x36
OPAD = 0x5C

# standard oids
OID_AES_128_CBC = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02]) # 2.16.840.1.101.3.4.1.2
OID_HMAC_SHA256 = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09])       # 1.2.840.113549.2.9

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
def PBKDF2(PRF: Callable[[bytes, bytes], bytes], password: bytes, salt: bytes, iter: int, kLen: int, hLen: int) -> bytes:
    l = math.ceil(kLen / hLen)
    dk = bytearray()

    for i in range(1, l + 1):
        u = PRF(password, salt + i.to_bytes(4, "big"))
        t = bytearray(u)
        for _ in range(1, iter):
            u = PRF(password, u)
            for idx in range(hLen):
                t[idx] ^= u[idx]
        dk.extend(t)

    return bytes(dk[:kLen])

def bytewise_xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def aes_cbc(data: bytes, key: bytes, iv: bytes, decrypt: bool = False) -> bytes:
    if len(key) != 16 or len(iv) != 16 or (len(data) % 16 != 0):
        raise ValueError("Invalid data length")
    
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    if decrypt:
        dec = cipher.decryptor()
        plaintext = bytearray()
        pblock = iv
        
        for i in range(0, len(data), 16):
            block = data[i : i + 16]
            d = dec.update(block)
            plaintext.extend(bytewise_xor(d, pblock))
            pblock = block
        
        _ = dec.finalize()
        return bytes(plaintext)
    else:
        enc = cipher.encryptor()
        ciphertext = bytearray()
        pblock = iv
        
        for i in range(0, len(data), 16):
            block = data[i : i + 16]
            xored = bytewise_xor(block, pblock)
            encrypted = enc.update(xored)
            ciphertext.extend(encrypted)
            pblock = encrypted
        
        _ = enc.finalize()
        return bytes(ciphertext)

# --- Minimal DER TLV Helpers for EncInfo ---
def _der_tlv(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        len_bytes = bytes([length])
    else:
        raw_len = length.to_bytes((length.bit_length() + 7) // 8, "big")
        len_bytes = bytes([0x80 | len(raw_len)]) + raw_len
    return bytes([tag]) + len_bytes + value

def _der_int(n: int) -> bytes:
    raw = n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True)
    return _der_tlv(0x02, raw)

def _read_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    tag = buf[offset]
    first_len = buf[offset + 1]
    if first_len < 0x80:
        length = first_len
        val_start = offset + 2
    else:
        num_len_bytes = first_len & 0x7F
        length = int.from_bytes(buf[offset + 2 : offset + 2 + num_len_bytes], "big")
        val_start = offset + 2 + num_len_bytes
    val_end = val_start + length
    return tag, buf[val_start:val_end], val_end

def encode_enc_info(salt: bytes, iter_count: int, key_len: int, iv: bytes, mac: bytes) -> bytes:
    kdf_info = _der_tlv(0x30, _der_tlv(0x04, salt) + _der_int(iter_count) + _der_int(key_len))
    cipher_info = _der_tlv(0x30, _der_tlv(0x06, OID_AES_128_CBC) + _der_tlv(0x04, iv))
    digest_alg = _der_tlv(0x30, _der_tlv(0x06, OID_HMAC_SHA256))
    hmac_info = _der_tlv(0x30, digest_alg + _der_tlv(0x04, mac))
    return _der_tlv(0x30, kdf_info + cipher_info + hmac_info)

def decode_enc_info(buf: bytes) -> tuple[bytes, int, int, bytes, bytes, int]:
    _, root_val, header_end = _read_tlv(buf, 0)
    _, kdf_val, pos = _read_tlv(root_val, 0)
    _, cipher_val, pos = _read_tlv(root_val, pos)
    _, hmac_val, _ = _read_tlv(root_val, pos)

    _, salt, kpos = _read_tlv(kdf_val, 0)
    _, iter_bytes, kpos = _read_tlv(kdf_val, kpos)
    _, klen_bytes, _ = _read_tlv(kdf_val, kpos)

    _, _, cpos = _read_tlv(cipher_val, 0) # algorithm OID
    _, iv, _ = _read_tlv(cipher_val, cpos)

    _, _, hpos = _read_tlv(hmac_val, 0)   # digestAlgorithm SEQUENCE
    _, mac, _ = _read_tlv(hmac_val, hpos)

    return (
        salt,
        int.from_bytes(iter_bytes, "big", signed=True),
        int.from_bytes(klen_bytes, "big", signed=True),
        iv,
        mac,
        header_end,
    )

def encrypt(file: str, output: str) -> None:
    key = input("[?] Enter key: ")
    iter = 0
    start = time.perf_counter()
    s = os.urandom(8)
    iv = os.urandom(16)
    while True:
        iter += 1
        _ = PBKDF2(hmac_sha256, b"testing1234567", s, 1, 48, 32)
        elapsed = time.perf_counter() - start
        if elapsed > 1.0: break
    print(f"[+] Benchmark: {iter} PBKDF2 iterations in {int(elapsed * 1000)}ms")

    dk = PBKDF2(hmac_sha256, key.encode('utf-8'), s, iter, 48, 32)
    aes_key = dk[:16] # first 16 bytes
    hmac_key = dk[16:] # rest of 32 bytes
    
    with open(file, 'rb') as f:
        data = f.read()
    # apply PKCS #5/7 padding:
    pad_len = 16 - (len(data) % 16)
    data += (bytes([pad_len]) * pad_len)

    cipher = aes_cbc(data, aes_key, iv)

    mac = hmac_sha256(iv + cipher, hmac_key)

    der_bytes = encode_enc_info(s, iter, 48, iv, mac)
    with open(output, 'wb') as f:
        _ = f.write(der_bytes + cipher)
    print(f"[+] Encrypted {file} -> {output}")

def decrypt(file: str, output: str) -> None:
    key: str = input("[?] Enter key: ")

    # parse asn header
    with open(file, 'rb') as f:
        raw = f.read()
    salt, iter_count, key_len, iv, mac_from_der, header_end = decode_enc_info(raw)
    ciphertext = raw[header_end:]

    # re derive keys
    dk = PBKDF2(hmac_sha256, key.encode("utf-8"), salt, iter_count, key_len, 32)
    aes_key = dk[:16]
    hmac_key = dk[16:]

    # verify mac
    mac_calculated = hmac_sha256(iv + ciphertext, hmac_key)
    if not hmac.compare_digest(mac_calculated, mac_from_der):
        raise ValueError("HMAC verification failed: wrong key or corrupted/tampered file.")

    # aes cbc:
    padded_plaintext = aes_cbc(ciphertext, aes_key, iv, decrypt=True)
    pad_len = padded_plaintext[-1]
    if pad_len < 1 or pad_len > 16 or padded_plaintext[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid PKCS#7 padding.")
    plaintext = padded_plaintext[:-pad_len]

    with open(output, 'wb') as f:
        _ = f.write(plaintext)
    print(f"[+] Decrypted {file} -> {output}")

class arg(argparse.Namespace):
    encrypt: list[str] | None = None
    decrypt: list[str] | None = None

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
    