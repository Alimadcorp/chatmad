import hashlib
from Crypto.Cipher import DES
from Crypto.Hash import MD4
from Crypto.Util.Padding import pad


def md5(phrase: str) -> str:
    return hashlib.md5(phrase.encode("utf-8")).hexdigest()


def sha1(phrase: str) -> str:
    return hashlib.sha1(phrase.encode("utf-8")).hexdigest()


def sha256(phrase: str) -> str:
    return hashlib.sha256(phrase.encode("utf-8")).hexdigest()


def sha512(phrase: str) -> str:
    return hashlib.sha512(phrase.encode("utf-8")).hexdigest()


def sha3(phrase: str, size: int = 256) -> str:
    algorithms = {
        224: hashlib.sha3_224,
        256: hashlib.sha3_256,
        384: hashlib.sha3_384,
        512: hashlib.sha3_512,
    }
    if size not in algorithms:
        raise ValueError("SHA-3 size must be 224, 256, 384, or 512")
    return algorithms[size](phrase.encode("utf-8")).hexdigest()


def ntlm(phrase: str) -> str:
    return MD4.new(phrase.encode("utf-16le")).hexdigest()


def des(phrase: str) -> str:
    data = phrase.encode("utf-8")
    key = hashlib.sha256(data).digest()[:8]
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(pad(data, DES.block_size)).hex()


def wpa(phrase: str) -> str:
    data = phrase.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha1", data, data, 4096, dklen=32).hex()

phrase = "bananas are amazing"

print(f"Input Phrase: {phrase}\n")

print("MD5:        ", md5(phrase))
print("SHA-1:      ", sha1(phrase))
print("SHA-256:    ", sha256(phrase))
print("SHA-512:    ", sha512(phrase))

for size in (224, 256, 384, 512):
    print(f"SHA3-{size}:   ", sha3(phrase, size=size))

print("NTLM:       ", ntlm(phrase))
print("DES:        ", des(phrase))
print("WPA:        ", wpa(phrase))
