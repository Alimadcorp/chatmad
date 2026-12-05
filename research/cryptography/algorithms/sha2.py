# https://www.rfc-editor.org/info/rfc8017/
# SHA 2 family of hashes
# Written by Muhammad Ali
# Written offline

# sha-224 & sha-256 constants:
# (each one is the first 32 bits of the fractional parts of the cube roots of the first sixty four prime number)
# theres a total of 64 constants:
from decimal import Decimal, getcontext
from math import sqrt


K: list[int] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

# sha 384 and above:
# first 64 bits of the fractional parts of the first eighty primes
# theres a total of 80
XK: list[int] = [
0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
]

# to keep the script optimized, i'll leave them hardcoded, but here is how we can
# generate the same array through code:

def generate_constants(amt: int, bytesize: int) -> list[int]:
    if bytesize > 6:
        getcontext().prec = bytesize * 8 # set precision if more than 6 bytes will be used
        # by default, python stores this in 53 bits
    # bytesize is the amount of bytes per constant
    constants: list[int] = [] # empty array
    r: int = 2 # start from the first prime
    while amt > 0: # keep calculating till we have output the required amount
        d: int = 2 # dividor
        prime: bool = True
        while d <= int(sqrt(r)):
            if r % d == 0:
                prime = False
                break
            d += 1
        if prime:
            fractional = (Decimal(r) ** (Decimal(1) / Decimal(3))) % 1 # cube root of r
            fractional *= (1 << (bytesize) * 8) # shift the number of digits needed to the left of the floating point
            constants.append(int(fractional))
            amt -= 1
        r += 1
    return constants

# K: list[int] = generate_constants(64, 4)
# XS: list[int] = generate_constants(80, 8)

# print([hex(x) for x in generate_constants(80, 8)])

# initial hash values are hardcoded
# theyre defined in section 6.1 of the sha2 rfc spec
SHA224H: list[int] = [
    0xc1059ed8,
    0x367cd507,
    0x3070dd17,
    0xf70e5939,
    0xffc00b31,
    0x68581511,
    0x64f98fa7,
    0xbefa4fa4,
]

# obtainable by taking first 32 bits of fractional parts of square roots of first eight primes 
SHA256H: list[int] = [
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19,
]

# same but 64 bits of the fractionls of the nth primes (9..16)
# this is also used in sha 384
SHA384H: list[int] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
]

# same but nth primes (1..8)
SHA512H: list[int] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
]

def pb(i: bytes, mode: int) -> None: # print bytes
    if mode == 2:
        for x in i:
            # x is a byte integer
            pow: int = 0x80 # msb is on
            for _ in range(8): # 0..7
                if x & pow != 0:
                    print('1', end='')
                else:
                    print('0', end='')
                pow >>= 1
            print(' ', end='')
    else:
        w = 0
        for x in i.hex():
            w += 1
            print(x, end='')
            if w % 8 == 0:
                print(' ', end='')
    print('')

def sha2(i: bytes, mode: int, size: int | None = None) -> bytes:
    # wordsize is 32 for sha 256, and 64 for sha 512
    blocksize = mode * 2 # blocksize for sha256: 512, sha512: 1024
    mult: int = blocksize // 512 # 2 for sha512
    wordsize = blocksize // 16
    msk: int = 0xFFFFFFFF
    if wordsize == 64: msk = (msk << 32) | msk
    
    # inital padding:
    length = len(i) * 8 # length in bits
    if size is not None: length = size # exact length if provided
    size = length
    buf = bytearray(i)
    if length % 8 == 0:
        buf.append(0x80) # append 1 000 0000 to the right
        length += 1
    else:
        by = 0x01 # 0000 0001
        # shift it N times to the left to match the right position
        # length % 8 is the number of extra bits in the partial byte
        # we shift the 1 to the left so that it is one bit to the right
        # of the rightmost partial byte
        # the position of the partial byte from left is length % 8
        # and is 1 when its the leftmost
        # it is 7 when it is rightmost
        # the position to add the bit would be length % 8 + 1
        # the distance between their position is (7 - length % 8)
        shift = 7 - length % 8
        # cross-check:
        # length % 8 = 2 gives us last byte: XX000000
        # by = 00000001
        # shift = 7 - 2 = 5
        # by shifted by 5 to the left: 00100000
        # it sure is correct omg
        by <<= shift
        buf[len(buf) - 1] |= by # or one bit to the right of the last bit
        length += 1 # we jus added a bit to the right
    
    # now, L and length are synonymous
    # we append K "0"s to the data so that (L + 1 + K) % 512 = 448
    # AKA pad with 0 bytes so length in bytes becomes congruent to 56 (448 bits), modulo 64
    # in case of sha 512: it becomes congruent to 112 (896 bits), modulo 128
    buf.extend(b"\x00" * (((mult * 56) - (len(buf) % (64 * mult))) % (64 * mult)))
    # now, length is appended in big-endian order (64b / 8B) | (128b / 16B in case of sha 512)
    buf.extend((size & ((1 << (64 * mult)) - 1)).to_bytes(8 * mult, "big"))
    # finished with initial formatting
    
    # right circular rotation function
    def rotr(word: int, shift: int) -> int:
        return ((word >> shift) | (word << (wordsize - shift))) & msk
    # note that SHR^N(X) is just X >> N
    
    # definition of Z:
    # if X and Y are two 32 bit integers, and Z is a 64 bit integer, then:
    # Z = (2 ^ 32 * X) + Y; OR SIMPLY:
    # Z = (X << 32) | Y;
    # Z is the pair of words (x, y) where x comes first
    # in sha 256, we use 
    # one word is 32 bits
    
    # each message block is "mode" bits long, and is divided into sixteen wordsize-bit words
    
    # sha 224 and sha 256 functions
    def Ch(x: int, y: int, z: int) -> int: # 4.2 & 4.8 (same fro 256 and 512)
        return (x & y) ^ ((~x & msk) & z)
    def Maj(x: int, y: int, z: int) -> int: # 4.3 & 4.9
        return (x & y) ^ (x & z) ^ (y & z)
    # 4.4 - 4.7
    # sigma/summation 0 and 1:
    def BSIG0(x: int) -> int: return (rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22))
    def BSIG1(x: int) -> int: return (rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25))
    # omega 0 and 1:
    def SSIG0(x: int) -> int: return (rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3))
    def SSIG1(x: int) -> int: return (rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10))
    
    # sha 384, sha 512, sha 512/224, sha 512/256 functions:
    
    # 4.10 - 4.13
    # sigma/summation 0 and 1:
    def XBSIG0(x: int) -> int: return (rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39))
    def XBSIG1(x: int) -> int: return (rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41))
    # omega 0 and 1:
    def XSSIG0(x: int) -> int: return (rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7))
    def XSSIG1(x: int) -> int: return (rotr(x, 19) ^ rotr(x, 61) ^ (x >> 6))
    
    if mult == 1: # sha 256 or sha 224
        # define hash values, this will store our starting point and will be the output
        hashb: list[int] = SHA256H.copy() # defined above
        # these are 1-word (32 bit) ints
        
        message: bytearray = buf
        # now we loop through each message block, updating h!
        for offset in range(0, len(message), 64):
            block: bytearray = message[offset : offset + 64] # current block in bytes
            M: list[int] = [ # words in the current block (0..15)
                int.from_bytes(block[i : i + 4], "big")
                for i in range(0, 64, 4)
            ]
            lasthashb = hashb.copy()
            
            # step 1: message schedule
            W: list[int] = []
            for t in range(16):
                W.append(M[t])
            for t in range(16, 64):
                W.append(
                    (SSIG1(W[t-2]) + W[t-7] + SSIG0(W[t-15]) + W[t-16]) & msk # the fix
                )
            
            # step 2: initialize working variables
            a,b,c,d,e,f,g,h = hashb
          # 0,1,2,3,4,5,6,7
            
            # step 3: perform the main has computation:
            for t in range(64):
                T1: int = (h + BSIG1(e) + Ch(e, f, g) + K[t] + W[t]) & msk
                T2: int = (BSIG0(a) + Maj(a, b, c)) & msk
                h = g; g = f; f = e; e = (d + T1) & msk; d = c
                c = b; b = a; a = (T1 + T2) & msk # this is a sort of rotation
            
            # step 4: compute intermediate hash values
            l: list[int] = [a,b,c,d,e,f,g,h]
            for m in range(len(l)):
                hashb[m] = (l[m] + lasthashb[m]) & msk
        finalBytes: bytes = bytes()
        for word in hashb:
            # each hashb is 64 bit word (8 byte word)
            # there are 8 hashbs
            for _ in range(4):
                b = (word & 0xff000000) >> 24 # get first byte
                word <<= 8 # left shift by a byte
                finalBytes += bytes([b])
        return bytes(finalBytes)
    elif mult == 2: # sha512
        # define hash values, this will store our starting point and will be the output
        xhashb: list[int] = SHA512H.copy() # defined above
        # these are 1-word (64 bit) ints
        
        xmessage: bytearray = buf
        # now we loop through each xmessage xblock, updating h!
        for offset in range(0, len(xmessage), 128):
            xblock: bytearray = xmessage[offset : offset + 128] # current xblock in bytes
            XM: list[int] = [ # words in the current xblock (0..15)
                int.from_bytes(xblock[i : i + 8], "big")
                for i in range(0, 128, 8)
            ]
            xlasthashb = xhashb.copy()
            
            # step 1: xmessage schedule
            XW: list[int] = []
            for t in range(16):
                XW.append(XM[t])
            for t in range(16, 80):
                XW.append(
                    (XSSIG1(XW[t-2]) + XW[t-7] + XSSIG0(XW[t-15]) + XW[t-16]) & msk # the fix
                )
            
            # step 2: initialize working variables
            a,b,c,d,e,f,g,h = xhashb
            
            # step 3: perform the main has computation:
            for t in range(80):
                XT1: int = (h + XBSIG1(e) + Ch(e, f, g) + XK[t] + XW[t]) & msk
                XT2: int = (XBSIG0(a) + Maj(a, b, c)) & msk
                h = g; g = f; f = e; e = (d + XT1) & msk; d = c
                c = b; b = a; a = (XT1 + XT2) & msk # this is a sort of rotation
            
            # step 4: compute intermediate hash values
            xl: list[int] = [a,b,c,d,e,f,g,h]
            for m in range(len(xl)):
                xhashb[m] = (xl[m] + xlasthashb[m]) & msk
        
        xfinalBytes: bytes = bytes()
        for word in xhashb:
            # each xhashb is 128 bit word (16 byte word)
            # there are 8 hashbs
            for _ in range(8):
                b = (word & 0xff00000000000000) >> (24 + 32) # get first byte
                word <<= 8 # left shift by a byte
                xfinalBytes += bytes([b])
        return bytes(xfinalBytes)
    return b''

def sha256(i: bytes) -> bytes:
    return sha2(i, 256)

def sha512(i: bytes) -> bytes:
    return sha2(i, 512)
