/*
        https://www.rfc-editor.org/info/rfc8017
        https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
        SHA 2 family of hashing algorithms
        Reimplementation in Cpp by Muhammad Ali
        Written offline
*/

#include <cstdint> // for definition of uint32 and others
#include <iostream>
using namespace std;

constexpr size_t G_CHUNK_SIZE =
    512 * 128; // 64 KB (exact multiple of 64 and 128 bytes)

// sha256 and sha512 round and hash constants
// as provided by the sha spec
// sha256 round constants
static const uint32_t G_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU,
    0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U,
    0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U,
    0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U,
    0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U,
    0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U, 0x1e376c08U,
    0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU,
    0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

static const uint64_t G_XK[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
    0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
    0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
    0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
    0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
    0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
    0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
    0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
    0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
    0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
    0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

// sha starting hashes
static const uint32_t G_H0[8] = {
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
    0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
};

static const uint64_t G_XH0[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

// the constants above are left hardcoded, but they
// can also be generated using the two functions as below;
uint64_t newton_raphson(int r, int bytesize, bool cube) {
  // calculating square/cube root using newton-raphson
  long double x = (long double)r;
  for (int i = 0; i < 64; ++i) {
    if (cube)
      x = (2.0L * x + (long double)r / (x * x)) / 3.0L;
    else
      x = 0.5L * (x + (long double)r / x);
  }
  long double fractional = x - (unsigned long long)x;
  for (int b = 0; b < bytesize * 8; ++b) {
    fractional *= 2.0L;
  }
  return static_cast<uint64_t>(fractional);
}

// generates round constants (cube = true) or initial hash values (cube = false)
void constants(uint64_t *out, int amt, int bytesize, bool cube = true) {
  int i = 0, r = 2; // begin at index 0, prime 2
  while (i < amt) { // while we havent met the amount requirement
    bool pr = true; // is r prime?
    for (int d = 2; d * d <= r; ++d) {
      if (r % d == 0) {
        pr = false;
        break;
      }
    }
    if (pr) // if its prime, calculate root and add to the array
      out[i++] = newton_raphson(r, bytesize, cube);
    ++r; // increment r, ofcourse
  }
}

class sha256 {
public:
  static constexpr size_t BLOCK_SIZE = 64;  // 512 bits
  static constexpr size_t DIGEST_SIZE = 32; // 256 bits

  sha256() noexcept {
    for (int i = 0; i < 8; i++) {
      state[i] = G_H0[i]; // G_H0 = SHA256H
    }
    for (int i = 0; i < 64; i++) {
      K[i] = G_K[i]; // G_K = K
    }
    // values can be calculated using these, but we use the hardcoded instead,
    // to reduce calculation time
    // uint64_t h[8], k[64];
    // constants(h, 8, 4, false);
    // constants(k, 64, 4, true);
    // for (int i = 0; i < 8; ++i)
    //   state[i] = static_cast<uint32_t>(h[i]);
    // for (int i = 0; i < 64; ++i)
    //   K[i] = static_cast<uint32_t>(k[i]);
  }

  // right circular bitshift function
  uint32_t rotr(uint32_t x, int shift) {
    return (x >> (shift & 31)) | (x << ((32 - shift) & 31));
    // & 31 to prevent bitshift by 32
  }

  // scrambling functions defined in the spec 4.2..4.7
  uint32_t Ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
  uint32_t Maj(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (x & z) ^ (y & z);
  }

  uint32_t BSIG0(uint32_t x) { // sigma 0 & 1
    return (rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22));
  }
  uint32_t BSIG1(uint32_t x) {
    return (rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25));
  }
  uint32_t SSIG0(uint32_t x) { // omega 0 & 1
    return (rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3));
  }
  uint32_t SSIG1(uint32_t x) { return (rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)); }

  // corresponds to lines after 253 in sha2.py
  void update(const uint8_t *block) noexcept {
    // hashb == state which starts from G_H0 [8]
    // K starts from G_K [64]

    // step 0: copy over to the last state
    for (int i = 0; i < 8; i++)
      lstate[i] = state[i];

    // step 1: prepare message schedule
    for (int t = 0; t < 64; t++) {
      if (t < 16) {
        // block is an array of uint8
        // convert each 4 blocks into uint32
        W[t] = (static_cast<uint32_t>(block[t * 4]) << 24) |
               (static_cast<uint32_t>(block[t * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[t * 4 + 2]) << 8) |
               (static_cast<uint32_t>(block[t * 4 + 3]));
      } else {
        W[t] = (SSIG1(W[t - 2]) + W[t - 7] + SSIG0(W[t - 15]) + W[t - 16]);
      }
    }

    // step 2: working variables (hashb)
    uint32_t T[8]{};
    for (int i = 0; i < 8; i++) {
      T[i] = state[i];
    }

    // step 3: perform main computation
    for (int t = 0; t < 64; t++) {
      uint32_t T1 = (T[7] + BSIG1(T[4]) + Ch(T[4], T[5], T[6]) + K[t] + W[t]);
      uint32_t T2 = (BSIG0(T[0]) + Maj(T[0], T[1], T[2]));
      T[7] = T[6];
      T[6] = T[5];
      T[5] = T[4];
      T[4] = T[3] + T1;
      T[3] = T[2];
      T[2] = T[1];
      T[1] = T[0];
      T[0] = (T1 + T2);
    }

    // step 4: compute intermediate hash values:
    for (int m = 0; m < 8; m++) {
      state[m] = lstate[m] + T[m];
    }

    // round complete
  }

  void finalize(const uint8_t *tail, size_t len,
                uint8_t out[DIGEST_SIZE]) noexcept {
    bytes += len;
    uint8_t block[BLOCK_SIZE]{}; // empty block
    for (size_t i = 0; i < len; ++i) {
      block[i] = tail[i]; // copy over the input block
    }
    block[len] = 0x80; // append a bit

    // if we need another block to make (this + length)'s length a multiple of
    // 512 bits
    if (len >= 56) {
      update(block);
      for (size_t i = 0; i < BLOCK_SIZE; ++i) {
        block[i] = 0;
      }
    }

    // write the length in big-endian style (64-bit bit count)
    uint64_t bits = bytes << 3;
    for (int i = 0; i < 8; ++i) {
      block[56 + i] = static_cast<uint8_t>(bits >> (56 - (i << 3)));
      // bits >> right shifts the bits by x amount
      // in order to write to the 56 + ith byte
      // point here is that the extra bits to the left would
      // overflow and be safely ignored by static_cast
      // finally, x = 56 - (i << 3) is just
      // 56 - i * 8 to determine the amount if
      // bits to shift right to get the right amt
    }
    update(block);

    // writing to out
    for (int i = 0; i < 8; i++) {
      uint32_t s = state[i];
      for (int j = 3; j >= 0; j--) {
        out[i * 4 + j] = s & 0xff;
        s >>= 8;
      }
    }
  }

  uint64_t bytes = 0;

private:
  uint32_t state[8]{};  // aka H(i)
  uint32_t lstate[8]{}; // aka H(i-1)
  uint32_t W[64]{};     // message schedule
  uint32_t K[64]{};     // constants
};

class sha512 {
public:
  static constexpr size_t BLOCK_SIZE = 128; // 1024 bits
  static constexpr size_t DIGEST_SIZE = 64; // 512 bits

  sha512() noexcept {
    for (int i = 0; i < 8; i++) {
      state[i] = G_XH0[i];
    }
    for (int i = 0; i < 80; i++) {
      K[i] = G_XK[i];
    }
    // values can be calculated using these, but we use the hardcoded instead,
    // to reduce calculation time
    // constants(state, 8, 8, false);
    // constants(K, 80, 8, true);
  }

  // right circular bitshift function
  uint64_t rotr(uint64_t x, int shift) {
    return (x >> (shift & 63)) | (x << ((64 - shift) & 63));
    // & 63 to prevent bitshift by 64
  }

  uint64_t Ch(uint64_t x, uint64_t y, uint64_t z) { return (x & y) ^ (~x & z); }
  uint64_t Maj(uint64_t x, uint64_t y, uint64_t z) {
    return (x & y) ^ (x & z) ^ (y & z);
  }

  // scrambling functions defined in the spec 4.10..4.13
  uint64_t BSIG0(uint64_t x) { // sigma 0 & 1
    return (rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39));
  }
  uint64_t BSIG1(uint64_t x) {
    return (rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41));
  }
  uint64_t SSIG0(uint64_t x) { // omega 0 & 1
    return (rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7));
  }
  uint64_t SSIG1(uint64_t x) { return (rotr(x, 19) ^ rotr(x, 61) ^ (x >> 6)); }

  // corresponds to lines after 300 in sha2.py
  void update(const uint8_t *block) noexcept {
    // hashb == state which starts from G_H0 [8]
    // K starts from G_K [64]

    // step 0: copy over to the last state
    for (int i = 0; i < 8; i++)
      lstate[i] = state[i];

    // step 1: initialize message schedule
    for (int t = 0; t < 80; t++) {
      if (t < 16) {
        // convert each 8 blocks into uint64
        W[t] = (static_cast<uint64_t>(block[t * 8]) << 56) |
               (static_cast<uint64_t>(block[t * 8 + 1]) << 48) |
               (static_cast<uint64_t>(block[t * 8 + 2]) << 40) |
               (static_cast<uint64_t>(block[t * 8 + 3]) << 32) |
               (static_cast<uint64_t>(block[t * 8 + 4]) << 24) |
               (static_cast<uint64_t>(block[t * 8 + 5]) << 16) |
               (static_cast<uint64_t>(block[t * 8 + 6]) << 8) |
               (static_cast<uint64_t>(block[t * 8 + 7]));
      } else {
        W[t] = (SSIG1(W[t - 2]) + W[t - 7] + SSIG0(W[t - 15]) + W[t - 16]);
      }
    }

    // step 2: working variables (hashb)
    uint64_t T[8]{};
    for (int i = 0; i < 8; i++) {
      T[i] = state[i];
    }

    // step 3: perform main computation
    for (int t = 0; t < 80; t++) {
      uint64_t T1 = (T[7] + BSIG1(T[4]) + Ch(T[4], T[5], T[6]) + K[t] + W[t]);
      uint64_t T2 = (BSIG0(T[0]) + Maj(T[0], T[1], T[2]));
      T[7] = T[6];
      T[6] = T[5];
      T[5] = T[4];
      T[4] = T[3] + T1;
      T[3] = T[2];
      T[2] = T[1];
      T[1] = T[0];
      T[0] = (T1 + T2);
    }

    // step 4: compute intermediate hash values:
    for (int m = 0; m < 8; m++) {
      state[m] = lstate[m] + T[m];
    }

    // round complete
  }

  void finalize(const uint8_t *tail, size_t len,
                uint8_t out[DIGEST_SIZE]) noexcept {
    bytes += len;
    uint8_t block[BLOCK_SIZE]{}; // empty block
    for (size_t i = 0; i < len; ++i) {
      block[i] = tail[i]; // copy over the input block
    }
    block[len] = 0x80; // append a bit

    // if we need another block to make (this + length)'s length a multiple of
    // 1024 bits
    if (len >= 112) {
      update(block);
      for (size_t i = 0; i < BLOCK_SIZE; ++i) {
        block[i] = 0;
      }
    }

    // write the length in big-endian style
    uint64_t bits = bytes << 3;   // length in bits
    for (int i = 0; i < 8; ++i) { // for each byte
      block[120 + i] = static_cast<uint8_t>(bits >> (56 - (i << 3)));
    }
    // the final block is ready, process it
    update(block);

    // writing to out
    for (int i = 0; i < 8; i++) {
      uint64_t s = state[i];
      for (int j = 7; j >= 0; j--) {
        // converting from uint64 to uint8
        out[i * 8 + j] = s & 0xff;
        s >>= 8;
      }
    }
  }

  uint64_t bytes = 0;

private:
  uint64_t state[8]{};  // aka H(i)
  uint64_t lstate[8]{}; // aka H(i-1)
  uint64_t W[80]{};     // message schedule
  uint64_t K[80]{};     // constants
};
