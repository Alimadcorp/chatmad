/*
    https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
    SHA 2 family of hashing algorithms
    Reimplementation in Cpp by Muhammad Ali
    Written offline
*/

#include <cstdint> // for definition of uint32 and others
#include <iostream>
using namespace std;

constexpr size_t CHUNK_SIZE =
    512 * 128; // 64 KB (exact multiple of 64 and 128 bytes)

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
    uint64_t h[8], k[64];
    constants(h, 8, 4, false);
    constants(k, 64, 4, true);
    for (int i = 0; i < 8; ++i)
      state[i] = static_cast<uint32_t>(h[i]);
    for (int i = 0; i < 64; ++i)
      K[i] = static_cast<uint32_t>(k[i]);
  }

  void update(const uint8_t *block) noexcept {
    // TODO: implement SHA-256 64-round compression function using state[] and
    // K[]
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
  uint32_t state[8]{};
  uint32_t K[64]{};
};

class sha512 {
public:
  static constexpr size_t BLOCK_SIZE = 128; // 1024 bits
  static constexpr size_t DIGEST_SIZE = 64; // 512 bits

  sha512() noexcept {
    constants(state, 8, 8, false);
    constants(K, 80, 8, true);
  }

  void update(const uint8_t *block) noexcept {
    // TODO: implement SHA-512 80-round compression function using state[] and
    // K[]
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
    uint64_t bits = bytes << 3;
    for (int i = 0; i < 8; ++i) {
      block[120 + i] = static_cast<uint8_t>(bits >> (56 - (i << 3)));
    }
    update(block);

    // writing to out
    for (int i = 0; i < 8; i++) {
      uint64_t s = state[i];
      for (int j = 7; j >= 0; j--) {
        out[i * 8 + j] = s & 0xff;
        s >>= 8;
      }
    }
  }

  uint64_t bytes = 0;

private:
  uint64_t state[8]{};
  uint64_t K[80]{};
};
