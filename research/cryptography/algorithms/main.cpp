// !! THIS IS THE MAIN FILE! THE ALGORITHMS ARE IN sha2.cpp
#include "sha2.cpp" // the algorithm itself
#include <cstdint>  // for definition of uint32 and others
#include <cstring>  // for array comparison
#include <fstream>  // for reading and writing
#include <iomanip>  // for hex formatting
#include <iostream> // for i/o
using namespace std;

// expected output hashes for utf-8 "bananas are amazing"
const uint8_t expected256[32] = {
    0xc1, 0xbb, 0x6f, 0xd6, 0x5f, 0x3a, 0x4f, 0x95, 0xf6, 0xee, 0x1f,
    0xa2, 0x2c, 0x0a, 0x01, 0xec, 0x29, 0x2c, 0xa2, 0x9a, 0x50, 0x90,
    0xcf, 0xc8, 0x73, 0xcc, 0x04, 0x15, 0xc0, 0xe2, 0x78, 0xa8};

const uint8_t expected512[64] = {
    0x80, 0x86, 0xbb, 0x74, 0x57, 0x67, 0xa4, 0x3b, 0x0f, 0xbe, 0x96,
    0x57, 0x4e, 0x3c, 0xa9, 0x37, 0x4a, 0xfb, 0x35, 0x3a, 0x03, 0xb0,
    0x83, 0xff, 0xca, 0x26, 0x0a, 0x01, 0x6f, 0x48, 0xf5, 0x00, 0x55,
    0x67, 0xd2, 0x4e, 0x77, 0xa6, 0x0d, 0xeb, 0x79, 0xff, 0x6b, 0x17,
    0x0a, 0xb3, 0xbe, 0x06, 0x57, 0x1d, 0x9c, 0x0f, 0x4c, 0x0e, 0xc1,
    0xa8, 0x59, 0x42, 0x1f, 0x01, 0xe9, 0xb2, 0x3d, 0x81};

template <typename Hasher>
bool fileHash(const char *path, uint8_t out[Hasher::DIGEST_SIZE]) {
  ifstream f(path, ios::binary);
  if (!f)
    return false;
  Hasher hasher;                    // initialize the hasher
  alignas(64) char buf[G_CHUNK_SIZE]; // cache-line aligned 64 KB stack buffer
  while (f) {
    f.read(buf, G_CHUNK_SIZE);
    size_t blockS = static_cast<size_t>(f.gcount());
    const auto *ptr = reinterpret_cast<const uint8_t *>(buf);
    size_t block = blockS & ~(Hasher::BLOCK_SIZE - 1);
    for (size_t offset = 0; offset < block; offset += Hasher::BLOCK_SIZE) {
      hasher.update(ptr + offset);
    }
    hasher.bytes += block;
    if (!f) {
      if (f.bad())
        return false; // failure WHILE reading the file
      size_t remainder = blockS & (Hasher::BLOCK_SIZE - 1);
      hasher.finalize(ptr + block, remainder, out);
      break;
    }
  }
  return true;
}

void printHex(const uint8_t *digest, size_t len) {
  for (size_t i = 0; i < len; ++i)
    cout << hex << setw(2) << setfill('0') << (int)digest[i];
  cout << dec << "\n";
}

int main(int argc, char *argv[]) {
  if (argc < 2) {
    cerr << "Usage: " << argv[0] << " <file>\n";
    return 1;
  }

  uint8_t digest256[32];
  if (!fileHash<sha256>(argv[1], digest256)) {
    cerr << "Error reading file.\n";
    return 1;
  }
  cout << "SHA-256: ";
  printHex(digest256, 32);
  if (memcmp(digest256, expected256, 32) == 0) {
    cout << "SHA-256 Digest matched!\n";
  }

  uint8_t digest512[64];
  if (!fileHash<sha512>(argv[1], digest512)) {
    cerr << "Error reading file.\n";
    return 1;
  }
  cout << "SHA-512: ";
  printHex(digest512, 64);
  if (memcmp(digest512, expected512, 64) == 0) {
    cout << "SHA-512 Digest matched!\n";
  }

  return 0;
}