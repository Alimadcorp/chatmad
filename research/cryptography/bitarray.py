from typing import override

class BitArray:
    def __init__(self, bits: str = "") -> None:
        self.bits: list[int] = [int(b) for b in bits]
    def append(self, val: int | bytes | "BitArray") -> None:
        if isinstance(val, int):
            self.bits.append(val)
        elif isinstance(val, BitArray):
            self.bits.extend(val.bits)
        else:
            self.bits.extend(BitArray.from_bytes(val).bits)
    def copy(self) -> "BitArray":
        new_arr = BitArray()
        new_arr.bits = self.bits.copy()
        return new_arr
    def __getitem__(self, i: int) -> int:
        return self.bits[i]
    def __setitem__(self, i: int, val: int) -> None:
        self.bits[i] = int(val)
    def __len__(self) -> int:
        return len(self.bits)
    @override
    def __str__(self) -> str:
        return "".join(str(b) for b in self.bits)
    @classmethod
    def from_bytes(cls, data: bytes) -> "BitArray":
        return cls("".join(f"{byte:08b}" for byte in data))
    def to_bytes(self) -> bytes:
        pad = (-len(self.bits)) % 8
        bits = self.bits + [0] * pad
        out = bytearray()
        for i in range(0, len(bits), 8):
            byte = 0
            for b in bits[i : i + 8]:
                byte = (byte << 1) | b
            out.append(byte)
        return bytes(out)
