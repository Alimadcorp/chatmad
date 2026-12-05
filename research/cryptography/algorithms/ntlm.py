# https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/464551a8-9fc4-428e-b3d3-bc5bfb2e73a5
# ntlm is just md4

from algorithms.md4 import md4  # pyright: ignore[reportImplicitRelativeImport]

def ntlm(i: bytes) -> bytes:
    return md4(i.decode("latin-1").encode("utf-16le"))
