#!/usr/bin/env python3
"""Crypto verification against RFC test vectors — reference model for Crypto.kt.

X25519 follows RFC 7748 §5 EXACTLY, including the swap flag handling. My first pass got this wrong
by starting swap=1 and doing a redundant final swap; the vector caught it. Keeping the spec's own
variable names so a future reader can diff it against the RFC line by line.
"""
import hashlib

P = 2**255 - 19
A24 = 121665


def x25519(k: bytes, u: bytes) -> bytes:
    """RFC 7748 §5 Montgomery ladder, verbatim structure."""
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    x_1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x_1 %= P

    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap == 1:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        A = (x_2 + z_2) % P
        AA = (A * A) % P
        B = (x_2 - z_2) % P
        BB = (B * B) % P
        E = (AA - BB) % P
        C = (x_3 + z_3) % P
        D = (x_3 - z_3) % P
        DA = (D * A) % P
        CB = (C * B) % P
        x_3 = ((DA + CB) % P) ** 2 % P
        z_3 = (x_1 * (((DA - CB) % P) ** 2) % P) % P
        x_2 = (AA * BB) % P
        z_2 = (E * ((AA + A24 * E) % P)) % P

    if swap == 1:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2

    return ((x_2 * pow(z_2, P - 2, P)) % P).to_bytes(32, "little")


def chacha20(key: bytes, nonce: bytes, counter: int, data: bytes) -> bytes:
    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def qr(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)

    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state += [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    state += [counter]
    state += [int.from_bytes(nonce[i:i + 4], "little") for i in range(0, 12, 4)]

    out = bytearray()
    idx = 0
    while idx < len(data):
        w = state.copy()
        w[12] = (state[12] + (idx // 64)) & 0xFFFFFFFF
        x = w.copy()
        for _ in range(10):
            qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15)
            qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14)
        for i in range(16):
            x[i] = (x[i] + w[i]) & 0xFFFFFFFF
        ks = b"".join(v.to_bytes(4, "little") for v in x)
        chunk = data[idx:idx + 64]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
        idx += 64
    return bytes(out)


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    p = (1 << 130) - 5
    for i in range(0, len(msg), 16):
        chunk = msg[i:i + 16] + b"\x01"
        acc = ((acc + int.from_bytes(chunk, "little")) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]


def blake2s(data: bytes, outlen: int = 32, key: bytes = b"") -> bytes:
    """RFC 7693. Keyed mode: the key occupies the FIRST block, which is why h[0] gets keylen<<8."""
    if outlen < 1 or outlen > 32 or len(key) > 32:
        raise ValueError("bad params")
    h = IV.copy()
    h[0] ^= 0x01010000 ^ (len(key) << 8) ^ outlen

    def compress(h, block, counter, last):
        m = [int.from_bytes(block[i * 4:i * 4 + 4], "little") for i in range(16)]
        v = h[:] + IV[:]
        v[12] ^= counter & 0xFFFFFFFF
        v[13] ^= (counter >> 32) & 0xFFFFFFFF
        if last:
            v[14] ^= 0xFFFFFFFF

        def g(a, b, c, d, x, y):
            v[a] = (v[a] + v[b] + x) & 0xFFFFFFFF
            v[d] = (((v[d] ^ v[a]) >> 16) | ((v[d] ^ v[a]) << 16)) & 0xFFFFFFFF
            v[c] = (v[c] + v[d]) & 0xFFFFFFFF
            v[b] = (((v[b] ^ v[c]) >> 12) | ((v[b] ^ v[c]) << 20)) & 0xFFFFFFFF
            v[a] = (v[a] + v[b] + y) & 0xFFFFFFFF
            v[d] = (((v[d] ^ v[a]) >> 8) | ((v[d] ^ v[a]) << 24)) & 0xFFFFFFFF
            v[c] = (v[c] + v[d]) & 0xFFFFFFFF
            v[b] = (((v[b] ^ v[c]) >> 7) | ((v[b] ^ v[c]) << 25)) & 0xFFFFFFFF

        for r in range(10):
            s = SIGMA[r]
            g(0, 4, 8, 12, m[s[0]], m[s[1]]); g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]]); g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]]); g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]]); g(3, 4, 9, 14, m[s[14]], m[s[15]])
        for i in range(8):
            h[i] ^= v[i] ^ v[i + 8]

    # Build the message stream: optional key block (padded to 64), then data.
    if key:
        # Key block is exactly one 64-byte block, always full, never the last block unless data is empty
        stream = key + bytes(64 - len(key))
        remaining = data
    else:
        stream = b""
        remaining = data

    # If there is no data at all, the key block alone is the final block.
    if not remaining:
        if stream:
            compress(h, stream, len(stream), True)
        else:
            compress(h, bytes(64), 0, True)
    else:
        if stream:
            compress(h, stream, len(stream), False)
        counter = len(stream)
        off = 0
        while off < len(remaining):
            block = remaining[off:off + 64]
            off += len(block)
            counter += len(block)
            padded = block + bytes(64 - len(block))
            compress(h, padded, counter, off >= len(remaining))
        # Counter for keyed mode starts at 64 (the key block) — already added above.

    return b"".join(x.to_bytes(4, "little") for x in h)[:outlen]


if __name__ == "__main__":
    ok = fail = 0

    def check(name, got, want):
        global ok, fail
        if got == want:
            ok += 1
            print(f"  PASS  {name}")
        else:
            fail += 1
            print(f"  FAIL  {name}\n        got  {got.hex()}\n        want {want.hex()}")

    print("RFC 7748 X25519 §5.2")
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    apub = x25519(a, bytes([9] + [0] * 31))
    bpub = x25519(b, bytes([9] + [0] * 31))
    check("alice public", apub,
          bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
    check("bob public", bpub,
          bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
    check("shared secret", x25519(a, bpub),
          bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"))

    print("\nRFC 7748 §5.2 iterated (1 iteration)")
    check("iter 1", x25519(bytes([9] + [0] * 31), bytes([9] + [0] * 31)),
          bytes.fromhex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"))

    print("\nRFC 8439 ChaCha20 §2.3.2")
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    check("keystream", chacha20(key, nonce, 1, bytes(64)),
          bytes.fromhex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"))

    print("\nRFC 8439 Poly1305 §2.5.2")
    pk = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    check("tag", poly1305(pk, b"Cryptographic Forum Research Group"),
          bytes.fromhex("a8061dc1305136c6c22b8baf0c0127a9"))

    print("\nBLAKE2s — RFC 7693 + keyed mode")
    check("abc", blake2s(b"abc"),
          bytes.fromhex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"))
    check("keyed empty vs hashlib",
          blake2s(b"", 32, bytes(range(32))),
          hashlib.blake2s(b"", digest_size=32, key=bytes(range(32))).digest())
    check("keyed with data vs hashlib",
          blake2s(b"hello world", 32, bytes(range(32))),
          hashlib.blake2s(b"hello world", digest_size=32, key=bytes(range(32))).digest())
    check("keyed 16-byte out vs hashlib",
          blake2s(b"wireguard mac1 test vector", 16, bytes.fromhex("aa" * 32)),
          hashlib.blake2s(b"wireguard mac1 test vector", digest_size=16,
                          key=bytes.fromhex("aa" * 32)).digest())

    print(f"\n{ok} passed, {fail} failed")
    raise SystemExit(1 if fail else 0)