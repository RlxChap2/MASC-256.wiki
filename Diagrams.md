## Accumulator dataflow

![Four state words feed the keystream mixer. The resulting byte prefix is XORed with plaintext. Ciphertext and the current state feed the next state update.](https://raw.githubusercontent.com/wiki/RlxChap2/MASC-256/figures/accumulator-dataflow.png)

The drawing represents the software state transition. Addition, XOR, rotation and multiplication act on four 64-bit words. Each iteration of the two mixing loops derives one temporary word and consumes it before moving on. The C code needs the feedback result only if there is another block.

### First block of the published vector

The plaintext starts with the eight ASCII bytes of `MASC-256`. Read each row in byte order from left to right. XOR the first two rows to get the third.

| Field | Bytes in wire order |
| --- | --- |
| Plaintext | `4d 41 53 43 2d 32 35 36` |
| Keystream prefix | `81 e1 0c 8c fc 0a f3 6b` |
| Ciphertext | `cc a0 5f cf d1 38 c6 5d` |

The keystream word before little-endian serialization is `0x6bf30afc8c0ce181`. The three byte strings come from the released known-answer test and the XOR relation. [Test](https://github.com/RlxChap2/MASC-256/blob/v2.0.0/tests/test_masc256.c) · [Specification](https://github.com/RlxChap2/MASC-256/wiki/V2-Specification#initialization-and-stream)

## Authenticated packet

![The receiver takes nonce and ciphertext from the packet, recomputes HMAC with the separately supplied AAD, and compares it with the stored tag before decrypting.](https://raw.githubusercontent.com/wiki/RlxChap2/MASC-256/figures/authenticated-packet.png)

The nonce also enters HKDF as the salt. Its two expansion labels derive independent-purpose keys for the accumulator and HMAC. The packet carries the nonce, ciphertext and tag. The caller supplies associated data to both operations.

## Editing the figures

Use diagrams.net for block layout, Inkscape for direct SVG editing, or TikZ when a LaTeX paper needs matching math typography. [diagrams.net](https://app.diagrams.net/) · [Inkscape](https://inkscape.org/) · [TikZ guide](https://www.overleaf.com/learn/latex/TikZ_package)
