## Published v2 vector

The released C test fixes the key, nonce, associated data and plaintext. Strings below are ASCII bytes without a trailing zero. The packet is the concatenation of the nonce, ciphertext and tag.

| Input | Value |
| --- | --- |
| Key | `test master key` |
| Associated data | `test aad` |
| Plaintext | `MASC-256 authenticated encryption test` |
| Nonce (hex) | `000102030405060708090a0b0c0d0e0f` |

```text
Ciphertext
cca05fcfd138c65d69d319e784ed17c4831a4a75d7636337feec199e9a3f2f7657ab47bb81bd
Tag
579d833514d4149d24a1c9a69d6e0859d12b834f85bb6f795d6c67a1237dc395
```

[Published test](https://github.com/RlxChap2/MASC-256/blob/v2.0.0/tests/test_masc256.c)

## 2.1.0 validation and benchmark protocol

The draft pairs the C implementation with a Python model written from the word-level recurrence. The comparison covers 160 deterministic packets from the original implementation, the scalar C rework and Python. The C implementations also open each of those cases. The XChaCha20-Poly1305 opening API is also checked against the packet in Appendix A.3.1 of the CFRG draft. [XChaCha vector](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#appendix-A.3.1)

The throughput harness processes 8 MiB of payload per batch and measures seven batches per message size, suite and operation. It uses 32 bytes of associated data and includes random nonce generation in the seal measurement. The complete packet APIs run on one host, so the comparison includes both the cipher and its implementation. At 1 MiB, the observed medians were 33.0 MiB/s for both sealing and opening for MASC v2, compared with 964.0 and 998.6 MiB/s for XChaCha20-Poly1305. The host used an Intel Core i7-13620H, MSVC 19.44 x64 Release, Windows 11 and libsodium 1.0.22.
