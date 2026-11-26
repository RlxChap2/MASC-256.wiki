# MASC-256 academic reference

## Research question

Does storing intermediate words in the original MASC v2 arrays contribute persistent cryptographic state, or can the same accumulator recurrence run without those arrays?

The v2 stream uses four 64-bit words, modular arithmetic, XOR, rotations and ciphertext feedback. The original two mixing loops write a derived word to an array and read it only within the current iteration. Replacing the storage with one scalar per iteration preserves the transition for every input. The result concerns algorithmic storage. A hardware claim would require a datapath implementation and measurements.

The 2.1.0 study uses the byte-identical scalar implementation for conformance and compares complete seal and open operations with libsodium XChaCha20-Poly1305. The v2 tag authenticates the packet under a separate derived HMAC key. It does not supply an argument for the confidentiality of the accumulator stream.

## Reading order

1. [v2 specification and notation](https://github.com/RlxChap2/MASC-256/wiki/V2-Specification)
2. [Security model and structural results](https://github.com/RlxChap2/MASC-256/wiki/Security-Analysis)
3. [Known-answer vector and benchmark](https://github.com/RlxChap2/MASC-256/wiki/Reproducibility)

SHA-256 is a hash function and is used inside v2's HMAC and HKDF. Compare the complete encryption interfaces with another AEAD and the accumulator core with another state update where the research question calls for it. [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 5116, §2](https://www.rfc-editor.org/rfc/rfc5116.html#section-2)

## References

- Hugo Krawczyk and Pasi Eronen. *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*. [RFC 5869, §2](https://www.rfc-editor.org/rfc/rfc5869.html#section-2)
- Mihir Bellare and Chanathip Namprempre. *Authenticated Encryption*. ASIACRYPT 2000. [Author's publication index](https://cseweb.ucsd.edu/~mihir/pubs.html)
- Yoav Nir and Adam Langley. *ChaCha20 and Poly1305 for IETF Protocols*. [RFC 8439, §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8)
- Scott Arciszewski. *XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305*. Expired CFRG Internet-Draft. [Construction and vectors](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03)
