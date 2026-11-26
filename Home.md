# MASC-256

MASC-256 is an experimental stream cipher built around four 64-bit words. It produces up to eight bytes of keystream per block and feeds the ciphertext back into the accumulator. The name refers to the design's word-level operations and the original implementation's scratch arrays.

The v2 specification and interoperability vector below describe the published v2.0.0 release. The 2.1.0 research draft replaces the scratch arrays with scalar temporaries while preserving the v2 wire format. It also evaluates XChaCha20-Poly1305 through libsodium as a separate construction.

| Where to start | Contents |
| --- | --- |
| [Academic reference](https://github.com/RlxChap2/MASC-256/wiki/MASC%E2%80%90256-Academic-Reference) | Research question, supported results and open problems |
| [v2 specification](https://github.com/RlxChap2/MASC-256/wiki/V2-Specification) | Equations, constants, key schedule and the complete packet layout |
| [Security analysis](https://github.com/RlxChap2/MASC-256/wiki/Security-Analysis) | Threat model, structural results and limitations |
| [Build and API](https://github.com/RlxChap2/MASC-256/wiki/Build-and-API) | C entry points and build instructions by version |
| [Reproduce the results](https://github.com/RlxChap2/MASC-256/wiki/Reproducibility) | Known-answer vector and benchmark protocol |
| [Diagrams](https://github.com/RlxChap2/MASC-256/wiki/Diagrams) | Dataflow and editable figure tools |

Use the experimental cipher with research data. For real data, use an established AEAD implementation. [Published v2.0.0 source](https://github.com/RlxChap2/MASC-256/tree/v2.0.0)
