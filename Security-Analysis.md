# Security analysis

## Scope

The experimental v2 interface targets privacy against chosen-plaintext queries and integrity against chosen-ciphertext submissions. The model assumes a secret, high-entropy key and distinct nonces for encryption, with public nonce, AAD and message length. It allows attackers to alter packets and AAD. An application must enforce replay policy outside this API.

We have a specification and functional evidence for v2. A privacy bound, a security reduction for the full construction, independent cryptanalysis and side-channel evaluation remain open. The 256-bit accumulator and 256-bit tag give parameter sizes. A tag can reject a modified packet even if the underlying keystream leaks information. Generic encrypt-then-MAC results require security of the underlying encryption and authentication primitives under the theorem's assumptions. [Bellare and Namprempre](https://eprint.iacr.org/2000/025)

## Structural results

**The original scratch arrays can be eliminated exactly.** In each mixing loop, entry $i$ is assigned a word $u_i=f(S_i,s,i)$ and every read of that entry occurs in the same iteration. No later iteration accesses it. Replacing the entry with the scalar $u_i$ preserves the per-iteration transition. Induction gives equality after each loop and hence packet equality for every valid input. The fixed state and temporary storage do not grow with message length. The original arrays provide no memory-hardness mechanism. [Original source](https://github.com/RlxChap2/MASC-256/blob/v2.0.0/src/memory_mix.c) · [Specification](https://github.com/RlxChap2/MASC-256/wiki/V2-Specification)

**Avalanche post-processing is bijective on a single word.** In $g$, each map $x\mapsto x\oplus(x\gg r)$ is invertible because the shift is nilpotent over $\mathbb F_2^{64}$. Each modular multiplier is odd and therefore a unit modulo $2^{64}$. For a fixed block index, the map from all four-word states to a full output word has exactly $2^{192}$ preimages per output: fixing $b,c,d$ leaves a bijection in $a$. This counting statement ranges over arbitrary states. It says nothing about the distribution of initialized or reachable states under the key schedule.

**Feedback is sequential in this implementation.** The next state consumes the current ciphertext block. Timing data measures the concrete C paths, including their libraries and packet handling. The data does not establish a lower bound for all implementations.

## Nonces and practical use

With $q$ independent uniformly drawn $n$-bit nonces for one key, a union bound gives $\Pr[\text{any repetition}]\leq q(q-1)/2^{n+1}$. This bounds nonce collision probability, not overall AEAD advantage. The v2 format uses $n=128$. A repeated key and nonce repeat the initial keystream and expose the XOR of the overlapping first plaintext block. Applications using the detached API must ensure uniqueness.

For practical encryption, use the separate libsodium XChaCha20-Poly1305 API. Its 192-bit random nonce and 128-bit tag belong to that construction. Use a different random key from any v2 key and retain the selected suite in your protocol. Callers should use the provider's password hashing API when deriving a key from a password. [Random nonces](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction) · [Password hashing](https://doc.libsodium.org/password_hashing/default_phf)

## Research questions

Evaluate whether a nonce-respecting adversary can distinguish the accumulator output from random with fewer resources than generic search. A study should specify the observation model, message and query budgets, and number of independently generated keys. For reduced-round work, record which loop counts change and compare against the full schedule. For side-channel work, inspect generated instructions and test distributions across architectures. Treat a round-trip test, an avalanche measurement and a security bound as different results.
