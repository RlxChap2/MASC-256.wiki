The v2 accumulator and packet format are frozen at [v2.0.0](https://github.com/RlxChap2/MASC-256/tree/v2.0.0). The 2.1.0 library makes the same byte-level computation with scalar temporaries and libsodium HMAC. The equations below specify the experimental construction. [Published C implementation](https://github.com/RlxChap2/MASC-256/blob/v2.0.0/src/acc_crypto.c)

## Notation

Let $W=\mathbb Z/2^{64}\mathbb Z$. All word addition and multiplication are in $W$. XOR is $\oplus$, $\gg$ means a logical right shift, and $L_r$ and $R_r$ rotate a 64-bit word left and right by $r$ bits. $\mathrm{LE64}(x)$ is an eight-byte little-endian encoding. $U(B)$ reads at most eight bytes as a zero-extended little-endian word. Lengths $|B|$ count bytes and $\Vert$ denotes byte concatenation. Assignments in an update use the latest value of each word.

## Key schedule and packet

Let $H_k(X)$ be HMAC-SHA256 with key $k$ and input $X$. The input key $K$ is a nonempty byte string and $N$ is a 16-byte nonce. Use a fresh uniformly random 32-byte key for experiments and never repeat $N$ under it. The C API retains variable key lengths for v2 compatibility. HMAC includes no C-string terminators.

```math
\begin{aligned}
P_R &= H_N(K),\\
K_e &= H_{P_R}(I_e \Vert \mathtt{01}),\\
K_a &= H_{P_R}(I_a \Vert \mathtt{01}).
\end{aligned}
```

$I_e$ is the ASCII string `MASC-256 v2 stream key` and $I_a$ is `MASC-256 v2 authentication key`. The byte `01` is hexadecimal. This is HKDF-Extract with salt $N$, followed by two 32-byte HKDF-Expand calls, one per info string. [RFC 5869, §2](https://www.rfc-editor.org/rfc/rfc5869.html#section-2)

With AAD $A$, ciphertext $C$, and $D$ the ASCII string `MASC-256 v2 EtM HMAC-SHA256`, the full tag and stored packet are

```math
T=H_{K_a}\big(D\Vert N\Vert\mathrm{LE64}(|A|)\Vert A
               \Vert\mathrm{LE64}(|C|)\Vert C\big),
\qquad N\Vert C\Vert T.
```

The caller supplies AAD on both seal and open. The packet itself contains no suite identifier or AAD. A v2 packet occupies $|C|+48$ bytes. Opening verifies the tag before applying the accumulator transform. A packet shorter than 48 bytes or with an invalid tag fails authentication.

## Absorption

Define $g(x)$ by the following assignments, with constants in hexadecimal.

```math
\begin{aligned}
x &\gets (x\oplus(x\gg30))\cdot\mathtt{bf58476d1ce4e5b9},\\
x &\gets (x\oplus(x\gg27))\cdot\mathtt{94d049bb133111eb},\\
g(x_\mathrm{in}) &= x\oplus(x\gg31).
\end{aligned}
```

For state $S=(a,b,c,d)$, $\mathrm{Absorb}(S,w)$ applies these updates in order.

```math
\begin{aligned}
a&\gets a\oplus(w+L_{17}(d)), & b&\gets b+L_{29}(w\oplus a),\\
c&\gets c\oplus R_{31}(w+b), & d&\gets d+g(w\oplus c).
\end{aligned}
```

Set $s=w\oplus c$ once. For $i=0,\ldots,7$, set $u=L_{i+1}(s\oplus(a+i))$, then apply

```math
a\gets a\oplus u,\quad b\gets b+L_{i+3}(u),\quad
c\gets c\oplus(b+u),\quad d\gets L_7(d\oplus c).
```

Set $s=w\oplus a\oplus L_{13}(d)$ once using the resulting state. For $i=0,\ldots,63$, set $u=L_{(i\bmod31)+1}(s\oplus(a+i))$, then apply

```math
a\gets a+u,\quad b\gets b\oplus L_{(i\bmod17)+3}(u),\quad
c\gets c+(b\oplus u),\quad d\gets d\oplus L_{(i\bmod13)+5}(c).
```

Finish with four iterations of this round.

```math
a\gets L_{17}(a\oplus d),\quad b\gets L_{23}(b+a),\quad
c\gets L_{31}(c\oplus b),\quad d\gets L_{47}(d+c).
```

## Initialization and stream

Set each accumulator word to the XOR of the two hexadecimal constants in its row.

| Word | Left operand | Right operand |
| --- | --- | --- |
| $a$ | `9e3779b97f4a7c15` | `4d41534332353632` |
| $b$ | `6a09e667f3bcc909` | `56325f4145435400` |
| $c$ | `bb67ae8584caa73b` | `484b44465f484d41` |
| $d$ | `3c6ef372fe94f82b` | `5348413235360000` |

To absorb $(d_0,B)$, first absorb $d_0\oplus g(|B|)$. Split $B$ into consecutive blocks $B_i$ of up to eight bytes, and absorb the following word for each $i$, starting at zero.

```math
\mathrm{pack}(B_i)\oplus g(d_0+i),\qquad
\mathrm{pack}(B)=U(B)\oplus(|B|\ll56).
```

Absorb $N$ with domain `6e6f6e63655f7632`, then $K_e$ with domain `6b65795f6d617363`. Finally absorb `a5a5a5a5a5a5a5a5` XOR $j$ for $j=0,\ldots,11$. The result is $S_0$.

Process consecutive plaintext blocks $M_i$ of at most eight bytes. For state $S_i=(a_i,b_i,c_i,d_i)$,

```math
\begin{aligned}
z_i &= g(a_i\oplus L_{17}(b_i)\oplus R_{23}(c_i)\oplus d_i
                \oplus g(i\oplus\mathtt{feedfacedeadbeef})),\\
C_i &= M_i\oplus \mathrm{prefix}_{|M_i|}\big(\mathrm{LE64}(z_i)\big),\\
S_{i+1} &= \mathrm{Absorb}\big(S_i,\mathrm{pack}(C_i)
                         \oplus g(i\oplus\mathtt{7365635f626c6f63})\big).
\end{aligned}
```

On decryption, XOR $C_i$ with the same keystream prefix and feed back $C_i$. Both directions start at the same $S_0$ and see the same $C_i$ at each step. Induction on $i$ gives the same state and keystream at each block. An empty message produces an empty ciphertext and still has a tag.

The C implementation initializes the accumulator only for a nonempty message. It computes the feedback update only when a block follows. The final state is discarded, and the tag depends on the ciphertext rather than that state.

## C API details

The regular v2 seal call generates the nonce. The detached encrypt and decrypt calls accept a caller-supplied nonce, tag and in-place message buffer. The packet calls also support overlapping input and output spans. Keys, AAD, lengths and detached nonce and tag storage must follow the aliasing rules in [the header](https://github.com/RlxChap2/MASC-256/wiki/Build-and-API). The output length reports required capacity on `MASC256_ERR_BUFFER`. Use output bytes only after `MASC256_OK`. The 2.1.0 v2 packet open leaves the destination untouched on authentication failure.

## XChaCha20-Poly1305

The `masc256_xchacha_*` functions use a 32-byte key and a libsodium-generated 24-byte nonce. They produce $N\Vert C\Vert T$, where $(C,T)$ is the combined output of libsodium's XChaCha20-Poly1305 with the caller's AAD and $|T|=16$ bytes. Its 40-byte overhead and cryptographic construction differ from the v2 suite. Select the matching API using your application context. [libsodium construction](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction) · [CFRG Internet-Draft, §2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2)
