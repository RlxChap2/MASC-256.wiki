# Architecture diagrams

Keep the key schedule and sequential state path visually separate. The state path starts with a 256-bit accumulator and shows the updated word feeding the next iteration. Label the output width and the ciphertext feedback explicitly.

```mermaid
flowchart LR
    K[Master key] --> H[HKDF-SHA256]
    N[16-byte nonce] --> H
    H -->|Stream key| S[Initialize four 64-bit words]
    N --> S
    S --> Z[Derive 8-byte keystream word]
    Z --> X[XOR with plaintext block]
    P[Plaintext block] --> X
    X --> C[Ciphertext block]
    C --> F[Absorb ciphertext block]
    F -->|Next state| Z
    H -->|MAC key| T[HMAC-SHA256]
    C --> T
    A[Nonce, AAD and lengths] --> T
    T --> O[Nonce, ciphertext, tag]
    C --> O
```

The 8- and 64-iteration loops reuse one word per iteration. Draw the accumulator registers $a,b,c,d$ beside an ALU with addition, XOR, rotation and multiplication. Show feedback across iterations. Diagram these as logical operations unless you have measurements or a hardware design that establishes a physical datapath.

- For editable block and datapath diagrams, draw the registers and use orthogonal connectors in [diagrams.net](https://app.diagrams.net/). Export as [SVG or PDF](https://www.drawio.com/docs/manual/export/export-diagram/).
- For vector art and precise label placement, edit the SVG in [Inkscape](https://inkscape.org/).
- For a LaTeX submission where labels must use the paper's math font, use [TikZ on Overleaf](https://www.overleaf.com/learn/latex/TikZ_package).
