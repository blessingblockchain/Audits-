# F-01: The Damgård–Fujisaki parameter ZKP asks for 17 repetitions at BAM's 40-bit challenge instead of 128, so a malicious client forges the parameter proof with 2^17 work and the honest server's commitments lose statistical hiding

**Finding ID:** F-01 — soundness collapse in `damgard_fujisaki_compute_required_repetitions`; commitment hiding break in MPC-BAM key generation.
**Severity:** **High** (P2). Verification bypass of a parameter proof that the server relies on before committing its witnesses.
**Target:** `fireblocks/mpc-lib` @ `00ae08b7f1bdbb887aedece384aca2f942aae432` — `src/common/crypto/zero_knowledge_proof/damgard_fujisaki_zkp.c:60-168` and `:545-631`; `include/cosigner/bam_ecdsa_cosigner.h:37`; `src/common/cosigner/bam_ecdsa_cosigner_server.cpp:453-463, 536`.
**Status:** Submitted to the Fireblocks Bugcrowd program (P2). The PoC below is the measured version: an earlier draft of the report quoted "~50 ms"; the library-measured cost on one core is 3.4 s for the deployed parameters, still trivially practical.
**PoC:** [`poc/f01_df_zkp_poc.cpp`](poc/f01_df_zkp_poc.cpp) — 1,779 lines, sha256 `159a83a30e9bc0aff749aa410515df3ae8e229712e732ce07c8e8dd52e03f8d8`. Build against a Release `libcosigner`; recorded run: **81 assertions, 0 failed**.

## 1. Summary

MPC-BAM deploys `OPTIMIZED_DAMGARD_FUJISAKI_CHALLENGE_BITSIZE = 40U` with a two-generator parameter set. `damgard_fujisaki_compute_required_repetitions(40, 2)` returns **17**, not the 128 repetitions the project's own constant (`DAMGARD_FUJISAKI_STATISTICAL_SECURITY`) demands — a soundness of `2^-17` instead of `2^-128`. For `dimension = 1` the same function returns **14**.

The verifier accepts any odd composite `N` with `gcd(t, N) = gcd(s[j], N) = 1`; it has no proof that the client's temporary modulus is safe-prime or Blum, and BAM's client modulus is not required to be one (`damgard_fujisaki_zkp.c:547-563`). For a modulus with a small factor in `φ(N)`, an element `w ∈ Z_N^* \ ⟨t⟩` of order `d` makes each repetition pass with probability `1/d` **independent of the challenge length**. With `d = 2`, a malicious client proves the false statement `s[0] ∉ ⟨t⟩` after grinding `A[0]` until all 17 challenges are even: `2^17` hashes, measured at 3.41 s on one core and 0.39 s on ten threads.

The honest BAM server accepts that proof in `verify_client_proofs_and_decommit_share_with_proof` (`bam_ecdsa_cosigner_server.cpp:453-463`) and then commits its witnesses under the forged parameters in `paillier_commitment_encrypt_with_exponent_zkpok_generate` (`:536`). Because `t, s[1]` are quadratic residues while `s[0]` is a non-residue, the Legendre / `d`-th power residue symbol of the returned commitments `S` and `T` reveals the committed values modulo `d`.

## 2. Root cause (verified verbatim at `00ae08b7`)

`src/common/crypto/zero_knowledge_proof/damgard_fujisaki_zkp.c:60-168` computes the repetition count from **Bound B only** whenever `challenge_bitlength >= 8`, under the comment at `L119`:

```c
    else if (challenge_bitlength < 16)
    {
        // Here Bound B dominates cleanly and does not depend on t.
```

and, for `l >= 16`:

```c
    else // challenge_bitlength >= 16
    {
        switch (dimension)
        {
        case 1:
            // Worst l = 16:
            //   Bound B: denom_B = -log2(2^{-16} + 2^{-16}) = 15  → ceil(128 / 15) = 9.
            // The table uses 14, which is strictly *more* conservative than needed for 128-bit target.
            repetitions = 14;
            break;

        case 2:
            // Worst l = 16:
            //   Bound B: denom_B = -log2(2^{-16} + 2^{-8})
            //           = 8 - log2(1 + 1/256)
            //           ≈ 7.994381...
            //   r >= 128 / 7.994381... = 16.0089... → ceil(...) = 17 (strictly for ≥128 bits)
            repetitions = 17;
            break;
        }
    }
```

The function's own header comment (`L79-85`) states the correct rule:

```c
    // Bound A (matters for small l; depends on t):
    //   denom_A(l,n,t) = t + n * log2(1 - 2^{-l/n}) - n
    //
    // Required r = ceil( 128 / min(denom_A, denom_B) ), taken at the worst l in the range.
```

Bound B is the cheating probability of an adversary that guesses a discrete log. Bound A is the one that governs the case actually exercised by the attack: a prover whose `s[j]` lies in a **small-order coset** of `⟨t⟩`. There, the per-round success probability is `1/d`, not `2^-l`, so `min(denom_A, denom_B) = 1` and the required count is 128 for every `l`. Dropping Bound A is what turns `2^-128` into `2^-17`.

The repetition table read out of the compiled library:

| challenge bits | dimension 1 | dimension 2 |
|---:|---:|---:|
| 1 | 128 | 128 |
| 4 | 128 | 128 |
| 5 | 43 | 77 |
| 7 | 43 | 77 |
| 8 | 19 | 33 |
| 16 | 14 | 17 |
| **40 (deployed)** | **14** | **17** |

The verifier's modulus checks (`damgard_fujisaki_zkp.c:545-563`) reject only a prime `N`, a non-coprime `t`, and non-coprime `s[j]`. There is no primality structure requirement, so a client is free to send an `N = p·q` with a small factor in `φ(N)`.

## 3. Attack path

1. Malicious BAM client builds a 2048-bit composite `N = p·q` with `p ≡ 1 (mod d)` (any odd prime suffices for `d = 2`) and `t = u² mod N ∈ QR_N`.
2. It picks `w ∈ Z_N^* \ ⟨t⟩` of order `d = 2` (e.g. `w ≡ −1 mod p`, `w ≡ 1 mod q`) and sets
   `s[0] = w · t^{λ_0} mod N` — so `s[0] ∉ ⟨t⟩`, the statement being proved is false — and `s[1] = t^{λ_1} mod N`.
3. It builds commitments `A[0..16] = t^{r_i} mod N` and grinds `A[0]` until `drng_read_deterministic_rand` yields an **even** `c_{i,0}` for all `i ∈ {0..16}`. Expected `2^17` tries.
4. It sends the serialized `damgard_fujisaki_pub` and proof to `bam_ecdsa_cosigner_server::verify_client_proofs_and_decommit_share_with_proof`.
5. `damgard_fujisaki_parameters_zkp_verify` returns `ZKP_SUCCESS` for the false statement. The honest server proceeds to commit under those parameters.
6. The client reads the server's commitments `S = t^μ · s[0]^{x'} · s[1]^r` and `T = t^{μ_p} · s[0]^{α} · s[1]^{λ_p}` and takes the residue symbol modulo `p`, recovering `x' mod d`, `α mod d`, `r mod d`, `λ_p mod d`.

With `d = 2` that is one bit per committed value per session; larger `d` leaks `log2(d)` bits at proportionally higher grinding cost.

## 4. Impact

**Proven end to end, on the stock server, 24 keygen runs per curve per configuration:**

- The forged proof is accepted by `damgard_fujisaki_parameters_zkp_verify` **24/24**, and by the unmodified `bam_ecdsa_cosigner_server` in a real keygen **24/24**, on secp256k1, secp256r1 and Stark, with no `ERROR`-level log line on the honest side.
- The residue symbols leak the committed witnesses: on known values, the coset member is read in full **256/256** for order-2, -4, -8 and -16 elements, and the end-to-end keygen run predicts the parity of the server's `z` response in **24/24** runs (chance `2^-24`). The library's own client-side check of the server's proof agrees with the prediction in 24/24 — it passes exactly when the leaked parity is even.
- One bit per value is genuinely outside the ZK guarantee: the commitment no longer hides the committed value modulo `d`. That is a break of statistical hiding, caused by a forged parameter proof that should have been rejected.

**Scope of the leak, stated precisely:** the value that leaks is the *padded* witness `x' = x + r_pad·q`, not the long-term share `x`. The PoC measures whether the leaked parity tracks the real share and gets chance-level agreement (12/24, 14/24, 10/24 across curves; the well-formed-parameter control gives 15/24). The leak therefore exposes the committed padded values modulo `d`, not the share itself.

**Cost at larger `d`:** order-3 ≈ 72 min on one core; order-4, or independent order-2 elements in both `s[0]` and `s[1]` (needed to read *all four* residues in one run) ≈ 6.7 days on one core. One order-2 coset element reads only its own two values.

## 5. Proof of Concept

Single C++ file linked against a Release build of the unmodified library (it includes the private `damgard_fujisaki_internal.h`, hence both include paths):

```bash
c++ -std=c++17 -O2 -DNDEBUG -I <mpc-lib>/include -I <build>/src/common -I <mpc-lib>/src/common \
    f01_df_zkp_poc.cpp -L <build>/src/common -lcosigner $(pkg-config --cflags --libs openssl) -o f01_poc
./f01_poc k1 runs=8        # fast triage, ~75 s
```

Experiment groups: A (repetition table read from the binary), B/D (forged proof on the exported API, dimensions 2 and 1), C (controls — the same unground builder on a sound key pair must be accepted 64/64, then 64/64 rejected on the malformed pair), E (what a commitment gives away on known values, 256 per line), F (end-to-end BAM keygen against the stock server on three curves, 24 runs each), G/H (measured tries and wall-clock).

Key lines:

```text
    [ ok ] deployed setting (40-bit challenge, 2 dimensions): 17 rounds, so a false statement passes with probability 2^-17
    [ ok ] forged a proof for the false statement: 13501 tries, 0.08 s on 10 thread(s)
    [ ok ] damgard_fujisaki_parameters_zkp_verify returns ZKP_SUCCESS for the forged proof
    [ ok ] coset element in s1: the SECOND value is read in full: 256 of 256 (chance: about 128)
    [ ok ] coset element in s0: the FIRST value is read in full: 256 of 256 (chance: about 128)
    [ ok ] forged proof accepted by the library / by the stock server: 24/24 / 24/24
    [ ok ] LEAK: the parity read from the server's own commitments is right in 24/24 runs (chance: 2^-24)
    [ ok ] what leaks is x' = x + r_pad*q: its parity does not track the server's real share (12/24 equal, chance level)
```

Measured cost (Apple M4, Release):

```text
    2 dimensions, 40-bit challenge, 17 rounds (the deployed setting)
        one thread : mean 101786 tries per forgery (expected 131072), min 4500, max 324962; 33.5 us per try; 3.41 s per forgery
        10 threads: 0.39 s per forgery (mean of 24)

    target                                                   tries       one core   all threads
    2 dimensions, 17 rounds: order-2 coset, one s            1.311e+05   4.39 s     0.44 s
    2 dimensions, 17 rounds: order-3 coset, one s            1.291e+08   72.1 min   7.2 min
    2 dimensions, 17 rounds: order-4 coset, one s            1.718e+10   6.7 days   16.0 h
    2 dimensions, 17 rounds: independent order-2 in both s   1.718e+10   6.7 days   16.0 h
    1 dimension, 14 rounds: order-2 coset                    1.638e+04   0.68 s     0.07 s
```

Each try hashes 33,824 bytes because `damgard_fujisaki_zkp.c:278-285` always hashes all 128 `A[0..127]` slots regardless of the repetition count.

## 6. Suggested fix

1. **Use the deployed chaining mode's own parameters.** `OPTIMIZED_DAMGARD_FUJISAKI_CHALLENGE_BITSIZE` should be `1U` (`include/cosigner/bam_ecdsa_cosigner.h:37`), matching `paillier_commitment_damgard_fujisaki_parameters_zkp_generate`, which uses 1-bit challenges and 128 repetitions.
2. **Do not drop Bound A.** In `damgard_fujisaki_compute_required_repetitions`, take `repetitions = ceil(128 / min(denom_A, denom_B))` exactly as the function's header comment specifies, or return `DAMGARD_FUJISAKI_STATISTICAL_SECURITY` unconditionally unless the verifier can prove `N` has no small prime factor in `φ(N)` (a verified safe-prime / Blum modulus).
3. **Constrain the modulus.** `damgard_fujisaki_parameters_zkp_verify` should reject a modulus that is not accompanied by a proof that `p, q` are safe primes (or at least that `φ(N)` has no small factors), since the small-order coset attack is exactly what such a proof rules out.

## 7. Status

Submitted (P2 High). Measured numbers in this writeup supersede the "~50 ms" figure in the original submission; the practical conclusion is unchanged — the forgery is seconds of CPU, not years.
