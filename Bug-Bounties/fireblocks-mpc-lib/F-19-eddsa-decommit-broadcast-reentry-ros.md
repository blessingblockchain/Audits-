# F-19: `broadcast_r` deletes a transaction's commitments mid-session and `decommit_r` re-verifies against the already-mutated `R`, so an n−1 coalition re-enters the round after the honest server reveals its nonces and forges any Ed25519 signature with 0 aborts

**Finding ID:** F-19 — commit-before-reveal bypass / state-machine re-entry in `asymmetric_eddsa_cosigner_server`.
**Severity:** **Critical** (P1). Fireblocks program rubric: *"Retrieving the key or rogue signature without triggering any failures or aborts, regardless of the number of transactions involved."* Zero aborts are used and the honest party completes the session normally. `SECURITY-MODEL.md` §5.1, direct break of §1.2.2 (unforgeability).
**Target:** `fireblocks/mpc-lib` @ `00ae08b7f1bdbb887aedece384aca2f942aae432` — `src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp:183-300`, `include/cosigner/asymmetric_eddsa_cosigner_server.h:26-29`.
**Status:** Validated by the Fireblocks Bugcrowd program and closed as a **duplicate** (P1). The duplicate does not change the mechanics below; it only means an earlier report covered the same missing phase guard.
**PoC:** [`poc/poc_f19_asym_eddsa_reentry_ros_forgery.sh`](poc/poc_f19_asym_eddsa_reentry_ros_forgery.sh) — 1,542 lines, 80,987 bytes, sha256 `c0de7a65555f8f3082650e6e6c7ef9eb0de797b0e9b28291a07a24c648b6f23e`. Exit `0` = every check passed; recorded run: **59 checks, 0 failed**, 11.1 s.

## 1. Summary

For `n >= 3` asymmetric EdDSA quorums, `asymmetric_eddsa_signing_metadata` carries no round or phase state. `broadcast_r` therefore deletes the transaction's stored commitments in the middle of the session (`L292`), mutates the stored nonces `data.sig_data[j].R` in place (`L288`, `L297`), and returns those mutated points to the peers (`L296`). `decommit_r` then re-verifies the caller's commitment against the *current* — already mutated — `R` (`L221`) using `commit_to_r`, which is a plain hash with no secret salt.

An `n − 1` coalition can invoke `decommit_r` → `broadcast_r` a second time **after** the honest server has revealed its nonces `R_{A,j} = k_{A,j}·G`, choosing the injected offsets with knowledge of those nonces. `broadcast_si` is called exactly once and the honest server finishes `get_eddsa_signature` normally, validating every approved block, with **0 exceptions and 0 `ERROR`/`FATAL` log lines**.

Chaining the post-reveal adaptive offsets across a single 253-block signing transaction gives a polynomial-time (**< 1 ms**) ROS universal forgery (Benhamouda et al., EUROCRYPT 2021): a valid RFC 8032 Ed25519 signature on **any** message the honest party never approved — under the approved account, the master root key, or a never-approved derived address.

## 2. Root cause (verified verbatim at `00ae08b7`)

Three compounding defects.

**1. No phase state in the signing metadata.** `include/cosigner/asymmetric_eddsa_cosigner_server.h:26-29`:

```cpp
struct asymmetric_eddsa_signing_metadata : public eddsa_signing_metadata
{
    uint32_t start_index;
};
```

Neither `decommit_r` (`L183`) nor `broadcast_r` (`L233`) checks whether `broadcast_r` already ran for this `txid`.

**2. `broadcast_r` deletes the commitments and persists the mutated `R`.** `asymmetric_eddsa_cosigner_server.cpp:278-297`:

```cpp
        for (size_t j = 0; j < data.sig_data.size(); ++j)
        {
            if (!verify_commit_to_r(i->second[j], txid, j + data.start_index, i->first, it->second[j].data))
            {
                LOG_ERROR("Failed to verify commitment from player %" PRIu64 " to block %lu", i->first, j);
                throw_cosigner_exception(cosigner_exception::INVALID_PARAMETERS);
            }

            if (i->first != my_id)
            {
                throw_cosigner_exception(_ctx->add_points(_ctx.get(), &data.sig_data[j].R.data, &data.sig_data[j].R.data, &it->second[j].data));
            }
        }
    }
    _signing_persistency.delete_commitments(txid); // re-enables store_commitments(txid, ...) in decommit_r

    Rs.reserve(data.sig_data.size());
    for (size_t i = 0; i < data.sig_data.size(); ++i)
        Rs.push_back(data.sig_data[i].R);          // exposes the mutated R'_j to peers
    _signing_persistency.store_signing_data(txid, data, true);
```

Contrast `eddsa_online_signing_service.cpp:170, 207, 395`, which keeps `_commitments[txid]` stored until the session is deleted, so `store_commitments` cannot be re-entered.

**3. `decommit_r` binds the caller's commitment to the mutated value.** `L219-229`:

```cpp
    for (size_t i = 0; i < data.sig_data.size(); ++i)
    {
        if (!verify_commit_to_r(my_commit->second[i], txid, i + data.start_index, my_id, data.sig_data[i].R.data))
        {
            LOG_ERROR("Failed to verify my commitment to block %lu", i);
            throw_cosigner_exception(cosigner_exception::INVALID_PARAMETERS);
        }
        Rs.push_back(data.sig_data[i].R);
    }

    _signing_persistency.store_commitments(txid, commitments);
```

`commit_to_r(txid, index, player_id, R) = SHA256(txid || uint32(index) || uint64(player_id) || R)` (`asymmetric_eddsa_cosigner.cpp:57-68`) uses no secret salt. Any peer that received `R'_j = R_{A,j} + R_{B1,j}` from `broadcast_r` #1 can compute `commit_to_r(txid, j, honest_A, R'_j)`. On `decommit_r` #2, `L221` passes against the mutated `data.sig_data[j].R == R'_j`, and `L229` passes because `L292` just erased the record. On `broadcast_r` #2, `L280` passes and `L288` adds the post-reveal offset `R_{B2,j}^{(b_j)}` onto `data.sig_data[j].R`, while `data.sig_data[j].k` (`k_{A,j}`) is untouched.

The repository's own test suite asserts back-to-back replays fail (`decommit_r` → `decommit_r` at `test/cosigner/eddsa_offline_test.cpp:334`, `broadcast_r` → `broadcast_r` at `:346`). It never tests `decommit_r` **after** `broadcast_r`. Both back-to-back probes still fail in every PoC run; only the cross-round order is unguarded.

## 3. Attack path

One 253-block signing transaction (`253 <= MAX_BLOCKS_TO_SIGN = 1000`, `include/cosigner/mpc_globals.h:10`). `A = 11` is the honest server; `B = 12` and client `C = 12345678` are malicious, in a 3-of-3 quorum.

1. `A`'s policy hook approves 253 benign blocks on `m/44/501/0/0/0`.
2. `decommit_r` #1 reveals `R_{A,0..252}`. `broadcast_r` #1 stores `R'_j = R_{A,j} + R_{B1,j}`, returns `R'_j`, and deletes `_commitments[txid]` (`L292`). Back-to-back `decommit_r`/`broadcast_r` probes are rejected.
3. Offline, the coalition solves the ROS relation over 253 sessions: `rho_j = 2^j·(c_{j,1} − c_{j,0})^(−1) mod L`, `R* = Σ rho_j·R_{A,j}`, `c* = H(R* || Q* || m*) mod L`, and the 253-bit decomposition `v = (c* − Σ rho_j·c_{j,0}) mod L = Σ b_j·2^j`, so `Σ rho_j·c_{j,b_j} ≡ c* (mod L)`.
4. `decommit_r` #2, with forged public commitments `commit_to_r(txid, j, A, R'_j)` and `commit_to_r(txid, j, B, R_{B2,j}^{(b_j)})`, is accepted. `broadcast_r` #2 injects `R_{B2,j}^{(b_j)}` into `data.sig_data[j].R`; `k_{A,j}` is unchanged.
5. A single `broadcast_si` consumes slots `0..252` once and returns `s_{A,j}`. Stripping the client's contribution and `c_{j,b_j}·delta_j` yields `s̃_{A,j} = k_{A,j} + c_{j,b_j}·x_A (mod L)`.
6. The coalition assembles `s* = Σ rho_j·s̃_{A,j} + c*·(x_B + x_C + Delta*) (mod L)`. `(R*, s*)` verifies under `Q*` on the unapproved `m*`, while `A` validates all 253 approved blocks and finalizes normally.

## 4. Impact

- **0 aborts, one transaction, sub-millisecond solver.** Recorded run 1: ROS solve in 487 ms, 7 library calls on the honest party, 253 slots consumed once, 0 exceptions, 0 `ERROR`/`FATAL` lines, session finalized.
- **Any address under the key.** The forged signature verifies under the approved account (`m/44/501/0/0/0`), the **master root key** with an empty path, and a **never-approved** account (`m/44/501/7/0/0`). The per-address BIP-32 tweak `Delta*` is computable from the master public key and chain code, which every signing party holds, so the attacker can enumerate accounts and forge for the richest.
- **Both challenge variants.** Reproduced for SHA-512 and `EDDSA_KECCAK` (the latter verified with `mpc-lib`'s own verifier, since OpenSSL has no `EDDSA_KECCAK`).
- **Causal control included.** Run 5 is the identical target and ROS assembly with the re-entry omitted: the signature is **INVALID**, so the re-entry is what causes the forgery.

## 5. Precondition and scope

- **§1.1/§1.4.** An insider coalition of `n − 1` parties (e.g. malicious server + malicious client in a 3-of-3) against one honest server running unmodified stock `mpc-lib`. This is the documented malicious-adversary model, not an unauthenticated outsider.
- **§2.1 persistency.** The PoC runs verbatim against the `CREATE_ONCE` commitments semantics of `test/cosigner/eddsa_offline_test.cpp:127-215`. The one boundary the PoC declares explicitly (run 6): a store that *permanently tombstones* a `txid` after `delete_commitments` blocks the second `store_commitments`. With the repository's own mock, the second store is accepted — the library itself deleted the record, so `CREATE_ONCE` no longer applies.
- **§2.2 (intra-session replay).** The model states that *"the library's own per-session state-machine handles intra-session replay in conjunction with §2.1"*. This finding is exactly that state machine failing: it rejects the same call twice in a row but accepts the round being replayed after the next round ran.
- **§3/§6.** Canonical prime-order Ed25519 points only; no small-order or non-canonical encodings are used.

## 6. Proof of Concept

Single self-contained script; it fetches the pinned commit, asserts a clean unmodified tree, builds the stock library, and runs six experiments:

```bash
bash poc_f19_asym_eddsa_reentry_ros_forgery.sh
```

| Run | Experiment | Signature on the unapproved message | Aborts on the honest server |
|---|---|---|---|
| 1 | Attack: approved account `m/44/501/0/0/0` | VALID (OpenSSL and mpc-lib) | 0 |
| 2 | Attack: master key (empty path) | VALID (OpenSSL and mpc-lib) | 0 |
| 3 | Attack: never-approved account `m/44/501/7/0/0` | VALID (OpenSSL and mpc-lib) | 0 |
| 4 | Attack: `EDDSA_KECCAK` variant | VALID (mpc-lib verifier) | 0 |
| 5 | Control: run 1 without the re-entry | INVALID | 0 |
| 6 | Precondition: permanent-tombstone store | blocked by the store | 0 |

Run 1, verbatim (fresh keys each run):

```text
      R2 decommit_r  #1                             ok   A reveals all 253 nonces R_A,j = k_A,j * G
      probe: decommit_r again, back-to-back         REJECTED  (Invalid transaction id)
      R3 broadcast_r #1                             ok   A stores R'_j = R_A,j + R_B1,j
          -> after broadcast_r, A's stored commitments for this txid: DELETED (L292 delete_commitments); signing data still alive: yes
      probe: broadcast_r again, back-to-back        REJECTED  (Invalid transaction id)
      adversary offline: ROS over 253 sessions in 487.421 ms;  sum_j rho_j * c_j == c* (mod L): yes
      R2 decommit_r  #2  (AFTER broadcast_r)        ok   <== STATE-MACHINE RE-ENTRY ACCEPTED for the same txid
      R3 broadcast_r #2                             ok   <== post-reveal nonce offsets added to A's stored R
      R4 broadcast_si  (the only call)              ok   253 presigning slots consumed exactly once
      R5 get_eddsa_signature                        ok   library logged "Signature validated" for 253 blocks
    [PASS] run 1: honest party: 0 exceptions and 0 ERROR/FATAL library log lines over the whole run (7 calls)
    [PASS] run 1: FORGERY: valid RFC 8032 Ed25519 signature on the unapproved message — OpenSSL EVP_DigestVerify
    [PASS] run 1: FORGERY: signature accepted by mpc-lib's ed25519_verify (same signature)
    [PASS] run 1: the forged (message, path) is NOT something the honest party approved (its policy REJECTS it)
```

Summary:

```text
   59 checks, 0 failed, 11.1 s total
   run 5   CONTROL: run 1's target and the identical ROS assembly, but WITHOUT the re-entry  INVALID    INVALID    0
   run 6   PRECONDITION: the same re-entry against a store that PERMANENTLY refuses a second commitments store for a txid  blocked    blocked    re-entry refused by the store
```

## 7. Suggested fix

Add a strict monotonic phase to the signing metadata and enforce it in every method. In `include/cosigner/asymmetric_eddsa_cosigner_server.h`:

```cpp
enum class asymmetric_eddsa_signing_phase : uint8_t
{
    INIT = 0,
    COMMITMENTS_STORED = 1,
    R_BROADCASTED = 2,
    SI_BROADCASTED = 3
};

struct asymmetric_eddsa_signing_metadata : public eddsa_signing_metadata
{
    uint32_t start_index;
    asymmetric_eddsa_signing_phase phase = asymmetric_eddsa_signing_phase::INIT;
};
```

In `asymmetric_eddsa_cosigner_server.cpp`:

- `eddsa_sign_offline`: set `info.phase = (metadata.n == 2) ? R_BROADCASTED : INIT;` before persisting.
- `decommit_r`: require `data.phase == INIT` (else `INVALID_TRANSACTION`); set `COMMITMENTS_STORED` and persist before returning `Rs`.
- `broadcast_r`: require `COMMITMENTS_STORED`; set `R_BROADCASTED` when persisting at `L297`.
- `broadcast_si`: require `R_BROADCASTED`; cleanse `data.sig_data[i].k` immediately after `L389`; set `SI_BROADCASTED` when persisting at `L425`.
- `get_eddsa_signature`: require `SI_BROADCASTED`.

Add a regression test to `test/cosigner/eddsa_offline_test.cpp` asserting that `decommit_r` after `broadcast_r` throws `cosigner_exception::INVALID_TRANSACTION`.

## 8. Status

Validated by the Fireblocks program and closed as a duplicate of an earlier report on the same missing phase guard. Published here for the record because the end-to-end ROS construction and the 0-abort impact were not part of the duplicate's scope.
