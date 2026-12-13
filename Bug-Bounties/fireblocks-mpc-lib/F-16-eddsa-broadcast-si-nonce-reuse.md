# F-16: `broadcast_si` has no stage flag and re-persists the spent ephemeral nonce, so for n ≥ 3 the same `txid` can be signed twice with one nonce and an honest server's Ed25519 share falls out of the two signatures

**Finding ID:** F-16 — ephemeral nonce reuse in `asymmetric_eddsa_cosigner_server::broadcast_si`.
**Severity:** **Medium** (P3, as triaged by the Fireblocks program). The mechanics are fully reproduced; the rating reflects the presigning-store behaviour the attack needs (see §3).
**Target:** `fireblocks/mpc-lib` @ `00ae08b7f1bdbb887aedece384aca2f942aae432` — `src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp:302-429`.
**Status:** Triaged **Medium** on Bugcrowd. The spent-nonce persistence part (`L425`) holds against every store policy; the repeated-signing part needs a replenishable presigning pool.
**PoC:** [`poc/f16_asym_eddsa_nonce_reuse_poc.cpp`](poc/f16_asym_eddsa_nonce_reuse_poc.cpp) — 1,603 lines, sha256 `f035fc8e5aa1333f44050e3375dbd77998b1f48a2eceb924dcfbf6f57330b265`. Recorded run: **112 assertions, 0 failed**, 3 of 3 sessions recovered the share.

## 1. Summary

For every signing quorum with `n >= 3`, `broadcast_si` keeps the session alive after it finishes (`final_sig == false`), loads the session **non-destructively**, mutates `data.sig_data[i].R` in place, and writes the session back with the **spent secret nonce `k` still inside it**. Nothing in the session marks the round as done, and `get_eddsa_signature` never reads `k`, so the nonce is stored purely as leftover secret material.

Two `broadcast_si` calls on the same `txid` — with one ordinary preprocessing batch in between — therefore sign two different group commitments with the **same** `k`. Two signatures give the server's long-term share in one linear step:

```text
s1 = hram1 · (x_honest + delta) + k   (mod L)
s2 = hram2 · (x_honest + delta) + k   (mod L)
x_honest = (s1 − s2) · (hram1 − hram2)^(−1) − delta   (mod L)
```

The honest server raises no exception and logs no `ERROR` line; both calls return normally. The PoC uses the stock client and stock servers, with the attacker code doing orchestration only.

## 2. Root cause (verified verbatim at `00ae08b7`)

`src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp`:

**1. Non-destructive load with no stage flag (`L307-308`).**

```cpp
    asymmetric_eddsa_signing_metadata data;
    _signing_persistency.load_signing_data(txid, data);
```

The load must be non-destructive because `n >= 3` sessions have to survive for the final `get_eddsa_signature` round. Unlike `n == 2` (`L422-423`, where `finalize_signing` deletes the session), `asymmetric_eddsa_signing_metadata` (`include/cosigner/asymmetric_eddsa_cosigner_server.h:26-29`) has no field recording that `broadcast_si` already ran.

**2. The only single-use check is the presigning slot (`L366`), and the nonce is re-persisted uncleansed (`L389`, `L416`, `L425`).**

```cpp
        eddsa_commitment commitment;
        _signing_persistency.load_preprocessed_data(data.key_id, data.start_index + i, commitment);
        ...
        throw_cosigner_exception(ed25519_algebra_mul_add(ed25519, &sig.s, &hram, &x, &data.sig_data[i].k.data));
        ...
        else
        {
            throw_cosigner_exception(ed25519_algebra_le_to_be(&sig.s, &sig.s));
            if (my_id == min_signer_id)
                throw_cosigner_exception(ed25519_algebra_add_scalars(ed25519, &sig.s, sig.s, sizeof(ed25519_scalar_t), partial_sigs[i].s, sizeof(ed25519_scalar_t)));
            memcpy(data.sig_data[i].R.data, sig.R, sizeof(ed25519_point_t));
        }
        ...
    if (final_sig)
        finalize_signing(txid, sigs.size());
    else
        _signing_persistency.store_signing_data(txid, data, true);
```

`L416` overwrites the stored `R` with `R_1 = R_servers + R_{C,1}`. A second call with a fresh client commitment `R_{C,2}` computes `R_2 = R_1 + R_{C,2} != R_1`, hence `hram2 != hram1`, while `data.sig_data[i].k` is unchanged. `L425` persists the spent nonce back to storage, and `get_eddsa_signature` (`L431-505`) never reads it, so the secret material outlives the round that used it.

The session is only removed for `n == 2`; for `n >= 3` nothing marks the round complete.

## 3. Precondition

Repeating `broadcast_si` requires the honest server's presigning store to accept a second preprocessing batch into a slot that was already **consumed**, for a pool that already exists. Three store designs block the attack and are checked in the PoC:

- `CREATE_ONCE` (create throws if the key already has a pool) — D1.
- `SINGLE_USE_INDEX` (index already written) — D2.
- no refill at all — D3 (`INVALID_PRESIGNING_INDEX` at `L366`).

A replenishable store — idempotent `create_preprocessed_data` for the same pool size, refuses writes into a live slot, atomic load-and-delete — **passes the bundled `asymmetric_eddsa` test suite unchanged** (189 assertions, same as stock) and is accepted by the PoC's section A. That store is the one the repository's sibling service requires: `cmp_ecdsa_offline_signing_service` calls `create_preprocessed_data` on every batch (`cmp_ecdsa_offline_signing_service.cpp:55`), and `ecdsa_offline_test.cpp` runs eight concurrent batches into one existing pool.

Two corrected claims about the bundled mocks, since the original report got them wrong:

- The EdDSA mock does **not** reject overwriting an occupied slot — it silently overwrites. The rejection at `eddsa_offline_test.cpp:258` comes from `create_preprocessed_data`, not from the write.
- `CREATE_ONCE` does accept a first batch at any `start_index`; it is the *second* batch that is refused, even at a never-used index (PoC D5).

No bundled test in either protocol refills an index that was already consumed, which is why the precondition remains an integrator-contract question and the finding was triaged Medium rather than Critical.

## 4. Attack path

1. `n = 3` key: client `C = 12345678` (attacker), server `11` (honest), server `12` (colluding). Attacker holds `x_C` and `x_B`.
2. Round 1: ordinary preprocessing, `eddsa_sign_offline`, `decommit_r`, `broadcast_r`; the client signs slot 0; the honest server's `broadcast_si` runs. `final_signature == false`. `data.sig_data[0].R` becomes `R_1`; spent `k` stays persisted.
3. Attacker runs an ordinary second preprocessing batch that refills the consumed slot 0 with a fresh client commitment `R_{C,2}`.
4. Round 2 on the **same `txid`**: the client signs with its fresh nonce and calls `broadcast_si` again. The honest server accepts, computes `R_2 = R_1 + R_{C,2}`, and signs with the same `k`.
5. Attacker recovers `x_honest` from `(s1, s2)`. For the smallest-id server it must first strip the client's `s` contribution, which the library itself includes (`L414-415`); the PoC derives `honest_is_min` from the library's own `send_to` output rather than assuming an id ordering.
6. Recovered share + the attacker's two shares reconstruct the master key (`x·B == master public key`), and a forged signature under the derived key verifies with OpenSSL.

## 5. Impact

- **Honest server's long-term Ed25519 share extracted with 0 aborts and 0 `ERROR` lines**, in two calls per victim, ~9 ms per session.
- **Full master key when all servers are covered.** The PoC's `n = 4` case (`B6`) compromises both honest servers `12` and `13`, one session each, and reconstructs the 4-of-4 master key.
- **Works across configurations:** both `min_signer_id` and non-`min_signer_id` honest servers, SHA-512 and `EDDSA_KECCAK`, derived BIP-32 paths and the empty/master path.
- **Spent nonce leakage is store-independent.** `D1` and `D2` assert that the non-zero `k` is still in the data handed to `store_signing_data` after `broadcast_si` under `CREATE_ONCE` and `SINGLE_USE_INDEX`; with read access to that store, one call plus the retained nonce already gives the share (`x = (s1 − k)/hram1 − delta`). `SECURITY-MODEL.md` §5.3 rates "sensitive-data memory persistency without a demonstrated disclosure primitive" as P3, which is consistent with the triage.

## 6. Proof of Concept

Built against a Release `libcosigner` (the header in the file gives both the Linux and macOS link lines):

```bash
c++ -std=c++17 -O2 -DNDEBUG f16_asym_eddsa_nonce_reuse_poc.cpp \
    -I include -I build-release/src/common -L build-release/src/common -lcosigner \
    $(pkg-config --cflags --libs openssl) -o f16_poc
LD_LIBRARY_PATH=$PWD/build-release/src/common ./f16_poc      # Linux
DYLD_LIBRARY_PATH=$PWD/build-release/src/common ./f16_poc    # macOS
```

Sections: A (the replenishable store as an ordinary pool, including every replay assertion of the bundled EdDSA test: `L258, 304, 334, 346, 354, 368, 390`), B (end-to-end 0-abort recovery in five configurations plus `n = 4`), C (spent-nonce persistence), D (the store-policy controls), E (repeatability).

Key lines:

```text
    [ ok ] round 1: batch, offline, decommit, broadcast_r, client s, honest broadcast_si all accepted   --  batch ok, session ok, client ok, colluding ok, honest ok
    [ ok ] n > 2: the session stays open after broadcast_si (final_signature == false)  --  n = 3, final = 0
    [ ok ] C: after broadcast_si the spent nonce is still in the data the library handed to store_signing_data  --  k (little endian) = a8e68b0fa837b4a5e4b49c3bc561b89778e340a95c09964c6447f440c3a24f0f
    [ ok ] between the rounds: an ordinary second preprocessing batch lands in the consumed slot  --  client ok, honest ok
    [ ok ] round 2: client signs the same request with a fresh nonce, honest broadcast_si accepted on the SAME txid  --  client ok, honest ok, 0 exception(s) on the honest server, 0 ERROR-level log line(s)
    [ ok ] the two calls used one nonce with two different R (hram1 != hram2)
    [ ok ] x_honest = (s1 - s2) / (hram1 - hram2) - delta  equals the honest server's stored long-term share  --  recovered 0DF5841B2D428E6E..., stored 0DF5841B2D428E6E...
    [ ok ] recovered share + the 2 shares the attacker own = the master private key (x * B == master public key)
    [ ok ] forged signature under the derived key verifies  --  OpenSSL EVP_DigestVerify (SHA-512), message "authorised by nobody: forged with the key recovered from the honest server"
```

Totals:

```text
 112 assertions, 0 failed; attacks reproduced: 7
 the honest server's Ed25519 share was recovered from two broadcast_si calls, 0 aborts,
 with a presigning store that accepts a new batch for an existing pool
```

## 7. Suggested fix

1. **Add a stage flag to `asymmetric_eddsa_signing_metadata`** (e.g. `bool si_broadcasted = false;`). Reject `broadcast_si` if it is already `true` (`INVALID_TRANSACTION`), set it before `store_signing_data` at `L425`, and require it in `get_eddsa_signature`.
2. **Cleanse the spent nonce immediately after it is used** (`L389`):

   ```cpp
   throw_cosigner_exception(ed25519_algebra_mul_add(ed25519, &sig.s, &hram, &x, &data.sig_data[i].k.data));
   OPENSSL_cleanse(data.sig_data[i].k.data, sizeof(data.sig_data[i].k.data));
   ```

   This is correct regardless of the store policy and closes the persistence half of the finding on its own.
3. **Document the presigning-store requirement.** If refilling a consumed index is not a supported integration, the persistency contract should say so explicitly, because the sibling ECDSA service depends on multi-batch pools and the bundled mocks differ from each other.

## 8. Status

Triaged **Medium** (P3) by the Fireblocks program. Published with the precondition stated plainly: the nonce-reuse forgery needs a replenishable presigning pool, while the spent-nonce persistence at `L425` is unconditional.
