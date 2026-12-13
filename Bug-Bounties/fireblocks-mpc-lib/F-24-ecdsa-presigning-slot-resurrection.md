# F-24: A block that fails mid-batch in `store_presigning_data` leaves the earlier blocks published and the temporary presigning data alive, so a retry republishes an already-consumed slot with the same nonce — one abort and two ordinary signatures recover the full ECDSA private key

**Finding ID:** F-24 — non-atomic partial commit / presigning-slot resurrection in CMP ECDSA offline signing.
**Severity:** **Critical** (P1). Fireblocks program rubric: *"Obtaining the key/rogue signature by causing fewer than 1000 failures/aborts."* One abort is used. `SECURITY-MODEL.md` §5.1, direct break of §1.2.1 (long-term key secrecy) and §1.2.2 (unforgeability).
**Target:** `fireblocks/mpc-lib` @ `00ae08b7f1bdbb887aedece384aca2f942aae432` — `src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp:241-288`, `include/cosigner/cmp_ecdsa_offline_signing_service.h:28`, `src/common/cosigner/cmp_ecdsa_signing_service.cpp:225-267`.
**Status:** Submitted to the Fireblocks Bugcrowd program as P1. Reproduced end to end on all three supported ECDSA curves and on both the legacy signing path (`protocol_version 7`) and the current `MPC_PROTOCOL_VERSION = 13`.
**PoC:** [`poc/poc_f24_presigning_slot_resurrection.sh`](poc/poc_f24_presigning_slot_resurrection.sh) — 1,767 lines, 87,616 bytes, sha256 `fcb42359368e9220670ee1c7e46a6c321cc8f773b0b0b9e3ffa6895ec1380dff`. Exit `0` = every check passed; the last full run was **167/167 checks, 0 failed**, with the source checkout unmodified before and after.

## 1. Summary

`cmp_ecdsa_offline_signing_service::store_presigning_data` walks a batch of presigning blocks and, for each block, publishes the validated tuple `{k, chi, R}` straight into the live presigning pool — *inside* the loop, *before* the rest of the batch has been validated and *before* the temporary preprocessing session is deleted. A malicious peer only has to corrupt one later block: block 0 is committed, the later block throws inside `calc_R`, the `delete_preprocessing_data(request_id)` at the end of the function is skipped, and the temporary `(k, chi)` for block 0 survives.

The honest party then signs once from slot 0, which consumes it exactly as the persistency contract requires. When the attacker retries the same `request_id` with valid deltas, the library reloads the surviving temporary `(k, chi)`, recomputes the identical `R`, and writes it back into the now-empty slot. A second signature on a different message therefore reuses the same nonce, and the two signatures give the full master ECDSA private key:

```text
v_1 ≡ k · (m'_1 + r'_1 · x)   (mod q)
v_2 ≡ k · (m'_2 + r'_2 · x)   (mod q)
x   ≡ (m'_1·v_2 − m'_2·v_1) · (v_1·r'_2 − v_2·r'_1)^(−1)   (mod q)
```

The result is a full key extraction after **one abort** — not a timing race, not an integrator bug, and not dependent on overwriting a live slot: the PoC asserts that writes into a *live* slot are rejected and that the attack only needs the slot to be *empty*, which the honest party made it by signing.

## 2. Root cause (verified verbatim at `00ae08b7`)

`src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp:272-284`:

```cpp
    std::string uuid = metadata.key_id + request_id;
    for (size_t i = 0; i < metadata.count; i++)
    {
        ecdsa_preprocessing_data data;
        _preprocessing_persistency.load_preprocessing_data(request_id, metadata.start_index + i, data);

        elliptic_curve_point R;
        calc_R(data, R, algebra, my_id, uuid, key_md, deltas, i);
        cmp_signature_preprocessed_data sig_data = {data.k, data.chi, R};
        _preprocessing_persistency.store_preprocessed_data(metadata.key_id, metadata.start_index + i, sig_data);
    }

    _preprocessing_persistency.delete_preprocessing_data(request_id);
```

Four properties combine:

1. **Publish-before-validate (`L281`).** `store_preprocessed_data` is called for block `i` while blocks `i+1 … count-1` are still unvalidated. There is no staging vector and no rollback.
2. **The failure happens inside the loop.** `calc_R` (`cmp_ecdsa_signing_service.cpp:225-267`) verifies the peer's DDH proof and throws on mismatch (`L247-251`, `ZKP` status), on a malformed proof length (`L235-239`), or if `g^delta != DELTA` (`L258-263`). Any of these aborts the right after earlier blocks were published.
3. **Delete only after the loop (`L284`).** The `delete_preprocessing_data(request_id)` that would destroy `(k, chi)` is unreachable once an iteration throws.
4. **The load cannot consume (`include/.../cmp_ecdsa_offline_signing_service.h:28`).**
   ```cpp
   virtual void load_preprocessing_data(const std::string& request_id, uint64_t index, ecdsa_preprocessing_data& data) const = 0;
   ```
   It is `const`: the temporary preprocessing data stays intact across exceptions and retries. `calc_R`'s `data.public_data.clear()` (`cmp_ecdsa_signing_service.cpp:266`) clears a stack copy only.

The key point is that slot 0 is *published and valid* while the request is still open. The trusted-party view is "the batch failed, nothing was stored"; the actual state is "slot 0 is live, and the material to recreate it is still there".

## 3. Attack path

1. A 2-of-2 CMP ECDSA key exists (`A` honest, `B` malicious). Honest `A` runs ordinary offline preprocessing for a batch of `count = 2` under `request_id`.
2. `B` sends `deltas_bad`: block 0 genuine, block 1 with a corrupted `DELTA`. `A`'s `store_presigning_data` publishes block 0 at `L281`, then `calc_R` fails on block 1 and throws. `delete_preprocessing_data(request_id)` at `L284` never runs.
3. `A` signs `msg_1` at `preprocessed_data_index = 0`. `load_preprocessed_data` atomically loads **and deletes** the slot, so the single-use contract is honoured; slot 0 is now empty.
4. `B` retries `store_presigning_data` on the **same** `request_id` with valid deltas. `A` reloads the surviving `(k_0, chi_0)`, recomputes the identical `R_0`, writes `{k_0, chi_0, R_0}` into the now-empty slot 0, finishes block 1, and deletes the request.
5. `A` signs `msg_2 != msg_1` from slot 0. The aggregate nonce `k` and the base point `R_0` are identical to step 3.
6. `B` recovers `x` from the two signatures and forges a signature on an unapproved `msg_3` entirely offline.

Two version-specific observations, both reproduced:

- **Legacy `protocol_version 7`:** the two signatures carry the *same* `r` — textbook nonce reuse.
- **Current `MPC_PROTOCOL_VERSION = 13` (`MPC_RAND_R_VERSION`):** `ecdsa_sign` derives `R' = hram · R`, so `r` differs per message. Recovery uses the per-message relation `v_j = c_j · h_j · s_j (mod q)` and still yields the same full private key. The PoC takes `R` from the malicious peer's own copy (asserted equal to `A`'s), never from the victim's store.

## 4. Impact

- **Full master ECDSA private key recovery after 1 abort.** Not a share: the complete `x`, verified as `recovered == share_a + share_b (mod q)` and `x·G == public_key`.
- **All three curves:** `ECDSA_SECP256K1` (Bitcoin, Ethereum and all EVM chains), `ECDSA_SECP256R1` (P-256) and `ECDSA_STARK` (StarkNet/StarkEx), each run under both protocol versions.
- **Offline forgery on arbitrary messages.** The PoC signs a third message the honest party's policy never approved and verifies it independently (OpenSSL `ECDSA_do_verify` on secp256k1/secp256r1; the library's own verifier on Stark, where OpenSSL's `bits2int` would check a different digest).
- **Every derived account.** Recovering the master key compromises every BIP-32/44 child under it, so the blast radius is all funds on all derived addresses, not one session.

## 5. Scope: `SECURITY-MODEL.md`

- **§2.1 (persistency contract) is not violated by the attacker.** The PoC's store for `A` is *stricter* than the repository mock: it atomically loads-and-deletes presigning slots and **refuses writes into a live slot**. The attack does not overwrite anything — it relies on the slot having been consumed and then being repopulated.
- **§3.3 (in-scope clause).** The value is resurrected through the library's own state machine: `store_presigning_data` republishes `(k, chi, R)` from temporary data the library itself failed to delete. This is precisely *"a library-internal state-machine path that resurrects an already-consumed value through the library's own code"*.
- **§1.1/§1.4 (malicious adapter).** One malicious peer against one honest co-signer running unmodified stock `mpc-lib`; no transport, no host or storage assumption beyond the documented persistency contract.

## 6. Proof of Concept

The PoC is a single self-contained shell script. It fetches `fireblocks/mpc-lib` at `00ae08b7`, asserts the checkout is exactly that commit with a clean working tree, builds the **unmodified** library (its own `add_subdirectory`), compiles the embedded C++ PoC against it, and runs. No key, nonce, proof, message or ID is hardcoded: a genuine 2-of-2 CMP keygen (`cmp_setup_service`, rounds 1–5) and genuine preprocessing (`start` → `offline_mta_response` → `offline_mta_verify`) run at runtime on each curve.

```bash
bash poc_f24_presigning_slot_resurrection.sh
```

Per curve the PoC runs: the legacy attack (`protocol_version 7`), the randomised-`R` attack (`protocol_version 13`), and a control that runs the identical flow **without** the mid-batch failure.

Key lines from the last full run (secp256k1, legacy attack; keys are generated fresh each run, so values differ between runs):

```text
[PASS] A.store_presigning_data() threw on block 1 (partial commit): code=1 "Internal error has occurred"
[PASS] partial commit: A's slot 0 is LIVE, slot 1 is not published
[PASS] temporary preprocessing data for request survives the throw (metadata=1, block0=1, block1=1)
[PASS] A's store rejects a write into the OCCUPIED slot 0 (strict single-use pool; the attack needs no overwrite)
[PASS] first signature on msg_1 verifies under the keygen public key (r=06cc3c143266d0b531ba9561d67afac4667a67094ef935dca3cdb5ea53cc311f)
[PASS] A's slot 0 is consumed by signing msg_1
[PASS] A.store_presigning_data() on the SAME request_id succeeds on retry
[PASS] A's consumed slot 0 was RESURRECTED from the undeleted temporary data
[PASS] resurrected slot carries the identical nonce share k
[PASS] resurrected slot carries the identical R
[PASS] second signature on msg_2 verifies under the keygen public key (r=06cc3c143266d0b531ba9561d67afac4667a67094ef935dca3cdb5ea53cc311f)
[PASS] both signatures use the SAME r (06cc3c143266d0b531ba9561d67afac4667a67094ef935dca3cdb5ea53cc311f) => same nonce
[PASS] RECOVERED KEY == the real private key (sum of both parties' keygen shares)
[PASS] recovered key maps to the keygen public key
[PASS] a THIRD message never approved by the honest party was signed offline with the recovered key; OpenSSL ECDSA_do_verify accepts it
```

Control, same run:

```text
[PASS] CONTROL: the retry of the SAME request_id is rejected (no resurrection)
[PASS] CONTROL: slot 2 stays consumed
[PASS] CONTROL: A cannot sign again from the consumed slot (no second signature)
```

Final line:

```text
 RESULT: 167/167 checks passed - F-24 reproduced: the partial commit resurrects a consumed
         presigning slot and leaks the full ECDSA private key through nonce reuse.
source checkout still unmodified (git status --porcelain is empty)
PoC exit code: 0   (0 = every check passed, 1 = a check failed)
```

## 7. Suggested fix

In `src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp`, compute the whole batch first, destroy the temporary state, and only then publish — with an exception guard so a failure cannot leave temporary data behind:

```cpp
struct preprocessing_cleanup_guard
{
    preprocessing_persistency& persistency;
    const std::string& req_id;
    bool active = true;
    ~preprocessing_cleanup_guard()
    {
        if (active)
        {
            try { persistency.delete_preprocessing_data(req_id); } catch (...) {}
        }
    }
} cleanup_guard{_preprocessing_persistency, request_id};

std::vector<cmp_signature_preprocessed_data> finalized;
finalized.reserve(metadata.count);
std::string uuid = metadata.key_id + request_id;
for (size_t i = 0; i < metadata.count; i++)
{
    ecdsa_preprocessing_data data;
    _preprocessing_persistency.load_preprocessing_data(request_id, metadata.start_index + i, data);

    elliptic_curve_point R;
    calc_R(data, R, algebra, my_id, uuid, key_md, deltas, i);
    finalized.push_back({data.k, data.chi, R});
}

// Delete the temporary preprocessing state BEFORE publishing any live slot,
// so a consumed slot can never be recreated from request_id on failure or retry.
_preprocessing_persistency.delete_preprocessing_data(request_id);
cleanup_guard.active = false;

for (size_t i = 0; i < finalized.size(); i++)
    _preprocessing_persistency.store_preprocessed_data(metadata.key_id, metadata.start_index + i, finalized[i]);
```

Additionally:

1. Validate `start_index + count <= total_count` in `start_ecdsa_signature_preprocessing` so publication cannot fail halfway on out-of-range indices.
2. Reject a `store_presigning_data` call for a `request_id` whose slots have already been published (`store_preprocessing_metadata(..., override = false)`). The request should be single-use at the API level, not only inside the loop.
3. Add a regression test to `test/cosigner/ecdsa_offline_test.cpp`: a batch that fails at block `i >= 1` must publish zero live slots, must delete `request_id`, and a retry must throw `INVALID_TRANSACTION`.

## 8. Status

Submitted to the Fireblocks Bugcrowd program (P1). The library at `00ae08b7` is unaffected by any fix: the PoC asserts an unmodified working tree before and after.
