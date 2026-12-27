/* CTAP 2.0 and 2.1 authenticator commands. */

#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "ctap2.h"
#include "device_state.h"
#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/sha256.h"
#include "wolfssl/wolfcrypt/hmac.h"
#include "wolfssl/wolfcrypt/ecc.h"
#include "wolfssl/wolfcrypt/asn.h"
#include "wolfssl/wolfcrypt/random.h"
#include "wolfssl/wolfcrypt/kdf.h"
#include "att.h"
#include "pins.h"
#include "flash_rt.h"
#include "pico/stdlib.h"
#include "hardware/gpio.h"
#include "hardware/flash.h"
#include "wolfssl/wolfcrypt/aes.h"
#include "fdo.h"
#include "indicator.h"
#include "cred_alg.h"
#include <stddef.h>
#include "cred_store.h"
#include "puf_sram.h"
#include "wolfssl/wolfcrypt/puf.h"
#include "wolfcose/wolfcose.h"

extern void ForceZero(void* mem, word32 len);

/* CTAP status codes used by this authenticator. */
#define CTAP2_ERR_SUCCESS                   0x00
#define CTAP2_ERR_INVALID_COMMAND           0x01
#define CTAP2_ERR_INVALID_PARAMETER         0x02
#define CTAP2_ERR_INVALID_LENGTH            0x03
#define CTAP2_ERR_INVALID_CBOR              0x12
#define CTAP2_ERR_MISSING_PARAMETER         0x14
#define CTAP2_ERR_CREDENTIAL_EXCLUDED       0x19
#define CTAP2_ERR_UNSUPPORTED_ALGORITHM     0x26
#define CTAP2_ERR_KEY_STORE_FULL            0x28
#define CTAP2_ERR_UNSUPPORTED_OPTION        0x2B
#define CTAP2_ERR_INVALID_OPTION            0x2C
#define CTAP2_ERR_NO_CREDENTIALS            0x2E
#define CTAP2_ERR_USER_ACTION_TIMEOUT       0x2F
#define CTAP2_ERR_NOT_ALLOWED               0x30
#define CTAP2_ERR_PIN_INVALID               0x31
#define CTAP2_ERR_PIN_BLOCKED               0x32
#define CTAP2_ERR_PIN_AUTH_INVALID          0x33
#define CTAP2_ERR_PIN_AUTH_BLOCKED          0x34
#define CTAP2_ERR_PIN_NOT_SET               0x35
#define CTAP2_ERR_PIN_REQUIRED              0x36
#define CTAP2_ERR_PIN_POLICY_VIOLATION      0x37
#define CTAP2_ERR_INVALID_SUBCOMMAND        0x3E
#define CTAP2_ERR_UNAUTHORIZED_PERMISSION   0x40
#define CTAP2_ERR_OTHER                     0x7F

#define CTAP2_CMD_MAKE_CREDENTIAL    0x01
#define CTAP2_CMD_GET_ASSERTION      0x02
#define CTAP2_CMD_GET_INFO           0x04
#define CTAP2_CMD_CLIENT_PIN         0x06
#define CTAP2_CMD_RESET              0x07
#define CTAP2_CMD_CREDENTIAL_MGMT    0x0A
#define CTAP2_CMD_SELECTION          0x0B

#define ECC_SZ    32
#define HASH_SZ   32
#define NONCE_SZ  32
#define SIGMAX_SZ 75

#define COSE_ALG_ES256 -7
#define COSE_ALG_ECDH_ES_HKDF256 -25

/* Two sectors, written alternately. A single sector must be erased before it
 * can be reprogrammed, and that erase-then-program window is not atomic: a
 * power cut inside it used to leave no magic at all, which pin_state_load()
 * reads as "no PIN configured". That fails OPEN -- PIN protection silently
 * disappears -- and a hostile USB power source can retry the cut at will.
 * Alternating sectors means the previous good copy survives any interruption.
 */
#define FLASH_PIN_A_OFF    0x73000
#define FLASH_PIN_B_OFF    0x76000
#define FLASH_PIN_MAGIC    0x50494E21 /* 'PIN!' */
#define PIN_MAX_RETRIES    8

/* Credential ID: flags and algorithm (1 byte) || nonce(32) || tag(32).
 *
 * The ID carries the algorithm and the nonce used to derive the key.
 * The tag is a MAC over both and the flags under the device master
 * secret, so an attacker can neither forge a credential for another relying
 * party nor rewrite the algorithm byte to force a downgrade to the weakest
 * one on offer. It is also checked before any key derivation runs, so a
 * bogus ID costs a HMAC rather than an ML-DSA keygen.
 */
#define CRED_ID_LEN CRED_ID_LEN_MAX
#define CRED_LIST_MAX 8
/* The high bit is authenticated along with the algorithm. Older credentials
 * must keep returning their original hmac-secret output after an upgrade. */
#define CRED_HMAC_UV_SEPARATE 0x80


/* CBOR (RFC 8949) encoding and decoding is provided by wolfCOSE. The helpers
 * below add only what wolfCOSE deliberately leaves to the caller: bounding
 * decoded lengths and counts to what this authenticator accepts. wolfCOSE
 * returns WOLFCOSE_SUCCESS (0) or a negative error code, which matches the
 * 0/-1 convention used throughout this file.
 */

static int cbor_put_text(WOLFCOSE_CBOR_CTX *c, const char *s)
{
    return wc_CBOR_EncodeTstr(c, (const uint8_t *)s, strlen(s));
}

static int cbor_put_bool(WOLFCOSE_CBOR_CTX *c, bool v)
{
    return v ? wc_CBOR_EncodeTrue(c) : wc_CBOR_EncodeFalse(c);
}

/* Read a byte string, rejecting anything that does not fit a uint16_t length.
 * Every bstr this authenticator accepts is far below that bound.
 */
static int cbor_read_bytes(WOLFCOSE_CBOR_CTX *c, const uint8_t **out,
                           uint32_t *out_len)
{
    const uint8_t *d;
    size_t dlen;
    if (wc_CBOR_DecodeBstr(c, &d, &dlen) != WOLFCOSE_SUCCESS)
        return -1;
    if (dlen > UINT16_MAX)
        return -1;
    *out = d;
    *out_len = (uint32_t)dlen;
    return 0;
}

static int cbor_read_text(WOLFCOSE_CBOR_CTX *c, const uint8_t **out,
                          uint32_t *out_len)
{
    const uint8_t *d;
    size_t dlen;
    if (wc_CBOR_DecodeTstr(c, &d, &dlen) != WOLFCOSE_SUCCESS)
        return -1;
    if (dlen > UINT16_MAX)
        return -1;
    *out = d;
    *out_len = (uint32_t)dlen;
    return 0;
}

/* Read a definite-length map header, bounding the entry count so a malformed
 * request cannot spin the per-entry loops.
 */
static int cbor_read_map(WOLFCOSE_CBOR_CTX *c, uint32_t *items)
{
    size_t count;
    if (wc_CBOR_DecodeMapStart(c, &count) != WOLFCOSE_SUCCESS)
        return -1;
    if (count > c->bufSz)
        return -1;
    *items = (uint32_t)count;
    return 0;
}

static int cbor_read_array(WOLFCOSE_CBOR_CTX *c, uint32_t *items)
{
    size_t count;
    if (wc_CBOR_DecodeArrayStart(c, &count) != WOLFCOSE_SUCCESS)
        return -1;
    if (count > c->bufSz)
        return -1;
    *items = (uint32_t)count;
    return 0;
}

static int write_error(uint8_t code, uint8_t *reply, uint16_t *reply_len)
{
    reply[0] = code;
    *reply_len = 1;
    return 0;
}

/* --- Crypto/credential helpers --- */
/* Constant-time equality for anything an attacker can iterate against: PIN
 * hashes, pinAuth and hmac-secret MACs, and credential tags. A plain memcmp
 * returns early on the first differing byte, which leaks how much of a guess
 * was correct and turns an exhaustive search into a per-byte one.
 */
static int ct_memeq(const uint8_t *a, const uint8_t *b, uint16_t len)
{
    uint8_t diff = 0;
    uint16_t i;
    for (i = 0; i < len; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

struct pin_state {
    uint32_t magic;
    uint32_t seq;          /* higher wins; distinguishes the two copies */
    uint8_t pin_hash[HASH_SZ];
    uint8_t retries;
    uint8_t reserved[3];
    uint8_t check[8];      /* truncated SHA-256, detects a torn write */
};

static struct pin_state pin_store;
static bool pin_loaded = false;
/* Offset the live copy came from; the next save goes to the other one. */
static uint32_t pin_cur_off = FLASH_PIN_A_OFF;
#define PIN_AUTH_MAX_FAILS 3
#define PIN_PERMISSION_MC  0x01
#define PIN_PERMISSION_GA  0x02
#define PIN_PERMISSION_CM  0x04
#define PIN_USB_TIMEOUT_US 30000000ULL

static struct {
    uint8_t value[32];
    uint8_t rp_hash[HASH_SZ];
    uint64_t expires;
    uint8_t protocol;
    uint8_t permissions;
    uint8_t failures;
    uint8_t next_rp; /* Zero unless a management enumeration is in progress. */
    bool bound;
} token;
static uint8_t pin_mismatches; /* three consecutive failures require power cycling */

static struct agreement {
    ecc_key key;
    bool valid;
} agreements[2];

void ctap2_cancel_enumeration(void)
{
    token.next_rp = 0;
}

static void pin_clear_token(void)
{
    ForceZero(&token, sizeof(token));
}

static void pin_clear_agreement(unsigned protocol)
{
    struct agreement *a = &agreements[protocol - 1];
    if (a->valid)
        wc_ecc_free(&a->key);
    ForceZero(a, sizeof(*a));
}

static void pin_state_reset(void)
{
    ForceZero(&pin_store, sizeof(pin_store));
    pin_loaded = false;
    pin_mismatches = 0;
    pin_clear_token();
    pin_clear_agreement(1);
    pin_clear_agreement(2);
    fidelio_flash_erase(FLASH_PIN_A_OFF, FLASH_SECTOR_SIZE);
    fidelio_flash_erase(FLASH_PIN_B_OFF, FLASH_SECTOR_SIZE);
    pin_cur_off = FLASH_PIN_B_OFF;
}

/* Integrity marker over everything preceding it, so a half-programmed copy is
 * rejected rather than believed. It is not a forgery defence: an attacker who
 * can rewrite flash can recompute it. It only has to catch torn writes.
 */
static void pin_state_check(const struct pin_state *st, uint8_t *out)
{
    uint8_t digest[HASH_SZ];
    wc_Sha256Hash((const byte *)st, offsetof(struct pin_state, check), digest);
    memcpy(out, digest, 8);
    ForceZero(digest, sizeof(digest));
}

static bool pin_state_valid(const struct pin_state *st)
{
    uint8_t want[8];
    if (st->magic != FLASH_PIN_MAGIC)
        return false;
    pin_state_check(st, want);
    return memcmp(want, st->check, 8) == 0;
}

static void pin_state_load(void)
{
    const struct pin_state *a = (const struct pin_state *)(XIP_BASE + FLASH_PIN_A_OFF);
    const struct pin_state *b = (const struct pin_state *)(XIP_BASE + FLASH_PIN_B_OFF);
    bool va, vb;

    if (pin_loaded)
        return;
    va = pin_state_valid(a);
    vb = pin_state_valid(b);

    if (va && (!vb || (int32_t)(a->seq - b->seq) > 0)) {
        memcpy(&pin_store, a, sizeof(pin_store));
        pin_cur_off = FLASH_PIN_A_OFF;
    } else if (vb) {
        memcpy(&pin_store, b, sizeof(pin_store));
        pin_cur_off = FLASH_PIN_B_OFF;
    } else {
        memset(&pin_store, 0, sizeof(pin_store));
        pin_store.retries = PIN_MAX_RETRIES;
        pin_cur_off = FLASH_PIN_B_OFF; /* so the first save lands in A */
    }
    pin_loaded = true;
}

static void pin_state_save(void)
{
    uint32_t target = (pin_cur_off == FLASH_PIN_A_OFF) ? FLASH_PIN_B_OFF
                                                       : FLASH_PIN_A_OFF;
    pin_store.magic = FLASH_PIN_MAGIC;
    pin_store.seq++;
    pin_state_check(&pin_store, pin_store.check);
    fidelio_flash_erase(target, FLASH_SECTOR_SIZE);
    fidelio_flash_program(target, (const uint8_t *)&pin_store, sizeof(pin_store));
    pin_cur_off = target;
}

static bool pin_protocol_supported(uint64_t protocol)
{
    return protocol == 1 || protocol == 2;
}

static unsigned pin_iv_len(unsigned protocol)
{
    return protocol == 2 ? 16 : 0;
}

static unsigned pin_auth_len(unsigned protocol)
{
    return protocol == 2 ? HASH_SZ : 16;
}

/* CTAP 2.1 section 6.5. Keep separate agreement keys for each protocol.
 * Repeated getKeyAgreement calls (including hmac-secret) may overlap. */
static int pin_generate_agreement_key(unsigned protocol, WC_RNG *rng)
{
    struct agreement *a = &agreements[protocol - 1];
    if (a->valid)
        return 0;
    if (wc_ecc_init(&a->key) != 0)
        return -1;
    if (wc_ecc_make_key_ex(rng, ECC_SZ, &a->key, ECC_SECP256R1) != 0) {
        wc_ecc_free(&a->key);
        ForceZero(a, sizeof(*a));
        return -1;
    }
    a->valid = true;
    return 0;
}

struct pin_keys {
    uint8_t mac[HASH_SZ];
    uint8_t aes[HASH_SZ];
};

static int pin_shared_secret(unsigned protocol, const uint8_t *peer_x,
                             const uint8_t *peer_y, struct pin_keys *keys)
{
    static const byte salt[HASH_SZ] = {0};
    static const byte mac_info[] = "CTAP2 HMAC key";
    static const byte aes_info[] = "CTAP2 AES key";
    ecc_key peer;
    uint8_t z[ECC_SZ];
    word32 len = sizeof(z);
    int ret = -1;

    if (!pin_protocol_supported(protocol) || !agreements[protocol - 1].valid ||
        wc_ecc_init(&peer) != 0)
        return -1;
    /* parse_cose_pubkey has already validated this point. */
    if (wc_ecc_import_unsigned(&peer, peer_x, peer_y, NULL, ECC_SECP256R1) == 0 &&
        wc_ecc_shared_secret(&agreements[protocol - 1].key, &peer, z, &len) == 0 &&
        len == ECC_SZ) {
        if (protocol == 1) {
            ret = wc_Sha256Hash(z, len, keys->mac);
            if (ret == 0)
                memcpy(keys->aes, keys->mac, HASH_SZ);
        } else {
            ret = wc_HKDF(WC_SHA256, z, len, salt, sizeof(salt), mac_info,
                          sizeof(mac_info) - 1, keys->mac, HASH_SZ);
            if (ret == 0)
                ret = wc_HKDF(WC_SHA256, z, len, salt, sizeof(salt), aes_info,
                              sizeof(aes_info) - 1, keys->aes, HASH_SZ);
        }
    }
    wc_ecc_free(&peer);
    ForceZero(z, sizeof(z));
    return ret;
}

/* Authenticate both fields in changePIN, including any IV prefixes. */
static int pin_mac(const uint8_t *key, const uint8_t *data, word32 len,
                   const uint8_t *suffix, word32 suffix_len, uint8_t *out)
{
    Hmac hmac;
    int ret;
    if (wc_HmacInit(&hmac, NULL, INVALID_DEVID) != 0)
        return -1;
    ret = wc_HmacSetKey(&hmac, WC_SHA256, key, HASH_SZ);
    if (ret == 0)
        ret = wc_HmacUpdate(&hmac, data, len);
    if (ret == 0 && suffix_len)
        ret = wc_HmacUpdate(&hmac, suffix, suffix_len);
    if (ret == 0)
        ret = wc_HmacFinal(&hmac, out);
    wc_HmacFree(&hmac);
    return ret;
}

/* len is the plaintext length. Callers validate input and output sizes
 * including the protocol 2 IV before entering this helper. */
static int pin_cbc(unsigned protocol, const struct pin_keys *keys, int direction,
                   const uint8_t *in, uint8_t *out, word32 len, WC_RNG *rng)
{
    Aes aes;
    uint8_t iv[16] = {0};
    int ret;
    if (protocol == 2) {
        if (direction == AES_ENCRYPTION) {
            if (!rng || wc_RNG_GenerateBlock(rng, iv, sizeof(iv)) != 0)
                return -1;
            memcpy(out, iv, sizeof(iv));
            out += sizeof(iv);
        } else {
            memcpy(iv, in, sizeof(iv));
            in += sizeof(iv);
        }
    }
    ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (ret != 0)
        return ret;
    ret = wc_AesSetKey(&aes, keys->aes, sizeof(keys->aes), iv, direction);
    if (ret == 0) {
        if (direction == AES_ENCRYPTION)
            ret = wc_AesCbcEncrypt(&aes, out, in, len);
        else
            ret = wc_AesCbcDecrypt(&aes, out, in, len);
    }
    wc_AesFree(&aes);
    return ret;
}

/* Spend a retry BEFORE checking the guess, and persist it immediately.
 *
 * Decrementing afterwards is exploitable: an attacker sends a wrong PIN and
 * cuts power the moment the device starts responding, so the flash write
 * never lands and the counter never moves. Repeat for unlimited guesses.
 * Charging the attempt up front makes a power cut cost a retry rather than
 * refund one. pin_restore_retries() gives them back only on success.
 */
static int pin_spend_retry(void)
{
    pin_state_load();
    if (pin_store.retries == 0)
        return -1;
    pin_store.retries--;
    pin_state_save();
    return 0;
}

static void pin_restore_retries(void)
{
    if (pin_store.retries != PIN_MAX_RETRIES) {
        pin_store.retries = PIN_MAX_RETRIES;
        pin_state_save();
    }
}

static int pin_verify_token(unsigned protocol, const uint8_t *auth,
                            uint32_t auth_len, unsigned permission,
                            const uint8_t *data, uint32_t len,
                            const uint8_t *suffix, uint32_t suffix_len)
{
    uint8_t mac[HASH_SZ];
    bool ok;
    if (!protocol)
        return CTAP2_ERR_MISSING_PARAMETER;
    if (!pin_protocol_supported(protocol))
        return CTAP2_ERR_INVALID_PARAMETER;

    if (time_us_64() >= token.expires)
        pin_clear_token();
    if (token.protocol != protocol || !(token.permissions & permission))
        return CTAP2_ERR_PIN_AUTH_INVALID;
    ok = auth_len == pin_auth_len(protocol) &&
         pin_mac(token.value, data, len, suffix, suffix_len, mac) == 0 &&
         ct_memeq(mac, auth, auth_len);
    ForceZero(mac, sizeof(mac));
    if (!ok) {
        /* Token verification is independent of persistent PIN retries. */
        if (++token.failures >= PIN_AUTH_MAX_FAILS)
            pin_clear_token();
        return CTAP2_ERR_PIN_AUTH_INVALID;
    }
    token.failures = 0;
    return 0;
}

static int pin_require_for_op(unsigned protocol, const uint8_t *auth,
                              uint32_t auth_len, const uint8_t *cdh,
                              const uint8_t *rp_hash, unsigned permission,
                              bool required, bool *verified)
{
    *verified = false;
    pin_state_load();
    /* CTAP 2.0 selection probe, before protocol or token validation. */
    if (auth && auth_len == 0) {
        if (!indicator_wait_for_button(0x20, 0x20, 0))
            return CTAP2_ERR_USER_ACTION_TIMEOUT;
        return pin_store.magic ? CTAP2_ERR_PIN_INVALID : CTAP2_ERR_PIN_NOT_SET;
    }
    if (!auth)
        return required ? CTAP2_ERR_PIN_REQUIRED : CTAP2_ERR_SUCCESS;
    int status = pin_verify_token(protocol, auth, auth_len, permission,
                                  cdh, HASH_SZ, NULL, 0);
    if (status)
        return status;
    if (token.bound && !ct_memeq(token.rp_hash, rp_hash, HASH_SZ))
        return CTAP2_ERR_PIN_AUTH_INVALID;

    /* Legacy getPinToken binds to the first successfully authorized RP. */
    if (!token.bound) {
        memcpy(token.rp_hash, rp_hash, HASH_SZ);
        token.bound = true;
    }
    *verified = true;
    return 0;
}

static int cred_tag(uint8_t alg_id, const uint8_t *rpIdHash,
                    const uint8_t *nonce, uint8_t *tag_out)
{
    Hmac hmac;
    const uint8_t *secret = device_get_secret();
    int ret;

    if (secret == NULL)
        return -1;
    ret = wc_HmacInit(&hmac, NULL, 0);
    if (ret != 0)
        return -1;
    ret = wc_HmacSetKey(&hmac, WC_SHA256, secret, WC_PUF_KEY_SZ);
    if (ret == 0)
        ret = wc_HmacUpdate(&hmac, &alg_id, 1);
    if (ret == 0)
        ret = wc_HmacUpdate(&hmac, rpIdHash, HASH_SZ);
    if (ret == 0)
        ret = wc_HmacUpdate(&hmac, nonce, NONCE_SZ);
    if (ret == 0)
        ret = wc_HmacFinal(&hmac, tag_out);
    wc_HmacFree(&hmac);
    return (ret == 0) ? 0 : -1;
}

/* Verify the RP binding before deriving a key or reporting an exclusion. */
static const struct cred_alg *cred_check(const uint8_t *id, const uint8_t *rp_hash)
{
    const struct cred_alg *alg = cred_alg_by_id(
        id[0] & ~(CRED_HMAC_UV_SEPARATE | CRED_ID_RESIDENT));
    uint8_t tag[HASH_SZ];
    if (!alg || cred_tag(id[0], rp_hash, id + 1, tag) != 0)
        return NULL;
    bool ok = ct_memeq(tag, id + 1 + NONCE_SZ, HASH_SZ);
    ForceZero(tag, sizeof(tag));
    return ok && cred_store_active(id) ? alg : NULL;
}

/* hmac-secret's per-credential seed. Bound to the master secret rather than
 * to the credential private key, so it is independent of the algorithm and
 * does not require the signing key to still be in scope.
 */
static int derive_cred_random(const uint8_t *rpIdHash, const uint8_t *credId,
                              bool verified, uint8_t *cred_random)
{
    Hmac hmac;
    const uint8_t *secret = device_get_secret();
    const char *label = verified && (credId[0] & CRED_HMAC_UV_SEPARATE) ?
                        "fidelio-hmac-secret-uv" : "fidelio-hmac-secret";
    int ret;

    if (secret == NULL)
        return -1;
    if (wc_HmacInit(&hmac, NULL, 0) != 0)
        return -1;
    ret = wc_HmacSetKey(&hmac, WC_SHA256, secret, WC_PUF_KEY_SZ);
    if (ret == 0)
        ret = wc_HmacUpdate(&hmac, (const byte *)label, (word32)strlen(label));
    if (ret == 0)
        ret = wc_HmacUpdate(&hmac, rpIdHash, HASH_SZ);
    if (ret == 0)
        ret = wc_HmacUpdate(&hmac, credId, CRED_ID_LEN);
    if (ret == 0)
        ret = wc_HmacFinal(&hmac, cred_random);
    wc_HmacFree(&hmac);
    return (ret == 0) ? 0 : -1;
}

static int build_credential_id(WC_RNG *rng, const struct cred_alg *alg,
                               bool hmac_secret, bool resident, const uint8_t *rpIdHash,
                               uint8_t *credId,
                               uint16_t credIdCap, uint16_t *credIdLen)
{
    if (credIdCap < CRED_ID_LEN)
        return -1;
    if (wc_RNG_GenerateBlock(rng, credId + 1, NONCE_SZ) != 0)
        return -1;
    credId[0] = alg->id | (hmac_secret ? CRED_HMAC_UV_SEPARATE : 0) |
                (resident ? CRED_ID_RESIDENT : 0);
    if (cred_tag(credId[0], rpIdHash, credId + 1, credId + 1 + NONCE_SZ) != 0)
        return -1;
    *credIdLen = CRED_ID_LEN;
    return 0;
}

/* Serialise a P-256 public key as a COSE_Key map via wolfCOSE. The emitted
 * map is {1: 2, 3: alg, -1: 1, -2: qx, -3: qy}, which is the CTAP2 canonical
 * CBOR key order (all labels encode to one byte: 0x01 0x03 0x20 0x21 0x22).
 * Takes the live ecc_key so no point re-import is needed on the hot paths.
 */
static int encode_cose_pubkey(WOLFCOSE_CBOR_CTX *c, ecc_key *ecc, int32_t alg)
{
    WOLFCOSE_KEY key;
    size_t written = 0;

    if (wc_CoseKey_Init(&key) != WOLFCOSE_SUCCESS)
        return -1;
    if (wc_CoseKey_SetEcc(&key, WOLFCOSE_CRV_P256, ecc) != WOLFCOSE_SUCCESS)
        return -1;
    key.alg = alg;
    /* The agreement key still holds its private scalar, and
     * wc_CoseKey_SetEcc() sets hasPrivate for those. This serialiser is
     * public-key-only by contract, so ask wolfCOSE to omit -4:d rather than
     * let it reach a reply that goes out over USB.
     */
    if (wc_CoseKey_Encode_ex(&key, c->buf + c->idx, c->bufSz - c->idx, &written,
                             WOLFCOSE_KEY_PUBLIC_ONLY) != WOLFCOSE_SUCCESS)
        return -1;
    c->idx += written;
    return 0;
}

/* Report the same model identifier in makeCredential and getInfo. */
static const uint8_t fidelio_aaguid[16] = {
    0xf1, 0xde, 0x10, 0x01,
    0x42, 0x42, 0x42, 0x42,
    0x99, 0x99, 0xaa, 0xaa,
    0xbb, 0xbb, 0xcc, 0xcc
};

static int build_authdata_attested(const uint8_t *rpIdHash, uint8_t flags, uint32_t counter,
                                   const uint8_t *credId, uint16_t credIdLen,
                                   struct cred_key *pubkey,
                                   uint8_t *authData, uint16_t authDataCap, uint16_t *authDataLen)
{
    uint16_t idx = 0;
    uint8_t counter_be[4];
    WOLFCOSE_CBOR_CTX cose;

    counter_be[0] = (uint8_t)((counter >> 24) & 0xFF);
    counter_be[1] = (uint8_t)((counter >> 16) & 0xFF);
    counter_be[2] = (uint8_t)((counter >> 8) & 0xFF);
    counter_be[3] = (uint8_t)(counter & 0xFF);

    if (authDataCap < (HASH_SZ + 1 + 4 + sizeof(fidelio_aaguid) + 2 + credIdLen))
        return -1;

    memcpy(&authData[idx], rpIdHash, HASH_SZ);
    idx += HASH_SZ;
    authData[idx++] = flags;
    memcpy(&authData[idx], counter_be, 4);
    idx += 4;
    memcpy(&authData[idx], fidelio_aaguid, sizeof(fidelio_aaguid));
    idx += sizeof(fidelio_aaguid);
    authData[idx++] = (uint8_t)(credIdLen >> 8);
    authData[idx++] = (uint8_t)(credIdLen & 0xFF);
    memcpy(&authData[idx], credId, credIdLen);
    idx += credIdLen;

    wc_CBOR_EncoderInit(&cose, &authData[idx], (size_t)(authDataCap - idx));
    if (cred_alg_pubkey_cose(pubkey, &cose) != 0)
        return -1;
    idx += (uint16_t)cose.idx;
    *authDataLen = idx;
    return 0;
}

static int build_authdata_assert(const uint8_t *rpIdHash, uint8_t flags, uint32_t counter,
                                 const uint8_t *ext, uint16_t ext_len,
                                 uint8_t *authData, uint16_t authDataCap, uint16_t *authDataLen)
{
    uint8_t counter_be[4];
    uint16_t needed = HASH_SZ + 1 + 4;
    uint8_t flags_out = flags;
    if (ext && ext_len > 0) {
        flags_out |= 0x80; /* ED */
        needed = (uint16_t)(needed + ext_len);
    }
    if (authDataCap < needed)
        return -1;
    counter_be[0] = (uint8_t)((counter >> 24) & 0xFF);
    counter_be[1] = (uint8_t)((counter >> 16) & 0xFF);
    counter_be[2] = (uint8_t)((counter >> 8) & 0xFF);
    counter_be[3] = (uint8_t)(counter & 0xFF);

    memcpy(authData, rpIdHash, HASH_SZ);
    authData[HASH_SZ] = flags_out;
    memcpy(&authData[HASH_SZ + 1], counter_be, 4);
    if (ext && ext_len > 0) {
        memcpy(&authData[HASH_SZ + 1 + 4], ext, ext_len);
        *authDataLen = (uint16_t)(HASH_SZ + 1 + 4 + ext_len);
    } else {
        *authDataLen = (uint16_t)(HASH_SZ + 1 + 4);
    }
    return 0;
}

/* Decode a platform-supplied COSE_Key (P-256) into raw qx/qy. wolfCOSE checks
 * kty/crv against the attached key type and imports the point; the import
 * itself rejects anything that is not on the curve.
 */
static int parse_cose_pubkey(const uint8_t *buf, size_t len, uint8_t *qx, uint8_t *qy)
{
    WOLFCOSE_KEY key;
    ecc_key ecc;
    word32 qxlen = ECC_SZ, qylen = ECC_SZ;
    int ret = -1;

    if (wc_ecc_init(&ecc) != 0)
        return -1;
    if (wc_CoseKey_Init(&key) != WOLFCOSE_SUCCESS)
        goto out;
    if (wc_CoseKey_SetEcc(&key, WOLFCOSE_CRV_P256, &ecc) != WOLFCOSE_SUCCESS)
        goto out;
    if (wc_CoseKey_Decode(&key, buf, len) != WOLFCOSE_SUCCESS)
        goto out;
    if (key.kty != WOLFCOSE_KTY_EC2 || key.crv != WOLFCOSE_CRV_P256)
        goto out;
    /* alg is optional in a CTAP2 keyAgreement key; reject only a wrong one. */
    if (key.alg != 0 && key.alg != COSE_ALG_ECDH_ES_HKDF256 &&
        key.alg != COSE_ALG_ES256)
        goto out;
    /* Validate the point before it is used for ECDH.
     *
     * This key comes straight off the wire from the platform, and neither
     * wc_ecc_import_unsigned() nor wc_ecc_shared_secret() checks it here:
     * WOLFSSL_VALIDATE_ECC_IMPORT is off by default, and the import-time
     * order check is compiled out under WOLFSSL_SP_MATH, which this build
     * sets. An unchecked point permits an invalid-curve attack, where a
     * point on a weaker curve sharing the same field leaks the device's
     * ECDH scalar through the resulting shared secret.
     *
     * wc_ecc_check_key() dispatches to sp_ecc_check_key_{256,384,521} in
     * this configuration, which confirms the point satisfies the curve
     * equation and is not the point at infinity. The NIST prime curves have
     * cofactor 1, so no separate small-subgroup check is needed.
     */
    if (wc_ecc_check_key(&ecc) != 0)
        goto out;
    if (wc_ecc_export_public_raw(&ecc, qx, &qxlen, qy, &qylen) != 0)
        goto out;
    if (qxlen != ECC_SZ || qylen != ECC_SZ)
        goto out;
    ret = 0;

out:
    wc_ecc_free(&ecc);
    return ret;
}

struct credential_list {
    uint32_t count;
    const uint8_t *ids[CRED_LIST_MAX];
};

struct user_entity {
    const uint8_t *id, *name, *display_name;
    uint32_t id_len, name_len, display_name_len;
};

struct mc_params {
    const uint8_t *clientDataHash;
    uint32_t cdh_len;
    const uint8_t *rp_id;
    uint32_t rp_id_len;
    const struct cred_alg *alg;
    struct credential_list exclude;
    bool enterprise;
    bool uv_required;
    const uint8_t *pin_auth;
    uint32_t pin_auth_len;
    unsigned pin_protocol;
    struct user_entity user;
    bool rk;
    bool hmac_secret;
    bool up;
};

struct ga_params {
    const uint8_t *clientDataHash;
    uint32_t cdh_len;
    const uint8_t *rp_id;
    uint32_t rp_id_len;
    const uint8_t *cred_id;
    bool uv_required;
    const uint8_t *pin_auth;
    uint32_t pin_auth_len;
    unsigned pin_protocol;
    bool up;
    bool rk_present;
    struct credential_list allow;
    bool hmac_secret_requested;
    uint8_t hs_platform_qx[ECC_SZ];
    uint8_t hs_platform_qy[ECC_SZ];
    bool hs_key_set;
    const uint8_t *hs_salt_enc;
    uint32_t hs_salt_enc_len;
    const uint8_t *hs_salt_auth;
    uint32_t hs_salt_auth_len;
    unsigned hs_pin_protocol;
};

/* Map keys inside pubKeyCredParams and allowList entries may be encoded
 * either as an integer (CTAP2 canonical) or as a text label, which some
 * clients still emit. wc_CBOR_DecodeLabel() accepts both; LBL_TXT() spells
 * out a literal for wc_CBOR_LabelIsText().
 */
#define LBL_TXT(s) (const uint8_t *)(s), (sizeof(s) - 1)

static int parse_descriptor(WOLFCOSE_CBOR_CTX *c, const uint8_t **credential)
{
    const uint8_t *id = NULL, *type = NULL;
    uint32_t fields, id_len = 0, type_len = 0;
    if (cbor_read_map(c, &fields) != 0)
        return -1;
    for (unsigned j = 0; j < fields; j++) {
        WOLFCOSE_CBOR_LABEL key;
        if (wc_CBOR_DecodeLabel(c, &key) != 0)
            return -1;
        if (wc_CBOR_LabelIsInt(&key, 1) ||
            wc_CBOR_LabelIsText(&key, LBL_TXT("type"))) {
            if (type || cbor_read_text(c, &type, &type_len) != 0)
                return -1;
        } else if (wc_CBOR_LabelIsInt(&key, 2) ||
                   wc_CBOR_LabelIsText(&key, LBL_TXT("id"))) {
            if (id || cbor_read_bytes(c, &id, &id_len) != 0)
                return -1;
        } else if (wc_CBOR_Skip(c) != 0)
            return -1;
    }
    if (!type || !id)
        return -1;
    *credential = type_len == 10 && memcmp(type, "public-key", 10) == 0 &&
                  id_len == CRED_ID_LEN ? id : NULL;
    return 0;
}

/* Keep pointers into the request. A nonempty allowList of foreign IDs
 * must remain distinct from an absent or empty allowList. */
static int parse_credential_list(WOLFCOSE_CBOR_CTX *c, struct credential_list *list)
{
    if (cbor_read_array(c, &list->count) != 0 || list->count > CRED_LIST_MAX)
        return -1;
    for (unsigned i = 0; i < list->count; i++) {
        if (parse_descriptor(c, &list->ids[i]) != 0)
            return -1;
    }
    return 0;
}

static int parse_user(WOLFCOSE_CBOR_CTX *c, struct user_entity *user)
{
    uint32_t fields;
    if (cbor_read_map(c, &fields) != 0)
        return -1;
    for (unsigned i = 0; i < fields; ++i) {
        const uint8_t *key;
        uint32_t len;
        if (cbor_read_text(c, &key, &len) != 0)
            return -1;
        if (len == 2 && memcmp(key, "id", 2) == 0) {
            if (user->id || cbor_read_bytes(c, &user->id, &user->id_len) != 0)
                return -1;
        } else if (len == 4 && memcmp(key, "name", 4) == 0) {
            if (user->name || cbor_read_text(c, &user->name, &user->name_len) != 0)
                return -1;
        } else if (len == 11 && memcmp(key, "displayName", 11) == 0) {
            if (user->display_name ||
                cbor_read_text(c, &user->display_name, &user->display_name_len) != 0)
                return -1;
        } else if (wc_CBOR_Skip(c) != 0)
            return -1;
    }
    return 0;
}

static void store_name(char *dst, const uint8_t *src, size_t len)
{
    memset(dst, 0, CRED_STORE_NAME_MAX + 1);
    if (len > CRED_STORE_NAME_MAX) {
        len = CRED_STORE_NAME_MAX;
        while (len && (src[len] & 0xc0) == 0x80)
            --len;
    }
    if (len)
        memcpy(dst, src, len);
}

static void store_user_names(struct cred_record *rec, const struct user_entity *user)
{
    store_name(rec->user_name, user->name, user->name_len);
    store_name(rec->display_name, user->display_name, user->display_name_len);
}

/* CTAP 2.1 section 6.8.7. Only the displayed ID is shortened. All lookups
 * and authorizations use the hash of the complete RP ID. */
static void store_rp_id(char *dst, const uint8_t *rp, size_t len)
{
    size_t max = CRED_STORE_RP_MAX;
    if (len <= max) {
        memcpy(dst, rp, len);
        return;
    }
    const uint8_t *colon = memchr(rp, ':', len);
    size_t prefix = colon ? (size_t)(colon - rp) + 1 : 0;
    if (prefix > max) {
        prefix = max;
        while (prefix && (rp[prefix] & 0xc0) == 0x80)
            --prefix;
        memcpy(dst, rp, prefix);
        return;
    }
    memcpy(dst, rp, prefix);
    if (max - prefix >= 3) {
        memcpy(dst + prefix, "\xe2\x80\xa6", 3);
        size_t start = len - (max - prefix - 3);
        while (start < len && (rp[start] & 0xc0) == 0x80)
            ++start;
        memcpy(dst + prefix + 3, rp + start, len - start);
    }
}

/* Only CBOR booleans are valid option values. */
static int cbor_read_bool(WOLFCOSE_CBOR_CTX *c, bool *out)
{
    WOLFCOSE_CBOR_ITEM item;
    if (wc_CBOR_DecodeHead(c, &item) != WOLFCOSE_SUCCESS)
        return -1;
    if (item.majorType != WOLFCOSE_CBOR_SIMPLE || (item.val != 20 && item.val != 21))
        return -1;
    *out = item.val == 21;
    return 0;
}

static int parse_makecred(const uint8_t *buf, uint16_t len, struct mc_params *out)
{
    WOLFCOSE_CBOR_CTX c;
    uint32_t items;

    memset(out, 0, sizeof(*out));
    out->up = true;
    wc_CBOR_DecoderInit(&c, buf, len);
    if (cbor_read_map(&c, &items) != 0)
        return -1;

    for (uint32_t i = 0; i < items; i++) {
        uint64_t key;
        if (wc_CBOR_DecodeUint(&c, &key) != WOLFCOSE_SUCCESS)
            return -1;

        switch (key) {
            case 1: /* clientDataHash */
                if (cbor_read_bytes(&c, &out->clientDataHash, &out->cdh_len) != 0)
                    return -1;
                break;
            case 2: { /* rp */
                uint32_t mitems;
                if (cbor_read_map(&c, &mitems) != 0)
                    return -1;
                for (uint32_t j = 0; j < mitems; j++) {
                    const uint8_t *t; uint32_t tlen;
                    if (cbor_read_text(&c, &t, &tlen) != 0)
                        return -1;
                    if (tlen == 2 && t[0] == 'i' && t[1] == 'd') {
                        if (cbor_read_text(&c, &out->rp_id, &out->rp_id_len) != 0)
                            return -1;
                    } else if (wc_CBOR_Skip(&c) != WOLFCOSE_SUCCESS) {
                        return -1;
                    }
                }
                break;
            }
            case 3: /* user */
                if (parse_user(&c, &out->user) != 0)
                    return -1;
                break;
            case 4: { /* pubKeyCredParams */
                uint32_t acount;
                if (cbor_read_array(&c, &acount) != 0)
                    return -1;
                for (uint32_t j = 0; j < acount; j++) {
                    uint32_t mitems;
                    bool type_ok = false;
                    const struct cred_alg *candidate = NULL;
                    if (cbor_read_map(&c, &mitems) != 0)
                        return -1;
                    for (uint32_t k = 0; k < mitems; k++) {
                        WOLFCOSE_CBOR_LABEL mkey;
                        if (wc_CBOR_DecodeLabel(&c, &mkey) != WOLFCOSE_SUCCESS)
                            return -1;
                        if (wc_CBOR_LabelIsInt(&mkey, 1) ||
                            wc_CBOR_LabelIsText(&mkey, LBL_TXT("type"))) {
                            const uint8_t *tv; uint32_t tvlen;
                            if (cbor_read_text(&c, &tv, &tvlen) != 0)
                                return -1;
                            if (tvlen == 10 && memcmp(tv, "public-key", 10) == 0)
                                type_ok = true;
                        } else if (wc_CBOR_LabelIsInt(&mkey, 3) ||
                                   wc_CBOR_LabelIsText(&mkey,
                                                       LBL_TXT("alg"))) {
                            int64_t aval;
                            if (wc_CBOR_DecodeInt(&c, &aval) != WOLFCOSE_SUCCESS)
                                return -1;
                            if (aval >= INT32_MIN && aval <= INT32_MAX)
                                candidate = cred_alg_by_cose((int32_t)aval);
                        } else if (wc_CBOR_Skip(&c) != WOLFCOSE_SUCCESS) {
                            return -1;
                        }
                    }
                    /* CTAP 2.1 selects the first supported entry in RP order. */
                    if (type_ok && candidate && !out->alg)
                        out->alg = candidate;
                }
                break;
            }
            case 5: /* excludeList */
                if (parse_credential_list(&c, &out->exclude) != 0)
                    return -1;
                break;
            case 6: { /* extensions */
                uint32_t count;
                if (cbor_read_map(&c, &count) != 0)
                    return -1;
                for (uint32_t j = 0; j < count; ++j) {
                    const uint8_t *name;
                    uint32_t n;
                    if (cbor_read_text(&c, &name, &n) != 0)
                        return -1;
                    if (n == 11 && memcmp(name, "hmac-secret", n) == 0) {
                        if (cbor_read_bool(&c, &out->hmac_secret) != 0)
                            return -1;
                    } else if (wc_CBOR_Skip(&c) != 0)
                        return -1;
                }
                break;
            }
            case 7: { /* options */
                uint32_t mitems;
                if (cbor_read_map(&c, &mitems) != 0)
                    return -1;
                for (uint32_t j = 0; j < mitems; j++) {
                    const uint8_t *tn; uint32_t tnlen;
                    if (cbor_read_text(&c, &tn, &tnlen) != 0)
                        return -1;
                    if (tnlen == 2 && memcmp(tn, "up", 2) == 0) {
                        if (cbor_read_bool(&c, &out->up) != 0)
                            return -1;
                    } else if (tnlen == 2 && tn[0] == 'u' && tn[1] == 'v') {
                        if (cbor_read_bool(&c, &out->uv_required) != 0)
                            return -1;
                    } else if (tnlen == 2 && tn[0] == 'r' && tn[1] == 'k') {
                        if (cbor_read_bool(&c, &out->rk) != 0)
                            return -1;
                    } else if (wc_CBOR_Skip(&c) != WOLFCOSE_SUCCESS) {
                        return -1;
                    }
                }
                break;
            }
            case 8: /* pinAuth */
                if (cbor_read_bytes(&c, &out->pin_auth, &out->pin_auth_len) != 0)
                    return -1;
                break;
            case 9: { /* pinProtocol */
                uint64_t v;
                if (wc_CBOR_DecodeUint(&c, &v) != WOLFCOSE_SUCCESS)
                    return -1;
                if (v > UINT8_MAX)
                    return -1;
                out->pin_protocol = (unsigned)v;
                break;
            }
            case 10: /* Enterprise attestation is not supported. */
                out->enterprise = true;
                if (wc_CBOR_Skip(&c) != 0)
                    return -1;
                break;
            default:
                if (wc_CBOR_Skip(&c) != WOLFCOSE_SUCCESS)
                    return -1;
                break;
        }
    }

    if (!out->clientDataHash || out->cdh_len != HASH_SZ)
        return -1;
    if (!out->rp_id || out->rp_id_len == 0 || memchr(out->rp_id, 0, out->rp_id_len))
        return -1;
    if (!out->user.id || !out->user.id_len || out->user.id_len > CRED_STORE_USER_MAX)
        return -1;
    return c.idx == len ? 0 : -1;
}

static int parse_hmac_secret_input(const uint8_t *buf, size_t len, struct ga_params *out)
{
    WOLFCOSE_CBOR_CTX c;
    uint32_t items;

    wc_CBOR_DecoderInit(&c, buf, len);
    if (cbor_read_map(&c, &items) != 0)
        return -1;

    for (uint32_t i = 0; i < items; i++) {
        WOLFCOSE_CBOR_LABEL key;
        uint32_t iitems;

        if (wc_CBOR_DecodeLabel(&c, &key) != WOLFCOSE_SUCCESS)
            return -1;
        /* The extension is always identified by its text name. */
        if (!wc_CBOR_LabelIsText(&key, LBL_TXT("hmac-secret"))) {
            if (wc_CBOR_Skip(&c) != WOLFCOSE_SUCCESS)
                return -1;
            continue;
        }

        /* Protocol 1 is the specified default when key 4 is omitted. */
        out->hs_pin_protocol = 1;
        out->hmac_secret_requested = true;
        if (cbor_read_map(&c, &iitems) != 0)
            return -1;
        for (uint32_t j = 0; j < iitems; j++) {
            WOLFCOSE_CBOR_LABEL ikey;
            if (wc_CBOR_DecodeLabel(&c, &ikey) != WOLFCOSE_SUCCESS)
                return -1;

            if (wc_CBOR_LabelIsInt(&ikey, 1) ||
                wc_CBOR_LabelIsText(&ikey, LBL_TXT("keyAgreement"))) {
                const uint8_t *slice; size_t slice_len;
                if (wc_CBOR_SkipItem(&c, &slice, &slice_len) != WOLFCOSE_SUCCESS)
                    return -1;
                if (parse_cose_pubkey(slice, slice_len, out->hs_platform_qx,
                                      out->hs_platform_qy) != 0)
                    return -1;
                out->hs_key_set = true;
            } else if (wc_CBOR_LabelIsInt(&ikey, 2) ||
                       wc_CBOR_LabelIsText(&ikey, LBL_TXT("saltEnc"))) {
                if (cbor_read_bytes(&c, &out->hs_salt_enc, &out->hs_salt_enc_len) != 0)
                    return -1;
            } else if (wc_CBOR_LabelIsInt(&ikey, 3) ||
                       wc_CBOR_LabelIsText(&ikey, LBL_TXT("saltAuth"))) {
                if (cbor_read_bytes(&c, &out->hs_salt_auth, &out->hs_salt_auth_len) != 0)
                    return -1;
            } else if (wc_CBOR_LabelIsInt(&ikey, 4) ||
                       wc_CBOR_LabelIsText(&ikey, LBL_TXT("pinProtocol"))) {
                uint64_t v;
                if (wc_CBOR_DecodeUint(&c, &v) != WOLFCOSE_SUCCESS)
                    return -1;
                if (!pin_protocol_supported(v))
                    return -1;
                out->hs_pin_protocol = (unsigned)v;
            } else if (wc_CBOR_Skip(&c) != WOLFCOSE_SUCCESS) {
                return -1;
            }
        }
    }

    if (out->hmac_secret_requested) {
        unsigned iv = pin_iv_len(out->hs_pin_protocol);
        if (!out->hs_key_set || !out->hs_salt_enc || !out->hs_salt_auth ||
            (out->hs_salt_enc_len != 32 + iv && out->hs_salt_enc_len != 64 + iv) ||
            out->hs_salt_auth_len != pin_auth_len(out->hs_pin_protocol))
            return -1;
    }
    return 0;
}

static int parse_getassert(const uint8_t *buf, uint16_t len, struct ga_params *out)
{
    WOLFCOSE_CBOR_CTX c;
    uint32_t items;
    memset(out, 0, sizeof(*out));
    out->up = true;

    wc_CBOR_DecoderInit(&c, buf, len);
    if (cbor_read_map(&c, &items) != 0)
        return -1;

    for (uint32_t i = 0; i < items; i++) {
        uint64_t key;
        if (wc_CBOR_DecodeUint(&c, &key) != WOLFCOSE_SUCCESS)
            return -1;

        switch (key) {
            case 1: /* rpId */
                if (cbor_read_text(&c, &out->rp_id, &out->rp_id_len) != 0)
                    return -1;
                break;
            case 2: /* clientDataHash */
                if (cbor_read_bytes(&c, &out->clientDataHash, &out->cdh_len) != 0)
                    return -1;
                break;
            case 3: /* allowList */
                if (parse_credential_list(&c, &out->allow) != 0)
                    return -1;
                break;
            case 4: { /* extensions */
                const uint8_t *slice; size_t slice_len;
                if (wc_CBOR_SkipItem(&c, &slice, &slice_len) != WOLFCOSE_SUCCESS)
                    return -1;
                if (parse_hmac_secret_input(slice, slice_len, out) != 0)
                    return -1;
                break;
            }
            case 5: { /* options */
                uint32_t mitems;
                if (cbor_read_map(&c, &mitems) != 0)
                    return -1;
                for (uint32_t j = 0; j < mitems; j++) {
                    const uint8_t *tn; uint32_t tnlen;
                    if (cbor_read_text(&c, &tn, &tnlen) != 0)
                        return -1;
                    if (tnlen == 2 && memcmp(tn, "up", 2) == 0) {
                        if (cbor_read_bool(&c, &out->up) != 0)
                            return -1;
                    } else if (tnlen == 2 && tn[0] == 'u' && tn[1] == 'v') {
                        if (cbor_read_bool(&c, &out->uv_required) != 0)
                            return -1;
                    } else if (tnlen == 2 && memcmp(tn, "rk", 2) == 0) {
                        out->rk_present = true;
                        if (wc_CBOR_Skip(&c) != 0)
                            return -1;
                    } else if (wc_CBOR_Skip(&c) != WOLFCOSE_SUCCESS) {
                        return -1;
                    }
                }
                break;
            }
            case 6: /* pinAuth */
                if (cbor_read_bytes(&c, &out->pin_auth, &out->pin_auth_len) != 0)
                    return -1;
                break;
            case 7: { /* pinProtocol */
                uint64_t v;
                if (wc_CBOR_DecodeUint(&c, &v) != WOLFCOSE_SUCCESS)
                    return -1;
                if (v > UINT8_MAX)
                    return -1;
                out->pin_protocol = (unsigned)v;
                break;
            }
            default:
                if (wc_CBOR_Skip(&c) != WOLFCOSE_SUCCESS)
                    return -1;
                break;
        }
    }

    if (!out->clientDataHash || out->cdh_len != HASH_SZ)
        return -1;
    if (!out->rp_id || out->rp_id_len == 0 || memchr(out->rp_id, 0, out->rp_id_len))
        return -1;
    /* An absent allowList is not an error: it is how a relying party asks
     * for a discoverable credential. Only an explicitly present but
     * unparseable list is a problem, and that is caught above.
     */
    return c.idx == len ? 0 : -1;
}

/* WebAuthn signature counter: always zero.
 *
 * WebAuthn L3 section 6.1.1 allows a per-credential counter, a global counter,
 * or a global counter with a per-credential increment step, and it permits
 * reporting a constant zero -- which is what synced passkey providers do.
 * Per-credential counters are recommended, but they require per-credential
 * state, and Fidelio deliberately stores none: every credential key is
 * re-derived on demand from the master secret.
 *
 * The counter exists so a relying party can detect a cloned authenticator.
 * Fidelio cannot be cloned, so there is nothing for it to detect:
 *
 *   - The master secret is never stored. It is reconstructed at every boot
 *     from the power-on state of a reserved SRAM block, using the wolfCrypt
 *     BCH(127,50,t=13) fuzzy extractor.
 *   - That power-up state is a physical property of one particular die: it
 *     comes from process variation in the SRAM cells' bias. Measured on this
 *     hardware it is a stable fingerprint -- ~49.7% Hamming weight, 5.9%
 *     inter-boot bit error rate, well inside what the code corrects.
 *   - Flash holds only the helper data and a salt. Neither reveals the key:
 *     in the code-offset construction the helper data is the raw readout
 *     XOR a codeword, and the residual min-entropy of the stable bits stays
 *     above 190 bits even at a pessimistic 0.70 bits/bit SRAM entropy rate.
 *   - Copying the flash to a second RP2040 therefore reproduces the helper
 *     data but not the SRAM response, so reconstruction yields a different
 *     master secret and every derived credential key differs.
 *   - Credential private keys are themselves never stored, in flash or in
 *     the credential ID; they are HKDF-derived per operation.
 *
 * So there is no artifact anywhere that can be copied to produce a second
 * authenticator answering for the same credentials. Reporting zero costs
 * nothing detectable and removes the cross-relying-party correlation that a
 * global counter leaks.
 *
 * The CTAP1/U2F path in u2f.c keeps its own incrementing counter: that
 * protocol's deployed verifiers (pam_u2f among them) reject a counter that
 * fails to advance.
 */
#define CTAP2_SIGN_COUNT 0u

static int ctap2_write_getinfo(uint8_t *reply, uint16_t reply_max, uint16_t *reply_len)
{
    /* reply[0] = status, rest = CBOR */
    WOLFCOSE_CBOR_CTX c;

    if (reply_max < 1)
        return -1;

    /* Reserve status byte at [0]; CBOR starts at [1]. */
    wc_CBOR_EncoderInit(&c, reply + 1, (size_t)(reply_max - 1));
    reply[0] = CTAP2_ERR_SUCCESS;

    /* Keys 1 through 10, including USB transport and algorithms. */
    if (wc_CBOR_EncodeMapStart(&c, 10) != 0) return -1;

    if (wc_CBOR_EncodeUint(&c, 1) != 0) return -1;
    if (wc_CBOR_EncodeArrayStart(&c, 3) != 0) return -1;
    if (cbor_put_text(&c, "U2F_V2") != 0) return -1;
    if (cbor_put_text(&c, "FIDO_2_0") != 0) return -1;
    if (cbor_put_text(&c, "FIDO_2_1") != 0) return -1;

    /* 2: extensions */
    if (wc_CBOR_EncodeUint(&c, 2) != 0) return -1;
    if (wc_CBOR_EncodeArrayStart(&c, 1) != 0) return -1;
    if (cbor_put_text(&c, "hmac-secret") != 0) return -1;

    /* 3: aaguid */
    if (wc_CBOR_EncodeUint(&c, 3) != 0) return -1;
    if (wc_CBOR_EncodeBstr(&c, fidelio_aaguid, sizeof(fidelio_aaguid)) != 0) return -1;

    /* 4: options map */
    if (wc_CBOR_EncodeUint(&c, 4) != 0) return -1;
    if (wc_CBOR_EncodeMapStart(&c, 6) != 0) return -1;
    if (cbor_put_text(&c, "rk") != 0) return -1;
    if (cbor_put_bool(&c, true) != 0) return -1;
    if (cbor_put_text(&c, "up") != 0) return -1;
    if (cbor_put_bool(&c, true) != 0) return -1;
    if (cbor_put_text(&c, "credMgmt") != 0) return -1;
    if (cbor_put_bool(&c, true) != 0) return -1;
    /* CTAP2: true means a PIN is currently set, false means supported but
     * not yet configured. Reporting true unconditionally leaves a platform
     * unable to tell whether it should prompt for PIN enrollment. */
    pin_state_load();
    if (cbor_put_text(&c, "clientPin") != 0) return -1;
    if (cbor_put_bool(&c, pin_store.magic == FLASH_PIN_MAGIC) != 0) return -1;

    if (cbor_put_text(&c, "pinUvAuthToken") != 0) return -1;
    if (cbor_put_bool(&c, true) != 0) return -1;
    if (cbor_put_text(&c, "makeCredUvNotRqd") != 0) return -1;
    if (cbor_put_bool(&c, true) != 0) return -1;

    /* 5: maxMsgSize */
    if (wc_CBOR_EncodeUint(&c, 5) != 0) return -1;
    if (wc_CBOR_EncodeUint(&c, CTAP2_MAX_MSG_SIZE) != 0) return -1;

    /* 6: pinUvAuthProtocols, preferred first */
    if (wc_CBOR_EncodeUint(&c, 6) != 0) return -1;
    if (wc_CBOR_EncodeArrayStart(&c, 2) != 0) return -1;
    if (wc_CBOR_EncodeUint(&c, 2) != 0) return -1;
    if (wc_CBOR_EncodeUint(&c, 1) != 0) return -1;

    /* 7: maxCredentialCountInList */
    if (wc_CBOR_EncodeUint(&c, 7) != 0) return -1;
    if (wc_CBOR_EncodeUint(&c, CRED_LIST_MAX) != 0) return -1;

    /* 8: maxCredentialIdLength */
    if (wc_CBOR_EncodeUint(&c, 8) != 0) return -1;
    if (wc_CBOR_EncodeUint(&c, CRED_ID_LEN) != 0) return -1;

    if (wc_CBOR_EncodeUint(&c, 9) != 0) return -1;
    if (wc_CBOR_EncodeArrayStart(&c, 1) != 0) return -1;
    if (cbor_put_text(&c, "usb") != 0) return -1;

    /* 0x0A: algorithms, in Fidelio's order of preference (strongest first),
     * each as a PublicKeyCredentialParameters map. A relying party that
     * cares can read this instead of guessing.
     */
    {
        unsigned n = 0, i;
        while (cred_alg_at(n) != NULL)
            n++;
        if (wc_CBOR_EncodeUint(&c, 0x0A) != 0) return -1;
        if (wc_CBOR_EncodeArrayStart(&c, n) != 0) return -1;
        /* cred_alg_at() is ordered weakest-first; emit in reverse. */
        for (i = n; i > 0; i--) {
            const struct cred_alg *a = cred_alg_at(i - 1);
            if (wc_CBOR_EncodeMapStart(&c, 2) != 0) return -1;
            if (cbor_put_text(&c, "alg") != 0) return -1;
            if (wc_CBOR_EncodeInt(&c, a->cose) != 0) return -1;
            if (cbor_put_text(&c, "type") != 0) return -1;
            if (cbor_put_text(&c, "public-key") != 0) return -1;
        }
    }

    *reply_len = (uint16_t)(c.idx + 1);
    return 0;
}

static int ctap2_make_credential(const uint8_t *payload, uint16_t payload_len,
                                 uint8_t *reply, uint16_t reply_max, uint16_t *reply_len)
{
    struct mc_params params;
    const struct cred_alg *alg;
    struct cred_key user_key;
    uint8_t rpIdHash[HASH_SZ];
    static uint8_t authData[CRED_PUB_MAX + 256];
    uint16_t authDataLen = 0;
    uint8_t credId[CRED_ID_LEN];
    uint16_t credIdLen = 0;
    uint8_t signature[SIGMAX_SZ];
    word32 siglen = SIGMAX_SZ;
    uint8_t digest[HASH_SZ];
    wc_Sha256 sha;
    WC_RNG rng;
    ecc_key cert_ecc;
    const uint8_t *att_der;
    uint32_t att_der_len = 0;
    int ret;

    memset(&user_key, 0, sizeof(user_key));

    if (parse_makecred(payload + 1, payload_len - 1, &params) != 0) {
        reply[0] = CTAP2_ERR_INVALID_CBOR;
        *reply_len = 1;
        return 0;
    }

    if (!params.up)
        return write_error(CTAP2_ERR_INVALID_OPTION, reply, reply_len);
    pin_state_load();
    if (params.uv_required && !params.pin_auth)
        return write_error(CTAP2_ERR_INVALID_OPTION, reply, reply_len);
    if (wc_Sha256Hash(params.rp_id, params.rp_id_len, rpIdHash) != 0)
        return write_error(CTAP2_ERR_OTHER, reply, reply_len);
    bool pin_verified;
    int pin_status = pin_require_for_op(params.pin_protocol, params.pin_auth,
                                        params.pin_auth_len, params.clientDataHash,
                                        rpIdHash, PIN_PERMISSION_MC,
                                        params.rk && pin_store.magic, &pin_verified);
    if (pin_status)
        return write_error(pin_status, reply, reply_len);

    if (params.enterprise)
        return write_error(CTAP2_ERR_INVALID_PARAMETER, reply, reply_len);
    alg = params.alg;
    if (!alg)
        return write_error(CTAP2_ERR_UNSUPPORTED_ALGORITHM, reply, reply_len);
    for (unsigned i = 0; i < params.exclude.count; ++i) {
        const uint8_t *id = params.exclude.ids[i];
        if (id && cred_check(id, rpIdHash)) {
            /* CTAP requires a presence test before disclosing a match. */
            if (indicator_wait_for_button(0, 0x20, 0))
                pin_clear_token();
            return write_error(CTAP2_ERR_CREDENTIAL_EXCLUDED, reply, reply_len);
        }
    }

    /* Require user presence */
    if (!indicator_wait_for_button(0x0, 0x20, 0)) {
        reply[0] = CTAP2_ERR_USER_ACTION_TIMEOUT;
        *reply_len = 1;
        return 0;
    }

    pin_clear_token();
    if (wc_InitRng(&rng) != 0) {
        reply[0] = CTAP2_ERR_INVALID_COMMAND;
        *reply_len = 1;
        return 0;
    }

    if (build_credential_id(&rng, alg, params.hmac_secret, params.rk, rpIdHash,
                            credId, sizeof(credId), &credIdLen) != 0) {
        wc_FreeRng(&rng);
        reply[0] = CTAP2_ERR_INVALID_COMMAND;
        *reply_len = 1;
        return 0;
    }

    /* Generate the certificate before committing a discoverable credential. */
    if (att_create(&rng, &cert_ecc, rpIdHash, credId + 1, &att_der, &att_der_len) != 0) {
        ret = -1; goto cleanup;
    }
    if (cred_alg_derive(alg, device_get_secret(), rpIdHash, credId + 1,
                        &user_key) != 0) {
        ret = -1; goto cleanup;
    }

    uint8_t flags = 0x41;
    if (pin_verified)
        flags |= 0x04;

    if (build_authdata_attested(rpIdHash, flags, CTAP2_SIGN_COUNT, credId, credIdLen, &user_key,
                                authData, sizeof(authData), &authDataLen) != 0) {
        ret = -1; goto cleanup;
    }

    if (params.hmac_secret) {
        WOLFCOSE_CBOR_CTX ext;
        wc_CBOR_EncoderInit(&ext, authData + authDataLen, sizeof(authData) - authDataLen);
        if (wc_CBOR_EncodeMapStart(&ext, 1) != 0 ||
            cbor_put_text(&ext, "hmac-secret") != 0 || cbor_put_bool(&ext, true) != 0) {
            ret = -1; goto cleanup;
        }
        authData[HASH_SZ] |= 0x80; /* ED */
        authDataLen += (uint16_t)ext.idx;
    }

    ret = wc_InitSha256(&sha);
    if (ret != 0)
        goto cleanup;
    ret = wc_Sha256Update(&sha, authData, authDataLen);
    if (ret == 0)
        ret = wc_Sha256Update(&sha, params.clientDataHash, params.cdh_len);
    if (ret == 0)
        ret = wc_Sha256Final(&sha, digest);
    wc_Sha256Free(&sha);
    if (ret != 0)
        goto cleanup;

    ret = wc_ecc_sign_hash(digest, HASH_SZ, signature, &siglen, &rng, &cert_ecc);
    if (ret != 0)
        goto cleanup;

    /* Build response */
    WOLFCOSE_CBOR_CTX c;
    wc_CBOR_EncoderInit(&c, reply + 1, (size_t)(reply_max - 1));
    reply[0] = CTAP2_ERR_SUCCESS;
    if (wc_CBOR_EncodeMapStart(&c, 3) != 0) { ret = -1; goto cleanup; }
    if (wc_CBOR_EncodeUint(&c, 1) != 0) { ret = -1; goto cleanup; }
    if (cbor_put_text(&c, "packed") != 0) { ret = -1; goto cleanup; }
    if (wc_CBOR_EncodeUint(&c, 2) != 0) { ret = -1; goto cleanup; }
    if (wc_CBOR_EncodeBstr(&c, authData, authDataLen) != 0) { ret = -1; goto cleanup; }
    if (wc_CBOR_EncodeUint(&c, 3) != 0) { ret = -1; goto cleanup; }
    if (wc_CBOR_EncodeMapStart(&c, 3) != 0) { ret = -1; goto cleanup; }
    if (cbor_put_text(&c, "alg") != 0) { ret = -1; goto cleanup; }
    if (wc_CBOR_EncodeInt(&c, COSE_ALG_ES256) != 0) { ret = -1; goto cleanup; }
    if (cbor_put_text(&c, "sig") != 0) { ret = -1; goto cleanup; }
    if (wc_CBOR_EncodeBstr(&c, signature, (size_t)siglen) != 0) { ret = -1; goto cleanup; }
    if (cbor_put_text(&c, "x5c") != 0) { ret = -1; goto cleanup; }
    if (wc_CBOR_EncodeArrayStart(&c, 1) != 0) { ret = -1; goto cleanup; }
    if (wc_CBOR_EncodeBstr(&c, att_der, att_der_len) != 0) { ret = -1; goto cleanup; }

    if (params.rk) {
        /* Discoverable credential: the relying party will later ask for it
         * without supplying a credential ID, so the mapping has to be kept.
         * It goes into the sealed vault, never plaintext flash. */
        struct cred_record rec;
        memset(&rec, 0, sizeof(rec));
        memcpy(rec.rp_id_hash, rpIdHash, HASH_SZ);
        memcpy(rec.cred_id, credId, credIdLen);
        rec.cred_id_len = (uint8_t)credIdLen;
        memcpy(rec.user_id, params.user.id, params.user.id_len);
        rec.user_id_len = (uint8_t)params.user.id_len;
        store_user_names(&rec, &params.user);
        store_rp_id(rec.rp_id, params.rp_id, params.rp_id_len);
        int saved = cred_store_put(&rec);
        ForceZero(&rec, sizeof(rec));
        if (saved != 0) {
            ret = saved == CRED_STORE_FULL ? CTAP2_ERR_KEY_STORE_FULL : CTAP2_ERR_OTHER;
            goto cleanup;
        }
    }

    *reply_len = (uint16_t)(c.idx + 1);
    ret = 0;

cleanup:
    wc_FreeRng(&rng);
    cred_key_free(&user_key);
    wc_ecc_free(&cert_ecc);
    ForceZero(&cert_ecc, sizeof(cert_ecc));
    ForceZero(digest, sizeof(digest));
    if (ret != 0) {
        reply[0] = ret == CTAP2_ERR_KEY_STORE_FULL ? CTAP2_ERR_KEY_STORE_FULL : CTAP2_ERR_OTHER;
        *reply_len = 1;
        return 0;
    }
    return 0;
}

/* hmac-secret uses the protocol selected in the extension itself, which
 * can differ from the one used to authorize the assertion. */
static int hmac_secret_output(const struct ga_params *p, const uint8_t *rp_hash,
                              bool verified,
                              WC_RNG *rng, uint8_t *out, size_t cap, uint16_t *len)
{
    struct pin_keys keys;
    uint8_t salts[64], result[64], enc[80], mac[HASH_SZ], random[HASH_SZ];
    unsigned protocol = p->hs_pin_protocol;
    unsigned plain_len = p->hs_salt_enc_len - pin_iv_len(protocol);
    WOLFCOSE_CBOR_CTX c;
    int status = CTAP2_ERR_PIN_AUTH_INVALID;

    if (pin_shared_secret(protocol, p->hs_platform_qx, p->hs_platform_qy, &keys) != 0 ||
        pin_mac(keys.mac, p->hs_salt_enc, p->hs_salt_enc_len, NULL, 0, mac) != 0 ||
        !ct_memeq(mac, p->hs_salt_auth, pin_auth_len(protocol)) ||
        pin_cbc(protocol, &keys, AES_DECRYPTION, p->hs_salt_enc, salts,
                plain_len, NULL) != 0)
        goto done;
    status = CTAP2_ERR_OTHER;
    if (derive_cred_random(rp_hash, p->cred_id, verified, random) != 0)
        goto done;
    for (unsigned i = 0; i < plain_len; i += HASH_SZ)
        if (pin_mac(random, salts + i, HASH_SZ, NULL, 0, result + i) != 0)
            goto done;
    if (pin_cbc(protocol, &keys, AES_ENCRYPTION, result, enc, plain_len, rng) != 0)
        goto done;
    wc_CBOR_EncoderInit(&c, out, cap);
    if (wc_CBOR_EncodeMapStart(&c, 1) != 0 ||
        cbor_put_text(&c, "hmac-secret") != 0 ||
        wc_CBOR_EncodeBstr(&c, enc, p->hs_salt_enc_len) != 0)
        goto done;
    *len = (uint16_t)c.idx;
    status = CTAP2_ERR_SUCCESS;
done:
    ForceZero(&keys, sizeof(keys));
    ForceZero(salts, sizeof(salts));
    ForceZero(result, sizeof(result));
    ForceZero(mac, sizeof(mac));
    ForceZero(random, sizeof(random));
    return status;
}

static int ctap2_get_assertion(const uint8_t *payload, uint16_t payload_len,
                               uint8_t *reply, uint16_t reply_max, uint16_t *reply_len)
{
    struct ga_params params;
    struct cred_key user_key;
    uint8_t rpIdHash[HASH_SZ];
    static uint8_t authData[CRED_PUB_MAX + 256];
    uint16_t authDataLen = 0;
    uint8_t ext_buf[128];
    uint16_t ext_len = 0;
    static uint8_t sigbuf[CRED_SIG_MAX];
    static uint8_t signed_msg[CRED_PUB_MAX + 320];
    uint16_t siglen = sizeof(sigbuf);
    WC_RNG rng;
    int ret = 0;

    memset(&user_key, 0, sizeof(user_key));

    if (parse_getassert(payload + 1, payload_len - 1, &params) != 0) {
        reply[0] = CTAP2_ERR_INVALID_CBOR;
        *reply_len = 1;
        return 0;
    }
    if (params.rk_present || (!params.up && params.hmac_secret_requested))
        return write_error(CTAP2_ERR_UNSUPPORTED_OPTION, reply, reply_len);
    if (params.uv_required && !params.pin_auth)
        return write_error(CTAP2_ERR_INVALID_OPTION, reply, reply_len);
    if (wc_Sha256Hash(params.rp_id, params.rp_id_len, rpIdHash) != 0)
        return write_error(CTAP2_ERR_OTHER, reply, reply_len);
    bool pin_verified;
    int pin_status = pin_require_for_op(params.pin_protocol, params.pin_auth,
                                        params.pin_auth_len, params.clientDataHash,
                                        rpIdHash, PIN_PERMISSION_GA,
                                        false, &pin_verified);
    if (pin_status)
        return write_error(pin_status, reply, reply_len);

    const struct cred_alg *alg = NULL;
    const struct cred_record *disc = NULL;
    if (params.allow.count == 0) {
        /* Silent preflight is limited to credentials the client already
         * names. Never return a discoverable user handle without a touch. */
        if (!params.up)
            return write_error(CTAP2_ERR_UNSUPPORTED_OPTION, reply, reply_len);
        disc = cred_store_get(rpIdHash);
        if (disc && disc->cred_id_len == CRED_ID_LEN) {
            params.cred_id = disc->cred_id;
            alg = cred_check(params.cred_id, rpIdHash);
        }
    } else {
        for (unsigned i = 0; i < params.allow.count && !alg; ++i) {
            params.cred_id = params.allow.ids[i];
            if (params.cred_id)
                alg = cred_check(params.cred_id, rpIdHash);
        }
    }
    if (!alg)
        return write_error(CTAP2_ERR_NO_CREDENTIALS, reply, reply_len);
    if (cred_alg_derive(alg, device_get_secret(), rpIdHash, params.cred_id + 1,
                        &user_key) != 0)
        return write_error(CTAP2_ERR_OTHER, reply, reply_len);

    /* Silent preflight leaves the signed UP bit clear. */
    if (params.up && !indicator_wait_for_button(0, 0, 0x20)) {
        cred_key_free(&user_key);
        reply[0] = CTAP2_ERR_USER_ACTION_TIMEOUT;
        *reply_len = 1;
        return 0;
    }

    if (params.up)
        pin_clear_token();
    if (wc_InitRng(&rng) != 0) {
        cred_key_free(&user_key);
        return write_error(CTAP2_ERR_OTHER, reply, reply_len);
    }

    uint8_t flags = params.up ? 0x01 : 0;
    if (pin_verified)
        flags |= 0x04;

    if (params.hmac_secret_requested) {
        ret = hmac_secret_output(&params, rpIdHash, pin_verified, &rng,
                                 ext_buf, sizeof(ext_buf), &ext_len);
        if (ret != 0)
            goto ga_cleanup;
    }

    if (build_authdata_assert(rpIdHash, flags, CTAP2_SIGN_COUNT,
                              ext_len ? ext_buf : NULL, ext_len,
                              authData, sizeof(authData), &authDataLen) != 0) {
        ret = -1; goto ga_cleanup;
    }

    /* WebAuthn signs authData || clientDataHash. Each algorithm applies its
     * own hashing inside cred_alg_sign(): ECDSA pre-hashes, EdDSA and ML-DSA
     * take the message directly, so the concatenation is passed whole.
     */
    if ((uint32_t)authDataLen + params.cdh_len > sizeof(signed_msg)) {
        ret = -1; goto ga_cleanup;
    }
    memcpy(signed_msg, authData, authDataLen);
    memcpy(signed_msg + authDataLen, params.clientDataHash, params.cdh_len);
    siglen = sizeof(sigbuf);
    if (cred_alg_sign(&user_key, signed_msg,
                      (uint16_t)(authDataLen + params.cdh_len),
                      sigbuf, &siglen, &rng) != 0) {
        ret = -1; goto ga_cleanup;
    }

    /* No signature counter to advance (see CTAP2_SIGN_COUNT). */

    WOLFCOSE_CBOR_CTX c;
    wc_CBOR_EncoderInit(&c, reply + 1, (size_t)(reply_max - 1));
    reply[0] = CTAP2_ERR_SUCCESS;
    /* A discoverable assertion additionally returns the user entity (4) so
     * the relying party knows which account signed in. */
    if (wc_CBOR_EncodeMapStart(&c, disc ? 4 : 3) != 0) { ret = -1; goto ga_cleanup; }
    if (wc_CBOR_EncodeUint(&c, 1) != 0) { ret = -1; goto ga_cleanup; }
    if (wc_CBOR_EncodeMapStart(&c, 2) != 0) { ret = -1; goto ga_cleanup; }
    if (cbor_put_text(&c, "id") != 0) { ret = -1; goto ga_cleanup; }
    if (wc_CBOR_EncodeBstr(&c, params.cred_id, CRED_ID_LEN) != 0) { ret = -1; goto ga_cleanup; }
    if (cbor_put_text(&c, "type") != 0) { ret = -1; goto ga_cleanup; }
    if (cbor_put_text(&c, "public-key") != 0) { ret = -1; goto ga_cleanup; }

    if (wc_CBOR_EncodeUint(&c, 2) != 0) { ret = -1; goto ga_cleanup; }
    if (wc_CBOR_EncodeBstr(&c, authData, authDataLen) != 0) { ret = -1; goto ga_cleanup; }
    if (wc_CBOR_EncodeUint(&c, 3) != 0) { ret = -1; goto ga_cleanup; }
    if (wc_CBOR_EncodeBstr(&c, sigbuf, (size_t)siglen) != 0) { ret = -1; goto ga_cleanup; }
    if (disc != NULL) {
        if (wc_CBOR_EncodeUint(&c, 4) != 0) { ret = -1; goto ga_cleanup; }
        /* A single matching discoverable credential needs only the handle. */
        if (wc_CBOR_EncodeMapStart(&c, 1) != 0 ||
            cbor_put_text(&c, "id") != 0 ||
            wc_CBOR_EncodeBstr(&c, disc->user_id, disc->user_id_len) != 0) {
            ret = -1; goto ga_cleanup;
        }
    }

    *reply_len = (uint16_t)(c.idx + 1);

ga_cleanup:
    wc_FreeRng(&rng);
    cred_key_free(&user_key);
    /* Recover an old vault's missing RP label only after a successful
     * verified sign-in with user presence. A failed save can be retried. */
    if (!ret && pin_verified && params.up && !(params.cred_id[0] & CRED_ID_RESIDENT)) {
        const struct cred_record *old = disc ? disc : cred_store_find(params.cred_id);
        if (old && !old->rp_id[0]) {
            struct cred_record rec = *old;
            store_rp_id(rec.rp_id, params.rp_id, params.rp_id_len);
            (void)cred_store_put(&rec);
            ForceZero(&rec, sizeof(rec));
        }
    }
    if (ret != 0) {
        reply[0] = (ret > 0) ? (uint8_t)ret : CTAP2_ERR_NO_CREDENTIALS;
        *reply_len = 1;
    }
    return 0;
}

/* A PIN is 4 or more Unicode scalar values, at most 63 UTF-8 bytes,
 * zero padded to exactly 64 bytes. Reject malformed or non-minimal UTF-8. */
static int pin_plain_length(const uint8_t *pin)
{
    unsigned i = 0, count = 0, len;
    while (i < 64 && pin[i]) {
        unsigned b = pin[i++], n;
        if (b < 0x80)
            n = 0;
        else if (b < 0xc2 || b > 0xf4)
            return -1;
        else
            n = b < 0xe0 ? 1 : b < 0xf0 ? 2 : 3;
        if (i + n > 63 ||
            (b == 0xe0 && pin[i] < 0xa0) || (b == 0xed && pin[i] >= 0xa0) ||
            (b == 0xf0 && pin[i] < 0x90) || (b == 0xf4 && pin[i] >= 0x90))
            return -1;
        for (unsigned j = 0; j < n; ++j)
            if ((pin[i++] & 0xc0) != 0x80)
                return -1;
        count++;
    }
    len = i;
    while (i < 64)
        if (pin[i++] != 0)
            return -1;
    return count >= 4 ? (int)len : -1;
}

enum pin_command {
    PIN_RETRIES = 1, PIN_AGREEMENT = 2, PIN_SET = 3, PIN_CHANGE = 4,
    PIN_GET_TOKEN = 5, PIN_GET_SCOPED_TOKEN = 9
};

struct pin_request {
    unsigned protocol, command, permissions;
    bool has_permissions;
    const uint8_t *peer, *auth, *new_pin, *pin_hash, *rp;
    size_t peer_len;
    uint32_t auth_len, new_len, hash_len, rp_len;
};

static int parse_client_pin(const uint8_t *buf, size_t len, struct pin_request *p)
{
    WOLFCOSE_CBOR_CTX c;
    uint32_t items;
    uint64_t key, v;
    wc_CBOR_DecoderInit(&c, buf, len);
    if (cbor_read_map(&c, &items) != 0)
        return -1;
    for (uint32_t i = 0; i < items; i++) {
        if (wc_CBOR_DecodeUint(&c, &key) != 0)
            return -1;
        switch (key) {
        case 1:
        case 2:
        case 9:
            if (wc_CBOR_DecodeUint(&c, &v) != 0 || v > UINT8_MAX)
                return -1;
            if (key == 1)
                p->protocol = (unsigned)v;
            else if (key == 2)
                p->command = (unsigned)v;
            else {
                p->has_permissions = true;
                p->permissions = (unsigned)v;
            }
            break;
        case 3:
            if (wc_CBOR_SkipItem(&c, &p->peer, &p->peer_len) != 0)
                return -1;
            break;
        case 4:
            if (cbor_read_bytes(&c, &p->auth, &p->auth_len) != 0)
                return -1;
            break;
        case 5:
            if (cbor_read_bytes(&c, &p->new_pin, &p->new_len) != 0)
                return -1;
            break;
        case 6:
            if (cbor_read_bytes(&c, &p->pin_hash, &p->hash_len) != 0)
                return -1;
            break;
        case 10:
            if (cbor_read_text(&c, &p->rp, &p->rp_len) != 0)
                return -1;
            break;
        default:
            if (wc_CBOR_Skip(&c) != 0)
                return -1;
        }
    }
    return c.idx == len ? 0 : -1;
}

static int pin_issue_token(const struct pin_request *p, const struct pin_keys *keys,
                           WOLFCOSE_CBOR_CTX *reply)
{
    WC_RNG rng;
    uint8_t enc[sizeof(token.value) + 16];
    int status = CTAP2_ERR_OTHER;
    pin_clear_token();
    if (wc_InitRng(&rng) != 0)
        return CTAP2_ERR_OTHER;
    if (wc_RNG_GenerateBlock(&rng, token.value, sizeof(token.value)) != 0 ||
        pin_cbc(p->protocol, keys, AES_ENCRYPTION, token.value, enc,
                sizeof(token.value), &rng) != 0)
        goto done;
    if (p->command == PIN_GET_SCOPED_TOKEN) {
        if (p->rp) {
            if (wc_Sha256Hash(p->rp, p->rp_len, token.rp_hash) != 0)
                goto done;
            token.bound = true;
        }
        token.permissions = p->permissions;
    } else {
        token.permissions = PIN_PERMISSION_MC | PIN_PERMISSION_GA;
    }
    if (wc_CBOR_EncodeMapStart(reply, 1) != 0 ||
        wc_CBOR_EncodeUint(reply, 2) != 0 ||
        wc_CBOR_EncodeBstr(reply, enc, sizeof(token.value) + pin_iv_len(p->protocol)) != 0)
        goto done;
    token.protocol = p->protocol;
    token.expires = time_us_64() + PIN_USB_TIMEOUT_US;
    status = CTAP2_ERR_SUCCESS;
done:
    wc_FreeRng(&rng);
    if (status != CTAP2_ERR_SUCCESS)
        pin_clear_token();
    return status;
}

static int pin_process(const struct pin_request *p, WOLFCOSE_CBOR_CTX *reply,
                       struct pin_keys *keys, uint8_t *tmp)
{
    unsigned protocol = p->protocol;
    bool changing = p->command == PIN_CHANGE;
    bool writing = changing || p->command == PIN_SET;
    uint8_t qx[ECC_SZ], qy[ECC_SZ];
    int len;

    pin_state_load();
    if (!p->command)
        return CTAP2_ERR_MISSING_PARAMETER;
    if (p->command == PIN_RETRIES) {
        if (wc_CBOR_EncodeMapStart(reply, 2) != 0 ||
            wc_CBOR_EncodeUint(reply, 3) != 0 ||
            wc_CBOR_EncodeUint(reply, pin_store.retries) != 0 ||
            wc_CBOR_EncodeUint(reply, 4) != 0 ||
            cbor_put_bool(reply, pin_mismatches >= 3) != 0)
            return CTAP2_ERR_OTHER;
        return CTAP2_ERR_SUCCESS;
    }
    if (!protocol)
        return CTAP2_ERR_MISSING_PARAMETER;
    if (!pin_protocol_supported(protocol))
        return CTAP2_ERR_INVALID_PARAMETER;
    if (p->command == PIN_AGREEMENT) {
        WC_RNG rng;
        int ret;
        if (wc_InitRng(&rng) != 0)
            return CTAP2_ERR_OTHER;
        ret = pin_generate_agreement_key(protocol, &rng);
        wc_FreeRng(&rng);
        if (ret != 0 || wc_CBOR_EncodeMapStart(reply, 1) != 0 ||
            wc_CBOR_EncodeUint(reply, 1) != 0 ||
            encode_cose_pubkey(reply, &agreements[protocol - 1].key,
                               COSE_ALG_ECDH_ES_HKDF256) != 0)
            return CTAP2_ERR_OTHER;
        return CTAP2_ERR_SUCCESS;
    }
    if (!writing && p->command != PIN_GET_TOKEN && p->command != PIN_GET_SCOPED_TOKEN)
        return CTAP2_ERR_INVALID_SUBCOMMAND;
    if (p->command == PIN_GET_SCOPED_TOKEN) {
        if (!p->has_permissions)
            return CTAP2_ERR_MISSING_PARAMETER;
        if (!p->permissions)
            return CTAP2_ERR_INVALID_PARAMETER;
        if (p->permissions & ~(PIN_PERMISSION_MC | PIN_PERMISSION_GA | PIN_PERMISSION_CM))
            return CTAP2_ERR_UNAUTHORIZED_PERMISSION;
        /* Management alone can request an unbound token to list RPs. */
        if (!p->rp_len && (p->rp || p->permissions != PIN_PERMISSION_CM))
            return CTAP2_ERR_MISSING_PARAMETER;
    } else if (p->has_permissions || p->rp) {
        return CTAP2_ERR_INVALID_PARAMETER;
    }
    if (!p->peer || (writing && (!p->auth || !p->new_pin)) ||
        (p->command != PIN_SET && !p->pin_hash))
        return CTAP2_ERR_MISSING_PARAMETER;
    if ((writing && (p->auth_len != pin_auth_len(protocol) ||
                     p->new_len != 64 + pin_iv_len(protocol))) ||
        (p->command != PIN_SET && p->hash_len != 16 + pin_iv_len(protocol)))
        return CTAP2_ERR_INVALID_LENGTH;
    if (p->command == PIN_SET && pin_store.magic)
        return CTAP2_ERR_PIN_AUTH_INVALID;
    if (p->command != PIN_SET && !pin_store.magic)
        return CTAP2_ERR_PIN_NOT_SET;
    if (!pin_store.retries)
        return CTAP2_ERR_PIN_BLOCKED;
    if (pin_mismatches >= 3)
        return CTAP2_ERR_PIN_AUTH_BLOCKED;

    if (parse_cose_pubkey(p->peer, p->peer_len, qx, qy) != 0 ||
        pin_shared_secret(protocol, qx, qy, keys) != 0)
        return CTAP2_ERR_INVALID_PARAMETER;

    /* Authenticate a change before spending a retry or decrypting anything. */
    if (writing &&
        (pin_mac(keys->mac, p->new_pin, p->new_len, p->pin_hash,
                 changing ? p->hash_len : 0, tmp) != 0 ||
         !ct_memeq(tmp, p->auth, p->auth_len)))
        return CTAP2_ERR_PIN_AUTH_INVALID;

    if (p->command != PIN_SET) {
        if (pin_spend_retry() != 0)
            return CTAP2_ERR_PIN_BLOCKED;
        if (pin_cbc(protocol, keys, AES_DECRYPTION, p->pin_hash, tmp, 16, NULL) != 0 ||
            !ct_memeq(tmp, pin_store.pin_hash, 16)) {
            pin_clear_agreement(protocol);
            pin_clear_token();
            pin_mismatches++;
            if (!pin_store.retries)
                return CTAP2_ERR_PIN_BLOCKED;
            return pin_mismatches >= 3 ? CTAP2_ERR_PIN_AUTH_BLOCKED : CTAP2_ERR_PIN_INVALID;
        }
        pin_mismatches = 0;
        pin_restore_retries();
    }
    if (!writing)
        return pin_issue_token(p, keys, reply);

    if (pin_cbc(protocol, keys, AES_DECRYPTION, p->new_pin, tmp, 64, NULL) != 0)
        return CTAP2_ERR_PIN_AUTH_INVALID;
    len = pin_plain_length(tmp);
    if (len < 0)
        return CTAP2_ERR_PIN_POLICY_VIOLATION;
    if (!changing && !indicator_wait_for_button(0x20, 0x20, 0))
        return CTAP2_ERR_USER_ACTION_TIMEOUT;
    /* Use separate scratch storage so a hash error leaves the old PIN intact. */
    if (wc_Sha256Hash(tmp, (word32)len, keys->mac) != 0)
        return CTAP2_ERR_OTHER;
    memcpy(pin_store.pin_hash, keys->mac, HASH_SZ);
    pin_store.retries = PIN_MAX_RETRIES;
    pin_state_save();
    pin_clear_token();
    return CTAP2_ERR_SUCCESS;
}

static int ctap2_client_pin(const uint8_t *payload, uint16_t payload_len,
                            uint8_t *reply, uint16_t reply_max,
                            uint16_t *reply_len)
{
    struct pin_request p = {0};
    struct pin_keys keys;
    uint8_t tmp[64];
    WOLFCOSE_CBOR_CTX c;
    int status;
    if (parse_client_pin(payload + 1, payload_len - 1, &p) != 0)
        return write_error(CTAP2_ERR_INVALID_CBOR, reply, reply_len);
    wc_CBOR_EncoderInit(&c, reply + 1, reply_max - 1);
    status = pin_process(&p, &c, &keys, tmp);
    ForceZero(&keys, sizeof(keys));
    ForceZero(tmp, sizeof(tmp));
    reply[0] = (uint8_t)status;
    *reply_len = status == CTAP2_ERR_SUCCESS ? (uint16_t)(1 + c.idx) : 1;
    return 0;
}

/* authenticatorCredentialManagement (CTAP 2.1 section 6.8). */
enum cm_command {
    CM_METADATA = 1, CM_RPS_BEGIN, CM_RPS_NEXT, CM_CREDS_BEGIN,
    CM_CREDS_NEXT, CM_DELETE, CM_UPDATE_USER
};

struct cm_request {
    uint8_t cmd, protocol;
    const uint8_t *params, *auth;
    size_t params_len;
    uint32_t auth_len;
};

static int parse_cm_request(const uint8_t *buf, size_t len, struct cm_request *p)
{
    WOLFCOSE_CBOR_CTX c;
    uint32_t fields;
    uint64_t key, last = 0, v;
    wc_CBOR_DecoderInit(&c, buf, len);
    if (cbor_read_map(&c, &fields) != 0)
        return -1;
    for (unsigned i = 0; i < fields; ++i) {
        if (wc_CBOR_DecodeUint(&c, &key) != 0 || key <= last)
            return -1;
        last = key;
        switch (key) {
        case 1:
        case 3:
            if (wc_CBOR_DecodeUint(&c, &v) != 0 || v > UINT8_MAX)
                return -1;
            if (key == 1)
                p->cmd = (uint8_t)v;
            else
                p->protocol = (uint8_t)v;
            break;
        case 2:
            /* Authenticate the exact encoded subCommandParams. */
            if (wc_CBOR_SkipItem(&c, &p->params, &p->params_len) != 0)
                return -1;
            break;
        case 4:
            if (cbor_read_bytes(&c, &p->auth, &p->auth_len) != 0)
                return -1;
            break;
        default:
            if (wc_CBOR_Skip(&c) != 0)
                return -1;
        }
    }
    return c.idx == len ? 0 : -1;
}

static int cm_write_rp(WOLFCOSE_CBOR_CTX *c, unsigned start)
{
    const struct cred_record *rec = NULL;
    unsigned slot = start;
    while (slot < CRED_STORE_SLOTS && !(rec = cred_store_at(slot)))
        ++slot;
    if (!rec)
        return start ? CTAP2_ERR_NOT_ALLOWED : CTAP2_ERR_NO_CREDENTIALS;

    /* Old vaults have only rpIdHash. The RP entity's id is optional. */
    if (wc_CBOR_EncodeMapStart(c, start ? 2 : 3) ||
        wc_CBOR_EncodeUint(c, 3) || wc_CBOR_EncodeMapStart(c, 1) ||
        cbor_put_text(c, rec->rp_id[0] ? "id" : "name") ||
        cbor_put_text(c, rec->rp_id[0] ? rec->rp_id : "Legacy RP") ||
        wc_CBOR_EncodeUint(c, 4) || wc_CBOR_EncodeBstr(c, rec->rp_id_hash, HASH_SZ))
        return CTAP2_ERR_OTHER;
    if (!start && (wc_CBOR_EncodeUint(c, 5) || wc_CBOR_EncodeUint(c, cred_store_used())))
        return CTAP2_ERR_OTHER;
    while (++slot < CRED_STORE_SLOTS) {
        if (cred_store_at(slot)) {
            token.next_rp = (uint8_t)slot;
            break;
        }
    }
    return 0;
}

static int cm_write_credential(WOLFCOSE_CBOR_CTX *c, const struct cred_record *rec)
{
    const struct cred_alg *alg = cred_check(rec->cred_id, rec->rp_id_hash);
    struct cred_key key = {0};
    int ret;
    if (!alg)
        return CTAP2_ERR_OTHER;
    if (wc_CBOR_EncodeMapStart(c, 4) ||
        wc_CBOR_EncodeUint(c, 6) ||
        wc_CBOR_EncodeMapStart(c, 1 + !!rec->user_name[0] + !!rec->display_name[0]) ||
        cbor_put_text(c, "id") || wc_CBOR_EncodeBstr(c, rec->user_id, rec->user_id_len))
        return CTAP2_ERR_OTHER;
    if (rec->user_name[0] &&
        (cbor_put_text(c, "name") || cbor_put_text(c, rec->user_name)))
        return CTAP2_ERR_OTHER;
    if (rec->display_name[0] &&
        (cbor_put_text(c, "displayName") || cbor_put_text(c, rec->display_name)))
        return CTAP2_ERR_OTHER;
    if (wc_CBOR_EncodeUint(c, 7) || wc_CBOR_EncodeMapStart(c, 2) ||
        cbor_put_text(c, "id") || wc_CBOR_EncodeBstr(c, rec->cred_id, rec->cred_id_len) ||
        cbor_put_text(c, "type") || cbor_put_text(c, "public-key") ||
        wc_CBOR_EncodeUint(c, 8))
        return CTAP2_ERR_OTHER;

    ret = cred_alg_derive(alg, device_get_secret(), rec->rp_id_hash, rec->cred_id + 1, &key);
    if (!ret)
        ret = cred_alg_pubkey_cose(&key, c);
    cred_key_free(&key);
    if (ret || wc_CBOR_EncodeUint(c, 9) || wc_CBOR_EncodeUint(c, 1))
        return CTAP2_ERR_OTHER;
    return 0;
}

static int cm_for_rp(const struct cm_request *p, WOLFCOSE_CBOR_CTX *reply)
{
    WOLFCOSE_CBOR_CTX c;
    uint64_t key, last = 0;
    uint32_t fields, hash_len = 0;
    const uint8_t *hash = NULL, *id = NULL;
    bool descriptor = false;
    struct user_entity user = {0};
    const struct cred_record *rec;

    wc_CBOR_DecoderInit(&c, p->params, p->params_len);
    if (cbor_read_map(&c, &fields) != 0)
        return CTAP2_ERR_INVALID_CBOR;
    for (unsigned i = 0; i < fields; ++i) {
        if (wc_CBOR_DecodeUint(&c, &key) != 0 || key <= last)
            return CTAP2_ERR_INVALID_CBOR;
        last = key;
        if (key == 1) {
            if (cbor_read_bytes(&c, &hash, &hash_len) != 0)
                return CTAP2_ERR_INVALID_CBOR;
        } else if (key == 2) {
            if (parse_descriptor(&c, &id) != 0)
                return CTAP2_ERR_INVALID_CBOR;
            descriptor = true;
        } else if (key == 3) {
            if (parse_user(&c, &user) != 0)
                return CTAP2_ERR_INVALID_CBOR;
        } else if (wc_CBOR_Skip(&c) != 0)
            return CTAP2_ERR_INVALID_CBOR;
    }
    if (p->cmd == CM_CREDS_BEGIN) {
        if (!hash)
            return CTAP2_ERR_MISSING_PARAMETER;
        if (hash_len != HASH_SZ)
            return CTAP2_ERR_INVALID_PARAMETER;
        if (token.bound && !ct_memeq(token.rp_hash, hash, HASH_SZ))
            return CTAP2_ERR_PIN_AUTH_INVALID;
        rec = cred_store_get(hash);
        return rec ? cm_write_credential(reply, rec) : CTAP2_ERR_NO_CREDENTIALS;
    }

    if (!descriptor || (p->cmd == CM_UPDATE_USER && !user.id))
        return CTAP2_ERR_MISSING_PARAMETER;
    rec = id ? cred_store_find(id) : NULL;
    if (!rec)
        return CTAP2_ERR_NO_CREDENTIALS;
    if (token.bound && !ct_memeq(token.rp_hash, rec->rp_id_hash, HASH_SZ))
        return CTAP2_ERR_PIN_AUTH_INVALID;
    if (p->cmd == CM_DELETE)
        return cred_store_delete(rec) == 0 ? 0 : CTAP2_ERR_OTHER;
    if (user.id_len != rec->user_id_len || !ct_memeq(user.id, rec->user_id, user.id_len))
        return CTAP2_ERR_INVALID_PARAMETER;

    struct cred_record updated = *rec;
    store_user_names(&updated, &user);
    int status = cred_store_put(&updated);
    ForceZero(&updated, sizeof(updated));
    return status == 0 ? 0 : CTAP2_ERR_OTHER;
}

static int cm_process(const struct cm_request *p, unsigned next_rp,
                      WOLFCOSE_CBOR_CTX *reply)
{
    if (!p->cmd)
        return CTAP2_ERR_MISSING_PARAMETER;
    if (p->cmd > CM_UPDATE_USER)
        return CTAP2_ERR_INVALID_SUBCOMMAND;
    /* There is exactly one discoverable credential per RP. */
    if (p->cmd == CM_CREDS_NEXT)
        return CTAP2_ERR_NOT_ALLOWED;
    if (p->cmd == CM_RPS_NEXT) {
        if (!next_rp || time_us_64() >= token.expires)
            return CTAP2_ERR_NOT_ALLOWED;
        return cm_write_rp(reply, next_rp);
    }

    if (!p->auth)
        return CTAP2_ERR_PIN_REQUIRED;
    bool global = p->cmd == CM_METADATA || p->cmd == CM_RPS_BEGIN;
    if (!global && !p->params)
        return CTAP2_ERR_MISSING_PARAMETER;
    if (global && p->params)
        return CTAP2_ERR_INVALID_PARAMETER;
    int status = pin_verify_token(p->protocol, p->auth, p->auth_len, PIN_PERMISSION_CM,
                                  &p->cmd, 1, p->params, p->params_len);
    if (status)
        return status;
    if (global && token.bound)
        return CTAP2_ERR_PIN_AUTH_INVALID;
    if (cred_store_load() != 0)
        return CTAP2_ERR_OTHER;
    if (p->cmd == CM_METADATA) {
        unsigned used = cred_store_used();
        if (wc_CBOR_EncodeMapStart(reply, 2) ||
            wc_CBOR_EncodeUint(reply, 1) || wc_CBOR_EncodeUint(reply, used) ||
            wc_CBOR_EncodeUint(reply, 2) || wc_CBOR_EncodeUint(reply, CRED_STORE_SLOTS - used))
            return CTAP2_ERR_OTHER;
        return 0;
    }
    if (p->cmd == CM_RPS_BEGIN)
        return cm_write_rp(reply, 0);
    return cm_for_rp(p, reply);
}

static int ctap2_credential_mgmt(const uint8_t *payload, uint16_t len, unsigned next_rp,
                                 uint8_t *reply, uint16_t reply_max, uint16_t *reply_len)
{
    struct cm_request p = {0};
    WOLFCOSE_CBOR_CTX c;
    if (parse_cm_request(payload + 1, len - 1, &p) != 0)
        return write_error(CTAP2_ERR_INVALID_CBOR, reply, reply_len);
    wc_CBOR_EncoderInit(&c, reply + 1, reply_max - 1);
    int status = cm_process(&p, next_rp, &c);
    if (status)
        return write_error(status, reply, reply_len);
    reply[0] = CTAP2_ERR_SUCCESS;
    *reply_len = (uint16_t)(1 + c.idx);
    return 0;
}

void ctap2_reset_state(void)
{
    pin_state_reset();
    cred_store_wipe();
    fdo_reset();
}

int ctap2_handle_cbor(const uint8_t *payload, uint16_t payload_len,
                      uint8_t *reply, uint16_t reply_max, uint16_t *reply_len)
{
    if (!payload || !reply || !reply_len || payload_len == 0 || reply_max < 1)
        return -1;

    unsigned next_rp = token.next_rp;
    ctap2_cancel_enumeration();
    if (payload_len > CTAP2_MAX_MSG_SIZE)
        return write_error(CTAP2_ERR_INVALID_LENGTH, reply, reply_len);
    uint8_t cmd = payload[0];
    switch (cmd) {
        case CTAP2_CMD_MAKE_CREDENTIAL:
            return ctap2_make_credential(payload, payload_len, reply, reply_max, reply_len);
        case CTAP2_CMD_GET_ASSERTION:
            return ctap2_get_assertion(payload, payload_len, reply, reply_max, reply_len);
        case CTAP2_CMD_GET_INFO:
            return ctap2_write_getinfo(reply, reply_max, reply_len);
        case CTAP2_CMD_CLIENT_PIN:
            return ctap2_client_pin(payload, payload_len, reply, reply_max, reply_len);
        case CTAP2_CMD_CREDENTIAL_MGMT:
            return ctap2_credential_mgmt(payload, payload_len, next_rp, reply, reply_max, reply_len);
        case CTAP2_CMD_SELECTION:
            return write_error(indicator_wait_for_button(0x20, 0x20, 0) ?
                               CTAP2_ERR_SUCCESS : CTAP2_ERR_USER_ACTION_TIMEOUT,
                               reply, reply_len);
        case CTAP2_CMD_RESET:
            if (time_us_64() > 10000000ULL)
                return write_error(CTAP2_ERR_NOT_ALLOWED, reply, reply_len);
            /* Destructive and reachable by any USB host, so it must be gated
             * on the physical button exactly like a signing operation.
             * Without this, plugging the key into a hostile machine is enough
             * to wipe it. */
            if (!indicator_wait_for_button(0x20, 0x20, 0)) {
                reply[0] = CTAP2_ERR_USER_ACTION_TIMEOUT;
                *reply_len = 1;
                return 0;
            }
            /* Wiping the PIN and the vault does not touch credentials: they
             * are derived from the master secret, not stored. Rotating the
             * PUF salt re-derives that secret, which is what actually
             * invalidates every previously issued credential -- including
             * non-discoverable and U2F ones -- as a reset must.
             */
            if (puf_rotate_salt() != 0)
                return write_error(CTAP2_ERR_OTHER, reply, reply_len);
            pin_state_reset();
            cred_store_wipe();
            fdo_init();
            reply[0] = CTAP2_ERR_SUCCESS;
            *reply_len = 1;
            return 0;
        default:
            reply[0] = CTAP2_ERR_INVALID_COMMAND;
            *reply_len = 1;
            return 0;
    }
}
