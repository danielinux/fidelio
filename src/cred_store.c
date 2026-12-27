/* Fidelio
 *
 * (c) 2023 Daniele Lacamera <root@danielinux.net>
 *
 * Fidelio is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * Fidelio is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 */

#include <stddef.h>
#include <string.h>
#include "pico/stdlib.h"
#include "hardware/flash.h"
#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/chacha20_poly1305.h"
#include "wolfssl/wolfcrypt/kdf.h"
#include "wolfssl/wolfcrypt/random.h"
#include "wolfssl/wolfcrypt/puf.h"
#include "cred_store.h"
#include "device_state.h"
#include "flash_rt.h"

extern void ForceZero(void* mem, word32 len);

/* Keep both original sectors intact until the first verified save. The new
 * banks hold the RP IDs and user entities used by credential management.
 * Alternate banks so a power cut always leaves the last committed copy. */
#define LEGACY_A_OFF      0x74000
#define LEGACY_B_OFF      0x77000
#define LEGACY_MAGIC      0x46564C54u /* FVLT */
#define FLASH_VAULT_A_OFF 0x78000
#define FLASH_VAULT_B_OFF 0x7B000
#define VAULT_BANK_SIZE   (3 * FLASH_SECTOR_SIZE)
#define VAULT_ADDR(off)   ((const uint8_t *)(XIP_BASE + (off)))
#define VAULT_MAGIC       0x46564C32u /* FVL2 */

/* The old format ended after the first 32 bytes of user_name and a NUL. */
#define LEGACY_RECORD_SIZE 196
#define LEGACY_SIZE (CRED_STORE_SLOTS * LEGACY_RECORD_SIZE)
_Static_assert(offsetof(struct cred_record, user_name) + 33 == LEGACY_RECORD_SIZE,
               "legacy record prefix changed");

struct vault_data {
    struct cred_record slots[CRED_STORE_SLOTS];
    /* Older resident IDs use the same format as stateless IDs. Keep their
     * authenticated tags on deletion or replacement to revoke explicit
     * allowList use too. Only the original 16 slots can ever need this. */
    uint8_t retired[CRED_STORE_SLOTS][CRED_ID_TAG_SZ];
    uint8_t retired_count;
};

/* The header through the nonce is authenticated as associated data.
 * The generation selects the key and orders the two copies on boot. */
struct vault_header {
    uint32_t magic;
    uint32_t version;
    uint8_t  nonce[CHACHA20_POLY1305_AEAD_IV_SIZE];
    uint8_t  tag[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE];
    uint16_t payload_len;
    uint8_t  reserved[2];
};

static struct vault_data vault;
static uint32_t vault_version;
static bool vault_loaded;
static uint32_t vault_cur_off;

/* Reuse the encryption buffer for legacy decoding. Keep it off the stack. */
static struct {
    struct vault_header header;
    uint8_t payload[sizeof(vault)];
} vault_page;
_Static_assert(sizeof(vault_page) <= VAULT_BANK_SIZE, "vault exceeds flash bank");
_Static_assert(FLASH_VAULT_A_OFF + VAULT_BANK_SIZE <= FLASH_VAULT_B_OFF,
               "overlapping flash banks");

static int vault_key(uint32_t version, bool legacy, uint8_t *key_out)
{
    const uint8_t *secret = device_get_secret();
    uint8_t info[16 + 4];
    uint8_t ver_be[4];
    int ret;

    if (secret == NULL)
        return -1;
    ver_be[0] = (uint8_t)(version >> 24);
    ver_be[1] = (uint8_t)(version >> 16);
    ver_be[2] = (uint8_t)(version >> 8);
    ver_be[3] = (uint8_t)version;

    memcpy(info, legacy ? "fidelio-rk-db" : "fidelio-rk-v2", 13);
    memcpy(info + 13, ver_be, 4);

    ret = wc_HKDF_Expand(WC_SHA256, secret, WC_PUF_KEY_SZ, info, 13 + 4,
                         key_out, CHACHA20_POLY1305_AEAD_KEYSIZE);
    ForceZero(info, sizeof(info));
    return (ret == 0) ? 0 : -1;
}

static const struct vault_header *header_at(uint32_t off)
{
    return (const struct vault_header *)VAULT_ADDR(off);
}

static void import_legacy(void)
{
    memset(&vault, 0, sizeof(vault));
    for (unsigned i = 0; i < CRED_STORE_SLOTS; ++i) {
        struct cred_record *r = &vault.slots[i];
        memcpy(r, vault_page.payload + i * LEGACY_RECORD_SIZE, LEGACY_RECORD_SIZE);

        /* Old firmware could cut a multibyte character at byte 32. */
        size_t n = 32;
        while (n && ((uint8_t)r->user_name[n - 1] & 0xc0) == 0x80)
            --n;
        if (n && (uint8_t)r->user_name[n - 1] >= 0xc0) {
            uint8_t b = r->user_name[n - 1];
            if (n + (b < 0xe0 ? 1 : b < 0xf0 ? 2 : 3) > 32)
                r->user_name[n - 1] = 0;
        }
    }
}

static int vault_try(uint32_t off, bool legacy)
{
    const struct vault_header *h = header_at(off);
    const uint8_t *ct = VAULT_ADDR(off) + sizeof(*h);
    uint8_t key[CHACHA20_POLY1305_AEAD_KEYSIZE];
    size_t size = legacy ? LEGACY_SIZE : sizeof(vault);
    int ret;

    if (h->magic != (legacy ? LEGACY_MAGIC : VAULT_MAGIC) ||
        h->payload_len != size || vault_key(h->version, legacy, key) != 0)
        return -1;

    ret = wc_ChaCha20Poly1305_Decrypt(key, h->nonce, (const byte *)h,
                  offsetof(struct vault_header, tag), ct, size, h->tag,
                  legacy ? vault_page.payload : (byte *)&vault);
    ForceZero(key, sizeof(key));
    if (legacy) {
        if (ret == 0)
            import_legacy();
        ForceZero(&vault_page, sizeof(vault_page));
    }
    if (ret != 0 || vault.retired_count > CRED_STORE_SLOTS)
        goto invalid;
    for (unsigned i = 0; i < CRED_STORE_SLOTS; ++i) {
        const struct cred_record *r = &vault.slots[i];
        if ((r->cred_id_len && r->cred_id_len != CRED_ID_LEN_MAX) ||
            r->user_id_len > CRED_STORE_USER_MAX || r->user_name[CRED_STORE_NAME_MAX] ||
            r->display_name[CRED_STORE_NAME_MAX] || r->rp_id[CRED_STORE_RP_MAX])
            goto invalid;
    }
    vault_cur_off = off;
    vault_version = h->version;
    return 0;
invalid:
    ForceZero(&vault, sizeof(vault));
    return -1;
}

static int load_pair(uint32_t a, uint32_t b, bool legacy)
{
    if ((int32_t)(header_at(b)->version - header_at(a)->version) > 0) {
        uint32_t tmp = a;
        a = b;
        b = tmp;
    }
    return vault_try(a, legacy) == 0 ? 0 : vault_try(b, legacy);
}

int cred_store_load(void)
{
    if (vault_loaded)
        return 0;

    if (load_pair(FLASH_VAULT_A_OFF, FLASH_VAULT_B_OFF, false) != 0 &&
        load_pair(LEGACY_A_OFF, LEGACY_B_OFF, true) != 0) {
        /* Do not overwrite an existing vault that failed authentication. */
        if (header_at(FLASH_VAULT_A_OFF)->magic == VAULT_MAGIC ||
            header_at(FLASH_VAULT_B_OFF)->magic == VAULT_MAGIC ||
            header_at(LEGACY_A_OFF)->magic == LEGACY_MAGIC ||
            header_at(LEGACY_B_OFF)->magic == LEGACY_MAGIC)
            return -1;
        memset(&vault, 0, sizeof(vault));
        vault_cur_off = FLASH_VAULT_B_OFF;
        vault_version = 0;
    }
    vault_loaded = true;
    return 0;
}

static void erase_legacy(void)
{
    fidelio_flash_erase(LEGACY_A_OFF, FLASH_SECTOR_SIZE);
    fidelio_flash_erase(LEGACY_B_OFF, FLASH_SECTOR_SIZE);
}

void cred_store_unload(void)
{
    ForceZero(&vault, sizeof(vault));
    vault_loaded = false;
}

static int vault_save(void)
{
    struct vault_header *h = &vault_page.header;
    uint32_t target = vault_cur_off == FLASH_VAULT_A_OFF
                      ? FLASH_VAULT_B_OFF : FLASH_VAULT_A_OFF;
    uint8_t key[CHACHA20_POLY1305_AEAD_KEYSIZE];
    WC_RNG rng;
    int ret;

    memset(&vault_page, 0, sizeof(vault_page));
    h->magic = VAULT_MAGIC;
    h->version = vault_version + 1;
    h->payload_len = sizeof(vault);
    if (wc_InitRng(&rng) != 0)
        goto fail;
    ret = wc_RNG_GenerateBlock(&rng, h->nonce, sizeof(h->nonce));
    wc_FreeRng(&rng);
    if (ret != 0 || vault_key(h->version, false, key) != 0)
        goto fail;

    ret = wc_ChaCha20Poly1305_Encrypt(key, h->nonce, (const byte *)h,
                  offsetof(struct vault_header, tag), (const byte *)&vault,
                  sizeof(vault), vault_page.payload, h->tag);
    ForceZero(key, sizeof(key));
    if (ret != 0)
        goto fail;
    /* Commit the page containing the header last. This also lets a blank
     * device retry its very first save if the payload write is interrupted. */
    const uint8_t *tail = (const uint8_t *)&vault_page + FLASH_PAGE_SIZE;
    uint32_t tail_len = sizeof(vault_page) - FLASH_PAGE_SIZE;
    fidelio_flash_erase(target, VAULT_BANK_SIZE);
    fidelio_flash_program(target + FLASH_PAGE_SIZE, tail, tail_len);
    if (memcmp(VAULT_ADDR(target + FLASH_PAGE_SIZE), tail, tail_len) != 0)
        goto fail;
    fidelio_flash_program(target, &vault_page, FLASH_PAGE_SIZE);
    if (memcmp(VAULT_ADDR(target), &vault_page, FLASH_PAGE_SIZE) != 0)
        goto fail;
    if (header_at(LEGACY_A_OFF)->magic == LEGACY_MAGIC ||
        header_at(LEGACY_B_OFF)->magic == LEGACY_MAGIC)
        erase_legacy();
    vault_cur_off = target;
    vault_version = h->version;
    ForceZero(&vault_page, sizeof(vault_page));
    return 0;
fail:
    /* Discard uncommitted changes. The next operation reloads from flash. */
    ForceZero(&vault_page, sizeof(vault_page));
    cred_store_unload();
    return -1;
}

const struct cred_record *cred_store_at(unsigned slot)
{
    if (slot >= CRED_STORE_SLOTS || cred_store_load() || !vault.slots[slot].cred_id_len)
        return NULL;
    return &vault.slots[slot];
}

unsigned cred_store_used(void)
{
    unsigned used = 0;
    for (unsigned i = 0; i < CRED_STORE_SLOTS; ++i)
        if (cred_store_at(i))
            ++used;
    return used;
}

const struct cred_record *cred_store_get(const uint8_t *rp_id_hash)
{
    if (cred_store_load() != 0)
        return NULL;
    for (unsigned i = 0; i < CRED_STORE_SLOTS; ++i) {
        const struct cred_record *r = cred_store_at(i);
        if (r && memcmp(r->rp_id_hash, rp_id_hash, 32) == 0)
            return r;
    }
    return NULL;
}

const struct cred_record *cred_store_find(const uint8_t *id)
{
    if (cred_store_load() != 0)
        return NULL;
    for (unsigned i = 0; i < CRED_STORE_SLOTS; ++i) {
        const struct cred_record *r = cred_store_at(i);
        if (r && memcmp(r->cred_id, id, CRED_ID_LEN_MAX) == 0)
            return r;
    }
    return NULL;
}

static const uint8_t *id_tag(const uint8_t *id)
{
    return id + 1 + CRED_ID_NONCE_SZ;
}

bool cred_store_active(const uint8_t *id)
{
    if (cred_store_load() != 0)
        return false;
    if (id[0] & CRED_ID_RESIDENT)
        return cred_store_find(id) != NULL;
    for (unsigned i = 0; i < vault.retired_count; ++i)
        if (memcmp(id_tag(id), vault.retired[i], CRED_ID_TAG_SZ) == 0)
            return false;
    return true;
}

static int replace_slot(struct cred_record *slot, const struct cred_record *rec)
{
    if (slot->cred_id_len && !(slot->cred_id[0] & CRED_ID_RESIDENT) &&
        (!rec || memcmp(slot->cred_id, rec->cred_id, CRED_ID_LEN_MAX) != 0)) {
        if (vault.retired_count >= CRED_STORE_SLOTS)
            return -1;
        memcpy(vault.retired[vault.retired_count++], id_tag(slot->cred_id), CRED_ID_TAG_SZ);
    }
    if (rec)
        *slot = *rec;
    else
        ForceZero(slot, sizeof(*slot));
    return vault_save();
}

int cred_store_put(const struct cred_record *rec)
{
    struct cred_record *empty = NULL;
    if (!rec || cred_store_load() != 0)
        return -1;
    for (unsigned i = 0; i < CRED_STORE_SLOTS; ++i) {
        struct cred_record *r = &vault.slots[i];
        if (!r->cred_id_len) {
            if (!empty)
                empty = r;
        } else if (memcmp(r->rp_id_hash, rec->rp_id_hash, 32) == 0) {
            return replace_slot(r, rec);
        }
    }
    return empty ? replace_slot(empty, rec) : CRED_STORE_FULL;
}

int cred_store_delete(const struct cred_record *rec)
{
    for (unsigned i = 0; i < CRED_STORE_SLOTS; ++i)
        if (rec == &vault.slots[i] && rec->cred_id_len)
            return replace_slot(&vault.slots[i], NULL);
    return -1;
}

void cred_store_wipe(void)
{
    cred_store_unload();
    erase_legacy();
    fidelio_flash_erase(FLASH_VAULT_A_OFF, VAULT_BANK_SIZE);
    fidelio_flash_erase(FLASH_VAULT_B_OFF, VAULT_BANK_SIZE);
}
