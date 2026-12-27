/* Host test for src/att.c: the per-registration attestation key and the self-signed
 * certificate built around it.
 *
 * Needs a host wolfSSL with certificate generation:
 *   ./configure --enable-cryptonly --enable-ecc --enable-certgen \
 *               --enable-certext --enable-keygen --enable-hkdf \
 *               CFLAGS="-DWOLFSSL_EKU_OID -DHAVE_OID_ENCODING"
 * make -C tests att_test skips this test when no such build is present.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include "att.h"

/* Stands in for the PUF-reconstructed master secret. */
static unsigned char secret[32];

const unsigned char *device_get_secret(void)
{
    return secret;
}

static void set_secret(unsigned char fill)
{
    memset(secret, fill, sizeof(secret));
}

static void pub_of(ecc_key *k, unsigned char *qx, unsigned char *qy)
{
    word32 qxlen = 32, qylen = 32;
    assert(wc_ecc_export_public_raw(k, qx, &qxlen, qy, &qylen) == 0);
    assert(qxlen == 32 && qylen == 32);
}

static void dump(const char *path, const unsigned char *buf, unsigned int len)
{
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    assert(fwrite(buf, 1, len, f) == len);
    fclose(f);
}

/* The uncompressed point, for openssl to compare against the certificate. */
static void dump_pub(const char *path, const unsigned char *qx,
                     const unsigned char *qy)
{
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    fputc(0x04, f);
    assert(fwrite(qx, 1, 32, f) == 32);
    assert(fwrite(qy, 1, 32, f) == 32);
    fclose(f);
}

int main(void)
{
    ecc_key key;
    unsigned char ax[32], ay[32], bx[32], by[32];
    unsigned char rp[32] = {1}, nonce[32] = {2};
    const unsigned char *der;
    uint32_t len;
    WC_RNG rng;

    assert(wc_InitRng(&rng) == 0);
    set_secret(0x11);
    assert(att_create(&rng, &key, rp, nonce, &der, &len) == 0);
    assert(len > 0 && len < 768 && wc_ecc_check_key(&key) == 0);
    pub_of(&key, ax, ay);
    dump("att_test_cert.der", der, len);
    dump_pub("att_test_pub.bin", ax, ay);
    wc_ecc_free(&key);

    /* Each of the RP, nonce and device secret must independently affect
     * the attestation key. The last case also models an in-place reset. */
    for (int i = 0; i < 3; i++) {
        rp[0] = i == 0 ? 3 : 1;
        nonce[0] = i == 1 ? 4 : 2;
        if (i == 2)
            set_secret(0x22);
        assert(att_create(&rng, &key, rp, nonce, &der, &len) == 0);
        pub_of(&key, bx, by);
        assert(memcmp(ax, bx, 32) != 0 || memcmp(ay, by, 32) != 0);
        wc_ecc_free(&key);
    }
    dump("att_test_cert_rotated.der", der, len);
    dump_pub("att_test_pub_rotated.bin", bx, by);
    wc_FreeRng(&rng);
    puts("att_test: per-registration keys and secret rotation passed");
    return 0;
}
