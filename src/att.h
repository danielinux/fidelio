/* Fidelio
 *
 * (c) 2026 Daniele Lacamera <root@danielinux.net>
 *
 *
 * Fidelio is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * Fidelio is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 *
 */

#ifndef FIDELIO_ATT_H
#define FIDELIO_ATT_H

#include <stdint.h>
#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/ecc.h"
#include "wolfssl/wolfcrypt/random.h"

/* Create one P-256 attestation key and its self-signed certificate for
 * this registration. rp_hash and nonce are each 32 bytes. The caller frees
 * key with wc_ecc_free (also safe on failure). The public DER buffer is
 * valid until the next call. Neither a device-wide key nor a certificate
 * is cached across registrations.
 */
int att_create(WC_RNG *rng, ecc_key *key, const uint8_t *rp_hash,
               const uint8_t *nonce, const uint8_t **der, uint32_t *der_len);

#endif /* FIDELIO_ATT_H */
