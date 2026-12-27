#ifndef CTAP2_H
#define CTAP2_H

#include <stdint.h>

/* One initialization packet and at most 128 continuation packets.
 * Keep the advertised limit, reassembly and response buffers in sync.
 */
#define CTAPHID_PACKET_SIZE 64
#define CTAP2_MAX_MSG_SIZE ((CTAPHID_PACKET_SIZE - 7) + 128 * (CTAPHID_PACKET_SIZE - 5))

/* Handle CTAP2 CBOR requests. Returns 0 on successful reply generation. */
int ctap2_handle_cbor(const uint8_t *payload, uint16_t payload_len,
                      uint8_t *reply, uint16_t reply_max, uint16_t *reply_len);
void ctap2_cancel_enumeration(void);
void ctap2_reset_state(void);

#endif /* CTAP2_H */
