/*
 * cas_hala — HALA ACAS (CAID 0x3A1A) ECM decoder.
 *
 * Firmware-verified ChaCha20-Poly1305 / HMAC-SHA256 construction from the NEW
 * (2026-11-25) HALA firmware, validated end-to-end against the live capture.
 * ECMs are decoded with a provisioned key (the store key material for a given
 * kid/counter, plus the device sec8 and KDF slot). Keys are injected with
 * hala_add_key() or installed from an authenticated provisioning payload via
 * emm_hala.c. ECM framing is strictly validated; wrong/missing keys are safe.
 */

#ifndef CAS_HALA_H_
#define CAS_HALA_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HALA_CAID 0x3A1A

void hala_reset(void);


int hala_add_key(const uint8_t sec8[8], uint8_t kid, uint16_t counter,
                 int slot, const uint8_t key_material[32]);

/* Number of provisioned ECM keys currently held. */
int hala_key_count(void);


int hala_add_erab_key(const uint8_t transport_a[32],
                      const uint8_t transport_b[32], const uint8_t cw_key[32]);

int hala_erab_configured(void);


int hala_decode_ecm(uint16_t caid, const uint8_t *ecm, int ecmlen, uint8_t cw[16]);

const char *hala_rc_string(int rc);

#ifdef __cplusplus
}
#endif

#endif 
