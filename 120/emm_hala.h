/*
 * emm_hala — HALA ACAS (CAID 0x3A1A) provisioning-record installer.
 *
 * The provisioning EMM is a ChaCha20-Poly1305 AEAD record (wire type 0x10;
 * the 163-byte wire type 0x11 records on air are pair challenges, handled by
 * the hala_emulator pairing flow, not here):
 *   [0]    table_id 0x82
 *   [1:3]  section_length (BE, total - 3)
 *   [3]    0x03
 *   [4]    wire type 0x10 (provisioning)
 *   [5:11] chip id (6)
 *   [11:19] sec8 (8)
 *   [0x13:0x15] provisioning counter (BE16)
 *   [0x19:0x25] AEAD nonce (12)
 *   [0x25:N-16] AEAD ciphertext (the command-0x02 payload)
 *   [N-16:N]    AEAD tag (16)
 * AAD = section[0:0x25].
 *
 * The record AEAD key is per (device, counter) and comes from the
 * Code-A-gated pairing channel; inject it with hala_add_emm_key(). The KDF
 * domain slot used for the installed ECM keys is device configuration —
 * set it with hala_set_slot() (live device: 1).
 */

#ifndef EMM_HALA_H_
#define EMM_HALA_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HALA_EMM_REJECT  -1   
#define HALA_EMM_NO_KEY   0   


void hala_set_slot(int slot);

int hala_add_emm_key(uint16_t counter, const uint8_t key[32]);

int hala_emm_key_count(void);

int hala_emm_is_candidate(const uint8_t *section, int len);

int hala_emm_process(const uint8_t *section, int len);

int hala_install_provisioning(const uint8_t sec8[8], int slot,
                              const uint8_t *plaintext, int len);

void hala_emm_stats(unsigned long *ok, unsigned long *rejected);

#ifdef __cplusplus
}
#endif

#endif 
