/*
 * emm_hala.c — HALA ACAS provisioning-record installer (see emm_hala.h).
 *
 * Command-0x02 payload layout (the decrypted provisioning EMM plaintext):
 *   [0]    command = 0x02
 *   [1]    keyset id (< 2)
 *   [2]    record count
 *   [3]    reserved (0)
 *   [4:12] keyset nonce (8)
 *   then per record:
 *     [0]      selector (becomes the ECM kid)
 *     [1]      flags (bit0 => a second subrecord follows)
 *     [2:4]    counter0 (big-endian)
 *     [4:36]   masked key0 (32) — the store key material
 *     [36:38]  counter1 (big-endian)   } only when flags&1
 *     [38:70]  masked key1 (32)        }
 */

#include <string.h>

#include "emm_hala.h"
#include "hala_internal.h"

/* Provisioning record field offsets (see emm_hala.h). */
#define EMM_AAD_LEN   0x25    /* aad = section[0:0x25]                     */
#define EMM_SEC8_OFF  0x0B    /* device sec8                             */
#define EMM_CTR_OFF   0x13    /* provisioning counter (BE16)             */
#define EMM_NONCE_OFF 0x19    /* AEAD nonce (12)                         */
#define EMM_TAG_LEN   16

/* Wire types seen on air (SW117-era capture, device 1B7AC70E1F12):
 * 0x10 = provisioning record (handled here); 0x11 = pair challenge record
 * (163 bytes, Ed25519 + pair-seed AEAD) — belongs to the pairing flow
 * (see hala_emulator/), not to this provisioning installer, so it is NOT
 * accepted here. */
#define EMM_WIRE_TYPE_A 0x10
#define EMM_WIRE_TYPE_B 0x11

void hala_set_slot(int slot)
{
    g_hala.slot = slot;
    g_hala.slot_set = 1;
}

int hala_add_emm_key(uint16_t counter, const uint8_t key[32])
{
    int i;

    if (!key) {
        return -1;
    }
    for (i = 0; i < HALA_MAX_EMM_KEYS; i++) {
        if (g_hala.emm_keys[i].used &&
            g_hala.emm_keys[i].counter == counter &&
            memcmp(g_hala.emm_keys[i].key, key, 32) == 0) {
            return 0;
        }
    }
    for (i = 0; i < HALA_MAX_EMM_KEYS; i++) {
        if (!g_hala.emm_keys[i].used) {
            g_hala.emm_keys[i].used = 1;
            g_hala.emm_keys[i].counter = counter;
            memcpy(g_hala.emm_keys[i].key, key, 32);
            return 0;
        }
    }
    return -1;
}

int hala_emm_key_count(void)
{
    int i, count = 0;
    for (i = 0; i < HALA_MAX_EMM_KEYS; i++)
        if (g_hala.emm_keys[i].used) count++;
    return count;
}

int hala_emm_is_candidate(const uint8_t *section, int len)
{
    if (!section || len < EMM_AAD_LEN + EMM_TAG_LEN + 1) {
        return 0;
    }
    if (section[0] != 0x82 || section[3] != 0x03) {
        return 0;
    }
    if (section[4] != EMM_WIRE_TYPE_A) {
        return 0;
    }
    return (int)hala_declared_length(section) == len;
}

int hala_emm_process(const uint8_t *section, int len)
{
    static uint8_t pt[HALA_MAX_SECTION];
    uint16_t counter;
    int ct_len, i, matched = 0;

    if (!hala_emm_is_candidate(section, len)) {
        return HALA_EMM_REJECT;
    }
    ct_len = len - EMM_AAD_LEN - EMM_TAG_LEN;
    if (ct_len <= 0 || ct_len > (int)sizeof(pt)) {
        g_hala.emm_rejected++;
        return HALA_EMM_REJECT;
    }
    if (!g_hala.slot_set) {
        return HALA_EMM_NO_KEY; /* device slot not configured — fail closed */
    }
    counter = hala_be16(section + EMM_CTR_OFF);

    for (i = 0; i < HALA_MAX_EMM_KEYS; i++) {
        int n;

        if (!g_hala.emm_keys[i].used ||
            g_hala.emm_keys[i].counter != counter) {
            continue;
        }
        matched = 1;
        if (hala_aead_open(g_hala.emm_keys[i].key, section + EMM_NONCE_OFF,
                           section, EMM_AAD_LEN,
                           section + EMM_AAD_LEN, (size_t)ct_len,
                           section + len - EMM_TAG_LEN, pt) != 0) {
            continue; /* tag mismatch — try the next key */
        }
        n = hala_install_provisioning(section + EMM_SEC8_OFF, g_hala.slot,
                                      pt, ct_len);
        if (n <= 0) {
            return HALA_EMM_REJECT; /* authenticated but malformed payload */
        }
        return n;
    }

    if (matched) {
        g_hala.emm_rejected++; /* key present but no tag verified */
        return HALA_EMM_REJECT;
    }
    return HALA_EMM_NO_KEY;
}

void hala_emm_stats(unsigned long *ok, unsigned long *rejected)
{
    if (ok)       { *ok       = g_hala.emm_ok; }
    if (rejected) { *rejected = g_hala.emm_rejected; }
}

int hala_install_provisioning(const uint8_t sec8[8], int slot,
                              const uint8_t *plaintext, int len)
{
    int count, i, cursor, installed = 0;

    if (!sec8 || !plaintext) {
        return -1;
    }
    if (len < 12 || plaintext[0] != 0x02 || plaintext[1] >= 2) {
        g_hala.emm_rejected++;
        return -1;
    }

    count = plaintext[2];
    cursor = 12;
    for (i = 0; i < count; i++) {
        uint8_t selector, flags;
        uint16_t counter0, counter1;

        if (cursor + 36 > len) {
            g_hala.emm_rejected++;
            return -1;
        }
        selector = plaintext[cursor];
        flags = plaintext[cursor + 1];
        counter0 = hala_be16(plaintext + cursor + 2);
        if (hala_pool_add(sec8, selector, counter0, slot,
                          plaintext + cursor + 4) != 0) {
            g_hala.emm_rejected++;
            return -1;
        }
        installed++;
        cursor += 36;

        if (flags & 1) {
            if (cursor + 34 > len) {
                g_hala.emm_rejected++;
                return -1;
            }
            counter1 = hala_be16(plaintext + cursor);
            if (hala_pool_add(sec8, selector, counter1, slot,
                              plaintext + cursor + 2) != 0) {
                g_hala.emm_rejected++;
                return -1;
            }
            installed++;
            cursor += 34;
        }
    }
    if (cursor != len) {
        g_hala.emm_rejected++;
        return -1;
    }

    g_hala.emm_ok++;
    return installed;
}
