/*
 * Thin OpenSSL (libcrypto) runtime dlopen shim for blood/release-key.
 * Avoids linking -lcrypto or depending on -devel headers; resolves symbols
 * lazily via dlopen("libcrypto", RTLD_LAZY | RTLD_LOCAL) with fallback
 * to "libcrypto.so". Uses legacy HMAC() and EVP_* APIs with no OSSL_PARAM
 * struct layouts.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>

#define RK_EVP_CTRL_AEAD_SET_IVLEN 0x9
#define RK_EVP_CTRL_AEAD_GET_TAG   0x10
#define RK_EVP_CTRL_AEAD_SET_TAG   0x11
#define RK_NID_ED25519_FALLBACK    1087

typedef struct {
    int loaded;
    int cleanse_ok;
    int ok;
    void *lib;

    void (*OPENSSL_cleanse)(void *ptr, size_t len);
    int (*RAND_bytes)(unsigned char *buf, int num);
    int (*OBJ_txt2nid)(const char *s);
    const void *(*EVP_sha256)(void);
    int (*EVP_Digest)(const void *data, size_t count, unsigned char *md,
                      unsigned int *size, const void *type, void *impl);
    void *(*EVP_PKEY_new_raw_private_key)(int type, void *e,
                                          const unsigned char *priv, size_t len);
    void *(*EVP_PKEY_new_raw_public_key)(int type, void *e,
                                         const unsigned char *pub, size_t len);
    int (*EVP_PKEY_get_raw_public_key)(const void *pkey, unsigned char *pub, size_t *len);
    void (*EVP_PKEY_free)(void *pkey);
    void *(*EVP_MD_CTX_new)(void);
    void (*EVP_MD_CTX_free)(void *ctx);
    int (*EVP_DigestSignInit)(void *ctx, void **pctx, const void *type,
                              void *e, void *pkey);
    int (*EVP_DigestSign)(void *ctx, unsigned char *sigret, size_t *siglen,
                          const unsigned char *tbs, size_t tbslen);
    int (*EVP_DigestVerifyInit)(void *ctx, void **pctx, const void *type,
                                void *e, void *pkey);
    int (*EVP_DigestVerify)(void *ctx, const unsigned char *sigret, size_t siglen,
                            const unsigned char *tbs, size_t tbslen);
    unsigned char *(*HMAC)(const void *evp_md, const void *key, int key_len,
                           const unsigned char *data, size_t data_len,
                           unsigned char *md, unsigned int *md_len);
    int (*EVP_PBE_scrypt)(const char *pass, size_t passlen,
                          const unsigned char *salt, size_t saltlen,
                          uint64_t N, uint64_t r, uint64_t p, uint64_t maxmem,
                          unsigned char *key, size_t keylen);
    const void *(*EVP_chacha20_poly1305)(void);
    void *(*EVP_CIPHER_CTX_new)(void);
    void (*EVP_CIPHER_CTX_free)(void *ctx);
    int (*EVP_EncryptInit_ex)(void *ctx, const void *type, void *impl,
                              const unsigned char *key, const unsigned char *iv);
    int (*EVP_EncryptUpdate)(void *ctx, unsigned char *out, int *outl,
                             const unsigned char *in, int inl);
    int (*EVP_EncryptFinal_ex)(void *ctx, unsigned char *out, int *outl);
    int (*EVP_DecryptInit_ex)(void *ctx, const void *type, void *impl,
                              const unsigned char *key, const unsigned char *iv);
    int (*EVP_DecryptUpdate)(void *ctx, unsigned char *out, int *outl,
                             const unsigned char *in, int inl);
    int (*EVP_DecryptFinal_ex)(void *ctx, unsigned char *out, int *outl);
    int (*EVP_CIPHER_CTX_ctrl)(void *ctx, int type, int arg, void *ptr);
} rk_ossl_t;

static rk_ossl_t g_ossl;

static void rk_fallback_wipe(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

static int rk_ossl_load(void) {
    if (g_ossl.loaded) return g_ossl.ok;
    g_ossl.loaded = 1;
    g_ossl.lib = dlopen("libcrypto.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!g_ossl.lib) g_ossl.lib = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!g_ossl.lib) {
        g_ossl.lib = dlopen("libcrypto.so", RTLD_LAZY | RTLD_LOCAL);
    }
    if (!g_ossl.lib) return 0;

    *(void **)(&g_ossl.OPENSSL_cleanse) = dlsym(g_ossl.lib, "OPENSSL_cleanse");
    if (g_ossl.OPENSSL_cleanse) {
        g_ossl.cleanse_ok = 1;
    }

#define RK_LOAD(sym) do { \
    *(void **)(&g_ossl.sym) = dlsym(g_ossl.lib, #sym); \
    if (!g_ossl.sym) return 0; \
} while (0)

    RK_LOAD(OPENSSL_cleanse);
    RK_LOAD(RAND_bytes);
    RK_LOAD(OBJ_txt2nid);
    RK_LOAD(EVP_sha256);
    RK_LOAD(EVP_Digest);
    RK_LOAD(EVP_PKEY_new_raw_private_key);
    RK_LOAD(EVP_PKEY_new_raw_public_key);
    RK_LOAD(EVP_PKEY_get_raw_public_key);
    RK_LOAD(EVP_PKEY_free);
    RK_LOAD(EVP_MD_CTX_new);
    RK_LOAD(EVP_MD_CTX_free);
    RK_LOAD(EVP_DigestSignInit);
    RK_LOAD(EVP_DigestSign);
    RK_LOAD(EVP_DigestVerifyInit);
    RK_LOAD(EVP_DigestVerify);
    RK_LOAD(HMAC);
    RK_LOAD(EVP_PBE_scrypt);
    RK_LOAD(EVP_chacha20_poly1305);
    RK_LOAD(EVP_CIPHER_CTX_new);
    RK_LOAD(EVP_CIPHER_CTX_free);
    RK_LOAD(EVP_EncryptInit_ex);
    RK_LOAD(EVP_EncryptUpdate);
    RK_LOAD(EVP_EncryptFinal_ex);
    RK_LOAD(EVP_DecryptInit_ex);
    RK_LOAD(EVP_DecryptUpdate);
    RK_LOAD(EVP_DecryptFinal_ex);
    RK_LOAD(EVP_CIPHER_CTX_ctrl);
#undef RK_LOAD

    g_ossl.ok = 1;
    return 1;
}

static int rk_ed25519_nid(void) {
    int nid = g_ossl.OBJ_txt2nid("ED25519");
    return nid > 0 ? nid : RK_NID_ED25519_FALLBACK;
}

void rk_cleanse(uint8_t *buf, uint64_t len) {
    if (!buf || len == 0) return;
    if (!g_ossl.loaded) {
        (void)rk_ossl_load();
    }
    if (g_ossl.cleanse_ok) {
        g_ossl.OPENSSL_cleanse(buf, (size_t)len);
    } else {
        rk_fallback_wipe(buf, (size_t)len);
    }
}

int32_t rk_rand_bytes(uint8_t *buf, uint64_t len) {
    if (len == 0) return 0;
    if (!buf || !rk_ossl_load()) return -1;
    uint64_t off = 0;
    while (off < len) {
        uint64_t rem = len - off;
        int chunk = rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem;
        if (g_ossl.RAND_bytes(buf + off, chunk) != 1) {
            rk_cleanse(buf, len);
            return -1;
        }
        off += (uint64_t)chunk;
    }
    return 0;
}

int32_t rk_sha256(const uint8_t *data, uint64_t dlen, uint8_t *out32) {
    if (!out32 || !rk_ossl_load()) return -1;
    const void *md = g_ossl.EVP_sha256();
    if (!md) return -1;
    static const uint8_t empty = 0;
    const uint8_t *src = (dlen > 0 && data) ? data : &empty;
    unsigned int out_len = 0;
    if (g_ossl.EVP_Digest(src, (size_t)dlen, out32, &out_len, md, NULL) != 1 || out_len != 32) {
        rk_cleanse(out32, 32);
        return -1;
    }
    return 0;
}

int32_t rk_ed25519_public(const uint8_t *seed32, uint8_t *out_pk32) {
    if (!seed32 || !out_pk32 || !rk_ossl_load()) return -1;
    void *pkey = g_ossl.EVP_PKEY_new_raw_private_key(rk_ed25519_nid(), NULL, seed32, 32);
    if (!pkey) return -1;
    size_t pk_len = 32;
    int rc = g_ossl.EVP_PKEY_get_raw_public_key(pkey, out_pk32, &pk_len);
    g_ossl.EVP_PKEY_free(pkey);
    if (rc != 1 || pk_len != 32) {
        rk_cleanse(out_pk32, 32);
        return -1;
    }
    return 0;
}

int32_t rk_ed25519_sign(const uint8_t *seed32, const uint8_t *msg, uint64_t msg_len, uint8_t *out_sig64) {
    if (!seed32 || !out_sig64 || !rk_ossl_load()) return -1;
    static const uint8_t empty = 0;
    const uint8_t *src = (msg_len > 0 && msg) ? msg : &empty;
    void *pkey = g_ossl.EVP_PKEY_new_raw_private_key(rk_ed25519_nid(), NULL, seed32, 32);
    if (!pkey) return -1;
    void *ctx = g_ossl.EVP_MD_CTX_new();
    if (!ctx) {
        g_ossl.EVP_PKEY_free(pkey);
        return -1;
    }
    size_t sig_len = 64;
    int ok = g_ossl.EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1
          && g_ossl.EVP_DigestSign(ctx, out_sig64, &sig_len, src, (size_t)msg_len) == 1
          && sig_len == 64;
    g_ossl.EVP_MD_CTX_free(ctx);
    g_ossl.EVP_PKEY_free(pkey);
    if (!ok) {
        rk_cleanse(out_sig64, 64);
        return -1;
    }
    return 0;
}

int32_t rk_ed25519_verify(const uint8_t *pk32, const uint8_t *msg, uint64_t msg_len, const uint8_t *sig64) {
    if (!pk32 || !sig64 || !rk_ossl_load()) return -1;
    static const uint8_t empty = 0;
    const uint8_t *src = (msg_len > 0 && msg) ? msg : &empty;
    void *pkey = g_ossl.EVP_PKEY_new_raw_public_key(rk_ed25519_nid(), NULL, pk32, 32);
    if (!pkey) return -1;
    void *ctx = g_ossl.EVP_MD_CTX_new();
    if (!ctx) {
        g_ossl.EVP_PKEY_free(pkey);
        return -1;
    }
    int ok = g_ossl.EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1
          && g_ossl.EVP_DigestVerify(ctx, sig64, 64, src, (size_t)msg_len) == 1;
    g_ossl.EVP_MD_CTX_free(ctx);
    g_ossl.EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

int32_t rk_hmac_sha256(const uint8_t *key, uint64_t klen, const uint8_t *data, uint64_t dlen, uint8_t *out32) {
    if (!out32 || klen > (uint64_t)INT_MAX || !rk_ossl_load()) return -1;
    const void *md = g_ossl.EVP_sha256();
    if (!md) return -1;
    static const uint8_t empty = 0;
    const uint8_t *k = (klen > 0 && key) ? key : &empty;
    const uint8_t *d = (dlen > 0 && data) ? data : &empty;
    unsigned int out_len = 0;
    if (!g_ossl.HMAC(md, k, (int)klen, d, (size_t)dlen, out32, &out_len) || out_len != 32) {
        rk_cleanse(out32, 32);
        return -1;
    }
    return 0;
}

int32_t rk_scrypt(const uint8_t *pass, uint64_t pass_len,
                  const uint8_t *salt, uint64_t salt_len,
                  uint64_t N, uint64_t r, uint64_t p, uint64_t maxmem,
                  uint8_t *out, uint64_t out_len) {
    if (!out || out_len == 0 || !rk_ossl_load()) return -1;
    static const uint8_t empty = 0;
    const char *pw = (pass_len > 0 && pass) ? (const char *)pass : (const char *)&empty;
    const uint8_t *sl = (salt_len > 0 && salt) ? salt : &empty;
    if (g_ossl.EVP_PBE_scrypt(pw, (size_t)pass_len, sl, (size_t)salt_len,
                              N, r, p, maxmem, out, (size_t)out_len) != 1) {
        rk_cleanse(out, out_len);
        return -1;
    }
    return 0;
}

int32_t rk_chacha20_poly1305_seal(const uint8_t *key32, const uint8_t *nonce12,
                                  const uint8_t *aad, uint64_t aad_len,
                                  const uint8_t *pt, uint64_t pt_len,
                                  uint8_t *out_ct_tag) {
    if (!key32 || !nonce12 || !out_ct_tag || !rk_ossl_load()) return -1;
    if (aad_len > (uint64_t)INT_MAX || pt_len > (uint64_t)INT_MAX) return -1;
    const void *cipher = g_ossl.EVP_chacha20_poly1305();
    if (!cipher) return -1;
    void *ctx = g_ossl.EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int ok = 0;
    int outl = 0;
    int total = 0;
    if (g_ossl.EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) goto done;
    if (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, RK_EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1) goto done;
    if (g_ossl.EVP_EncryptInit_ex(ctx, NULL, NULL, key32, nonce12) != 1) goto done;
    if (aad_len > 0) {
        if (!aad) goto done;
        if (g_ossl.EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1) goto done;
    }
    if (pt_len > 0) {
        if (!pt) goto done;
        if (g_ossl.EVP_EncryptUpdate(ctx, out_ct_tag, &outl, pt, (int)pt_len) != 1) goto done;
        total += outl;
    }
    if (g_ossl.EVP_EncryptFinal_ex(ctx, out_ct_tag + total, &outl) != 1) goto done;
    total += outl;
    if (total != (int)pt_len) goto done;
    if (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, RK_EVP_CTRL_AEAD_GET_TAG, 16, out_ct_tag + total) != 1) goto done;
    ok = 1;

done:
    g_ossl.EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        rk_cleanse(out_ct_tag, pt_len + 16);
        return -1;
    }
    return 0;
}

int32_t rk_chacha20_poly1305_open(const uint8_t *key32, const uint8_t *nonce12,
                                  const uint8_t *aad, uint64_t aad_len,
                                  const uint8_t *ct_tag, uint64_t ct_tag_len,
                                  uint8_t *out_pt) {
    if (!key32 || !nonce12 || !ct_tag || ct_tag_len < 16 || !rk_ossl_load()) return -1;
    uint64_t ct_len = ct_tag_len - 16;
    if (aad_len > (uint64_t)INT_MAX || ct_len > (uint64_t)INT_MAX) return -1;
    if (ct_len > 0 && !out_pt) return -1;
    const void *cipher = g_ossl.EVP_chacha20_poly1305();
    if (!cipher) return -1;
    void *ctx = g_ossl.EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    static uint8_t empty_out = 0;
    uint8_t *dst = ct_len > 0 ? out_pt : &empty_out;
    uint8_t tag_copy[16];
    memcpy(tag_copy, ct_tag + ct_len, 16);

    int ok = 0;
    int outl = 0;
    int total = 0;
    if (g_ossl.EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) goto done;
    if (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, RK_EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1) goto done;
    if (g_ossl.EVP_DecryptInit_ex(ctx, NULL, NULL, key32, nonce12) != 1) goto done;
    if (aad_len > 0) {
        if (!aad) goto done;
        if (g_ossl.EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1) goto done;
    }
    if (ct_len > 0) {
        if (g_ossl.EVP_DecryptUpdate(ctx, dst, &outl, ct_tag, (int)ct_len) != 1) goto done;
        total += outl;
    }
    if (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, RK_EVP_CTRL_AEAD_SET_TAG, 16, tag_copy) != 1) goto done;
    if (g_ossl.EVP_DecryptFinal_ex(ctx, dst + total, &outl) != 1) goto done;
    total += outl;
    if (total != (int)ct_len) goto done;
    ok = 1;

done:
    rk_cleanse(tag_copy, sizeof(tag_copy));
    g_ossl.EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        if (ct_len > 0) rk_cleanse(out_pt, ct_len);
        return -1;
    }
    return 0;
}
