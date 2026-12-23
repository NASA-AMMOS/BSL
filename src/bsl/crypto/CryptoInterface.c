/*
 * Copyright (c) 2025-2026 The Johns Hopkins University Applied Physics
 * Laboratory LLC.
 *
 * This file is part of the Bundle Protocol Security Library (BSL).
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * This work was performed for the Jet Propulsion Laboratory, California
 * Institute of Technology, sponsored by the United States Government under
 * the prime contract 80NM0018D0004 between the Caltech and NASA under
 * subcontract 1700763.
 */
/** @file
 * @ingroup crypto
 * Backend cryptography implementation
 */
#include "CryptoInterface.h"

#include "KeyParam.h"

#include "bsl/BPSecLib_Private.h"
#include "bsl/front/TextUtil.h"
#include "bsl/dynamic/Variant.h"

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>

#if defined(HAVE_VALGRIND)
#include <valgrind/memcheck.h>
#endif /* defined(HAVE_VALGRIND) */

/// The symbol @c OSSL_SIGNATURE_PARAM_NONCE_TYPE defined in v3.2.0
#define OPENSSL_CAN_ECDSA_DETERMINISTIC (OPENSSL_VERSION_NUMBER >= 0x30200000L)
/// The algorithms for ML-DSA are available in v3.5.0
#define OPENSSL_CAN_MLDSA (OPENSSL_VERSION_NUMBER >= 0x30500000L)
/// Preferred and minimum block size for sequential processing
#define BSL_CRYPTO_MIN_BLOCK_SIZE (1 << 10)

extern BSL_KeyStore_Descriptors_t BSL_KeyStore_State;

/// Random bytes generator
static BSL_Crypto_RandBytesFn rand_bytes_generator = RAND_bytes;

void BSL_Crypto_SetRngGenerator(BSL_Crypto_RandBytesFn rand_gen_fn)
{
    rand_bytes_generator = rand_gen_fn;
}

/**
 * wrapped key always 8 bytes greater than CEK and always a multiple of 8 @cite rfc3394
 */
static const size_t BSL_CRYPTO_AESKW_BLOCK_SIZE = 8;

int BSL_Crypto_UnwrapKey(BSL_Crypto_KeyHandle_t kek_handle, const BSL_Data_t *wrapped_key,
                         BSL_Crypto_KeyHandle_t *cek_handle)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(kek_handle);
    ASSERT_ARG_NONNULL(wrapped_key);
    ASSERT_ARG_NONNULL(cek_handle);
    // GCOV_EXCL_STOP
    *cek_handle = NULL;

    if (wrapped_key->len < 2 * BSL_CRYPTO_AESKW_BLOCK_SIZE)
    {
        BSL_LOG_ERR("Wrapped key size %zu is too small to unwrap", wrapped_key->len);
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    if (wrapped_key->len % BSL_CRYPTO_AESKW_BLOCK_SIZE != 0)
    {
        BSL_LOG_ERR("Wrapped key size %zu is not a multiple of %zu", wrapped_key->len, BSL_CRYPTO_AESKW_BLOCK_SIZE);
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_START
    if (UNLIKELY(wrapped_key->len > INT_MAX))
    {
        BSL_LOG_ERR("Wrapped key size %zu is too large to unwrap", wrapped_key->len);
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_STOP

    int retval = BSL_SUCCESS;
    int res;

    BSL_Data_t kek_view;
    CHK_PRECONDITION(BSL_SUCCESS == BSL_KeyStore_State.get_keymat(kek_handle, &kek_view));

    const EVP_CIPHER *cipher;
    switch (kek_view.len)
    {
        case 16:
        {
            cipher = EVP_aes_128_wrap();
            break;
        }
        case 24:
        {
            cipher = EVP_aes_192_wrap();
            break;
        }
        case 32:
        {
            cipher = EVP_aes_256_wrap();
            break;
        }
        // GCOV_EXCL_START
        default:
            BSL_LOG_DEBUG("UNWRAP AES MODE INVALID");
            return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
            // GCOV_EXCL_STOP
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    // GCOV_EXCL_START
    if (UNLIKELY(ctx == NULL))
    {
        BSL_LOG_ERR("Could not create cipher context");
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_STOP

    BSL_Data_t cek_keymat;
    // GCOV_EXCL_START
    res = BSL_Data_InitBuffer(&cek_keymat, wrapped_key->len - BSL_CRYPTO_AESKW_BLOCK_SIZE);
    if (BSL_SUCCESS != res)
    {
        retval = res;
    }
    // GCOV_EXCL_STOP

    if (BSL_SUCCESS == retval)
    {
        BSL_LOG_PLAINTEXT_PTR("using KEK", cek_handle, kek_view.ptr, kek_view.len);
        res = EVP_DecryptInit_ex(ctx, cipher, NULL, kek_view.ptr, NULL);
        // GCOV_EXCL_START
        if (res != 1)
        {
            BSL_LOG_ERR("EVP_DecryptInit_ex: %s", ERR_error_string(ERR_get_error(), NULL));
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
        EVP_CIPHER_CTX_set_padding(ctx, 0);
    }

    BSL_KeyStore_State.update_stats(kek_handle, 1, cek_keymat.len);

    int out_len;
    if (BSL_SUCCESS == retval)
    {
        out_len = (int)cek_keymat.len;
        BSL_LOG_PLAINTEXT_PTR("wrapped key", cek_handle, wrapped_key->ptr, wrapped_key->len);
        res = EVP_DecryptUpdate(ctx, cek_keymat.ptr, &out_len, wrapped_key->ptr, (int)wrapped_key->len);
        // GCOV_EXCL_START
        if (res != 1)
        {
            BSL_LOG_ERR("EVP_DecryptUpdate: %s", ERR_error_string(ERR_get_error(), NULL));
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
        else
        {
            cek_keymat.len = (size_t)out_len;
        }
    }

    if (BSL_SUCCESS == retval)
    {
        out_len = 0;
        // AES-KW auth tag is already applied above
        res = EVP_DecryptFinal_ex(ctx, NULL, &out_len);
        // GCOV_EXCL_START
        if (res != 1)
        {
            BSL_LOG_ERR("Failed DecryptFinal: %s", ERR_error_string(ERR_get_error(), NULL));
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        else if (out_len > 0)
        {
            BSL_LOG_ERR("Key wrap without padding should not have any final data");
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
        BSL_LOG_PLAINTEXT_PTR("unwrapped key", cek_handle, cek_keymat.ptr, cek_keymat.len);
    }

    EVP_CIPHER_CTX_free(ctx);

    if (BSL_SUCCESS == retval)
    {
        retval = BSL_Crypto_LoadKey(cek_keymat.ptr, cek_keymat.len, cek_handle);
    }
    BSL_Data_Deinit(&cek_keymat);

    return retval;
}

int BSL_Crypto_WrapKey(BSL_Crypto_KeyHandle_t kek_handle, BSL_Crypto_KeyHandle_t cek_handle, BSL_Data_t *wrapped_key)
{
    // GCOV_EXCL_START
    CHK_ARG_NONNULL(kek_handle);
    CHK_ARG_NONNULL(cek_handle);
    CHK_ARG_NONNULL(wrapped_key);
    // GCOV_EXCL_STOP

    int retval = BSL_SUCCESS;
    int res;

    BSL_Data_t kek_view;
    CHK_PRECONDITION(BSL_SUCCESS == BSL_KeyStore_State.get_keymat(kek_handle, &kek_view));

    BSL_Data_t cek_view;
    CHK_PRECONDITION(BSL_SUCCESS == BSL_KeyStore_State.get_keymat(cek_handle, &cek_view));

    if (cek_view.len < BSL_CRYPTO_AESKW_BLOCK_SIZE)
    {
        BSL_LOG_ERR("Wrapped key size %zu is too small to wrap", cek_view.len);
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    if (cek_view.len % BSL_CRYPTO_AESKW_BLOCK_SIZE != 0)
    {
        BSL_LOG_ERR("Wrapped key size %zu is not a multiple of %zu", cek_view.len, BSL_CRYPTO_AESKW_BLOCK_SIZE);
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_START
    if (UNLIKELY(cek_view.len > INT_MAX))
    {
        BSL_LOG_ERR("Wrapped key size %zu is too large to wrap", cek_view.len);
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_STOP

    const EVP_CIPHER *cipher;
    switch (kek_view.len)
    {
        case 16:
        {
            cipher = EVP_aes_128_wrap();
            break;
        }
        case 24:
        {
            cipher = EVP_aes_192_wrap();
            break;
        }
        case 32:
        {
            cipher = EVP_aes_256_wrap();
            break;
        }
        // GCOV_EXCL_START
        default:
            BSL_LOG_DEBUG("WRAP AES MODE INVALID");
            return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
            // GCOV_EXCL_STOP
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    // GCOV_EXCL_START
    if (UNLIKELY(ctx == NULL))
    {
        BSL_LOG_ERR("Could not create cipher context");
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_STOP

    res = BSL_Data_Resize(wrapped_key, cek_view.len + BSL_CRYPTO_AESKW_BLOCK_SIZE);
    // GCOV_EXCL_START
    if (BSL_SUCCESS != res)
    {
        retval = res;
    }
    // GCOV_EXCL_STOP

    if (BSL_SUCCESS == retval)
    {
        BSL_LOG_PLAINTEXT_PTR("using KEK", cek_handle, kek_view.ptr, kek_view.len);
        res = EVP_EncryptInit_ex(ctx, cipher, NULL, kek_view.ptr, NULL);
        // GCOV_EXCL_START
        if (res != 1)
        {
            BSL_LOG_ERR("EVP_EncryptInit_ex: %s", ERR_error_string(ERR_get_error(), NULL));
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
    }

    BSL_KeyStore_State.update_stats(kek_handle, 1, cek_view.len);

    int out_len;
    if (BSL_SUCCESS == retval)
    {
        out_len = (int)wrapped_key->len;
        BSL_LOG_PLAINTEXT_PTR("unwrapped key", cek_handle, cek_view.ptr, cek_view.len);
        res = EVP_EncryptUpdate(ctx, (unsigned char *)wrapped_key->ptr, &out_len, cek_view.ptr, (int)cek_view.len);
        // GCOV_EXCL_START
        if (res != 1)
        {
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
        wrapped_key->len = (size_t)out_len;
    }

    if (BSL_SUCCESS == retval)
    {
        out_len = 0;
        res     = EVP_EncryptFinal_ex(ctx, NULL, &out_len);
        // GCOV_EXCL_START
        if (res != 1)
        {
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        else if (out_len > 0)
        {
            BSL_LOG_ERR("Key wrap without padding should not have any final data");
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
        BSL_LOG_PLAINTEXT_PTR("wrapped key", cek_handle, wrapped_key->ptr, wrapped_key->len);
    }

    EVP_CIPHER_CTX_free(ctx);

    return retval;
}

// work-around allowance for empty salt and info
static const uint8_t BSL_Crypto_zero = 0;

#define BSL_Crypto_PtrOrZero(ptr) (ptr) ? (ptr) : (void *)&BSL_Crypto_zero

int BSL_Crypto_KDF(BSL_Crypto_KeyHandle_t kdk_handle, BSL_Crypto_KDFVariant_t func, const BSL_Data_t *salt,
                   const BSL_Data_t *info, size_t keylen, BSL_Crypto_KeyHandle_t *cek_handle)
{
    // GCOV_EXCL_START
    CHK_ARG_NONNULL(cek_handle);
    *cek_handle = NULL;
    CHK_ARG_NONNULL(kdk_handle);
    CHK_ARG_NONNULL(salt);
    CHK_ARG_NONNULL(info);
    CHK_PRECONDITION(keylen > 0);
    // GCOV_EXCL_STOP

    char *digest_name;
    switch (func)
    {
        case BSL_CRYPTO_KDF_HKDF_SHA_256:
            digest_name = SN_sha256;
            break;
        case BSL_CRYPTO_KDF_HKDF_SHA_512:
            digest_name = SN_sha512;
            break;
            // GCOV_EXCL_START
        default:
            BSL_LOG_ERR("Invalid KDF func %d", func);
            return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
            // GCOV_EXCL_STOP
    }

    int retval = BSL_SUCCESS;
    int res;

    BSL_Data_t kdk_view;
    CHK_PRECONDITION(BSL_SUCCESS == BSL_KeyStore_State.get_keymat(kdk_handle, &kdk_view));

    BSL_Data_t cek_keymat;
    res = BSL_Data_InitBuffer(&cek_keymat, keylen);
    // GCOV_EXCL_START
    if (BSL_SUCCESS != res)
    {
        retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_STOP

    EVP_KDF *kdf = NULL;
    if (BSL_SUCCESS == retval)
    {
        kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
        // GCOV_EXCL_START
        if (!kdf)
        {
            BSL_LOG_ERR("EVP_KDF_fetch: %s", ERR_error_string(ERR_get_error(), NULL));
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
    }

    EVP_KDF_CTX *kctx = NULL;
    if (BSL_SUCCESS == retval)
    {
        kctx = EVP_KDF_CTX_new(kdf);
        // GCOV_EXCL_START
        if (UNLIKELY(kctx == NULL))
        {
            BSL_LOG_ERR("EVP_KDF_CTX_new: %s", ERR_error_string(ERR_get_error(), NULL));
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
    }
    if (kdf)
    {
        EVP_KDF_free(kdf);
    }

    if (BSL_SUCCESS == retval)
    {
        OSSL_PARAM  params[5];
        OSSL_PARAM *par = params;

        *par++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, strlen(digest_name));
        BSL_LOG_PLAINTEXT_PTR("using key", kctx, kdk_view.ptr, kdk_view.len);
        *par++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, kdk_view.ptr, kdk_view.len);
        BSL_LOG_PLAINTEXT_PTR("using salt", kctx, salt->ptr, salt->len);
        *par++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, BSL_Crypto_PtrOrZero(salt->ptr), salt->len);
        BSL_LOG_PLAINTEXT_PTR("using info", kctx, info->ptr, info->len);
        *par++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, BSL_Crypto_PtrOrZero(info->ptr), info->len);
        *par   = OSSL_PARAM_construct_end();

        BSL_KeyStore_State.update_stats(kdk_handle, 1, cek_keymat.len);

        res = EVP_KDF_derive(kctx, cek_keymat.ptr, cek_keymat.len, params);
        BSL_LOG_DEBUG("EVP_KDF_derive gave %zu bytes, return %d", cek_keymat.len, res);
        BSL_LOG_PLAINTEXT_PTR("KDF out", kctx, cek_keymat.ptr, cek_keymat.len);
        // GCOV_EXCL_START
        if (res <= 0)
        {
            BSL_LOG_ERR("EVP_KDF_derive: %s", ERR_error_string(ERR_get_error(), NULL));
            retval = BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
    }
    if (kctx)
    {
        EVP_KDF_CTX_free(kctx);
    }

    if (BSL_SUCCESS == retval)
    {
        retval = BSL_Crypto_LoadKey(cek_keymat.ptr, cek_keymat.len, cek_handle);
    }

    BSL_Data_Deinit(&cek_keymat);
    return retval;
}

int BSL_AuthCtx_Init(BSL_AuthCtx_t *hmac_ctx, BSL_Crypto_KeyHandle_t keyhandle, BSL_Crypto_SHAVariant_e sha_var)
{
    // GCOV_EXCL_START
    CHK_ARG_NONNULL(hmac_ctx);
    CHK_ARG_NONNULL(keyhandle);
    // GCOV_EXCL_STOP

    char *digest_name;
    switch (sha_var)
    {
        case BSL_CRYPTO_SHA_256:
            digest_name = SN_sha256;
            break;
        case BSL_CRYPTO_SHA_384:
            digest_name = SN_sha384;
            break;
        case BSL_CRYPTO_SHA_512:
            digest_name = SN_sha512;
            break;
            // GCOV_EXCL_START
        default:
            BSL_LOG_ERR("Invalid SHA variant %d", sha_var);
            return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
            // GCOV_EXCL_STOP
    }

    hmac_ctx->keyhandle = BSL_KeyStore_State.acquire_key(keyhandle);
    CHK_PRECONDITION(hmac_ctx->keyhandle);

    BSL_Data_t key_view;
    CHK_PRECONDITION(BSL_SUCCESS == BSL_KeyStore_State.get_keymat(hmac_ctx->keyhandle, &key_view));

    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    CHK_PRECONDITION(mac != NULL);

    hmac_ctx->libhandle = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    CHK_PRECONDITION(hmac_ctx->libhandle != NULL);

    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest_name, strlen(digest_name)),
        OSSL_PARAM_construct_end(),
    };

    BSL_LOG_PLAINTEXT_PTR("using key", hmac_ctx, key_view.ptr, key_view.len);
    int res = EVP_MAC_init(hmac_ctx->libhandle, key_view.ptr, key_view.len, params);
    // GCOV_EXCL_START
    if (res <= 0)
    {
        BSL_LOG_ERR("EVP_MAC_init with HMAC %s: %s", digest_name, ERR_error_string(ERR_get_error(), NULL));
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_STOP

    hmac_ctx->block_size = EVP_MAC_CTX_get_block_size(hmac_ctx->libhandle);
    BSL_LOG_DEBUG("MAC block size %zu", hmac_ctx->block_size);
    if (hmac_ctx->block_size < BSL_CRYPTO_MIN_BLOCK_SIZE)
    {
        hmac_ctx->block_size = BSL_CRYPTO_MIN_BLOCK_SIZE;
    }

    res = BSL_Data_InitBuffer(&hmac_ctx->in_buf, hmac_ctx->block_size);
    CHK_PROPERTY(BSL_SUCCESS == res);

    BSL_KeyStore_State.update_stats(keyhandle, 1, 0);

    return 0;
}

int BSL_AuthCtx_DigestBuffer(BSL_AuthCtx_t *hmac_ctx, const void *data, size_t data_len)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(hmac_ctx);
    ASSERT_ARG_NONNULL(data);
    CHK_PRECONDITION(data_len > 0);
    CHK_PRECONDITION(data_len <= INT_MAX);
    // GCOV_EXCL_STOP

    BSL_LOG_PLAINTEXT_PTR("data in", hmac_ctx, data, data_len);
    int res = EVP_MAC_update(hmac_ctx->libhandle, data, data_len);
    BSL_LOG_DEBUG("EVP_MAC_update took %zu bytes, return %d", data_len, res);
    CHK_PROPERTY(res == 1);

    BSL_KeyStore_State.update_stats(hmac_ctx->keyhandle, 0, data_len);

    return 0;
}

int BSL_AuthCtx_DigestSeq(BSL_AuthCtx_t *hmac_ctx, BSL_SeqReader_t *reader)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(hmac_ctx);
    ASSERT_ARG_NONNULL(reader);
    // GCOV_EXCL_STOP

    while (true)
    {
        // read until there is no more
        size_t block_size = hmac_ctx->block_size;
        BSL_SeqReader_Get(reader, hmac_ctx->in_buf.ptr, &block_size);
        if (block_size == 0)
        {
            break;
        }

        BSL_LOG_PLAINTEXT_PTR("data in", hmac_ctx, hmac_ctx->in_buf.ptr, block_size);
        int res = EVP_MAC_update(hmac_ctx->libhandle, hmac_ctx->in_buf.ptr, block_size);
        BSL_LOG_DEBUG("EVP_MAC_update took %zu bytes, return %d", block_size, res);
        CHK_PROPERTY(res == 1);

        BSL_KeyStore_State.update_stats(hmac_ctx->keyhandle, 0, block_size);
    }

    return 0;
}

int BSL_AuthCtx_Finalize(BSL_AuthCtx_t *hmac_ctx, BSL_Data_t *tag)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(hmac_ctx);
    ASSERT_ARG_NONNULL(tag);
    // GCOV_EXCL_STOP

    // get the needed tag size
    size_t size = EVP_MAC_CTX_get_mac_size(hmac_ctx->libhandle);
    CHK_PROPERTY(size > 0);
    CHK_PROPERTY(size <= INT_MAX);

    int res = BSL_Data_Resize(tag, size);
    // GCOV_EXCL_START
    if (BSL_SUCCESS != res)
    {
        return res;
    }
    // GCOV_EXCL_STOP

    res = EVP_MAC_final(hmac_ctx->libhandle, tag->ptr, &size, tag->len);
    BSL_LOG_DEBUG("EVP_MAC_final gave %zu bytes, return %d", size, res);
    CHK_PROPERTY(res == 1);
    BSL_LOG_PLAINTEXT_PTR("tag out", hmac_ctx, tag->ptr, size);

    return BSL_SUCCESS;
}

void BSL_AuthCtx_Deinit(BSL_AuthCtx_t *hmac_ctx)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(hmac_ctx);
    // GCOV_EXCL_STOP

    BSL_Data_Deinit(&hmac_ctx->in_buf);
    EVP_MAC_CTX_free(hmac_ctx->libhandle);
    BSL_KeyStore_State.release_key(hmac_ctx->keyhandle);

    memset(hmac_ctx, 0, sizeof(BSL_AuthCtx_t));
}

#define MLDSA_SHAKE256_SIZE 64

/** BSL_SigCtx_t::libhandle data specific to ML-DSA needs.
 */
typedef struct
{
    /// Option to use deterministic nonce (when signing)
    bool nonce_deterministic;
    /// Constructed key for signing or verifying
    EVP_PKEY *key;
    /// OpenSSL name for the signing algorithm
    const char *sign_name;

} BSL_Crypto_ExtHash_Data_t;

/** Shared signature context logic between signing and verifying.
 */
static int BSL_SigCtx_CommonInit(BSL_SigCtx_t *ctx, EVP_PKEY **key, char **digest_name, bool nonce_deterministic)
{
    int64_t alg_need_crv = 0; // fully specified algorithm curve
    switch (ctx->variant)
    {
        case BSL_CRYPTO_ECDSA_P256_SHA_256:
            ctx->mode    = BSL_CRYPTO_SIGNMODE_SEQUENTIAL;
            alg_need_crv = BSL_CRYPTO_KEYPARAM_CRV_P256;
            *digest_name = SN_sha256;
            break;
        case BSL_CRYPTO_ECDSA_P384_SHA_384:
            ctx->mode    = BSL_CRYPTO_SIGNMODE_SEQUENTIAL;
            alg_need_crv = BSL_CRYPTO_KEYPARAM_CRV_P384;
            *digest_name = SN_sha384;
            break;
        case BSL_CRYPTO_ECDSA_P521_SHA_512:
            ctx->mode    = BSL_CRYPTO_SIGNMODE_SEQUENTIAL;
            alg_need_crv = BSL_CRYPTO_KEYPARAM_CRV_P521;
            *digest_name = SN_sha512;
            break;
        case BSL_CRYPTO_MLDSA_44:
        case BSL_CRYPTO_MLDSA_65:
        case BSL_CRYPTO_MLDSA_87:
        {
#if OPENSSL_CAN_MLDSA // guard use of define names
            ctx->mode = BSL_CRYPTO_SIGNMODE_EXTHASH;
            // digest for data, not signature name
            *digest_name = SN_shake256;

            BSL_Crypto_ExtHash_Data_t *libctx = BSL_malloc(sizeof(BSL_Crypto_ExtHash_Data_t));
            ASSERT_PROPERTY(libctx != NULL);
            memset(libctx, 0, sizeof(BSL_Crypto_ExtHash_Data_t));
            // actual data
            libctx->nonce_deterministic = nonce_deterministic;
            // finalize signature name
            if (ctx->variant == BSL_CRYPTO_MLDSA_44)
            {
                libctx->sign_name = SN_ML_DSA_44;
            }
            else if (ctx->variant == BSL_CRYPTO_MLDSA_65)
            {
                libctx->sign_name = SN_ML_DSA_65;
            }
            else if (ctx->variant == BSL_CRYPTO_MLDSA_87)
            {
                libctx->sign_name = SN_ML_DSA_87;
            }

            ctx->libctx = libctx;
            break;
#else
            // GCOV_EXCL_START
            (void)nonce_deterministic;
            return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
            // GCOV_EXCL_STOP
#endif // OPENSSL_CAN_MLDSA
        }
            // GCOV_EXCL_START
        default:
            BSL_LOG_ERR("Invalid sign variant %d", ctx->variant);
            return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
            // GCOV_EXCL_STOP
    }

    const BSL_Variant_t *key_kty_var = BSL_KeyStore_State.get_parameter(ctx->keyhandle, BSL_CRYPTO_KEYPARAM_KTY);
    CHK_PRECONDITION(key_kty_var);
    int64_t key_kty;
    CHK_PRECONDITION(BSL_SUCCESS == BSL_Variant_GetAsInt64(key_kty_var, &key_kty));

    if (key_kty == BSL_CRYPTO_KEYPARAM_TYPE_EC2)
    {
        const BSL_Variant_t *key_crv_var =
            BSL_KeyStore_State.get_parameter(ctx->keyhandle, BSL_CRYPTO_KEYPARAM_EC2_CRV);
        CHK_PRECONDITION(key_crv_var);
        int64_t key_crv;
        CHK_PRECONDITION(BSL_SUCCESS == BSL_Variant_GetAsInt64(key_crv_var, &key_crv));
        CHK_PRECONDITION(key_crv == alg_need_crv);

        const char *grp_name = NULL;
        switch (key_crv)
        {
            case BSL_CRYPTO_KEYPARAM_CRV_P256:
                grp_name       = "P-256";
                ctx->coord_len = 32;
                break;
            case BSL_CRYPTO_KEYPARAM_CRV_P384:
                grp_name       = "P-384";
                ctx->coord_len = 48;
                break;
            case BSL_CRYPTO_KEYPARAM_CRV_P521:
                grp_name       = "P-521";
                ctx->coord_len = 66;
                break;
            // GCOV_EXCL_START
            default:
                return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
            // GCOV_EXCL_STOP
        }

        const BSL_Variant_t *key_x_var = BSL_KeyStore_State.get_parameter(ctx->keyhandle, BSL_CRYPTO_KEYPARAM_EC2_X);
        CHK_PRECONDITION(key_x_var);
        BSL_Data_t key_x;
        CHK_PRECONDITION(BSL_SUCCESS == BSL_Variant_GetAsBytestr(key_x_var, &key_x));
        CHK_PRECONDITION(key_x.len == ctx->coord_len);

        const BSL_Variant_t *key_y_var = BSL_KeyStore_State.get_parameter(ctx->keyhandle, BSL_CRYPTO_KEYPARAM_EC2_Y);
        CHK_PRECONDITION(key_y_var);
        BSL_Data_t key_y;
        CHK_PRECONDITION(BSL_SUCCESS == BSL_Variant_GetAsBytestr(key_y_var, &key_y));
        CHK_PRECONDITION(key_y.len == ctx->coord_len);

        const BSL_Variant_t *key_d_var = BSL_KeyStore_State.get_parameter(ctx->keyhandle, BSL_CRYPTO_KEYPARAM_EC2_D);
        // present only for private keys
        BSL_Data_t key_d = BSL_DATA_INIT_NULL;
        if (key_d_var)
        {
            CHK_PRECONDITION(BSL_SUCCESS == BSL_Variant_GetAsBytestr(key_d_var, &key_d));
        }

        OSSL_PARAM_BLD *param_bld = OSSL_PARAM_BLD_new();
        CHK_PRECONDITION(param_bld);
        OSSL_PARAM_BLD_push_utf8_string(param_bld, OSSL_PKEY_PARAM_GROUP_NAME, grp_name, 0);

        // SEC1 point buffer 0x04 || X || Y
        BSL_Data_t pubdata;
        BSL_Data_InitBuffer(&pubdata, 1 + 2 * ctx->coord_len);
        pubdata.ptr[0] = 0x04;
        memcpy(pubdata.ptr + 1, key_x.ptr, key_x.len);
        memcpy(pubdata.ptr + 1 + ctx->coord_len, key_y.ptr, key_y.len);
        OSSL_PARAM_BLD_push_octet_string(param_bld, OSSL_PKEY_PARAM_PUB_KEY, pubdata.ptr, pubdata.len);

        BIGNUM *key_d_bn = NULL;
        if (key_d.len > 0)
        {
            key_d_bn = BN_bin2bn(key_d.ptr, (int)key_d.len, 0);
            OSSL_PARAM_BLD_push_BN(param_bld, OSSL_PKEY_PARAM_PRIV_KEY, key_d_bn);
        }

        OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(param_bld);
        OSSL_PARAM_BLD_free(param_bld);
        CHK_PRECONDITION(params);

        EVP_PKEY_CTX *keyctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        CHK_PRECONDITION(keyctx);
        CHK_PRECONDITION(1 == EVP_PKEY_fromdata_init(keyctx));

        int res = EVP_PKEY_fromdata(keyctx, key, EVP_PKEY_KEYPAIR, params);
        CHK_PROPERTY(*key);

        EVP_PKEY_CTX_free(keyctx);
        OSSL_PARAM_free(params);
        if (key_d_bn)
        {
            BN_free(key_d_bn);
        }
        BSL_Data_Deinit(&pubdata);

        // GCOV_EXCL_START
        if (res != 1)
        {
            BSL_LOG_ERR("Failed to convert EC2 key");
            EVP_PKEY_free(*key);
            return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
    }
    else if (key_kty == BSL_CRYPTO_KEYPARAM_TYPE_AKP)
    {
        const BSL_Crypto_ExtHash_Data_t *libctx = ctx->libctx;
        CHK_PRECONDITION(libctx);

        const BSL_Variant_t *key_pub_var =
            BSL_KeyStore_State.get_parameter(ctx->keyhandle, BSL_CRYPTO_KEYPARAM_AKP_PUB);
        CHK_PRECONDITION(key_pub_var);
        BSL_Data_t key_pub;
        CHK_PRECONDITION(BSL_SUCCESS == BSL_Variant_GetAsBytestr(key_pub_var, &key_pub));

        const BSL_Variant_t *key_priv_var =
            BSL_KeyStore_State.get_parameter(ctx->keyhandle, BSL_CRYPTO_KEYPARAM_AKP_PRIV);
        // present only for private keys
        BSL_Data_t key_priv = BSL_DATA_INIT_NULL;
        if (key_priv_var)
        {
            CHK_PRECONDITION(BSL_SUCCESS == BSL_Variant_GetAsBytestr(key_priv_var, &key_priv));
        }

        OSSL_PARAM_BLD *param_bld = OSSL_PARAM_BLD_new();
        CHK_PRECONDITION(param_bld);

        OSSL_PARAM_BLD_push_octet_string(param_bld, OSSL_PKEY_PARAM_PUB_KEY, key_pub.ptr, key_pub.len);
#if OPENSSL_CAN_MLDSA // guard use of define names
        if (key_priv.len > 0)
        {
            OSSL_PARAM_BLD_push_octet_string(param_bld, OSSL_PKEY_PARAM_ML_DSA_SEED, key_priv.ptr, key_priv.len);
        }
#endif // OPENSSL_CAN_MLDSA

        OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(param_bld);
        OSSL_PARAM_BLD_free(param_bld);
        CHK_PRECONDITION(params);

        // algorithm name from key alg
        EVP_PKEY_CTX *keyctx = EVP_PKEY_CTX_new_from_name(NULL, libctx->sign_name, NULL);
        CHK_PRECONDITION(keyctx);
        CHK_PRECONDITION(1 == EVP_PKEY_fromdata_init(keyctx));

        int res = EVP_PKEY_fromdata(keyctx, key, EVP_PKEY_KEYPAIR, params);

        EVP_PKEY_CTX_free(keyctx);
        OSSL_PARAM_free(params);
        CHK_PROPERTY(*key);

        // GCOV_EXCL_START
        if (res != 1)
        {
            BSL_LOG_ERR("Failed to convert AKP key");
            EVP_PKEY_free(*key);
            return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
        }
        // GCOV_EXCL_STOP
    }
    else
    {
        BSL_LOG_ERR("Unhandled key kty value %" PRId64, key_kty);
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    return BSL_SUCCESS;
}

/** Shared digest context preparation for ML-DSA signing and verifying.
 * @return 1 if successful or an openssl error code.
 */
static int BSL_SigCtx_MldsaPrep(EVP_MD_CTX *mdctx, EVP_PKEY *key)
{
    int res;

    EVP_MD *md = EVP_MD_fetch(NULL, "SHAKE256", NULL);
    CHK_PRECONDITION(md);

    // Compute key digest "tr"
    res = EVP_DigestInit_ex2(mdctx, md, NULL);
    // context already keeps its reference
    EVP_MD_free(md);
    // GCOV_EXCL_START
    if (1 != res)
    {
        BSL_LOG_ERR("EVP_DigestInit_ex2: %s", ERR_error_string(ERR_get_error(), NULL));
        return res;
    }
    // GCOV_EXCL_STOP
    {
        size_t publen;
        res = EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0, &publen);
        // GCOV_EXCL_START
        if (1 != res)
        {
            BSL_LOG_ERR("Failed to get OSSL_PKEY_PARAM_PUB_KEY: %s", ERR_error_string(ERR_get_error(), NULL));
            return res;
        }
        // GCOV_EXCL_STOP
        uint8_t *pubdata = BSL_malloc(publen);
        ASSERT_PROPERTY(pubdata != NULL);
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, pubdata, publen, &publen);

        res = EVP_DigestUpdate(mdctx, pubdata, publen);
        BSL_free(pubdata);
        // GCOV_EXCL_START
        if (1 != res)
        {
            BSL_LOG_ERR("EVP_DigestUpdate: %s", ERR_error_string(ERR_get_error(), NULL));
            return res;
        }
        // GCOV_EXCL_STOP
    }

    uint8_t      tr_val[MLDSA_SHAKE256_SIZE];
    unsigned int tr_len = MLDSA_SHAKE256_SIZE;
    // actual tr output
    res = EVP_DigestFinalXOF(mdctx, tr_val, tr_len);
    // GCOV_EXCL_START
    if (1 != res)
    {
        BSL_LOG_ERR("EVP_DigestFinalXOF: %s", ERR_error_string(ERR_get_error(), NULL));
        return res;
    }
    // GCOV_EXCL_STOP

    // Start of message digest "mu"
    res = EVP_DigestInit_ex2(mdctx, md, NULL);
    // GCOV_EXCL_START
    if (1 != res)
    {
        BSL_LOG_ERR("EVP_DigestInit_ex2: %s", ERR_error_string(ERR_get_error(), NULL));
        return res;
    }
    // GCOV_EXCL_STOP
    EVP_DigestUpdate(mdctx, tr_val, tr_len);
    {
        // fixed empty context
        static const uint8_t prefix[2] = { 0x00, 0x00 };
        EVP_DigestUpdate(mdctx, prefix, sizeof(prefix));
    }

    return 1;
}

int BSL_SigCtxSign_Init(BSL_SigCtx_t *ctx, BSL_Crypto_KeyHandle_t keyhandle, BSL_Crypto_SignVariant_t variant,
                        bool nonce_deterministic)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    CHK_ARG_NONNULL(keyhandle);
    // GCOV_EXCL_STOP
    memset(ctx, 0, sizeof(*ctx));

#if !OPENSSL_CAN_MLDSA
    // check this before any state requiring cleanup
    if ((variant == BSL_CRYPTO_MLDSA_44) || (variant == BSL_CRYPTO_MLDSA_65) || (variant == BSL_CRYPTO_MLDSA_87))
    {
        BSL_LOG_ERR("No ML-DSA support");
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
#endif // !OPENSSL_CAN_MLDSA
    ctx->variant = variant;

    ctx->keyhandle = BSL_KeyStore_State.acquire_key(keyhandle);
    CHK_PRECONDITION(ctx->keyhandle);

    char     *digest_name; // NOSONAR
    EVP_PKEY *key = NULL;
    CHK_PRECONDITION(BSL_SUCCESS == BSL_SigCtx_CommonInit(ctx, &key, &digest_name, nonce_deterministic));

    // same handle structure, different modes of operation
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    CHK_PRECONDITION(mdctx != NULL);
    ctx->libhandle = mdctx;

    int res = 0;
    if (ctx->mode == BSL_CRYPTO_SIGNMODE_SEQUENTIAL)
    {
#if OPENSSL_CAN_ECDSA_DETERMINISTIC
        unsigned int nonce_type = nonce_deterministic ? 1 : 0;

        const OSSL_PARAM sign_params[] = {
            OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &nonce_type),
            OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, digest_name, 0),
            OSSL_PARAM_construct_end(),
        };
#else
        if (nonce_deterministic)
        {
            BSL_LOG_WARNING("Cannot sign with deterministic nonce on this OpenSSL version");
        }
        const OSSL_PARAM *sign_params = NULL;
#endif // OPENSSL_CAN_ECDSA_DETERMINISTIC

        res = EVP_DigestSignInit_ex(mdctx, NULL, digest_name, NULL, NULL, key, sign_params);
        // GCOV_EXCL_START
        if (1 != res)
        {
            BSL_LOG_ERR("EVP_DigestSignInit_ex: %s", ERR_error_string(ERR_get_error(), NULL));
        }
        // GCOV_EXCL_STOP

        // mdctx keeps a key reference
        EVP_PKEY_free(key);
    }
    else if (ctx->mode == BSL_CRYPTO_SIGNMODE_EXTHASH)
    {
        BSL_Crypto_ExtHash_Data_t *libctx = ctx->libctx;
        // keep reference for finalize
        libctx->key = key;

        res = BSL_SigCtx_MldsaPrep(mdctx, key);
    }
    CHK_PROPERTY(res == 1);

    ctx->block_size = (size_t)EVP_MD_CTX_get_block_size(mdctx);
    BSL_LOG_DEBUG("MD block size %zu", ctx->block_size);
    if (ctx->block_size < BSL_CRYPTO_MIN_BLOCK_SIZE)
    {
        ctx->block_size = BSL_CRYPTO_MIN_BLOCK_SIZE;
    }

    res = BSL_Data_InitBuffer(&ctx->in_buf, ctx->block_size);
    CHK_PROPERTY(BSL_SUCCESS == res);

    BSL_KeyStore_State.update_stats(keyhandle, 1, 0);

    return 0;
}

int BSL_SigCtxSign_DigestBuffer(BSL_SigCtx_t *ctx, const void *data, size_t data_len)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    ASSERT_ARG_NONNULL(data);
    CHK_PRECONDITION(ctx->libhandle);
    CHK_PRECONDITION(data_len > 0);
    CHK_PRECONDITION(data_len <= INT_MAX);
    // GCOV_EXCL_STOP

    BSL_LOG_PLAINTEXT_PTR("data in", ctx, data, data_len);
    int res = 0;
    if (ctx->mode == BSL_CRYPTO_SIGNMODE_SEQUENTIAL)
    {
        res = EVP_DigestSignUpdate(ctx->libhandle, data, data_len);
        BSL_LOG_DEBUG("EVP_DigestSignUpdate took %zu bytes, return %d", data_len, res);
    }
    else if (ctx->mode == BSL_CRYPTO_SIGNMODE_EXTHASH)
    {
        res = EVP_DigestUpdate(ctx->libhandle, data, data_len);
        BSL_LOG_DEBUG("EVP_DigestUpdate took %zu bytes, return %d", data_len, res);
    }
    CHK_PROPERTY(res == 1);

    BSL_KeyStore_State.update_stats(ctx->keyhandle, 0, data_len);

    return 0;
}

int BSL_SigCtxSign_DigestSeq(BSL_SigCtx_t *ctx, BSL_SeqReader_t *reader)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    ASSERT_ARG_NONNULL(reader);
    CHK_PRECONDITION(ctx->libhandle);
    // GCOV_EXCL_STOP

    while (true)
    {
        // read until there is no more
        size_t block_size = ctx->block_size;
        BSL_SeqReader_Get(reader, ctx->in_buf.ptr, &block_size);
        if (block_size == 0)
        {
            break;
        }

        BSL_LOG_PLAINTEXT_PTR("data in", ctx, ctx->in_buf.ptr, block_size);
        int res = 0;
        if (ctx->mode == BSL_CRYPTO_SIGNMODE_SEQUENTIAL)
        {
            res = EVP_DigestSignUpdate(ctx->libhandle, ctx->in_buf.ptr, block_size);
            BSL_LOG_DEBUG("EVP_DigestSignUpdate took %zu bytes, return %d", block_size, res);
        }
        else if (ctx->mode == BSL_CRYPTO_SIGNMODE_EXTHASH)
        {
            res = EVP_DigestUpdate(ctx->libhandle, ctx->in_buf.ptr, block_size);
            BSL_LOG_DEBUG("EVP_DigestUpdate took %zu bytes, return %d", block_size, res);
        }
        CHK_PROPERTY(res == 1);

        BSL_KeyStore_State.update_stats(ctx->keyhandle, 0, block_size);
    }

    return 0;
}

int BSL_SigCtxSign_Finalize(BSL_SigCtx_t *ctx, BSL_Data_t *signature)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    ASSERT_ARG_NONNULL(signature);
    CHK_PRECONDITION(ctx->libhandle);
    // GCOV_EXCL_STOP

    int res = 0;
    if (ctx->mode == BSL_CRYPTO_SIGNMODE_SEQUENTIAL)
    {
        // get the needed tag size
        size_t sig_size;
        res = EVP_DigestSignFinal(ctx->libhandle, NULL, &sig_size);
        BSL_LOG_DEBUG("EVP_DigestSignFinal size %zu bytes, return %d", sig_size, res);
        CHK_PROPERTY(res == 1);
        CHK_PROPERTY(sig_size > 0);
        CHK_PROPERTY(sig_size <= INT_MAX);

        BSL_Data_t *dersig = &ctx->in_buf;
        // reuse this buffer
        res = BSL_Data_Resize(dersig, sig_size);
        // GCOV_EXCL_START
        if (BSL_SUCCESS != res)
        {
            return res;
        }
        // GCOV_EXCL_STOP

        res = EVP_DigestSignFinal(ctx->libhandle, dersig->ptr, &dersig->len);
        BSL_LOG_DEBUG("EVP_DigestSignFinal gave %zu bytes, return %d", sig_size, res);
        CHK_PROPERTY(res == 1);
        BSL_LOG_PLAINTEXT_PTR("signature out", ctx, dersig->ptr, dersig->len);

        {
            // internal structure conversion
            const uint8_t *offset    = dersig->ptr;
            ECDSA_SIG     *ecdsa_sig = d2i_ECDSA_SIG(NULL, &offset, (long)dersig->len);
            CHK_PROPERTY(ecdsa_sig);

            const BIGNUM *sig_r = NULL;
            const BIGNUM *sig_s = NULL;
            ECDSA_SIG_get0(ecdsa_sig, &sig_r, &sig_s);
            CHK_PROPERTY(sig_r);
            CHK_PROPERTY(sig_s);

            CHK_PROPERTY(BSL_SUCCESS == BSL_Data_Resize(signature, 2 * ctx->coord_len));
            BN_bn2binpad(sig_r, signature->ptr, (int)(ctx->coord_len));
            BN_bn2binpad(sig_s, signature->ptr + ctx->coord_len, (int)(ctx->coord_len));
            ECDSA_SIG_free(ecdsa_sig);
        }
    }
    else if (ctx->mode == BSL_CRYPTO_SIGNMODE_EXTHASH)
    {
#if OPENSSL_CAN_MLDSA // guard use of define names
        const BSL_Crypto_ExtHash_Data_t *libctx = ctx->libctx;

        uint8_t      mu_val[MLDSA_SHAKE256_SIZE];
        unsigned int mu_len = MLDSA_SHAKE256_SIZE;
        // Fixed Mu size
        res = EVP_DigestFinalXOF(ctx->libhandle, mu_val, mu_len);
        BSL_LOG_DEBUG("EVP_DigestFinalXOF gave %zu bytes, return %d", mu_len, res);
        CHK_PROPERTY(1 == res);

        EVP_PKEY_CTX *sigctx = EVP_PKEY_CTX_new_from_pkey(NULL, libctx->key, NULL);
        CHK_PROPERTY(sigctx);
        EVP_SIGNATURE *sig_alg = EVP_SIGNATURE_fetch(NULL, libctx->sign_name, NULL);
        CHK_PROPERTY(sig_alg);

        int deterministic = libctx->nonce_deterministic ? 1 : 0;
        // treat plaintext as mu bytes
        int use_external_mu = 1;

        const OSSL_PARAM sign_params[] = {
            OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic),
            OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &use_external_mu),
            OSSL_PARAM_construct_end(),
        };
        CHK_PROPERTY(1 == EVP_PKEY_sign_message_init(sigctx, sig_alg, sign_params));

        size_t sig_len = 0;
        CHK_PROPERTY(1 == EVP_PKEY_sign(sigctx, NULL, &sig_len, mu_val, sizeof(mu_val)));
        CHK_PROPERTY(0 < sig_len);
        CHK_PROPERTY(BSL_SUCCESS == BSL_Data_Resize(signature, sig_len));
        CHK_PROPERTY(1 == EVP_PKEY_sign(sigctx, signature->ptr, &(signature->len), mu_val, sizeof(mu_val)));

        EVP_SIGNATURE_free(sig_alg);
        EVP_PKEY_CTX_free(sigctx);
#else
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
#endif // OPENSSL_CAN_MLDSA
    }

    return BSL_SUCCESS;
}

void BSL_SigCtxSign_Deinit(BSL_SigCtx_t *ctx)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    // GCOV_EXCL_STOP

    BSL_Data_Deinit(&ctx->in_buf);
    EVP_MD_CTX_free(ctx->libhandle);
    if (ctx->libctx)
    {
        BSL_Crypto_ExtHash_Data_t *libctx = ctx->libctx;
        EVP_PKEY_free(libctx->key);
        BSL_free(libctx);
    }
    if (ctx->keyhandle)
    {
        BSL_KeyStore_State.release_key(ctx->keyhandle);
    }

    memset(ctx, 0, sizeof(BSL_SigCtx_t));
}

int BSL_SigCtxVerify_Init(BSL_SigCtx_t *ctx, BSL_Crypto_KeyHandle_t keyhandle, BSL_Crypto_SignVariant_t variant)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    CHK_ARG_NONNULL(keyhandle);
    // GCOV_EXCL_STOP
    memset(ctx, 0, sizeof(*ctx));

#if !OPENSSL_CAN_MLDSA
    // check this before any state requiring cleanup
    if ((variant == BSL_CRYPTO_MLDSA_44) || (variant == BSL_CRYPTO_MLDSA_65) || (variant == BSL_CRYPTO_MLDSA_87))
    {
        BSL_LOG_ERR("No ML-DSA support");
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
#endif // !OPENSSL_CAN_MLDSA
    ctx->variant = variant;

    ctx->keyhandle = BSL_KeyStore_State.acquire_key(keyhandle);
    CHK_PRECONDITION(ctx->keyhandle);

    char     *digest_name; // NOSONAR
    EVP_PKEY *key = NULL;
    CHK_PRECONDITION(BSL_SUCCESS == BSL_SigCtx_CommonInit(ctx, &key, &digest_name, false));

    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    CHK_PRECONDITION(mdctx != NULL);
    ctx->libhandle = mdctx;

    int res = 0;
    if (ctx->mode == BSL_CRYPTO_SIGNMODE_SEQUENTIAL)
    {
        res = EVP_DigestVerifyInit_ex(mdctx, NULL, digest_name, NULL, NULL, key, NULL);
        // GCOV_EXCL_START
        if (1 != res)
        {
            BSL_LOG_ERR("EVP_DigestVerifyInit_ex: %s", ERR_error_string(ERR_get_error(), NULL));
        }
        // GCOV_EXCL_STOP

        // mdctx keeps a key reference
        EVP_PKEY_free(key);
    }
    else if (ctx->mode == BSL_CRYPTO_SIGNMODE_EXTHASH)
    {
        BSL_Crypto_ExtHash_Data_t *libctx = ctx->libctx;
        // keep reference for finalize
        libctx->key = key;

        res = BSL_SigCtx_MldsaPrep(mdctx, key);
    }
    CHK_PROPERTY(res == 1);

    ctx->block_size = (size_t)EVP_MD_CTX_get_block_size(mdctx);
    BSL_LOG_DEBUG("MD block size %zu", ctx->block_size);
    if (ctx->block_size < BSL_CRYPTO_MIN_BLOCK_SIZE)
    {
        ctx->block_size = BSL_CRYPTO_MIN_BLOCK_SIZE;
    }

    res = BSL_Data_InitBuffer(&ctx->in_buf, ctx->block_size);
    CHK_PROPERTY(BSL_SUCCESS == res);

    BSL_KeyStore_State.update_stats(keyhandle, 1, 0);

    return 0;
}

int BSL_SigCtxVerify_DigestBuffer(BSL_SigCtx_t *ctx, const void *data, size_t data_len)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    ASSERT_ARG_NONNULL(data);
    CHK_PRECONDITION(ctx->libhandle);
    CHK_PRECONDITION(data_len > 0);
    CHK_PRECONDITION(data_len <= INT_MAX);
    // GCOV_EXCL_STOP

    BSL_LOG_PLAINTEXT_PTR("data in", ctx, data, data_len);
    int res = 0;
    if (ctx->mode == BSL_CRYPTO_SIGNMODE_SEQUENTIAL)
    {
        res = EVP_DigestVerifyUpdate(ctx->libhandle, data, data_len);
        BSL_LOG_DEBUG("EVP_DigestVerifyUpdate took %zu bytes, return %d", data_len, res);
    }
    else if (ctx->mode == BSL_CRYPTO_SIGNMODE_EXTHASH)
    {
        res = EVP_DigestUpdate(ctx->libhandle, data, data_len);
        BSL_LOG_DEBUG("EVP_DigestUpdate took %zu bytes, return %d", data_len, res);
    }
    CHK_PROPERTY(res == 1);

    BSL_KeyStore_State.update_stats(ctx->keyhandle, 0, data_len);

    return 0;
}

int BSL_SigCtxVerify_DigestSeq(BSL_SigCtx_t *ctx, BSL_SeqReader_t *reader)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    ASSERT_ARG_NONNULL(reader);
    CHK_PRECONDITION(ctx->libhandle);
    // GCOV_EXCL_STOP

    while (true)
    {
        // read until there is no more
        size_t block_size = ctx->block_size;
        BSL_SeqReader_Get(reader, ctx->in_buf.ptr, &block_size);
        if (block_size == 0)
        {
            break;
        }

        BSL_LOG_PLAINTEXT_PTR("data in", ctx, ctx->in_buf.ptr, block_size);
        int res = 0;
        if (ctx->mode == BSL_CRYPTO_SIGNMODE_SEQUENTIAL)
        {
            res = EVP_DigestVerifyUpdate(ctx->libhandle, ctx->in_buf.ptr, block_size);
            BSL_LOG_DEBUG("EVP_DigestVerifyUpdate took %zu bytes, return %d", block_size, res);
        }
        else if (ctx->mode == BSL_CRYPTO_SIGNMODE_EXTHASH)
        {
            res = EVP_DigestUpdate(ctx->libhandle, ctx->in_buf.ptr, block_size);
            BSL_LOG_DEBUG("EVP_DigestUpdate took %zu bytes, return %d", block_size, res);
        }
        CHK_PROPERTY(res == 1);

        BSL_KeyStore_State.update_stats(ctx->keyhandle, 0, block_size);
    }

    return 0;
}

int BSL_SigCtxVerify_Finalize(BSL_SigCtx_t *ctx, const BSL_Data_t *signature)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    ASSERT_ARG_NONNULL(signature);
    CHK_PRECONDITION(ctx->libhandle);
    // GCOV_EXCL_STOP

    int res = 0;
    if (ctx->mode == BSL_CRYPTO_SIGNMODE_SEQUENTIAL)
    {
        const BSL_Data_t *catsig = signature;
        CHK_PRECONDITION(catsig->len == 2 * ctx->coord_len);

        BSL_Data_t dersig = BSL_DATA_INIT_NULL;
        {
            // internal structure conversion
            ECDSA_SIG *ecdsa_sig = ECDSA_SIG_new();
            CHK_PROPERTY(ecdsa_sig);

            BIGNUM *sig_r = BN_bin2bn(catsig->ptr, (int)(ctx->coord_len), NULL);
            CHK_PROPERTY(sig_r);
            BIGNUM *sig_s = BN_bin2bn(catsig->ptr + ctx->coord_len, (int)(ctx->coord_len), NULL);
            CHK_PROPERTY(sig_s);
            ECDSA_SIG_set0(ecdsa_sig, sig_r, sig_s);

            int derlen = i2d_ECDSA_SIG(ecdsa_sig, NULL);
            CHK_PROPERTY(BSL_SUCCESS == BSL_Data_Resize(&dersig, (size_t)derlen));

            uint8_t *offset = dersig.ptr;
            i2d_ECDSA_SIG(ecdsa_sig, &offset);

            ECDSA_SIG_free(ecdsa_sig);
        }

        res = EVP_DigestVerifyFinal(ctx->libhandle, dersig.ptr, dersig.len);
        BSL_LOG_DEBUG("EVP_DigestVerifyFinal took %zu bytes, return %d", dersig.len, res);
        if (res <= 0)
        {
            BSL_LOG_DEBUG("EVP_DigestVerifyFinal: %s", ERR_error_string(ERR_get_error(), NULL));
        }
        BSL_Data_Deinit(&dersig);
    }
    else if (ctx->mode == BSL_CRYPTO_SIGNMODE_EXTHASH)
    {
#if OPENSSL_CAN_MLDSA // guard use of define names
        const BSL_Crypto_ExtHash_Data_t *libctx = ctx->libctx;

        uint8_t      mu_val[MLDSA_SHAKE256_SIZE];
        unsigned int mu_len = MLDSA_SHAKE256_SIZE;
        // Fixed Mu size
        res = EVP_DigestFinalXOF(ctx->libhandle, mu_val, mu_len);
        BSL_LOG_DEBUG("EVP_DigestFinalXOF gave %zu bytes, return %d", mu_len, res);
        CHK_PROPERTY(1 == res);

        EVP_PKEY_CTX *sigctx = EVP_PKEY_CTX_new_from_pkey(NULL, libctx->key, NULL);
        CHK_PROPERTY(sigctx);
        EVP_SIGNATURE *sig_alg = EVP_SIGNATURE_fetch(NULL, libctx->sign_name, NULL);
        CHK_PROPERTY(sig_alg);

        // treat plaintext as mu bytes
        int use_external_mu = 1;

        const OSSL_PARAM verify_params[] = {
            OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &use_external_mu),
            OSSL_PARAM_construct_end(),
        };
        CHK_PROPERTY(1 == EVP_PKEY_verify_message_init(sigctx, sig_alg, verify_params));

        res = EVP_PKEY_verify(sigctx, signature->ptr, signature->len, mu_val, sizeof(mu_val));
        BSL_LOG_DEBUG("EVP_PKEY_verify took %zu bytes, return %d", signature->len, res);
        if (res <= 0)
        {
            BSL_LOG_DEBUG("EVP_PKEY_verify: %s", ERR_error_string(ERR_get_error(), NULL));
        }

        EVP_SIGNATURE_free(sig_alg);
        EVP_PKEY_CTX_free(sigctx);
#else
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
#endif // OPENSSL_CAN_MLDSA
    }

    return (res == 1) ? BSL_SUCCESS : BSL_ERR_SECURITY_CONTEXT_FAILED;
}

void BSL_SigCtxVerify_Deinit(BSL_SigCtx_t *ctx)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(ctx);
    // GCOV_EXCL_STOP

    BSL_Data_Deinit(&ctx->in_buf);
    EVP_MD_CTX_free(ctx->libhandle);
    if (ctx->libctx)
    {
        BSL_Crypto_ExtHash_Data_t *libctx = ctx->libctx;
        EVP_PKEY_free(libctx->key);
        BSL_free(libctx);
    }
    BSL_KeyStore_State.release_key(ctx->keyhandle);

    memset(ctx, 0, sizeof(BSL_SigCtx_t));
}

bool BSL_Crypto_Compare(const void *data1, size_t size1, const void *data2, size_t size2)
{
    if (!data1 || !data2 || (size1 != size2))
    {
        return false;
    }
    return CRYPTO_memcmp(data1, data2, size1) == 0;
}

int BSL_Cipher_Init(BSL_Cipher_t *cipher_ctx, BSL_CipherMode_e enc, BSL_Crypto_AESVariant_e aes_var,
                    const BSL_Data_t *iv_val, BSL_Crypto_KeyHandle_t keyhandle)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(cipher_ctx);
    ASSERT_ARG_NONNULL(iv_val);
    ASSERT_ARG_NONNULL(keyhandle);
    CHK_PRECONDITION(iv_val->len > 0);
    CHK_PRECONDITION(iv_val->len <= INT_MAX);
    // GCOV_EXCL_STOP

    memset(cipher_ctx, 0, sizeof(*cipher_ctx));

    cipher_ctx->keyhandle = BSL_KeyStore_State.acquire_key(keyhandle);
    CHK_PRECONDITION(cipher_ctx->keyhandle);

    BSL_Data_t key_view;
    CHK_PRECONDITION(BSL_SUCCESS == BSL_KeyStore_State.get_keymat(cipher_ctx->keyhandle, &key_view));

    cipher_ctx->libhandle = EVP_CIPHER_CTX_new();
    CHK_PRECONDITION(cipher_ctx->libhandle != NULL);
    cipher_ctx->enc         = enc;
    cipher_ctx->AES_variant = aes_var;

    const EVP_CIPHER *cipher = NULL;
    switch (cipher_ctx->AES_variant)
    {
        case BSL_CRYPTO_AES_128:
            cipher = EVP_aes_128_gcm();
            break;
        case BSL_CRYPTO_AES_192:
            cipher = EVP_aes_192_gcm();
            break;
        case BSL_CRYPTO_AES_256:
            cipher = EVP_aes_256_gcm();
            break;
            // GCOV_EXCL_START
        default:
            BSL_LOG_ERR("Invalid AES variant");
            return BSL_ERR_FAILURE;
            // GCOV_EXCL_STOP
    }

    const int do_encrypt = (cipher_ctx->enc == BSL_CRYPTO_ENCRYPT);

    int res = EVP_CipherInit_ex(cipher_ctx->libhandle, cipher, NULL, NULL, NULL, do_encrypt);
    // GCOV_EXCL_START
    if (res != 1)
    {
        BSL_LOG_ERR("EVP_CipherInit_ex with %s: %s", cipher, ERR_error_string(ERR_get_error(), NULL));
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_STOP

    {
        const size_t need_len = (size_t)EVP_CIPHER_CTX_get_key_length(cipher_ctx->libhandle);
        if (need_len != key_view.len)
        {
            BSL_LOG_ERR("Cipher key size needed %zu got %zu", need_len, key_view.len);
            return BSL_ERR_FAILURE;
        }
    }

    cipher_ctx->block_size = (size_t)EVP_CIPHER_CTX_get_block_size(cipher_ctx->libhandle);
    BSL_LOG_DEBUG("Cipher block size %zu", cipher_ctx->block_size);
    if (cipher_ctx->block_size < BSL_CRYPTO_MIN_BLOCK_SIZE)
    {
        cipher_ctx->block_size = BSL_CRYPTO_MIN_BLOCK_SIZE;
    }

    res = EVP_CIPHER_CTX_ctrl(cipher_ctx->libhandle, EVP_CTRL_GCM_SET_IVLEN, (int)iv_val->len, NULL);
    CHK_PROPERTY(res == 1);

    BSL_LOG_PLAINTEXT_PTR("using key", cipher_ctx, key_view.ptr, key_view.len);
    BSL_LOG_PLAINTEXT_PTR("using IV", cipher_ctx, iv_val->ptr, iv_val->len);
    res = EVP_CipherInit_ex(cipher_ctx->libhandle, NULL, NULL, key_view.ptr, iv_val->ptr, -1);
    // GCOV_EXCL_START
    if (res != 1)
    {
        BSL_LOG_ERR("EVP_CipherInit_ex with %s: %s", cipher, ERR_error_string(ERR_get_error(), NULL));
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }
    // GCOV_EXCL_STOP

    res = BSL_Data_InitBuffer(&cipher_ctx->in_buf, cipher_ctx->block_size);
    CHK_PROPERTY(BSL_SUCCESS == res);
    res = BSL_Data_InitBuffer(&cipher_ctx->out_buf, cipher_ctx->block_size);
    CHK_PROPERTY(BSL_SUCCESS == res);

    BSL_KeyStore_State.update_stats(cipher_ctx->keyhandle, 1, 0);

    return 0;
}

int BSL_Cipher_AddAadBuffer(BSL_Cipher_t *cipher_ctx, const void *aad, size_t aad_len)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(cipher_ctx);
    ASSERT_ARG_NONNULL(aad);
    CHK_PRECONDITION(aad_len > 0);
    CHK_PRECONDITION(aad_len <= INT_MAX);
    // GCOV_EXCL_STOP

    // len needs to be passed as output
    int len = 0;
    BSL_LOG_PLAINTEXT_PTR("AAD in", cipher_ctx, aad, aad_len);
    int res = EVP_CipherUpdate(cipher_ctx->libhandle, NULL, &len, aad, (int)aad_len);
    BSL_LOG_DEBUG("EVP_CipherUpdate took %zu bytes, return %d", aad_len, res);
    CHK_PROPERTY(res == 1);

    BSL_KeyStore_State.update_stats(cipher_ctx->keyhandle, 0, aad_len);

    return 0;
}

int BSL_Cipher_AddAadSeq(BSL_Cipher_t *cipher_ctx, BSL_SeqReader_t *reader)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(cipher_ctx);
    ASSERT_ARG_NONNULL(reader);
    // GCOV_EXCL_STOP

    while (true)
    {
        // read until there is no more
        size_t block_size = cipher_ctx->block_size;
        BSL_SeqReader_Get(reader, cipher_ctx->in_buf.ptr, &block_size);
        if (block_size == 0)
        {
            break;
        }

        int block_size_int = (int)block_size;

        BSL_LOG_PLAINTEXT_PTR("AAD in", cipher_ctx, cipher_ctx->in_buf.ptr, (size_t)block_size_int);
        int res =
            EVP_CipherUpdate(cipher_ctx->libhandle, NULL, &block_size_int, cipher_ctx->in_buf.ptr, block_size_int);
        CHK_PROPERTY(res == 1);

        BSL_KeyStore_State.update_stats(cipher_ctx->keyhandle, 0, (size_t)block_size_int);
    }

    return 0;
}

int BSL_Cipher_AddSeq(BSL_Cipher_t *cipher_ctx, BSL_SeqReader_t *reader, BSL_SeqWriter_t *writer, size_t limit)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(cipher_ctx);
    ASSERT_ARG_NONNULL(reader);
    // GCOV_EXCL_STOP

    while (limit)
    {
        // read until the limit or there is no more
        size_t block_size = M_MIN(limit, cipher_ctx->block_size);
        BSL_SeqReader_Get(reader, cipher_ctx->in_buf.ptr, &block_size);
        if (block_size == 0)
        {
            break;
        }
        // actual used size
        limit -= block_size;
        int block_size_int = (int)block_size;

        BSL_LOG_PLAINTEXT_PTR("cipher in", cipher_ctx, cipher_ctx->in_buf.ptr, (size_t)block_size_int);
        int res = EVP_CipherUpdate(cipher_ctx->libhandle, cipher_ctx->out_buf.ptr, &block_size_int,
                                   cipher_ctx->in_buf.ptr, block_size_int);
        BSL_LOG_DEBUG("EVP_CipherUpdate took %zu bytes, gave %d bytes, return %d", block_size, block_size_int, res);
        BSL_LOG_PLAINTEXT_PTR("cipher out", cipher_ctx, cipher_ctx->out_buf.ptr, (size_t)block_size_int);
        CHK_PROPERTY(res == 1);

        BSL_KeyStore_State.update_stats(cipher_ctx->keyhandle, 0, (size_t)block_size_int);

        if ((block_size_int > 0) && writer)
        {
            block_size = (size_t)block_size_int;
            BSL_SeqWriter_Put(writer, cipher_ctx->out_buf.ptr, block_size);
        }
    }

    return BSL_SUCCESS;
}

size_t BSL_Cipher_TagLen(const BSL_Cipher_t *cipher_ctx)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(cipher_ctx);
    ASSERT_ARG_NONNULL(cipher_ctx->libhandle);
    // GCOV_EXCL_STOP
    return (size_t)EVP_CIPHER_CTX_get_tag_length(cipher_ctx->libhandle);
}

int BSL_Cipher_GetTag(BSL_Cipher_t *cipher_ctx, BSL_Data_t *tag)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(cipher_ctx);
    ASSERT_ARG_NONNULL(cipher_ctx->libhandle);
    ASSERT_ARG_NONNULL(tag);
    // GCOV_EXCL_STOP

    int res = BSL_Data_Resize(tag, (size_t)EVP_CIPHER_CTX_get_tag_length(cipher_ctx->libhandle));
    // GCOV_EXCL_START
    if (BSL_SUCCESS != res)
    {
        return res;
    }
    // GCOV_EXCL_STOP

    res = EVP_CIPHER_CTX_ctrl(cipher_ctx->libhandle, EVP_CTRL_GCM_GET_TAG, (int)(tag->len), tag->ptr);
    BSL_LOG_DEBUG("Completed EVP_CIPHER_CTX_ctrl len %zu, return %d", tag->len, res);
    BSL_LOG_PLAINTEXT_PTR("tag out", cipher_ctx, tag->ptr, tag->len);
    CHK_PROPERTY(res == 1);
#if defined(HAVE_VALGRIND)
    VALGRIND_MAKE_MEM_DEFINED(tag->ptr, tag->len);
#endif /* defined(HAVE_VALGRIND) */
    return 0;
}

int BSL_Cipher_SetTag(BSL_Cipher_t *cipher_ctx, const BSL_Data_t *tag)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(cipher_ctx);
    ASSERT_ARG_NONNULL(tag);
    // GCOV_EXCL_STOP

    BSL_LOG_PLAINTEXT_PTR("tag in", cipher_ctx, tag->ptr, tag->len);
    int res = EVP_CIPHER_CTX_ctrl(cipher_ctx->libhandle, EVP_CTRL_GCM_SET_TAG, (int)(tag->len), (void *)(tag->ptr));
    BSL_LOG_DEBUG("Completed EVP_CIPHER_CTX_ctrl len %zu, return %d", tag->len, res);
    CHK_PROPERTY(res == 1);

    return 0;
}

int BSL_Cipher_FinalizeSeq(BSL_Cipher_t *cipher_ctx, BSL_SeqWriter_t *writer)
{
    // GCOV_EXCL_START
    CHK_ARG_NONNULL(cipher_ctx);
    // GCOV_EXCL_STOP

    int block_size_int = (int)(cipher_ctx->block_size);

    int res = EVP_CipherFinal_ex(cipher_ctx->libhandle, cipher_ctx->out_buf.ptr, &block_size_int);
    BSL_LOG_DEBUG("EVP_CipherFinal_ex gave %d bytes, return %d", block_size_int, res);
    // GCOV_EXCL_START
    if (res != 1)
    {
        BSL_LOG_ERR("EVP_CipherFinal_ex error %s", ERR_error_string(ERR_get_error(), NULL));
        return BSL_ERR_FAILURE;
    }
    // GCOV_EXCL_STOP

    // GCOV_EXCL_START
    if ((block_size_int > 0) && writer)
    {
        size_t bsl_len = (size_t)block_size_int;
        BSL_SeqWriter_Put(writer, cipher_ctx->out_buf.ptr, bsl_len);
    }
    // GCOV_EXCL_STOP

    return BSL_SUCCESS;
}

void BSL_Cipher_Deinit(BSL_Cipher_t *cipher_ctx)
{
    // GCOV_EXCL_START
    ASSERT_ARG_NONNULL(cipher_ctx);
    // GCOV_EXCL_STOP

    BSL_Data_Deinit(&cipher_ctx->out_buf);
    BSL_Data_Deinit(&cipher_ctx->in_buf);
    EVP_CIPHER_CTX_free(cipher_ctx->libhandle);
    BSL_KeyStore_State.release_key(cipher_ctx->keyhandle);

    memset(cipher_ctx, 0, sizeof(*cipher_ctx));
}

int BSL_Crypto_GenIV(BSL_Data_t *buf)
{
    // GCOV_EXCL_START
    ASSERT_PRECONDITION(rand_bytes_generator);
    CHK_ARG_NONNULL(buf);
    // GCOV_EXCL_STOP

    memset(buf->ptr, 0, buf->len);
    CHK_PROPERTY(rand_bytes_generator((unsigned char *)(buf->ptr), (int)(buf->len)) == 1);
    return BSL_SUCCESS;
}
