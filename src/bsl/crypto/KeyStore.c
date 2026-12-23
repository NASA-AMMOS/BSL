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
 * Backend implementation of the crypto API using ::BSL_KeyStore_Descriptors_t callbacks.
 */
#include "KeyStore.h"

#include "CryptoInterface.h"

#include <bsl/front/TextUtil.h>
#include <bsl/dynamic/Variant.h>

#define BSL_KeyStore_Descriptors_EMPTY \
    {                                  \
        .new_key = NULL                \
    }

/// Initialized to library default
BSL_KeyStore_Descriptors_t BSL_KeyStore_State = BSL_KeyStore_Descriptors_EMPTY;

int BSL_KeyStore_Init(BSL_KeyStore_Descriptors_t desc)
{
    // GCOV_EXCL_START
    CHK_PRECONDITION(desc.new_key);
    CHK_PRECONDITION(desc.acquire_key);
    CHK_PRECONDITION(desc.release_key);
    CHK_PRECONDITION(desc.find_key);
    CHK_PRECONDITION(desc.add_key);
    CHK_PRECONDITION(desc.set_keymat);
    CHK_PRECONDITION(desc.get_keymat);
    CHK_PRECONDITION(desc.get_parameter);
    CHK_PRECONDITION(desc.set_parameter);
    CHK_PRECONDITION(desc.update_stats);
    CHK_PRECONDITION(desc.get_stats);
    // GCOV_EXCL_STOP

    BSL_KeyStore_State = desc;
    return BSL_SUCCESS;
}

void BSL_KeyStore_Deinit(void)
{
    BSL_KeyStore_State = (BSL_KeyStore_Descriptors_t)BSL_KeyStore_Descriptors_EMPTY;
}

void BSL_Crypto_ReleaseKeyHandle(BSL_Crypto_KeyHandle_t keyhandle)
{
    if (!keyhandle)
    {
        return;
    }
    // GCOV_EXCL_START
    ASSERT_PRECONDITION(BSL_KeyStore_State.release_key);
    // GCOV_EXCL_STOP
    BSL_KeyStore_State.release_key(keyhandle);
}

bool BSL_Crypto_CompareKeys(BSL_Crypto_KeyHandle_t hdl1, BSL_Crypto_KeyHandle_t hdl2)
{
    // GCOV_EXCL_START
    ASSERT_PRECONDITION(BSL_KeyStore_State.get_keymat);
    // GCOV_EXCL_STOP
    if (!hdl1 || !hdl2)
    {
        return false;
    }

    BSL_Data_t key1_view;
    CHK_AS_BOOL(BSL_SUCCESS == BSL_KeyStore_State.get_keymat(hdl1, &key1_view));
    BSL_Data_t key2_view;
    CHK_AS_BOOL(BSL_SUCCESS == BSL_KeyStore_State.get_keymat(hdl2, &key2_view));

    return BSL_Crypto_Compare(key1_view.ptr, key1_view.len, key2_view.ptr, key2_view.len);
}

int BSL_Crypto_GenKey(size_t key_length, BSL_Crypto_KeyHandle_t *key_out)
{
    // GCOV_EXCL_START
    CHK_ARG_NONNULL(key_out);
    *key_out = NULL;
    CHK_ARG_EXPR(key_length > 0);
    // GCOV_EXCL_STOP
    int retval = BSL_SUCCESS;

    BSL_Data_t keymat;
    int        res = BSL_Data_InitBuffer(&keymat, key_length);
    CHK_PROPERTY(BSL_SUCCESS == res);

    res = BSL_Crypto_GenIV(&keymat);
    if (BSL_SUCCESS != res)
    {
        BSL_Data_Deinit(&keymat);
        return BSL_ERR_FAILURE;
    }

    retval = BSL_Crypto_LoadKey(keymat.ptr, keymat.len, key_out);
    BSL_Data_Deinit(&keymat);
    return retval;
}

int BSL_Crypto_LoadKey(const uint8_t *secret, size_t secret_len, BSL_Crypto_KeyHandle_t *key_out)
{
    // GCOV_EXCL_START
    ASSERT_PRECONDITION(BSL_KeyStore_State.new_key);
    ASSERT_PRECONDITION(BSL_KeyStore_State.set_keymat);
    CHK_ARG_NONNULL(key_out);
    *key_out = NULL;
    CHK_ARG_EXPR(secret_len > 0);
    // GCOV_EXCL_STOP

    int res = BSL_KeyStore_State.new_key(key_out);
    if (BSL_SUCCESS != res)
    {
        BSL_LOG_ERR("Failed to create new key");
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }

    BSL_Data_t keymat = BSL_DATA_INIT_VIEW(secret, secret_len);

    res = BSL_KeyStore_State.set_keymat(*key_out, &keymat);
    if (BSL_SUCCESS != res)
    {
        BSL_LOG_ERR("Failed to set new key material");
        return BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED;
    }

    return BSL_SUCCESS;
}

const BSL_Variant_t *BSL_Crypto_GetKeyParameter(BSL_Crypto_KeyHandle_t handle, int64_t param_id)
{
    // GCOV_EXCL_START
    ASSERT_PRECONDITION(BSL_KeyStore_State.get_parameter);
    // GCOV_EXCL_STOP
    return BSL_KeyStore_State.get_parameter(handle, param_id);
}

int BSL_Crypto_GetRegistryKey(const BSL_Data_t *keyid, BSL_Crypto_KeyHandle_t *handle)
{
    // GCOV_EXCL_START
    CHK_ARG_NONNULL(keyid);
    CHK_ARG_NONNULL(handle);
    ASSERT_PRECONDITION(BSL_KeyStore_State.find_key);
    // GCOV_EXCL_STOP
    return BSL_KeyStore_State.find_key(keyid, handle);
}

int BSL_Crypto_GetKeyStatistics(BSL_Crypto_KeyHandle_t handle, BSL_Crypto_KeyStats_t *stats)
{
    // GCOV_EXCL_START
    CHK_ARG_NONNULL(handle);
    CHK_ARG_NONNULL(stats);
    ASSERT_PRECONDITION(BSL_KeyStore_State.find_key);
    // GCOV_EXCL_STOP
    return BSL_KeyStore_State.get_stats(handle, stats);
}
