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
 * @ingroup unit_test
 * Test the BSL crypto key-store API.
 */
#include "DefaultScUtils.h"

#include <bsl/BPSecLib_Private.h>
#include <bsl/crypto/CryptoInterface.h>
#include <bsl/crypto/KeyStore.h>
#include <bsl/mock_bpa/KeyStore.h>
#include <bsl/mock_bpa/agent.h>
#include <bsl/mock_bpa/log.h>

#include <openssl/rand.h>
#include <unity.h>

static BSL_LibCtx_t bsl;

static int failing_rand_bytes(unsigned char *buf, int len)
{
    (void)buf;
    (void)len;
    return 0;
}

static int failing_new_key(BSL_Crypto_KeyHandle_t *key_out)
{
    (void)key_out;
    return -1;
}

static int failing_set_keymat(BSL_Crypto_KeyHandle_t handle, const BSL_Data_t *data)
{
    (void)handle;
    (void)data;
    return -1;
}

void test_crypto_generate_iv_failure(void)
{
    BSL_Data_t buf;
    BSL_Data_InitBuffer(&buf, 16);

    BSL_Crypto_SetRngGenerator(failing_rand_bytes);
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSL_Crypto_GenIV(&buf));
    BSL_Crypto_KeyHandle_t generated_key = NULL;
    TEST_ASSERT_EQUAL_INT(BSL_ERR_FAILURE, BSL_Crypto_GenKey(16, &generated_key));
    TEST_ASSERT_NULL(generated_key);
    BSL_Crypto_SetRngGenerator(RAND_bytes);

    BSL_Data_Deinit(&buf);
}

void test_crypto_load_key_keystore_failures(void)
{
    const uint8_t secret[] = {0x01, 0x02, 0x03, 0x04};
    BSL_Crypto_KeyHandle_t key = NULL;
    BSL_KeyStore_Descriptors_t descriptors = MockBPA_KeyStore_Descriptors();

    descriptors.new_key = failing_new_key;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_KeyStore_Init(descriptors));
    mock_bpa_LogSetLeastSeverity(LOG_CRIT);
    TEST_ASSERT_EQUAL_INT(BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED,
                          BSL_Crypto_LoadKey(secret, sizeof(secret), &key));
    mock_bpa_LogSetLeastSeverity(LOG_ERR);

    descriptors = MockBPA_KeyStore_Descriptors();
    descriptors.set_keymat = failing_set_keymat;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_KeyStore_Init(descriptors));
    mock_bpa_LogSetLeastSeverity(LOG_CRIT);
    TEST_ASSERT_EQUAL_INT(BSL_ERR_SECURITY_CONTEXT_CRYPTO_FAILED,
                          BSL_Crypto_LoadKey(secret, sizeof(secret), &key));
    mock_bpa_LogSetLeastSeverity(LOG_ERR);
    TEST_ASSERT_NOT_NULL(key);
    BSL_Crypto_ReleaseKeyHandle(key);
    key = NULL;

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_KeyStore_Init(MockBPA_KeyStore_Descriptors()));
}

void setUp(void)
{
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_API_InitLib(&bsl));
    MockBPA_KeyStore_Init();
}

void tearDown(void)
{
    BSL_Crypto_SetRngGenerator(RAND_bytes);
    MockBPA_KeyStore_Deinit();
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_API_DeinitLib(&bsl));
}
