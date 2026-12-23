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
 * Test the BSL crypto key loader API.
 */
#include "DefaultScUtils.h"

#include <bsl/BPSecLib_Private.h>
#include <bsl/crypto/KeyLoader.h>
#include <bsl/crypto/KeyStore.h>
#include <bsl/mock_bpa/KeyStore.h>
#include <bsl/mock_bpa/agent.h>
#include <bsl/mock_bpa/log.h>

#include <stdio.h>
#include <unistd.h>
#include <unity.h>

static BSL_LibCtx_t bsl;

static int failing_add_key(const BSL_Data_t *keyid, BSL_Crypto_KeyHandle_t handle)
{
    (void)keyid;
    (void)handle;
    return -1;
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

static void test_load_cose_key_result(const uint8_t *data, size_t len, int expected)
{
    FILE *input = tmpfile();
    TEST_ASSERT_NOT_NULL(input);
    TEST_ASSERT_EQUAL_size_t(1, fwrite(data, len, 1, input));
    fflush(input);
    rewind(input);
    mock_bpa_LogSetLeastSeverity(LOG_CRIT);
    TEST_ASSERT_EQUAL_INT(expected, BSL_Crypto_KeyLoader_LoadCoseKeySet(fileno(input)));
    mock_bpa_LogSetLeastSeverity(LOG_ERR);
    fclose(input);
}

static void test_load_invalid_cose_key(const uint8_t *data, size_t len)
{
    test_load_cose_key_result(data, len, BSL_SUCCESS);
}

void test_crypto_key_loader_files(void)
{
    char json_path[] = "/tmp/bsl-jwk-XXXXXX";
    int  json_fd     = mkstemp(json_path);
    TEST_ASSERT_TRUE(json_fd >= 0);
    const char json[] = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"test\",\"k\":\"AQIDBA==\"}]}";
    TEST_ASSERT_EQUAL_INT((int)(sizeof(json) - 1), write(json_fd, json, sizeof(json) - 1));
    close(json_fd);
    char json_file[] = "/tmp/bsl-jwk.json";
    TEST_ASSERT_EQUAL_INT(0, rename(json_path, json_file));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_Crypto_KeyLoader_LoadFile(json_file));
    unlink(json_file);

    char cbor_path[] = "/tmp/bsl-cose-XXXXXX";
    int  cbor_fd     = mkstemp(cbor_path);
    TEST_ASSERT_TRUE(cbor_fd >= 0);
    const uint8_t empty_key_set[] = {0x80};
    TEST_ASSERT_EQUAL_INT((int)sizeof(empty_key_set), write(cbor_fd, empty_key_set, sizeof(empty_key_set)));
    close(cbor_fd);
    char cbor_file[] = "/tmp/bsl-cose.cbor";
    TEST_ASSERT_EQUAL_INT(0, rename(cbor_path, cbor_file));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_Crypto_KeyLoader_LoadFile(cbor_file));
    unlink(cbor_file);

    const uint8_t invalid_label[] = {0x81, 0xa1, 0x61, 0x61, 0x01};
    test_load_invalid_cose_key(invalid_label, sizeof(invalid_label));

    const uint8_t invalid_kty[] = {0x81, 0xa1, 0x01, 0x61, 'x'};
    const uint8_t invalid_kid[] = {0x81, 0xa2, 0x01, 0x04, 0x02, 0x00};
    const uint8_t invalid_alg[] = {0x81, 0xa2, 0x01, 0x04, 0x03, 0x61, 'x'};
    const uint8_t invalid_symmetric_k[] = {0x81, 0xa3, 0x01, 0x04, 0x02, 0x42, 'i', 'd', 0x20, 0x00};
    const uint8_t invalid_symmetric_label[] = {0x81, 0xa3, 0x01, 0x04, 0x02, 0x42, 'i', 'd', 0x21, 0x00};
    const uint8_t invalid_ec_crv[] = {0x81, 0xa3, 0x01, 0x02, 0x02, 0x42, 'i', 'd', 0x20, 0x61, 'x'};
    const uint8_t invalid_ec_x[] = {0x81, 0xa3, 0x01, 0x02, 0x02, 0x42, 'i', 'd', 0x21, 0x61, 'x'};
    const uint8_t invalid_ec_y[] = {0x81, 0xa3, 0x01, 0x02, 0x02, 0x42, 'i', 'd', 0x22, 0x61, 'x'};
    const uint8_t invalid_ec_d[] = {0x81, 0xa3, 0x01, 0x02, 0x02, 0x42, 'i', 'd', 0x23, 0x61, 'x'};
    const uint8_t invalid_ec_label[] = {0x81, 0xa3, 0x01, 0x02, 0x02, 0x42, 'i', 'd', 0x24, 0x00};
    const uint8_t invalid_akp_pub[] = {0x81, 0xa3, 0x01, 0x07, 0x02, 0x42, 'i', 'd', 0x20, 0x61, 'x'};
    const uint8_t invalid_akp_priv[] = {0x81, 0xa3, 0x01, 0x07, 0x02, 0x42, 'i', 'd', 0x21, 0x61, 'x'};
    const uint8_t invalid_akp_label[] = {0x81, 0xa3, 0x01, 0x07, 0x02, 0x42, 'i', 'd', 0x22, 0x00};
    const uint8_t missing_kid[] = {0x81, 0xa1, 0x01, 0x04};
    const uint8_t missing_symmetric_k[] = {0x81, 0xa2, 0x01, 0x04, 0x02, 0x42, 'i', 'd'};
    const uint8_t missing_ec_coordinates[] = {0x81, 0xa3, 0x01, 0x02, 0x02, 0x42, 'i', 'd', 0x20, 0x01};
    const uint8_t missing_akp_parameters[] = {0x81, 0xa2, 0x01, 0x07, 0x02, 0x42, 'i', 'd'};
    const uint8_t valid_symmetric_key[] = {0x81, 0xa3, 0x01, 0x04, 0x02, 0x42, 'i', 'd', 0x20, 0x41, 'k'};
    const uint8_t invalid_key_object[] = {0x81, 0x01};

    test_load_invalid_cose_key(invalid_kty, sizeof(invalid_kty));
    test_load_invalid_cose_key(invalid_kid, sizeof(invalid_kid));
    test_load_invalid_cose_key(invalid_alg, sizeof(invalid_alg));
    test_load_invalid_cose_key(invalid_symmetric_k, sizeof(invalid_symmetric_k));
    test_load_invalid_cose_key(invalid_symmetric_label, sizeof(invalid_symmetric_label));
    test_load_invalid_cose_key(invalid_ec_crv, sizeof(invalid_ec_crv));
    test_load_invalid_cose_key(invalid_ec_x, sizeof(invalid_ec_x));
    test_load_invalid_cose_key(invalid_ec_y, sizeof(invalid_ec_y));
    test_load_invalid_cose_key(invalid_ec_d, sizeof(invalid_ec_d));
    test_load_invalid_cose_key(invalid_ec_label, sizeof(invalid_ec_label));
    test_load_invalid_cose_key(invalid_akp_pub, sizeof(invalid_akp_pub));
    test_load_invalid_cose_key(invalid_akp_priv, sizeof(invalid_akp_priv));
    test_load_invalid_cose_key(invalid_akp_label, sizeof(invalid_akp_label));
    test_load_invalid_cose_key(missing_kid, sizeof(missing_kid));
    test_load_invalid_cose_key(missing_symmetric_k, sizeof(missing_symmetric_k));
    test_load_invalid_cose_key(missing_ec_coordinates, sizeof(missing_ec_coordinates));
    test_load_invalid_cose_key(missing_akp_parameters, sizeof(missing_akp_parameters));
    test_load_invalid_cose_key(valid_symmetric_key, sizeof(valid_symmetric_key));
    test_load_cose_key_result(invalid_key_object, sizeof(invalid_key_object), BSL_ERR_DECODING);

    BSL_KeyStore_Descriptors_t descriptors = MockBPA_KeyStore_Descriptors();
    descriptors.new_key = failing_new_key;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_KeyStore_Init(descriptors));
    test_load_invalid_cose_key(valid_symmetric_key, sizeof(valid_symmetric_key));
    descriptors = MockBPA_KeyStore_Descriptors();
    descriptors.set_keymat = failing_set_keymat;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_KeyStore_Init(descriptors));
    test_load_invalid_cose_key(valid_symmetric_key, sizeof(valid_symmetric_key));
    descriptors = MockBPA_KeyStore_Descriptors();
    descriptors.add_key = failing_add_key;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_KeyStore_Init(descriptors));
    test_load_invalid_cose_key(valid_symmetric_key, sizeof(valid_symmetric_key));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_KeyStore_Init(MockBPA_KeyStore_Descriptors()));

    FILE *empty_cbor = tmpfile();
    TEST_ASSERT_NOT_NULL(empty_cbor);
    mock_bpa_LogSetLeastSeverity(LOG_CRIT);
    TEST_ASSERT_EQUAL_INT(BSL_ERR_DECODING, BSL_Crypto_KeyLoader_LoadCoseKeySet(fileno(empty_cbor)));
    mock_bpa_LogSetLeastSeverity(LOG_ERR);
    fclose(empty_cbor);

    char unknown_path[] = "/tmp/bsl-key-XXXXXX";
    int  unknown_fd   = mkstemp(unknown_path);
    TEST_ASSERT_TRUE(unknown_fd >= 0);
    close(unknown_fd);
    char unknown_file[] = "/tmp/bsl-key.txt";
    TEST_ASSERT_EQUAL_INT(0, rename(unknown_path, unknown_file));
    mock_bpa_LogSetLeastSeverity(LOG_CRIT);
    TEST_ASSERT_EQUAL_INT(BSL_ERR_ARG_INVALID, BSL_Crypto_KeyLoader_LoadFile(unknown_file));
    mock_bpa_LogSetLeastSeverity(LOG_ERR);
    unlink(unknown_file);

    TEST_ASSERT_EQUAL_INT(BSL_ERR_DECODING, BSL_Crypto_KeyLoader_LoadFile("does-not-exist.json"));
}

void test_crypto_key_loader_invalid_jwk(void)
{
    FILE *input = tmpfile();
    TEST_ASSERT_NOT_NULL(input);
    const char invalid_jwk[] = "{\"not_keys\": []}";
    TEST_ASSERT_EQUAL_size_t(1, fwrite(invalid_jwk, sizeof(invalid_jwk) - 1, 1, input));
    rewind(input);
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSL_Crypto_KeyLoader_LoadJwkSet(fileno(input)));
    fclose(input);

    input = tmpfile();
    TEST_ASSERT_NOT_NULL(input);
    const char malformed_jwk[] = "{\"keys\":[";
    TEST_ASSERT_EQUAL_size_t(1, fwrite(malformed_jwk, sizeof(malformed_jwk) - 1, 1, input));
    rewind(input);
    mock_bpa_LogSetLeastSeverity(LOG_CRIT);
    TEST_ASSERT_EQUAL_INT(1, BSL_Crypto_KeyLoader_LoadJwkSet(fileno(input)));
    mock_bpa_LogSetLeastSeverity(LOG_ERR);
    fclose(input);

    input = tmpfile();
    TEST_ASSERT_NOT_NULL(input);
    const char non_object_key[] = "{\"keys\":[null]}";
    TEST_ASSERT_EQUAL_size_t(1, fwrite(non_object_key, sizeof(non_object_key) - 1, 1, input));
    rewind(input);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_Crypto_KeyLoader_LoadJwkSet(fileno(input)));
    fclose(input);

    input = tmpfile();
    TEST_ASSERT_NOT_NULL(input);
    const char invalid_key_objects[] =
        "{\"keys\":[{}, {\"kty\":\"RSA\"}, {\"kty\":\"oct\"}, "
        "{\"kty\":\"oct\",\"kid\":\"id\"}, "
        "{\"kty\":\"oct\",\"kid\":\"id\",\"k\":123}]}";
    TEST_ASSERT_EQUAL_size_t(1,
                             fwrite(invalid_key_objects, sizeof(invalid_key_objects) - 1, 1, input));
    rewind(input);
    mock_bpa_LogSetLeastSeverity(LOG_CRIT);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_Crypto_KeyLoader_LoadJwkSet(fileno(input)));
    mock_bpa_LogSetLeastSeverity(LOG_ERR);
    fclose(input);

    input = tmpfile();
    TEST_ASSERT_NOT_NULL(input);
    const char rejected_key[] = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"rejected\","
                                "\"k\":\"AQIDBA==\"}]}";
    TEST_ASSERT_EQUAL_size_t(1, fwrite(rejected_key, sizeof(rejected_key) - 1, 1, input));
    rewind(input);
    BSL_KeyStore_Descriptors_t descriptors = MockBPA_KeyStore_Descriptors();
    descriptors.add_key = failing_add_key;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_KeyStore_Init(descriptors));
    mock_bpa_LogSetLeastSeverity(LOG_CRIT);
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSL_Crypto_KeyLoader_LoadJwkSet(fileno(input)));
    mock_bpa_LogSetLeastSeverity(LOG_ERR);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_KeyStore_Init(MockBPA_KeyStore_Descriptors()));
    fclose(input);
}

void setUp(void)
{
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_API_InitLib(&bsl));
    MockBPA_KeyStore_Init();
}

void tearDown(void)
{
    MockBPA_KeyStore_Deinit();
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_API_DeinitLib(&bsl));
}
