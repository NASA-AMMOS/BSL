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
 *
 * @brief Test the config reader of the Sample Policy Provider.
 */
#include "DefaultScUtils.h"

#include <bsl/default_sc/DefaultSecContext.h>
#include <bsl/sample_pp/PolicyParser.h>
#include <bsl/sample_pp/PolicyParserPrivate.h>
#include <bsl/mock_bpa/MockBPA.h>

#include <jansson.h>

#include <fcntl.h>
#include <unistd.h>
#include <unity.h>

static BSL_TestContext_t      LocalTestCtx;
static BSLP_PolicyProvider_t *policy;

void suiteSetUp(void)
{
    TEST_ASSERT_EQUAL_INT(0, BSL_HostDescriptors_Set(MockBPA_Agent_Descriptors(NULL)));
    mock_bpa_LogOpen();
}

int suiteTearDown(int failures)
{
    mock_bpa_LogClose();
    BSL_HostDescriptors_Clear();
    return failures;
}

void setUp(void)
{
    setenv("BSL_TEST_LOCAL_IPN_EID", "ipn:2.1", 1);
    TEST_ASSERT_EQUAL(0, BSL_TestContext_Init(&LocalTestCtx));
    policy = BSLP_PolicyProvider_New(1);
    TEST_ASSERT_NOT_NULL(policy);
}

void tearDown(void)
{
    BSLP_PolicyProvider_Destroy(policy);
    policy = NULL;
    TEST_ASSERT_EQUAL(0, BSL_TestContext_Deinit(&LocalTestCtx));
}

TEST_CASE("test_PolicyParser-data/empty.json", 0)
TEST_CASE("test_PolicyParser-data/validSC1.json", 1)
TEST_CASE("test_PolicyParser-data/validSC2.json", 1)
TEST_CASE("test_PolicyParser-data/validSC3-parms-long.json", 1)
TEST_CASE("test_PolicyParser-data/validSC3-parms-short.json", 1)
void test_PolicyParser_ReadConfigValid(const char *filename, int rule_count)
{
    int infd = open(filename, O_RDONLY);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, infd);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyParser_LoadFd(infd, policy));
    TEST_ASSERT_EQUAL_INT(0, close(infd));

    TEST_ASSERT_EQUAL_size_t(rule_count, BSLP_PolicyProvider_RuleCount(policy));
}

// BSL_70: invalid policy statements are rejected by sample pp
TEST_CASE("test_PolicyParser-data/unknownSC-99.json")
void test_PolicyParser_ReadConfigInvalid(const char *filename)
{
    int infd = open(filename, O_RDONLY);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, infd);
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyParser_LoadFd(infd, policy));
    TEST_ASSERT_EQUAL_INT(0, close(infd));

    TEST_ASSERT_EQUAL_size_t(0, BSLP_PolicyProvider_RuleCount(policy));
}

void test_PolicyParser_GetTextAsInt(void)
{
    int64_t value;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetTextAsInt(&value, "-42", 3));
    TEST_ASSERT_EQUAL_INT64(-42, value);
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_GetTextAsInt(&value, "42x", 3));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_GetTextAsInt(&value, "9223372036854775808", 19));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_GetTextAsInt(&value, "-9223372036854775809", 20));
}

void test_PolicyParser_GetNumberInt(void)
{
    int64_t value;
    json_t *integer = json_integer(123);
    json_t *text    = json_string("0x10");
    json_t *invalid = json_true();

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetNumberInt(integer, &value));
    TEST_ASSERT_EQUAL_INT64(123, value);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetNumberInt(text, &value));
    TEST_ASSERT_EQUAL_INT64(16, value);
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_GetNumberInt(invalid, &value));

    json_decref(integer);
    json_decref(text);
    json_decref(invalid);
}

void test_PolicyParser_GetBytesHex(void)
{
    BSL_Data_t bytes;
    BSL_Data_Init(&bytes);
    json_t *text       = json_string("0xdeadbeef");
    json_t *plain_text = json_string("deadbeef");
    json_t *invalid    = json_integer(1);

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBytesHex(text, &bytes));
    TEST_ASSERT_EQUAL_size_t(4, bytes.len);
    TEST_ASSERT_EQUAL_HEX8(0xde, bytes.ptr[0]);
    TEST_ASSERT_EQUAL_HEX8(0xef, bytes.ptr[3]);
    BSL_Data_Deinit(&bytes);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBytesHex(plain_text, &bytes));
    TEST_ASSERT_EQUAL_size_t(4, bytes.len);
    BSL_Data_Deinit(&bytes);
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBytesHex(invalid, &bytes));

    json_decref(text);
    json_decref(plain_text);
    json_decref(invalid);
}

void test_PolicyParser_GetBoolean(void)
{
    bool    value;
    json_t *true_value  = json_true();
    json_t *false_value = json_false();
    json_t *zero        = json_integer(0);
    json_t *nonzero     = json_integer(-1);
    json_t *text        = json_string("false");
    json_t *invalid     = json_null();

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBoolean(true_value, &value));
    TEST_ASSERT_TRUE(value);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBoolean(false_value, &value));
    TEST_ASSERT_FALSE(value);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBoolean(zero, &value));
    TEST_ASSERT_FALSE(value);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBoolean(nonzero, &value));
    TEST_ASSERT_TRUE(value);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBoolean(text, &value));
    TEST_ASSERT_TRUE(value);
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBoolean(invalid, &value));

    json_decref(true_value);
    json_decref(false_value);
    json_decref(zero);
    json_decref(nonzero);
    json_decref(text);
    json_decref(invalid);
}

void test_PolicyParser_OptionHandlers(void)
{
    BSLB_VariantPtrMap_t options;
    BSLB_VariantPtrMap_init(options);
    json_t *key_name        = json_string("test-key");
    json_t *number          = json_integer(1);
    json_t *hex             = json_string("deadbeef");
    json_t *scope           = json_object();
    json_t *bad_scope_key   = json_object();
    json_t *bad_scope_value = json_object();
    json_t *unknown         = json_null();
    json_object_set_new(scope, "1", json_integer(1));
    json_object_set_new(bad_scope_key, "bad", json_integer(1));
    json_object_set_new(bad_scope_value, "1", json_true());

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "key_name", key_name));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "sha_variant", number));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "scope_flags", number));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "key_wrap", json_true()));
    TEST_ASSERT_EQUAL_size_t(4, BSLB_VariantPtrMap_size(options));
    TEST_ASSERT_NOT_NULL(BSLB_VariantPtrMap_get(options, BSLX_BIB_OPT_KEY_ID));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "sha_variant", key_name));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "scope_flags", json_true()));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "key_wrap", scope));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "key_name", number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "unknown", unknown));

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "key_name", key_name));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "aes_variant", number));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "aad_scope", number));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "append_authtag", json_false()));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "key_wrap", json_true()));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "key_name", number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "aes_variant", key_name));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "aad_scope", key_name));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "append_authtag", scope));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "key_wrap", scope));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "unknown", unknown));

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "key_name", key_name));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "key_id", hex));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "target_alg", number));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "aad_scope", scope));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "iv_base", hex));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "iv_counter_offset", number));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_length", number));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_base", hex));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_counter_offset", number));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "sign_deterministic", json_true()));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "key_name", number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "key_id", number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "target_alg", key_name));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "aad_scope", number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "aad_scope", bad_scope_key));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "aad_scope", bad_scope_value));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "iv_base", number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "iv_counter_offset", key_name));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_length", key_name));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_base", number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_counter_offset", key_name));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "sign_deterministic", scope));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "unknown", unknown));

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "key_name", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "sha_variant", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "scope_flags", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "key_wrap", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "key_name", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "aes_variant", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "aad_scope", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "append_authtag", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "key_wrap", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "key_name", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "key_id", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "target_alg", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "aad_scope", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "iv_base", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "iv_counter_offset", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_length", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_base", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_counter_offset", unknown));
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "sign_deterministic", unknown));
    json_decref(key_name);
    json_decref(number);
    json_decref(hex);
    json_decref(scope);
    json_decref(bad_scope_key);
    json_decref(bad_scope_value);
    json_decref(unknown);
    BSLB_VariantPtrMap_clear(options);
}

void test_PolicyParser_ReplacesExistingRuleId(void)
{
    BSLP_PolicyRule_t existing_rule;
    BSLP_PolicyRule_InitFrom(&existing_rule, 1, "existing", 2, BSL_SECROLE_VERIFIER, BSL_SECBLOCKTYPE_BCB,
                             BSL_BLOCK_TYPE_PRIMARY, BSL_POLICYACTION_NOTHING);
    BSLP_PolicyPredicate_t existing_predicate;
    BSLP_PolicyPredicate_InitFrom(&existing_predicate, BSL_POLICYLOCATION_CLOUT, "*:**", "*:**", "*:**");
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyProvider_AddRule(policy, &existing_rule, &existing_predicate));

    int infd = open("test_PolicyParser-data/validSC1.json", O_RDONLY);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, infd);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyParser_LoadFd(infd, policy));
    TEST_ASSERT_EQUAL_INT(0, close(infd));

    TEST_ASSERT_EQUAL_size_t(1, BSLP_PolicyProvider_RuleCount(policy));
    const BSLP_PolicyRule_t *rule = BSLP_PolicyProvider_GetRuleById(policy, 1);
    TEST_ASSERT_NOT_NULL(rule);
    TEST_ASSERT_EQUAL_INT(BSL_SECROLE_SOURCE, rule->role);
    TEST_ASSERT_EQUAL_INT(BSL_SECBLOCKTYPE_BIB, rule->sec_block_type);
    TEST_ASSERT_EQUAL_INT(1, rule->context_id);
    TEST_ASSERT_EQUAL_UINT64(BSL_BLOCK_TYPE_PAYLOAD, rule->target_block_type);
}
