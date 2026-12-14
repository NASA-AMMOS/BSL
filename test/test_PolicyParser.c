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

#include <bsl/cose_sc/CoseContext.h>
#include <bsl/default_sc/DefaultSecContext.h>
#include <bsl/sample_pp/PolicyParser.h>
#include <bsl/sample_pp/PolicyParserPrivate.h>
#include <bsl/mock_bpa/MockBPA.h>

#include <jansson.h>

#include <errno.h>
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
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_GetTextAsInt(&value, "", 0));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_GetTextAsInt(&value, "42x", 3));

    errno = ERANGE;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetTextAsInt(&value, "-9223372036854775808", 20));
    TEST_ASSERT_EQUAL_INT64(INT64_MIN, value);
    errno = ERANGE;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetTextAsInt(&value, "9223372036854775807", 19));
    TEST_ASSERT_EQUAL_INT64(INT64_MAX, value);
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
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBytesHex(plain_text, &bytes));
    TEST_ASSERT_EQUAL_size_t(4, bytes.len);
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_GetBytesHex(invalid, &bytes));
    BSL_Data_Deinit(&bytes);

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

static const BSL_Variant_t *test_PolicyParser_FindOption(BSLB_VariantPtrMap_t options, int64_t key)
{
    BSLB_VariantPtr_t *const *found = BSLB_VariantPtrMap_cget(options, key);
    return found ? BSLB_VariantPtr_cref(*found) : NULL;
}

static void test_PolicyParser_IntOption(BSLP_OptionHandler_f handler, const char *name, int64_t key, int64_t expected)
{
    BSLB_VariantPtrMap_t options;
    BSLB_VariantPtrMap_init(options);
    json_t *value = json_integer(expected);

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, handler(options, name, value));
    TEST_ASSERT_EQUAL_size_t(1, BSLB_VariantPtrMap_size(options));
    const BSL_Variant_t *option = test_PolicyParser_FindOption(options, key);
    TEST_ASSERT_NOT_NULL(option);
    int64_t actual = 0;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_Variant_GetAsInt64(option, &actual));
    TEST_ASSERT_EQUAL_INT64(expected, actual);

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, handler(options, name, json_null()));
    TEST_ASSERT_EQUAL_size_t(0, BSLB_VariantPtrMap_size(options));
    TEST_ASSERT_NULL(test_PolicyParser_FindOption(options, key));

    json_decref(value);
    BSLB_VariantPtrMap_clear(options);
}

static void test_PolicyParser_TextOption(BSLP_OptionHandler_f handler, const char *name, int64_t key,
                                         const char *expected)
{
    BSLB_VariantPtrMap_t options;
    BSLB_VariantPtrMap_init(options);
    json_t *value = json_string(expected);

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, handler(options, name, value));
    TEST_ASSERT_EQUAL_size_t(1, BSLB_VariantPtrMap_size(options));
    const BSL_Variant_t *option = test_PolicyParser_FindOption(options, key);
    TEST_ASSERT_NOT_NULL(option);
    const char *actual = NULL;
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_Variant_GetAsTextstr(option, &actual));
    TEST_ASSERT_EQUAL_STRING(expected, actual);

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, handler(options, name, json_null()));
    TEST_ASSERT_EQUAL_size_t(0, BSLB_VariantPtrMap_size(options));
    TEST_ASSERT_NULL(test_PolicyParser_FindOption(options, key));

    json_decref(value);
    BSLB_VariantPtrMap_clear(options);
}

static void test_PolicyParser_BytesOption(BSLP_OptionHandler_f handler, const char *name, int64_t key,
                                          const char *value_text, const uint8_t *expected, size_t expected_len)
{
    BSLB_VariantPtrMap_t options;
    BSLB_VariantPtrMap_init(options);
    json_t *value = json_string(value_text);

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, handler(options, name, value));
    TEST_ASSERT_EQUAL_size_t(1, BSLB_VariantPtrMap_size(options));
    const BSL_Variant_t *option = test_PolicyParser_FindOption(options, key);
    TEST_ASSERT_NOT_NULL(option);
    BSL_Data_t actual;
    BSL_Data_Init(&actual);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSL_Variant_GetAsBytestr(option, &actual));
    TEST_ASSERT_EQUAL_size_t(expected_len, actual.len);
    TEST_ASSERT_EQUAL_MEMORY(expected, actual.ptr, expected_len);
    BSL_Data_Deinit(&actual);

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, handler(options, name, json_null()));
    TEST_ASSERT_EQUAL_size_t(0, BSLB_VariantPtrMap_size(options));
    TEST_ASSERT_NULL(test_PolicyParser_FindOption(options, key));

    json_decref(value);
    BSLB_VariantPtrMap_clear(options);
}

static void test_PolicyParser_AadScopeOption(BSLP_OptionHandler_f handler, const char *name, int64_t key,
                                             const BSLX_CoseSc_AadScope_Item_t *items, size_t item_count)
{
    BSLB_VariantPtrMap_t options;
    BSLB_VariantPtrMap_init(options);
    json_t *value = json_object();
    for (size_t ix = 0; ix < item_count; ++ix)
    {
        char key_text[32];
        snprintf(key_text, sizeof(key_text), "%" PRId64, items[ix].key);
        json_object_set_new(value, key_text, json_integer(items[ix].flags));
    }

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, handler(options, name, value));
    TEST_ASSERT_EQUAL_size_t(1, BSLB_VariantPtrMap_size(options));
    const BSL_Variant_t *option = test_PolicyParser_FindOption(options, key);
    TEST_ASSERT_NOT_NULL(option);
    BSL_Variant_t expected;
    BSL_Variant_Init(&expected);
    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, BSLX_CoseSc_SetAadScope(&expected, items, item_count));
    TEST_ASSERT_TRUE(BSL_Variant_Equal(option, &expected));
    BSL_Variant_Deinit(&expected);

    TEST_ASSERT_EQUAL_INT(BSL_SUCCESS, handler(options, name, json_null()));
    TEST_ASSERT_EQUAL_size_t(0, BSLB_VariantPtrMap_size(options));
    TEST_ASSERT_NULL(test_PolicyParser_FindOption(options, key));

    json_decref(value);
    BSLB_VariantPtrMap_clear(options);
}

void test_PolicyParser_Options_SC1(void)
{
    test_PolicyParser_TextOption(BSLP_PolicyOptions_SC1, "key_name", BSLX_BIB_OPT_KEY_ID, "test-key");
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC1, "sha_variant", BSLX_BIB_OPT_SHA_VARIANT, 1);
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC1, "scope_flags", BSLX_BIB_OPT_SCOPE, 1);
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC1, "key_wrap", BSLX_BIB_OPT_USE_KEY_WRAP, 1);
}

void test_PolicyParser_Options_SC2(void)
{
    test_PolicyParser_TextOption(BSLP_PolicyOptions_SC2, "key_name", BSLX_BCB_OPT_KEY_ID, "test-key");
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC2, "aes_variant", BSLX_BCB_OPT_AES_VARIANT, 1);
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC2, "aad_scope", BSLX_BCB_OPT_SCOPE, 1);
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC2, "append_authtag", BSLX_BCB_OPT_APPEND_AUTHTAG, 1);
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC2, "key_wrap", BSLX_BCB_OPT_USE_KEY_WRAP, 1);
}

void test_PolicyParser_Options_SC3(void)
{
    static const uint8_t                     key_name_bytes[] = "test-key";
    static const uint8_t                     key_bytes[]      = { 0xde, 0xad, 0xbe, 0xef };
    static const BSLX_CoseSc_AadScope_Item_t scope[]          = {
        { .key = 1, .flags = 1 },
        { .key = -1, .flags = 2 },
    };

    test_PolicyParser_BytesOption(BSLP_PolicyOptions_SC3, "key_name", BSLX_COSESC_OPTION_KEY_ID, "test-key",
                                  key_name_bytes, sizeof(key_name_bytes) - 1);
    test_PolicyParser_BytesOption(BSLP_PolicyOptions_SC3, "key_id", BSLX_COSESC_OPTION_KEY_ID, "deadbeef", key_bytes,
                                  sizeof(key_bytes));
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC3, "target_alg", BSLX_COSESC_OPTION_TGT_ALG, 1);
    test_PolicyParser_AadScopeOption(BSLP_PolicyOptions_SC3, "aad_scope", BSLX_COSESC_OPTION_AAD_SCOPE, scope,
                                     sizeof(scope) / sizeof(scope[0]));
    test_PolicyParser_BytesOption(BSLP_PolicyOptions_SC3, "iv_base", BSLX_COSESC_OPTION_IV_BASE, "deadbeef", key_bytes,
                                  sizeof(key_bytes));
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC3, "iv_counter_offset", BSLX_COSESC_OPTION_IV_COUNTER_OFFSET, 1);
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC3, "salt_length", BSLX_COSESC_OPTION_SALT_LENGTH, 1);
    test_PolicyParser_BytesOption(BSLP_PolicyOptions_SC3, "salt_base", BSLX_COSESC_OPTION_SALT_BASE, "deadbeef",
                                  key_bytes, sizeof(key_bytes));
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC3, "salt_counter_offset", BSLX_COSESC_OPTION_SALT_COUNTER_OFFSET,
                                1);
    test_PolicyParser_IntOption(BSLP_PolicyOptions_SC3, "sign_deterministic", BSLX_COSESC_OPTION_SIGN_DETERMINISTIC, 1);
}

void test_PolicyParser_OptionHandlerErrors(void)
{
    BSLB_VariantPtrMap_t options;
    BSLB_VariantPtrMap_init(options);
    json_t *invalid_text        = json_integer(1);
    json_t *invalid_number      = json_string("bad");
    json_t *invalid_bytes       = json_integer(1);
    json_t *invalid_boolean     = json_object();
    json_t *invalid_scope_key   = json_object();
    json_t *invalid_scope_value = json_object();
    json_object_set_new(invalid_scope_key, "bad", json_integer(1));
    json_object_set_new(invalid_scope_value, "1", json_true());

    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "key_name", invalid_text));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "sha_variant", invalid_number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "scope_flags", invalid_number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "key_wrap", invalid_boolean));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC1(options, "unknown", json_null()));

    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "key_name", invalid_text));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "aes_variant", invalid_number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "aad_scope", invalid_number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "append_authtag", invalid_boolean));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "key_wrap", invalid_boolean));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC2(options, "unknown", json_null()));

    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "key_name", invalid_text));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "key_id", invalid_bytes));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "target_alg", invalid_number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "aad_scope", invalid_text));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "aad_scope", invalid_scope_key));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "aad_scope", invalid_scope_value));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "iv_base", invalid_bytes));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "iv_counter_offset", invalid_number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_length", invalid_number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_base", invalid_bytes));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "salt_counter_offset", invalid_number));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "sign_deterministic", invalid_boolean));
    TEST_ASSERT_NOT_EQUAL_INT(BSL_SUCCESS, BSLP_PolicyOptions_SC3(options, "unknown", json_null()));

    json_decref(invalid_text);
    json_decref(invalid_number);
    json_decref(invalid_bytes);
    json_decref(invalid_boolean);
    json_decref(invalid_scope_key);
    json_decref(invalid_scope_value);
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
