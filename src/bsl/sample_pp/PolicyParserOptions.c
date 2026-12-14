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
/**
 * @file
 * @ingroup sample_pp
 * Sample policy provider JSON parser helper functions
 */
#include "PolicyParserPrivate.h"

#include "bsl/front/TextUtil.h"
#include "bsl/cose_sc/CoseContext.h"
#include "bsl/default_sc/DefaultSecContext.h"

#include <errno.h>
#include <strings.h>

/** Read a text value as long integer.
 * The entire text must be consumed to be valid.
 *
 * @param[out] as_int The output value.
 * @param[in] ptr The text pointer.
 * @param len The text length (excluding null terminator).
 */
int BSLP_GetTextAsInt(int64_t *as_int, const char *ptr, size_t len)
{
    char *endp;
    *as_int = strtoll(ptr, &endp, 0);
    if (endp != ptr + len)
    {
        BSL_LOG_ERR("Invalid text-as-integer: %s", ptr);
        return BSL_ERR_POLICY_CONFIG;
    }
    if (((*as_int == LLONG_MIN) || (*as_int == LLONG_MAX)) && (errno == ERANGE))
    {
        BSL_LOG_ERR("Overflow in text-as-integer: %s", ptr);
        return BSL_ERR_POLICY_CONFIG;
    }
    return BSL_SUCCESS;
}

/** Read a JSON value as long integer, either directly or from text.
 * @param[in] value The value to interpret.
 * @param[out] as_int The output value.
 */
int BSLP_GetNumberInt(const json_t *value, int64_t *as_int)
{
    if (json_is_integer(value))
    {
        *as_int = json_integer_value(value);
    }
    else if (json_is_string(value))
    {
        if (BSLP_GetTextAsInt(as_int, json_string_value(value), json_string_length(value)))
        {
            return BSL_ERR_POLICY_CONFIG;
        }
    }
    else
    {
        BSL_LOG_ERR("Invalid option value type, expected int or text");
        return BSL_ERR_POLICY_CONFIG;
    }
    return BSL_SUCCESS;
}

/** Read a JSON value as hexadecimal bytes from text.
 * @param[in] value The value to interpret.
 * @param[out] as_bytes The output value.
 */
int BSLP_GetBytesHex(const json_t *value, BSL_Data_t *as_bytes)
{
    const char *text_ptr = json_string_value(value);
    if (!text_ptr)
    {
        BSL_LOG_ERR("Invalid option value type, expected text");
        return BSL_ERR_POLICY_CONFIG;
    }
    size_t text_len = json_string_length(value);
    if (strncasecmp(text_ptr, "0x", 2) == 0)
    {
        text_ptr += 2;
        text_len -= 2;
    }
    return BSL_TextUtil_Base16_Decode(as_bytes, text_ptr, text_len);
}

/** Read a JSON value as a boolean, either directly or from text.
 * @param[in] value The value to interpret.
 * @param[out] as_bool The output value.
 */
int BSLP_GetBoolean(const json_t *value, bool *as_bool)
{
    if (json_is_boolean(value))
    {
        *as_bool = json_is_true(value);
        return BSL_SUCCESS;
    }
    else if (json_is_integer(value))
    {
        *as_bool = (json_integer_value(value) != 0);
        return BSL_SUCCESS;
    }
    else if (json_is_string(value))
    {
        *as_bool = !!strcmp(json_string_value(value), "0");
        return BSL_SUCCESS;
    }
    else
    {
        BSL_LOG_ERR("Invalid option value type, expected boolean or zero");
        return BSL_ERR_POLICY_CONFIG;
    }
}

/** Add an option variant if a value is non-null or erase it if the value is null.
 *
 * @param[in] options The map to modify.
 * @param key The option ID.
 * @param value The config value.
 * @return Non-NULL if value is to be set or NULL.
 */
BSL_Variant_t *BSLP_OptionAddOrErase(BSLB_VariantPtrMap_t options, int64_t key, const json_t *value)
{
    if (json_is_null(value))
    {
        BSLB_VariantPtrMap_erase(options, key);
        return NULL;
    }
    else
    {
        return BSLB_VariantPtrMap_add(options, key);
    }
}

/// Type for individual option handling according to each SC


/** Handle options for Security context ID 1.
 * Matches ::BSLP_OptionHandler_f signature.
 */
int BSLP_PolicyOptions_SC1(BSLB_VariantPtrMap_t options, const char *id_str, json_t *value) // NOSONAR
{
    if (0 == strcmp(id_str, "key_name"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_BIB_OPT_KEY_ID, value);
        if (opt)
        {
            const char *text_ptr = json_string_value(value);
            if (!text_ptr)
            {
                BSL_LOG_ERR("Invalid option value type, expected text");
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetTextstr(opt, text_ptr);
            BSL_LOG_DEBUG("     %s: %s", id_str, text_ptr);
        }
    }
    else if (0 == strcmp(id_str, "sha_variant"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_BIB_OPT_SHA_VARIANT, value);
        if (opt)
        {
            int64_t as_int;
            if (BSLP_GetNumberInt(value, &as_int))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, as_int);
            BSL_LOG_DEBUG("     %s: %" PRId64, id_str, as_int);
        }
    }
    else if (0 == strcmp(id_str, "scope_flags"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_BIB_OPT_SCOPE, value);
        if (opt)
        {
            int64_t as_int;
            if (BSLP_GetNumberInt(value, &as_int))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, as_int);
            BSL_LOG_DEBUG("     %s: %" PRId64, id_str, as_int);
        }
    }
    else if (0 == strcmp(id_str, "key_wrap"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_BIB_OPT_USE_KEY_WRAP, value);
        if (opt)
        {
            bool as_bool;
            if (BSLP_GetBoolean(value, &as_bool))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, (int64_t)as_bool);
            BSL_LOG_DEBUG("     %s: %" PRId64, id_str, (int64_t)as_bool);
        }
    }
    else
    {
        BSL_LOG_ERR("INVALID PARAM KEY %s FOR SC ID 1", id_str);
        return BSL_ERR_POLICY_CONFIG;
    }
    return BSL_SUCCESS;
}

/** Handle options for Security context ID 2.
 * Matches ::BSLP_OptionHandler_f signature.
 */
int BSLP_PolicyOptions_SC2(BSLB_VariantPtrMap_t options, const char *id_str, json_t *value) // NOSONAR
{
    if (0 == strcmp(id_str, "key_name"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_BCB_OPT_KEY_ID, value);
        if (opt)
        {
            const char *text_ptr = json_string_value(value);
            if (!text_ptr)
            {
                BSL_LOG_ERR("Invalid option value type, expected text");
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetTextstr(opt, text_ptr);
            BSL_LOG_DEBUG("     %s: %s", id_str, text_ptr);
        }
    }
    else if (0 == strcmp(id_str, "aes_variant"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_BCB_OPT_AES_VARIANT, value);
        if (opt)
        {
            int64_t as_int;
            if (BSLP_GetNumberInt(value, &as_int))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, as_int);
            BSL_LOG_DEBUG("     %s: %" PRId64, id_str, as_int);
        }
    }
    else if (0 == strcmp(id_str, "aad_scope"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_BCB_OPT_SCOPE, value);
        if (opt)
        {
            int64_t as_int;
            if (BSLP_GetNumberInt(value, &as_int))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, as_int);
            BSL_LOG_DEBUG("     %s: %" PRId64, id_str, as_int);
        }
    }
    else if (0 == strcmp(id_str, "append_authtag"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_BCB_OPT_APPEND_AUTHTAG, value);
        if (opt)
        {
            bool as_bool;
            if (BSLP_GetBoolean(value, &as_bool))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, (int64_t)as_bool);
            BSL_LOG_DEBUG("     %s: %" PRId64, id_str, (int64_t)as_bool);
        }
    }
    else if (0 == strcmp(id_str, "key_wrap"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_BCB_OPT_USE_KEY_WRAP, value);
        if (opt)
        {
            bool as_bool;
            if (BSLP_GetBoolean(value, &as_bool))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, (int64_t)as_bool);
            BSL_LOG_DEBUG("     %s: %" PRId64, id_str, (int64_t)as_bool);
        }
    }
    else
    {
        BSL_LOG_ERR("INVALID PARAM KEY %s FOR SC ID 2", id_str);
        return BSL_ERR_POLICY_CONFIG;
    }
    return BSL_SUCCESS;
}
int BSLP_PolicyOptions_SC3(BSLB_VariantPtrMap_t options, const char *id_str, json_t *value) // NOSONAR
{
    if (0 == strcmp(id_str, "key_name"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_KEY_ID, value);
        if (opt)
        {
            const char *text_ptr = json_string_value(value);
            if (!text_ptr)
            {
                BSL_LOG_ERR("Invalid option value type, expected text");
                return BSL_ERR_POLICY_CONFIG;
            }
            // Key ID as UTF-8 bytes excluding null terminator
            BSL_Data_t as_bytes = BSL_DATA_INIT_VIEW_CSTR(text_ptr);
            BSL_Variant_SetBytestr(opt, as_bytes);
            BSL_Data_Deinit(&as_bytes);
        }
    }
    else if (0 == strcasecmp(id_str, "key_id"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_KEY_ID, value);
        if (opt)
        {
            BSL_Data_t as_bytes;
            BSL_Data_Init(&as_bytes);
            if (BSLP_GetBytesHex(value, &as_bytes))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetBytestr(opt, as_bytes);
            BSL_Data_Deinit(&as_bytes);
        }
    }
    else if (0 == strcasecmp(id_str, "target_alg"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_TGT_ALG, value);
        if (opt)
        {
            int64_t as_int;
            if (BSLP_GetNumberInt(value, &as_int))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, as_int);
        }
    }
    else if (0 == strcasecmp(id_str, "aad_scope"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_AAD_SCOPE, value);
        if (opt)
        {
            void *val_it = json_object_iter(value);
            if (!val_it)
            {
                BSL_LOG_ERR("AAD Scope is not an object");
                return BSL_ERR_POLICY_CONFIG;
            }

            const size_t                 scope_count = json_object_size(value);
            BSLX_CoseSc_AadScope_Item_t *scope       = BSL_calloc(scope_count, sizeof(BSLX_CoseSc_AadScope_Item_t));
            for (size_t item_ix = 0; val_it; ++item_ix, val_it = json_object_iter_next(value, val_it))
            {
                int64_t blk_num;
                if (BSLP_GetTextAsInt(&blk_num, json_object_iter_key(val_it), json_object_iter_key_len(val_it)))
                {
                    BSL_LOG_ERR("AAD Scope invalid map key");
                    BSL_free(scope);
                    return BSL_ERR_POLICY_CONFIG;
                }
                int64_t aad_flags;
                if (BSLP_GetNumberInt(json_object_iter_value(val_it), &aad_flags))
                {
                    BSL_LOG_ERR("AAD Scope invalid map value");
                    BSL_free(scope);
                    return BSL_ERR_POLICY_CONFIG;
                }

                BSL_LOG_DEBUG("AAD Scope for block %" PRId64 " has flags 0x%" PRIx64, blk_num, aad_flags);
                scope[item_ix] = (BSLX_CoseSc_AadScope_Item_t) { .key = blk_num, .flags = aad_flags };
            }

            BSLX_CoseSc_SetAadScope(opt, scope, scope_count);
            BSL_free(scope);
        }
    }
    else if (0 == strcasecmp(id_str, "iv_base"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_IV_BASE, value);
        if (opt)
        {
            BSL_Data_t as_bytes;
            BSL_Data_Init(&as_bytes);
            if (BSLP_GetBytesHex(value, &as_bytes))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetBytestr(opt, as_bytes);
            BSL_Data_Deinit(&as_bytes);
        }
    }
    else if (0 == strcasecmp(id_str, "iv_counter_offset"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_IV_COUNTER_OFFSET, value);
        if (opt)
        {
            int64_t as_int;
            if (BSLP_GetNumberInt(value, &as_int))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, as_int);
        }
    }
    else if (0 == strcasecmp(id_str, "salt_length"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_SALT_LENGTH, value);
        if (opt)
        {
            int64_t as_int;
            if (BSLP_GetNumberInt(value, &as_int))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, as_int);
        }
    }
    else if (0 == strcasecmp(id_str, "salt_base"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_SALT_BASE, value);
        if (opt)
        {
            BSL_Data_t as_bytes;
            BSL_Data_Init(&as_bytes);
            if (BSLP_GetBytesHex(value, &as_bytes))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetBytestr(opt, as_bytes);
            BSL_Data_Deinit(&as_bytes);
        }
    }
    else if (0 == strcasecmp(id_str, "salt_counter_offset"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_SALT_COUNTER_OFFSET, value);
        if (opt)
        {
            int64_t as_int;
            if (BSLP_GetNumberInt(value, &as_int))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, as_int);
        }
    }
    else if (0 == strcasecmp(id_str, "sign_deterministic"))
    {
        BSL_Variant_t *opt = BSLP_OptionAddOrErase(options, BSLX_COSESC_OPTION_SIGN_DETERMINISTIC, value);
        if (opt)
        {
            bool as_bool;
            if (BSLP_GetBoolean(value, &as_bool))
            {
                return BSL_ERR_POLICY_CONFIG;
            }
            BSL_Variant_SetInt64(opt, (int64_t)as_bool);
        }
    }
    else
    {
        BSL_LOG_ERR("INVALID PARAM KEY %s FOR SC ID 3", id_str);
        return BSL_ERR_POLICY_CONFIG;
    }
    return BSL_SUCCESS;
}
