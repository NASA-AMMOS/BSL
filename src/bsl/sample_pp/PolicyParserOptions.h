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
 * Private header with helper functions for JSON policy parsing, using Jansson internal dependency
 */
#ifndef BSLP_POLICY_PARSER_OPTIONS_H_
#define BSLP_POLICY_PARSER_OPTIONS_H_

#include "SamplePolicyProvider.h"

#include <jansson.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Read a text value as long integer.
 * The entire text must be consumed to be valid.
 *
 * @param[out] as_int The output value.
 * @param[in] ptr The text pointer.
 * @param len The text length (excluding null terminator).
 */
int BSLP_GetTextAsInt(int64_t *as_int, const char *ptr, size_t len);

/** Read a JSON value as long integer, either directly or from text.
 * @param[in] value The value to interpret.
 * @param[out] as_int The output value.
 */
int BSLP_GetNumberInt(const json_t *value, int64_t *as_int);

/** Read a JSON value as hexadecimal bytes from text.
 * @param[in] value The value to interpret.
 * @param[out] as_bytes The output value.
 */
int BSLP_GetBytesHex(const json_t *value, BSL_Data_t *as_bytes);

/** Read a JSON value as a boolean, either directly or from text.
 * @param[in] value The value to interpret.
 * @param[out] as_bool The output value.
 */
int BSLP_GetBoolean(const json_t *value, bool *as_bool);

/** Add an option variant if a value is non-null or erase it if the value is null.
 *
 * @param[in] options The map to modify.
 * @param key The option ID.
 * @param value The config value.
 * @return Non-NULL if value is to be set or NULL.
 */
BSL_Variant_t *BSLP_OptionAddOrErase(BSLB_VariantPtrMap_t options, int64_t key, const json_t *value);

/// Type for individual option handling according to each SC
typedef int (*BSLP_OptionHandler_f)(BSLB_VariantPtrMap_t options, const char *id_str, json_t *value);

/** Handle options for Security context ID 1.
 * Matches ::BSLP_OptionHandler_f signature.
 */
int BSLP_PolicyOptions_SC1(BSLB_VariantPtrMap_t options, const char *id_str, json_t *value);

/** Handle options for Security context ID 2.
 * Matches ::BSLP_OptionHandler_f signature.
 */
int BSLP_PolicyOptions_SC2(BSLB_VariantPtrMap_t options, const char *id_str, json_t *value);

/** Handle options for Security context ID 3.
 * Matches ::BSLP_OptionHandler_f signature.
 */
int BSLP_PolicyOptions_SC3(BSLB_VariantPtrMap_t options, const char *id_str, json_t *value);

#ifdef __cplusplus
} // extern "C"
#endif

#endif /* BSLP_POLICY_PARSER_OPTIONS_H_ */
