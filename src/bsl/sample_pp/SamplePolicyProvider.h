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
 * @brief Spec of locally-defined data structures.
 * Configuration input is handled by @ref PolicyParser.h functions.
 */
#ifndef BSLP_SAMPLE_POLICY_PROVIDER_H
#define BSLP_SAMPLE_POLICY_PROVIDER_H

#include "bsl/BPSecLib_Private.h"
#include "bsl/dynamic/MLibConfig.h"
#include "bsl/dynamic/Variant.h"

#include <m-string.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** De-initialize policy provider user_data.
 *  Called during de-initialization of each library instance.
 *  @param user_data reference to shared data. Not owned by library context's policy provider
 */
void BSLP_Deinit(void *user_data);

/**
 * THE key function that matches a bundle against a rule to provide the output action and specific parameters to use for
 * the security operation.
 *
 * E.g., it'll give parameters like which key to use, but also parameters for target block, security block, sec context,
 * etc.
 */
typedef struct
{
    BSL_PolicyLocation_e location;
    BSL_HostEIDPattern_t src_eid_pattern;
    BSL_HostEIDPattern_t secsrc_eid_pattern;
    BSL_HostEIDPattern_t dst_eid_pattern;
} BSLP_PolicyPredicate_t;

/**
 * @brief Initialize policy predicate from c string patterns
 *
 * A policy predicate represents a way to match whether a rule applies to a bundle.
 *
 * @param[in] self This predicate; must not be NULL
 * @param[in] location The ::BSL_PolicyLocation_e location in the BPA
 * @param[in] src_eid_pattern c string pattern for SOURCE matching
 * @param[in] secsrc_eid_pattern c string pattern for SECURITY SOURCE matching
 * @param[in] dst_eid_pattern c string pattern for DESTINATION matching
 *
 * @returns 0 on success
 */
int BSLP_PolicyPredicate_InitFrom(BSLP_PolicyPredicate_t *self, BSL_PolicyLocation_e location,
                                  const char *src_eid_pattern, const char *secsrc_eid_pattern,
                                  const char *dst_eid_pattern);

/** Initialize policy predicate and associated host eid pattern structures
 * @param self policy predicate; must not be NULL
 */
void BSLP_PolicyPredicate_Init(BSLP_PolicyPredicate_t *self);

/** Deinitialize policy predicate and associated host eid pattern structures
 * @param self policy predicate; must not be NULL
 */
void BSLP_PolicyPredicate_Deinit(BSLP_PolicyPredicate_t *self);

/** Move policy predicate data
 * @param self The policy rule to move into; must not be NULL.
 * @param src The rule to move from.
 */
void BSLP_PolicyPredicate_Move(BSLP_PolicyPredicate_t *self, BSLP_PolicyPredicate_t *src);

/// OPLIST for ::BSLP_PolicyPredicate_t
#define M_OPL_BSLP_PolicyPredicate_t()                                                                    \
    (INIT(API_2(BSLP_PolicyPredicate_Init)), INIT_SET(0), SET(0), MOVE(API_6(BSLP_PolicyPredicate_Move)), \
     CLEAR(API_2(BSLP_PolicyPredicate_Deinit)))

/**
 * @brief Returns true if the given predicate matches the arguments
 *
 * @param[in] self This predicate; must not be NULL
 * @param[in] location Location in the BPA
 * @param[in] src_eid Source EID
 * @param[in] dst_eid Destination EID
 */
bool BSLP_PolicyPredicate_IsMatch(const BSLP_PolicyPredicate_t *self, BSL_PolicyLocation_e location,
                                  const BSL_HostEID_t *src_eid, const BSL_HostEID_t *dst_eid);

/**
 * @brief Represents a policy rule
 *
 * A policy rule contains parameters and other metadata
 * necessary to create populated Security Operations for
 * a given bundle.
 *
 * It first contains a predicate, which is used to identify
 * whether this rule applies to a given bundle.
 *
 * It then uses the other fields to create and populate security
 * operations with details (type, role, parameter values, etc.)
 */
typedef struct BSLP_PolicyRule_s
{
    /// Unique identifier
    int64_t rule_id;
    /// Human-friendly text
    m_string_t description;
    /// Role for this operation
    BSL_SecRole_e role;
    /// Block type of the security target to match
    uint64_t target_block_type;
    /// Needed security type (i.e. BPSec block type)
    BSL_SecBlockType_e sec_block_type;
    /// Needed security context
    int64_t context_id;
    /// Security operation options for this rule
    BSLB_VariantPtrMap_t options;
    /// How to handle failure in finalize stage
    BSL_PolicyAction_e failure_action_code;
    /// Correlation ID to associate rules for combined ASBs, if possible. 0 indicates no correlation
    uint64_t correlation_id;
} BSLP_PolicyRule_t;

/**
 * @brief Initialize this policy rule from parameters
 *
 * @param[in,out] self This policy rule; must not be NULL
 * @param[in] rule_id The user ID number for this rule.
 * @param[in] desc Description of this rule (C-string, may be NULL)
 * @param[in] context_id Security context ID
 * @param[in] role Such as source, acceptor, etc
 * @param[in] sec_block_type Block type (BIB or BCB)
 * @param[in] target_block_type Target block type (anything, such as primary or payload)
 * @param[in] failure_action_code Code to indicate fate of security block/bundle if error occurs
 *
 * @returns Zero on success
 */
int BSLP_PolicyRule_InitFrom(BSLP_PolicyRule_t *self, int64_t rule_id, const char *desc, int64_t context_id,
                             BSL_SecRole_e role, BSL_SecBlockType_e sec_block_type, uint64_t target_block_type,
                             BSL_PolicyAction_e failure_action_code);

/**
 * @brief Set correlation ID of a policy rule
 *
 * @param[in,out] self This policy rule; must not be NULL
 * @param[in] correlation_id correlation ID to associate with this rule
 */
int BSLP_PolicyRule_SetCorrelation(BSLP_PolicyRule_t *self, uint64_t correlation_id);

/** Initialize policy rule
 * @param self policy rule; must not be NULL
 */
void BSLP_PolicyRule_Init(BSLP_PolicyRule_t *self);

/**
 * @brief De-initialize, release any resources, and zero this struct.
 *
 * @param[in] self This rule; must not be NULL
 */
void BSLP_PolicyRule_Deinit(BSLP_PolicyRule_t *self);

/** Move policy rule data
 * @param self The policy rule to move into; must not be NULL.
 * @param src The rule to move from.
 */
void BSLP_PolicyRule_Move(BSLP_PolicyRule_t *self, BSLP_PolicyRule_t *src);

/// OPLIST for ::BSLP_PolicyRule_t
#define M_OPL_BSLP_PolicyRule_t()                                                               \
    (INIT(API_2(BSLP_PolicyRule_Init)), INIT_SET(0), SET(0), MOVE(API_6(BSLP_PolicyRule_Move)), \
     CLEAR(API_2(BSLP_PolicyRule_Deinit)))

/**
 * @brief Include a BPSec option on this rule.
 *
 * @param[in] self This rule; must not be NULL
 * @param opt_id The unique option ID.
 * @return Pointer to the Parameter to copy or move into.
 */
BSL_Variant_t *BSLP_PolicyRule_AddOption(BSLP_PolicyRule_t *self, int64_t opt_id);

/** @brief Policy provider data.
 * References are shared among individual providers in BSL context.
 */
typedef struct BSLP_PolicyProvider_s BSLP_PolicyProvider_t;

/** Allocate and initialize policy provider data
 * Data owned by BPA, reference should be provided to BSL library context(s)
 * @param pp_id policy provider id (must be > 0)
 * @return valid pointer to dynamically allocated policy provider
 * @since v2.0.0 renamed from _Init() for consistency
 */
BSLP_PolicyProvider_t *BSLP_PolicyProvider_New(uint64_t pp_id);

/** Add rule and corresponding predicate to policy provider
 * @param[in] self policy provider; must not be NULL
 * @param[in] rule policy rule to add and move from.
 * @param[in] predicate predicate to be associated with policy rule to move from.
 */
int BSLP_PolicyProvider_AddRule(BSLP_PolicyProvider_t *self, BSLP_PolicyRule_t *rule,
                                BSLP_PolicyPredicate_t *predicate);

/** Get the number of rules in a provider state.
 *
 * @param[in] self policy provider; must not be NULL
 * @return The number of rules present.
 * @since v2.0.0
 */
size_t BSLP_PolicyProvider_RuleCount(BSLP_PolicyProvider_t *self);

/** Find a policy rule by its rule ID
 *
 * @param[in] self policy provider; must not be NULL
 * @param[in] rule_id rule ID of rule to find.
 * @return Pointer to the rule (const, owned by provider), or NULL if not found.
 */
const BSLP_PolicyRule_t *BSLP_PolicyProvider_GetRuleById(BSLP_PolicyProvider_t *self, int64_t rule_id);

/** Remove a policy rule by its rule ID
 *
 * @param[in] self policy provider; must not be NULL
 * @param[in] rule_id rule ID of rule to remove.
 * @return BSL_SUCCESS on successful removal, else fail
 */
int BSLP_PolicyProvider_RemoveRuleById(BSLP_PolicyProvider_t *self, int64_t rule_id);

/** Remove all policy rules from a provider.
 *
 * @param[in] self policy provider; must not be NULL
 */
void BSLP_PolicyProvider_ClearRules(BSLP_PolicyProvider_t *self);

/** Replace a policy rule and its associated predicate by rule ID.
 *
 * @param[in] self policy provider; must not be NULL
 * @param[in] rule_id rule ID of rule to replace
 * @param[in,out] rule updated policy rule
 * @param[in,out] predicate optional updated predicate. If NULL, original predicate will remain
 * @return BSL_SUCCESS on success, else fail
 */
int BSLP_PolicyProvider_ReplaceRuleById(BSLP_PolicyProvider_t *self, int64_t rule_id, BSLP_PolicyRule_t *rule,
                                        BSLP_PolicyPredicate_t *predicate);

/** Set the action to perform when no rules match a bundle.
 *
 * @param[in] self The policy storage to set; must not be NULL.
 * @param loc The location for the action.
 * @param action The fall-back action.
 */
void BSLP_PolicyProvider_SetNoRuleAction(BSLP_PolicyProvider_t *self, BSL_PolicyLocation_e loc,
                                         BSL_PolicyAction_e action);

/** Deinitialize policy provider data
 * References to this data will become invalid
 * @param self policy provider data to de-initialize; must not be NULL
 */
void BSLP_PolicyProvider_Destroy(BSLP_PolicyProvider_t *self);

/**  Evaluate policy rule as security operation
 * @param self policy rule; must not be NULL
 * @param predicate associated predicate
 * @param sec_oper security operation
 * @param bundle bundle reference
 * @param location policy location
 * @return 0 on success
 */
int BSLP_PolicyRule_EvaluateAsSecOper(const BSLP_PolicyRule_t *self, const BSLP_PolicyPredicate_t *predicate,
                                      BSL_SecOper_t *sec_oper, const BSL_BundleRef_t *bundle,
                                      BSL_PolicyLocation_e location);

/// Provides ::BSL_PolicyInspect_f
int BSLP_QueryPolicy(void *user_data, BSL_SecurityActionSet_t *output_action_set, const BSL_BundleRef_t *bundle,
                     BSL_PolicyLocation_e location);

/// Provides ::BSL_PolicyFinalize_f
int BSLP_FinalizePolicy(void *user_data, const BSL_SecurityActionSet_t *output_action_set, BSL_BundleRef_t *bundle);

#ifdef __cplusplus
} // extern C
#endif

#endif // BSLP_SAMPLE_POLICY_PROVIDER_H
