#
# Copyright (c) 2025-2026 The Johns Hopkins University Applied Physics
# Laboratory LLC.
#
# This file is part of the Bundle Protocol Security Library (BSL).
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#     http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# This work was performed for the Jet Propulsion Laboratory, California
# Institute of Technology, sponsored by the United States Government under
# the prime contract 80NM0018D0004 between the Caltech and NASA under
# subcontract 1700763.
#
"""Test Cases utilizing JSON policy definitions with the default contexts"""

import logging
import os

from cbor_diag import diag2cbor

from _test_util import (
    BundleDestLoc,
    DataFormat,
    _payload_btsd,
    _run_through_clout,
    _security_blocks,
    _TestCase,
    sc_config_modifier,
)
from test_bpa import TestAgent

OWNPATH = os.path.dirname(os.path.abspath(__file__))
LOGGER = logging.getLogger(__name__)

EXAMPLE_A_NO_SEC = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [1, 1, 0, 0, h'526561647920746F2067656E657261746520612033322D62797465207061796C6F6164']
]
"""
""" Example A input bundle with no security blocks """

EXAMPLE_A_1_WITH_BIB = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [11, 2, 0, 0, << [1], 1, 1, [2, [2, 1]], [[1, 7], [3, 0]], [[[1, h'3BDC69B3A34A2B5D3A8554368BD1E808F606219D2A10A846EAE3886AE4ECC83C4EE550FDFB1CC636B904E2F1A73E303DCD4B6CCECE003E95E8164DCC89A156E1']]] >>],
    [1, 1, 0, 0, h'526561647920746F2067656E657261746520612033322D62797465207061796C6F6164']
]
"""
""" Bundle with BIB over target #1, adjusted sec block to #2 """

EXAMPLE_A_2_WITH_BCB = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [12, 2, 1, 0, << [1], 2, 1, [2, [2, 1]], [[1, h'5477656C7665313231323132'], [2, 1], [3, h'69C411276FECDDC4780DF42C8A2AF89296FABF34D7FAE700'], [4, 0]], [[[1, h'EFA4B5AC0108E3816C5606479801BC04']]] >>],
    [1, 1, 0, 0, h'3A09C1E63FE23A7F66A59C7303837241E070B02619FC59C5214A22F08CD70795E73E9A']
]
"""
""" Bundle with BCB over target #1, adjusted sec block to #2 with flags 0x1"""

EXAMPLE_A_2_WITH_BCB_SHORT_TAG = EXAMPLE_A_2_WITH_BCB.replace(
    "h'EFA4B5AC0108E3816C5606479801BC04'", "h'EF'"
)
""" Bundle with BCB carrying a truncated authentication tag result """

EXAMPLE_EMPTY_PAYLOAD = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [1, 1, 0, 0, h'']
]
"""
""" Example A input bundle adjusted to have empty payload """

EXAMPLE_EMPTY_PAYLOAD_WITH_BIB = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [11, 2, 0, 0, << [1], 1, 1, [2, [2, 1]], [[1, 7], [3, 0]], [[[1, h'97F2168D91EA3BC9BE02FDC225AD2DCF70DD823BA4E13E11E599D8ACFB364502014F25220DFA5FFFDFF98C0C1BE7B235CA53A0B09B2F0D1776220F2E7A8DF372']]] >>],
    [1, 1, 0, 0, h'']
]
"""
""" Bundle with BIB over target #1 """

EXAMPLE_EMPTY_PAYLOAD_WITH_BCB = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [12, 2, 1, 0, << [1], 2, 1, [2, [2, 1]], [[1, h'5477656C7665313231323132'], [2, 1], [3, h'69C411276FECDDC4780DF42C8A2AF89296FABF34D7FAE700'], [4, 0]], [[[1, h'EFA4B5AC0108E3816C5606479801BC04']]] >>],
    [1, 1, 0, 0, h'']
]
"""
""" Bundle with BCB over target #1 """


class TestBibHmacSha(TestAgent):
    def test_exampleA_1_source(self):
        self._single_test(
            _TestCase(
                input_data=EXAMPLE_A_NO_SEC,
                expected_output=EXAMPLE_A_1_WITH_BIB,
                sec_src_eid="ipn:2.1",
                policy_config="data/default-scs/policy-exA.1-source.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
            )
        )

    def test_exampleA_1_acceptor_valid_loose(self):
        self._single_test(
            _TestCase(
                input_data=EXAMPLE_A_1_WITH_BIB,
                expected_output=EXAMPLE_A_NO_SEC,
                sec_src_eid="ipn:1.0",
                policy_config="data/default-scs/policy-exA.1-accept.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
            )
        )

    def test_exampleA_1_acceptor_valid_nulls(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.1-accept.json"),
            modify={"sha_variant": None, "scope_flags": None},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_1_WITH_BIB,
                    expected_output=EXAMPLE_A_NO_SEC,
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.CBORDIAG,
                )
            )

    def test_exampleA_1_acceptor_valid_match(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.1-accept.json"),
            modify={"sha_variant": 7, "scope_flags": 0},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_1_WITH_BIB,
                    expected_output=EXAMPLE_A_NO_SEC,
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.CBORDIAG,
                )
            )

    def test_exampleA_1_acceptor_valid_unknown_param(self):
        input_diag = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [11, 2, 0, 0, << [1], 1, 1, [2, [2, 1]], [[1, 7], [3, 0], [1001, h'31323334']], [[[1, h'3BDC69B3A34A2B5D3A8554368BD1E808F606219D2A10A846EAE3886AE4ECC83C4EE550FDFB1CC636B904E2F1A73E303DCD4B6CCECE003E95E8164DCC89A156E1']]] >>],
    [1, 1, 0, 0, h'526561647920746F2067656E657261746520612033322D62797465207061796C6F6164']
]
"""

        self._single_test(
            _TestCase(
                input_data=input_diag,
                expected_output=EXAMPLE_A_NO_SEC,
                sec_src_eid="ipn:1.0",
                policy_config="data/default-scs/policy-exA.1-accept.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
            )
        )

    def test_exampleA_1_acceptor_failure_key_mismatch(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.1-accept.json"),
            modify={"key_name": "ExampleA.2"},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_1_WITH_BIB,
                    expected_output=".*<ERROR>.*bib hmac result mismatched",
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.ERR,
                )
            )

    def test_exampleA_1_acceptor_failure_sha_variant(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.1-accept.json"),
            modify={"sha_variant": 6},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_1_WITH_BIB,
                    expected_output=".*<ERROR>.* SHA variant mismatch, needed 6 got 7",
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.ERR,
                )
            )

    def test_exampleA_1_acceptor_failure_scope_mismatch(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.1-accept.json"),
            modify={"scope_flags": 0x1},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_1_WITH_BIB,
                    expected_output=".*<ERROR>.* IPPT scope mismatch, needed 1 got 0",
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.ERR,
                )
            )

    def test_exampleA_1_verifier_valid_match(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.1-accept.json"),
            modify={"sha_variant": 7, "scope_flags": 0},
            role="v",
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_1_WITH_BIB,
                    expected_output=EXAMPLE_A_1_WITH_BIB,
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.CBORDIAG,
                )
            )

    def test_empty_target_source(self):
        self._single_test(
            _TestCase(
                input_data=EXAMPLE_EMPTY_PAYLOAD,
                expected_output=EXAMPLE_EMPTY_PAYLOAD_WITH_BIB,
                sec_src_eid="ipn:2.1",
                policy_config="data/default-scs/policy-exA.1-source.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
            )
        )

    def test_BIB_source_primary_block(self):
        self._single_test(
            _TestCase(
                input_data=EXAMPLE_A_NO_SEC,
                expected_output="""\
                    [_
                        [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
                        [11, 2, 0, 0, << [0], 1, 1, [2, [2, 1]], [[1, 7], [3, 0]], [[[1, h'5D9BDD1E2F043CF971588111F2FE1B847666CFACB7FB403C2468EF92A8EC93DF80B41620DF5BC639D0C355E1CCE6217E17D3B8C5560EDC14ABA3D005196B046E']]] >>],
                        [1, 1, 0, 0, h'526561647920746F2067656E657261746520612033322D62797465207061796C6F6164']
                    ]
                    """,
                sec_src_eid="ipn:2.1",
                policy_config="data/default-scs/policy-bib-source-primary.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
            )
        )

    def test_BIB_verify_primary_block(self):
        self._single_test(
            _TestCase(
                input_data="""\
                    [_
                        [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
                        [11, 2, 0, 0, << [0], 1, 1, [2, [2, 1]], [[1, 7], [3, 0]], [[[1, h'5D9BDD1E2F043CF971588111F2FE1B847666CFACB7FB403C2468EF92A8EC93DF80B41620DF5BC639D0C355E1CCE6217E17D3B8C5560EDC14ABA3D005196B046E']]] >>],
                        [1, 1, 0, 0, h'526561647920746F2067656E657261746520612033322D62797465207061796C6F6164']
                    ]
                    """,
                expected_output="""\
                    [_
                        [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
                        [11, 2, 0, 0, << [0], 1, 1, [2, [2, 1]], [[1, 7], [3, 0]], [[[1, h'5D9BDD1E2F043CF971588111F2FE1B847666CFACB7FB403C2468EF92A8EC93DF80B41620DF5BC639D0C355E1CCE6217E17D3B8C5560EDC14ABA3D005196B046E']]] >>],
                        [1, 1, 0, 0, h'526561647920746F2067656E657261746520612033322D62797465207061796C6F6164']
                    ]
                    """,
                sec_src_eid="ipn:2.1",
                policy_config="data/default-scs/policy-bib-verify-primary.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
            )
        )

    def test_BIB_accept_primary_block(self):
        self._single_test(
            _TestCase(
                input_data="""\
                    [_
                        [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
                        [11, 2, 0, 0, << [0], 1, 1, [2, [2, 1]], [[1, 7], [3, 0]], [[[1, h'5D9BDD1E2F043CF971588111F2FE1B847666CFACB7FB403C2468EF92A8EC93DF80B41620DF5BC639D0C355E1CCE6217E17D3B8C5560EDC14ABA3D005196B046E']]] >>],
                        [1, 1, 0, 0, h'526561647920746F2067656E657261746520612033322D62797465207061796C6F6164']
                    ]
                    """,
                expected_output=EXAMPLE_A_NO_SEC,
                sec_src_eid="ipn:2.1",
                policy_config="data/default-scs/policy-bib-accept-primary.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
            )
        )

    def test_exampleA_1_accept_and_source_same_location(self):
        """Accept an existing BIB and source a replacement BIB over the same
        target at the same interaction point."""
        rx_data = _run_through_clout(
            self,
            _TestCase(
                input_data=EXAMPLE_A_1_WITH_BIB,
                expected_output=None,
                sec_src_eid="ipn:3.0",
                policy_config="data/default-scs/policy-exA.1-resign.json",
                bundle_dest_loc=BundleDestLoc.CLIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.ANYCBOR,
            ),
        )
        # only the replacement BIB remains, from the new security source
        bibs = _security_blocks(rx_data, 11)
        self.assertEqual(1, len(bibs))
        self.assertEqual([1], bibs[0][1])
        self.assertEqual([2, [3, 0]], bibs[0][2])

    def test_exampleA_1_accept_failure_skips_source(self):
        """When the acceptor fails and the policy action is to do nothing, the
        source at the same location is not executed. The bundle is forwarded
        with its original BIB and without any new one."""
        with sc_config_modifier(
            os.path.join(OWNPATH, "data/default-scs/policy-exA.1-resign.json"),
            modify={"key_name": "ExampleA.2"},
            action_on_fail="nothing",
        ) as policy_config:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_1_WITH_BIB,
                    expected_output=EXAMPLE_A_1_WITH_BIB,
                    sec_src_eid="ipn:3.0",
                    policy_config=policy_config,
                    bundle_dest_loc=BundleDestLoc.CLIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.CBORDIAG,
                )
            )

    def test_exampleA_1_accept_failure_deletes_bundle(self):
        """When the acceptor fails and the policy action is to delete the
        bundle, nothing is forwarded and the source at the same location is
        still pending when the policy is finalized."""
        with sc_config_modifier(
            os.path.join(OWNPATH, "data/default-scs/policy-exA.1-resign.json"),
            modify={"key_name": "ExampleA.2"},
        ) as policy_config:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_1_WITH_BIB,
                    expected_output=r".*PP FINALIZE: Sec Oper from action 0 at index 1: STILL PENDING",
                    sec_src_eid="ipn:3.0",
                    policy_config=policy_config,
                    bundle_dest_loc=BundleDestLoc.CLIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.ERR,
                )
            )


class TestBcbAesGcm(TestAgent):
    def test_exampleA_2_source_appended_authtag(self):
        self._single_test(
            _TestCase(
                input_data=EXAMPLE_A_NO_SEC,
                expected_output="""\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [12, 2, 1, 0, << [1], 2, 1, [2, [2, 1]], [[1, h'5477656C7665313231323132'], [2, 1], [3, h'69C411276FECDDC4780DF42C8A2AF89296FABF34D7FAE700'], [4, 0]], [[]] >>],
    [1, 1, 0, 0, h'3A09C1E63FE23A7F66A59C7303837241E070B02619FC59C5214A22F08CD70795E73E9AEFA4B5AC0108E3816C5606479801BC04']
]
""",
                sec_src_eid="ipn:2.1",
                policy_config="data/default-scs/policy-exA.2-source-append-authtag.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
                use_bcb_rng=True,
            )
        )

    def test_exampleA_2_source(self):
        self._single_test(
            _TestCase(
                input_data=EXAMPLE_A_NO_SEC,
                expected_output=None,  # non-deterministic BTSD
                sec_src_eid="ipn:2.1",
                policy_config="data/default-scs/policy-exA.2-source.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.ANYCBOR,
            )
        )

    def test_exampleA_2_acceptor_valid_loose(self):
        self._single_test(
            _TestCase(
                input_data=EXAMPLE_A_2_WITH_BCB,
                expected_output=EXAMPLE_A_NO_SEC,
                sec_src_eid="ipn:1.0",
                policy_config="data/default-scs/policy-exA.2-accept.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
            )
        )

    def test_exampleA_2_acceptor_valid_nulls(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.2-accept.json"),
            modify={"aes_variant": None, "aad_scope": None},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_2_WITH_BCB,
                    expected_output=EXAMPLE_A_NO_SEC,
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.CBORDIAG,
                )
            )

    def test_exampleA_2_acceptor_valid_match(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.2-accept.json"),
            modify={"aes_variant": 1, "aad_scope": 0},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_2_WITH_BCB,
                    expected_output=EXAMPLE_A_NO_SEC,
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.CBORDIAG,
                )
            )

    def test_exampleA_2_acceptor_valid_unknown_param(self):
        input_diag = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [12, 2, 1, 0, << [1], 2, 1, [2, [2, 1]], [[1, h'5477656C7665313231323132'], [2, 1], [3, h'69C411276FECDDC4780DF42C8A2AF89296FABF34D7FAE700'], [4, 0], [1001, h'31323334']], [[[1, h'EFA4B5AC0108E3816C5606479801BC04']]] >>],
    [1, 1, 0, 0, h'3A09C1E63FE23A7F66A59C7303837241E070B02619FC59C5214A22F08CD70795E73E9A']
]
"""

        self._single_test(
            _TestCase(
                input_data=input_diag,
                expected_output=EXAMPLE_A_NO_SEC,
                sec_src_eid="ipn:1.0",
                policy_config="data/default-scs/policy-exA.2-accept.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.CBORDIAG,
            )
        )

    def test_exampleA_2_acceptor_failure_key_mismatch(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.2-accept.json"),
            modify={"key_name": "ExampleA.1"},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_2_WITH_BCB,
                    expected_output=".*<ERROR>.* Failed to unwrap AES key",
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.ERR,
                )
            )

    def test_exampleA_2_acceptor_failure_wrapped_tooshort(self):
        input_diag = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [12, 2, 1, 0, << [1], 2, 1, [2, [2, 1]], [[1, h'5477656C7665313231323132'], [2, 1], [3, h'69C411276FEC'], [4, 0]], [[[1, h'EFA4B5AC0108E3816C5606479801BC04']]] >>],
    [1, 1, 0, 0, h'3A09C1E63FE23A7F66A59C7303837241E070B02619FC59C5214A22F08CD70795E73E9A']
]
"""

        self._single_test(
            _TestCase(
                input_data=input_diag,
                expected_output=".*<ERROR>.* Wrapped key size 6 is too small to unwrap",
                sec_src_eid="ipn:1.0",
                policy_config="data/default-scs/policy-exA.2-accept.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.ERR,
            )
        )

    def test_exampleA_2_acceptor_failure_wrapped_badlength(self):
        input_diag = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [12, 2, 1, 0, << [1], 2, 1, [2, [2, 1]], [[1, h'5477656C7665313231323132'], [2, 1], [3, h'69C411276FECDDC4780DF42C8A2AF89296FABF34D7FAE70000'], [4, 0]], [[[1, h'EFA4B5AC0108E3816C5606479801BC04']]] >>],
    [1, 1, 0, 0, h'3A09C1E63FE23A7F66A59C7303837241E070B02619FC59C5214A22F08CD70795E73E9A']
]
"""

        self._single_test(
            _TestCase(
                input_data=input_diag,
                expected_output=".*<ERROR>.* Wrapped key size 25 is not a multiple of 8",
                sec_src_eid="ipn:1.0",
                policy_config="data/default-scs/policy-exA.2-accept.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.ERR,
            )
        )

    def test_exampleA_2_acceptor_failure_wrapped_length_mismatch(self):
        # The unwrap succeeds, but the key is not correct length for the AEAD alg
        input_diag = """\
[_
    [7, 0, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000],
    [12, 2, 1, 0, << [1], 2, 1, [2, [2, 1]], [[1, h'5477656C7665313231323132'], [2, 1], [3, h'b86e19fac9a921125c62b4fad5d8040d14935ff02a9e9491d06f85b0f7eee67e'], [4, 0]], [[[1, h'EFA4B5AC0108E3816C5606479801BC04']]] >>],
    [1, 1, 0, 0, h'3A09C1E63FE23A7F66A59C7303837241E070B02619FC59C5214A22F08CD70795E73E9A']
]
"""

        self._single_test(
            _TestCase(
                input_data=input_diag,
                expected_output=".*<ERROR>.* Cipher key size needed 16 got 24",
                sec_src_eid="ipn:1.0",
                policy_config="data/default-scs/policy-exA.2-accept.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.ERR,
            )
        )

    def test_exampleA_2_acceptor_failure_aes_variant(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.2-accept.json"),
            modify={"aes_variant": 2},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_2_WITH_BCB,
                    expected_output=".*<ERROR>.* AES variant mismatch, needed 2 got 1",
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.ERR,
                )
            )

    def test_exampleA_2_acceptor_failure_scope_mismatch(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.2-accept.json"),
            modify={"aad_scope": 0x1},
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_2_WITH_BCB,
                    expected_output=".*<ERROR>.* AAD scope mismatch, needed 1 got 0",
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.ERR,
                )
            )

    def test_exampleA_2_acceptor_failure_truncated_tag(self):
        self._single_test(
            _TestCase(
                input_data=EXAMPLE_A_2_WITH_BCB_SHORT_TAG,
                expected_output=".*<ERROR>.* Auth tag length 1 does not match expected 16",
                sec_src_eid="ipn:1.0",
                policy_config="data/default-scs/policy-exA.2-accept.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.ERR,
            )
        )

    def test_exampleA_2_verifier_failure_truncated_tag(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.2-accept.json"),
            role="v",
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_2_WITH_BCB_SHORT_TAG,
                    expected_output=".*<ERROR>.* Auth tag length 1 does not match expected 16",
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.ERR,
                )
            )

    def test_exampleA_2_verifier_valid_match(self):
        with sc_config_modifier(
            orig=os.path.join(OWNPATH, "data/default-scs/policy-exA.2-accept.json"),
            modify={"aes_variant": 1, "aad_scope": 0},
            role="v",
        ) as polfile_path:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_2_WITH_BCB,
                    expected_output=EXAMPLE_A_2_WITH_BCB,
                    sec_src_eid="ipn:1.0",
                    policy_config=polfile_path,
                    bundle_dest_loc=BundleDestLoc.APPIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.CBORDIAG,
                )
            )

    def test_empty_target_source(self):
        self._single_test(
            _TestCase(
                input_data=EXAMPLE_EMPTY_PAYLOAD,
                expected_output=None,  # non-deterministic BTSD
                sec_src_eid="ipn:2.1",
                policy_config="data/default-scs/policy-exA.2-cek-source.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.ANYCBOR,
            )
        )

    def test_fragmented_bundle_source_rejected(self):
        input_diag = """\
[_
    [7, 1, 0, [2, [1, 2]], [2, [2, 1]], [2, [2, 1]], [0, 40], 1000000, 0, 70],
    [1, 1, 0, 0, h'526561647920746F2067656E657261746520612033322D62797465207061796C6F6164']
]
"""

        self._single_test(
            _TestCase(
                input_data=input_diag,
                expected_output=(r".*<ERROR>.*Cannot add BIB or BCB to fragmented bundle"),
                policy_config="data/default-scs/policy-exA.1-source.json",
                bundle_dest_loc=BundleDestLoc.APPIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.ERR,
            )
        )

    def test_exampleA_2_accept_and_source_same_location(self):
        """Accept an existing BCB and source a replacement BCB over the same
        target at the same interaction point."""
        rx_data = _run_through_clout(
            self,
            _TestCase(
                input_data=EXAMPLE_A_2_WITH_BCB,
                expected_output=None,
                sec_src_eid="ipn:3.0",
                policy_config="data/default-scs/policy-exA.2-reencrypt.json",
                bundle_dest_loc=BundleDestLoc.CLIN,
                key_set="data/default-scs/keyset-1.json",
                input_data_format=DataFormat.CBORDIAG,
                expected_output_format=DataFormat.ANYCBOR,
            ),
        )
        # only the replacement BCB remains, from the new security source
        bcbs = _security_blocks(rx_data, 12)
        self.assertEqual(1, len(bcbs))
        self.assertEqual([1], bcbs[0][1])
        self.assertEqual([2, [3, 0]], bcbs[0][2])
        # payload is ciphertext again, not the plaintext
        plaintext = _payload_btsd(diag2cbor(EXAMPLE_A_NO_SEC))
        self.assertNotEqual(plaintext, _payload_btsd(rx_data))

    def test_exampleA_2_accept_failure_skips_source(self):
        """When the acceptor fails and the policy action is to do nothing, the
        source at the same location is not executed. The bundle is forwarded
        with its original BCB and without any new one."""
        with sc_config_modifier(
            os.path.join(OWNPATH, "data/default-scs/policy-exA.2-reencrypt.json"),
            modify={"key_name": "ExampleA.1"},
            action_on_fail="nothing",
        ) as policy_config:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_2_WITH_BCB,
                    expected_output=EXAMPLE_A_2_WITH_BCB,
                    sec_src_eid="ipn:3.0",
                    policy_config=policy_config,
                    bundle_dest_loc=BundleDestLoc.CLIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.CBORDIAG,
                )
            )

    def test_exampleA_2_accept_failure_deletes_bundle(self):
        """When the acceptor fails and the policy action is to delete the
        bundle, nothing is forwarded and the source at the same location is
        still pending when the policy is finalized."""
        with sc_config_modifier(
            os.path.join(OWNPATH, "data/default-scs/policy-exA.2-reencrypt.json"),
            modify={"key_name": "ExampleA.1"},
        ) as policy_config:
            self._single_test(
                _TestCase(
                    input_data=EXAMPLE_A_2_WITH_BCB,
                    expected_output=r".*PP FINALIZE: Sec Oper from action 0 at index 1: STILL PENDING",
                    sec_src_eid="ipn:3.0",
                    policy_config=policy_config,
                    bundle_dest_loc=BundleDestLoc.CLIN,
                    key_set="data/default-scs/keyset-1.json",
                    input_data_format=DataFormat.CBORDIAG,
                    expected_output_format=DataFormat.ERR,
                )
            )
