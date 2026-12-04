// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/data/p2mr_spending.json.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include <map>
#include <string>
#include <vector>

namespace {

//! Consensus flags with BIP 360 active.
const script_verify_flags P2MR_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};
//! Consensus flags before BIP 360 activation.
const script_verify_flags PRE_P2MR_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};

//! Map the error descriptions used by the BIP 360 test vectors to script errors.
const std::map<std::string, ScriptError> EXPECTED_ERRORS{
    {"invalid signature", SCRIPT_ERR_SCHNORR_SIG},
    {"invalid hash type", SCRIPT_ERR_SCHNORR_SIG_HASHTYPE},
    {"witness program mismatch", SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH},
    {"invalid control byte", SCRIPT_ERR_P2MR_WRONG_CONTROL_BYTE},
    {"invalid control block size", SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE},
    {"empty witness", SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY},
    {"fewer than two witness elements", SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH},
    {"annex with fewer than two remaining witness elements", SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH},
};

CTxOut ParseSpentOutput(const UniValue& utxo)
{
    const auto spk_bytes{ParseHex(utxo["scriptPubKey"].get_str())};
    return CTxOut{utxo["amountSats"].getInt<int64_t>(), CScript{spk_bytes.begin(), spk_bytes.end()}};
}

/** Verify one input of tx against the output it spends. */
bool VerifyInput(const CTransaction& tx, unsigned int in_pos, const std::vector<CTxOut>& spent_outputs, script_verify_flags flags, ScriptError& err)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent_outputs});
    const CTxOut& spent{spent_outputs.at(in_pos)};
    return VerifyScript(tx.vin.at(in_pos).scriptSig, spent.scriptPubKey, &tx.vin.at(in_pos).scriptWitness, flags,
                        TransactionSignatureChecker(&tx, in_pos, spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL), &err);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(bip360_valid_spends)
{
    // The BIP 360 vector file is a JSON object, not an array, so read_json() does not apply.
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(json_tests::p2mr_spending));
    const auto& groups{vectors["scriptPathSpending"].getValues()};
    BOOST_REQUIRE(!groups.empty());

    for (const UniValue& group : groups) {
        CMutableTransaction mtx;
        BOOST_REQUIRE(DecodeHexTx(mtx, group["auxiliary"]["fullySignedTx"].get_str()));
        const CTransaction tx{mtx};

        std::vector<CTxOut> spent_outputs;
        for (const UniValue& utxo : group["given"]["utxosSpent"].getValues()) {
            spent_outputs.push_back(ParseSpentOutput(utxo));
        }
        BOOST_REQUIRE_EQUAL(spent_outputs.size(), tx.vin.size());

        for (unsigned int i = 0; i < tx.vin.size(); ++i) {
            // Every spent output in the vectors is a witness v2 program of 32 bytes.
            int version;
            std::vector<unsigned char> program;
            BOOST_REQUIRE(spent_outputs[i].scriptPubKey.IsWitnessProgram(version, program));
            BOOST_CHECK_EQUAL(version, 2);
            BOOST_CHECK_EQUAL(program.size(), WITNESS_V2_P2MR_SIZE);

            ScriptError err;
            BOOST_CHECK_MESSAGE(VerifyInput(tx, i, spent_outputs, P2MR_FLAGS, err), strprintf("input %u: %s", i, ScriptErrorString(err)));
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

            // Soft fork compatibility: the same spend is valid for a node that does not enforce BIP 360.
            BOOST_CHECK(VerifyInput(tx, i, spent_outputs, PRE_P2MR_FLAGS, err));
        }
    }
}

BOOST_AUTO_TEST_CASE(bip360_invalid_spends)
{
    // The BIP 360 vector file is a JSON object, not an array, so read_json() does not apply.
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(json_tests::p2mr_spending));
    const auto& cases{vectors["invalidSpending"].getValues()};
    BOOST_REQUIRE(!cases.empty());

    for (const UniValue& test : cases) {
        const std::string id{test["id"].get_str()};
        CMutableTransaction mtx;
        BOOST_REQUIRE_MESSAGE(DecodeHexTx(mtx, test["given"]["rawTx"].get_str()), id);
        const CTransaction tx{mtx};
        BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
        const std::vector<CTxOut> spent_outputs{ParseSpentOutput(test["given"]["utxoSpent"])};

        const auto expected{EXPECTED_ERRORS.find(test["expected"]["error"].get_str())};
        BOOST_REQUIRE_MESSAGE(expected != EXPECTED_ERRORS.end(), id + ": unknown expected error");

        ScriptError err;
        BOOST_CHECK_MESSAGE(!VerifyInput(tx, 0, spent_outputs, P2MR_FLAGS, err), id);
        BOOST_CHECK_MESSAGE(err == expected->second, strprintf("%s: got '%s', expected '%s'", id, ScriptErrorString(err), ScriptErrorString(expected->second)));

        // Without BIP 360 enforcement a witness v2 program is still anyone-can-spend.
        BOOST_CHECK_MESSAGE(VerifyInput(tx, 0, spent_outputs, PRE_P2MR_FLAGS, err), id);

        // With upgradable witness programs discouraged (relay policy), it is rejected before activation.
        BOOST_CHECK_MESSAGE(!VerifyInput(tx, 0, spent_outputs, PRE_P2MR_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, err), id);
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_merkle_root)
{
    // A depth-zero control block is just the control byte: the root is the leaf hash itself.
    const std::vector<unsigned char> script{OP_TRUE};
    const uint256 leaf_hash{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, script)};
    const std::vector<unsigned char> control_depth0{TAPROOT_LEAF_TAPSCRIPT | 1};
    BOOST_CHECK(ComputeP2MRMerkleRoot(control_depth0, leaf_hash) == leaf_hash);

    // One level: the root is the tapbranch hash of the leaf and its sibling.
    const uint256 sibling{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, std::vector<unsigned char>{OP_FALSE})};
    std::vector<unsigned char> control_depth1{TAPROOT_LEAF_TAPSCRIPT | 1};
    control_depth1.insert(control_depth1.end(), sibling.begin(), sibling.end());
    BOOST_CHECK(ComputeP2MRMerkleRoot(control_depth1, leaf_hash) == ComputeTapbranchHash(leaf_hash, sibling));

    // A P2MR control block is 32 bytes shorter than the P2TR one for the same path.
    BOOST_CHECK_EQUAL(P2MR_CONTROL_BASE_SIZE + 32, TAPROOT_CONTROL_BASE_SIZE);
    BOOST_CHECK_EQUAL(P2MR_CONTROL_MAX_SIZE, 1U + 32U * 128U);
}

BOOST_AUTO_TEST_CASE(p2mr_depth_zero_is_anyone_can_spend)
{
    // BIP 360: with a depth-zero tree the script is not executed, so even OP_RETURN succeeds.
    const std::vector<unsigned char> script{OP_RETURN};
    const uint256 root{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, script)};
    const CScript spk{CScript{} << OP_2 << ToByteVector(root)};

    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.vin.resize(1);
    mtx.vout.emplace_back(1000, CScript{} << OP_TRUE);
    mtx.vin[0].scriptWitness = CScriptWitness{std::vector<std::vector<unsigned char>>{script, {TAPROOT_LEAF_TAPSCRIPT | 1}}};
    const std::vector<CTxOut> spent_outputs{CTxOut{2000, spk}};

    ScriptError err;
    BOOST_CHECK(VerifyInput(CTransaction{mtx}, 0, spent_outputs, P2MR_FLAGS, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

    // The unused low bit of the control byte must be 1.
    mtx.vin[0].scriptWitness = CScriptWitness{std::vector<std::vector<unsigned char>>{script, {TAPROOT_LEAF_TAPSCRIPT}}};
    BOOST_CHECK(!VerifyInput(CTransaction{mtx}, 0, spent_outputs, P2MR_FLAGS, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WRONG_CONTROL_BYTE);
}

BOOST_AUTO_TEST_SUITE_END()
