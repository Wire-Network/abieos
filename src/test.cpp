// copyright defined in abieos/LICENSE.md

#include "abieos.h"
#include "abieos.hpp"
#include "fuzzer.hpp"
#include "rapidjson/document.h"
#include "rapidjson/stringbuffer.h"
#include "rapidjson/writer.h"
#include <cctype>
#include <cinttypes>
#include <stdexcept>
#include <stdio.h>
#include <string>
#include <vector>

extern const char* const state_history_plugin_abi;

inline const bool generate_corpus = false;

// Hex binary of the canonical sysio.token ABI. The table entries use the
// current wire layout: [varint name len][name bytes][index_type][key_names]
// [key_types][type][uint16 table_id][secondary_indexes].
//
// To regenerate after a wire-format change, feed the canonical token ABI
// JSON (see tokenAbiJson below — built from the existing sysio.token ABI in
// contracts/sysio.token/sysio.token.abi) through abieos itself:
//     abieos_context* c = abieos_create();
//     abieos_abi_json_to_bin(c, tokenAbiJson);
//     printf("%s\n", abieos_get_bin_hex(c));
// The check_token_abi_hex_round_trip test below performs this conversion and
// asserts the result equals tokenHexAbi, so a mismatch fails the test and
// prints the new hex for copy-paste.
const char tokenHexAbi[] = "0E737973696F3A3A6162692F312E30010C6163636F756E745F6E616D65046E61"
                           "6D6505087472616E7366657200040466726F6D0C6163636F756E745F6E616D65"
                           "02746F0C6163636F756E745F6E616D65087175616E7469747905617373657404"
                           "6D656D6F06737472696E67066372656174650002066973737565720C6163636F"
                           "756E745F6E616D650E6D6178696D756D5F737570706C79056173736574056973"
                           "737565000302746F0C6163636F756E745F6E616D65087175616E746974790561"
                           "73736574046D656D6F06737472696E67076163636F756E7400010762616C616E"
                           "63650561737365740E63757272656E63795F7374617473000306737570706C79"
                           "0561737365740A6D61785F737570706C79056173736574066973737565720C61"
                           "63636F756E745F6E616D6503000000572D3CCDCD087472616E73666572000000"
                           "000000A531760569737375650000000000A86CD4450663726561746500020861"
                           "63636F756E747303693634010863757272656E6379010675696E743634076163"
                           "636F756E74000000047374617403693634010863757272656E6379010675696E"
                           "7436340E63757272656E63795F737461747300000000000000000000";

// Canonical sysio.token ABI JSON, the source of truth for tokenHexAbi. The
// check_token_abi_hex_round_trip test (called from check_types) runs this
// through abieos_abi_json_to_bin() and asserts the hex matches tokenHexAbi,
// so any drift fails CI with a diff that a maintainer can paste in. Field
// order mirrors SYSIO_REFLECT(abi_def, ...) since abieos preserves JSON
// field order when serializing to binary.
const char tokenAbiJson[] = R"({"version":"sysio::abi/1.0","types":[{"new_type_name":"account_name","type":"name"}],"structs":[{"name":"transfer","base":"","fields":[{"name":"from","type":"account_name"},{"name":"to","type":"account_name"},{"name":"quantity","type":"asset"},{"name":"memo","type":"string"}]},{"name":"create","base":"","fields":[{"name":"issuer","type":"account_name"},{"name":"maximum_supply","type":"asset"}]},{"name":"issue","base":"","fields":[{"name":"to","type":"account_name"},{"name":"quantity","type":"asset"},{"name":"memo","type":"string"}]},{"name":"account","base":"","fields":[{"name":"balance","type":"asset"}]},{"name":"currency_stats","base":"","fields":[{"name":"supply","type":"asset"},{"name":"max_supply","type":"asset"},{"name":"issuer","type":"account_name"}]}],"actions":[{"name":"transfer","type":"transfer","ricardian_contract":""},{"name":"issue","type":"issue","ricardian_contract":""},{"name":"create","type":"create","ricardian_contract":""}],"tables":[{"name":"accounts","index_type":"i64","key_names":["currency"],"key_types":["uint64"],"type":"account","table_id":0,"secondary_indexes":[]},{"name":"stat","index_type":"i64","key_names":["currency"],"key_types":["uint64"],"type":"currency_stats","table_id":0,"secondary_indexes":[]}],"ricardian_clauses":[],"error_messages":[],"variants":[],"action_results":[],"enums":[]})";

// ABI exercising long (>12 char) table names and secondary_indexes. Validates
// that tables with names that exceed a 12-char sysio::name (the pre-PR limit)
// round-trip through abieos and are reachable by abieos_get_type_for_table.
const char longTableAbiJson[] = R"({"version":"sysio::abi/1.2","types":[],"structs":[{"name":"nft_record","base":"","fields":[{"name":"id","type":"uint64"},{"name":"owner","type":"name"}]}],"actions":[],"tables":[{"name":"very_long_table_name","index_type":"i64","key_names":["id"],"key_types":["uint64"],"type":"nft_record","table_id":12345,"secondary_indexes":[{"name":"byowner","key_type":"name","table_id":54321}]}],"ricardian_clauses":[],"error_messages":[],"variants":[],"action_results":[],"enums":[]})";

const char testHexAbi[] = "0E737973696F3A3A6162692F312E310004027331000102783104696E74380273"
                          "32000202793105696E74382402793205696E7438240273330003027A3105696E"
                          "743824027A3203763124027A3303733224027334000202613106696E74383F24"
                          "02623107696E74385B5D240000000000010276310304696E7438027331027332";

const char testAbi[] = R"({
    "version": "sysio::abi/1.1",
    "structs": [
        {
            "name": "s1",
            "fields": [
                {
                    "name": "x1",
                    "type": "int8"
                }
            ]
        },
        {
            "name": "s2",
            "fields": [
                {
                    "name": "y1",
                    "type": "int8$"
                },
                {
                    "name": "y2",
                    "type": "int8$"
                }
            ]
        },
        {
            "name": "s3",
            "fields": [
                {
                    "name": "z1",
                    "type": "int8$"
                },
                {
                    "name": "z2",
                    "type": "v1$"
                },
                {
                    "name": "z3",
                    "type": "s2$"
                }
            ]
        },
        {
            "name": "s4",
            "fields": [
                {
                    "name": "a1",
                    "type": "int8?$"
                },
                {
                    "name": "b1",
                    "type": "int8[]$"
                }
            ]
        },
        {
            "name": "s5",
            "fields": [
                {
                    "name": "x1",
                    "type": "int8"
                },
                {
                    "name": "x2",
                    "type": "int8"
                },
                {
                    "name": "x3",
                    "type": "s6"
                }
            ]
        },
        {
            "name": "s6",
            "fields": [
                {
                    "name": "c1",
                    "type": "int8"
                },
                {
                    "name": "c2",
                    "type": "s5[]"
                },
                {
                    "name": "c3",
                    "type": "int8"
                }
            ]
        },
        {
            "name": "s7",
            "fields": [
                {
                    "name": "bs",
                    "type": "bitset"
                }
            ]
        },
        {
            "name": "s8",
            "fields": [
                {
                    "name": "a1",
                    "type": "int8[2]"
                }
            ]
        },
        {
            "name": "s9",
            "fields": [
                {
                    "name": "a1",
                    "type": "s1[2]"
                }
            ]
        }
    ],
    "variants": [
        {
            "name": "v1",
            "types": ["int8","s1","s2","s7"]
        }
    ]
})";

const char testEnumAbi[] = R"({
    "version": "sysio::abi/1.1",
    "structs": [
        {
            "name": "addtrxp",
            "fields": [
                {"name": "receiver", "type": "name"},
                {"name": "action_name", "type": "name"},
                {"name": "match_type", "type": "trx_match_type"},
                {"name": "priority", "type": "int16"}
            ]
        }
    ],
    "enums": [
        {
            "name": "trx_match_type",
            "type": "uint8",
            "values": [
                {"name": "only", "value": 0},
                {"name": "first", "value": 1},
                {"name": "any", "value": 2}
            ]
        }
    ]
})";

const char transactionAbi[] = R"({
    "version": "sysio::abi/1.0",
    "types": [
        {
            "new_type_name": "account_name",
            "type": "name"
        },
        {
            "new_type_name": "action_name",
            "type": "name"
        },
        {
            "new_type_name": "permission_name",
            "type": "name"
        }
    ],
    "structs": [
        {
            "name": "permission_level",
            "base": "",
            "fields": [
                {
                    "name": "actor",
                    "type": "account_name"
                },
                {
                    "name": "permission",
                    "type": "permission_name"
                }
            ]
        },
        {
            "name": "action",
            "base": "",
            "fields": [
                {
                    "name": "account",
                    "type": "account_name"
                },
                {
                    "name": "name",
                    "type": "action_name"
                },
                {
                    "name": "authorization",
                    "type": "permission_level[]"
                },
                {
                    "name": "data",
                    "type": "bytes"
                }
            ]
        },
        {
            "name": "extension",
            "base": "",
            "fields": [
                {
                    "name": "type",
                    "type": "uint16"
                },
                {
                    "name": "data",
                    "type": "bytes"
                }
            ]
        },
        {
            "name": "transaction_header",
            "base": "",
            "fields": [
                {
                    "name": "expiration",
                    "type": "time_point_sec"
                },
                {
                    "name": "ref_block_num",
                    "type": "uint16"
                },
                {
                    "name": "ref_block_prefix",
                    "type": "uint32"
                },
                {
                    "name": "max_net_usage_words",
                    "type": "varuint32"
                },
                {
                    "name": "max_cpu_usage_ms",
                    "type": "uint8"
                },
                {
                    "name": "delay_sec",
                    "type": "varuint32"
                }
            ]
        },
        {
            "name": "transaction",
            "base": "transaction_header",
            "fields": [
                {
                    "name": "context_free_actions",
                    "type": "action[]"
                },
                {
                    "name": "actions",
                    "type": "action[]"
                },
                {
                    "name": "transaction_extensions",
                    "type": "extension[]"
                }
            ]
        }
    ]
})";

const char testKvTablesAbi[] = R"({
    "version": "sysio::abi/1.2",
    "types": [],
    "structs": [
        {
            "name": "get",
            "base": "",
            "fields": []
        },
        {
            "name": "iteration",
            "base": "",
            "fields": []
        },
        {
            "name": "my_struct",
            "base": "",
            "fields": [
                {
                    "name": "primary",
                    "type": "name"
                },
                {
                    "name": "foo",
                    "type": "string"
                },
                {
                    "name": "bar",
                    "type": "uint64"
                },
                {
                    "name": "fullname",
                    "type": "string"
                },
                {
                    "name": "age",
                    "type": "uint32"
                }
            ]
        },
        {
            "name": "nonunique",
            "base": "",
            "fields": []
        },
        {
            "name": "setup",
            "base": "",
            "fields": []
        },
        {
            "name": "tuple_string_uint32",
            "base": "",
            "fields": [
                {
                    "name": "field_0",
                    "type": "string"
                },
                {
                    "name": "field_1",
                    "type": "uint32"
                }
            ]
        },
        {
            "name": "update",
            "base": "",
            "fields": []
        },
        {
            "name": "updateerr1",
            "base": "",
            "fields": []
        },
        {
            "name": "updateerr2",
            "base": "",
            "fields": []
        }
    ],
    "actions": [
        {
            "name": "get",
            "type": "get",
            "ricardian_contract": ""
        },
        {
            "name": "iteration",
            "type": "iteration",
            "ricardian_contract": ""
        },
        {
            "name": "nonunique",
            "type": "nonunique",
            "ricardian_contract": ""
        },
        {
            "name": "setup",
            "type": "setup",
            "ricardian_contract": ""
        },
        {
            "name": "update",
            "type": "update",
            "ricardian_contract": ""
        },
        {
            "name": "updateerr1",
            "type": "updateerr1",
            "ricardian_contract": ""
        },
        {
            "name": "updateerr2",
            "type": "updateerr2",
            "ricardian_contract": ""
        }
    ],
    "tables": []
})";

const char packedTransactionAbi[] = R"({
    "version": "sysio::abi/1.0",
    "types": [
        {
            "new_type_name": "account_name",
            "type": "name"
        },
        {
            "new_type_name": "action_name",
            "type": "name"
        },
        {
            "new_type_name": "permission_name",
            "type": "name"
        }
    ],
    "structs": [
        {
            "name": "permission_level",
            "base": "",
            "fields": [
                {
                    "name": "actor",
                    "type": "account_name"
                },
                {
                    "name": "permission",
                    "type": "permission_name"
                }
            ]
        },
        {
            "name": "action",
            "base": "",
            "fields": [
                {
                    "name": "account",
                    "type": "account_name"
                },
                {
                    "name": "name",
                    "type": "action_name"
                },
                {
                    "name": "authorization",
                    "type": "permission_level[]"
                },
                {
                    "name": "data",
                    "type": "bytes"
                }
            ]
        },
        {
            "name": "extension",
            "base": "",
            "fields": [
                {
                    "name": "type",
                    "type": "uint16"
                },
                {
                    "name": "data",
                    "type": "bytes"
                }
            ]
        },
        {
            "name": "transaction_header",
            "base": "",
            "fields": [
                {
                    "name": "expiration",
                    "type": "time_point_sec"
                },
                {
                    "name": "ref_block_num",
                    "type": "uint16"
                },
                {
                    "name": "ref_block_prefix",
                    "type": "uint32"
                },
                {
                    "name": "max_net_usage_words",
                    "type": "varuint32"
                },
                {
                    "name": "max_cpu_usage_ms",
                    "type": "uint8"
                },
                {
                    "name": "delay_sec",
                    "type": "varuint32"
                }
            ]
        },
        {
            "name": "transaction",
            "base": "transaction_header",
            "fields": [
                {
                    "name": "context_free_actions",
                    "type": "action[]"
                },
                {
                    "name": "actions",
                    "type": "action[]"
                },
                {
                    "name": "transaction_extensions",
                    "type": "extension[]"
                }
            ]
        },
        {
            "name": "packed_transaction_v0",
            "base": "",
            "fields": [
                {
                    "name": "signatures",
                    "type": "signature[]"
                },
                {
                    "name": "compression",
                    "type": "uint8"
                },
                {
                    "name": "packed_context_free_data",
                    "type": "bytes"
                },
                {
                    "name": "packed_trx",
                    "type": "transaction"
                }
            ]
        }
    ]
})";

std::string string_to_hex(const std::string& s) {
    std::string result;
    uint8_t size = s.size();
    abieos::hex(&size, &size + 1, std::back_inserter(result));
    abieos::hex(s.begin(), s.end(), std::back_inserter(result));
    return result;
}

template <typename T>
T check(T value, const char* msg = "") {
    if (!value)
        throw std::runtime_error(std::string{msg} + " failed");
    return value;
}

template <typename T>
T check_context(abieos_context* context, T value) {
    if (!value)
        throw std::runtime_error(abieos_get_error(context));
    return value;
}

void run_check_type(abieos_context* context, uint64_t contract, const char* type, const char* data,
                    const char* expected = nullptr, bool check_ordered = true) {
    if (!expected)
        expected = data;
    // printf("%s %s\n", type, data);
    check_context(context, abieos_json_to_bin_reorderable(context, contract, type, data));
    std::string reorderable_hex = check_context(context, abieos_get_bin_hex(context));
    if (check_ordered) {
        check_context(context, abieos_json_to_bin(context, contract, type, data));
        std::string ordered_hex = check_context(context, abieos_get_bin_hex(context));
        if (reorderable_hex != ordered_hex)
            throw std::runtime_error("mismatch between reorderable_hex, ordered_hex");
    }
    // printf("%s\n", reorderable_hex.c_str());
    std::string result = check_context(context, abieos_hex_to_json(context, contract, type, reorderable_hex.c_str()));
    // printf("%s\n", result.c_str());
    printf("%s %s %s %s\n", type, data, reorderable_hex.c_str(), result.c_str());
    if (result != expected)
        throw std::runtime_error("mismatch");
}

template <typename F>
void check_except(const std::string& s, F f, bool check_message) {
    bool ok = false;
    try {
        f();
    } catch (std::exception& e) {
        if (e.what() == s || !check_message) // !!! Don't check the message right now.  It's in flux.
            ok = true;
        else
            throw std::runtime_error("expected exception: " + s + " got: " + e.what());
    }
    if (!ok)
        throw std::runtime_error("expected exception: " + s);
}

template <typename F>
void check_error(abieos_context* context, const std::string& s, F f, bool check_message=false) {
   check_except(s, [&] { check_context(context, f()); }, check_message);
}

void check_types() {
    auto context = check(abieos_create());
    auto token = check_context(context, abieos_string_to_name(context, "sysio.token"));
    auto testAbiName = check_context(context, abieos_string_to_name(context, "test.abi"));
    auto testHexAbiName = check_context(context, abieos_string_to_name(context, "test.hex"));
    auto testKvAbiName = check_context(context, abieos_string_to_name(context, "testkv.abi"));
    check_context(context, abieos_set_abi(context, 0, transactionAbi));
    check_context(context, abieos_set_abi(context, 1, packedTransactionAbi));
    check_context(context, abieos_set_abi(context, 2, state_history_plugin_abi));
    check_context(context, abieos_set_abi_hex(context, token, tokenHexAbi));
    check_context(context, abieos_set_abi(context, testAbiName, testAbi));
    check_context(context, abieos_set_abi_hex(context, testHexAbiName, testHexAbi));
    check_context(context, abieos_set_abi(context, testKvAbiName, testKvTablesAbi));
    auto testEnumAbiName = check_context(context, abieos_string_to_name(context, "test.enum"));
    check_context(context, abieos_set_abi(context, testEnumAbiName, testEnumAbi));

    int next_id = 0;
    auto write_corpus = [&](bool abi_is_bin, uint8_t operation, uint64_t contract, sysio::input_stream abi,
                            sysio::input_stream type, sysio::input_stream data) {
        fuzzer_header header;
        header.abi_is_bin = abi_is_bin;
        header.operation = operation;
        header.contract = contract;
        header.abi_size = abi.end - abi.pos;
        header.type_size = type.end - type.pos;

        std::vector<char> v;
        v.insert(v.end(), (const char*)(&header), (const char*)(&header + 1));
        v.insert(v.end(), abi.pos, abi.end);
        v.insert(v.end(), type.pos, type.end);
        v.insert(v.end(), data.pos, data.end);

        auto f = fopen(("corpus/" + std::to_string(next_id++)).c_str(), "wb");
        if (!f)
            return;
        fwrite(v.data(), v.size(), 1, f);
        fclose(f);
    };

    auto check_type = [&](abieos_context* context, uint64_t contract, const char* type, const char* data,
                          const char* expected = nullptr, bool check_ordered = true) {
        if (!generate_corpus)
            return run_check_type(context, contract, type, data, expected, check_ordered);

        bool abi_is_bin;
        std::vector<char> abi;
        if (contract == 0) {
            abi_is_bin = false;
            abi = {transactionAbi, transactionAbi + strlen(transactionAbi)};
        } else if (contract == 1) {
           abi_is_bin = false;
           abi = {packedTransactionAbi, packedTransactionAbi + strlen( packedTransactionAbi )};
        } else if (contract == 2) {
           abi_is_bin = false;
           abi = {state_history_plugin_abi, state_history_plugin_abi + strlen( state_history_plugin_abi )};
        } else if (contract == token) {
            abi_is_bin = true;
            std::string error;
            if (!abieos::unhex(error, tokenHexAbi, tokenHexAbi + strlen(tokenHexAbi), std::back_inserter(abi)))
                throw std::runtime_error(error);
        } else if (contract == testAbiName) {
            abi_is_bin = false;
            abi = {testAbi, testAbi + strlen(testAbi)};
        } else if (contract == testHexAbiName) {
            abi_is_bin = true;
            std::string error;
            if (!abieos::unhex(error, testHexAbi, testHexAbi + strlen(testHexAbi), std::back_inserter(abi)))
                throw std::runtime_error(error);
        } else if (contract == testEnumAbiName) {
            abi_is_bin = false;
            abi = {testEnumAbi, testEnumAbi + strlen(testEnumAbi)};
        } else {
            throw std::runtime_error("missing case in check_type");
        }
        abi.push_back(0);

        write_corpus(abi_is_bin, fuzzer_json_to_bin, contract, {abi.data(), abi.data() + abi.size()},
                     {type, type + strlen(type) + 1}, {data, data + strlen(data) + 1});

        check_context(context, abieos_json_to_bin_reorderable(context, contract, type, data));
        std::string hex = check_context(context, abieos_get_bin_hex(context));

        write_corpus(abi_is_bin, fuzzer_hex_to_json, contract, {abi.data(), abi.data() + abi.size()},
                     {type, type + strlen(type) + 1}, {hex.c_str(), hex.c_str() + hex.size() + 1});
    };

    check_error(context, "no data", [&] { return abieos_set_abi_hex(context, 8, ""); });
    check_error(context, "unsupported abi version", [&] { return abieos_set_abi_hex(context, 8, "00"); });
    check_error(context, "unsupported abi version",
                [&] { return abieos_set_abi_hex(context, 8, string_to_hex("sysio::abi/9.0").c_str()); });
    check_error(context, "Stream overrun",
                [&] { return abieos_set_abi_hex(context, 8, string_to_hex("sysio::abi/1.0").c_str()); });
    check_error(context, "Stream overrun",
                [&] { return abieos_set_abi_hex(context, 8, string_to_hex("sysio::abi/1.1").c_str()); });

    check_error(context, "unsupported abi version",
                [&] { return abieos_set_abi(context, 8, R"({"version":"sysio::abi/9.0"})"); });
    abieos_set_abi(context, 8, R"({"version":"sysio::abi/1.0"})");
    abieos_set_abi(context, 8, R"({"version":"sysio::abi/1.1"})");

    check_type(context, 0, "bool", R"(true)");
    check_type(context, 0, "bool", R"(false)");
    check_error(context, "Stream overrun", [&] { return abieos_hex_to_json(context, 0, "bool", ""); });
    // !!!
    check_error(context, "The document root must not follow by other values",
                [&] { return abieos_json_to_bin(context, 0, "bool", R"(trues)"); });
    check_error(context, "Expected number or boolean",
                [&] { return abieos_json_to_bin(context, 0, "bool", R"(null)"); });
    check_error(context, "Expected positive integer",
                [&] { return abieos_json_to_bin(context, 0, "bool", R"("foo")"); });
    check_type(context, 0, "int8", R"(0)");
    check_type(context, 0, "int8", R"(127)");
    check_type(context, 0, "int8", R"(-128)");
    check_type(context, 0, "uint8", R"(0)");
    check_type(context, 0, "uint8", R"(1)");
    check_type(context, 0, "uint8", R"(254)");
    check_type(context, 0, "uint8", R"(255)");
    check_error(context, "number is out of range", [&] { return abieos_json_to_bin(context, 0, "int8", "128"); });
    check_error(context, "number is out of range", [&] { return abieos_json_to_bin(context, 0, "int8", "-129"); });
    check_error(context, "expected non-negative number", [&] { return abieos_json_to_bin(context, 0, "uint8", "-1"); });
    check_error(context, "number is out of range", [&] { return abieos_json_to_bin(context, 0, "uint8", "256"); });
    check_type(context, 0, "uint8[]", R"([])");
    check_type(context, 0, "uint8[]", R"([10])");
    check_type(context, 0, "uint8[]", R"([10,9])");
    check_type(context, 0, "uint8[]", R"([10,9,8])");
    check_type(context, 0, "uint8[1]", R"([10])");
    check_type(context, 0, "uint8[2]", R"([10,9])");
    check_type(context, 0, "uint8[3]", R"([10,9,8])");
    check_type(context, 0, "int16", R"(0)");
    check_type(context, 0, "int16", R"(32767)");
    check_type(context, 0, "int16", R"(-32768)");
    check_error(context, "Stream overrun", [&] { return abieos_hex_to_json(context, 0, "int16", "01"); });
    check_type(context, 0, "uint16", R"(0)");
    check_type(context, 0, "uint16", R"(65535)");
    check_error(context, "number is out of range", [&] { return abieos_json_to_bin(context, 0, "int16", "32768"); });
    check_error(context, "number is out of range", [&] { return abieos_json_to_bin(context, 0, "int16", "-32769"); });
    check_error(context, "expected non-negative number",
                [&] { return abieos_json_to_bin(context, 0, "uint16", "-1"); });
    check_error(context, "number is out of range", [&] { return abieos_json_to_bin(context, 0, "uint16", "655356"); });
    check_type(context, 0, "int32", R"(0)");
    check_type(context, 0, "int32", R"(2147483647)");
    check_type(context, 0, "int32", R"(-2147483648)");
    check_type(context, 0, "uint32", R"(0)");
    check_type(context, 0, "uint32", R"(4294967295)");
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "int32", "2147483648"); });
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "int32", "-2147483649"); });
    check_error(context, "expected non-negative number",
                [&] { return abieos_json_to_bin(context, 0, "uint32", "-1"); });
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "uint32", "4294967296"); });
    check_type(context, 0, "int64", R"(0)", R"("0")");
    check_type(context, 0, "int64", R"(1)", R"("1")");
    check_type(context, 0, "int64", R"(-1)", R"("-1")");
    check_type(context, 0, "int64", R"("0")");
    check_type(context, 0, "int64", R"("9223372036854775807")");
    check_type(context, 0, "int64", R"("-9223372036854775808")");
    check_type(context, 0, "uint64", R"("0")");
    check_type(context, 0, "uint64", R"("18446744073709551615")");
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "int64", "9223372036854775808"); });
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "int64", "-9223372036854775809"); });
    check_error(context, "expected non-negative number",
                [&] { return abieos_json_to_bin(context, 0, "uint64", "-1"); });
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "uint64", "18446744073709551616"); });
    check_type(context, 0, "int128", R"("0")");
    check_type(context, 0, "int128", R"("1")");
    check_type(context, 0, "int128", R"("-1")");
    check_type(context, 0, "int128", R"("18446744073709551615")");
    check_type(context, 0, "int128", R"("-18446744073709551615")");
    check_type(context, 0, "int128", R"("170141183460469231731687303715884105727")");
    check_type(context, 0, "int128", R"("-170141183460469231731687303715884105727")");
    check_type(context, 0, "int128", R"("-170141183460469231731687303715884105728")");
    check_type(context, 0, "uint128", R"("0")");
    check_type(context, 0, "uint128", R"("1")");
    check_type(context, 0, "uint128", R"("18446744073709551615")");
    check_type(context, 0, "uint128", R"("340282366920938463463374607431768211454")");
    check_type(context, 0, "uint128", R"("340282366920938463463374607431768211455")");
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "int128", "170141183460469231731687303715884105728"); });
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "int128", "-170141183460469231731687303715884105729"); });
    check_error(context, "expected string containing int128",
                [&] { return abieos_json_to_bin(context, 0, "int128", "true"); });
    check_error(context, "invalid number", [&] { return abieos_json_to_bin(context, 0, "uint128", "-1"); });
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "uint128", "340282366920938463463374607431768211456"); });
    check_error(context, "expected string containing uint128",
                [&] { return abieos_json_to_bin(context, 0, "uint128", "true"); });
    check_type(context, 0, "varuint32", R"(0)");
    check_type(context, 0, "varuint32", R"(127)");
    check_type(context, 0, "varuint32", R"(128)");
    check_type(context, 0, "varuint32", R"(129)");
    check_type(context, 0, "varuint32", R"(16383)");
    check_type(context, 0, "varuint32", R"(16384)");
    check_type(context, 0, "varuint32", R"(16385)");
    check_type(context, 0, "varuint32", R"(2097151)");
    check_type(context, 0, "varuint32", R"(2097152)");
    check_type(context, 0, "varuint32", R"(2097153)");
    check_type(context, 0, "varuint32", R"(268435455)");
    check_type(context, 0, "varuint32", R"(268435456)");
    check_type(context, 0, "varuint32", R"(268435457)");
    check_type(context, 0, "varuint32", R"(4294967294)");
    check_type(context, 0, "varuint32", R"(4294967295)");
    check_type(context, 0, "varint32", R"(0)");
    check_type(context, 0, "varint32", R"(-1)");
    check_type(context, 0, "varint32", R"(1)");
    check_type(context, 0, "varint32", R"(-2)");
    check_type(context, 0, "varint32", R"(2)");
    check_type(context, 0, "varint32", R"(-2147483647)");
    check_type(context, 0, "varint32", R"(2147483647)");
    check_type(context, 0, "varint32", R"(-2147483648)");
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "varint32", "2147483648"); });
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "varint32", "-2147483649"); });
    check_error(context, "expected non-negative number",
                [&] { return abieos_json_to_bin(context, 0, "varuint32", "-1"); });
    check_error(context, "number is out of range",
                [&] { return abieos_json_to_bin(context, 0, "varuint32", "4294967296"); });
    check_type(context, 0, "float32", R"(0.0)", "0");
    check_type(context, 0, "float32", R"(0.125)");
    check_type(context, 0, "float32", R"(-0.125)");
    check_type(context, 0, "float64", R"(0.0)", "0");
    check_type(context, 0, "float64", R"(0.125)");
    check_type(context, 0, "float64", R"(-0.125)");
    check_type(context, 0, "float64", R"(151115727451828646838272.0)", "151115727451828646838272");
    check_type(context, 0, "float64", R"(-151115727451828646838272.0)", "-151115727451828646838272");
    check_type(context, 0, "float128", R"("00000000000000000000000000000000")");
    check_type(context, 0, "float128", R"("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF")");
    check_type(context, 0, "float128", R"("12345678ABCDEF12345678ABCDEF1234")");
    check_type(context, 0, "time_point_sec", R"("1970-01-01T00:00:00.000")");
    check_type(context, 0, "time_point_sec", R"("2018-06-15T19:17:47.000")");
    check_type(context, 0, "time_point_sec", R"("2030-06-15T19:17:47.000")");
    check_error(context, "expected string containing time_point_sec",
                [&] { return abieos_json_to_bin(context, 0, "time_point_sec", "true"); });
    check_type(context, 0, "time_point", R"("1970-01-01T00:00:00.000")");
    check_type(context, 0, "time_point", R"("1970-01-01T00:00:00.001")");
    check_type(context, 0, "time_point", R"("1970-01-01T00:00:00.002")");
    check_type(context, 0, "time_point", R"("1970-01-01T00:00:00.010")");
    check_type(context, 0, "time_point", R"("1970-01-01T00:00:00.100")");
    check_type(context, 0, "time_point", R"("2018-06-15T19:17:47.000")");
    check_type(context, 0, "time_point", R"("2018-06-15T19:17:47.999")");
    check_type(context, 0, "time_point", R"("2030-06-15T19:17:47.999")");
    check_type(context, 0, "time_point", R"("2000-12-31T23:59:59.999999")", R"("2000-12-31T23:59:59.999")");
    check_error(context, "expected string containing time_point",
                [&] { return abieos_json_to_bin(context, 0, "time_point", "true"); });
    check_type(context, 0, "block_timestamp_type", R"("2025-01-01T00:00:00.000")");
    check_type(context, 0, "block_timestamp_type", R"("2025-01-01T00:00:00.500")");
    check_type(context, 0, "block_timestamp_type", R"("2025-01-01T00:00:01.000")");
    check_type(context, 0, "block_timestamp_type", R"("2030-06-15T19:17:47.500")");
    check_type(context, 0, "block_timestamp_type", R"("2030-06-15T19:17:48.000")");
    check_error(context, "expected string containing block_timestamp_type",
                [&] { return abieos_json_to_bin(context, 0, "block_timestamp_type", "true"); });
    check_type(context, 0, "name", R"("")");
    check_type(context, 0, "name", R"("1")");
    check_type(context, 0, "name", R"("abcd")");
    check_type(context, 0, "name", R"("ab.cd.ef")");
    check_type(context, 0, "name", R"("ab.cd.ef.1234")");
    check_type(context, 0, "name", R"("..ab.cd.ef..")", R"("..ab.cd.ef")");
    check_type(context, 0, "name", R"("zzzzzzzzzzzz")");
    // todo: should json conversion fall back to hash? reenable this error?
    // check_error(context, "thirteenth character in name cannot be a letter that comes after j",
    //             [&] { return abieos_json_to_bin(context, 0, "name", R"("zzzzzzzzzzzzz")"); });
    check_error(context, "expected string containing name",
                [&] { return abieos_json_to_bin(context, 0, "name", "true"); });
    check_type(context, 0, "bytes", R"("")");
    check_type(context, 0, "bytes", R"("00")");
    check_type(context, 0, "bytes", R"("AABBCCDDEEFF00010203040506070809")");
    check_error(context, "odd number of hex digits", [&] { return abieos_json_to_bin(context, 0, "bytes", R"("0")"); });
    check_error(context, "expected hex string", [&] { return abieos_json_to_bin(context, 0, "bytes", R"("yz")"); });
    check_error(context, "expected string containing hex digits",
                [&] { return abieos_json_to_bin(context, 0, "bytes", R"(true)"); });
    check_error(context, "Stream overrun", [&] { return abieos_hex_to_json(context, 0, "bytes", "01"); });
    check_type(context, 0, "string", R"("")");
    check_type(context, 0, "string", R"("z")");
    check_type(context, 0, "string", R"("This is a string.")");
    check_type(context, 0, "string", R"("' + '*'.repeat(128) + '")");
    check_type(context, 0, "string", R"("\u0000  这是一个测试  Это тест  هذا اختبار 👍")");
    check(abieos_bin_to_json(context, 0, "string", "\x11invalid utf8: \xff\xfe\xfd", 18) ==
              std::string(R"("invalid utf8: ???")"),
          "invalid utf8");
    check(abieos_bin_to_json(context, 0, "string", "\4\xe8\xbf\x99\n", 5) == std::string("\"\xe8\xbf\x99\\u000A\""),
          "escaping");
    check_error(context, "Stream overrun", [&] { return abieos_hex_to_json(context, 0, "string", "01"); });
    check_type(context, 0, "checksum160", R"("0000000000000000000000000000000000000000")");
    check_type(context, 0, "checksum160", R"("123456789ABCDEF01234567890ABCDEF70123456")");
    check_type(context, 0, "checksum256", R"("0000000000000000000000000000000000000000000000000000000000000000")");
    check_type(context, 0, "checksum256", R"("0987654321ABCDEF0987654321FFFF1234567890ABCDEF001234567890ABCDEF")");
    check_type(
        context, 0, "checksum512",
        R"("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")");
    check_type(
        context, 0, "checksum512",
        R"("0987654321ABCDEF0987654321FFFF1234567890ABCDEF001234567890ABCDEF0987654321ABCDEF0987654321FFFF1234567890ABCDEF001234567890ABCDEF")");
    check_error(context, "expected hex string",
                [&] { return abieos_json_to_bin(context, 0, "checksum256", R"("yz")"); });
    check_error(context, "expected string containing hex",
                [&] { return abieos_json_to_bin(context, 0, "checksum256", R"(true)"); });
    check_error(context, "hex string has incorrect length",
                [&] { return abieos_json_to_bin(context, 0, "checksum256", R"("a0")"); });
    check_type(context, 0, "public_key", R"("SYS1111111111111111111111111111111114T1Anm")",
               R"("PUB_K1_11111111111111111111111111111111149Mr2R")");
    check_type(context, 0, "public_key", R"("SYS11111111111111111111111115qCHTcgbQwptSz99m")",
               R"("PUB_K1_11111111111111111111111115qCHTcgbQwpvP72Uq")");
    check_type(context, 0, "public_key", R"("SYS111111111111111114ZrjxJnU1LA5xSyrWMNuXTrYSJ57")",
               R"("PUB_K1_111111111111111114ZrjxJnU1LA5xSyrWMNuXTrVub2r")");
    check_type(context, 0, "public_key", R"("SYS1111111113diW7pnisfdBvHTXP7wvW5k5Ky1e5DVuF23dosU")",
               R"("PUB_K1_1111111113diW7pnisfdBvHTXP7wvW5k5Ky1e5DVuF4PizpM")");
    check_type(context, 0, "public_key", R"("SYS11DsZ6Lyr1aXpm9aBqqgV4iFJpNbSw5eE9LLTwNAxqjJgmjgbT")",
               R"("PUB_K1_11DsZ6Lyr1aXpm9aBqqgV4iFJpNbSw5eE9LLTwNAxqjJgXSdB8")");
    check_type(context, 0, "public_key", R"("SYS12wkBET2rRgE8pahuaczxKbmv7ciehqsne57F9gtzf1PVYNMRa2")",
               R"("PUB_K1_12wkBET2rRgE8pahuaczxKbmv7ciehqsne57F9gtzf1PVb7Rf7o")");
    check_type(context, 0, "public_key", R"("SYS1yp8ebBuKZ13orqUrZsGsP49e6K3ThVK1nLutxSyU5j9SaXz9a")",
               R"("PUB_K1_1yp8ebBuKZ13orqUrZsGsP49e6K3ThVK1nLutxSyU5j9Tx1r96")");
    check_type(context, 0, "public_key", R"("SYS9adaAMuB9v8yX1mZ5PtoB6VFSCeqRGjASd8ZTM6VUkiHL7mue4K")",
               R"("PUB_K1_9adaAMuB9v8yX1mZ5PtoB6VFSCeqRGjASd8ZTM6VUkiHLB5XEdw")");
    check_type(context, 0, "public_key", R"("SYS69X3383RzBZj41k73CSjUNXM5MYGpnDxyPnWUKPEtYQmTBWz4D")",
               R"("PUB_K1_69X3383RzBZj41k73CSjUNXM5MYGpnDxyPnWUKPEtYQmVzqTY7")");
    check_type(context, 0, "public_key", R"("SYS7yBtksm8Kkg85r4in4uCbfN77uRwe82apM8jjbhFVDgEgz3w8S")",
               R"("PUB_K1_7yBtksm8Kkg85r4in4uCbfN77uRwe82apM8jjbhFVDgEcarGb8")");
    check_type(context, 0, "public_key", R"("SYS7WnhaKwHpbSidYuh2DF1qAExTRUtPEdZCaZqt75cKcixuQUtdA")",
               R"("PUB_K1_7WnhaKwHpbSidYuh2DF1qAExTRUtPEdZCaZqt75cKcixtU7gEn")");
    check_type(context, 0, "public_key", R"("SYS7Bn1YDeZ18w2N9DU4KAJxZDt6hk3L7eUwFRAc1hb5bp6xJwxNV")",
               R"("PUB_K1_7Bn1YDeZ18w2N9DU4KAJxZDt6hk3L7eUwFRAc1hb5bp6uEBZA8")");
    check_type(context, 0, "public_key", R"("PUB_K1_11111111111111111111111111111111149Mr2R")");
    check_type(context, 0, "public_key", R"("PUB_K1_11111111111111111111111115qCHTcgbQwpvP72Uq")");
    check_type(context, 0, "public_key", R"("PUB_K1_111111111111111114ZrjxJnU1LA5xSyrWMNuXTrVub2r")");
    check_type(context, 0, "public_key", R"("PUB_K1_1111111113diW7pnisfdBvHTXP7wvW5k5Ky1e5DVuF4PizpM")");
    check_type(context, 0, "public_key", R"("PUB_K1_11DsZ6Lyr1aXpm9aBqqgV4iFJpNbSw5eE9LLTwNAxqjJgXSdB8")");
    check_type(context, 0, "public_key", R"("PUB_K1_12wkBET2rRgE8pahuaczxKbmv7ciehqsne57F9gtzf1PVb7Rf7o")");
    check_type(context, 0, "public_key", R"("PUB_K1_1yp8ebBuKZ13orqUrZsGsP49e6K3ThVK1nLutxSyU5j9Tx1r96")");
    check_type(context, 0, "public_key", R"("PUB_K1_9adaAMuB9v8yX1mZ5PtoB6VFSCeqRGjASd8ZTM6VUkiHLB5XEdw")");
    check_type(context, 0, "public_key", R"("PUB_K1_69X3383RzBZj41k73CSjUNXM5MYGpnDxyPnWUKPEtYQmVzqTY7")");
    check_type(context, 0, "public_key", R"("PUB_K1_7yBtksm8Kkg85r4in4uCbfN77uRwe82apM8jjbhFVDgEcarGb8")");
    check_type(context, 0, "public_key", R"("PUB_K1_7WnhaKwHpbSidYuh2DF1qAExTRUtPEdZCaZqt75cKcixtU7gEn")");
    check_type(context, 0, "public_key", R"("PUB_K1_7Bn1YDeZ18w2N9DU4KAJxZDt6hk3L7eUwFRAc1hb5bp6uEBZA8")");
    check_type(context, 0, "public_key", R"("PUB_R1_1111111111111111111111111111111116amPNj")");
    check_type(context, 0, "public_key", R"("PUB_R1_67vQGPDMCR4gbqYV3hkfNz3BfzRmmSj27kFDKrwDbaZKtaX36u")");
    check_type(context, 0, "public_key", R"("PUB_R1_6FPFZqw5ahYrR9jD96yDbbDNTdKtNqRbze6oTDLntrsANgQKZu")");
    check_type(context, 0, "public_key", R"("PUB_R1_7zetsBPJwGQqgmhVjviZUfoBMktHinmTqtLczbQqrBjhaBgi6x")");
    check_type(context, 0, "public_key",
               R"("PUB_WA_8PPYTWYNkRqrveNAoX7PJWDtSqDUp3c29QGBfr6MD9EaLocaPBmsk5QAHWq4vEQt2")");
    check_type(context, 0, "public_key",
               R"("PUB_WA_6VFnP5vnq1GjNyMR7S17e2yp6SRoChiborF2LumbnXvMTsPASXykJaBBGLhprXTpk")");
    check_error(context, "expected string containing public_key",
                [&] { return abieos_json_to_bin(context, 0, "public_key", "true"); });
    check_error(context, "unrecognized public key format",
                [&] { return abieos_json_to_bin(context, 0, "public_key", R"("foo")"); });
    check_type(context, 0, "private_key", R"("PVT_R1_PtoxLPzJZURZmPS4e26pjBiAn41mkkLPrET5qHnwDvbvqFEL6")");
    check_type(context, 0, "private_key", R"("PVT_R1_vbRKUuE34hjMVQiePj2FEjM8FvuG7yemzQsmzx89kPS9J8Coz")");
    check_type(context, 0, "private_key", R"("5KQwrPbwdL6PhXujxW37FSSQZ1JiwsST4cqQzDeyXtP79zkvFD3")",
               R"("PVT_K1_2bfGi9rYsXQSXXTvJbDAPhHLQUojjaNLomdm3cEJ1XTzMqUt3V")");
    check_error(context, "expected string containing private_key",
                [&] { return abieos_json_to_bin(context, 0, "private_key", "true"); });
    check_error(context, "key has invalid size",
                [&] { return abieos_json_to_bin(context, 0, "private_key", R"("foo")"); });
    check_type(
        context, 0, "signature",
        R"("SIG_K1_Kg2UKjXTX48gw2wWH4zmsZmWu3yarcfC21Bd9JPj7QoDURqiAacCHmtExPk3syPb2tFLsp1R4ttXLXgr7FYgDvKPC5RCkx")");
    check_type(
        context, 0, "signature",
        R"("SIG_R1_Kfh19CfEcQ6pxkMBz6xe9mtqKuPooaoyatPYWtwXbtwHUHU8YLzxPGvZhkqgnp82J41e9R6r5mcpnxy1wAf1w9Vyo9wybZ")");
    check_type(
        context, 0, "signature",
        R"("SIG_WA_FjWGWXz7AC54NrVWXS8y8DGu1aesCr7oFiFmVg4a1QfNS74JwaVkqkN8xbMD64uvcsmPvtNnA9du6G6nSsWuyT9tM8CQw9mV1BSbWEs8hjF1uFBP1QHAEadvhkZQPU1FTyPMz4jevaHYMQgfMiAf3QoPhPn9RGxzvNph8Zrd6F3pKpZkUe92tGQU8PQvEMa22ELPvdXzxXC6qUKnKVSH4gK7BXw168jb5d3nnWrpQ1yrLTWB4xizEMpN8sTfsgScKKx1QajX2uNUahQEb1cxipQZbVMApifHEUsK45PqsNxfXvb")");
    check_type(
        context, 0, "signature",
        R"("SIG_WA_FejsRu4VrdwoZ27v2D3wmp4Kge46JJSqWsiMgbJapVuuYnPDyZZjJSTggdHUNPMp3zt2fGfAdpWY7ScsohZzWTJ1iTerbab2pNE6Tso7MJRjdMAG56K4fjrASEK6QsUs7rxG9Syp7kstBcq8eZidayrtK9YSH1MCNTAqrDPMbN366vR8q5XeN5BSDmyDsqmjsMMSKWMeEbUi7jNHKLziZY6dKHNqDYqjmDmuXoevxyDRWrNVHjAzvBtfTuVtj2r5tCScdCZ3a7yQ1D2zZvstphB4t5HN9YXw1HGS3yKCY6uRZ2V")");
    check_error(context, "expected string containing signature",
                [&] { return abieos_json_to_bin(context, 0, "signature", "true"); });
    check_error(context, "unrecognized signature format",
                [&] { return abieos_json_to_bin(context, 0, "signature", R"("foo")"); });
    check_type(context, 0, "symbol_code", R"("A")");
    check_type(context, 0, "symbol_code", R"("B")");
    check_type(context, 0, "symbol_code", R"("SYS")");
    check_error(context, "expected string containing symbol_code",
                [&] { return abieos_json_to_bin(context, 0, "symbol_code", "true"); });
    check_type(context, 0, "symbol", R"("0,A")");
    check_type(context, 0, "symbol", R"("1,Z")");
    check_type(context, 0, "symbol", R"("4,SYS")");
    check_error(context, "expected string containing symbol",
                [&] { return abieos_json_to_bin(context, 0, "symbol", "null"); });
    check_type(context, 0, "asset", R"("0 FOO")");
    check_type(context, 0, "asset", R"("0.0 FOO")");
    check_type(context, 0, "asset", R"("0.00 FOO")");
    check_type(context, 0, "asset", R"("0.000 FOO")");
    check_type(context, 0, "asset", R"("1.2345 SYS")");
    check_type(context, 0, "asset", R"("-1.2345 SYS")");
    check_error(context, "expected string containing asset",
                [&] { return abieos_json_to_bin(context, 0, "asset", "null"); });
    check_type(context, 0, "asset[]", R"([])");
    check_type(context, 0, "asset[]", R"(["0 FOO"])");
    check_type(context, 0, "asset[]", R"(["0 FOO","0.000 FOO"])");
    check_type(context, 0, "asset[1]", R"(["0 FOO"])");
    check_type(context, 0, "asset[2]", R"(["0 FOO","0.000 FOO"])");
    check_type(context, 0, "asset?", R"(null)");
    check_type(context, 0, "asset?", R"("0.123456 SIX")");
    check_type(context, 0, "extended_asset", R"({"quantity":"0 FOO","contract":"bar"})");
    check_type(context, 0, "extended_asset", R"({"quantity":"0.123456 SIX","contract":"seven"})");

    check_type(context, token, "transfer",
               R"({"from":"useraaaaaaaa","to":"useraaaaaaab","quantity":"0.0001 SYS","memo":"test memo"})");
    check_type(
        context, 0, "transaction",
        R"({"expiration":"2009-02-13T23:31:31.000","ref_block_num":1234,"ref_block_prefix":5678,"max_net_usage_words":0,"max_cpu_usage_ms":0,"delay_sec":0,"context_free_actions":[],"actions":[{"account":"sysio.token","name":"transfer","authorization":[{"actor":"useraaaaaaaa","permission":"active"}],"data":"608C31C6187315D6708C31C6187315D60100000000000000045359530000000000"}],"transaction_extensions":[]})");

    check_type( //
        context, token, "transfer",
        R"({"to":"useraaaaaaab","memo":"test memo","from":"useraaaaaaaa","quantity":"0.0001 SYS"})",
        R"({"from":"useraaaaaaaa","to":"useraaaaaaab","quantity":"0.0001 SYS","memo":"test memo"})", false);
    check_type(
        context, 0, "transaction",
        R"({"ref_block_num":1234,"ref_block_prefix":5678,"expiration":"2009-02-13T23:31:31.000","max_net_usage_words":0,"max_cpu_usage_ms":0,"delay_sec":0,"context_free_actions":[],"actions":[{"account":"sysio.token","name":"transfer","authorization":[{"actor":"useraaaaaaaa","permission":"active"}],"data":"608C31C6187315D6708C31C6187315D60100000000000000045359530000000000"}],"transaction_extensions":[]})",
        R"({"expiration":"2009-02-13T23:31:31.000","ref_block_num":1234,"ref_block_prefix":5678,"max_net_usage_words":0,"max_cpu_usage_ms":0,"delay_sec":0,"context_free_actions":[],"actions":[{"account":"sysio.token","name":"transfer","authorization":[{"actor":"useraaaaaaaa","permission":"active"}],"data":"608C31C6187315D6708C31C6187315D60100000000000000045359530000000000"}],"transaction_extensions":[]})",
        false);
    check_type(
        context, 1, "packed_transaction_v0",
        R"({"signatures":["SIG_K1_K5PGhrkUBkThs8zdTD9mGUJZvxL4eU46UjfYJSEdZ9PXS2Cgv5jAk57yTx4xnrdSocQm6DDvTaEJZi5WLBsoZC4XYNS8b3"],"compression":0,"packed_context_free_data":"","packed_trx":{"expiration":"2009-02-13T23:31:31.000","ref_block_num":1234,"ref_block_prefix":5678,"max_net_usage_words":0,"max_cpu_usage_ms":0,"delay_sec":0,"context_free_actions":[],"actions":[{"account":"sysio.token","name":"transfer","authorization":[{"actor":"useraaaaaaaa","permission":"active"}],"data":"608C31C6187315D6708C31C6187315D60100000000000000045359530000000000"}],"transaction_extensions":[]}})");
    check_type(
        context, 2, "transaction_trace",
        R"(["transaction_trace_v0",{"id":"3098EA9476266BFA957C13FA73C26806D78753099CE8DEF2A650971F07595A69","status":0,"cpu_usage_us":2000,"net_usage_words":25,"elapsed":"194","net_usage":"200","scheduled":false,"action_traces":[["action_trace_v1",{"action_ordinal":1,"creator_action_ordinal":0,"receipt":["action_receipt_v0",{"receiver":"sysio","act_digest":"F2FDEEFF77EFC899EED23EE05F9469357A096DC3083D493571CF68A422C69EFE","global_sequence":"11","recv_sequence":"11","auth_sequence":[{"account":"sysio","sequence":"11"}],"code_sequence":2,"abi_sequence":0}],"receiver":"sysio","act":{"account":"sysio","name":"newaccount","authorization":[{"actor":"sysio","permission":"active"}],"data":"0000000000EA305500409406A888CCA501000000010002C0DED2BC1F1305FB0FAAC5E6C03EE3A1924234985427B6167CA569D13DF435CF0100000001000000010002C0DED2BC1F1305FB0FAAC5E6C03EE3A1924234985427B6167CA569D13DF435CF01000000"},"context_free":false,"elapsed":"83","console":"","account_ram_deltas":[{"account":"oracle.aml","delta":"2724"}],"except":null,"error_code":null,"return_value":""}]],"account_ram_delta":null,"except":null,"error_code":null,"failed_dtrx_trace":null,"partial":null}])");

    check_error(context, "recursion limit reached", [&] {
        return abieos_json_to_bin_reorderable(
            context, 0, "int8",
            "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["
            "[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]"
            "]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]");
    });
    check_error(context, "json parse error", [&] { return abieos_json_to_bin_reorderable(context, 0, "int8", "1,2"); });

    check_error(context, "optional (?) and array ([]) don't support nesting",
                [&] { return abieos_json_to_bin(context, 0, "int8?[]", ""); });
    check_error(context, "optional (?) and array ([]) don't support nesting",
                [&] { return abieos_json_to_bin(context, 0, "int8[]?", ""); });

    check_error(context, "optional (?) and fixed_array ([]) don't support nesting",
                [&] { return abieos_json_to_bin(context, 0, "int8?[1]", "1"); });
    check_error(context, "optional (?) and fixed_array ([]) don't support nesting",
                [&] { return abieos_json_to_bin(context, 0, "int8[1]?", "1"); });

    check_error(context, "optional (?) may not contain binary extensions ($)",
                [&] { return abieos_json_to_bin(context, 0, "int8$?", ""); });
    check_error(context, "array ([]) may not contain binary extensions ($)",
                [&] { return abieos_json_to_bin(context, 0, "int8$[]", ""); });
    check_error(context, "array ([]) may not contain binary extensions ($)",
                [&] { return abieos_json_to_bin(context, 0, "int8$[11]", ""); });

    check_error(context, "']' character found without matching '[' in type specification",
                [&] { return abieos_json_to_bin(context, 0, "int80]", ""); }, true);
    check_error(context, "Zero size fixed arrays not allowed",
                [&] { return abieos_json_to_bin(context, 0, "int8[0]", ""); }, true);
    check_error(context, "Negative size fixed arrays not allowed",
                [&] { return abieos_json_to_bin(context, 0, "int8[-1]", ""); }, true);
    check_error(context, "Unexpected size specification for fixed array type",
                [&] { return abieos_json_to_bin(context, 0, "int8[0x5]", ""); }, true);
    check_error(context, "Unexpected size specification for fixed array type",
                [&] { return abieos_json_to_bin(context, 0, "int8[+5]", ""); }, true);
    check_error(context, "Leading zeros not allowed for fixed array lengrh specification",
                [&] { return abieos_json_to_bin(context, 0, "int8[010]", ""); }, true);

    check_error(context, "binary extensions ($) may not contain binary extensions ($)",
                [&] { return abieos_json_to_bin(context, 0, "int8$$", ""); });
    check_error(context, "unknown type \"fee\"", [&] { return abieos_json_to_bin(context, 0, "fee", ""); });

    check_error(context, "abi has a type with a missing name", [&] {
        return abieos_set_abi( //
            context, 0, R"({"version":"sysio::abi/1.1","types":[{"new_type_name":"","type":"int8"}]})");
    });
    check_error(context, "can't use extensions ($) within typedefs", [&] {
        return abieos_set_abi( //
            context, 0, R"({"version":"sysio::abi/1.1","types":[{"new_type_name":"a","type":"int8$"}]})");
    });
    check_error(context, "abi redefines type \"a\"", [&] {
        return abieos_set_abi(
            context, 0,
            R"({"version":"sysio::abi/1.1","types":[{"new_type_name":"a","type":"int8"},{"new_type_name":"a","type":"int8"}]})");
    });

    check_error(context, "expected object", [&] { return abieos_json_to_bin(context, testAbiName, "s4", "null"); });
    check_error(context, "expected object", [&] { return abieos_json_to_bin(context, testAbiName, "s4", "[]"); });
    check_error(context, R"(s4: expected field "a1")",
                [&] { return abieos_json_to_bin(context, testAbiName, "s4", R"({"foo":7})"); });
    check_error(context, R"(s4.a1: expected number or boolean)",
                [&] { return abieos_json_to_bin(context, testAbiName, "s4", R"({"a1":[]})"); });
    check_error(context, R"(expected variant: ["type", value])",
                [&] { return abieos_json_to_bin(context, testAbiName, "v1", "null"); });
    check_error(context, R"(<variant>: expected variant: ["type", value])",
                [&] { return abieos_json_to_bin(context, testAbiName, "v1", "[]"); });
    check_error(context, R"(<variant>: type is not valid for this variant)",
                [&] { return abieos_json_to_bin(context, testAbiName, "v1", R"(["x"])"); });
    check_error(context, R"(<variant>: expected variant: ["type", value])",
                [&] { return abieos_json_to_bin(context, testAbiName, "v1", R"(["int8",7,5])"); });
    check_error(context, R"(s5: expected field "x1")",
                [&] { return abieos_json_to_bin(context, testAbiName, "s5", R"({})"); });
    check_error(context, R"(s5: expected field "x2")",
                [&] { return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":5})"); });
    check_error(context, R"(s5: expected field "x3")",
                [&] { return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":5,"x2":7})"); });
    check_error(context, R"(s5.x1: expected number or boolean)",
                [&] { return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":null})"); });
    check_error(context, R"(s5.x2: expected number or boolean)",
                [&] { return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":null})"); });
    check_error(context, R"(s5: expected field "x3")",
                [&] { return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":10})"); });
    check_error(context, R"(s5.x3: expected object)",
                [&] { return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":null)"); });
    check_error(context, R"(s5.x3: expected field "c1")",
                [&] { return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{})"); });
    check_error(context, R"(s5.x3: expected field "c2")",
                [&] { return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{"c1":4})"); });
    check_error(context, R"(s5.x3.c2: expected array)", [&] {
        return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":{}})");
    });
    check_error(context, R"(s5.x3.c2[0]: expected object)", [&] {
        return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[7])");
    });
    check_error(context, R"(s5.x3.c2[0]: expected field "x1")", [&] {
        return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{}])");
    });
    check_error(context, R"(s5.x3.c2[0].x1: expected number or boolean)", [&] {
        return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":null}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0]: expected field "x2")", [&] {
        return abieos_json_to_bin(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0]: expected field "x2")", [&] {
        return abieos_json_to_bin(context, testAbiName, "s5",
                                  R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x3":null}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0].x2: expected number or boolean)", [&] {
        return abieos_json_to_bin(context, testAbiName, "s5",
                                  R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":null}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0]: expected field "x3")", [&] {
        return abieos_json_to_bin(context, testAbiName, "s5",
                                  R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0].x3: expected object)", [&] {
        return abieos_json_to_bin(context, testAbiName, "s5",
                                  R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true,"x3":null}]}} )");
    });
    check_error(context, R"(s5.x3.c2[1]: expected object)", [&] {
        return abieos_json_to_bin(
            context, testAbiName, "s5",
            R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true,"x3":{"c1":0,"c2":[],"c3":7}},null]}} )");
    });
    check_error(context, R"(s5.x3.c2[1]: expected field "x1")", [&] {
        return abieos_json_to_bin(
            context, testAbiName, "s5",
            R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true,"x3":{"c1":0,"c2":[],"c3":7}},{} ]}} )");
    });
    check_error(context, R"(s5.x3.c2[1].x1: expected number or boolean)", [&] {
        return abieos_json_to_bin(
            context, testAbiName, "s5",
            R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true,"x3":{"c1":0,"c2":[],"c3":7}},{"x1":null} ]}} )");
    });

    check_error(context, "expected object",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "s4", "null"); });
    check_error(context, "expected object",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "s4", "[]"); });
    check_error(context, R"(s4.a1: expected number or boolean)",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "s4", R"({"a1":[]})"); });
    check_error(context, R"(expected variant: ["type", value])",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "v1", "null"); });
    check_error(context, R"(expected variant: ["type", value])",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "v1", "[]"); });
    check_error(context, R"(expected variant: ["type", value])",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "v1", R"(["x",7,5])"); });
    check_error(context, R"(<variant>: type is not valid for this variant)",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "v1", R"(["x",7])"); });
    check_error(context, R"(expected variant: ["type", value])",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "v1", R"(["int8",7,5])"); });
    check_error(context, R"(s5: expected field "x1")",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({})"); });
    check_error(context, R"(s5: expected field "x2")",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":5})"); });
    check_error(context, R"(s5: expected field "x3")",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":5,"x2":7})"); });
    check_error(context, R"(s5.x1: expected number or boolean)",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":null})"); });
    check_error(context, R"(s5.x2: expected number or boolean)",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":9,"x2":null})"); });
    check_error(context, R"(s5: expected field "x3")",
                [&] { return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":9,"x2":10})"); });
    check_error(context, R"(s5.x3: expected object)", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":null})");
    });
    check_error(context, R"(s5.x3: expected field "c1")", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{}})");
    });
    check_error(context, R"(s5.x3: expected field "c2")", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{"c1":4}})");
    });
    check_error(context, R"(s5.x3.c2: expected array)", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":{}}})");
    });
    check_error(context, R"(s5.x3.c2[0]: expected object)", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5", R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[7]}})");
    });
    check_error(context, R"(s5.x3.c2[0]: expected field "x1")", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5",
                                              R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{}]}})");
    });
    check_error(context, R"(s5.x3.c2[0].x1: expected number or boolean)", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5",
                                              R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":null}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0]: expected field "x2")", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5",
                                              R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0]: expected field "x2")", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5",
                                              R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x3":null}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0].x2: expected number or boolean)", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5",
                                              R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":null}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0]: expected field "x3")", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5",
                                              R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true}]}} )");
    });
    check_error(context, R"(s5.x3.c2[0].x3: expected object)", [&] {
        return abieos_json_to_bin_reorderable(context, testAbiName, "s5",
                                              R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true,"x3":null}]}} )");
    });
    check_error(context, R"(s5.x3.c2[1]: expected object)", [&] {
        return abieos_json_to_bin_reorderable(
            context, testAbiName, "s5",
            R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true,"x3":{"c1":0,"c2":[],"c3":7}},null]}} )");
    });
    check_error(context, R"(s5.x3.c2[1]: expected field "x1")", [&] {
        return abieos_json_to_bin_reorderable(
            context, testAbiName, "s5",
            R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true,"x3":{"c1":0,"c2":[],"c3":7}},{} ]}} )");
    });
    check_error(context, R"(s5.x3.c2[1].x1: expected number or boolean)", [&] {
        return abieos_json_to_bin_reorderable(
            context, testAbiName, "s5",
            R"({"x1":9,"x2":10,"x3":{"c1":4,"c2":[{"x1":7,"x2":true,"x3":{"c1":0,"c2":[],"c3":7}},{"x1":null} ]}} )");
    });

    check_error(context, "expected object", [&] { return abieos_json_to_bin(context, testAbiName, "s8", "null"); });
    check_error(context, "expected object", [&] { return abieos_json_to_bin(context, testAbiName, "s8", "[]"); });
    check_error(context, "incorrect size for fixed array",
                [&] { return abieos_json_to_bin(context, testAbiName, "s8", R"({"a1":[]})"); }, true);
    check_error(context, "incorrect size for fixed array",
                [&] { return abieos_json_to_bin(context, testAbiName, "s8", R"({"a1":[1]})"); }, true);
    check_error(context, "Expected [",
                [&] { return abieos_json_to_bin(context, testAbiName, "s8", R"({"a1":2})"); }, true);
    check_error(context, "Expected [",
                [&] { return abieos_json_to_bin(context, testAbiName, "s8", R"({"a1":true})"); }, true);
    check_type(context, testAbiName, "s8", R"({"a1":[1,27]})");
    check_type(context, testAbiName, "s9", R"({"a1":[{"x1":6},{"x1":16}]})");


    auto testWith = [&](auto& abiName) {
        check_type(context, abiName, "v1", R"(["int8",7])");
        check_type(context, abiName, "v1", R"(["s1",{"x1":6}])");
        check_type(context, abiName, "v1", R"(["s2",{"y1":5,"y2":4}])");

        check_type(context, abiName, "s3", R"({})");
        check_type(context, abiName, "s3", R"({"z1":7})");
        check_type(context, abiName, "s3", R"({"z1":7,"z2":["int8",6]})");
        check_type(context, abiName, "s3", R"({"z1":7,"z2":["int8",6],"z3":{}})", R"({"z1":7,"z2":["int8",6]})");
        check_type(context, abiName, "s3", R"({"z1":7,"z2":["int8",6],"z3":{"y1":9}})");
        check_type(context, abiName, "s3", R"({"z1":7,"z2":["int8",6],"z3":{"y1":9,"y2":10}})");

        check_type(context, abiName, "s4", R"({})");
        check_type(context, abiName, "s4", R"({"a1":null})");
        check_type(context, abiName, "s4", R"({"a1":7})");
        check_type(context, abiName, "s4", R"({"a1":null,"b1":[]})");
        check_type(context, abiName, "s4", R"({"a1":null,"b1":[5,6,7]})");
    };

    testWith(testAbiName);
    testWith(testHexAbiName);

    // Enum type roundtrip: name string -> bin -> name string
    check_type(context, testEnumAbiName, "trx_match_type", R"("only")");
    check_type(context, testEnumAbiName, "trx_match_type", R"("first")");
    check_type(context, testEnumAbiName, "trx_match_type", R"("any")");

    // Enum in struct roundtrip
    check_type(context, testEnumAbiName, "addtrxp",
        R"({"receiver":"sysio","action_name":"transfer","match_type":"only","priority":10})");
    check_type(context, testEnumAbiName, "addtrxp",
        R"({"receiver":"sysio","action_name":"transfer","match_type":"any","priority":5})");

    // Integer input accepted, outputs as name
    check_type(context, testEnumAbiName, "trx_match_type", R"("0")", R"("only")");
    check_type(context, testEnumAbiName, "trx_match_type", R"("1")", R"("first")");

    // Unknown integer value falls back to string number
    check_type(context, testEnumAbiName, "trx_match_type", R"("99")", R"("99")");

    auto check_checksum_capacity = [&](const auto& checksum, size_t capacity, const char* msg) {
        if(checksum.capacity() != capacity)
            throw std::runtime_error(std::string{msg} + " capacity test failed");
    };

    check_checksum_capacity(sysio::checksum160(), 20, "checksum160");
    check_checksum_capacity(sysio::checksum256(), 32, "checksum256");
    check_checksum_capacity(sysio::checksum512(), 64, "checksum512");

    check_checksum_capacity(sysio::checksum160({1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1}), 20, "checksum160");
    check_checksum_capacity(sysio::checksum256({1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1}), 32, "checksum256");
    check_checksum_capacity(sysio::checksum512({1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1}), 64, "checksum512");

    // check array of strings
    check_type(context, 0, "string[]", R"(["hello","world"])");

    // check string[][]
    check_type(context, 0, "string[][]", R"([["A"],["B"],["C","D"]])");

    // check uint8[][]
    check_type(context, 0, "uint8[][]", R"([[1]])");

    // check uint8[][][]
    check_type(context, 0, "uint8[][][]", R"([[[1,2,3],[4,5,6]],[[7,8,9],[]]])");

    // `bitset` checks
    // ---------------
    check_type(context, 0, "bitset", R"("")");
    check_type(context, 0, "bitset", R"("0")");
    check_type(context, 0, "bitset", R"("11")");
    check_type(context, 0, "bitset", R"("011")");
    check_type(context, 0, "bitset", R"("110001011")");
    check_type(context, 0, "bitset", R"("1100010110110")");
    check_type(context, 0, "bitset", R"("11000101101100011010101110")");
    check_type(context, 0, "bitset", R"("11000101101100011010101110100110")");
    check_type(context, 0, "bitset", R"("110001011011000110101011101001100110")");
    check_type(context, 0, "bitset", R"("110001011011000110101011101001100110000110")");
    check_type(context, 0, "bitset", R"("110001011011000110101011101001100110000110000000000000000001")");
    check_type(context, 0, "bitset", R"("110001011011000110101011101001100110000111111111111111111110")");

    // `slug_name` checks: every packed value and spelling below is what wire-sysio's fc::slug_name gives
    // ---------------------------------------------------------------------------------------------------
    auto lower = [](std::string s) {
        for (auto& c : s)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return s;
    };
    auto check_slug_name = [&](const char* json, const std::string& hex) {
        check_type(context, 0, "slug_name", json);
        check_context(context, abieos_json_to_bin(context, 0, "slug_name", json));
        std::string packed = lower(check_context(context, abieos_get_bin_hex(context)));
        if (packed != hex)
            throw std::runtime_error(std::string("slug_name ") + json + " packed as " + packed + ", expected " + hex);
    };
    check_slug_name(R"("")", "0000000000000000");
    check_slug_name(R"("A")", "0000000000040000");
    check_slug_name(R"("ETH")", "0000000042150000");
    check_slug_name(R"("WIRE")", "00000085945c0000");
    check_slug_name(R"("LIQSOL")", "00c03c5394300000");
    check_slug_name(R"("TRAIL_")", "0050324920510000");
    check_slug_name(R"("V1")", "00000000c0590000");
    check_slug_name(R"("ETHEREUM")", "4d55480542150000");
    check_slug_name(R"("Z_______")", "65599665596a0000");
    check_slug_name(R"("Z1234567")", "62087e5ec7690000");

    // a packed value with no canonical spelling renders as fc::slug_name renders it
    auto check_slug_name_render = [&](const char* hex, const char* json) {
        std::string rendered = check_context(context, abieos_hex_to_json(context, 0, "slug_name", hex));
        if (rendered != json)
            throw std::runtime_error(std::string("slug_name ") + hex + " rendered as " + rendered + ", expected " + json);
    };
    check_slug_name_render("0100000000000000", R"("")");       // leading symbol slot empty
    check_slug_name_render("0000008000040000", R"("A")");      // symbol 0 ends the spelling
    check_slug_name_render("0000000042150080", R"("ETH")");    // bits 48-63 are not read
    check_slug_name_render("0000000000a00000", R"("\u0000")"); // symbol value past the alphabet

    check_error(context, "Invalid slug_name", [&] { return abieos_json_to_bin(context, 0, "slug_name", R"("eth")"); }, true);
    check_error(context, "Invalid slug_name", [&] { return abieos_json_to_bin(context, 0, "slug_name", R"("1ETH")"); }, true);
    check_error(context, "Invalid slug_name", [&] { return abieos_json_to_bin(context, 0, "slug_name", R"("_A")"); }, true);
    check_error(context, "Invalid slug_name", [&] { return abieos_json_to_bin(context, 0, "slug_name", R"("ET-H")"); }, true);
    check_error(context, "Invalid slug_name",
                [&] { return abieos_json_to_bin(context, 0, "slug_name", R"("ABCDEFGHI")"); }, true);
    // abieos reads a JSON number as its digits, and no spelling starts with a digit
    check_error(context, "Invalid slug_name", [&] { return abieos_json_to_bin(context, 0, "slug_name", "5"); }, true);
    check_error(context, "Stream overrun", [&] { return abieos_hex_to_json(context, 0, "slug_name", "0000000042"); }, true);

    // ----------------------------------------------------------------------
    // abieos_be_key_hex_to_json — covers every type produced by CDT's
    // be_key_stream encoder in libraries/sysiolib/contracts/sysio/kv_utils.hpp.
    // ----------------------------------------------------------------------

    auto check_be_key = [&](const char* names_json, const char* types_json,
                            const char* hex, const char* expected) {
        const char* result = abieos_be_key_hex_to_json(context, names_json, types_json, hex);
        if (!result)
            throw std::runtime_error(std::string{"abieos_be_key_hex_to_json failed: "} +
                                     abieos_get_error(context));
        if (std::string{result} != expected) {
            throw std::runtime_error(std::string{"be_key decode mismatch:\n  expected: "} +
                                     expected + "\n  got:      " + result);
        }
    };

    auto check_be_key_error = [&](const char* names_json, const char* types_json,
                                  const char* hex, const char* expected_substr) {
        const char* result = abieos_be_key_hex_to_json(context, names_json, types_json, hex);
        if (result)
            throw std::runtime_error("be_key decode unexpectedly succeeded");
        std::string err{abieos_get_error(context)};
        if (err.find(expected_substr) == std::string::npos) {
            throw std::runtime_error(std::string{"be_key error mismatch:\n  expected substr: "} +
                                     expected_substr + "\n  got: " + err);
        }
    };

    // uint8 / int8 — sign bit flipped on signed
    check_be_key(R"(["v"])", R"(["uint8"])",  "00",     R"({"v":0})");
    check_be_key(R"(["v"])", R"(["uint8"])",  "ff",     R"({"v":255})");
    check_be_key(R"(["v"])", R"(["int8"])",   "80",     R"({"v":0})");      // (0 ^ 0x80) → 0x80
    check_be_key(R"(["v"])", R"(["int8"])",   "00",     R"({"v":-128})");   // (0x80 ^ 0x80) → 0
    check_be_key(R"(["v"])", R"(["int8"])",   "ff",     R"({"v":127})");    // (-1 ^ 0x80) → 0x7F → -1?  (-1 → 0xFF ^ 0x80 = 0x7F = 127)

    // uint16 / int16
    check_be_key(R"(["v"])", R"(["uint16"])", "1234",   R"({"v":4660})");
    check_be_key(R"(["v"])", R"(["int16"])",  "8000",   R"({"v":0})");
    check_be_key(R"(["v"])", R"(["int16"])",  "ffff",   R"({"v":32767})");
    check_be_key(R"(["v"])", R"(["int16"])",  "0000",   R"({"v":-32768})");

    // uint32 / int32
    check_be_key(R"(["v"])", R"(["uint32"])", "deadbeef", R"({"v":3735928559})");
    check_be_key(R"(["v"])", R"(["int32"])",  "80000000", R"({"v":0})");
    check_be_key(R"(["v"])", R"(["int32"])",  "ffffffff", R"({"v":2147483647})");
    check_be_key(R"(["v"])", R"(["int32"])",  "00000000", R"({"v":-2147483648})");

    // uint64 / int64 — emitted as JSON strings (matches abieos convention)
    check_be_key(R"(["v"])", R"(["uint64"])", "0000000000000064", R"({"v":"100"})");
    check_be_key(R"(["v"])", R"(["int64"])",  "8000000000000064", R"({"v":"100"})");

    // uint128 / int128 — hex-formatted
    check_be_key(R"(["v"])", R"(["uint128"])",
                 "00112233445566778899aabbccddeeff",
                 R"({"v":"0x00112233445566778899aabbccddeeff"})");
    check_be_key(R"(["v"])", R"(["int128"])",
                 "80000000000000000000000000000000",
                 R"({"v":"0x00000000000000000000000000000000"})");

    // name (e.g. "alice" → BE 0x0000003c178a8c00)
    // Just round-trip through abieos_string_to_name to compute the bytes.
    {
        uint64_t alice_raw = abieos_string_to_name(context, "alice");
        char alice_hex[17];
        std::snprintf(alice_hex, sizeof(alice_hex), "%016" PRIx64, alice_raw);
        std::string names = R"(["scope"])";
        std::string types = R"(["name"])";
        std::string expected = R"({"scope":"alice"})";
        check_be_key(names.c_str(), types.c_str(), alice_hex, expected.c_str());
    }

    // float32 — encoder XORs sign bit on positives, bitwise-NOTs negatives,
    // so +0.0 and -0.0 encode to different bytes and decode back distinctly.
    // +0.0: 0x00000000 XOR 0x80000000 → 0x80000000
    check_be_key(R"(["v"])", R"(["float32"])", "80000000", R"({"v":0.000000})");
    // -0.0: 0x80000000 NOT → 0x7fffffff (the branch boundary — distinct from +0.0)
    check_be_key(R"(["v"])", R"(["float32"])", "7fffffff", R"({"v":-0.000000})");
    // +1.5: 0x3fc00000 XOR 0x80000000 → 0xbfc00000
    check_be_key(R"(["v"])", R"(["float32"])", "bfc00000", R"({"v":1.500000})");
    // -1.5: 0xbfc00000 NOT → 0x403fffff
    check_be_key(R"(["v"])", R"(["float32"])", "403fffff", R"({"v":-1.500000})");
    // "float" alias resolves the same way as float32.
    check_be_key(R"(["v"])", R"(["float"])", "bfc00000", R"({"v":1.500000})");

    // float64 — same scheme with 1<<63 instead of 1<<31.
    // +0.0 → XOR 1<<63 → 0x8000000000000000
    check_be_key(R"(["v"])", R"(["float64"])", "8000000000000000", R"({"v":0.000000})");
    // -0.0 → NOT → 0x7fffffffffffffff
    check_be_key(R"(["v"])", R"(["float64"])", "7fffffffffffffff", R"({"v":-0.000000})");
    // +2.5: 0x4004000000000000 XOR 1<<63 → 0xc004000000000000
    check_be_key(R"(["v"])", R"(["float64"])", "c004000000000000", R"({"v":2.500000})");
    // -2.5: 0xc004000000000000 NOT → 0x3ffbffffffffffff
    check_be_key(R"(["v"])", R"(["float64"])", "3ffbffffffffffff", R"({"v":-2.500000})");
    // "double" alias resolves the same way as float64.
    check_be_key(R"(["v"])", R"(["double"])", "c004000000000000", R"({"v":2.500000})");

    // bool
    check_be_key(R"(["v"])", R"(["bool"])", "00", R"({"v":false})");
    check_be_key(R"(["v"])", R"(["bool"])", "01", R"({"v":true})");

    // checksum160 / checksum256 / checksum512 — raw bytes, hex-emitted
    check_be_key(R"(["h"])", R"(["checksum160"])",
                 "0102030405060708090a0b0c0d0e0f1011121314",
                 R"({"h":"0102030405060708090a0b0c0d0e0f1011121314"})");
    check_be_key(R"(["h"])", R"(["checksum256"])",
                 "0000000000000000000000000000000000000000000000000000000000000001",
                 R"({"h":"0000000000000000000000000000000000000000000000000000000000000001"})");

    // string — NUL-escaped, terminated by 0x00 0x00. "hi" → 68 69 00 00
    check_be_key(R"(["s"])", R"(["string"])", "68690000", R"({"s":"hi"})");
    // string with embedded NUL: "a\0b" → 61 00 01 62 00 00 (6 bytes)
    check_be_key(R"(["s"])", R"(["string"])", "610001620000", R"({"s":"a\u0000b"})");
    // empty string: 00 00
    check_be_key(R"(["s"])", R"(["string"])", "0000", R"({"s":""})");

    // composite key: scope (name) + sym_code (uint64) — sysio.token's accounts table layout.
    // symbol_code("SYS") packs as uint64 LE ASCII = 'S'|('Y'<<8)|('S'<<16) = 0x535953 = 5462355.
    {
        uint64_t alice_raw = abieos_string_to_name(context, "alice");
        constexpr uint64_t sys_code = uint64_t('S') | (uint64_t('Y') << 8) | (uint64_t('S') << 16);
        char hex[34];
        std::snprintf(hex, sizeof(hex), "%016" PRIx64 "%016" PRIx64, alice_raw, sys_code);
        check_be_key(R"(["scope","sym_code"])", R"(["name","uint64"])", hex,
                     R"({"scope":"alice","sym_code":"5462355"})");
    }

    // slug_name: 8 big-endian bytes, spelled as wire-sysio's fc::slug_name spells them ("ETH" is 0x0000154200000000)
    check_be_key(R"(["code"])", R"(["slug_name"])", "0000154200000000", R"({"code":"ETH"})");
    check_be_key(R"(["code"])", R"(["slug_name"])", "0000a00000000000", R"({"code":"\u0000"})"); // symbol past the alphabet

    // composite key: chain_code (slug_name) + account (name) + ts_ms (uint64), sysio.opreg's dellog layout
    {
        uint64_t alice_raw = abieos_string_to_name(context, "alice");
        char hex[50];
        std::snprintf(hex, sizeof(hex), "0000154200000000%016" PRIx64 "0000000000000007", alice_raw);
        check_be_key(R"(["chain_code","account","ts_ms"])", R"(["slug_name","name","uint64"])", hex,
                     R"({"chain_code":"ETH","account":"alice","ts_ms":"7"})");
    }

    // Error: trailing bytes
    check_be_key_error(R"(["v"])", R"(["uint8"])", "0001", "trailing byte");

    // Error: truncated input — error message names the caller's declared
    // field type ("name"/"checksum256") rather than the internal read width.
    check_be_key_error(R"(["v"])", R"(["uint64"])", "00", "reading uint64");
    check_be_key_error(R"(["v"])", R"(["name"])", "00", "reading name");
    check_be_key_error(R"(["v"])", R"(["slug_name"])", "00", "reading slug_name");
    check_be_key_error(R"(["v"])", R"(["int64"])", "00", "reading int64");
    check_be_key_error(R"(["v"])", R"(["float64"])", "00", "reading float64");
    check_be_key_error(R"(["v"])", R"(["checksum256"])", "00", "reading checksum256");

    // Error: unknown type
    check_be_key_error(R"(["v"])", R"(["frobnicator"])", "00",
                       "unsupported type \"frobnicator\"");

    // Error: mismatched lengths
    check_be_key_error(R"(["a","b"])", R"(["uint8"])", "00", "same length");

    // Error: empty arrays
    check_be_key_error("[]", "[]", "", "empty");

    abieos_destroy(context);
}

void check_token_abi_hex_round_trip() {
    // Serialize the canonical token ABI JSON and verify it matches tokenHexAbi
    // bit-for-bit. If this fails, either tokenAbiJson or tokenHexAbi was
    // edited in isolation. The mismatch output is exactly what a maintainer
    // should paste into tokenHexAbi to regenerate it.
    auto context = check(abieos_create());
    check_context(context, abieos_abi_json_to_bin(context, tokenAbiJson));
    const char* produced = check_context(context, abieos_get_bin_hex(context));
    if (std::string{produced} != tokenHexAbi) {
        printf("token ABI hex drift:\n  expected: %s\n  produced: %s\n", tokenHexAbi, produced);
        abieos_destroy(context);
        throw std::runtime_error("tokenHexAbi does not match tokenAbiJson");
    }
    abieos_destroy(context);
}

void check_long_table_names() {
    // Wire-sysio widened table_def.name to a free-form std::string so tables
    // whose names do not fit in a 12-char sysio::name (e.g., database table
    // names that were truncated under the old layout) are reachable end-to-end.
    auto context = check(abieos_create());
    auto contract = check_context(context, abieos_string_to_name(context, "longtable.t"));
    check_context(context, abieos_set_abi(context, contract, longTableAbiJson));

    // Exact-match lookup with a >12-char name must resolve to the row type.
    const char* type = check_context(context, abieos_get_type_for_table(context, contract, "very_long_table_name"));
    if (std::string{type} != "nft_record")
        throw std::runtime_error(std::string{"expected nft_record, got "} + type);

    // Missing table on a known contract surfaces a descriptive error.
    check_error(context, "contract \"longtable.t\" does not have table \"absent_table\"",
                [&] { return abieos_get_type_for_table(context, contract, "absent_table"); }, true);

    // Round-trip: JSON -> binary -> JSON preserves the long table name, the
    // primary table_id, and the secondary_indexes entry (chain-side metadata
    // that abieos stores verbatim but does not resolve).
    check_context(context, abieos_abi_json_to_bin(context, longTableAbiJson));
    const char* bin_hex = check_context(context, abieos_get_bin_hex(context));
    std::vector<char> bin;
    std::string unhex_err;
    if (!abieos::unhex(unhex_err, bin_hex, bin_hex + strlen(bin_hex), std::back_inserter(bin)))
        throw std::runtime_error(unhex_err);
    const char* json_round = check_context(context, abieos_abi_bin_to_json(context, bin.data(), bin.size()));
    std::string j{json_round};
    if (j.find("very_long_table_name") == std::string::npos)
        throw std::runtime_error("round-trip lost long table name");
    if (j.find("\"table_id\":12345") == std::string::npos)
        throw std::runtime_error("round-trip lost primary table_id");
    if (j.find("\"byowner\"") == std::string::npos || j.find("\"table_id\":54321") == std::string::npos)
        throw std::runtime_error("round-trip lost secondary_indexes entry");
    abieos_destroy(context);
}

void check_get_type_for_table_errors() {
    auto context = check(abieos_create());
    auto token = check_context(context, abieos_string_to_name(context, "sysio.token"));
    check_context(context, abieos_set_abi_hex(context, token, tokenHexAbi));

    // Positive path: the short-named `accounts` and `stat` tables resolve.
    const char* accounts_type = check_context(context, abieos_get_type_for_table(context, token, "accounts"));
    if (std::string{accounts_type} != "account")
        throw std::runtime_error(std::string{"expected account, got "} + accounts_type);
    const char* stat_type = check_context(context, abieos_get_type_for_table(context, token, "stat"));
    if (std::string{stat_type} != "currency_stats")
        throw std::runtime_error(std::string{"expected currency_stats, got "} + stat_type);

    // Null pointer path.
    check_error(context, "table name is null",
                [&] { return abieos_get_type_for_table(context, token, nullptr); }, true);

    // Unknown contract path.
    auto ghost = check_context(context, abieos_string_to_name(context, "not.loaded"));
    check_error(context, "contract \"not.loaded\" is not loaded",
                [&] { return abieos_get_type_for_table(context, ghost, "accounts"); }, true);

    abieos_destroy(context);
}

void check_protobuf_types_round_trip() {
    // With content: abieos must preserve protobuf_types through binary and
    // emit it in JSON. Without content: abieos must omit the field from JSON
    // so consumers can distinguish "schema present" from "field absent".
    auto context = check(abieos_create());

    const char with_pb[] = R"({"version":"sysio::abi/1.2","types":[],"structs":[],"actions":[],"tables":[],"ricardian_clauses":[],"error_messages":[],"variants":[],"action_results":[],"enums":[],"protobuf_types":"syntax=proto3; message M { int32 v=1; }"})";
    check_context(context, abieos_abi_json_to_bin(context, with_pb));
    const char* bin_hex = check_context(context, abieos_get_bin_hex(context));
    std::vector<char> bin;
    std::string unhex_err;
    if (!abieos::unhex(unhex_err, bin_hex, bin_hex + strlen(bin_hex), std::back_inserter(bin)))
        throw std::runtime_error(unhex_err);
    const char* j_with = check_context(context, abieos_abi_bin_to_json(context, bin.data(), bin.size()));
    std::string js_with{j_with};
    if (js_with.find("protobuf_types") == std::string::npos)
        throw std::runtime_error("protobuf_types missing from JSON output");
    if (js_with.find("message M") == std::string::npos)
        throw std::runtime_error("protobuf_types content lost on round-trip");

    // Absence case: explicit empty string and a fully omitted field both must
    // round-trip to JSON that omits the key entirely.
    const char* absent_inputs[] = {
        R"({"version":"sysio::abi/1.2","protobuf_types":""})", // explicit empty
        R"({"version":"sysio::abi/1.2"})",                     // fully omitted
    };
    for (const char* in : absent_inputs) {
        check_context(context, abieos_abi_json_to_bin(context, in));
        const char* empty_hex = check_context(context, abieos_get_bin_hex(context));
        std::vector<char> empty_bin;
        if (!abieos::unhex(unhex_err, empty_hex, empty_hex + strlen(empty_hex), std::back_inserter(empty_bin)))
            throw std::runtime_error(unhex_err);
        const char* j_empty = check_context(context, abieos_abi_bin_to_json(context, empty_bin.data(), empty_bin.size()));
        if (std::string{j_empty}.find("protobuf_types") != std::string::npos)
            throw std::runtime_error("protobuf_types emitted despite being empty/absent");
    }
    abieos_destroy(context);
}

int main() {
    try {
        check_types();
        printf("\ncheck_types ok\n\n");
        check_token_abi_hex_round_trip();
        printf("check_token_abi_hex_round_trip ok\n");
        check_long_table_names();
        printf("check_long_table_names ok\n");
        check_get_type_for_table_errors();
        printf("check_get_type_for_table_errors ok\n");
        check_protobuf_types_round_trip();
        printf("check_protobuf_types_round_trip ok\n\n");
        return 0;
    } catch (std::exception& e) {
        printf("error: %s\n", e.what());
        return 1;
    }
}
