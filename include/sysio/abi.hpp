#pragma once

#include "name.hpp"
#include "types.hpp"
#include <functional>
#include <map>
#include <string>
#include <variant>
#include <vector>
#include "fixed_bytes.hpp"
#include "crypto.hpp"
#include "varint.hpp"
#include "float.hpp"
#include "time.hpp"
#include "bytes.hpp"
#include "asset.hpp"
#include "bitset.hpp"
#include "slug_name.hpp"

namespace sysio {

enum class abi_error {
   no_error,

   recursion_limit_reached,
   invalid_nesting,
   unknown_type,
   missing_name,
   redefined_type,
   base_not_a_struct,
   extension_typedef,
   bad_abi
};

constexpr inline std::string_view convert_abi_error(sysio::abi_error e) {
   switch (e) {
      case abi_error::no_error: return "No error";
      case abi_error::recursion_limit_reached: return "Recursion limit reached";
      case abi_error::invalid_nesting: return "Invalid nesting";
      case abi_error::unknown_type: return "Unknown type";
      case abi_error::missing_name: return "Missing name";
      case abi_error::redefined_type: return "Redefined type";
      case abi_error::base_not_a_struct: return "Base not a struct";
      case abi_error::extension_typedef: return "Extension typedef";
      case abi_error::bad_abi: return "Bad ABI";
      default: return "internal failure";
   };
}

struct abi_serializer;

template <typename T>
struct might_not_exist {
   T value{};
};

template <typename T, typename S>
void from_bin(might_not_exist<T>& obj, S& stream) {
   if (stream.remaining())
      return from_bin(obj.value, stream);
}

template <typename T, typename S>
void to_bin(const might_not_exist<T>& obj, S& stream) {
   return to_bin(obj.value, stream);
}

template <typename T, typename S>
void from_json(might_not_exist<T>& obj, S& stream) {
   return from_json(obj.value, stream);
}

template <typename T, typename S>
void to_json(const might_not_exist<T>& val, S& stream) {
   return to_json(val.value, stream);
}

using abi_extensions_type = std::vector<std::pair<uint16_t, std::vector<char>>>;

struct type_def {
   std::string new_type_name{};
   std::string type{};
};

SYSIO_REFLECT(type_def, new_type_name, type);

struct field_def {
   std::string name{};
   std::string type{};
};

SYSIO_REFLECT(field_def, name, type);

struct struct_def {
   std::string            name{};
   std::string            base{};
   std::vector<field_def> fields{};
};

SYSIO_REFLECT(struct_def, name, base, fields);

struct action_def {
   sysio::name name{};
   std::string type{};
   std::string ricardian_contract{};
};

SYSIO_REFLECT(action_def, name, type, ricardian_contract);

// Per-secondary-index metadata embedded in table_def. Mirrors
// sysio::chain::index_def.
struct index_def {
   std::string name{};      // e.g. "byowner", "bybalance"
   std::string key_type{};  // e.g. "uint64", "name", "checksum256"
   // Chain-assigned uint16 id used for KV namespace isolation. The domain is
   // only 65 536 slots, so table_id is *not* a unique key on its own --
   // abieos treats it as opaque chain state. Uniqueness within a contract is
   // guaranteed chain-side; see sysio::chain::abi_def for the assignment rules.
   uint16_t    table_id{};
};

SYSIO_REFLECT(index_def, name, key_type, table_id);

// Mirrors sysio::chain::table_def. `name` is a free-form std::string (not a
// sysio::name) so long table names are representable. `table_id` is a
// chain-assigned uint16 id used for KV table namespace isolation; uniqueness
// is guaranteed by the chain, not by abieos. The binary layout must track the
// chain-side definition exactly or every field after `tables` in abi_def
// parses misaligned.
struct table_def {
   std::string              name{};
   std::string              index_type{};
   std::vector<std::string> key_names{};
   std::vector<std::string> key_types{};
   std::string              type{};
   uint16_t                 table_id{};
   std::vector<index_def>   secondary_indexes{};
};

SYSIO_REFLECT(table_def, name, index_type, key_names, key_types, type, table_id, secondary_indexes);

struct clause_pair {
   std::string id{};
   std::string body{};
};

SYSIO_REFLECT(clause_pair, id, body);

struct error_message {
   uint64_t    error_code{};
   std::string error_msg{};
};

SYSIO_REFLECT(error_message, error_code, error_msg);

struct variant_def {
   std::string              name{};
   std::vector<std::string> types{};
};

SYSIO_REFLECT(variant_def, name, types);

struct enum_value_def {
   std::string name{};
   int64_t     value{};
};

SYSIO_REFLECT(enum_value_def, name, value);

struct enum_def {
   std::string                 name{};
   std::string                 type{};   // underlying type, e.g. "uint8"
   std::vector<enum_value_def> values{};
};

SYSIO_REFLECT(enum_def, name, type, values);

struct action_result_def {
   sysio::name name{};
   std::string result_type{};
};

SYSIO_REFLECT(action_result_def, name, result_type);

struct primary_key_index_def {
   sysio::name name{};
   std::string type;
};

SYSIO_REFLECT(primary_key_index_def, name, type);

struct secondary_index_def {
   std::string type;
};

SYSIO_REFLECT(secondary_index_def, type);

struct abi_def {
   std::string                                                version{};
   std::vector<type_def>                                      types{};
   std::vector<struct_def>                                    structs{};
   std::vector<action_def>                                    actions{};
   std::vector<table_def>                                     tables{};
   std::vector<clause_pair>                                   ricardian_clauses{};
   std::vector<error_message>                                 error_messages{};
   abi_extensions_type                                        abi_extensions{};
   might_not_exist<std::vector<variant_def>>                  variants{};
   might_not_exist<std::vector<action_result_def>>            action_results{};
   might_not_exist<std::vector<enum_def>>                     enums{};
   // Forward-compat extension added by wire-sysio for protobuf schema embedding.
   // Not consumed by abieos itself, but the field must be reflected so that the
   // binary deserializer correctly traverses past it to the end of the buffer.
   might_not_exist<std::string>                               protobuf_types{};
};

SYSIO_REFLECT(abi_def, version, types, structs, actions, tables, ricardian_clauses, error_messages, abi_extensions,
              variants, action_results, enums, protobuf_types);

struct abi_type;

struct abi_field {
   std::string     name;
   const abi_type* type;
};

struct abi_type {
   std::string name;

   struct builtin {};
   using alias_def = std::string;
   struct alias {
      abi_type* type;
   };
   struct optional {
      abi_type* type;
   };
   struct extension {
      abi_type* type;
   };
   struct array {
      abi_type* type;
   };
   struct fixed_array {
      abi_type* type;
      size_t    size;
   };
   struct struct_ {
      abi_type*              base = nullptr;
      std::vector<abi_field> fields;
   };
   using variant = std::vector<abi_field>;
   struct enum_ {
      abi_type*                                    underlying_type;
      std::vector<std::pair<std::string, int64_t>> values;
   };
   std::variant<builtin, const alias_def*, const struct_def*, const variant_def*, const enum_def*, alias, optional, extension, array, struct_, variant, fixed_array, enum_>
                         _data;
   const abi_serializer* ser = nullptr;

   template <typename T>
   abi_type(std::string name, T&& arg, const abi_serializer* ser)
       : name(std::move(name)), _data(std::forward<T>(arg)), ser(ser) {}
   abi_type(const abi_type&) = delete;
   abi_type& operator=(const abi_type&) = delete;

   // result<void> json_to_bin(std::vector<char>& bin, std::string_view json);
   const abi_type* optional_of() const {
      if (auto* t = std::get_if<optional>(&_data))
         return t->type;
      else
         return nullptr;
   }
   const abi_type* extension_of() const {
      if (auto* t = std::get_if<extension>(&_data))
         return t->type;
      else
         return nullptr;
   }
   const abi_type* array_of() const {
      if (auto* t = std::get_if<array>(&_data))
         return t->type;
      else
         return nullptr;
   }
   const abi_type* fixed_array_of() const {
      if (auto* t = std::get_if<fixed_array>(&_data))
         return t->type;
      else
         return nullptr;
   }
   const fixed_array* as_fixed_array() const {
      if (auto* t = std::get_if<fixed_array>(&_data))
         return t;
      else
         return nullptr;
   }
   const struct_* as_struct() const { return std::get_if<struct_>(&_data); }
   const variant* as_variant() const { return std::get_if<variant>(&_data); }
   const enum_* as_enum() const { return std::get_if<enum_>(&_data); }

   std::string bin_to_json(
         input_stream& bin, std::function<void()> f = [] {}) const;
   std::vector<char> json_to_bin(
         std::string_view json, std::function<void()> f = [] {}) const;
   std::vector<char> json_to_bin_reorderable(
         std::string_view json, std::function<void()> f = [] {}) const;
};

// String-keyed map aliases. std::less<> as the comparator enables transparent
// lookup so callers can pass std::string_view (or const char*) without
// allocating a temporary std::string for every find().
using table_type_map = std::map<std::string, std::string, std::less<>>;
using abi_type_map   = std::map<std::string, abi_type, std::less<>>;

struct abi {
   // action_types (and action_result_types) stay keyed on sysio::name: action
   // names and action-result names are always 12-char sysio names (short
   // names fit in a uint64 without collision), so widening the key type would
   // buy nothing. table_types is keyed on std::string so long, free-form
   // table names round-trip through abi_def without loss.
   std::map<sysio::name, std::string> action_types;
   table_type_map                     table_types;
   abi_type_map                       abi_types;
   std::map<sysio::name, std::string> action_result_types;
   const abi_type*                    get_type(const std::string& name);

   // Adds a type to the abi.  Has no effect if the type is already present.
   // If the type is a struct, all members will be added recursively.
   // Exception Safety: basic. If add_type fails, some objects may have
   // an incomplete list of fields.
   template <typename T>
   abi_type* add_type();
};

void convert(const abi_def& def, abi&);
void convert(const abi& def, abi_def&);

extern const abi_serializer* const object_abi_serializer;
extern const abi_serializer* const variant_abi_serializer;
extern const abi_serializer* const array_abi_serializer;
extern const abi_serializer* const fixed_array_abi_serializer;
extern const abi_serializer* const extension_abi_serializer;
extern const abi_serializer* const optional_abi_serializer;
extern const abi_serializer* const enum_abi_serializer;

using basic_abi_types =
      std::tuple<bool, int8_t, uint8_t, int16_t, uint16_t, int32_t, uint32_t, int64_t, uint64_t, __int128, unsigned __int128,
               varuint32, varint32, float, double, float128, time_point, time_point_sec, block_timestamp, name,
               bytes, std::string, checksum160, checksum256, checksum256, checksum512, public_key, private_key, signature,
               symbol, symbol_code, asset, bitset, slug_name>;

namespace detail {
   template <typename U, typename... T>
   constexpr bool contains(std::tuple<T...>*) {
      return (std::is_same_v<U, T> || ...);
   }
} // namespace detail

template <typename T>
constexpr bool is_basic_abi_type = detail::contains<T>((basic_abi_types*)nullptr);

template <typename T>
auto add_type(abi& a, T*) -> std::enable_if_t<reflection::has_for_each_field_v<T> && !is_basic_abi_type<T>, abi_type*> {
   std::string name      = get_type_name((T*)nullptr);
   auto [iter, inserted] = a.abi_types.try_emplace(name, name, abi_type::struct_{}, object_abi_serializer);
   if (!inserted)
      return &iter->second;
   auto& s = std::get<abi_type::struct_>(iter->second._data);
   for_each_field<T>([&](const char* name, auto&& member) {
      auto member_type = a.add_type<std::decay_t<decltype(member((T*)nullptr))>>();
      s.fields.push_back({ name, member_type });
   });
   return &iter->second;
}

template <typename T>
auto add_type(abi& a, T* t) -> std::enable_if_t<is_basic_abi_type<T>, abi_type*> {
   auto iter = a.abi_types.find(get_type_name(t));
   check(iter != a.abi_types.end(), convert_abi_error(abi_error::unknown_type));
   return &iter->second;
}

template <typename T>
abi_type* add_type(abi& a, std::vector<T>*) {
   auto element_type = a.add_type<T>();
   check(!(element_type->optional_of() || element_type->array_of() || element_type->extension_of()),
         convert_abi_error(abi_error::invalid_nesting));
   std::string name      = get_type_name((std::vector<T>*)nullptr);
   auto [iter, inserted] = a.abi_types.try_emplace(name, name, abi_type::array{ element_type }, array_abi_serializer);
   return &iter->second;
}

template <typename T, size_t SZ>
abi_type* add_type(abi& a, std::array<T, SZ>*) {
   auto element_type = a.add_type<T>();
   check(!(element_type->optional_of() || element_type->extension_of()),
         convert_abi_error(abi_error::invalid_nesting));
   std::string name      = get_type_name((std::array<T, SZ>*)nullptr);
   auto [iter, inserted] =
         a.abi_types.try_emplace(name, name, abi_type::fixed_array{ element_type, SZ }, fixed_array_abi_serializer);
   return &iter->second;
}

template <typename... T>
auto add_type(abi& a, std::variant<T...>*) -> std::enable_if_t<!is_basic_abi_type<std::variant<T...>>, abi_type*> {
   abi_type::variant types;
   (
         [&](auto* t) {
            auto type = add_type(a, t);
            types.push_back({ type->name, type });
         }((T*)nullptr),
         ...);
   std::string name = get_type_name((std::variant<T...>*)nullptr);

   auto [iter, inserted] = a.abi_types.try_emplace(name, name, std::move(types), variant_abi_serializer);
   return &iter->second;
}

template <typename T>
abi_type* add_type(abi& a, std::optional<T>*) {
   auto element_type = a.add_type<T>();
   check(!(element_type->optional_of() || element_type->array_of() || element_type->extension_of()),
         convert_abi_error(abi_error::invalid_nesting));
   std::string name = get_type_name((std::optional<T>*)nullptr);
   auto [iter, inserted] =
         a.abi_types.try_emplace(name, name, abi_type::optional{ element_type }, optional_abi_serializer);
   return &iter->second;
}

template <typename T>
abi_type* add_type(abi& a, might_not_exist<T>*) {
   auto element_type = a.add_type<T>();
   check(!element_type->extension_of(), convert_abi_error(abi_error::invalid_nesting));
   std::string name = element_type->name + "$";
   auto [iter, inserted] =
         a.abi_types.try_emplace(name, name, abi_type::extension{ element_type }, extension_abi_serializer);
   return &iter->second;
}

template <typename T>
abi_type* abi::add_type() {
   using sysio::add_type;
   return add_type(*this, (T*)nullptr);
}

template <typename T, typename S>
void to_json_write_helper(const T& field, const std::string_view field_name, const bool need_comma, S& stream) {
   if (need_comma) {
      stream.write(',');
   }
   to_json(field_name, stream);
   stream.write(':');
   to_json(field, stream);
}

template <typename S>
void to_json(const abi_def& def, S& stream) {
   stream.write('{');
   to_json_write_helper(def.version, "version", false, stream);
   to_json_write_helper(def.types, "types", true, stream);
   to_json_write_helper(def.structs, "structs", true, stream);
   to_json_write_helper(def.actions, "actions", true, stream);
   to_json_write_helper(def.tables, "tables", true, stream);
   to_json_write_helper(def.ricardian_clauses, "ricardian_clauses", true, stream);
   to_json_write_helper(def.error_messages, "error_messages", true, stream);
   to_json_write_helper(def.variants.value, "variants", true, stream);
   to_json_write_helper(def.action_results.value, "action_results", true, stream);
   to_json_write_helper(def.enums.value, "enums", true, stream);
   // Only emit protobuf_types when it has content. The surrounding vector
   // extensions always emit (empty -> "[]") because a missing array versus an
   // empty array is harmless, but "protobuf_types":"" would wrongly signal a
   // schema is attached to consumers that test presence by key lookup.
   if (!def.protobuf_types.value.empty())
      to_json_write_helper(def.protobuf_types.value, "protobuf_types", true, stream);
   stream.write('}');
}
} // namespace sysio
