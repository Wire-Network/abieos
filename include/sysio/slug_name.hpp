#pragma once

#include "check.hpp"
#include "from_json.hpp"
#include "operators.hpp"
#include "reflection.hpp"
#include "to_json.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace sysio {

/**
 * The `slug_name` ABI type: Wire's 8-byte packed code for chains, tokens and reserves. Up to 8 symbols over
 * [A-Z0-9_], 6 bits each, packed first-symbol-most-significant into bits 0-47 of a uint64. Symbol 0 terminates
 * the spelling, a spelling starts with a letter, and "" is zero. Byte-identical with wire-sysio's fc::slug_name.
 *
 * Binary form is the uint64 (little-endian); key form is big-endian, like every reflected uint64. JSON form is the
 * spelling.
 */
struct slug_name {
   static constexpr int      max_len     = 8;
   static constexpr int      symbol_bits = 6;
   static constexpr uint64_t symbol_mask = (uint64_t{ 1 } << symbol_bits) - 1;

   /// Symbol 0 is the terminator; 1-26 are A-Z, 27-36 are 0-9, 37 is '_'.
   static constexpr char             alphabet_storage[] = "\0ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
   static constexpr std::string_view alphabet{ alphabet_storage, sizeof(alphabet_storage) - 1 };

   uint64_t value = 0;

   constexpr slug_name() = default;
   constexpr explicit slug_name(uint64_t v) : value{ v } {}

   /// Bit offset of symbol `i`: the first symbol occupies bits 42-47, the last bits 0-5.
   static constexpr uint32_t shift(int i) { return static_cast<uint32_t>((max_len - 1 - i) * symbol_bits); }

   /// Whether `str` is a spelling: at most 8 symbols from the alphabet other than the terminator, the first a letter.
   static constexpr bool is_valid(std::string_view str) {
      if (str.size() > static_cast<std::size_t>(max_len))
         return false;
      if (!str.empty() && !(str[0] >= 'A' && str[0] <= 'Z'))
         return false;
      for (char c : str) {
         const std::size_t symbol = alphabet.find(c);
         if (symbol == std::string_view::npos || symbol == 0)
            return false;
      }
      return true;
   }

   /// Packs a spelling that is_valid accepts.
   static constexpr uint64_t pack(std::string_view str) {
      uint64_t v = 0;
      for (std::size_t i = 0; i < str.size(); ++i)
         v |= static_cast<uint64_t>(alphabet.find(str[i])) << shift(static_cast<int>(i));
      return v;
   }

   /// The spelling, read from bits 0-47 up to the first symbol 0. A symbol value past the alphabet renders as '\0'
   /// and bits 48-63 are not read, as in fc::slug_name.
   std::string to_string() const {
      std::string s;
      for (int i = 0; i < max_len; ++i) {
         const uint64_t symbol = (value >> shift(i)) & symbol_mask;
         if (symbol == 0)
            break;
         s.push_back(symbol < alphabet.size() ? alphabet[symbol] : alphabet[0]);
      }
      return s;
   }
};

SYSIO_REFLECT(slug_name, value);
SYSIO_COMPARE(slug_name);

template <typename S>
void from_json(slug_name& obj, S& stream) {
   auto str = stream.get_string();
   check(slug_name::is_valid(str), convert_json_error(from_json_error::invalid_slug_name));
   obj = slug_name{ slug_name::pack(str) };
}

template <typename S>
void to_json(const slug_name& obj, S& stream) {
   to_json(obj.to_string(), stream);
}

} // namespace sysio
