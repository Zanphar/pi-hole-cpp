// Minimal, dependency-free JSON implementation for the Zan-hole C++ port.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#include "zanhole/json.hpp"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace zanhole {

namespace {

class Parser {
  public:
    Parser(std::string_view text, std::string* error) : text_(text), error_(error) {}

    bool parse(Json& out) {
        skip_ws();
        if (!parse_value(out)) return false;
        skip_ws();
        if (pos_ != text_.size()) return fail("trailing data after JSON value");
        return true;
    }

  private:
    bool fail(const std::string& message) {
        if (error_) *error_ = message + " at offset " + std::to_string(pos_);
        return false;
    }

    void skip_ws() {
        while (pos_ < text_.size()) {
            char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
                ++pos_;
            else
                break;
        }
    }

    bool consume(char c) {
        if (pos_ < text_.size() && text_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool literal(std::string_view word) {
        if (text_.substr(pos_, word.size()) == word) {
            pos_ += word.size();
            return true;
        }
        return false;
    }

    bool parse_value(Json& out) {
        if (pos_ >= text_.size()) return fail("unexpected end of input");
        char c = text_[pos_];
        switch (c) {
            case 'n':
                if (!literal("null")) return fail("invalid literal");
                out = Json();
                return true;
            case 't':
                if (!literal("true")) return fail("invalid literal");
                out = Json(true);
                return true;
            case 'f':
                if (!literal("false")) return fail("invalid literal");
                out = Json(false);
                return true;
            case '"': {
                std::string s;
                if (!parse_string(s)) return false;
                out = Json(std::move(s));
                return true;
            }
            case '[':
                return parse_array(out);
            case '{':
                return parse_object(out);
            default:
                return parse_number(out);
        }
    }

    bool parse_string(std::string& out) {
        if (!consume('"')) return fail("expected string");
        out.clear();
        while (pos_ < text_.size()) {
            unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= text_.size()) return fail("unterminated escape");
                char esc = text_[pos_++];
                switch (esc) {
                    case '"': out += '"'; break;
                    case '\\': out += '\\'; break;
                    case '/': out += '/'; break;
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    case 'n': out += '\n'; break;
                    case 'r': out += '\r'; break;
                    case 't': out += '\t'; break;
                    case 'u': {
                        std::uint32_t cp = 0;
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (pos_ + 1 < text_.size() && text_[pos_] == '\\' &&
                                text_[pos_ + 1] == 'u') {
                                pos_ += 2;
                                std::uint32_t low = 0;
                                if (!parse_hex4(low)) return false;
                                if (low >= 0xDC00 && low <= 0xDFFF)
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                                else
                                    return fail("invalid surrogate pair");
                            }
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        return fail("invalid escape sequence");
                }
            } else if (c < 0x20) {
                return fail("unescaped control character in string");
            } else {
                out += static_cast<char>(c);
            }
        }
        return fail("unterminated string");
    }

    bool parse_hex4(std::uint32_t& out) {
        if (pos_ + 4 > text_.size()) return fail("truncated \\u escape");
        out = 0;
        for (int i = 0; i < 4; ++i) {
            char c = text_[pos_++];
            out <<= 4;
            if (c >= '0' && c <= '9')
                out |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f')
                out |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                out |= static_cast<std::uint32_t>(c - 'A' + 10);
            else
                return fail("invalid hex digit");
        }
        return true;
    }

    static void append_utf8(std::string& out, std::uint32_t cp) {
        if (cp <= 0x7F) {
            out += static_cast<char>(cp);
        } else if (cp <= 0x7FF) {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else if (cp <= 0xFFFF) {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }

    bool parse_number(Json& out) {
        std::size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') ++pos_;
        if (pos_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[pos_])))
            return fail("invalid number");
        if (text_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_])))
                ++pos_;
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            if (pos_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[pos_])))
                return fail("invalid number");
            while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_])))
                ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) ++pos_;
            if (pos_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[pos_])))
                return fail("invalid exponent");
            while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_])))
                ++pos_;
        }
        std::string token(text_.substr(start, pos_ - start));
        char* end = nullptr;
        double value = std::strtod(token.c_str(), &end);
        if (!end || *end != '\0') return fail("invalid number");
        out = Json(value);
        return true;
    }

    bool parse_array(Json& out) {
        consume('[');
        out = Json::array();
        skip_ws();
        if (consume(']')) return true;
        while (true) {
            skip_ws();
            Json item;
            if (!parse_value(item)) return false;
            out.push_back(std::move(item));
            skip_ws();
            if (consume(',')) continue;
            if (consume(']')) return true;
            return fail("expected ',' or ']'");
        }
    }

    bool parse_object(Json& out) {
        consume('{');
        out = Json::object();
        skip_ws();
        if (consume('}')) return true;
        while (true) {
            skip_ws();
            std::string key;
            if (!parse_string(key)) return false;
            skip_ws();
            if (!consume(':')) return fail("expected ':'");
            skip_ws();
            Json value;
            if (!parse_value(value)) return false;
            out.set(key, std::move(value));
            skip_ws();
            if (consume(',')) continue;
            if (consume('}')) return true;
            return fail("expected ',' or '}'");
        }
    }

    std::string_view text_;
    std::string* error_;
    std::size_t pos_ = 0;
};

void dump_string(std::string& out, std::string_view s) {
    out += '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static const char* hex = "0123456789abcdef";
                    out += "\\u00";
                    out += hex[(c >> 4) & 0xF];
                    out += hex[c & 0xF];
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    out += '"';
}

const Json& null_json() {
    static const Json null_value;
    return null_value;
}

}  // namespace

Json Json::array() {
    Json j;
    j.type_ = Type::Array;
    return j;
}

Json Json::object() {
    Json j;
    j.type_ = Type::Object;
    return j;
}

Json Json::parse(std::string_view text, std::string* error) {
    Json out;
    Parser parser(text, error);
    if (!parser.parse(out)) return Json();
    return out;
}

bool Json::as_bool(bool fallback) const {
    if (type_ == Type::Bool) return bool_;
    if (type_ == Type::Number) return num_ != 0.0;
    return fallback;
}

double Json::as_number(double fallback) const {
    if (type_ == Type::Number) return num_;
    if (type_ == Type::String) {
        char* end = nullptr;
        double v = std::strtod(str_.c_str(), &end);
        if (end && *end == '\0') return v;
    }
    return fallback;
}

long long Json::as_int(long long fallback) const {
    if (type_ == Type::Number) return static_cast<long long>(num_);
    if (type_ == Type::String) {
        char* end = nullptr;
        long long v = std::strtoll(str_.c_str(), &end, 10);
        if (end && *end == '\0') return v;
    }
    return fallback;
}

std::string Json::as_string(std::string_view fallback) const {
    if (type_ == Type::String) return str_;
    if (type_ == Type::Number) {
        std::ostringstream os;
        if (std::floor(num_) == num_)
            os << static_cast<long long>(num_);
        else
            os << std::setprecision(15) << num_;
        return os.str();
    }
    if (type_ == Type::Bool) return bool_ ? "true" : "false";
    return std::string(fallback);
}

std::size_t Json::size() const {
    if (type_ == Type::Array) return array_.size();
    if (type_ == Type::Object) return object_.size();
    return 0;
}

bool Json::contains(std::string_view key) const {
    if (type_ != Type::Object) return false;
    for (const auto& kv : object_)
        if (kv.first == key) return true;
    return false;
}

const Json& Json::operator[](std::string_view key) const {
    if (type_ == Type::Object) {
        for (const auto& kv : object_)
            if (kv.first == key) return kv.second;
    }
    return null_json();
}

const Json& Json::operator[](std::size_t index) const {
    if (type_ == Type::Array && index < array_.size()) return array_[index];
    return null_json();
}

void Json::set(std::string_view key, Json value) {
    if (type_ != Type::Object) {
        type_ = Type::Object;
        object_.clear();
    }
    for (auto& kv : object_) {
        if (kv.first == key) {
            kv.second = std::move(value);
            return;
        }
    }
    object_.emplace_back(std::string(key), std::move(value));
}

void Json::push_back(Json value) {
    if (type_ != Type::Array) {
        type_ = Type::Array;
        array_.clear();
    }
    array_.push_back(std::move(value));
}

std::string Json::dump(int indent) const {
    std::string out;
    dump_to(out, indent, 0);
    return out;
}

void Json::dump_to(std::string& out, int indent, int depth) const {
    const bool pretty = indent >= 0;
    const std::string pad = pretty ? std::string(static_cast<std::size_t>(indent * depth), ' ') : "";
    const std::string pad_child =
        pretty ? std::string(static_cast<std::size_t>(indent * (depth + 1)), ' ') : "";

    switch (type_) {
        case Type::Null:
            out += "null";
            break;
        case Type::Bool:
            out += bool_ ? "true" : "false";
            break;
        case Type::Number: {
            if (std::isfinite(num_) && std::floor(num_) == num_ &&
                std::fabs(num_) < 9.0e15) {
                out += std::to_string(static_cast<long long>(num_));
            } else if (!std::isfinite(num_)) {
                out += "null";
            } else {
                std::ostringstream os;
                os << std::setprecision(17) << num_;
                out += os.str();
            }
            break;
        }
        case Type::String:
            dump_string(out, str_);
            break;
        case Type::Array:
            if (array_.empty()) {
                out += "[]";
                break;
            }
            out += '[';
            for (std::size_t i = 0; i < array_.size(); ++i) {
                if (i) out += ',';
                if (pretty) {
                    out += '\n';
                    out += pad_child;
                }
                array_[i].dump_to(out, indent, depth + 1);
            }
            if (pretty) {
                out += '\n';
                out += pad;
            }
            out += ']';
            break;
        case Type::Object:
            if (object_.empty()) {
                out += "{}";
                break;
            }
            out += '{';
            for (std::size_t i = 0; i < object_.size(); ++i) {
                if (i) out += ',';
                if (pretty) {
                    out += '\n';
                    out += pad_child;
                }
                dump_string(out, object_[i].first);
                out += ':';
                if (pretty) out += ' ';
                object_[i].second.dump_to(out, indent, depth + 1);
            }
            if (pretty) {
                out += '\n';
                out += pad;
            }
            out += '}';
            break;
    }
}

}  // namespace zanhole
