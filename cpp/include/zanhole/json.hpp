// Minimal, dependency-free JSON implementation for the Zan-hole C++ port.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace zanhole {

class Json {
  public:
    enum class Type { Null, Bool, Number, String, Array, Object };

    Json() : type_(Type::Null) {}
    Json(std::nullptr_t) : type_(Type::Null) {}
    Json(bool v) : type_(Type::Bool), bool_(v) {}
    Json(int v) : type_(Type::Number), num_(static_cast<double>(v)) {}
    Json(long long v) : type_(Type::Number), num_(static_cast<double>(v)) {}
    Json(double v) : type_(Type::Number), num_(v) {}
    Json(const char* v) : type_(Type::String), str_(v) {}
    Json(std::string v) : type_(Type::String), str_(std::move(v)) {}

    static Json array();
    static Json object();
    static Json parse(std::string_view text, std::string* error = nullptr);

    Type type() const { return type_; }
    bool is_null() const { return type_ == Type::Null; }
    bool is_bool() const { return type_ == Type::Bool; }
    bool is_number() const { return type_ == Type::Number; }
    bool is_string() const { return type_ == Type::String; }
    bool is_array() const { return type_ == Type::Array; }
    bool is_object() const { return type_ == Type::Object; }

    bool as_bool(bool fallback = false) const;
    double as_number(double fallback = 0.0) const;
    long long as_int(long long fallback = 0) const;
    std::string as_string(std::string_view fallback = "") const;

    std::size_t size() const;
    bool empty() const { return size() == 0; }
    bool contains(std::string_view key) const;

    // Object access. Missing keys yield a shared null value.
    const Json& operator[](std::string_view key) const;
    const Json& operator[](std::size_t index) const;
    const Json& at(std::string_view key) const { return (*this)[key]; }

    void set(std::string_view key, Json value);
    void push_back(Json value);
    const std::vector<std::pair<std::string, Json>>& items() const { return object_; }

    std::string dump(int indent = -1) const;

  private:
    void dump_to(std::string& out, int indent, int depth) const;

    Type type_;
    bool bool_ = false;
    double num_ = 0.0;
    std::string str_;
    std::vector<Json> array_;
    std::vector<std::pair<std::string, Json>> object_;
};

}  // namespace zanhole
