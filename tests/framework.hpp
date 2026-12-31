#pragma once

#include <cstdio>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace windroid::test {

struct Case {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<Case>& cases() {
    static std::vector<Case> registry;
    return registry;
}

inline int& failures() {
    static int count = 0;
    return count;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) {
        cases().push_back(Case{name, std::move(fn)});
    }
};

inline void fail(const char* file, int line, const std::string& message) {
    ++failures();
    std::fprintf(stderr, "%s:%d: %s\n", file, line, message.c_str());
}

}  // namespace windroid::test

#define WD_TEST(name)                                                             \
    static void name();                                                           \
    [[maybe_unused]] static const ::windroid::test::Registrar name##_registrar(   \
        #name, name);                                                             \
    static void name()

#define WD_CHECK(cond)                                                            \
    do {                                                                          \
        if (!(cond)) {                                                            \
            ::windroid::test::fail(__FILE__, __LINE__, "check failed: " #cond);   \
        }                                                                         \
    } while (false)

#define WD_CHECK_EQ(actual, expected)                                             \
    do {                                                                          \
        const auto& wd_actual_ = (actual);                                        \
        const auto& wd_expected_ = (expected);                                    \
        if (!(wd_actual_ == wd_expected_)) {                                      \
            ::windroid::test::fail(__FILE__, __LINE__,                            \
                                   "check failed: " #actual " == " #expected);    \
        }                                                                         \
    } while (false)
