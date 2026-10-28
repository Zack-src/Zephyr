#pragma once

#include <chrono>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace ztest {

struct Case {
    const char* name;
    void (*run)();
};

struct Failure {
    std::string message;
};

inline std::vector<Case>& registry() {
    static std::vector<Case> cases;
    return cases;
}

struct Registrar {
    Registrar(const char* name, void (*run)()) { registry().push_back({name, run}); }
};

template <class Predicate>
bool wait_until(Predicate&& predicate, std::chrono::milliseconds timeout = std::chrono::seconds(10)) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return predicate();
}

}  // namespace ztest

#define ZTEST(name)                                         \
    static void name();                                     \
    static const ztest::Registrar registrar_##name(#name, name); \
    static void name()

#define ZCHECK(condition)                                                                                  \
    do {                                                                                                   \
        if (!(condition)) {                                                                                \
            std::ostringstream stream_;                                                                    \
            stream_ << __FILE__ << ":" << __LINE__ << ": check failed: " #condition;                       \
            throw ztest::Failure{stream_.str()};                                                           \
        }                                                                                                  \
    } while (false)

#define ZCHECK_EQ(a, b) ZCHECK((a) == (b))
