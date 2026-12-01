#include <cstring>
#include <iostream>

#include "test.hpp"

int main(int argc, char** argv) {
    const char* filter = argc > 1 ? argv[1] : nullptr;
    int failed = 0;
    int executed = 0;

    for (const auto& test : ztest::registry()) {
        if (filter != nullptr && std::strstr(test.name, filter) == nullptr) continue;
        ++executed;
        std::cout << std::flush;  // what came before is on screen if this test crashes the process
        const auto started = std::chrono::steady_clock::now();
        try {
            test.run();
            const auto elapsed =
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
            std::cout << "[ PASS ] " << test.name << " (" << elapsed.count() << " ms)\n";
        } catch (const ztest::Failure& failure) {
            ++failed;
            std::cout << "[ FAIL ] " << test.name << "\n         " << failure.message << "\n";
        } catch (const std::exception& error) {
            ++failed;
            std::cout << "[ FAIL ] " << test.name << "\n         exception: " << error.what() << "\n";
        }
    }

    std::cout << executed - failed << "/" << executed << " tests passed\n";
    return failed == 0 ? 0 : 1;
}
