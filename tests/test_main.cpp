#include "framework.hpp"

int main() {
    auto& registry = windroid::test::cases();
    int passed = 0;
    for (const auto& test_case : registry) {
        const int before = windroid::test::failures();
        test_case.fn();
        if (windroid::test::failures() == before) {
            ++passed;
            std::printf("  ok   %s\n", test_case.name.c_str());
        } else {
            std::printf("  FAIL %s\n", test_case.name.c_str());
        }
    }
    const int total = static_cast<int>(registry.size());
    std::printf("%d tests, %d passed, %d failed, %d check failures\n", total, passed, total - passed,
                windroid::test::failures());
    return passed == total ? 0 : 1;
}
