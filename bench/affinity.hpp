#pragma once

// Pins the whole process to the logical CPUs of one CCD (one L3 cache domain), so that every thread of every stack
// under test runs on the same CCD. Without it, run-to-run spread on multi-CCD CPUs (e.g. 7900X3D) is about +-30%.
// Call before any thread is started: threads created afterwards inherit the mask.

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__linux__)
#include <sched.h>

#include <fstream>
#include <sstream>
#endif

namespace bench_affinity {

struct Domain {
    std::vector<unsigned> cpus;
};

struct Pinning {
    bool pinned = false;
    int ccd = -1;
    std::size_t ccd_count = 0;
    std::vector<unsigned> cpus;
    std::string error;

    std::string describe() const {
        if (!pinned) return error.empty() ? "not pinned" : "not pinned (" + error + ")";
        std::string text = "pinned to CCD " + std::to_string(ccd) + " of " + std::to_string(ccd_count) + ", CPUs ";
        for (std::size_t i = 0; i < cpus.size(); ++i) {
            if (i != 0) text += ',';
            text += std::to_string(cpus[i]);
        }
        return text;
    }
};

inline std::vector<Domain> l3_domains() {
    std::vector<Domain> domains;
#ifdef _WIN32
    DWORD length = 0;
    GetLogicalProcessorInformationEx(RelationCache, nullptr, &length);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || length == 0) return domains;
    std::vector<std::uint8_t> storage(length);
    auto* info = reinterpret_cast<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(storage.data());
    if (!GetLogicalProcessorInformationEx(RelationCache, info, &length)) return domains;
    for (DWORD offset = 0; offset < length;) {
        const auto* entry = reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(storage.data() + offset);
        if (entry->Relationship == RelationCache && entry->Cache.Level == 3 && entry->Cache.GroupMask.Group == 0) {
            Domain domain;
            for (unsigned cpu = 0; cpu < 64; ++cpu) {
                if (entry->Cache.GroupMask.Mask & (KAFFINITY{1} << cpu)) domain.cpus.push_back(cpu);
            }
            if (!domain.cpus.empty()) domains.push_back(std::move(domain));
        }
        offset += entry->Size;
    }
#elif defined(__linux__)
    std::vector<std::string> seen;
    for (unsigned cpu = 0; cpu < 1024; ++cpu) {
        std::ifstream in("/sys/devices/system/cpu/cpu" + std::to_string(cpu) + "/cache/index3/shared_cpu_list");
        if (!in) {
            if (cpu == 0) return domains;
            continue;
        }
        std::string list;
        std::getline(in, list);
        if (std::find(seen.begin(), seen.end(), list) != seen.end()) continue;
        seen.push_back(list);
        Domain domain;
        std::stringstream ranges(list);
        std::string range;
        while (std::getline(ranges, range, ',')) {
            const auto dash = range.find('-');
            const unsigned first = static_cast<unsigned>(std::stoul(range.substr(0, dash)));
            const unsigned last = dash == std::string::npos ? first : static_cast<unsigned>(std::stoul(range.substr(dash + 1)));
            for (unsigned c = first; c <= last; ++c) domain.cpus.push_back(c);
        }
        domains.push_back(std::move(domain));
    }
#endif
    std::sort(domains.begin(), domains.end(), [](const Domain& a, const Domain& b) { return a.cpus.front() < b.cpus.front(); });
    return domains;
}

// ccd < 0 disables pinning.
inline Pinning pin_process_to_ccd(int ccd) {
    Pinning result;
    if (ccd < 0) return result;
    const auto domains = l3_domains();
    result.ccd_count = domains.size();
    if (domains.empty()) {
        result.error = "L3 topology unavailable";
        return result;
    }
    if (static_cast<std::size_t>(ccd) >= domains.size()) {
        result.error = "CCD " + std::to_string(ccd) + " does not exist";
        return result;
    }
    const Domain& domain = domains[static_cast<std::size_t>(ccd)];
#ifdef _WIN32
    DWORD_PTR mask = 0;
    for (const unsigned cpu : domain.cpus) mask |= DWORD_PTR{1} << cpu;
    if (!SetProcessAffinityMask(GetCurrentProcess(), mask)) {
        result.error = "SetProcessAffinityMask failed";
        return result;
    }
#elif defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    for (const unsigned cpu : domain.cpus) CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        result.error = "sched_setaffinity failed";
        return result;
    }
#endif
    result.pinned = true;
    result.ccd = ccd;
    result.cpus = domain.cpus;
    return result;
}

}  // namespace bench_affinity
