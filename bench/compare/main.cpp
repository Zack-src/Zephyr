#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <timeapi.h>

#include <rtc/rtc.hpp>

#include "../affinity.hpp"
#include "harness.hpp"

int main(int argc, char** argv) {
    cmp::HarnessOptions options;
    std::string csv;
    int ccd = 0;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--quick") {
            options.quick = true;
        } else if (arg == "--filter" && i + 1 < argc) {
            options.filter = argv[++i];
        } else if (arg == "--only" && i + 1 < argc) {
            options.only = argv[++i];
        } else if (arg == "--csv" && i + 1 < argc) {
            csv = argv[++i];
        } else if (arg == "--ccd" && i + 1 < argc) {
            const std::string value = argv[++i];
            ccd = value == "none" ? -1 : std::stoi(value);
        } else {
            std::cout << "usage: zephyr_compare [--quick] [--only NAME] [--filter connect|rtt|throughput|scene|loss] [--csv FILE]"
                         " [--ccd N|none]\n";
            return arg == "--help" ? 0 : 1;
        }
    }

    const bench_affinity::Pinning pinning = bench_affinity::pin_process_to_ccd(ccd);
    PROCESS_POWER_THROTTLING_STATE throttling{};
    throttling.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    throttling.ControlMask = PROCESS_POWER_THROTTLING_EXECUTION_SPEED | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
    throttling.StateMask = 0;
    SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &throttling, sizeof(throttling));
    timeBeginPeriod(1);
    const std::vector<cmp::Contender> contenders = {
        {"Zephyr UDP", "udp", true, true, true, cmp::open_zephyr_udp},
        {"Zephyr TCP", "tcp", true, false, false, cmp::open_zephyr_tcp},
        {"ENet", "udp", false, true, true, cmp::open_enet},
        {"QUIC (msquic)", "udp", true, true, false, cmp::open_quic},
        {"WebRTC (libdatachannel)", "udp", true, true, true, cmp::open_webrtc},
        {"TCP + TLS 1.3 (Mbed TLS)", "tcp", true, false, false, cmp::open_tls},
    };

    std::cout << "comparaison sur loopback 127.0.0.1" << (options.quick ? " (rapide)" : "") << "\n" << pinning.describe() << "\n";
    const auto rows = cmp::run_all(contenders, options);

    if (!csv.empty()) {
        std::ofstream out(csv);
        out << "section,contender,case,metric,value,unit\n";
        for (const auto& row : rows) {
            out << row.section << ',' << row.contender << ',' << row.name << ',' << row.metric << ',' << std::setprecision(10)
                << row.value << ',' << row.unit << '\n';
        }
        std::cout << "\nresultats ecrits dans " << csv << " (" << rows.size() << " lignes)\n";
    }
    rtc::Cleanup();
    timeEndPeriod(1);
    return 0;
}
