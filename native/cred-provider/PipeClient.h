#pragma once

#include "Tier2CredProvider.h"
#include <string>

struct BrokerStatus {
    bool ready = false;
    bool denied = false;
    uint32_t ttlRemainingSeconds = 0;
    std::wstring domain;
    std::wstring username;
};

struct BrokerCredential {
    bool ready = false;
    bool denied = false;
    uint32_t ttlRemainingSeconds = 0;
    std::wstring domain;
    std::wstring username;
    std::wstring password;

    ~BrokerCredential() {
        Scrub();
    }

    void Scrub() {
        if (!password.empty()) {
            SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
            password.clear();
        }
    }
};

bool QueryBrokerStatus(DWORD sessionId, BrokerStatus& out);
bool ConsumeBrokerCredential(DWORD sessionId, BrokerCredential& out);
