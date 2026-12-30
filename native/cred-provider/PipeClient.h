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

    BrokerCredential() = default;
    BrokerCredential(const BrokerCredential&) = delete;
    BrokerCredential& operator=(const BrokerCredential&) = delete;
    BrokerCredential(BrokerCredential&&) = delete;
    BrokerCredential& operator=(BrokerCredential&&) = delete;

    ~BrokerCredential() {
        Scrub();
    }

    void Scrub() {
        if (password.capacity() > 0) {
            password.resize(password.capacity());
            SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
        }
        password.clear();
        password.shrink_to_fit();
    }
};

bool QueryBrokerStatus(DWORD sessionId, BrokerStatus& out, HANDLE stopEvent = nullptr);
bool ConsumeBrokerCredential(DWORD sessionId, BrokerCredential& out, HANDLE stopEvent = nullptr);
