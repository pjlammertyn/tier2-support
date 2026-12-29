#include "PipeClient.h"

#include <cstring>
#include <vector>

namespace {

bool ReadExact(HANDLE hPipe, void* dst, DWORD len) {
    auto* ptr = static_cast<uint8_t*>(dst);
    DWORD total = 0;
    while (total < len) {
        DWORD readBytes = 0;
        if (!ReadFile(hPipe, ptr + total, len - total, &readBytes, nullptr) || readBytes == 0) {
            return false;
        }
        total += readBytes;
    }
    return true;
}

bool WriteExact(HANDLE hPipe, const void* src, DWORD len) {
    auto* ptr = static_cast<const uint8_t*>(src);
    DWORD total = 0;
    while (total < len) {
        DWORD written = 0;
        if (!WriteFile(hPipe, ptr + total, len - total, &written, nullptr) || written == 0) {
            return false;
        }
        total += written;
    }
    return true;
}

bool ReadT2CPString(HANDLE hPipe, std::wstring& out) {
    uint32_t charCount = 0;
    if (!ReadExact(hPipe, &charCount, sizeof(charCount))) {
        return false;
    }
    if (charCount > 1024) {
        return false;
    }
    if (charCount == 0) {
        out.clear();
        return true;
    }
    out.resize(charCount);
    if (!ReadExact(hPipe, &out[0], charCount * static_cast<DWORD>(sizeof(wchar_t)))) {
        SecureZeroMemory(&out[0], out.size() * sizeof(wchar_t));
        out.clear();
        return false;
    }
    return true;
}

bool CallBroker(uint16_t op, DWORD sessionId, uint16_t& outStatus, uint32_t& outTTL,
                std::wstring& outDomain, std::wstring& outUsername, std::wstring* outPassword) {
    HANDLE hPipe = CreateFileW(
        kTier2UACPipeName,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        nullptr
    );
    if (hPipe == INVALID_HANDLE_VALUE) {
        return false;
    }

    DWORD mode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(hPipe, &mode, nullptr, nullptr);

    uint8_t req[12] = {};
    std::memcpy(req, kT2CPMagic, 4);
    std::memcpy(req + 4, &kT2CPVersion, 2);
    std::memcpy(req + 6, &op, 2);
    uint32_t sid = static_cast<uint32_t>(sessionId);
    std::memcpy(req + 8, &sid, 4);

    bool ok = WriteExact(hPipe, req, sizeof(req));
    uint8_t respHdr[12] = {};
    if (ok) {
        ok = ReadExact(hPipe, respHdr, sizeof(respHdr));
    }
    if (ok && std::memcmp(respHdr, kT2CPMagic, 4) != 0) {
        ok = false;
    }
    uint16_t ver = 0;
    if (ok) {
        std::memcpy(&ver, respHdr + 4, 2);
        std::memcpy(&outStatus, respHdr + 6, 2);
        std::memcpy(&outTTL, respHdr + 8, 4);
        if (ver != kT2CPVersion) {
            ok = false;
        }
    }
    if (ok) {
        ok = ReadT2CPString(hPipe, outDomain) && ReadT2CPString(hPipe, outUsername);
        if (ok) {
            if (outPassword != nullptr) {
                ok = ReadT2CPString(hPipe, *outPassword);
            } else {
                std::wstring discard;
                ok = ReadT2CPString(hPipe, discard);
                if (!discard.empty()) {
                    SecureZeroMemory(&discard[0], discard.size() * sizeof(wchar_t));
                }
            }
        }
    }

    CloseHandle(hPipe);
    return ok;
}

} // namespace

bool QueryBrokerStatus(DWORD sessionId, BrokerStatus& out) {
    out = BrokerStatus{};
    uint16_t status = kT2CPStatusNone;
    uint32_t ttl = 0;
    if (!CallBroker(kT2CPOpPollStatus, sessionId, status, ttl, out.domain, out.username, nullptr)) {
        return false;
    }
    out.ready = (status == kT2CPStatusReady);
    out.denied = (status == kT2CPStatusDenied);
    out.ttlRemainingSeconds = ttl;
    return true;
}

bool ConsumeBrokerCredential(DWORD sessionId, BrokerCredential& out) {
    out.Scrub();
    out.ready = false;
    out.denied = false;
    out.ttlRemainingSeconds = 0;
    uint16_t status = kT2CPStatusNone;
    uint32_t ttl = 0;
    if (!CallBroker(kT2CPOpConsumeCred, sessionId, status, ttl, out.domain, out.username, &out.password)) {
        return false;
    }
    out.ready = (status == kT2CPStatusReady);
    out.denied = (status == kT2CPStatusDenied);
    out.ttlRemainingSeconds = ttl;
    return true;
}
