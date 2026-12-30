#include "PipeClient.h"

#include <aclapi.h>
#include <cstring>
#include <vector>

namespace {

constexpr DWORD kPipeIOTimeoutMs = 3000;

bool VerifyPipeServerIsLocalSystem(HANDLE hPipe) {
    PSID ownerSid = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD rc = GetSecurityInfo(hPipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                               &ownerSid, nullptr, nullptr, nullptr, &sd);
    if (rc != ERROR_SUCCESS || ownerSid == nullptr) {
        if (sd) LocalFree(sd);
        return false;
    }
    BYTE systemSidBuf[SECURITY_MAX_SID_SIZE] = {};
    DWORD systemSidLen = sizeof(systemSidBuf);
    bool match = false;
    if (CreateWellKnownSid(WinLocalSystemSid, nullptr, systemSidBuf, &systemSidLen)) {
        match = (EqualSid(ownerSid, systemSidBuf) != FALSE);
    }
    LocalFree(sd);
    return match;
}

bool WaitOverlappedOrStop(HANDLE ioEvent, HANDLE stopEvent, DWORD timeoutMs) {
    if (stopEvent != nullptr) {
        HANDLE handles[2] = {ioEvent, stopEvent};
        DWORD waitRes = WaitForMultipleObjects(2, handles, FALSE, timeoutMs);
        return waitRes == WAIT_OBJECT_0;
    }
    return WaitForSingleObject(ioEvent, timeoutMs) == WAIT_OBJECT_0;
}

void ScrubWString(std::wstring& s) {
    if (s.capacity() > 0) {
        s.resize(s.capacity());
        SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
    }
    s.clear();
    s.shrink_to_fit();
}

bool ReadExact(HANDLE hPipe, void* dst, DWORD len, HANDLE stopEvent) {
    auto* ptr = static_cast<uint8_t*>(dst);
    DWORD total = 0;
    while (total < len) {
        OVERLAPPED ov = {};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;
        DWORD readBytes = 0;
        BOOL ok = ReadFile(hPipe, ptr + total, len - total, &readBytes, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                if (!WaitOverlappedOrStop(ov.hEvent, stopEvent, kPipeIOTimeoutMs)) {
                    CancelIoEx(hPipe, &ov);
                    DWORD ignored = 0;
                    GetOverlappedResult(hPipe, &ov, &ignored, TRUE);
                    CloseHandle(ov.hEvent);
                    return false;
                }
                if (!GetOverlappedResult(hPipe, &ov, &readBytes, FALSE)) {
                    if (GetLastError() != ERROR_MORE_DATA) {
                        CloseHandle(ov.hEvent);
                        return false;
                    }
                }
            } else if (err != ERROR_MORE_DATA) {
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        if (readBytes == 0) {
            return false;
        }
        total += readBytes;
    }
    return true;
}

bool WriteExact(HANDLE hPipe, const void* src, DWORD len, HANDLE stopEvent) {
    auto* ptr = static_cast<const uint8_t*>(src);
    DWORD total = 0;
    while (total < len) {
        OVERLAPPED ov = {};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;
        DWORD written = 0;
        BOOL ok = WriteFile(hPipe, ptr + total, len - total, &written, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                if (!WaitOverlappedOrStop(ov.hEvent, stopEvent, kPipeIOTimeoutMs)) {
                    CancelIoEx(hPipe, &ov);
                    DWORD ignored = 0;
                    GetOverlappedResult(hPipe, &ov, &ignored, TRUE);
                    CloseHandle(ov.hEvent);
                    return false;
                }
                if (!GetOverlappedResult(hPipe, &ov, &written, FALSE)) {
                    CloseHandle(ov.hEvent);
                    return false;
                }
            } else {
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        if (written == 0) {
            return false;
        }
        total += written;
    }
    return true;
}

bool ReadT2CPString(HANDLE hPipe, std::wstring& out, HANDLE stopEvent) {
    uint32_t charCount = 0;
    if (!ReadExact(hPipe, &charCount, sizeof(charCount), stopEvent)) {
        return false;
    }
    if (charCount > 1024) {
        return false;
    }
    if (charCount == 0) {
        ScrubWString(out);
        return true;
    }
    out.resize(charCount);
    if (!ReadExact(hPipe, &out[0], charCount * static_cast<DWORD>(sizeof(wchar_t)), stopEvent)) {
        ScrubWString(out);
        return false;
    }
    return true;
}

bool CallBroker(uint16_t op, DWORD sessionId, uint16_t& outStatus, uint32_t& outTTL,
                std::wstring& outDomain, std::wstring& outUsername, std::wstring* outPassword,
                HANDLE stopEvent) {
    HANDLE hPipe = CreateFileW(
        kTier2UACPipeName,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        nullptr
    );
    if (hPipe == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (!VerifyPipeServerIsLocalSystem(hPipe)) {
        CloseHandle(hPipe);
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

    bool ok = WriteExact(hPipe, req, sizeof(req), stopEvent);
    uint8_t respHdr[12] = {};
    if (ok) {
        ok = ReadExact(hPipe, respHdr, sizeof(respHdr), stopEvent);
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
        ok = ReadT2CPString(hPipe, outDomain, stopEvent) && ReadT2CPString(hPipe, outUsername, stopEvent);
        if (ok) {
            if (outPassword != nullptr) {
                ok = ReadT2CPString(hPipe, *outPassword, stopEvent);
            } else {
                std::wstring discard;
                ok = ReadT2CPString(hPipe, discard, stopEvent);
                ScrubWString(discard);
            }
        }
    }

    CloseHandle(hPipe);
    return ok;
}

} // namespace

bool QueryBrokerStatus(DWORD sessionId, BrokerStatus& out, HANDLE stopEvent) {
    out = BrokerStatus{};
    uint16_t status = kT2CPStatusNone;
    uint32_t ttl = 0;
    if (!CallBroker(kT2CPOpPollStatus, sessionId, status, ttl, out.domain, out.username, nullptr, stopEvent)) {
        return false;
    }
    out.ready = (status == kT2CPStatusReady);
    out.denied = (status == kT2CPStatusDenied);
    out.ttlRemainingSeconds = ttl;
    return true;
}

bool ConsumeBrokerCredential(DWORD sessionId, BrokerCredential& out, HANDLE stopEvent) {
    out.Scrub();
    out.ready = false;
    out.denied = false;
    out.ttlRemainingSeconds = 0;
    uint16_t status = kT2CPStatusNone;
    uint32_t ttl = 0;
    if (!CallBroker(kT2CPOpConsumeCred, sessionId, status, ttl, out.domain, out.username, &out.password, stopEvent)) {
        out.Scrub();
        return false;
    }
    out.ready = (status == kT2CPStatusReady);
    out.denied = (status == kT2CPStatusDenied);
    out.ttlRemainingSeconds = ttl;
    return true;
}
