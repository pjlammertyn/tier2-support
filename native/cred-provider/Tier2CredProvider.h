#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <credentialprovider.h>
#include <wincred.h>
#include <ntsecapi.h>

#include <cstdint>

// CLSID: {8E6D2F94-4C3B-4A1E-9B7D-2F6C5E8A1D30}
// Must match UACCredProviderCLSID in internal/agent/uac_protocol.go.
// {8E6D2F94-4C3B-4A1E-9B7D-2F6C5E8A1D30}
static const GUID CLSID_Tier2CredProvider = {
    0x8e6d2f94, 0x4c3b, 0x4a1e, {0x9b, 0x7d, 0x2f, 0x6c, 0x5e, 0x8a, 0x1d, 0x30}
};

static constexpr wchar_t kTier2UACPipeName[] = L"\\\\.\\pipe\\Tier2SupportUACBroker";
static constexpr char kT2CPMagic[4] = {'T', '2', 'C', 'P'};
static constexpr uint16_t kT2CPVersion = 1;

static constexpr uint16_t kT2CPOpPollStatus = 1;
static constexpr uint16_t kT2CPOpConsumeCred = 2;

static constexpr uint16_t kT2CPStatusNone = 0;
static constexpr uint16_t kT2CPStatusReady = 1;
static constexpr uint16_t kT2CPStatusConsumed = 2;
static constexpr uint16_t kT2CPStatusDenied = 3;

void DllAddRef();
void DllRelease();
HRESULT Tier2Provider_CreateInstance(REFIID riid, void** ppv);
