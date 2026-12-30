#include "Tier2CredProvider.h"
#include "PipeClient.h"

#include <atomic>
#include <cstdio>
#include <string>

namespace {

enum Tier2FieldID {
    T2F_TITLE = 0,
    T2F_SUBTITLE = 1,
    T2F_SUBMIT = 2,
    T2F_NUM_FIELDS = 3
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR kFieldDescriptors[T2F_NUM_FIELDS] = {
    {T2F_TITLE, CPFT_LARGE_TEXT, const_cast<wchar_t*>(L"Title"), {}},
    {T2F_SUBTITLE, CPFT_SMALL_TEXT, const_cast<wchar_t*>(L"Account"), {}},
    {T2F_SUBMIT, CPFT_SUBMIT_BUTTON, const_cast<wchar_t*>(L"Elevate"), {}},
};

HRESULT DuplicateCoString(const std::wstring& s, wchar_t** ppOut) {
    if (!ppOut) return E_POINTER;
    size_t bytes = (s.size() + 1) * sizeof(wchar_t);
    auto* buf = static_cast<wchar_t*>(CoTaskMemAlloc(bytes));
    if (!buf) return E_OUTOFMEMORY;
    CopyMemory(buf, s.c_str(), bytes);
    *ppOut = buf;
    return S_OK;
}

std::wstring FormatQualifiedAccount(const std::wstring& domain, const std::wstring& user) {
    if (!domain.empty() && user.find(L'\\') == std::wstring::npos && user.find(L'@') == std::wstring::npos) {
        return domain + L"\\" + user;
    }
    return user;
}

} // namespace

class Tier2Credential final : public ICredentialProviderCredential {
public:
    Tier2Credential(std::wstring domain, std::wstring username, uint32_t ttlRemaining)
        : refCount_(1),
          domain_(std::move(domain)),
          username_(std::move(username)),
          ttlRemaining_(ttlRemaining) {
        DllAddRef();
    }

    ~Tier2Credential() {
        DllRelease();
    }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential) {
            *ppv = static_cast<ICredentialProviderCredential*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override {
        return static_cast<ULONG>(++refCount_);
    }

    IFACEMETHODIMP_(ULONG) Release() override {
        LONG count = --refCount_;
        if (count == 0) {
            delete this;
        }
        return static_cast<ULONG>(count);
    }

    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents*) override {
        return S_OK;
    }

    IFACEMETHODIMP UnAdvise() override {
        return S_OK;
    }

    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override {
        if (pbAutoLogon) *pbAutoLogon = FALSE;
        return S_OK;
    }

    IFACEMETHODIMP SetDeselected() override {
        return S_OK;
    }

    IFACEMETHODIMP GetFieldState(DWORD dwFieldID,
                                 CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                 CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override {
        if (!pcpfs || !pcpfis || dwFieldID >= T2F_NUM_FIELDS) {
            return E_INVALIDARG;
        }
        *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
        if (dwFieldID == T2F_TITLE) {
            *pcpfs = CPFS_DISPLAY_IN_BOTH;
        }
        *pcpfis = CPFIS_NONE;
        if (dwFieldID == T2F_SUBMIT) {
            *pcpfis = CPFIS_FOCUSED;
        }
        return S_OK;
    }

    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz) override {
        if (!ppwsz) return E_POINTER;
        switch (dwFieldID) {
        case T2F_TITLE:
            return DuplicateCoString(L"Tier2 Support PAM Elevation", ppwsz);
        case T2F_SUBTITLE: {
            std::wstring acct = FormatQualifiedAccount(domain_, username_);
            wchar_t msg[512] = {};
            _snwprintf_s(msg, _TRUNCATE, L"One-time elevation as %s (%us remaining)",
                         acct.c_str(), static_cast<unsigned>(ttlRemaining_));
            return DuplicateCoString(msg, ppwsz);
        }
        case T2F_SUBMIT:
            return DuplicateCoString(L"Elevate", ppwsz);
        default:
            return E_INVALIDARG;
        }
    }

    IFACEMETHODIMP GetBitmapValue(DWORD, HBITMAP* phbmp) override {
        if (phbmp) *phbmp = nullptr;
        return E_NOTIMPL;
    }

    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, LPWSTR*) override {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) override {
        if (!pdwAdjacentTo || dwFieldID != T2F_SUBMIT) {
            return E_INVALIDARG;
        }
        *pdwAdjacentTo = T2F_SUBTITLE;
        return S_OK;
    }

    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetStringValue(DWORD, LPCWSTR) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }

    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                                    LPWSTR* ppwszOptionalStatusText,
                                    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override {
        if (!pcpgsr || !pcpcs) return E_POINTER;
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        ZeroMemory(pcpcs, sizeof(*pcpcs));
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

        DWORD sessId = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &sessId);

        BrokerCredential cred;
        if (!ConsumeBrokerCredential(sessId, cred) || !cred.ready || cred.password.empty()) {
            if (ppwszOptionalStatusText) {
                DuplicateCoString(
                    L"Staged PAM credential expired or already consumed. Stage again from Tier2 Console.",
                    ppwszOptionalStatusText);
            }
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
            return S_OK;
        }

        std::wstring qualified = FormatQualifiedAccount(cred.domain, cred.username);
        DWORD authBufSize = 0;
        CredPackAuthenticationBufferW(
            CRED_PACK_PROTECTED_CREDENTIALS,
            const_cast<LPWSTR>(qualified.c_str()),
            const_cast<LPWSTR>(cred.password.c_str()),
            nullptr,
            &authBufSize);

        DWORD packFlags = CRED_PACK_PROTECTED_CREDENTIALS;
        if (authBufSize == 0) {
            CredPackAuthenticationBufferW(
                0,
                const_cast<LPWSTR>(qualified.c_str()),
                const_cast<LPWSTR>(cred.password.c_str()),
                nullptr,
                &authBufSize);
            packFlags = 0;
        }

        if (authBufSize == 0) {
            cred.Scrub();
            return E_FAIL;
        }

        auto* authBuf = static_cast<BYTE*>(CoTaskMemAlloc(authBufSize));
        if (!authBuf) {
            cred.Scrub();
            return E_OUTOFMEMORY;
        }

        BOOL packed = CredPackAuthenticationBufferW(
            packFlags,
            const_cast<LPWSTR>(qualified.c_str()),
            const_cast<LPWSTR>(cred.password.c_str()),
            authBuf,
            &authBufSize);
        cred.Scrub();
        if (!packed) {
            SecureZeroMemory(authBuf, authBufSize);
            CoTaskMemFree(authBuf);
            return E_FAIL;
        }

        ULONG authPackage = 0;
        HANDLE lsaHandle = nullptr;
        if (LsaConnectUntrusted(&lsaHandle) == 0) {
            LSA_STRING pkgName{};
            char pkg[] = NEGOSSP_NAME_A;
            pkgName.Buffer = pkg;
            pkgName.Length = static_cast<USHORT>(sizeof(pkg) - 1);
            pkgName.MaximumLength = static_cast<USHORT>(sizeof(pkg));
            LsaLookupAuthenticationPackage(lsaHandle, &pkgName, &authPackage);
            LsaDeregisterLogonProcess(lsaHandle);
        }

        pcpcs->ulAuthenticationPackage = authPackage;
        pcpcs->clsidCredentialProvider = CLSID_Tier2CredProvider;
        pcpcs->cbSerialization = authBufSize;
        pcpcs->rgbSerialization = authBuf;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        return S_OK;
    }

    IFACEMETHODIMP ReportResult(NTSTATUS, NTSTATUS, LPWSTR*, CREDENTIAL_PROVIDER_STATUS_ICON*) override {
        return S_OK;
    }

private:
    std::atomic<LONG> refCount_;
    std::wstring domain_;
    std::wstring username_;
    uint32_t ttlRemaining_;
};

class Tier2Provider final : public ICredentialProvider {
public:
    Tier2Provider()
        : refCount_(1),
          usage_(CPUS_INVALID),
          events_(nullptr),
          adviseCtx_(0),
          pollThread_(nullptr),
          stopEvent_(nullptr),
          lastReady_(false) {
        InitializeCriticalSection(&cs_);
        DllAddRef();
    }

    ~Tier2Provider() {
        StopPolling();
        EnterCriticalSection(&cs_);
        if (events_) {
            events_->Release();
            events_ = nullptr;
        }
        LeaveCriticalSection(&cs_);
        DeleteCriticalSection(&cs_);
        DllRelease();
    }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override {
        return static_cast<ULONG>(++refCount_);
    }

    IFACEMETHODIMP_(ULONG) Release() override {
        LONG count = --refCount_;
        if (count == 0) {
            delete this;
        }
        return static_cast<ULONG>(count);
    }

    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override {
        // Strictly scope to CPUS_CREDUI (UAC elevation prompts) so logon/lock screens are untouched.
        if (cpus != CPUS_CREDUI) {
            return E_NOTIMPL;
        }
        usage_ = cpus;
        return S_OK;
    }

    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override {
        return S_OK;
    }

    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override {
        StopPolling();
        EnterCriticalSection(&cs_);
        if (events_) {
            events_->Release();
            events_ = nullptr;
        }
        events_ = pcpe;
        bool shouldStart = false;
        if (events_) {
            events_->AddRef();
            adviseCtx_ = upAdviseContext;
            shouldStart = true;
        }
        LeaveCriticalSection(&cs_);
        if (shouldStart) {
            StartPolling();
        }
        return S_OK;
    }

    IFACEMETHODIMP UnAdvise() override {
        StopPolling();
        EnterCriticalSection(&cs_);
        if (events_) {
            events_->Release();
            events_ = nullptr;
        }
        adviseCtx_ = 0;
        LeaveCriticalSection(&cs_);
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override {
        if (!pdwCount) return E_POINTER;
        *pdwCount = T2F_NUM_FIELDS;
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override {
        if (!ppcpfd || dwIndex >= T2F_NUM_FIELDS) {
            return E_INVALIDARG;
        }
        auto* desc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
            CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!desc) return E_OUTOFMEMORY;
        *desc = kFieldDescriptors[dwIndex];
        desc->pszLabel = nullptr;
        DuplicateCoString(kFieldDescriptors[dwIndex].pszLabel, &desc->pszLabel);
        *ppcpfd = desc;
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override {
        if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) {
            return E_POINTER;
        }
        *pdwCount = 0;
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;

        if (usage_ != CPUS_CREDUI) {
            return S_OK;
        }

        DWORD sessId = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &sessId);

        BrokerStatus st;
        if (QueryBrokerStatus(sessId, st) && st.ready) {
            cachedStatus_ = st;
            lastReady_.store(true, std::memory_order_release);
            *pdwCount = 1;
            *pdwDefault = 0;
        } else {
            cachedStatus_ = BrokerStatus{};
            lastReady_.store(false, std::memory_order_release);
        }
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override {
        if (!ppcpc || dwIndex != 0 || !lastReady_.load(std::memory_order_acquire)) {
            return E_INVALIDARG;
        }
        *ppcpc = new (std::nothrow) Tier2Credential(
            cachedStatus_.domain, cachedStatus_.username, cachedStatus_.ttlRemainingSeconds);
        return *ppcpc ? S_OK : E_OUTOFMEMORY;
    }

private:
    static DWORD WINAPI PollThreadProc(LPVOID param) {
        auto* self = static_cast<Tier2Provider*>(param);
        DWORD sessId = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &sessId);
        while (WaitForSingleObject(self->stopEvent_, 1000) == WAIT_TIMEOUT) {
            BrokerStatus st;
            bool nowReady = QueryBrokerStatus(sessId, st) && st.ready;
            if (nowReady != self->lastReady_.load(std::memory_order_acquire)) {
                ICredentialProviderEvents* ev = nullptr;
                UINT_PTR ctx = 0;
                EnterCriticalSection(&self->cs_);
                if (self->events_) {
                    ev = self->events_;
                    ev->AddRef();
                    ctx = self->adviseCtx_;
                }
                LeaveCriticalSection(&self->cs_);
                if (ev) {
                    ev->CredentialsChanged(ctx);
                    ev->Release();
                }
            }
        }
        self->Release();
        return 0;
    }

    void StartPolling() {
        stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (stopEvent_) {
            AddRef();
            pollThread_ = CreateThread(nullptr, 0, PollThreadProc, this, 0, nullptr);
            if (!pollThread_) {
                Release();
            }
        }
    }

    void StopPolling() {
        if (stopEvent_) {
            SetEvent(stopEvent_);
        }
        if (pollThread_) {
            WaitForSingleObject(pollThread_, 2000);
            CloseHandle(pollThread_);
            pollThread_ = nullptr;
        }
        if (stopEvent_) {
            CloseHandle(stopEvent_);
            stopEvent_ = nullptr;
        }
    }

    std::atomic<LONG> refCount_;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO usage_;
    CRITICAL_SECTION cs_;
    ICredentialProviderEvents* events_;
    UINT_PTR adviseCtx_;
    HANDLE pollThread_;
    HANDLE stopEvent_;
    BrokerStatus cachedStatus_;
    std::atomic<bool> lastReady_;
};

HRESULT Tier2Provider_CreateInstance(REFIID riid, void** ppv) {
    auto* prov = new (std::nothrow) Tier2Provider();
    if (!prov) return E_OUTOFMEMORY;
    HRESULT hr = prov->QueryInterface(riid, ppv);
    prov->Release();
    return hr;
}
