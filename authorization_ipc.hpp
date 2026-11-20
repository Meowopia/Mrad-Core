#pragma once
#include "native.hpp"
#include <array>
#include <functional>
#include <string_view>

namespace nx {
// Opaque signed grants are owned by fixed-size, noncopyable storage. The IPC
// transport does not authenticate a grant; the authoritative exchange must do so.
class GrantBuffer {
    std::array<char,16384> bytes_{};
    size_t size_=0;
    friend class AuthorizationIpc;
public:
    GrantBuffer()=default;
    GrantBuffer(const GrantBuffer&)=delete;
    GrantBuffer& operator=(const GrantBuffer&)=delete;
    GrantBuffer(GrantBuffer&& other) noexcept : bytes_(other.bytes_),size_(other.size_) {
        SecureZeroMemory(other.bytes_.data(),other.bytes_.size());other.size_=0;
    }
    ~GrantBuffer(){SecureZeroMemory(bytes_.data(),bytes_.size());size_=0;}
    std::string_view view() const {return {bytes_.data(),size_};}
};

// Draft transport, independently tested before normal production entry wiring.
// A private inherited stdin pipe is bound to the actual creating parent process.
class AuthorizationIpc {
    const std::string profile_;
    HANDLE input_=INVALID_HANDLE_VALUE;
    Handle parent_;
    DWORD parentPid_=0;
    std::mutex mutex_;
    unsigned requests_=0;
    Json scope_;
    std::atomic<bool> failed_{false};
    void readExact(void*,DWORD,ULONGLONG);
public:
    explicit AuthorizationIpc(std::string profile=Profile);
    void ensureConnected() const;
    GrantBuffer request(const Json& publicScope,const std::function<void(const Json&)>& emit,
                        DWORD timeoutMs=8000);
};
}
