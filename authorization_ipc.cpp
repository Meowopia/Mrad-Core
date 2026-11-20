#include "authorization_ipc.hpp"
#include <algorithm>

namespace nx {
namespace {
ULONGLONG createdAt(HANDLE process) {
    FILETIME created{},exited{},kernel{},user{};
    require(GetProcessTimes(process,&created,&exited,&kernel,&user)!=0,"authorization-parent-time");
    ULARGE_INTEGER value{};value.LowPart=created.dwLowDateTime;value.HighPart=created.dwHighDateTime;
    return value.QuadPart;
}
DWORD readU32(const unsigned char* p) {
    return static_cast<DWORD>(p[0])|(static_cast<DWORD>(p[1])<<8)|
        (static_cast<DWORD>(p[2])<<16)|(static_cast<DWORD>(p[3])<<24);
}
}

AuthorizationIpc::AuthorizationIpc(std::string profile) : profile_(std::move(profile)) {
    require(profile_==Profile || profile_=="cn-56.5.13.0","authorization-profile");
    input_=GetStdHandle(STD_INPUT_HANDLE);
    require(input_&&input_!=INVALID_HANDLE_VALUE&&GetFileType(input_)==FILE_TYPE_PIPE,"authorization-private-pipe-required");
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    require(static_cast<bool>(snapshot),"authorization-parent-snapshot");
    PROCESSENTRY32W entry{};entry.dwSize=sizeof entry;
    require(Process32FirstW(snapshot.h,&entry)!=0,"authorization-parent-snapshot");
    do {if(entry.th32ProcessID==GetCurrentProcessId()){parentPid_=entry.th32ParentProcessID;break;}}
    while(Process32NextW(snapshot.h,&entry));
    require(parentPid_!=0&&parentPid_!=GetCurrentProcessId(),"authorization-parent");
    parent_=Handle(OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,parentPid_));
    require(static_cast<bool>(parent_),"authorization-parent");
    require(createdAt(parent_.h)<=createdAt(GetCurrentProcess()),"authorization-parent-reused");
    ULONG pipeOwner=0;
    require(GetNamedPipeServerProcessId(input_,&pipeOwner)!=0&&pipeOwner==parentPid_,"authorization-pipe-owner");
    ensureConnected();
}

void AuthorizationIpc::ensureConnected() const {
    require(!failed_,"authorization-session-failed");
    require(WaitForSingleObject(parent_.h,0)==WAIT_TIMEOUT,"authorization-parent-closed");
    DWORD available=0;
    require(PeekNamedPipe(input_,nullptr,0,nullptr,&available,nullptr)!=0,"authorization-pipe-closed");
}

void AuthorizationIpc::readExact(void* output,DWORD length,ULONGLONG deadline) {
    auto bytes=static_cast<unsigned char*>(output);DWORD total=0;
    while(total<length) {
        ensureConnected();
        require(GetTickCount64()<deadline,"authorization-timeout");
        DWORD available=0;
        require(PeekNamedPipe(input_,nullptr,0,nullptr,&available,nullptr)!=0,"authorization-pipe-closed");
        if(!available){Sleep(5);continue;}
        DWORD got=0;
        require(ReadFile(input_,bytes+total,std::min(available,length-total),&got,nullptr)!=0&&got>0,"authorization-pipe-read");
        total+=got;
    }
}

GrantBuffer AuthorizationIpc::request(const Json& publicScope,const std::function<void(const Json&)>& emit,DWORD timeoutMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    require(!failed_,"authorization-session-failed");
    bool completed=false;
    struct Attempt {
        bool& completed;std::atomic<bool>& failed;
        ~Attempt(){if(!completed)failed=true;}
    } attempt{completed,failed_};
    require(timeoutMs>=100&&timeoutMs<=15000,"authorization-timeout-range");
    require(publicScope.is_object()&&publicScope.size()==5&&publicScope.contains("profile")&&
        publicScope.contains("server")&&publicScope.contains("channel")&&publicScope.contains("realm")&&
        publicScope.contains("release"),"authorization-scope");
    require(publicScope.at("profile")==profile_&&publicScope.at("realm")=="cn"&&
        publicScope.at("release").is_string(),"authorization-scope");
    const auto release=publicScope.at("release").get<std::string>();
    require(std::regex_match(release,std::regex("[A-Za-z0-9][A-Za-z0-9._-]{0,31}")),"authorization-scope");
    int server=integer(publicScope,"server"),channel=integer(publicScope,"channel");
    require(server>=1&&server<=255&&channel>=1&&channel<=255,"authorization-scope");
    if(requests_==0)scope_=publicScope;
    require(scope_==publicScope,"authorization-scope-changed");
    require(requests_<5,"authorization-request-limit");
    ensureConnected();DWORD available=0;
    require(PeekNamedPipe(input_,nullptr,0,nullptr,&available,nullptr)!=0,"authorization-pipe-closed");
    require(available==0,"authorization-unsolicited-response");
    std::array<unsigned char,16> nonce{};
    require(BCryptGenRandom(nullptr,nonce.data(),static_cast<ULONG>(nonce.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0,"authorization-random");
    std::string requestId;requestId.reserve(32);constexpr char hex[]="0123456789abcdef";
    for(auto b:nonce){requestId+=hex[b>>4];requestId+=hex[b&15];}
    const auto deadline=GetTickCount64()+timeoutMs;
    ++requests_;
    emit(Json{{"event","authorization-request"},{"protocol","mrad-core-auth-ipc-v1"},
        {"requestId",requestId},{"requestIndex",requests_},{"corePid",GetCurrentProcessId()},
        {"target",publicScope},{"operation","exchange"},{"timeoutMs",timeoutMs}});
    // Frame: MAC1 + 16-byte nonce + uint32le status + uint32le byte count + payload.
    std::array<unsigned char,28> header{};readExact(header.data(),static_cast<DWORD>(header.size()),deadline);
    require(std::equal(header.begin(),header.begin()+4,reinterpret_cast<const unsigned char*>("MAC1")),"authorization-frame-version");
    require(std::equal(nonce.begin(),nonce.end(),header.begin()+4),"authorization-request-mismatch");
    DWORD status=readU32(header.data()+20),length=readU32(header.data()+24);
    require(status<=2,"authorization-response-status");
    if(status!=0){require(length==0,"authorization-denial-payload");throw Failure(status==1?"authorization-cancelled":"authorization-denied");}
    require(length>0&&length<=16384,"authorization-grant-size");
    GrantBuffer grant;readExact(grant.bytes_.data(),length,deadline);grant.size_=length;
    require(std::all_of(grant.bytes_.begin(),grant.bytes_.begin()+length,[](unsigned char c){return c>=0x21&&c<=0x7e;}),"authorization-grant-format");
    ensureConnected();completed=true;return grant;
}
}
