#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <psapi.h>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <regex>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <stdexcept>
#include <limits>
#include "vendor/json.hpp"
namespace nx {
static_assert(sizeof(void*)==8,"The native external runner requires x64.");
namespace fs=std::filesystem;
using Json=nlohmann::json;
struct Failure:std::exception {std::string code;explicit Failure(std::string x):code(std::move(x)){} const char* what()const noexcept override{return code.c_str();}};
inline void require(bool b,const char* code){if(!b)throw Failure(code);}
struct Handle {
 HANDLE h=nullptr;Handle()=default;explicit Handle(HANDLE x):h(x){}
 ~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
 Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
 Handle(Handle&& o)noexcept:h(o.h){o.h=nullptr;}
 Handle& operator=(Handle&& o)noexcept{if(this!=&o){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);h=o.h;o.h=nullptr;}return *this;}
 explicit operator bool()const{return h&&h!=INVALID_HANDLE_VALUE;}
};
inline constexpr const char* Profile="cn-56.4.15.0";
inline constexpr const char* ClientVariant="experience12";
inline constexpr const char* SourceClientHash="18ec68432acefa9779b0c12c6c5a01c6f6df4a17c459c593a9f6faefa06e9717";
inline constexpr const char* ClientHash="904566b71c6d5424c18ea4f62afe292bcbc29bb61432c7f081963b1b5465d882";
inline constexpr const char* EntryHash="44b9deb69d63f34e50327cf73bff0976e025ccfb43a82589a73776f19b5e9af7";
inline constexpr const char* CarrierHash="aa0c83c9248f162838ae61344c6a29b9ac6052dab87ba453a3f0d0c3aa1504d8";
std::wstring wide(const std::string&);std::string utf8(const std::wstring&);
std::string read(const fs::path&,size_t maximum=262144);Json parse(const std::string&);Json load(const fs::path&);
void save(const fs::path&,const Json&);void noLinks(const fs::path&);bool inside(const fs::path&,const fs::path&);
std::string sha256(const fs::path&);std::string randomHex();double now();double timestamp(const Json&);
int integer(const Json&,const char*);void target(const Json&,int&,int&,int&);
std::wstring quote(const std::wstring&);std::wstring compatibilityArgument(const std::wstring&);Json preflight(const fs::path&,const fs::path&);
struct Contract {fs::path file,fixture,bearerFile;Json value;int server=0,channel=0,port=0,channelPort=7001;bool skipExchange=false;std::string host,bearer,identity;
 ~Contract(){if(!bearer.empty())SecureZeroMemory(bearer.data(),bearer.size());}
 void validate(const fs::path&,int);Json exchange();};
struct Logger {fs::path directory;std::mutex mutex;std::ofstream stream;explicit Logger(const fs::path&);void event(const char*,Json fields=Json::object());};
struct Child {Handle process,thread,input,output;DWORD pid=0;void start(const fs::path&,const std::vector<std::wstring>&,const fs::path&,HANDLE job);Json line(DWORD);void command(const char*);bool running()const;void close();~Child();};
Handle makeJob();void gameIdle();void attach(DWORD,const fs::path&,const std::wstring&);
struct Broker {Contract& contract;Logger& log;DWORD pid;std::wstring name;std::atomic<bool> stop{false},failed{false};std::atomic<int> delivered{0};std::thread worker;
 std::atomic<bool> ready{false};Broker(Contract&,Logger&,DWORD);~Broker();void start();void run();};
Json sExchange(int,const Json&);
Json httpsExchange(const std::wstring& host,int port,const std::wstring& path,const Json& body);
int run(const fs::path&,const fs::path&,Contract&,int);int entryCheck(const fs::path&,const fs::path&);int transportCheck(const fs::path&,Contract&);int pipeSelfTest();void selfTest();
}
