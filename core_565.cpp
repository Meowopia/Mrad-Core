#include "authorization_ipc.hpp"
#include <iostream>
#include <optional>

using namespace nx;
namespace {
constexpr char profile[] = "cn-56.5.13.0";
struct Pin { const char* name; uintmax_t size; const char* digest; };
constexpr Pin files[] = {
    {"DNF.exe", 281582200, SourceClientHash},
    {"Script.pvf", 852310400, "a2fcd5144f495e04eefa0babb487bd66f59260a2126c2a4df0b9d58fc2392c09"},
    {"sk.dat", 2944, "acced622601003e2068a354a5ff16deb90f9965059c3a0c589890c656cfba5b0"},
    {"dstr.dat", 1979776, "2f3e9352190fc9a602dc999efeddfb357c02fe580a7938fa6ab1880dae8722f0"}
};

void checkInstall(const fs::path& directory) {
    require(directory.is_absolute(),"resources-path");
    noLinks(directory);
    Json missing=Json::array();
    bool clientOk=false;
    for (const auto& file : files) {
        auto path=directory/file.name;
        noLinks(path);
        bool matches=fs::is_regular_file(path) && fs::file_size(path)==file.size && sha256(path)==file.digest;
        if (std::string_view(file.name)=="DNF.exe") clientOk=matches;
        else if (!matches) missing.push_back(file.name);
    }
    auto packs=directory/L"ImagePacks2";
    noLinks(packs);
    size_t count=0;
    if (fs::is_directory(packs)) {
        for (const auto& entry : fs::directory_iterator(packs)) {
            if (_wcsicmp(entry.path().extension().c_str(),L".npk")==0) {
                noLinks(entry.path());
                if (entry.is_regular_file()) ++count;
            }
        }
    }
    if (count<16767) missing.push_back("ImagePacks2");
    bool ready=clientOk && missing.empty();
    std::cout<<Json{{"event","preflight"},{"profile",profile},{"ready",ready},
        {"launcherConfigurationAccepted",true},{"sourceClientVerified",clientOk},
        {"resourceFilesVerified",missing.empty()},{"failedResourceFiles",missing},
        {"npkFiles",count},{"gameStarted",false}}.dump()<<std::endl;
    require(ready,"external-preflight");
}

struct ExchangeEndpoint {
    std::wstring host;
    int port;
    std::wstring path;
    bool secure;
};

struct ExchangeConfig {
    std::string url;
    ExchangeEndpoint endpoint;
    Json scope;
};

ExchangeEndpoint parseEndpoint(const std::string& url) {
    require(url.size()<=2048,"exchange-endpoint");
    static const std::regex local(R"(^http://127\.0\.0\.1:([1-9][0-9]{0,4})/api/s/session/exchange$)");
    static const std::regex https(
        R"(^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9._~/-]*)$)");
    std::smatch match;
    if (std::regex_match(url,match,local)) {
        int port=std::stoi(match[1].str());
        require(port<=65535,"exchange-port");
        return {L"127.0.0.1",port,L"/api/s/session/exchange",false};
    }
    require(std::regex_match(url,match,https) && match[1].length()<=253,"exchange-endpoint");
    int port=match[2].matched?std::stoi(match[2].str()):443;
    require(port<=65535,"exchange-port");
    auto path=match[3].str();
    require(path.find("//")==std::string::npos &&
        !std::regex_search(path,std::regex(R"(/\.{1,2}(?:/|$))")),"exchange-endpoint");
    return {wide(match[1].str()),port,wide(path),true};
}

ExchangeConfig parseExchangeConfig(const Json& config) {
    require(config.is_object() && config.size()==5,"launcher-config-target");
    const auto& server=config.at("server");
    require(server.is_object() && server.size()==1 && server.contains("endpoint"),"exchange-endpoint");
    auto url=server.at("endpoint").get<std::string>();
    auto endpoint=parseEndpoint(url);
    auto scope=config.at("target");
    require(scope.is_object() && scope.size()==4 && scope.contains("realm") &&
        scope.contains("server") && scope.contains("channel") && scope.contains("release") &&
        scope.at("realm")=="cn" && scope.at("release").is_string(),"launcher-config-target");
    static const std::regex release(R"(^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$)");
    require(std::regex_match(scope.at("release").get_ref<const std::string&>(),release),"launcher-config-target");
    for (auto key : {"server","channel"}) {
        const auto value=integer(scope,key);
        require(value>=1 && value<=255,"launcher-config-target");
    }
    scope["profile"]=profile;
    return {std::move(url),std::move(endpoint),std::move(scope)};
}

void exchange(const ExchangeConfig& config) {
    const auto& endpoint=config.endpoint;
    const auto& scope=config.scope;
    AuthorizationIpc ipc(profile);
    auto grant=ipc.request(scope,[&](Json event){
        if (endpoint.secure) event["exchangeEndpoint"]=config.url;
        std::cout<<event.dump()<<std::endl;
    });
    Json request{{"grant",std::string(grant.view())},{"server",scope.at("server")},
        {"channel",scope.at("channel")},{"profile",profile}};
    struct RequestGrant {
        std::string& value;
        ~RequestGrant(){SecureZeroMemory(value.data(),value.size());}
    } requestGrant{request.at("grant").get_ref<std::string&>()};
    auto answer=endpoint.secure
        ? httpsExchange(endpoint.host,endpoint.port,endpoint.path,request)
        : sExchange(endpoint.port,request);
    require(answer.at("profile")==profile && integer(answer,"server")==integer(scope,"server") &&
        integer(answer,"channel")==integer(scope,"channel"),"exchange-target");
    const auto& identity=answer.at("startupIdentity").get_ref<const std::string&>();
    require(std::regex_match(identity,std::regex("[1-9][0-9]{0,19}")),"exchange-identity");
    require(answer.at("expiresAt").is_number_integer() && answer.at("expiresAt").get<int64_t>()>static_cast<int64_t>(now()),"exchange-expired");
    auto channelHost=answer.at("channelHost").get<std::string>();
    require(endpoint.secure
        ? channelHost.size()<=253 && std::regex_match(channelHost,std::regex("[A-Za-z0-9][A-Za-z0-9.-]*"))
        : channelHost=="127.0.0.1","exchange-host");
    for (auto key : {"channelPort","gamePort"}) {
        int value=integer(answer,key);
        require(value>=1 && value<=65535,"exchange-port");
    }
    std::cout<<Json{{"event","exchange-accepted"},{"profile",profile},{"server",scope.at("server")},
        {"channel",scope.at("channel")},{"gameStarted",false}}.dump()<<std::endl;
}
}

int wmain(int argc,wchar_t** argv) {
    try {
        require((argc==3 || argc==4) && std::wstring_view(argv[1])==L"--launcher-config","argument");
        auto mode=argc==4 ? std::wstring_view(argv[3]) : std::wstring_view{};
        require(mode.empty() || mode==L"--check" || mode==L"--exchange-dry-run","argument");
        auto config=load(fs::path(argv[2]));
        require(config.at("profile")==profile,"launcher-config-profile");
        auto schema=integer(config,"schemaVersion");
        require(schema==1 || schema==2,"launcher-config-version");
        auto exchangeConfig=schema==2
            ? std::optional<ExchangeConfig>(parseExchangeConfig(config)) : std::nullopt;
        checkInstall(fs::path(wide(config.at("resourcesDirectory").get<std::string>())));
        if (mode==L"--check") return 0;
        require(mode==L"--exchange-dry-run","client-session-entry-unavailable");
        require(exchangeConfig.has_value(),"launcher-config-target");
        exchange(*exchangeConfig);
        return 0;
    } catch (const std::exception& e) {
        auto failure=dynamic_cast<const Failure*>(&e);
        std::cout<<Json{{"event","launch-failed"},{"code",failure?failure->code:"invalid-config-or-response"}}.dump()<<std::endl;
        return 2;
    }
}
