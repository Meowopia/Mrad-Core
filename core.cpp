#include "native.hpp"
#include <iostream>
#include <algorithm>
#include <iomanip>
namespace nx {
std::wstring compatibilityArgument(const std::wstring& s){
    // All game fields are fixed literals or validated IPv4/decimal strings.
    // Preserve the previously verified list2cmdline representation exactly.
    require(s.find(L'"')==std::wstring::npos,"game-argument-quote");
    return s.empty()||s.find_first_of(L" \t")!=std::wstring::npos?quote(s):s;
}
std::wstring wide(const std::string& s){if(s.empty())return {};int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0);require(n>0,"utf8");std::wstring r(n,0);require(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),r.data(),n)==n,"utf8");return r;}
std::string utf8(const std::wstring& s){if(s.empty())return {};int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);require(n>0,"unicode");std::string r(n,0);require(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),r.data(),n,nullptr,nullptr)==n,"unicode");return r;}
std::string read(const fs::path& p,size_t maximum){std::ifstream f(p,std::ios::binary);require(f.good(),"file-read");std::string r;char b[4096];while(f){f.read(b,sizeof b);auto n=f.gcount();require(r.size()+static_cast<size_t>(n)<=maximum,"file-size");r.append(b,static_cast<size_t>(n));}require(f.eof(),"file-read");return r;}
Json parse(const std::string& s){std::vector<std::set<std::string>> keys;return Json::parse(s,[&](int depth,Json::parse_event_t ev,Json& v){require(depth<=32,"json-depth");if(ev==Json::parse_event_t::object_start)keys.emplace_back();else if(ev==Json::parse_event_t::key){require(!keys.empty()&&keys.back().insert(v.get<std::string>()).second,"json-duplicate");}else if(ev==Json::parse_event_t::object_end){require(!keys.empty(),"json-object");keys.pop_back();}return true;});}
Json load(const fs::path& p){noLinks(p);return parse(read(p));}
void save(const fs::path& p,const Json& j){std::ofstream f(p,std::ios::binary|std::ios::trunc);require(f.good(),"log-open");f<<j.dump(2);require(f.good(),"log-write");}
void noLinks(const fs::path& input){auto p=fs::absolute(input).lexically_normal();for(auto q=p;!q.empty();q=q.parent_path()){DWORD a=GetFileAttributesW(q.c_str());require(a!=INVALID_FILE_ATTRIBUTES,"path-missing");require(!(a&FILE_ATTRIBUTE_REPARSE_POINT),"path-alias");if(q==q.parent_path())break;}}
bool inside(const fs::path& child,const fs::path& parent){auto c=fs::absolute(child).lexically_normal().wstring(),p=fs::absolute(parent).lexically_normal().wstring();std::transform(c.begin(),c.end(),c.begin(),towlower);std::transform(p.begin(),p.end(),p.begin(),towlower);if(c==p)return true;if(p.back()!=L'\\')p+=L'\\';return c.rfind(p,0)==0;}
std::string sha256(const fs::path& p){noLinks(p);BCRYPT_ALG_HANDLE alg=nullptr;BCRYPT_HASH_HANDLE hash=nullptr;require(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0,"hash-provider");try{DWORD size=0,n=0;require(BCryptGetProperty(alg,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&size),sizeof size,&n,0)>=0,"hash-property");std::vector<unsigned char> object(size);require(BCryptCreateHash(alg,&hash,object.data(),size,nullptr,0,0)>=0,"hash-create");std::ifstream f(p,std::ios::binary);require(f.good(),"hash-file");std::vector<char> buffer(1024*1024);while(f){f.read(buffer.data(),buffer.size());auto got=f.gcount();if(got)require(BCryptHashData(hash,reinterpret_cast<PUCHAR>(buffer.data()),static_cast<ULONG>(got),0)>=0,"hash-data");}require(f.eof(),"hash-read");unsigned char bytes[32];require(BCryptFinishHash(hash,bytes,sizeof bytes,0)>=0,"hash-finish");BCryptDestroyHash(hash);hash=nullptr;BCryptCloseAlgorithmProvider(alg,0);alg=nullptr;std::string r;const char* hex="0123456789abcdef";for(auto x:bytes){r+=hex[x>>4];r+=hex[x&15];}return r;}catch(...){if(hash)BCryptDestroyHash(hash);if(alg)BCryptCloseAlgorithmProvider(alg,0);throw;}}
std::string randomHex(){unsigned char b[16];require(BCryptGenRandom(nullptr,b,sizeof b,BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0,"random");std::string r;const char* x="0123456789abcdef";for(auto c:b){r+=x[c>>4];r+=x[c&15];}return r;}
double now(){FILETIME f;GetSystemTimeAsFileTime(&f);ULARGE_INTEGER u;u.LowPart=f.dwLowDateTime;u.HighPart=f.dwHighDateTime;return static_cast<double>(u.QuadPart)/10000000.0-11644473600.0;}
double timestamp(const Json& j){if(j.is_number()){double v=j.get<double>();require(v>1000000000&&v<10000000000,"timestamp-range");return v;}require(j.is_string(),"timestamp-type");std::smatch m;auto s=j.get<std::string>();require(std::regex_match(s,m,std::regex(R"((\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?(?:Z|\+00:00))")),"timestamp-format");SYSTEMTIME t{};t.wYear=static_cast<WORD>(std::stoi(m[1]));t.wMonth=static_cast<WORD>(std::stoi(m[2]));t.wDay=static_cast<WORD>(std::stoi(m[3]));t.wHour=static_cast<WORD>(std::stoi(m[4]));t.wMinute=static_cast<WORD>(std::stoi(m[5]));t.wSecond=static_cast<WORD>(std::stoi(m[6]));if(m[7].matched)t.wMilliseconds=static_cast<WORD>(std::stoi((m[7].str()+"000").substr(0,3)));FILETIME f;require(SystemTimeToFileTime(&t,&f)!=0,"timestamp-value");ULARGE_INTEGER u;u.LowPart=f.dwLowDateTime;u.HighPart=f.dwHighDateTime;return static_cast<double>(u.QuadPart)/10000000.0-11644473600.0;}
int integer(const Json& j,const char* key){
 require(j.contains(key)&&j[key].is_number_integer(),"integer-field");
 const auto& value=j[key];
 if(value.is_number_unsigned()){
  require(value.get<uint64_t>()<=static_cast<uint64_t>(std::numeric_limits<int>::max()),"integer-range");
 }else{
  auto number=value.get<int64_t>();
  require(number>=std::numeric_limits<int>::min()&&number<=std::numeric_limits<int>::max(),"integer-range");
 }
 return value.get<int>();
}
void target(const Json& j,int& server,int& channel,int& port){server=integer(j,"server");channel=integer(j,"channel");port=integer(j,"gamePort");require((server==37&&channel==35&&port==10554)||(server==10&&channel==1&&port==10011),"target");}
std::wstring quote(const std::wstring& s){std::wstring r=L"\"";size_t slash=0;for(auto c:s){if(c==L'\\'){++slash;continue;}r.append(slash*(c==L'\"'?2:1),L'\\');slash=0;if(c==L'\"')r+=L'\\';r+=c;}r.append(slash*2,L'\\');return r+L'\"';}
Json preflight(const fs::path& root,const fs::path& resources){noLinks(root);noLinks(resources);auto m=load(root/L"release-manifest.json");require(m.at("profile")==Profile,"package-profile");require(m.value("clientVariant","")==ClientVariant,"package-client-variant");Json bad=Json::array(),rbad=Json::array();std::map<std::wstring,std::string> hashes;auto hash=[&](const fs::path& p){auto key=fs::absolute(p).lexically_normal().wstring();auto i=hashes.find(key);if(i!=hashes.end())return i->second;return hashes.emplace(key,sha256(p)).first->second;};auto verify=[&](const Json& list,const fs::path& base,Json& failures){require(list.is_array()&&list.size()<=256,"manifest-list");for(auto& row:list){auto name=wide(row.at("name").get<std::string>());fs::path p=base/name;require(!fs::path(name).is_absolute()&&inside(p,base)&&p.lexically_normal()!=base.lexically_normal(),"manifest-path");if(!fs::is_regular_file(p)||fs::file_size(p)!=row.at("size").get<uint64_t>()||hash(p)!=row.at("sha256").get<std::string>())failures.push_back(row["name"]);}};verify(m.at("files"),root,bad);verify(m.at("resources"),resources,rbad);require(hash(root/L"DNF.exe")==ClientHash,"client-fingerprint");require(hash(root/L"adapter/entry-host.exe")==EntryHash,"entry-fingerprint");require(hash(root/L"adapter/late-carrier.dll")==CarrierHash,"carrier-fingerprint");size_t npks=0;for(auto& e:fs::directory_iterator(resources/L"ImagePacks2")){auto ext=e.path().extension().wstring();std::transform(ext.begin(),ext.end(),ext.begin(),towlower);if(ext==L".npk"&&e.is_regular_file())++npks;}if(npks<m.at("minimumNpkCount").get<size_t>())rbad.push_back("ImagePacks2");bool separate=!inside(root,resources)&&!inside(resources,root);auto markerPath=resources.parent_path()/L"resource-copy.verified.json";auto marker=fs::is_regular_file(markerPath)?load(markerPath):Json::object();bool selectedInstall=fs::is_regular_file(resources/L"DNF.exe")&&hash(resources/L"DNF.exe")==SourceClientHash;bool matching=marker.value("profile","")==Profile&&fs::path(wide(marker.value("resourceDirectory",""))).lexically_normal()==resources.lexically_normal();bool relocated=selectedInstall||(matching&&marker.value("pointedAtRelocatedOfficialInstall",false));bool isolated=matching&&!relocated&&marker.value("independentCopy",false)&&!marker.value("sourceUsedAsWorkingDirectory",true);return Json{{"ready",bad.empty()&&rbad.empty()&&separate&&(isolated||relocated)&&selectedInstall},{"profile",Profile},{"clientVariant",ClientVariant},{"clientSha256",ClientHash},{"sourceClientVerified",selectedInstall},{"implementation","native-cpp"},{"pythonRequired",false},{"packageFilesVerified",bad.empty()},{"resourceFilesVerified",rbad.empty()},{"externalDirectorySeparate",separate},{"isolatedResourceCopy",isolated},{"resourceMode",relocated?"user-relocated-install":"independent-copy"},{"npkFiles",npks},{"failedPackageFiles",bad},{"failedResourceFiles",rbad}};}
void Contract::validate(const fs::path& p,int seconds){file=fs::absolute(p).lexically_normal();noLinks(file);fixture=file.parent_path();value=load(file);require(integer(value,"schemaVersion")==1&&value.at("environment")=="Dev"&&value.at("fixtureOnly")==true,"fixture-contract");require(value.at("profile")==Profile,"profile");target(value,server,channel,port);require(timestamp(value.at("expiresAtUtc"))>now()+seconds+15&&!fs::exists(fixture/L"closed.safe.json"),"host-expired");auto r=load(fixture/L"ready.safe.json");for(auto key:{"ready","fullComposition","onlineExchangeVerified","replayRejected"})require(r.at(key)==true,"host-not-ready");require(value.at("grantEndpoint")=="http://127.0.0.1:17845/dev/grant"&&value.at("exchangeEndpoint")=="http://127.0.0.1:7000/api/cn/session/exchange","endpoint");host=value.at("channelHost").get<std::string>();require((host=="127.0.0.1"||host=="127.0.0.2")&&integer(value,"channelPort")==7001,"channel-endpoint");bearerFile=fs::absolute(fs::path(wide(value.at("bearerFile").get<std::string>()))).lexically_normal();require(inside(bearerFile,fixture.parent_path()/L"Config/joint-roles"),"bearer-location");noLinks(bearerFile);bearer=read(bearerFile,128);while(!bearer.empty()&&isspace(static_cast<unsigned char>(bearer.back())))bearer.pop_back();require(std::regex_match(bearer,std::regex("[A-Fa-f0-9]{64}")),"bearer-format");}
struct Http {HINTERNET h;explicit Http(HINTERNET x):h(x){require(h!=nullptr,"http-handle");}~Http(){WinHttpCloseHandle(h);}Http(const Http&)=delete;};
template<class String>
struct WipedString {
    String value;
    ~WipedString(){SecureZeroMemory(value.data(),value.size()*sizeof(typename String::value_type));}
};

static void checkHttpResult(BOOL ok,const char* code){
    if(ok)return;
    throw Failure(GetLastError()==ERROR_WINHTTP_SECURE_FAILURE?"http-tls-certificate":code);
}

static Json post(INTERNET_PORT port,const wchar_t* path,const Json* body,const std::string* bearer,
                 const wchar_t* host=L"127.0.0.1",bool secure=false){
    Http session(WinHttpOpen(L"MradNative/26.1",WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0));
    require(WinHttpSetTimeouts(session.h,2000,2000,2000,2000)!=0,"http-timeout");
    Http connection(WinHttpConnect(session.h,host,port,0));
    // HTTPS uses the Windows TLS chain, time and host checks.
    Http request(WinHttpOpenRequest(connection.h,L"POST",path,nullptr,WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,secure?WINHTTP_FLAG_SECURE:0));
    DWORD disabled=WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION;
    require(WinHttpSetOption(request.h,WINHTTP_OPTION_DISABLE_FEATURE,&disabled,sizeof disabled)!=0,"http-options");
    WipedString<std::wstring> headers{L"Content-Type: application/json\r\nCache-Control: no-store\r\n"};
    if(bearer)headers.value+=L"Authorization: Bearer "+wide(*bearer)+L"\r\n";
    WipedString<std::string> data{body?body->dump():std::string()};
    checkHttpResult(WinHttpSendRequest(request.h,headers.value.c_str(),static_cast<DWORD>(headers.value.size()),
        data.value.empty()?WINHTTP_NO_REQUEST_DATA:data.value.data(),static_cast<DWORD>(data.value.size()),
        static_cast<DWORD>(data.value.size()),0),"http-send");
    checkHttpResult(WinHttpReceiveResponse(request.h,nullptr),"http-receive");
    DWORD status=0,size=sizeof status;
    require(WinHttpQueryHeaders(request.h,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX,&status,&size,WINHTTP_NO_HEADER_INDEX)!=0,"http-status");
    require(status<300||status>=400,"http-redirect");
    require(status==200,"http-status");
    WipedString<std::string> raw, chunk{std::string(4096,'\0')};
    for(;;){
        DWORD got=0;
        require(WinHttpReadData(request.h,chunk.value.data(),static_cast<DWORD>(chunk.value.size()),&got)!=0,"http-read");
        if(!got)break;
        require(raw.value.size()+got<=65536,"http-size");
        raw.value.append(chunk.value.data(),got);
    }
    auto result=parse(raw.value);
    require(result.is_object(),"http-json");
    return result;
}
Json Contract::exchange(){auto g=post(17845,L"/dev/grant",nullptr,&bearer);require(g.at("profile")==Profile&&integer(g,"server")==server&&integer(g,"channel")==channel,"grant-scope");Json body{{"grant",g.at("grant")},{"server",server},{"channel",channel}};auto x=post(7000,L"/api/cn/session/exchange",&body,nullptr);int s,c,p;target(x,s,c,p);require(x.at("ok")==true&&x.at("profile")==Profile&&s==server&&c==channel&&p==port&&x.at("channelHost")==host&&integer(x,"channelPort")==7001,"exchange-scope");return x;}
Logger::Logger(const fs::path& root){directory=root/L"logs"/wide("native-"+randomHex());fs::create_directories(directory);stream.open(directory/L"events.safe.jsonl",std::ios::binary);require(stream.good(),"log-open");}
void Logger::event(const char* kind,Json fields){std::lock_guard<std::mutex> lock(mutex);fields["time"]=now();fields["event"]=kind;auto s=fields.dump();stream<<s<<'\n';stream.flush();std::cout<<s<<std::endl;}

// Dev-only loopback exchange used by the launcher v2 path. The caller has
// already restricted the endpoint to http://127.0.0.1:<port>/api/s/session/exchange.
Json sExchange(int port,const Json& body){return post(static_cast<INTERNET_PORT>(port),L"/api/s/session/exchange",&body,nullptr);}
Json httpsExchange(const std::wstring& host,int port,const std::wstring& path,const Json& body){
    return post(static_cast<INTERNET_PORT>(port),path.c_str(),&body,nullptr,host.c_str(),true);
}
}
