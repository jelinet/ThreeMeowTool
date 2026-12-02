#include "RemoteToml.h"
#include "OSTPlatform/include/Http.h"
#include "Utils/Config/Config.h"
#include "Utils/Logging/Log.h"
#include "Utils/SteamMetadata/SteamDiagnostics.h"

#include <windows.h>

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <string_view>
#include <thread>
#include <vector>

namespace RemoteToml {

namespace {
    // Built-in mirror chain, tried in order. Used when [remote] url_template is unset.
    // Mirrors are independent repos/hosts (not just CDN copies of one repo).
    constexpr const char* kDefaultTemplates[] = {
        // huanyuejue/steam-monitor 只有 main 分支，pattern/ipc 是 main 下的子目录（不是旧库那样
        // 一个 channel 一个分支），所以要写 @main/{channel}。写成 @{channel} 会 404，每次都要先失败
        // 一次再退到下一个镜像（2026-12-02 用 pattern/steamclient/9cc10785… 实测：@pattern 404，@main/pattern 200）。
        "https://cdn.jsdelivr.net/gh/huanyuejue/steam-monitor@main/{channel}/{component}/{sha256}.toml",
        "https://gh-proxy.com/https://raw.githubusercontent.com/huanyuejue/steam-monitor/"
        "main/{channel}/{component}/{sha256}.toml"
    };

    static bool HasPlaceholder(std::string_view text, std::string_view placeholder)
    {
        return text.find(placeholder) != std::string_view::npos;
    }

    static bool IsValidTemplate(std::string_view urlTemplate)
    {
        return HasPlaceholder(urlTemplate, "{channel}") &&
               HasPlaceholder(urlTemplate, "{component}") &&
               HasPlaceholder(urlTemplate, "{sha256}");
    }

    static void ReplaceAll(std::string& text,
                           std::string_view from,
                           std::string_view to)
    {
        size_t pos = 0;
        while ((pos = text.find(from, pos)) != std::string::npos) {
            text.replace(pos, from.size(), to);
            pos += to.size();
        }
    }

    static std::string ExpandTemplate(std::string urlTemplate,
                                      const Request& request,
                                      std::string_view sha256)
    {
        ReplaceAll(urlTemplate, "{channel}", request.channel);
        ReplaceAll(urlTemplate, "{component}", request.component);
        ReplaceAll(urlTemplate, "{sha256}", sha256);
        return urlTemplate;
    }

    // 带硬性上限的请求。
    // WinHTTP 自带的超时只管到"等待数据"那一步：服务器接了连接却迟迟不开始
    // 应答时，调用会一直挂在那里。平时无害，但这段代码跑在装 hook 的过程里，
    // 一挂就把整个启动流程钉死，用户只能去任务管理器结束 Steam。
    // 所以这里把请求放独立线程跑，主线程到点就放弃，让调用方走失败分支。
    static OSTPlatform::Http::Result ExecuteWithDeadline(const char* url,
                                                          uint32_t budgetMs) {
        struct State {
            std::mutex mutex;
            std::condition_variable cv;
            bool done = false;
            OSTPlatform::Http::Result result;
        };

        // 用共享状态而不是栈对象：超时后工作线程可能还在跑。
        auto state = std::make_shared<State>();
        const std::string urlCopy = url ? url : "";

        std::thread worker([state, urlCopy] {
            auto r = OSTPlatform::Http::Execute(L"GET", urlCopy.c_str(),
                                                nullptr, 0, nullptr);
            {
                std::lock_guard<std::mutex> lock(state->mutex);
                state->result = std::move(r);
                state->done = true;
            }
            state->cv.notify_all();
        });

        {
            std::unique_lock<std::mutex> lock(state->mutex);
            if (state->cv.wait_for(lock, std::chrono::milliseconds(budgetMs),
                                   [&] { return state->done; })) {
                lock.unlock();
                worker.join();
                return state->result;
            }
        }

        LOG_WARN("RemoteToml: request exceeded {}ms deadline, abandoning URL {}",
                 budgetMs, urlCopy);
        // 底层调用还卡在里面，没法安全终止，只能放手让它自己退出。
        worker.detach();
        return OSTPlatform::Http::Result{};
    }

    // WinHTTP 在部分机器上光是建立连接就要好几秒，同一条链接换系统自带的 curl
    // 只要一两百毫秒——差别在连接过程，不在网络本身。
    // curl 跑在独立进程里，不跟 Steam 自己的网络初始化抢资源，所以拿它兜底。
    static bool FetchWithCurl(const std::string& url,
                              const std::filesystem::path& outPath,
                              std::string& body) {
        namespace fs = std::filesystem;
        std::error_code ec;
        fs::remove(outPath, ec);

        auto toWide = [](const std::string& s) {
            if (s.empty()) return std::wstring();
            const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(),
                                              static_cast<int>(s.size()), nullptr, 0);
            if (n <= 0) return std::wstring();
            std::wstring w(static_cast<size_t>(n), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()),
                                w.data(), n);
            return w;
        };

        // 干净的收尾：不管成功失败都把这个临时文件清掉，
        // 免得缓存目录里堆一圈没用的 .curl 副本。
        // 存值不存引用：守卫活到函数结束，拿引用等于把自己和参数的寿命绑死。
        struct Cleanup {
            std::filesystem::path path;
            ~Cleanup() {
                std::error_code cleanupEc;
                std::filesystem::remove(path, cleanupEc);
            }
        } cleanup{outPath};

        // 走绝对路径：不依赖 PATH 里有没有 System32，也不怕被同名的 curl
        // 抢先解析到。Win10 1803 起系统自带这个程序，找不到就当兜底不可用。
        wchar_t sysDir[MAX_PATH] = {};
        const UINT sysLen = GetSystemDirectoryW(sysDir, MAX_PATH);
        if (sysLen == 0 || sysLen >= MAX_PATH) {
            LOG_WARN("RemoteToml: GetSystemDirectoryW failed (error={})", GetLastError());
            return false;
        }
        std::wstring curlExe(sysDir, sysLen);
        curlExe += L"\\curl.exe";
        if (GetFileAttributesW(curlExe.c_str()) == INVALID_FILE_ATTRIBUTES) {
            LOG_WARN("RemoteToml: curl.exe not present in system directory, fallback unavailable");
            return false;
        }

        // --max-time 压在外部等待时限之下，让 curl 自己先超时退出，
        // 走到 12 秒那一步说明进程真的卡住了，才需要强制结束。
        std::wstring cmd = L"\"" + curlExe + L"\" -sS -L --max-time 10 -o \"";
        cmd += toWide(outPath.string());
        cmd += L"\" \"";
        cmd += toWide(url);
        cmd += L"\"";

        std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back(L'\0');

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE,
                            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            LOG_WARN("RemoteToml: curl fallback failed to start (error={})", GetLastError());
            return false;
        }

        // 比 curl 自己的 --max-time 多一点余量就够，超出说明进程卡住了。
        if (WaitForSingleObject(pi.hProcess, 12000) != WAIT_OBJECT_0) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            LOG_WARN("RemoteToml: curl fallback timed out {}", url);
            return false;
        }

        DWORD exitCode = 1;
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        if (exitCode != 0) {
            LOG_WARN("RemoteToml: curl fallback exited {} ({})", exitCode, url);
            return false;
        }

        {
            std::ifstream ifs(outPath, std::ios::binary);
            if (ifs) {
                body.assign((std::istreambuf_iterator<char>(ifs)),
                            std::istreambuf_iterator<char>());
            }
        }   // 先让流析构：Windows 上文件被占用时删不掉
        fs::remove(outPath, ec);
        if (body.empty()) {
            LOG_WARN("RemoteToml: curl fallback produced empty body ({})", url);
            return false;
        }
        return true;
    }

    static std::vector<std::string> BuildUrlTemplates()
    {
        const std::vector<std::string> configured = Config::GetRemoteUrlTemplates();
        if (configured.empty())
            return { std::begin(kDefaultTemplates), std::end(kDefaultTemplates) };

        // A configured list REPLACES the built-ins; keep only valid entries.
        std::vector<std::string> out;
        for (const std::string& tmpl : configured) {
            if (IsValidTemplate(tmpl))
                out.push_back(tmpl);
            else
                LOG_WARN("RemoteToml: remote.url_template entry missing "
                         "{{channel}}/{{component}}/{{sha256}}, skipping: {}", tmpl);
        }
        if (out.empty())
            LOG_WARN("RemoteToml: no valid remote.url_template entries; remote fetch disabled");
        return out;
    }
    // <Steam>/opensteamtool/<channel>/<component>/<sha256>.toml
    // Fetch 和 Invalidate 共用，保证"写的"和"删的"是同一个文件。
    static std::filesystem::path CachePathFor(const Request& request, std::string_view sha256)
    {
        return std::filesystem::path(request.dllPath).parent_path() /
               "opensteamtool" / request.channel / request.component /
               (std::string(sha256) + ".toml");
    }
} // namespace

Result Fetch(const Request& request)
{
    namespace fs = std::filesystem;
    Result out;

    // 1. SHA-256 of the DLL.
    const auto hashStart = std::chrono::steady_clock::now();
    out.sha256 = SteamDiagnostics::Sha256Of(request.dllPath);
    const auto hashMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - hashStart).count();

    if (out.sha256.empty()) {
        LOG_WARN("RemoteToml({}/{}): Sha256OfFile failed for {} ({} ms)",
                 request.channel, request.component, request.dllPath, hashMs);
        return out;
    }
    LOG_INFO("RemoteToml({}/{}): sha256 = {} ({} ms)",
             request.channel, request.component, out.sha256, hashMs);

    // 2. Cache path & dir.
    const fs::path cachePath = CachePathFor(request, out.sha256);
    const fs::path cacheDir  = cachePath.parent_path();
    const std::string cachePathText = cachePath.string();

    std::error_code mkdirEc;
    fs::create_directories(cacheDir, mkdirEc);
    if (mkdirEc) {
        LOG_WARN("RemoteToml({}/{}): could not create cache dir {} ({})",
                 request.channel, request.component, cacheDir.string(), mkdirEc.message());
    }

    // 3. Cache first.
    // 文件按 DLL SHA-256 命名，同一个 SHA 的内容视为不可变，命中就直接用、不发网络请求，
    // 避免远端超时拖慢 hook 安装（2026-11-03 对齐 OpenSteamTool 的做法）。
    // 之前（照搬 HaiphubSteamTool）是远端优先、失败才读缓存：那样 fromCache=true 只代表
    // "远端挂了"，PatternLoader/IPCLoader 的"缓存解析为空 → Invalidate → 重下"自愈就失去前提。
    // 缓存内容真有问题时由调用方 Invalidate 后重新 Fetch，见 PatternLoader.cpp / IPCLoader.cpp。
    {
        std::error_code ec;
        if (fs::exists(cachePath, ec) && !ec) {
            const auto size = fs::file_size(cachePath, ec);
            if (!ec && size > 0) {
                std::ifstream ifs(cachePath, std::ios::binary);
                if (ifs) {
                    std::string buf((std::istreambuf_iterator<char>(ifs)),
                                     std::istreambuf_iterator<char>());
                    if (!buf.empty()) {
                        LOG_INFO("RemoteToml({}/{}): loaded from cache {}",
                                 request.channel, request.component, cachePathText);
                        out.body = std::move(buf);
                        out.ok = true;
                        out.fromCache = true;
                        return out;
                    }
                }
            }
            LOG_WARN("RemoteToml({}/{}): cache file exists but unreadable or empty, going remote: {}",
                     request.channel, request.component, cachePathText);
        }
    }

    // 4. Cache miss → try remote, in url_template array order.
    // 镜像是相互独立的仓库/主机，覆盖范围可能不同，一个 404 不代表其他的也没有，所以总是试下一个。
    // 传输失败（超时/连不上/非 404 的非 200）同一个地址用 curl 再试一次（见下方循环内注释）；
    // 404 不重试，重下也还是没有。
    const std::vector<std::string> urlTemplates = BuildUrlTemplates();
    OSTPlatform::Http::Result http;
    std::string lastUrl;
    size_t notFoundCount = 0;

    for (size_t i = 0; i < urlTemplates.size(); ++i) {
        lastUrl = ExpandTemplate(urlTemplates[i], request, out.sha256);
        LOG_INFO("RemoteToml({}/{}): downloading {}",
                 request.channel, request.component, lastUrl);

        // 单次请求封顶 5 秒：启动路径上不能久等，卡住就换下一个镜像（上游 7c586f6）。
        // 这里取代了 1cdf7bb 的"同地址 WinHTTP 再打一次"：那次重试本身没有硬性时限，
        // 正是上游遇到的启动卡死点；curl 兜底就是这一层的重试（2026-12-01 合并时定）。
        constexpr uint32_t kRequestBudgetMs = 5000;
        http = ExecuteWithDeadline(lastUrl.c_str(), kRequestBudgetMs);

        if (http.ok && http.status == 200 && !http.body.empty()) break;

        // WinHTTP 在部分机器上光建连接就要好几秒，系统自带的 curl 只要一两百毫秒。
        // 404 说明上游确实没有这个文件，换方式重试也没用，直接跳到下一个镜像。
        // curl 拿到的内容不在这里直接写缓存，而是填回 http 走下面第 5 步的 .tmp+改名写入，
        // 跟 WinHTTP 路径共用同一套防截断逻辑（上游此处直接写正式缓存文件，没采用）。
        // GET 无副作用，重试是安全的。
        if (!(http.ok && http.status == 404)) {
            const fs::path tmpOut = cachePath.string() + ".curl";
            std::string body;
            LOG_INFO("RemoteToml({}/{}): trying curl fallback {}",
                     request.channel, request.component, lastUrl);
            if (FetchWithCurl(lastUrl, tmpOut, body)) {
                LOG_INFO("RemoteToml({}/{}): curl fallback succeeded {}",
                         request.channel, request.component, lastUrl);
                http.body   = std::move(body);
                http.status = 200;
                http.ok     = true;
                break;
            }
        }

        const char* next = (i + 1 < urlTemplates.size()) ? ", trying next" : ", no more mirrors";
        if (http.ok && http.status == 200) {
            LOG_WARN("RemoteToml({}/{}): mirror returned empty body: {}{}",
                     request.channel, request.component, lastUrl, next);
        } else if (http.ok && http.status == 404) {
            ++notFoundCount;
            LOG_WARN("RemoteToml({}/{}): mirror returned HTTP 404: {}{}",
                     request.channel, request.component, lastUrl, next);
        } else {
            LOG_WARN("RemoteToml({}/{}): mirror failed after retry ({} ok={} HTTP={}){}",
                     request.channel, request.component, lastUrl, http.ok, http.status, next);
        }
    }

    // 5. Remote OK → write cache, return body.
    if (http.ok && http.status == 200 && !http.body.empty()) {
        // 先写 .tmp 再改名：写到一半崩溃/断电只会留下 .tmp，不会留下被截断的正式缓存
        // （缓存优先之后，截断的缓存会被一直命中，比没缓存更糟）。
        fs::path tmpPath = cachePath;
        tmpPath += ".tmp";
        std::error_code writeEc;
        {
            std::ofstream ofs(tmpPath, std::ios::binary | std::ios::trunc);
            if (ofs) {
                ofs.write(http.body.data(),
                          static_cast<std::streamsize>(http.body.size()));
                ofs.close();
            }
            if (!ofs)
                writeEc = std::make_error_code(std::errc::io_error);
        }
        if (!writeEc) {
            fs::remove(cachePath, writeEc);   // 目标不存在时 remove 返回 false 但不报错
            if (!writeEc)
                fs::rename(tmpPath, cachePath, writeEc);
        }
        if (writeEc) {
            LOG_WARN("RemoteToml({}/{}): could not write cache {} ({})",
                     request.channel, request.component, cachePathText, writeEc.message());
            std::error_code cleanupEc;
            fs::remove(tmpPath, cleanupEc);
        } else {
            LOG_INFO("RemoteToml({}/{}): cached to {}",
                     request.channel, request.component, cachePathText);
        }
        // 缓存写失败不影响这次使用，下次启动会重新下载。
        out.body = std::move(http.body);
        out.ok = true;
        return out;
    }

    // 6. Total failure — caller handles popup / degraded mode.
    // allNotFound 只给调用方区分日志措辞（全 404 vs 网络问题），不影响是否弹窗。
    // 至少试过一个镜像才算：模板全配错导致一个都没试，属于配置问题，不算全 404。
    out.allNotFound = !urlTemplates.empty() && notFoundCount == urlTemplates.size();
    if (out.allNotFound) {
        LOG_WARN("RemoteToml({}/{}): all {} mirrors returned HTTP 404 (last URL: {})",
                 request.channel, request.component, urlTemplates.size(), lastUrl);
    } else {
        LOG_WARN("RemoteToml({}/{}): no source available (last URL: {} HTTP {})",
                 request.channel, request.component,
                 lastUrl.empty() ? "<none>" : lastUrl, http.status);
    }
    return out;
}

bool Invalidate(const Request& request)
{
    namespace fs = std::filesystem;
    const std::string sha256 = SteamDiagnostics::Sha256Of(request.dllPath);
    if (sha256.empty()) {
        LOG_WARN("RemoteToml({}/{}): Invalidate skipped, Sha256OfFile failed for {}",
                 request.channel, request.component, request.dllPath);
        return false;
    }
    const fs::path cachePath = CachePathFor(request, sha256);
    std::error_code ec;
    const bool removed = fs::remove(cachePath, ec);
    if (ec) {
        LOG_WARN("RemoteToml({}/{}): failed to remove stale cache {} ({})",
                 request.channel, request.component, cachePath.string(), ec.message());
        return false;
    }
    if (removed) {
        LOG_WARN("RemoteToml({}/{}): removed stale cache {}",
                 request.channel, request.component, cachePath.string());
    }
    return removed;
}

} // namespace RemoteToml
