using System;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Wop.Sdk.Tests;

// 黄金向量钉版拉取（对齐 java-sdk 构建期模式）：真源 wop-platform/wop-specs，
// 副本不落库，模块加载即按 Ref+sha256 校验，本地缓存命中则跳过拉取，mismatch 即抛（fail-closed）。
// 升级流程见 CONTRIBUTING：先合 wop-specs PR，再同步 Ref 与 Files 钉版三件套。
internal static class SpecsPinnedFetch
{
    private const string Ref = "a1f7feb5b4af5c9052149e2adfd2063caa102677";

    private static readonly (string Src, string Sha256)[] Files =
    [
        ("crypto/crypto-vectors.json", "c7dd65740a1da9a5cfb804bca0c8b1bd7d4ab967adeb075297677a4bef148736"),
        ("interop/v1/interop-cases.json", "c920ca1a93ccb3899a659f59fed6ec4652cf9e1b3b58bbdac23c45ac3ed2353e"),
    ];

    [ModuleInitializer]
    internal static void Fetch()
    {
        var outDir = Path.Combine(Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location)!, "fixtures");
        // 检出树之外运行（拷贝/打包的测试程序集）时退回输出目录缓存
        var cacheDir = RepoFixtureDir() ?? outDir;
        using var http = new HttpClient();
        foreach (var (src, sha) in Files)
        {
            var name = Path.GetFileName(src);
            var cached = Path.Combine(cacheDir, name);
            byte[]? data = CacheHit(cached, sha) ? File.ReadAllBytes(cached) : null;
            if (data is null)
            {
                data = http.GetByteArrayAsync(
                    $"https://raw.githubusercontent.com/wop-platform/wop-specs/{Ref}/{src}").GetAwaiter().GetResult();
                var digest = Digest(data);
                if (digest != sha)
                {
                    throw new InvalidOperationException(
                        $"wop-specs {src} sha256 mismatch：期望 {sha} 实得 {digest}；向量升级须先合 wop-specs PR 再同步钉版");
                }
                // 只读检出写不进仓内缓存时，退到输出目录缓存
                if (!TryWriteAtomic(cacheDir, name, data) && cacheDir != outDir)
                {
                    cacheDir = outDir;
                    TryWriteAtomic(cacheDir, name, data);
                }
            }
            // 测试按 AppContext.BaseDirectory/fixtures 读取：缓存命中时仅本机拷贝，无网络
            if (cacheDir != outDir)
            {
                WriteAtomic(outDir, name, data);
            }
        }
    }

    // 先写 pid 临时文件再原子替换：net8.0/net9.0 两个测试进程并发跑本初始化器，避免读到半截
    private static void WriteAtomic(string dir, string name, byte[] data)
    {
        Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir, $".{name}.{Environment.ProcessId}.tmp");
        File.WriteAllBytes(tmp, data);
        File.Move(tmp, Path.Combine(dir, name), overwrite: true);
    }

    private static bool TryWriteAtomic(string dir, string name, byte[] data)
    {
        try
        {
            WriteAtomic(dir, name, data);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    // 缓存判定：文件存在且 sha256 与钉版一致才算命中（不一致或缺失都回落到网络拉取）
    internal static bool CacheHit(string path, string sha) =>
        File.Exists(path) && Digest(File.ReadAllBytes(path)) == sha;

    private static string Digest(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    // 缓存目录固定为仓内 tests/Wop.Sdk.Tests/fixtures（.gitignore:33-35 已排除），按 Wop.Sdk.sln 定位仓根；
    // 找不到仓根（测试程序集被拷到检出树之外）返回 null，由调用方退回输出目录
    private static string? RepoFixtureDir()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
        {
            if (File.Exists(Path.Combine(d.FullName, "Wop.Sdk.sln")))
            {
                return Path.Combine(d.FullName, "tests", "Wop.Sdk.Tests", "fixtures");
            }
        }
        return null;
    }
}
