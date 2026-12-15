using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text.Json;
using Wop.Sdk;
using Xunit;

/// <summary>netstandard2.0 资产的编码边界：只在该资产里编译的分支在这里验证。</summary>
public class NetStandard2AssetTests
{
    static WopClient Client()
    {
        var keys = JsonDocument.Parse(File.OpenRead(
            Path.Combine(AppContext.BaseDirectory, "fixtures", "crypto-vectors.json")))
            .RootElement.GetProperty("keys").GetProperty("rsa3072");
        string K(string field) => keys.GetProperty(field).GetString()!;

        return WopClient.Builder().AppKey("demo-app").Suite("WOP-RSA3072-SHA256")
            .MerchantPrivateKey(K("privatePkcs8B64")).PlatformPublicKey(K("publicSpkiB64")).Build();
    }

    [Fact]
    public void 资产为netstandard2_0()
    {
        var framework = typeof(WopClient).Assembly.GetCustomAttribute<TargetFrameworkAttribute>()!.FrameworkName;

        Assert.StartsWith(".NETStandard,Version=v2.0", framework);
    }

    [Theory]
    [MemberData(nameof(TimeOnlyBodies))]
    public void TimeOnly_值属性与字典键都抛配置类错误(Func<object> make)
    {
        var ex = Assert.Throws<WopException>(() => Client().BuildRequest("POST", "/p", make(), SecurityLevel.L0));

        Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
        Assert.Contains("TimeOnly 没有平台契约 JSON 表示", ex.Message);
    }

    public static IEnumerable<object[]> TimeOnlyBodies()
    {
        var time = new TimeOnly(17, 0);
        yield return new object[] { (Func<object>)(() => time) };
        yield return new object[] { (Func<object>)(() => new TimeOnlyDto { At = time }) };
        yield return new object[] { (Func<object>)(() => new Dictionary<TimeOnly, int> { [time] = 1 }) };
    }

    sealed class TimeOnlyDto
    {
        public TimeOnly At { get; set; }
    }
}
