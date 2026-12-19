using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using Wop.Sdk;
using Xunit;

/// <summary>带凭据的畸形地址（解析不出 host）：各入口一律拒绝，消息只报类别、不含凭据，零投递。</summary>
[Collection("config-global")]
public class GatewayUrlMalformedTests
{
    const string Primary = "https://primary.example.com/gateway";
    const string Backup = "https://backup1.example.com/gateway";

    public static IEnumerable<object[]> WithCredentials()
    {
        // 识别出非空 userinfo
        yield return new object[] { "https://u:p@" };
        yield return new object[] { "https://user:pw@" };
        // 解析器识别不出 userinfo、原串含 @
        yield return new object[] { "https:/user:pw@host" };
        yield return new object[] { "https:///user:pw@host" };
        yield return new object[] { "/user:pw@host" };
        yield return new object[] { "https:/:pw@gateway" };
        yield return new object[] { "foo:///user:pw@host" };
    }

    public static IEnumerable<object[]> WithCredentialsAtBackupIndex()
    {
        foreach (var row in WithCredentials())
        {
            yield return new object[] { row[0], 0 };
            yield return new object[] { row[0], 1 };
        }
    }

    public static IEnumerable<object[]> ParseFailureWithoutAt()
    {
        yield return new object[] { "https://gw.example.com:abc/gateway" };
        yield return new object[] { "gw.example.com/gateway" };
        yield return new object[] { "https:///gateway" };
        yield return new object[] { "https://gw.example.com:99999/gateway" };
        yield return new object[] { "https://gw example.com/gateway" };
        yield return new object[] { "https://[::1/gateway" };
    }

    static string ConfigJson(string serverRoot, params string[] backups)
    {
        var json = WopConfigLoaderTests.ValidConfigJson(serverRoot);
        return backups.Length == 0
            ? json
            : json.Replace("\"expiredSeconds\": 1800",
                "\"backupServerRoots\": [" + string.Join(", ", backups.Select(b => JsonSerializer.Serialize(b))) +
                "],\n  \"expiredSeconds\": 1800");
    }

    static string[] BackupsWith(string bad, int index)
    {
        var backups = new List<string> { Backup };
        backups.Insert(index, bad);
        return backups.ToArray();
    }

    static byte[] Body() => Encoding.UTF8.GetBytes("{\"a\":1}");

    // 只报类别：消息恰为「<字段> <类别>」，不带地址
    static void AssertCategoryOnly(string message, string field)
    {
        var expected = new[]
        {
            field + " 不得含 user-info", field + " 不是合法 URL", field + " 须为 HTTPS 绝对 URL",
        };
        Assert.Contains(message, expected);
        Assert.DoesNotContain("pw", message);
        Assert.DoesNotContain("u:p", message);
    }

    [Theory]
    [MemberData(nameof(WithCredentials))]
    public void Load_serverRoot畸形地址含凭据_只报类别(string url)
    {
        var ex = Assert.Throws<WopException>(() =>
            WopConfigLoader.Load(WopConfigLoaderTests.WriteTempConfig(ConfigJson(url))));

        Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
        AssertCategoryOnly(ex.Message, "serverRoot");
    }

    [Theory]
    [MemberData(nameof(WithCredentialsAtBackupIndex))]
    public void Load_backup畸形地址含凭据_只报类别(string url, int index)
    {
        var ex = Assert.Throws<WopException>(() =>
            WopConfigLoader.Load(WopConfigLoaderTests.WriteTempConfig(ConfigJson(Primary, BackupsWith(url, index)))));

        AssertCategoryOnly(ex.Message, "backupServerRoots[" + index + "]");
    }

    [Theory]
    [MemberData(nameof(WithCredentials))]
    public void Builder_gatewayBaseUrl畸形地址含凭据_只报类别(string url)
    {
        var transport = new ScriptedTransport("ok");

        var ex = Assert.Throws<WopException>(() =>
            WopClientTests.RsaBuilder().GatewayBaseUrl(url).Build(transport));

        AssertCategoryOnly(ex.Message, "gatewayBaseUrl");
        Assert.Empty(transport.Urls);
    }

    [Theory]
    [MemberData(nameof(WithCredentialsAtBackupIndex))]
    public void Builder_backup畸形地址含凭据_只报类别(string url, int index)
    {
        var transport = new ScriptedTransport("ok");

        var ex = Assert.Throws<WopException>(() =>
            WopClientTests.RsaBuilder().GatewayBaseUrl(Primary)
                .BackupServerRoots(BackupsWith(url, index)).Build(transport));

        AssertCategoryOnly(ex.Message, "backupServerRoots[" + index + "]");
        Assert.Empty(transport.Urls);
    }

    [Theory]
    [MemberData(nameof(WithCredentials))]
    public void 覆盖serverRoot畸形地址含凭据_调用期拒绝且不发送(string url)
    {
        var transport = new ScriptedTransport("ok");
        var client = WopClientTests.RsaBuilder().GatewayBaseUrl(Primary).Build(transport);

        var ex = Assert.Throws<WopException>(() =>
            client.Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null, serverRoot: url));

        AssertCategoryOnly(ex.Message, "serverRoot");
        Assert.Empty(transport.Urls);
    }

    [Theory]
    [MemberData(nameof(ParseFailureWithoutAt))]
    public void 不含at的解析失败_各入口拒绝文案同main(string url)
    {
        var load = Assert.Throws<WopException>(() =>
            WopConfigLoader.Load(WopConfigLoaderTests.WriteTempConfig(ConfigJson(url))));
        Assert.Equal("serverRoot 不是合法 URL: " + url, load.Message);

        var transport = new ScriptedTransport("ok");
        var build = Assert.Throws<WopException>(() =>
            WopClientTests.RsaBuilder().GatewayBaseUrl(url).Build(transport));
        Assert.Equal("gatewayBaseUrl 不是合法 URL: " + url, build.Message);

        var client = WopClientTests.RsaBuilder().GatewayBaseUrl(Primary).Build(transport);
        var rejected = Assert.Throws<WopException>(() =>
            client.Execute("POST", "/v1/order", Body(), SecurityLevel.L0, null, null, serverRoot: url));
        Assert.Equal("serverRoot 不是合法 URL: " + url, rejected.Message);
        Assert.Empty(transport.Urls);
    }
}
