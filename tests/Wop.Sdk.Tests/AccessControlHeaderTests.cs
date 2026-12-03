using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Wop.Sdk;
using Xunit;

public class AccessControlHeaderTests
{
    static WopClient Client() => WopClientTests.RsaBuilder().Build();

    static string[] SignedNames(RequestDraft draft) =>
        SignHeader.Parse(draft.Headers[WopHeaders.Sign]).SignedHeaders.ToArray();

    static void AssertSignatureValid(WopClient client, RequestDraft draft)
    {
        var parsed = SignHeader.Parse(draft.Headers[WopHeaders.Sign]);
        var map = parsed.SignedHeaders.ToDictionary(n => n, n => draft.Headers[n], StringComparer.Ordinal);
        var canonical = CanonicalRequest.Build(parsed.AuthString, draft.Method, draft.Path, "",
            CanonicalRequest.CanonicalHeaders(map));
        // D14：出向签名 userId = appKey 字节
        WopCrypto.Verify(client.Suite, WopClientTests.RespPubMaterial(client.Suite),
            Encoding.UTF8.GetBytes(canonical), parsed.Signature, Encoding.UTF8.GetBytes("demo-app"));
    }

    // ==================== 入签位置与签名正确性 ====================

    [Fact]
    public void 访问控制头_public带版本_签名前写入_入签且签名可验()
    {
        var client = Client();
        var draft = client.BuildRequest("POST", "/api/pay", Encoding.UTF8.GetBytes("{\"k\":1}"),
            SecurityLevel.L0, "req-001", null, "public", 3);

        Assert.Equal("public", draft.Headers[WopHeaders.AccessMode]);
        Assert.Equal("3", draft.Headers[WopHeaders.ApiVersion]);
        Assert.Equal(
            new[]
            {
                "x-wop-access-mode", "x-wop-api-version", "x-wop-appkey",
                "x-wop-content-digest", "x-wop-nonce", "x-wop-timestamp",
            },
            SignedNames(draft));
        AssertSignatureValid(client, draft);
    }

    [Fact]
    public void 访问控制头_preview带版本_无body_入签且签名可验()
    {
        var client = Client();
        var draft = client.BuildRequest("GET", "/api/query", null, SecurityLevel.L0,
            null, null, "preview", 7);

        Assert.Equal("preview", draft.Headers[WopHeaders.AccessMode]);
        Assert.Equal("7", draft.Headers[WopHeaders.ApiVersion]);
        Assert.Equal(
            new[] { "x-wop-access-mode", "x-wop-api-version", "x-wop-appkey", "x-wop-nonce", "x-wop-timestamp" },
            SignedNames(draft));
        AssertSignatureValid(client, draft);
    }

    [Fact]
    public void 访问控制头_L2_与digest_encrypt_子商户头共存入签()
    {
        var client = Client();
        var draft = client.BuildRequest("POST", "/api/transfer", Encoding.UTF8.GetBytes("{\"amount\":1}"),
            SecurityLevel.L2, null, "PLF-SUB-001", "preview", 2);

        Assert.Equal(
            new[]
            {
                "x-wop-access-mode", "x-wop-api-version", "x-wop-appkey", "x-wop-content-digest",
                "x-wop-encrypt", "x-wop-nonce", "x-wop-sub-mch-id", "x-wop-timestamp",
            },
            SignedNames(draft));
        AssertSignatureValid(client, draft);
    }

    // ==================== 各自可选 ====================

    [Fact]
    public void 访问控制头_仅public模式_发送并入签()
    {
        var draft = Client().BuildRequest("GET", "/p", null, SecurityLevel.L0, null, null, "public", null);

        Assert.Equal("public", draft.Headers[WopHeaders.AccessMode]);
        Assert.False(draft.Headers.ContainsKey(WopHeaders.ApiVersion));
        Assert.Equal(
            new[] { "x-wop-access-mode", "x-wop-appkey", "x-wop-nonce", "x-wop-timestamp" },
            SignedNames(draft));
    }

    [Fact]
    public void 访问控制头_仅版本_发送并入签()
    {
        var draft = Client().BuildRequest("GET", "/p", null, SecurityLevel.L0, null, null, null, 9);

        Assert.False(draft.Headers.ContainsKey(WopHeaders.AccessMode));
        Assert.Equal("9", draft.Headers[WopHeaders.ApiVersion]);
        Assert.Equal(
            new[] { "x-wop-api-version", "x-wop-appkey", "x-wop-nonce", "x-wop-timestamp" },
            SignedNames(draft));
    }

    [Fact]
    public void 访问控制头_空白模式带版本_仅发送版本头()
    {
        var draft = Client().BuildRequest("GET", "/p", null, SecurityLevel.L0, null, null, "   ", 4);

        Assert.False(draft.Headers.ContainsKey(WopHeaders.AccessMode));
        Assert.Equal("4", draft.Headers[WopHeaders.ApiVersion]);
        Assert.Contains(WopHeaders.ApiVersion, SignedNames(draft));
        Assert.DoesNotContain(WopHeaders.AccessMode, SignedNames(draft));
    }

    [Theory]
    [InlineData(" public ", "public")]
    [InlineData(" preview ", "preview")]
    public void 访问控制头_首尾空白_trim后上行(string raw, string expected)
    {
        var draft = Client().BuildRequest("GET", "/p", null, SecurityLevel.L0, null, null, raw, 5);

        Assert.Equal(expected, draft.Headers[WopHeaders.AccessMode]);
        Assert.Equal("5", draft.Headers[WopHeaders.ApiVersion]);
    }

    // ==================== 未设置零回归 ====================

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void 访问控制头_未设置或空白_头缺席且签名逐字节同旧行为(string? accessMode)
    {
        var client = Client();
        var body = Encoding.UTF8.GetBytes("{\"k\":1}");
        var baseline = client.BuildRequest("POST", "/api/pay", body, SecurityLevel.L0, "req-001");
        var draft = client.BuildRequest("POST", "/api/pay", body, SecurityLevel.L0,
            "req-001", null, accessMode, null);

        Assert.False(draft.Headers.ContainsKey(WopHeaders.AccessMode));
        Assert.False(draft.Headers.ContainsKey(WopHeaders.ApiVersion));
        Assert.Equal(baseline.Headers.Count, draft.Headers.Count);
        foreach (var (name, value) in baseline.Headers)
        {
            Assert.Equal(value, draft.Headers[name]);
        }
    }

    [Fact]
    public void 访问控制头_旧重载_不发送访问控制头()
    {
        var draft = Client().BuildRequest("GET", "/p", null, SecurityLevel.L0, "req-001", "PLF-SUB-001");

        Assert.False(draft.Headers.ContainsKey(WopHeaders.AccessMode));
        Assert.False(draft.Headers.ContainsKey(WopHeaders.ApiVersion));
    }

    // ==================== 校验边界 ====================

    [Theory]
    [InlineData("preview")]
    [InlineData(" preview ")]
    public void 访问控制头_preview缺版本_构造即拒(string mode)
    {
        var ex = Assert.Throws<WopException>(() =>
            Client().BuildRequest("GET", "/p", null, SecurityLevel.L0, null, null, mode, null));
        Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
        Assert.Contains("preview", ex.Message);
        Assert.Contains("apiVersion", ex.Message);
    }

    [Theory]
    [InlineData("internal")]
    [InlineData("PUBLIC")]
    [InlineData("Public")]
    [InlineData("public1")]
    [InlineData("preview2")]
    public void 访问控制头_非法模式_构造即拒(string bad)
    {
        var ex = Assert.Throws<WopException>(() =>
            Client().BuildRequest("GET", "/p", null, SecurityLevel.L0, null, null, bad, 1));
        Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
        Assert.Contains("public/preview", ex.Message);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void 访问控制头_非正版本_构造即拒(int bad)
    {
        var ex = Assert.Throws<WopException>(() =>
            Client().BuildRequest("GET", "/p", null, SecurityLevel.L0, null, null, "public", bad));
        Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
        Assert.Contains("正整数", ex.Message);
    }

    // ==================== Execute 透传 ====================

    [Fact]
    public void 访问控制头_Execute实例重载_透传并入签()
    {
        var transport = new CapturingTransport();
        var client = WopClientTests.RsaBuilder().Build(transport);

        var result = client.Execute("POST", "/p", Encoding.UTF8.GetBytes("{}"),
            SecurityLevel.L0, "req-001", null, "preview", 4);

        Assert.False(result.Ok); // 空响应头 → 验签失败，但 Execute 不抛
        Assert.NotNull(transport.Draft);
        var draft = transport.Draft!;
        Assert.Equal("preview", draft.Headers[WopHeaders.AccessMode]);
        Assert.Equal("4", draft.Headers[WopHeaders.ApiVersion]);
        Assert.Contains(WopHeaders.AccessMode, SignedNames(draft));
        Assert.Contains(WopHeaders.ApiVersion, SignedNames(draft));
    }

    [Fact]
    public void 访问控制头_Execute显式传输重载_透传并入签()
    {
        var transport = new CapturingTransport();
        var client = Client();

        var (result, response) = client.Execute(transport, "GET", "/p", null,
            SecurityLevel.L0, "req-001", "PLF-SUB-001", "public", 1);

        Assert.False(result.Ok);
        Assert.Equal(200, response.StatusCode);
        Assert.NotNull(transport.Draft);
        var draft = transport.Draft!;
        Assert.Equal("public", draft.Headers[WopHeaders.AccessMode]);
        Assert.Equal("1", draft.Headers[WopHeaders.ApiVersion]);
        Assert.Contains(WopHeaders.AccessMode, SignedNames(draft));
        Assert.Contains(WopHeaders.ApiVersion, SignedNames(draft));
    }

    sealed class CapturingTransport : IWopTransport
    {
        internal RequestDraft? Draft;

        public TransportResponse Send(RequestDraft draft)
        {
            Draft = draft;
            return new TransportResponse(200, new Dictionary<string, string>(), Array.Empty<byte>());
        }
    }
}
