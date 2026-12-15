using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Linq.Expressions;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wop.Sdk;
using Xunit;

/// <summary>DTO body 传参（object? 重载族）：本地归一为 wire 字节后与 byte[] 链路逐字节同路。</summary>
public class DtoBodyTests
{
    static readonly JsonElement Keys = JsonDocument.Parse(File.OpenRead(
        Path.Combine(AppContext.BaseDirectory, "fixtures", "crypto-vectors.json"))).RootElement.GetProperty("keys");

    static string K(string name, string field) => Keys.GetProperty(name).GetProperty(field).GetString()!;

    static WopClient Client() => WopClientTests.RsaBuilder().Build();

    /// <summary>独立摘要：不复用 SDK 摘要助手，按 RFC 6234 直接算 SHA-256 小写 hex。</summary>
    static string Sha256Header(byte[] data) =>
        "sha-256 " + Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    static void AssertSignatureValid(WopClient client, RequestDraft draft)
    {
        var parsed = SignHeader.Parse(draft.Headers[WopHeaders.Sign]);
        var map = parsed.SignedHeaders.ToDictionary(n => n, n => draft.Headers[n], StringComparer.Ordinal);
        var canonical = CanonicalRequest.Build(parsed.AuthString, draft.Method, draft.Path, "",
            CanonicalRequest.CanonicalHeaders(map));
        WopCrypto.Verify(client.Suite, WopClientTests.RespPubMaterial(client.Suite),
            Encoding.UTF8.GetBytes(canonical), parsed.Signature, Encoding.UTF8.GetBytes("demo-app"));
    }

    static JsonElement Parse(byte[] json) => JsonDocument.Parse(json).RootElement;

    sealed class PayDto
    {
        public string OrderNo { get; set; } = "";
        public int Amount { get; set; }
    }

    sealed record PayRecord(string OrderNo, int Amount);

    sealed class Cyclic
    {
        public Cyclic? Self { get; set; }
    }

    sealed class ThrowingGetter
    {
        public int Value => throw new ArgumentException("getter 拒绝");
    }

    sealed class ForeignGetter
    {
        public int Value => throw new InvalidOperationException("getter 抛非序列化器异常");
    }

    sealed class RecordingTransport : IWopTransport
    {
        public int Calls;
        public RequestDraft? Last;
        public List<RequestDraft> Drafts { get; } = new();

        public TransportResponse Send(RequestDraft draft)
        {
            Calls++;
            Last = draft;
            Drafts.Add(draft);
            return new TransportResponse(200, new Dictionary<string, string>(), Array.Empty<byte>());
        }
    }

    // ==================== value：DTO / record / 集合 ====================

    [Fact]
    public void DTO类_WireBody等于编码字节_digest独立计算且签名可验()
    {
        var client = Client();
        var dto = new PayDto { OrderNo = "20261215001", Amount = 100 };
        var draft = client.BuildRequest("POST", "/api/v1/pay", dto, SecurityLevel.L0);

        var expected = JsonSerializer.SerializeToUtf8Bytes(dto);
        Assert.Equal(expected, draft.WireBody);
        Assert.Equal(Sha256Header(expected), draft.Headers[WopHeaders.ContentDigest]);
        var decoded = Parse(draft.WireBody!);
        Assert.Equal(dto.OrderNo, decoded.GetProperty("OrderNo").GetString());
        Assert.Equal(dto.Amount, decoded.GetProperty("Amount").GetInt32());
        AssertSignatureValid(client, draft);
    }

    [Fact]
    public void record与集合_WireBody等于编码字节()
    {
        var client = Client();
        var record = new PayRecord("20261215002", 250);
        var list = new List<PayRecord> { record, new("20261215003", 300) };

        var recordDraft = client.BuildRequest("POST", "/api/r", record, SecurityLevel.L0);
        var listDraft = client.BuildRequest("POST", "/api/l", list, SecurityLevel.L0);

        Assert.Equal(JsonSerializer.SerializeToUtf8Bytes(record), recordDraft.WireBody);
        Assert.Equal(Sha256Header(recordDraft.WireBody!), recordDraft.Headers[WopHeaders.ContentDigest]);
        Assert.Equal(JsonSerializer.SerializeToUtf8Bytes(list), listDraft.WireBody);
        Assert.Equal(Sha256Header(listDraft.WireBody!), listDraft.Headers[WopHeaders.ContentDigest]);
        Assert.Equal(2, Parse(listDraft.WireBody!).GetArrayLength());
    }

    // ==================== raw：字符串与字节数组原文 ====================

    [Fact]
    public void 字符串_UTF8原文发送_不加JSON引号()
    {
        var client = Client();
        var draft = client.BuildRequest("POST", "/api/raw", "{\"k\":1}", SecurityLevel.L0);

        Assert.Equal(Encoding.UTF8.GetBytes("{\"k\":1}"), draft.WireBody);
        Assert.Equal("{\"k\":1}", Encoding.UTF8.GetString(draft.WireBody!));
        Assert.Equal(Sha256Header(draft.WireBody!), draft.Headers[WopHeaders.ContentDigest]);
    }

    [Fact]
    public void 字节数组装箱后_与直接传byte数组逐字节一致()
    {
        var client = Client();
        var bytes = Encoding.UTF8.GetBytes("{\"k\":1}");
        object boxed = bytes;

        var direct = client.BuildRequest("POST", "/api/raw", bytes, SecurityLevel.L0);
        var viaObject = client.BuildRequest("POST", "/api/raw", boxed, SecurityLevel.L0);

        Assert.Equal(direct.WireBody, viaObject.WireBody);
        Assert.Equal(direct.Headers[WopHeaders.ContentDigest], viaObject.Headers[WopHeaders.ContentDigest]);
        Assert.Equal(direct.Headers[WopHeaders.Sign], viaObject.Headers[WopHeaders.Sign]);
    }

    // ==================== none：null / 空字节 / 空串 ====================

    [Fact]
    public void 无body三形态_digest缺席且WireBody为空()
    {
        var client = Client();
        object emptyBytes = Array.Empty<byte>();
        var drafts = new[]
        {
            client.BuildRequest("GET", "/api/q", null, SecurityLevel.L0),
            client.BuildRequest("GET", "/api/q", (object?)null, SecurityLevel.L0),
            client.BuildRequest("GET", "/api/q", Array.Empty<byte>(), SecurityLevel.L0),
            client.BuildRequest("GET", "/api/q", emptyBytes, SecurityLevel.L0),
            client.BuildRequest("GET", "/api/q", "", SecurityLevel.L0),
        };

        foreach (var draft in drafts)
        {
            Assert.Null(draft.WireBody);
            Assert.False(draft.Headers.ContainsKey(WopHeaders.ContentDigest));
        }
    }

    [Fact]
    public void null字面量_编译期绑定byte数组重载()
    {
        var client = Client();
        // 表达式树由编译器按重载决议生成：读回的是编译期选中的方法，即 null 字面量绑定 byte[]? 重载
        Expression<Func<RequestDraft>> call = () => client.BuildRequest("POST", "/p", null, SecurityLevel.L0);
        var method = ((MethodCallExpression)call.Body).Method;

        Assert.Equal(typeof(byte[]), method.GetParameters()[2].ParameterType);
    }

    // ==================== 编码失败：本地错误、签名之前、不触网 ====================

    [Fact]
    public void 不可序列化值_抛配置类本地异常且不触网()
    {
        var transport = new RecordingTransport();
        var client = WopClientTests.RsaBuilder().Build(transport);
        var cyclic = new Cyclic();
        cyclic.Self = cyclic;

        var cycle = Assert.Throws<WopException>(() => client.Execute("POST", "/p", cyclic, SecurityLevel.L0));
        var unsupported = Assert.Throws<WopException>(() => client.BuildRequest("POST", "/p", typeof(int), SecurityLevel.L0));
        var argument = Assert.Throws<WopException>(() => client.BuildRequest("POST", "/p", new ThrowingGetter(), SecurityLevel.L0));

        foreach (var ex in new[] { cycle, unsupported, argument })
        {
            Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
            Assert.Contains("body 无法序列化为 JSON", ex.Message);
        }
        Assert.Equal(0, transport.Calls);
    }

    [Fact]
    public void 非序列化器异常_原样上抛()
    {
        // 异常过滤器只收编序列化器自身的失败模式，商户 getter 抛出的其他异常保留原类型与栈
        Assert.Throws<InvalidOperationException>(
            () => Client().BuildRequest("POST", "/p", new ForeignGetter(), SecurityLevel.L0));
    }

    // ==================== L2：加密的是编码后的字节 ====================

    static byte[] OpenL2(WopClient client, RequestDraft draft)
    {
        var (level, dekB64Url) = EncryptHeader.Parse(draft.Headers[WopHeaders.Encrypt]);
        Assert.Equal("L2", level);
        var privateMaterial = AsymmetricKeyMaterial.ParsePrivate(K("rsa3072", "privatePkcs8B64"), client.Suite);
        var payload = DekPayload.Parse(Encoding.UTF8.GetString(WopCrypto.UnwrapDek(client.Suite, privateMaterial, dekB64Url)));
        var ciphertext = Codec.DecodeB64Url(EncryptedEnvelope.Extract(draft.WireBody!));
        return WopCrypto.OpenMessage(client.Suite, ciphertext, payload.Key, payload.Iv);
    }

    [Fact]
    public void L2_DTO_解出明文等于JSON字节()
    {
        var client = Client();
        var dto = new PayDto { OrderNo = "20261215004", Amount = 999 };
        var expected = JsonSerializer.SerializeToUtf8Bytes(dto);
        var draft = client.BuildRequest("POST", "/api/enc", dto, SecurityLevel.L2);

        // digest 覆盖密文载体（与 raw 链路同口径）
        Assert.Equal(Sha256Header(draft.WireBody!), draft.Headers[WopHeaders.ContentDigest]);
        Assert.Equal(expected, OpenL2(client, draft));
    }

    [Fact]
    public void L2_无body三形态_抛配置类异常()
    {
        var client = Client();

        var none = Assert.Throws<WopException>(() => client.BuildRequest("POST", "/api/enc", (object?)null, SecurityLevel.L2));
        var emptyBytes = Assert.Throws<WopException>(() => client.BuildRequest("POST", "/api/enc", (object?)Array.Empty<byte>(), SecurityLevel.L2));
        var emptyText = Assert.Throws<WopException>(() => client.BuildRequest("POST", "/api/enc", (object?)"", SecurityLevel.L2));

        foreach (var ex in new[] { none, emptyBytes, emptyText })
        {
            Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
            Assert.Contains("L2 加密需要非空 body", ex.Message);
        }
    }

    [Fact]
    public void L2_空对象_产出信封且明文为两个大括号()
    {
        var client = Client();
        var draft = client.BuildRequest("POST", "/api/enc", new { }, SecurityLevel.L2);

        Assert.Equal(Encoding.UTF8.GetBytes("{}"), OpenL2(client, draft));
    }

    [Fact]
    public void 非有限浮点_抛配置类本地异常且不触网()
    {
        var transport = new RecordingTransport();
        var client = WopClientTests.RsaBuilder().Build(transport);

        var nan = Assert.Throws<WopException>(() => client.Execute("POST", "/p", new { amount = double.NaN }, SecurityLevel.L0));
        var posInf = Assert.Throws<WopException>(() => client.BuildRequest("POST", "/p", new { amount = double.PositiveInfinity }, SecurityLevel.L0));
        var negInf = Assert.Throws<WopException>(() => client.BuildRequest("POST", "/p", new { amount = double.NegativeInfinity }, SecurityLevel.L0));

        foreach (var ex in new[] { nan, posInf, negInf })
        {
            Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
            Assert.Contains("body 无法序列化为 JSON", ex.Message);
        }
        Assert.Equal(0, transport.Calls);
    }

    // ==================== 重载族：选项透传 ====================

    [Fact]
    public void BuildRequest三档重载_DTO归一与选项透传()
    {
        var client = Client();
        var dto = new PayDto { OrderNo = "20261215005", Amount = 1 };

        var plain = client.BuildRequest("POST", "/p", dto, SecurityLevel.L0);
        var withRequestId = client.BuildRequest("POST", "/p", dto, SecurityLevel.L0, "req-dto-001");
        var withSubMch = client.BuildRequest("POST", "/p", dto, SecurityLevel.L0, "req-dto-002", "PLF-SUB-001");

        foreach (var draft in new[] { plain, withRequestId, withSubMch })
        {
            Assert.Equal(JsonSerializer.SerializeToUtf8Bytes(dto), draft.WireBody);
        }
        Assert.Equal("req-dto-001", withRequestId.Headers[WopHeaders.RequestId]);
        Assert.Equal("req-dto-002", withSubMch.Headers[WopHeaders.RequestId]);
        Assert.Equal("PLF-SUB-001", withSubMch.Headers[WopHeaders.SubMchId]);
    }

    [Fact]
    public void Execute六档重载_DTO归一后交由transport()
    {
        var dto = new PayDto { OrderNo = "20261215006", Amount = 2 };
        var expected = JsonSerializer.SerializeToUtf8Bytes(dto);

        var instanceTransport = new RecordingTransport();
        var instanceClient = WopClientTests.RsaBuilder().Build(instanceTransport);
        instanceClient.Execute("POST", "/p", dto, SecurityLevel.L0);
        instanceClient.Execute("POST", "/p", dto, SecurityLevel.L0, "req-dto-003");
        instanceClient.Execute("POST", "/p", dto, SecurityLevel.L0, "req-dto-004", "PLF-SUB-001");

        var explicitTransport = new RecordingTransport();
        var client = Client();
        client.Execute(explicitTransport, "POST", "/p", dto, SecurityLevel.L0);
        client.Execute(explicitTransport, "POST", "/p", dto, SecurityLevel.L0, "req-dto-005");
        var (_, response) = client.Execute(explicitTransport, "POST", "/p", dto, SecurityLevel.L0, "req-dto-006", "PLF-SUB-001");

        Assert.Equal(3, instanceTransport.Calls);
        Assert.Equal(expected, instanceTransport.Last!.WireBody);
        Assert.Equal(3, explicitTransport.Calls);
        Assert.Equal(expected, explicitTransport.Last!.WireBody);
        Assert.Equal("PLF-SUB-001", explicitTransport.Last.Headers[WopHeaders.SubMchId]);
        Assert.Equal(200, response.StatusCode);

        // 每个 DTO Execute 重载都必须把 requestId 透传到签名头（丢弃即在此失败）
        Assert.Equal("req-dto-003", instanceTransport.Drafts[1].Headers[WopHeaders.RequestId]);
        Assert.Equal("req-dto-004", instanceTransport.Drafts[2].Headers[WopHeaders.RequestId]);
        Assert.Equal("req-dto-005", explicitTransport.Drafts[1].Headers[WopHeaders.RequestId]);
        Assert.Equal("req-dto-006", explicitTransport.Drafts[2].Headers[WopHeaders.RequestId]);
    }
}
