using System;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Security;
using Wop.Sdk;
using Xunit;

/// <summary>请求体编码保真（附录 O6）：十进制、时间格式与无法编码值的线上字节契约。</summary>
public class EncodingFidelityTests
{
    static WopClient Client() => WopClientTests.RsaBuilder().Build();

    static string Wire(object body) =>
        Encoding.UTF8.GetString(Client().BuildRequest("POST", "/api/vec", body, SecurityLevel.L0).WireBody!);

    static string Sha256Header(byte[] data) =>
        "sha-256 " + Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    static DateTime LocalInstant(DateTime utc)
    {
        var localWall = TimeZoneInfo.ConvertTimeFromUtc(utc, TimeZoneInfo.Local);
        return DateTime.SpecifyKind(localWall, DateTimeKind.Local);
    }

    public static IEnumerable<object[]> WireVectors()
    {
        var offset8 = TimeSpan.FromHours(8);
        yield return new object[] { "V1", new DateTimeOffset(2026, 12, 15, 17, 0, 0, offset8), "\"2026-12-15 17:00:00\"" };
        yield return new object[] { "V2", new DateTimeOffset(2026, 12, 15, 17, 0, 0, offset8).AddTicks(1_230_000), "\"2026-12-15 17:00:00.123\"" };
        yield return new object[] { "V3", new DateTimeOffset(2026, 12, 15, 17, 0, 0, offset8).AddTicks(1_234_567), "\"2026-12-15 17:00:00.123\"" };
        yield return new object[] { "V3 仅亚毫秒", new DateTimeOffset(2026, 12, 15, 17, 0, 0, offset8).AddTicks(1), "\"2026-12-15 17:00:00.000\"" };
        yield return new object[] { "V4", new DateTimeOffset(2026, 12, 15, 9, 0, 0, TimeSpan.Zero), "\"2026-12-15 17:00:00\"" };
        yield return new object[] { "V5", new DateTimeOffset(2026, 12, 15, 4, 0, 0, TimeSpan.FromHours(-5)), "\"2026-12-15 17:00:00\"" };
        yield return new object[] { "V6", new DateTimeOffset(2026, 12, 15, 20, 0, 0, TimeSpan.Zero), "\"2026-12-16 04:00:00\"" };
        yield return new object[] { "V7", new DateOnly(2026, 12, 15), "\"2026-12-15\"" };
        yield return new object[] { "V8", 1.10m, "1.10" };
        yield return new object[] { "V9", 0.0000001m, "0.0000001" };
        yield return new object[] { "V10", 1E+21m, "1000000000000000000000" };
        yield return new object[] { "V11", 1234567890123456789L, "1234567890123456789" };
        yield return new object[] { "float", 0.1f, "0.1" };
        yield return new object[] { "Half", (Half)0.1f, "0.1" };
        yield return new object[] { "DateTime Unspecified", new DateTime(2026, 12, 15, 17, 0, 0, DateTimeKind.Unspecified), "\"2026-12-15 17:00:00\"" };
        yield return new object[] { "DateTime Unspecified ms", new DateTime(2026, 12, 15, 17, 0, 0, DateTimeKind.Unspecified).AddTicks(1_234_567), "\"2026-12-15 17:00:00.123\"" };
        yield return new object[] { "DateTime Utc", new DateTime(2026, 12, 15, 9, 0, 0, DateTimeKind.Utc), "\"2026-12-15 17:00:00\"" };
        yield return new object[] { "DateTime Utc rollover", new DateTime(2026, 12, 15, 20, 0, 0, DateTimeKind.Utc), "\"2026-12-16 04:00:00\"" };
        yield return new object[] { "DateTime Local", LocalInstant(new DateTime(2026, 12, 15, 9, 0, 0, DateTimeKind.Utc)), "\"2026-12-15 17:00:00\"" };
        yield return new object[] { "DateTime Local ms", LocalInstant(new DateTime(2026, 12, 15, 9, 0, 0, DateTimeKind.Utc).AddTicks(1_234_567)), "\"2026-12-15 17:00:00.123\"" };
    }

    [Theory]
    [MemberData(nameof(WireVectors))]
    public void 编码保真_线上字节等于契约向量(string vector, object input, string expectedWire)
    {
        var draft = Client().BuildRequest("POST", "/api/vec", input, SecurityLevel.L0);
        var expected = Encoding.UTF8.GetBytes(expectedWire);
        Assert.True(
            expected.AsSpan().SequenceEqual(draft.WireBody),
            $"{vector}: 期望 {expectedWire}，实际 {Encoding.UTF8.GetString(draft.WireBody!)}");
        Assert.Equal(Sha256Header(expected), draft.Headers[WopHeaders.ContentDigest]);
    }

    sealed class OrderDto
    {
        public DateTime At { get; set; }
        public DateTimeOffset PaidAt { get; set; }
        public DateOnly Day { get; set; }
        public decimal Amount { get; set; }
        public long Id { get; set; }
    }

    [Fact]
    public void DTO属性_按声明类型契约编码且保持默认命名()
    {
        var dto = new OrderDto
        {
            At = new DateTime(2026, 12, 15, 17, 0, 0, DateTimeKind.Unspecified),
            PaidAt = new DateTimeOffset(2026, 12, 15, 9, 0, 0, TimeSpan.Zero).AddTicks(1_230_000),
            Day = new DateOnly(2026, 12, 15),
            Amount = 1.10m,
            Id = 1234567890123456789L,
        };

        var draft = Client().BuildRequest("POST", "/api/dto", dto, SecurityLevel.L0);

        Assert.Equal(
            "{\"At\":\"2026-12-15 17:00:00\",\"PaidAt\":\"2026-12-15 17:00:00.123\",\"Day\":\"2026-12-15\",\"Amount\":1.10,\"Id\":1234567890123456789}",
            Encoding.UTF8.GetString(draft.WireBody!));
    }

    [Fact]
    public void 嵌套List与Dictionary_同契约编码()
    {
        var body = new Dictionary<string, object>
        {
            ["when"] = new DateTimeOffset(2026, 12, 15, 9, 0, 0, TimeSpan.Zero).AddTicks(1_230_000),
            ["at"] = new DateTime(2026, 12, 15, 17, 0, 0, DateTimeKind.Unspecified),
            ["amount"] = 1.10m,
            ["day"] = new DateOnly(2026, 12, 15),
            ["list"] = new List<object>
            {
                new DateTimeOffset(2026, 12, 15, 9, 0, 0, TimeSpan.Zero),
                1E+21m,
            },
        };

        var draft = Client().BuildRequest("POST", "/api/nested", body, SecurityLevel.L0);

        Assert.Equal(
            "{\"when\":\"2026-12-15 17:00:00.123\",\"at\":\"2026-12-15 17:00:00\",\"amount\":1.10,\"day\":\"2026-12-15\",\"list\":[\"2026-12-15 17:00:00\",1000000000000000000000]}",
            Encoding.UTF8.GetString(draft.WireBody!));
    }

    [Fact]
    public void 字典键_同契约编码()
    {
        Assert.Equal(
            "{\"2026-12-15 17:00:00\":1}",
            Wire(new Dictionary<DateTimeOffset, int> { [new DateTimeOffset(2026, 12, 15, 9, 0, 0, TimeSpan.Zero)] = 1 }));
        Assert.Equal(
            "{\"2026-12-15 17:00:00.123\":2}",
            Wire(new Dictionary<DateTime, int>
            {
                [new DateTime(2026, 12, 15, 17, 0, 0, DateTimeKind.Unspecified).AddTicks(1_230_000)] = 2,
            }));
        Assert.Equal(
            "{\"2026-12-15\":3}",
            Wire(new Dictionary<DateOnly, int> { [new DateOnly(2026, 12, 15)] = 3 }));
    }

    [Fact]
    public void 二进制浮点_往返读回相等()
    {
        var draft = Client().BuildRequest("POST", "/api/f", new { value = 0.1d }, SecurityLevel.L0);

        using var doc = JsonDocument.Parse(draft.WireBody!);
        var read = doc.RootElement.GetProperty("value").GetDouble();
        Assert.Equal(BitConverter.DoubleToInt64Bits(0.1d), BitConverter.DoubleToInt64Bits(read));
    }

    [Fact]
    public void 编码选项只写不读()
    {
        Assert.Throws<NotSupportedException>(() =>
            JsonSerializer.Deserialize<DateTime>("\"2026-12-15 17:00:00\"", RequestBody.EncodeOptions));
        Assert.Throws<NotSupportedException>(() =>
            JsonSerializer.Deserialize<DateTimeOffset>("\"2026-12-15 17:00:00\"", RequestBody.EncodeOptions));
        Assert.Throws<NotSupportedException>(() =>
            JsonSerializer.Deserialize<DateOnly>("\"2026-12-15\"", RequestBody.EncodeOptions));
        Assert.Throws<NotSupportedException>(() =>
            JsonSerializer.Deserialize<TimeSpan>("\"01:00:00\"", RequestBody.EncodeOptions));
        Assert.Throws<NotSupportedException>(() =>
            JsonSerializer.Deserialize<TimeOnly>("\"17:00:00\"", RequestBody.EncodeOptions));
        Assert.Throws<NotSupportedException>(() =>
            JsonSerializer.Deserialize<float>("1.5", RequestBody.EncodeOptions));
        Assert.Throws<NotSupportedException>(() =>
            JsonSerializer.Deserialize<Half>("1.5", RequestBody.EncodeOptions));
        Assert.Throws<NotSupportedException>(() =>
            JsonSerializer.Deserialize<BigInteger>("1", RequestBody.EncodeOptions));
    }

    [Fact]
    public void 空对象空数组与null_保持合法忠实表示()
    {
        var draft = Client().BuildRequest("POST", "/api/empty", new
        {
            Empty = new { },
            Items = Array.Empty<int>(),
            Missing = (string?)null,
        }, SecurityLevel.L0);

        Assert.Equal(
            "{\"Empty\":{},\"Items\":[],\"Missing\":null}",
            Encoding.UTF8.GetString(draft.WireBody!));
    }

    public static IEnumerable<object[]> NonFiniteValues()
    {
        yield return new object[] { double.NaN };
        yield return new object[] { double.PositiveInfinity };
        yield return new object[] { double.NegativeInfinity };
        yield return new object[] { float.NaN };
        yield return new object[] { float.PositiveInfinity };
        yield return new object[] { float.NegativeInfinity };
        yield return new object[] { Half.NaN };
        yield return new object[] { Half.PositiveInfinity };
        yield return new object[] { Half.NegativeInfinity };
    }

    [Theory]
    [MemberData(nameof(NonFiniteValues))]
    public void 非有限值_配置类错误且不签名不触网(object value)
    {
        AssertConfigErrorBeforeSigning(new { value });
    }

    sealed class Looped
    {
        public Looped? Self { get; set; }
    }

    public static IEnumerable<object[]> UnsupportedInputs()
    {
        yield return new object[] { TimeSpan.FromHours(1) };
        yield return new object[] { new { span = TimeSpan.FromHours(1) } };
        yield return new object[] { new Dictionary<TimeSpan, int> { [TimeSpan.Zero] = 1 } };
        yield return new object[] { new TimeOnly(17, 0, 0) };
        yield return new object[] { new { time = new TimeOnly(17, 0, 0) } };
        yield return new object[] { typeof(int) };
        yield return new object[] { new Func<int>(() => 1) };
        yield return new object[] { (IntPtr)5 };
        var looped = new Looped();
        looped.Self = looped;
        yield return new object[] { looped };
    }

    [Theory]
    [MemberData(nameof(UnsupportedInputs))]
    public void 不支持类型_配置类错误且不签名不触网(object body)
    {
        AssertConfigErrorBeforeSigning(body);
    }

    internal sealed class RecordingTransport : IWopTransport
    {
        public int Calls;

        public TransportResponse Send(RequestDraft draft)
        {
            Calls++;
            return new TransportResponse(200, new Dictionary<string, string>(), Array.Empty<byte>());
        }
    }

    /// <summary>签名探针：SM2 签名从注入随机源取 k，读取次数即签名器被调用的次数。</summary>
    internal sealed class CountingRandom : SecureRandom
    {
        public int Draws;

        public override void NextBytes(byte[] bytes)
        {
            Draws++;
            base.NextBytes(bytes);
        }

        public override void NextBytes(byte[] bytes, int off, int len)
        {
            Draws++;
            base.NextBytes(bytes, off, len);
        }

        public override void NextBytes(Span<byte> buffer)
        {
            Draws++;
            base.NextBytes(buffer);
        }
    }

    internal static void AssertConfigErrorBeforeSigning(object body)
    {
        var random = new CountingRandom();
        var transport = new RecordingTransport();
        var client = WopClientTests.Sm2Builder().WithRandom(random).Build(transport);
        client.BuildRequest("POST", "/p", new { ok = 1 }, SecurityLevel.L0);
        Assert.True(random.Draws > 0);
        random.Draws = 0;

        var execute = Assert.Throws<WopException>(
            () => client.Execute("POST", "/p", body, SecurityLevel.L0));
        Assert.Equal(WopErrorCode.Config, execute.ErrorCode);
        Assert.Contains("body 无法序列化为 JSON", execute.Message);
        Assert.Equal(0, transport.Calls);
        Assert.Equal(0, random.Draws);

        var build = Assert.Throws<WopException>(
            () => client.BuildRequest("POST", "/p", body, SecurityLevel.L0));
        Assert.Equal(WopErrorCode.Config, build.ErrorCode);
        Assert.Equal(0, transport.Calls);
        Assert.Equal(0, random.Draws);
    }
}
