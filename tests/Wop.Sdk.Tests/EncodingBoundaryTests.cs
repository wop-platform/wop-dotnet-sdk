using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Numerics;
using System.Text;
using System.Text.Json.Serialization;
using Wop.Sdk;
using Xunit;

/// <summary>请求体编码边界（附录 O6.5）：无法编码的值一律配置类错误，公开字段落线，数值类型不变形。</summary>
public class EncodingBoundaryTests
{
    static string Wire(object body) =>
        Encoding.UTF8.GetString(WopClientTests.RsaBuilder().Build().BuildRequest("POST", "/p", body, SecurityLevel.L0).WireBody!);

    static readonly Dictionary<string, Func<object>> Unencodable = new()
    {
        ["MemoryStream"] = () => new MemoryStream(new byte[] { 1 }),
        ["FileStream 属性"] = () => new StreamHolder
        {
            S = new FileStream(Path.GetTempFileName(), FileMode.Open, FileAccess.Read, FileShare.None, 1, FileOptions.DeleteOnClose),
        },
        ["Encoding.UTF8"] = () => Encoding.UTF8,
        ["ReadOnlySpan 属性"] = () => new SpanHolder(),
        ["非零下界数组"] = () => Array.CreateInstance(typeof(int), new[] { 2 }, new[] { 1 }),
        ["IPAddress"] = () => IPAddress.Parse("10.0.0.1"),
    };

    public static IEnumerable<object[]> UnencodableInputs() => Unencodable.Keys.Select(name => new object[] { name });

    [Theory]
    [MemberData(nameof(UnencodableInputs))]
    public void 序列化器之外抛出的异常_配置类错误且不签名不触网(string input)
    {
        var body = Unencodable[input]();
        try
        {
            EncodingFidelityTests.AssertConfigErrorBeforeSigning(body);
        }
        finally
        {
            (body as IDisposable)?.Dispose();
        }
    }

    static readonly Dictionary<Type, Func<Exception>> NotWrapped = new()
    {
        [typeof(WopException)] = () => new WopException(WopErrorCode.Config, "getter 自己的配置错误"),
        [typeof(OperationCanceledException)] = () => new OperationCanceledException("getter 取消"),
        [typeof(OutOfMemoryException)] = () => new OutOfMemoryException("getter 内存耗尽"),
        [typeof(StackOverflowException)] = () => new StackOverflowException(),
    };

    public static IEnumerable<object[]> NotWrappedInputs() => NotWrapped.Keys.Select(type => new object[] { type });

    [Theory]
    [MemberData(nameof(NotWrappedInputs))]
    public void 配置错误取消与致命异常_不二次包装(Type type)
    {
        Assert.IsType(type, Record.Exception(() => Wire(new ThrowingGetter(NotWrapped[type]))));
    }

    static readonly Dictionary<string, Func<object>> NonFiniteKeys = new()
    {
        ["object 键 double.NaN"] = () => new Dictionary<object, object> { [double.NaN] = 1 },
        ["object 键 double.+Inf"] = () => new Dictionary<object, object> { [double.PositiveInfinity] = 1 },
        ["object 键 double.-Inf"] = () => new Dictionary<object, object> { [double.NegativeInfinity] = 1 },
        ["object 键 float.NaN"] = () => new Dictionary<object, object> { [float.NaN] = 1 },
        ["object 键 float.+Inf"] = () => new Dictionary<object, object> { [float.PositiveInfinity] = 1 },
        ["object 键 float.-Inf"] = () => new Dictionary<object, object> { [float.NegativeInfinity] = 1 },
        ["object 键 Half.NaN"] = () => new Dictionary<object, object> { [Half.NaN] = 1 },
        ["object 键 Half.+Inf"] = () => new Dictionary<object, object> { [Half.PositiveInfinity] = 1 },
        ["object 键 Half.-Inf"] = () => new Dictionary<object, object> { [Half.NegativeInfinity] = 1 },
        ["类型键 float.NaN"] = () => new Dictionary<float, int> { [float.NaN] = 1 },
        ["类型键 Half.NaN"] = () => new Dictionary<Half, int> { [Half.NaN] = 1 },
    };

    public static IEnumerable<object[]> NonFiniteKeyInputs() => NonFiniteKeys.Keys.Select(name => new object[] { name });

    [Theory]
    [MemberData(nameof(NonFiniteKeyInputs))]
    public void 非有限数值作字典键_配置类错误且不签名不触网(string input)
    {
        EncodingFidelityTests.AssertConfigErrorBeforeSigning(NonFiniteKeys[input]());
    }

    [Fact]
    public void 有限浮点作字典键_形态不变()
    {
        Assert.Equal("{\"1.5\":1}", Wire(new Dictionary<double, int> { [1.5d] = 1 }));
        Assert.Equal("{\"1.5\":1}", Wire(new Dictionary<float, int> { [1.5f] = 1 }));
        Assert.Equal("{\"1.5\":1}", Wire(new Dictionary<Half, int> { [(Half)1.5f] = 1 }));
    }

    [Fact]
    public void 公共字段落线()
    {
        Assert.Equal("{\"OrderNo\":\"1\",\"Amount\":2}", Wire(new FieldDto { OrderNo = "1", Amount = 2 }));
        Assert.Equal("{\"X\":3,\"Y\":4}", Wire(new ReadOnlyPoint(3, 4)));
        Assert.Equal("{\"P\":1,\"F\":2}", Wire(new RecordWithField(1)));
    }

    [Fact]
    public void ValueTuple落线为Item字段()
    {
        Assert.Equal("{\"Item1\":1,\"Item2\":\"a\"}", Wire((1, "a")));
        Assert.Equal("{\"Item1\":1,\"Item2\":\"a\"}", Wire((A: 1, B: "a")));
    }

    [Fact]
    public void 非公共与静态与JsonIgnore字段不落线()
    {
        Assert.Equal("{\"Pub\":1}", Wire(new FieldVisibility()));
        Assert.Equal("{\"Kept\":2}", Wire(new IgnoredField()));
    }

    [Fact]
    public void BigInteger_输出十进制数字串()
    {
        var big = BigInteger.Pow(10, 40);

        Assert.Equal("10000000000000000000000000000000000000000", Wire(big));
        Assert.Equal(
            "{\"n\":-123456789012345678901234567890}",
            Wire(new { n = BigInteger.Parse("-123456789012345678901234567890") }));
        Assert.Equal("[0,5]", Wire(new object[] { BigInteger.Zero, new BigInteger(5) }));
    }

    [Fact]
    public void BigInteger_作字典键输出同一文本()
    {
        var big = BigInteger.Pow(10, 40);

        Assert.Equal("{\"10000000000000000000000000000000000000000\":1}", Wire(new Dictionary<BigInteger, int> { [big] = 1 }));
        Assert.Equal("{\"10000000000000000000000000000000000000000\":1}", Wire(new Dictionary<object, object> { [big] = 1 }));
    }

    [Fact]
    public void 拒绝文案与序列化器定位信息用分号分隔()
    {
        var ex = Assert.Throws<WopException>(() => Wire(new { d = TimeSpan.Zero }));

        Assert.Equal(WopErrorCode.Config, ex.ErrorCode);
        Assert.Contains("TimeSpan 没有平台契约 JSON 表示；", ex.Message);
    }

    sealed class FieldDto
    {
        public string OrderNo = "";
        public int Amount;
    }

    readonly struct ReadOnlyPoint
    {
        public readonly int X;
        public readonly int Y;

        public ReadOnlyPoint(int x, int y)
        {
            X = x;
            Y = y;
        }
    }

    sealed record RecordWithField(int P)
    {
        public int F = 2;
    }

    sealed class FieldVisibility
    {
        public int Pub = 1;
        private int priv = 2;
        internal int Intern = 3;
        public static int Stat = 5;

        public override string ToString() => priv.ToString();
    }

    sealed class IgnoredField
    {
        [JsonIgnore] public int Ignored = 1;
        public int Kept = 2;
    }

    sealed class SpanHolder
    {
        public ReadOnlySpan<byte> Data => ReadOnlySpan<byte>.Empty;
    }

    sealed class StreamHolder : IDisposable
    {
        public Stream? S { get; set; }

        public void Dispose() => S?.Dispose();
    }

    sealed class ThrowingGetter
    {
        readonly Func<Exception> make;

        public ThrowingGetter(Func<Exception> make) => this.make = make;

        public int Value => throw make();
    }
}
