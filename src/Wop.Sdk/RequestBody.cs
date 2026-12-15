using System;
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Wop.Sdk;

/// <summary>请求 body 归一化：把入参收敛为 wire 字节，之后与既有 byte[] 链路逐字节同路
/// （digest 与 L2 加密覆盖归一后的字节）。</summary>
internal static class RequestBody
{
    static readonly TimeSpan PlatformOffset = TimeSpan.FromHours(8);
    internal static readonly JsonSerializerOptions EncodeOptions = CreateEncodeOptions();

    static JsonSerializerOptions CreateEncodeOptions()
    {
        var options = new JsonSerializerOptions { IncludeFields = true };
        options.Converters.Add(new DateTimeConverter());
        options.Converters.Add(new DateTimeOffsetConverter());
        options.Converters.Add(new BigIntegerConverter());
        options.Converters.Add(new FloatConverter());
        options.Converters.Add(new RejectConverter<TimeSpan>());
#if NET7_0_OR_GREATER
        options.Converters.Add(new Int128Converter());
        options.Converters.Add(new UInt128Converter());
#endif
#if NET6_0_OR_GREATER
        options.Converters.Add(new DateOnlyConverter());
        options.Converters.Add(new HalfConverter());
        options.Converters.Add(new RejectConverter<TimeOnly>());
#else
        options.Converters.Add(RejectTimeOnlyByName.Instance);
#endif
        return options;
    }

    /// <summary>归一为 wire 字节；null 表示无 body（digest 头缺席，D2）。</summary>
    internal static byte[]? Encode(object? body)
    {
        if (body is null || body is byte[] { Length: 0 } || body is string { Length: 0 })
        {
            return null;
        }
        if (body is byte[] bytes)
        {
            return bytes;
        }
        if (body is string text)
        {
            return Encoding.UTF8.GetBytes(text);
        }
        try
        {
            return JsonSerializer.SerializeToUtf8Bytes(body, EncodeOptions);
        }
        // 致命异常与调用方主动取消不属于「body 无法编码」，原样上抛
        catch (Exception e) when (e is not WopException
                                   and not OperationCanceledException
                                   and not OutOfMemoryException
                                   and not StackOverflowException)
        {
            throw new WopException(WopErrorCode.Config, "body 无法序列化为 JSON：" + e.Message);
        }
    }

    static string FormatInstant(DateTime value)
    {
        var wall = value.Kind == DateTimeKind.Unspecified
            ? value
            : new DateTimeOffset(value).ToOffset(PlatformOffset).DateTime;
        var text = wall.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        return wall.Ticks % TimeSpan.TicksPerSecond == 0
            ? text
            : text + "." + wall.Millisecond.ToString("000", CultureInfo.InvariantCulture);
    }

    sealed class DateTimeConverter : JsonConverter<DateTime>
    {
        public override DateTime Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException("请求体编码器只写不读");

        public override void Write(Utf8JsonWriter writer, DateTime value, JsonSerializerOptions options) =>
            writer.WriteStringValue(FormatInstant(value));

        public override void WriteAsPropertyName(Utf8JsonWriter writer, DateTime value, JsonSerializerOptions options) =>
            writer.WritePropertyName(FormatInstant(value));
    }

    sealed class DateTimeOffsetConverter : JsonConverter<DateTimeOffset>
    {
        public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException("请求体编码器只写不读");

        public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options) =>
            writer.WriteStringValue(FormatInstant(value.ToOffset(PlatformOffset).DateTime));

        public override void WriteAsPropertyName(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options) =>
            writer.WritePropertyName(FormatInstant(value.ToOffset(PlatformOffset).DateTime));
    }

#if NET6_0_OR_GREATER
    sealed class DateOnlyConverter : JsonConverter<DateOnly>
    {
        public override DateOnly Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException("请求体编码器只写不读");

        public override void Write(Utf8JsonWriter writer, DateOnly value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));

        public override void WriteAsPropertyName(Utf8JsonWriter writer, DateOnly value, JsonSerializerOptions options) =>
            writer.WritePropertyName(value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
    }

    /// <summary>System.Text.Json 把非有限 Half 的键写成 "NaN" 等字符串；这里在值位置与键位置统一拒绝，
    /// 有限值仍由内置转换器写出。</summary>
    sealed class HalfConverter : JsonConverter<Half>
    {
        static readonly JsonConverter<Half> BuiltIn = (JsonConverter<Half>)JsonSerializerOptions.Default.GetConverter(typeof(Half));

        public override Half Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException("请求体编码器只写不读");

        public override void Write(Utf8JsonWriter writer, Half value, JsonSerializerOptions options)
        {
            if (Half.IsNaN(value) || Half.IsInfinity(value)) throw Reject();
            BuiltIn.Write(writer, value, options);
        }

        public override void WriteAsPropertyName(Utf8JsonWriter writer, Half value, JsonSerializerOptions options)
        {
            if (Half.IsNaN(value) || Half.IsInfinity(value)) throw Reject();
            BuiltIn.WriteAsPropertyName(writer, value, options);
        }

        static NotSupportedException Reject() => new("Half 的 NaN 与无穷没有平台契约 JSON 表示；");
    }
#else
    /// <summary>netstandard2.0 编译不出 TimeOnly：按运行时类型识别并拒绝，与 net8.0 资产同一契约。</summary>
    internal sealed class RejectTimeOnlyByName : JsonConverterFactory
    {
        internal static readonly RejectTimeOnlyByName Instance = new();

        public override bool CanConvert(Type typeToConvert) =>
            typeToConvert.FullName == "System.TimeOnly" && typeToConvert.Assembly == typeof(object).Assembly;

        public override JsonConverter CreateConverter(Type typeToConvert, JsonSerializerOptions options) =>
            (JsonConverter)Activator.CreateInstance(typeof(RejectConverter<>).MakeGenericType(typeToConvert));
    }
#endif

    /// <summary>System.Text.Json 把非有限 float 的键写成 "NaN" 等字符串；值位置内置写入已拒绝非有限值，
    /// 这里只守键位置，有限值仍由内置转换器写出。</summary>
    sealed class FloatConverter : JsonConverter<float>
    {
        static readonly JsonConverter<float> BuiltIn = (JsonConverter<float>)JsonSerializerOptions.Default.GetConverter(typeof(float));

        public override float Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException("请求体编码器只写不读");

        public override void Write(Utf8JsonWriter writer, float value, JsonSerializerOptions options) =>
            BuiltIn.Write(writer, value, options);

        public override void WriteAsPropertyName(Utf8JsonWriter writer, float value, JsonSerializerOptions options)
        {
            if (float.IsNaN(value) || float.IsInfinity(value))
            {
                throw new NotSupportedException("float 的 NaN 与无穷没有平台契约 JSON 表示；");
            }
            BuiltIn.WriteAsPropertyName(writer, value, options);
        }
    }

    /// <summary>默认反射编码把 BigInteger 拆成 IsZero、Sign 等属性对象，数值丢失；Int128 / UInt128 的字典键
    /// 写出数字后跟多余字节。这里值位置与键位置统一输出十进制数字串。</summary>
    abstract class DecimalDigitsConverter<T> : JsonConverter<T>
    {
        protected abstract string Digits(T value);

        public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException("请求体编码器只写不读");

        public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
            writer.WriteRawValue(Digits(value));

        public override void WriteAsPropertyName(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
            writer.WritePropertyName(Digits(value));
    }

    sealed class BigIntegerConverter : DecimalDigitsConverter<BigInteger>
    {
        protected override string Digits(BigInteger value) => value.ToString(CultureInfo.InvariantCulture);
    }

#if NET7_0_OR_GREATER
    sealed class Int128Converter : DecimalDigitsConverter<Int128>
    {
        protected override string Digits(Int128 value) => value.ToString(CultureInfo.InvariantCulture);
    }

    sealed class UInt128Converter : DecimalDigitsConverter<UInt128>
    {
        protected override string Digits(UInt128 value) => value.ToString(CultureInfo.InvariantCulture);
    }
#endif

    sealed class RejectConverter<T> : JsonConverter<T>
    {
        const string NoContract = " 没有平台契约 JSON 表示";

        public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException(typeof(T).Name + NoContract);

        // 序列化器会在本句后追加「The unsupported member type …」定位信息
        public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
            throw new NotSupportedException(typeof(T).Name + NoContract + "；");

        public override void WriteAsPropertyName(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
            throw new NotSupportedException(typeof(T).Name + NoContract + "；");
    }
}
