using System;
using System.Globalization;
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
        var options = new JsonSerializerOptions();
        options.Converters.Add(new DateTimeConverter());
        options.Converters.Add(new DateTimeOffsetConverter());
        options.Converters.Add(new RejectConverter<TimeSpan>());
#if NET6_0_OR_GREATER
        options.Converters.Add(new DateOnlyConverter());
        options.Converters.Add(new RejectConverter<TimeOnly>());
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
        catch (Exception e) when (e is JsonException or NotSupportedException or ArgumentException)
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

    sealed class RejectConverter<T> : JsonConverter<T>
    {
        public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException(typeof(T).Name + " 没有平台契约 JSON 表示");

        public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
            throw new NotSupportedException(typeof(T).Name + " 没有平台契约 JSON 表示");

        public override void WriteAsPropertyName(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
            throw new NotSupportedException(typeof(T).Name + " 没有平台契约 JSON 表示");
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
#endif
}
