using System;
using System.Text;
using System.Text.Json;

namespace Wop.Sdk;

/// <summary>请求 body 归一化：把入参收敛为 wire 字节，之后与既有 byte[] 链路逐字节同路
/// （digest 与 L2 加密覆盖归一后的字节）。</summary>
internal static class RequestBody
{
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
            return JsonSerializer.SerializeToUtf8Bytes(body);
        }
        catch (Exception e) when (e is JsonException or NotSupportedException or ArgumentException)
        {
            throw new WopException(WopErrorCode.Config, "body 无法序列化为 JSON：" + e.Message);
        }
    }
}
