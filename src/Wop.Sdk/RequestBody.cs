using System;
using System.Text;
using System.Text.Json;

namespace Wop.Sdk;

/// <summary>请求 body 归一化（F2 出向）：把商户传入的三类值收敛为 wire 字节，
/// 之后与既有 byte[] 链路逐字节同路（digest 覆盖归一后的字节，L2 加密归一后的字节）。
/// none = null / 空字节 / 空串；raw = byte[] 原字节、string UTF-8 原文（不加 JSON 引号）；
/// value = 其余对象经 System.Text.Json 编码为 UTF-8 JSON。</summary>
internal static class RequestBody
{
    /// <summary>归一为 wire 字节；null 表示无 body（digest 头缺席，D2）。
    /// 序列化器拒绝编码（JsonException / NotSupportedException / ArgumentException）时，
    /// 在签名与网络 IO 之前抛配置类明确错误，消息携带底层原因；
    /// DTO getter 自行抛出的其他异常原样上抛，不封装。</summary>
    internal static byte[]? Encode(object? body)
    {
        if (body is null)
        {
            return null;
        }
        if (body is byte[] bytes)
        {
            return bytes.Length == 0 ? null : bytes;
        }
        if (body is string text)
        {
            return text.Length == 0 ? null : Encoding.UTF8.GetBytes(text);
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
