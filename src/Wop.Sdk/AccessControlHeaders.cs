namespace Wop.Sdk;

/// <summary>访问控制头（§5.1）：x-wop-access-mode 与 x-wop-api-version。
/// 两者均为请求级可选头，携带即必须在签名前写入 headers 并自动纳入 signedHeaders；
/// 缺席不伪造头（签的是实际发送内容）。</summary>
internal static class AccessControlHeaders
{
    /// <summary>访问模式：正式（缺省）。</summary>
    internal const string ModePublic = "public";

    /// <summary>访问模式：预览（必须同时指定 apiVersion）。</summary>
    internal const string ModePreview = "preview";

    /// <summary>校验并归一化访问控制头：null/空白 → 未设置；mode trim 后大小写敏感
    /// 仅接受 public/preview；apiVersion 必须为正整数；preview 必须同时指定版本。
    /// 违规抛配置类异常（构造即拒）。</summary>
    internal static (string? Mode, int? Version) Resolve(string? accessMode, int? apiVersion)
    {
        var mode = NormalizeMode(accessMode);
        if (apiVersion.HasValue && apiVersion.Value <= 0)
        {
            throw new WopException(WopErrorCode.Config,
                "apiVersion 必须为正整数（实际 " + apiVersion.Value + "）");
        }
        if (mode == ModePreview && !apiVersion.HasValue)
        {
            throw new WopException(WopErrorCode.Config,
                "accessMode=preview 时必须同时设置 apiVersion");
        }
        return (mode, apiVersion);
    }

    /// <summary>模式归一化：null/空白 → 未设置；trim 后按契约小写精确匹配，其余拒绝。</summary>
    private static string? NormalizeMode(string? raw)
    {
        if (raw == null || raw.Length == 0)
        {
            return null;
        }
        var trimmed = raw.Trim();
        if (trimmed.Length == 0)
        {
            return null;
        }
        if (trimmed != ModePublic && trimmed != ModePreview)
        {
            throw new WopException(WopErrorCode.Config,
                "accessMode 仅接受 public/preview（实际 " + trimmed + "）");
        }
        return trimmed;
    }
}
