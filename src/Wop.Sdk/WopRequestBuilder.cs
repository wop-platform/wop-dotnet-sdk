using System.Globalization;

namespace Wop.Sdk;

/// <summary>API 路由环境，与网关地址无关。</summary>
public enum ApiEnvironment { Prod, Gray, Draft }

/// <summary>单次请求。选定路由后只能构建或发送。</summary>
public class WopRequest
{
    private readonly WopClient _client;
    private readonly string _method;
    private readonly string _path;
    private readonly byte[]? _body;
    private readonly SecurityLevel _level;
    private readonly (string Name, string Value)? _route;

    internal string? RequestIdValue { get; set; }
    internal string? SubMchIdValue { get; set; }
    internal string? ServerRootValue { get; set; }

    internal WopRequest(WopClient client, string method, string path, object? body, SecurityLevel level)
    {
        _client = client;
        _method = method;
        _path = path;
        _body = RequestBody.Encode(body);
        _level = level;
    }

    internal WopRequest Routed(string name, string value) => new(this, name, value);

    private WopRequest(WopRequest source, string name, string value)
        : this(source._client, source._method, source._path, source._body, source._level)
    {
        RequestIdValue = source.RequestIdValue;
        SubMchIdValue = source.SubMchIdValue;
        ServerRootValue = source.ServerRootValue;
        _route = (name, value);
    }

    public RequestDraft Build() =>
        _client.BuildRequest(_method, _path, _body, _level, RequestIdValue, SubMchIdValue, _route);

    public VerifyResult Execute() =>
        _client.Execute(_method, _path, _body, _level, RequestIdValue, SubMchIdValue, ServerRootValue, _route);

    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport) =>
        _client.Execute(transport, _method, _path, _body, _level, RequestIdValue, SubMchIdValue, ServerRootValue, _route);
}

/// <summary>先设置请求选项，最后可选环境或版本号。省略时沿用默认路由。</summary>
public sealed class WopRequestBuilder : WopRequest
{
    internal WopRequestBuilder(WopClient client, string method, string path, object? body, SecurityLevel level)
        : base(client, method, path, body, level) { }

    public WopRequestBuilder RequestId(string requestId)
    {
        RequestIdValue = requestId;
        return this;
    }

    public WopRequestBuilder SubMchId(string subMchId)
    {
        SubMchIdValue = subMchId;
        return this;
    }

    public WopRequestBuilder ServerRoot(string serverRoot)
    {
        ServerRootValue = serverRoot;
        return this;
    }

    public WopRequest ApiEnv(ApiEnvironment environment) =>
        Routed("x-wop-api-env", environment switch
        {
            ApiEnvironment.Prod => "prod",
            ApiEnvironment.Gray => "gray",
            ApiEnvironment.Draft => "draft",
            _ => throw new WopException(WopErrorCode.Config, "API 环境仅支持 prod、gray、draft")
        });

    public WopRequest ApiVer(int version)
    {
        if (version <= 0)
        {
            throw new WopException(WopErrorCode.Config, "API 版本号必须是正整数");
        }
        return Routed("x-wop-api-ver", version.ToString(CultureInfo.InvariantCulture));
    }
}
