using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Org.BouncyCastle.Security;

namespace Wop.Sdk;

/// <summary>WOP 商户客户端（协议核心门面）：出向 BuildRequest（L0/L2 信封）与
/// 入向 VerifyResponse/VerifyCallback（F6 固定顺序校验）。
/// 请求方向：商户私钥加签、平台公钥包 DEK；响应/回调方向：平台公钥验签、商户私钥解包。
/// 线程安全（不可变）。</summary>
public sealed class WopClient
{
    private static readonly object DefaultLock = new();
    private static WopClient? _defaultClient;

    /// <summary>出向日志钩子（附录 I/I3 日志义务）：出向请求构造点收到一行含最终
    /// x-wop-request-id 值的日志（非敏感，豁免脱敏）。null → 缺省写 Console.Out
    /// （I3 INFO 级惯用通道：stderr 在容器采集器侧标 ERROR）。
    /// 测试/编排可整体替换。</summary>
    public static Action<string>? OutboundLogger { get; set; }

    private readonly string _appKey;
    private readonly AlgorithmSuite _suite;
    private readonly AsymmetricKeyMaterial _merchantPrivate;
    private readonly AsymmetricKeyMaterial _platformPublic;
    private readonly long _expiredSeconds;
    private readonly Func<long> _clock;
    private readonly Func<string> _nonceGen;
    private readonly SecureRandom _random;
    private readonly IWopTransport? _transport;
    /// <summary>Failover 候选集：主网关固定优先 + 备用有序去重（§7.3）；空 = 未配置网关。</summary>
    private readonly string[] _candidates;
    private readonly int _maxRetryCount;

    internal WopClient(WopClientBuilder b, IWopTransport? transport)
    {
        _appKey = b.AppKeyValue;
        // Build() 已完成全部前置校验（原子装配，I6），此处不再防御
        _suite = b.SuiteValue!;
        _merchantPrivate = AsymmetricKeyMaterial.ParsePrivate(b.MerchantPrivateKeyValue!, _suite);
        _platformPublic = AsymmetricKeyMaterial.ParsePublic(b.PlatformPublicKeyValue!, _suite);
        _expiredSeconds = b.ExpiredSecondsValue;
        _clock = b.ClockValue;
        _nonceGen = b.NonceGenValue;
        _random = b.RandomValue;
        _transport = transport;
        _candidates = BuildCandidates(b.GatewayBaseUrlValue, b.BackupServerRootsValue);
        _maxRetryCount = b.MaxRetryCountValue;
    }

    /// <summary>候选集：主网关固定优先 + 备用有序，去重保序（§7.3）。</summary>
    private static string[] BuildCandidates(string? primary, IReadOnlyList<string> backups)
    {
        var seen = new List<string>();
        void Add(string? root)
        {
            if (string.IsNullOrWhiteSpace(root)) return;
            var normalized = NormalizeGatewayRoot(root!);
            foreach (var existing in seen)
            {
                // host 大小写已在 NormalizeGatewayRoot 归一；path 大小写敏感，须整串 Ordinal 比较
                if (string.Equals(existing, normalized, StringComparison.Ordinal)) return;
            }
            seen.Add(normalized);
        }
        Add(primary);
        foreach (var backup in backups) Add(backup);
        return seen.ToArray();
    }

    /// <summary>
    /// 网关根地址归一：scheme/host 小写、去默认端口、去尾斜杠（与 §3.4 校验同口径）。
    /// 否则同一台网关的「显式默认端口」或「大小写不同」写法会各占一次重试预算。
    /// </summary>
    private static string NormalizeGatewayRoot(string root)
    {
        var trimmed = root.Trim().TrimEnd('/');
        // 构建期已校验为绝对 HTTPS 地址
        var uri = new Uri(trimmed, UriKind.Absolute);
        // 手拼而非 GetLeftPart：避免对 path 做百分号重编码，改变实际请求地址
        var builder = new System.Text.StringBuilder();
        builder.Append(uri.Scheme.ToLowerInvariant()).Append("://").Append(uri.Host.ToLowerInvariant());
        if (!uri.IsDefaultPort)
        {
            builder.Append(':').Append(uri.Port);
        }
        builder.Append(uri.AbsolutePath.TrimEnd('/'));
        return builder.ToString();
    }

    /// <summary>已装配的算法套件（只读）。</summary>
    public AlgorithmSuite Suite => _suite;

    /// <summary>创建构建器。</summary>
    public static WopClientBuilder Builder() => new();

    /// <summary>惰性：loadDefault → 传输发现 → 构造；缓存复用（K15）。</summary>
    public static WopClient DefaultClient()
    {
        lock (DefaultLock)
        {
            if (_defaultClient == null)
            {
                _defaultClient = FromConfig(WopConfigLoader.LoadDefault());
            }
            return _defaultClient;
        }
    }

    /// <summary>显式配置构造（不进默认实例缓存）。</summary>
    public static WopClient FromConfig(WopSdkConfig config)
    {
        if (config == null)
        {
            throw new WopException(WopErrorCode.Config, "config 为空");
        }
        var transport = config.Transport
                        ?? HttpClientTransport.Create(config.ServerRoot, config.HttpClient);
        return Builder()
            .AppKey(config.AppKey)
            .Suite(config.Suite)
            .MerchantPrivateKey(config.MerchantPrivateKey)
            .PlatformPublicKey(config.PlatformPublicKey)
            .ExpiredSeconds(config.ExpiredSeconds)
            .GatewayBaseUrl(config.ServerRoot)
            .BackupServerRoots(config.BackupServerRoots)
            .MaxRetryCount(config.HttpClient.MaxRetryCount)
            .Build(transport);
    }

    /// <summary>丢弃默认实例与初始化状态；轮换须先 <see cref="WopConfigLoader.ClearCache"/>（K26）。</summary>
    public static void ResetDefault()
    {
        lock (DefaultLock)
        {
            _defaultClient = null;
        }
    }

    // ==================== 出向 ====================

    /// <summary>构造请求草稿（headers + wireBody，零网络 IO；F9：CSPRNG nonce、毫秒时间戳、
    /// expiredSeconds 组装）。除 CSPRNG 值外同输入同输出（幂等）。
    /// D2：无 body（GET/空体）→ digest 头缺席；有 body 必产且必入 signedHeaders（I1）。
    /// L2 需要非空 body。</summary>
    public RequestDraft BuildRequest(string method, string path, byte[]? body, SecurityLevel level) =>
        BuildRequest(method, path, body, level, requestId: null, subMchId: null);

    /// <summary>带商户请求标识的出向构造（wop-specs 附录 I）：<paramref name="requestId"/>
    /// 为不含个人数据的不透明关联标识，恒不入签（签名落盘后写入头）；null/空白 → 缺省生成
    /// UUID 去连字符（头恒存在），显式传值 trim 后原值上行；控制字符（trim 前原值扫描）与
    /// 超长（trim 后 UTF-8 字节 &gt; 128）构造即拒。</summary>
    public RequestDraft BuildRequest(string method, string path, byte[]? body, SecurityLevel level, string? requestId) =>
        BuildRequest(method, path, body, level, requestId, subMchId: null);

    /// <summary>带 ISV 子商户身份的出向构造（ISV D-13）：<paramref name="subMchId"/> 为子商户
    /// plf_co_id，签名前写入 x-wop-sub-mch-id 并自动纳入 signedHeaders；null/空白 = 应用自身
    /// 身份（头缺席，行为与旧版逐字节一致，AC-20）。值须为可打印 ASCII、无内部空白、
    /// trim 后 ≤ 128 字符，违规构造即拒。</summary>
    public RequestDraft BuildRequest(string method, string path, byte[]? body, SecurityLevel level,
        string? requestId, string? subMchId) =>
        BuildRequest(method, path, body, level, requestId, subMchId, null, null);

    /// <summary>可按环境或版本号二选一路由，两项均不入签。</summary>
    public RequestDraft BuildRequest(string method, string path, byte[]? body, SecurityLevel level,
        string? requestId, string? subMchId, string? apiEnv, int? apiVer)
    {
        var upperMethod = (method ?? "").Trim().ToUpperInvariant();
        if (upperMethod.Length == 0)
        {
            throw new WopException(WopErrorCode.Config, "HTTP method 为空");
        }
        ConfigValidator.ValidateApiPath(path ?? "");
        if (apiEnv != null && apiVer.HasValue)
        {
            throw new WopException(WopErrorCode.Config, "apiEnv 和 apiVer 不能同时设置");
        }
        if (apiEnv != null && apiEnv != "prod" && apiEnv != "gray" && apiEnv != "draft")
        {
            throw new WopException(WopErrorCode.Config, "apiEnv 仅支持 prod、gray、draft");
        }
        if (apiVer <= 0)
        {
            throw new WopException(WopErrorCode.Config, "apiVer 必须是正整数");
        }
        // 附录 I/I2：requestId 构造即校验（fail-fast，不延迟到发送前）
        var resolvedRequestId = RequestId.Resolve(requestId);
        // ISV D-13：subMchId 同样构造即校验
        var resolvedSubMchId = SubMchId.Resolve(subMchId);
        var hasBody = body is { Length: > 0 };
        if (level == SecurityLevel.L2 && !hasBody)
        {
            throw new WopException(WopErrorCode.Config, "L2 加密需要非空 body");
        }

        var headers = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            [WopHeaders.AppKey] = _appKey,
            [WopHeaders.Timestamp] = _clock().ToString(System.Globalization.CultureInfo.InvariantCulture),
            [WopHeaders.Nonce] = _nonceGen(),
        };
        // ISV D-13：签名前写入，signedHeaders 自动包含；缺席时头集合与旧行为完全一致
        if (resolvedSubMchId != null)
        {
            headers[WopHeaders.SubMchId] = resolvedSubMchId;
        }

        byte[]? wireBody = null;
        if (level == SecurityLevel.L2)
        {
            var (wire, encryptHeader) = SealEnvelope(body!);
            wireBody = wire;
            headers[WopHeaders.Encrypt] = encryptHeader;
        }
        else if (hasBody)
        {
            wireBody = body;
        }

        if (wireBody is { Length: > 0 })
        {
            headers[WopHeaders.ContentDigest] = ContentDigest.BuildHeaderValue(_suite, wireBody); // D2/D3/I1
        }

        var authString = WopSignProtocol.Version + "/" +
                         _expiredSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var canonical = CanonicalRequest.Build(authString, upperMethod, path!, "",
            CanonicalRequest.CanonicalHeaders(headers));
        // D14：出向签名 userId = 出向 x-wop-appkey 头值（= _appKey）
        var signature = WopCrypto.Sign(_suite, _merchantPrivate, Encoding.UTF8.GetBytes(canonical), Encoding.UTF8.GetBytes(_appKey), random: _random);
        var signedNames = headers.Keys.ToList();
        var signHeader = SignHeader.Build(_suite.SecurityReq, _expiredSeconds, signedNames, signature);

        var outHeaders = new Dictionary<string, string>(headers, StringComparer.Ordinal)
        {
            [WopHeaders.Sign] = signHeader,
        };
        // requestId 透传头（附录 I）：在签名落盘**之后**写入，保证不在 signedHeaders 冻结清单中；
        // 商户未传（含 trim 后为空）→ 缺省生成，最终头恒存在
        var effectiveRequestId = resolvedRequestId ?? RequestId.Generator();
        outHeaders[WopHeaders.RequestId] = effectiveRequestId;
        if (apiEnv != null)
        {
            outHeaders["x-wop-api-env"] = apiEnv;
        }
        if (apiVer.HasValue)
        {
            outHeaders["x-wop-api-ver"] = apiVer.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        // 附录 I/I3 日志义务：出向构造点打印最终透传头值（非敏感，豁免脱敏），供网关 AccessLog 关联排查
        var logLine = WopHeaders.RequestId + "=" + effectiveRequestId + " " + upperMethod + " " + path;
        if (OutboundLogger != null)
        {
            OutboundLogger(logLine);
        }
        else
        {
            Console.Out.WriteLine(logLine);
        }
        return new RequestDraft(upperMethod, path!, outHeaders, wireBody);
    }

    /// <summary>L2 数字信封：CSPRNG CEK + IV（I4：IV 生成点唯一）→
    /// 套件报文策略全文加密 → JSON 信封 → 平台公钥包装 DEK。</summary>
    private (byte[] wireBody, string encryptHeader) SealEnvelope(byte[] plaintext)
    {
        var cek = new byte[_suite.CekLength];
        _random.NextBytes(cek);
        var iv = new byte[12];                       // GCM IV 12B（spec §3.3②）
        _random.NextBytes(iv);

        var sealedBytes = WopCrypto.SealMessage(_suite, plaintext, cek, iv);
        var wireBody = EncryptedEnvelope.Wrap(Codec.EncodeB64Url(sealedBytes));
        var dekPlain = Encoding.UTF8.GetBytes(DekPayload.Encode(_suite.MessageAlgorithm, cek, iv));
        var wrapped = WopCrypto.WrapDek(_suite, _platformPublic, dekPlain, random: _random);
        return (wireBody, EncryptHeader.BuildL2(wrapped));
    }

    // ==================== 入向（F6：验签 → digest 复核 → DEK 解包 → alg 族比对 → bulk 解密） ====================

    /// <summary>校验网关响应。method/path 为商户原始请求的方法与路径
    /// （平台响应 canonical 复用请求 URI）。</summary>
    public VerifyResult VerifyResponse(string method, string path,
        IEnumerable<KeyValuePair<string, string>> headers, byte[]? body)
    {
        return Verify(method, path, headers, body);
    }

    /// <summary>校验平台回调：canonical URI 取回调 URL 的 path（不含 query），方法恒为 POST。</summary>
    public VerifyResult VerifyCallback(string callbackUrl,
        IEnumerable<KeyValuePair<string, string>> headers, byte[]? body)
    {
        string path;
        try
        {
            path = new Uri(callbackUrl, UriKind.Absolute).AbsolutePath;
        }
        catch (Exception)
        {
            return VerifyResult.Fail(new WopException(WopErrorCode.Protocol, "回调 URL 非法：" + callbackUrl));
        }
        if (string.IsNullOrEmpty(path) || path == "/")
        {
            return VerifyResult.Fail(new WopException(WopErrorCode.Protocol, "回调 URL 非法：" + callbackUrl));
        }
        return Verify("POST", path, headers, body);
    }

    /// <summary>一站式调用：BuildRequest → 内置 transport 发送 → 非 2xx 拦截 → VerifyResponse。</summary>
    public VerifyResult Execute(string method, string path, byte[]? body, SecurityLevel level) =>
        Execute(method, path, body, level, requestId: null, subMchId: null);

    /// <summary>一站式调用（附录 I）：requestId 经请求级选项透传上行，语义同
    /// <see cref="BuildRequest(string,string,byte[],SecurityLevel,string?)"/>。</summary>
    public VerifyResult Execute(string method, string path, byte[]? body, SecurityLevel level, string? requestId) =>
        Execute(method, path, body, level, requestId, subMchId: null);

    /// <summary>一站式调用（附录 I + ISV D-13）：requestId 与 subMchId 经请求级选项透传上行，
    /// 语义同 <see cref="BuildRequest(string,string,byte[],SecurityLevel,string?,string?)"/>。</summary>
    public VerifyResult Execute(string method, string path, byte[]? body, SecurityLevel level,
        string? requestId, string? subMchId) =>
        Execute(method, path, body, level, requestId, subMchId, serverRoot: null);

    /// <summary>语义同 <see cref="Execute(string,string,byte[],SecurityLevel,string?,string?)"/>；
    /// serverRoot 非空白时本笔覆盖网关地址（K3：候选集整组替换、关闭 Failover）。</summary>
    public VerifyResult Execute(string method, string path, byte[]? body, SecurityLevel level,
        string? requestId, string? subMchId, string? serverRoot) =>
        Execute(method, path, body, level, requestId, subMchId, serverRoot, null, null);

    /// <summary>可按环境或版本号二选一路由，两项均不入签。</summary>
    public VerifyResult Execute(string method, string path, byte[]? body, SecurityLevel level,
        string? requestId, string? subMchId, string? serverRoot, string? apiEnv, int? apiVer)
    {
        if (_transport == null)
        {
            throw new WopException(WopErrorCode.Config, "未配置传输层，请使用 FromConfig 或 DefaultClient");
        }
        var draft = BuildRequest(method, path, body, level, requestId, subMchId, apiEnv, apiVer);
        var response = SendWithFailover(draft, _transport!, serverRoot);
        EnsureSuccessStatus(response);
        return Verify(draft.Method, draft.Path, response.Headers, response.Body);
    }

    /// <summary>一站式调用：BuildRequest → transport 发送 → VerifyResponse（F6）。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, byte[]? body, SecurityLevel level) =>
        Execute(transport, method, path, body, level, requestId: null, subMchId: null);

    /// <summary>一站式调用（附录 I）：requestId 经请求级选项透传上行，语义同
    /// <see cref="BuildRequest(string,string,byte[],SecurityLevel,string?)"/>。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, byte[]? body, SecurityLevel level, string? requestId) =>
        Execute(transport, method, path, body, level, requestId, subMchId: null);

    /// <summary>一站式调用（附录 I + ISV D-13）：requestId 与 subMchId 经请求级选项透传上行，
    /// 语义同 <see cref="BuildRequest(string,string,byte[],SecurityLevel,string?,string?)"/>。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, byte[]? body, SecurityLevel level, string? requestId, string? subMchId) =>
        Execute(transport, method, path, body, level, requestId, subMchId, serverRoot: null);

    /// <summary>语义同 <see cref="Execute(IWopTransport,string,string,byte[],SecurityLevel,string?,string?)"/>；
    /// serverRoot 非空白时本笔覆盖网关地址（K3：候选集整组替换、关闭 Failover）。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, byte[]? body, SecurityLevel level, string? requestId, string? subMchId,
        string? serverRoot) =>
        Execute(transport, method, path, body, level, requestId, subMchId, serverRoot, null, null);

    /// <summary>可按环境或版本号二选一路由，两项均不入签。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, byte[]? body, SecurityLevel level, string? requestId, string? subMchId,
        string? serverRoot, string? apiEnv, int? apiVer)
    {
        if (transport == null)
        {
            throw new WopException(WopErrorCode.Config, "transport 为空");
        }
        var draft = BuildRequest(method, path, body, level, requestId, subMchId, apiEnv, apiVer);
        // 与实例 transport 同口径：配置了备用网关就参与 Failover（§7.3）
        var response = SendWithFailover(draft, transport, serverRoot);
        EnsureSuccessStatus(response);
        return (Verify(draft.Method, draft.Path, response.Headers, response.Body), response);
    }

    /// <summary>
    /// 按候选集投递，仅在 pre-send 失败时切下一台网关（§7.3/K4）。
    ///
    /// 签名覆盖的是 path 而非 host，故同一份草稿可投递到任意候选网关，重试不改变签名语义。
    /// 读超时（请求体已写出）、HTTP 状态码、协议类错误一律不重试——非幂等 POST 重复提交风险。
    /// 传输未实现 <see cref="IWopRetargetableTransport"/> 时按 §7.1 降级为单次投递，不报错。
    /// 传输由调用方给定（显式 transport 的 Execute 重载复用同一套候选与判定）。
    /// </summary>
    private TransportResponse SendWithFailover(RequestDraft draft, IWopTransport transport, string? serverRoot)
    {
        // K3：请求级 serverRoot 覆盖 = 候选集整组替换，本笔关闭 Failover——单次投递，异常原样上抛
        if (serverRoot is { } overrideRoot && overrideRoot.Trim().Length > 0)
        {
            var root = NormalizeGatewayRoot(
                ConfigValidator.ValidateGatewayUrl(overrideRoot, "serverRoot"));
            return transport is IWopRetargetableTransport retargetableToOverride
                ? retargetableToOverride.WithBaseUrl(root).Send(draft)
                : transport.Send(draft);
        }
        if (_candidates.Length == 0)
        {
            // 未配置任何网关根地址：交给传输层按其自身配置发送
            return transport.Send(draft);
        }
        // 单候选（未配备用网关）：单次投递，仍显式下发目标地址——避免「注入 Transport 但未设
        // baseUrl」时纯路径无法拼接（与其余五仓同口径）
        if (_candidates.Length == 1)
        {
            return transport is IWopRetargetableTransport single
                ? single.WithBaseUrl(_candidates[0]).Send(draft)
                : transport.Send(draft);
        }
        if (transport is not IWopRetargetableTransport retargetable)
        {
            return transport.Send(draft);
        }

        var maxAttempts = 1 + Math.Min(_maxRetryCount, Math.Max(0, _candidates.Length - 1));
        WopException? last = null;
        var attempted = 0;
        foreach (var root in _candidates)
        {
            if (attempted >= maxAttempts) break;
            attempted++;
            try
            {
                return retargetable.WithBaseUrl(root).Send(draft);
            }
            catch (WopException e)
            {
                if (!IsPreSendFailure(e)) throw;
                last = e;
            }
        }
        throw new WopException(WopErrorCode.Config,
            ExhaustedMessage(attempted, _candidates.Length, _maxRetryCount), last);
    }

    /// <summary>pre-send 失败判定（§7.3/K4）：仅白名单 ConnectionRefused/HostNotFound/TryAgain 可切（附录 F）；
    /// 超时与白名单外错误按 K4 fail-safe 不重试。</summary>
    private static bool IsPreSendFailure(WopException e)
    {
        for (var inner = e.InnerException; inner != null; inner = inner.InnerException)
        {
            if (inner is System.Threading.Tasks.TaskCanceledException || inner is OperationCanceledException)
            {
                return false;
            }
        }
        for (var inner = e.InnerException; inner != null; inner = inner.InnerException)
        {
            if (inner is System.Net.Sockets.SocketException socket)
            {
                return socket.SocketErrorCode
                    is System.Net.Sockets.SocketError.ConnectionRefused
                    or System.Net.Sockets.SocketError.HostNotFound
                    or System.Net.Sockets.SocketError.TryAgain;
            }
        }
        return false;
    }

    /// <summary>K22：耗尽消息区分「全部候选已尝试」与「达重试上限」。</summary>
    private static string ExhaustedMessage(int attempted, int candidateCount, int maxRetry)
    {
        return attempted < candidateCount
            ? "网关地址不可用（已尝试 " + attempted + " 个，已达重试上限 " + maxRetry + "）"
            : "全部网关地址不可用（已尝试 " + attempted + " 个）";
    }

    /// <summary>非 2xx 不进验签，抛网关响应异常（§7.5）。</summary>
    private static void EnsureSuccessStatus(TransportResponse response)
    {
        if (response.StatusCode >= 200 && response.StatusCode < 300)
        {
            return;
        }
        throw new WopGatewayResponseException(response.StatusCode, response.Body);
    }

    /// <summary>验签统一入口：头名归一化（lowercase）后转 VerifyInbound；WopException → Fail。</summary>
    private VerifyResult Verify(string method, string path,
        IEnumerable<KeyValuePair<string, string>> headerPairs, byte[]? wireBody)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in headerPairs)
        {
            headers[name.ToLowerInvariant()] = value;
        }
        try
        {
            return VerifyInbound(method, path, headers, wireBody);
        }
        catch (WopException e)
        {
            return VerifyResult.Fail(e);
        }
    }

    /// <summary>入站校验主流程：签名头解析 → 套件一致性 → 结构前置校验（digest 缺席/入签）→ 验签 → L2 解密。
    /// 注：时间窗/nonce 重放防护由网关侧执行，本方法不校验。</summary>
    private VerifyResult VerifyInbound(string method, string path,
        Dictionary<string, string> headers, byte[]? wireBody)
    {
        // 0. 结构化签名头解析 + 套件一致性
        var parsed = SignHeader.Parse(GetHeader(headers, WopHeaders.Sign));
        if (parsed.SecurityReq != _suite.SecurityReq)
        {
            throw new WopException(WopErrorCode.Protocol,
                "响应套件 " + parsed.SecurityReq + " 与客户端配置 " + _suite.SecurityReq + " 不符");
        }

        // 1. 结构前置校验（公开协议知识，明确拒绝；先于验签）：
        //    D2 有 body 必传 digest、I1 digest 必入 signedHeaders
        var hasBody = wireBody is { Length: > 0 };
        if (hasBody)
        {
            if (string.IsNullOrEmpty(GetHeader(headers, WopHeaders.ContentDigest)))
            {
                throw new WopException(WopErrorCode.DigestMismatch, "有响应体但缺少 x-wop-content-digest");
            }
            if (!parsed.SignedHeaders.Contains(WopHeaders.ContentDigest))
            {
                throw new WopException(WopErrorCode.Protocol,
                    "x-wop-content-digest 未列入 signedHeaders（I1）");
            }
        }
        else if (!string.IsNullOrEmpty(GetHeader(headers, WopHeaders.ContentDigest)))
        {
            throw new WopException(WopErrorCode.Protocol, "无响应体不应携带 x-wop-content-digest");
        }

        // 2. 验签（I2：先验签后解密）：按 signedHeaders 从真实响应头重建 canonical
        var signedMap = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in parsed.SignedHeaders)
        {
            var value = GetHeader(headers, name);
            if (string.IsNullOrEmpty(value))
            {
                throw new WopException(WopErrorCode.Protocol, "已签名头 " + name + " 在响应中缺失");
            }
            signedMap[name] = value;
        }
        var canonical = CanonicalRequest.Build(parsed.AuthString, method, path, "",
            CanonicalRequest.CanonicalHeaders(signedMap));
        // D15：入向验签 userId 维持平台协议固定值（非 appKey；对齐 wop-go-sdk sm2PlatformUserID）
        WopCrypto.Verify(_suite, _platformPublic, Encoding.UTF8.GetBytes(canonical), parsed.Signature, Sm2PlatformDefaults.InboundUserId);

        // 3. digest 复核（D2/I5：格式 + 族耦合 + 值比对）
        if (hasBody)
        {
            ContentDigest.Validate(_suite, GetHeader(headers, WopHeaders.ContentDigest), wireBody!);
        }

        // 4-6. L2：DEK 解包 → alg 族比对（解包后、bulk 解密前，D8/I3）→ bulk 解密
        var encryptHeader = GetHeader(headers, WopHeaders.Encrypt);
        if (string.IsNullOrEmpty(encryptHeader))
        {
            return VerifyResult.Success(wireBody ?? Array.Empty<byte>());
        }
        var (_, dekB64Url) = EncryptHeader.Parse(encryptHeader);
        var payloadPlain = WopCrypto.UnwrapDek(_suite, _merchantPrivate, dekB64Url);   // I7：模糊
        DekPayload payload;
        try
        {
            payload = DekPayload.Parse(Encoding.UTF8.GetString(payloadPlain));
        }
        catch (WopException)
        {
            // DEK 载荷结构在解包之后才可见，属密钥参与层；除 alg 族不符（D8 明确，
            // 由下一判给出）外一律归入解密类模糊（I7 保守默认，interop 合同 n13）
            throw WopException.Fuzzy(WopErrorCode.DecryptFailed);
        }
        if (!payload.MatchesSuite(_suite))
        {
            throw new WopException(WopErrorCode.AlgMismatch,
                "dek alg " + payload.Alg + " 与套件 " + _suite.SecurityReq + " 族不符（期望 " +
                _suite.MessageAlgorithm + "）");
        }
        var cipherB64Url = EncryptedEnvelope.Extract(wireBody!);
        var ciphertext = Codec.DecodeB64Url(cipherB64Url);
        var plaintext = WopCrypto.OpenMessage(_suite, ciphertext, payload.Key, payload.Iv); // I7：模糊
        return VerifyResult.Success(plaintext);
    }

    /// <summary>取头（缺失返回空串）。</summary>
    private static string GetHeader(Dictionary<string, string> headers, string name)
    {
        return headers.TryGetValue(name, out var v) ? v : "";
    }

    /// <summary>对象 body 出向构造：DTO/record/集合由 System.Text.Json 编码为 UTF-8 JSON，
    /// byte[]/string 按原文发送；其余语义同
    /// <see cref="BuildRequest(string,string,byte[],SecurityLevel)"/>。</summary>
    public RequestDraft BuildRequest(string method, string path, object? body, SecurityLevel level) =>
        BuildRequest(method, path, RequestBody.Encode(body), level);

    /// <summary>语义同 <see cref="BuildRequest(string,string,byte[],SecurityLevel,string?)"/>，body 为对象时本地编码。</summary>
    public RequestDraft BuildRequest(string method, string path, object? body, SecurityLevel level, string? requestId) =>
        BuildRequest(method, path, RequestBody.Encode(body), level, requestId);

    /// <summary>语义同 <see cref="BuildRequest(string,string,byte[],SecurityLevel,string?,string?)"/>，body 为对象时本地编码。</summary>
    public RequestDraft BuildRequest(string method, string path, object? body, SecurityLevel level,
        string? requestId, string? subMchId) =>
        BuildRequest(method, path, RequestBody.Encode(body), level, requestId, subMchId);

    /// <summary>可按环境或版本号二选一路由，两项均不入签。</summary>
    public RequestDraft BuildRequest(string method, string path, object? body, SecurityLevel level,
        string? requestId, string? subMchId, string? apiEnv, int? apiVer) =>
        BuildRequest(method, path, RequestBody.Encode(body), level, requestId, subMchId, apiEnv, apiVer);

    /// <summary>语义同 <see cref="Execute(string,string,byte[],SecurityLevel)"/>，body 为对象时本地编码。</summary>
    public VerifyResult Execute(string method, string path, object? body, SecurityLevel level) =>
        Execute(method, path, RequestBody.Encode(body), level);

    /// <summary>语义同 <see cref="Execute(string,string,byte[],SecurityLevel,string?)"/>，body 为对象时本地编码。</summary>
    public VerifyResult Execute(string method, string path, object? body, SecurityLevel level, string? requestId) =>
        Execute(method, path, RequestBody.Encode(body), level, requestId);

    /// <summary>语义同 <see cref="Execute(string,string,byte[],SecurityLevel,string?,string?)"/>，body 为对象时本地编码。</summary>
    public VerifyResult Execute(string method, string path, object? body, SecurityLevel level,
        string? requestId, string? subMchId) =>
        Execute(method, path, RequestBody.Encode(body), level, requestId, subMchId);

    /// <summary>语义同 <see cref="Execute(string,string,byte[],SecurityLevel,string?,string?,string?)"/>，body 为对象时本地编码；
    /// serverRoot 非空白时本笔覆盖网关地址（K3）。</summary>
    public VerifyResult Execute(string method, string path, object? body, SecurityLevel level,
        string? requestId, string? subMchId, string? serverRoot) =>
        Execute(method, path, RequestBody.Encode(body), level, requestId, subMchId, serverRoot);

    /// <summary>可按环境或版本号二选一路由，两项均不入签。</summary>
    public VerifyResult Execute(string method, string path, object? body, SecurityLevel level,
        string? requestId, string? subMchId, string? serverRoot, string? apiEnv, int? apiVer) =>
        Execute(method, path, RequestBody.Encode(body), level, requestId, subMchId, serverRoot, apiEnv, apiVer);

    /// <summary>语义同 <see cref="Execute(IWopTransport,string,string,byte[],SecurityLevel)"/>，body 为对象时本地编码。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, object? body, SecurityLevel level) =>
        Execute(transport, method, path, RequestBody.Encode(body), level);

    /// <summary>语义同 <see cref="Execute(IWopTransport,string,string,byte[],SecurityLevel,string?)"/>，body 为对象时本地编码。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, object? body, SecurityLevel level, string? requestId) =>
        Execute(transport, method, path, RequestBody.Encode(body), level, requestId);

    /// <summary>语义同 <see cref="Execute(IWopTransport,string,string,byte[],SecurityLevel,string?,string?)"/>，body 为对象时本地编码。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, object? body, SecurityLevel level, string? requestId, string? subMchId) =>
        Execute(transport, method, path, RequestBody.Encode(body), level, requestId, subMchId);

    /// <summary>语义同 <see cref="Execute(IWopTransport,string,string,byte[],SecurityLevel,string?,string?,string?)"/>，body 为对象时本地编码；
    /// serverRoot 非空白时本笔覆盖网关地址（K3）。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, object? body, SecurityLevel level, string? requestId, string? subMchId,
        string? serverRoot) =>
        Execute(transport, method, path, RequestBody.Encode(body), level, requestId, subMchId, serverRoot);

    /// <summary>可按环境或版本号二选一路由，两项均不入签。</summary>
    public (VerifyResult Result, TransportResponse Response) Execute(IWopTransport transport,
        string method, string path, object? body, SecurityLevel level, string? requestId, string? subMchId,
        string? serverRoot, string? apiEnv, int? apiVer) =>
        Execute(transport, method, path, RequestBody.Encode(body), level, requestId, subMchId, serverRoot, apiEnv, apiVer);
}

/// <summary>WopClient 构建器（spec §2 概念 API 的 .NET 惯用映射）。
/// 密钥入参为字符串（PEM 或 Base64 单行，D12）；Build 时原子装配（I6）。</summary>
public sealed class WopClientBuilder
{
    internal string AppKeyValue { get; private set; } = "";
    internal AlgorithmSuite? SuiteValue { get; private set; }
    internal string? MerchantPrivateKeyValue { get; private set; }
    internal string? PlatformPublicKeyValue { get; private set; }
    internal long ExpiredSecondsValue { get; private set; } = WopSignProtocol.ExpiredSecondsDefault;
    internal Func<long> ClockValue { get; private set; } = DefaultClock;
    internal Func<string> NonceGenValue { get; private set; } = DefaultNonce;
    internal SecureRandom RandomValue { get; private set; } = new();
    internal string? GatewayBaseUrlValue { get; private set; }

    /// <summary>Failover 备用网关（有序，§7.3）。</summary>
    internal IReadOnlyList<string> BackupServerRootsValue { get; private set; } = Array.Empty<string>();

    /// <summary>跨网关重试上限；默认 3（与 HttpClientSettings.DefaultMaxRetryCount 一致），0 = 不切换。</summary>
    internal int MaxRetryCountValue { get; private set; } = HttpClientSettings.DefaultMaxRetryCount;

    /// <summary>默认时钟：Unix 毫秒。</summary>
    private static long DefaultClock() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    /// <summary>默认 nonce：CSPRNG 16 字节小写 hex。</summary>
    private static string DefaultNonce()
    {
        var bytes = new byte[16];
        new SecureRandom().NextBytes(bytes);
        return Codec.LowerHex(bytes);
    }

    /// <summary>商户 appKey。</summary>
    public WopClientBuilder AppKey(string appKey)
    {
        AppKeyValue = appKey;
        return this;
    }

    /// <summary>算法套件（securityReq，如 WOP-RSA3072-SHA256 / WOP-SM2-SM3）。</summary>
    public WopClientBuilder Suite(string securityReq)
    {
        SuiteValue = AlgorithmSuite.Parse(securityReq);
        return this;
    }

    /// <summary>商户私钥（PEM 或 Base64 单行）：请求加签 / 响应 DEK 解包。
    /// 解析延迟到 Build（I6：套件 + 双钥原子装配）。</summary>
    public WopClientBuilder MerchantPrivateKey(string material)
    {
        MerchantPrivateKeyValue = material;
        return this;
    }

    /// <summary>平台公钥（PEM 或 Base64 单行）：响应/回调验签 / DEK 包装。</summary>
    public WopClientBuilder PlatformPublicKey(string material)
    {
        PlatformPublicKeyValue = material;
        return this;
    }

    /// <summary>网关基地址（可选；仅 Execute 路径消费）。</summary>
    public WopClientBuilder GatewayBaseUrl(string baseUrl)
    {
        GatewayBaseUrlValue = baseUrl;
        return this;
    }

    /// <summary>Failover 备用网关根地址（有序，仅全局，§7.3）。</summary>
    public WopClientBuilder BackupServerRoots(IReadOnlyList<string> backupServerRoots)
    {
        BackupServerRootsValue = backupServerRoots ?? Array.Empty<string>();
        return this;
    }

    /// <summary>跨网关重试上限（默认 3；0 = 不切换）。</summary>
    public WopClientBuilder MaxRetryCount(int maxRetryCount)
    {
        MaxRetryCountValue = maxRetryCount;
        return this;
    }

    /// <summary>签名有效时长（秒，默认 1800，上限 86400）。</summary>
    public WopClientBuilder ExpiredSeconds(long seconds)
    {
        ExpiredSecondsValue = seconds;
        return this;
    }

    /// <summary>固定时钟（联调/测试确定性钩子）。</summary>
    internal WopClientBuilder WithClock(Func<long> clock)
    {
        ClockValue = clock;
        return this;
    }

    /// <summary>固定 nonce 生成器（联调/测试确定性钩子）。</summary>
    internal WopClientBuilder WithNonce(Func<string> nonceGen)
    {
        NonceGenValue = nonceGen;
        return this;
    }

    /// <summary>固定随机源（联调/测试确定性钩子）：注入后随机流按合同顺序消费
    /// [CEK][12B IV][OAEP seed / SM2 k…]（wop-specs/interop/v1）。</summary>
    internal WopClientBuilder WithRandom(SecureRandom random)
    {
        RandomValue = random;
        return this;
    }

    /// <summary>构建客户端：套件原子装配 + 密钥格式/位数校验（错误均明确）。</summary>
    public WopClient Build() => BuildInternal(null);

    /// <summary>构建客户端并绑定传输（配置层 FromConfig 使用）。</summary>
    public WopClient Build(IWopTransport transport) => BuildInternal(transport);

    private WopClient BuildInternal(IWopTransport? transport)
    {
        if (string.IsNullOrWhiteSpace(AppKeyValue))
        {
            throw new WopException(WopErrorCode.Config, "appKey 为空");
        }
        if (SuiteValue == null)
        {
            throw new WopException(WopErrorCode.SuiteParse, "suite 未配置");
        }
        if (string.IsNullOrEmpty(MerchantPrivateKeyValue))
        {
            throw new WopException(WopErrorCode.Config, "商户私钥未配置");
        }
        if (string.IsNullOrEmpty(PlatformPublicKeyValue))
        {
            throw new WopException(WopErrorCode.Config, "平台公钥未配置");
        }
        if (MaxRetryCountValue < 0)
        {
            throw new WopException(WopErrorCode.Config, "maxRetryCount 须非负");
        }
        // §3.4/K20：程序化构建的网关地址与 JSON 路径同口径校验（HTTPS 绝对 URL、无 query/fragment），
        // 否则未校验的备用地址会把已签名请求送到 HTTP 或非法主机
        var validatedPrimary = string.IsNullOrWhiteSpace(GatewayBaseUrlValue)
            ? null
            : ConfigValidator.ValidateGatewayUrl(GatewayBaseUrlValue!, "gatewayBaseUrl");
        var validatedBackups = new List<string>(BackupServerRootsValue.Count);
        for (var i = 0; i < BackupServerRootsValue.Count; i++)
        {
            validatedBackups.Add(
                ConfigValidator.ValidateGatewayUrl(BackupServerRootsValue[i], "backupServerRoots[" + i + "]"));
        }
        GatewayBaseUrlValue = validatedPrimary;
        BackupServerRootsValue = validatedBackups;
        if (ExpiredSecondsValue <= 0 || ExpiredSecondsValue > WopSignProtocol.ExpiredSecondsMax)
        {
            throw new WopException(WopErrorCode.Protocol,
                "expiredSeconds 超出允许范围 (0, " + WopSignProtocol.ExpiredSecondsMax + "]");
        }
        return new WopClient(this, transport);
    }
}
