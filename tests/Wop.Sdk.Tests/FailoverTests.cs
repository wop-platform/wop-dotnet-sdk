using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading.Tasks;
using Wop.Sdk;
using Xunit;

/// <summary>Failover：候选集、仅 pre-send 重试、K22 耗尽消息（config-spec §7.3）。</summary>
public class FailoverTests
{
    const string Primary = "https://primary.example.com/gateway";
    const string Backup1 = "https://backup1.example.com/gateway";
    const string Backup2 = "https://backup2.example.com/gateway";

    /// <summary>Failover 只挂在 Execute 路径上，故走 builder + Build(transport)。</summary>
    static WopClient Client(IWopTransport transport, string[] backups, int maxRetry)
    {
        return WopClientTests.RsaBuilder()
            .GatewayBaseUrl(Primary)
            .BackupServerRoots(backups)
            .MaxRetryCount(maxRetry)
            .Build(transport);
    }

    static byte[] Body() => System.Text.Encoding.UTF8.GetBytes("{\"a\":1}");

    [Fact]
    public void 主网关连接被拒_切到第一台备用()
    {
        var transport = new ScriptedTransport(ConnectRefused(), "ok");

        Client(transport, new[] { Backup1, Backup2 }, 3)
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0);

        Assert.Equal(new[] { Primary + "/v1/order", Backup1 + "/v1/order" }, transport.Urls);
    }

    [Fact]
    public void 两台不可达_切到第三台()
    {
        var transport = new ScriptedTransport(ConnectRefused(), ConnectRefused(), "ok");

        Client(transport, new[] { Backup1, Backup2 }, 3)
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0);

        Assert.Equal(3, transport.Urls.Count);
        Assert.Equal(Backup2 + "/v1/order", transport.Urls[2]);
    }

    [Fact]
    public void 三台收到同一份签名头_签名覆盖path而非host()
    {
        var transport = new ScriptedTransport(ConnectRefused(), ConnectRefused(), "ok");

        Client(transport, new[] { Backup1, Backup2 }, 3)
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0);

        Assert.Equal(3, transport.SignHeaders.Count);
        Assert.Equal(transport.SignHeaders[0], transport.SignHeaders[1]);
        Assert.Equal(transport.SignHeaders[1], transport.SignHeaders[2]);
        Assert.False(string.IsNullOrEmpty(transport.SignHeaders[0]));
    }

    [Fact]
    public void 超时不可重试_只投递一次()
    {
        var transport = new ScriptedTransport(Timeout(), "ok");

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1, Backup2 }, 3)
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0));

        Assert.Contains("读超时", ex.Message);
        Assert.Single(transport.Urls);
    }

    [Fact]
    public void 重试上限1_只试两台且消息带上限()
    {
        var transport = new ScriptedTransport(ConnectRefused());

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1, Backup2 }, 1)
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0));

        Assert.Equal("网关地址不可用（已尝试 2 个，已达重试上限 1）", ex.Message);
        Assert.Equal(2, transport.Urls.Count);
    }

    [Fact]
    public void 重试上限0_只试主网关且消息带上限()
    {
        // maxRetryCount=0 → 只试主网关；仍有未尝试候选，故报上限档而非「全部已尝试」
        var transport = new ScriptedTransport(ConnectRefused());

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1, Backup2 }, 0)
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0));

        Assert.Equal("网关地址不可用（已尝试 1 个，已达重试上限 0）", ex.Message);
        Assert.Single(transport.Urls);
    }

    [Fact]
    public void 全部候选失败_消息报全部已尝试()
    {
        var transport = new ScriptedTransport(ConnectRefused());

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1, Backup2 }, 99)
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0));

        Assert.Equal("全部网关地址不可用（已尝试 3 个）", ex.Message);
        Assert.Equal(3, transport.Urls.Count);
    }

    [Fact]
    public void 耗尽错误保留最后一次异常为InnerException()
    {
        var first = ConnectRefused();
        var last = ConnectRefused();
        var transport = new ScriptedTransport(first, last);

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1 }, 99)
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0));

        Assert.Same(last, ex.InnerException);
        Assert.NotSame(first, ex.InnerException);
    }

    [Fact]
    public void 尾斜杠归一后去重()
    {
        // 主网关不带尾斜杠、备用带尾斜杠 → 归一后只剩一个候选，不发生 Failover
        var transport = new ScriptedTransport(ConnectRefused());

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Primary + "/" }, 3)
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0));

        Assert.DoesNotContain("网关地址不可用", ex.Message);
        Assert.Single(transport.Urls);
    }

    [Fact]
    public void 路径大小写不同_不去重且按序切换()
    {
        // host 大小写归一在 NormalizeGatewayRoot 内完成；path 大小写敏感，两地址是两个候选
        var backup = "https://primary.example.com/Gateway";
        var transport = new ScriptedTransport(ConnectRefused(), "ok");

        Client(transport, new[] { backup }, 3)
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0);

        Assert.Equal(new[] { Primary + "/v1/order", backup + "/v1/order" }, transport.Urls);
    }

    [Fact]
    public void 重复备用地址去重保序()
    {
        var transport = new ScriptedTransport(ConnectRefused(), "ok");

        Client(transport, new[] { Primary, Backup1, Backup1 }, 3)
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0);

        Assert.Equal(new[] { Primary + "/v1/order", Backup1 + "/v1/order" }, transport.Urls);
    }

    [Fact]
    public void 未配备用_只投递一次()
    {
        var transport = new ScriptedTransport("ok");

        Client(transport, Array.Empty<string>(), 3)
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0);

        Assert.Single(transport.Urls);
        // 单候选仍显式下发目标地址（避免注入 Transport 未设 baseUrl 时无法拼 URL）
        Assert.Equal(Primary + "/v1/order", transport.Urls[0]);
    }

    [Fact]
    public void 传输不支持重定向_降级为单次投递且不报错()
    {
        // §7.1：未实现 IWopRetargetableTransport 时只打构造期地址，不切备用
        var transport = new PlainTransport();

        Client(transport, new[] { Backup1 }, 3)
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0);

        Assert.Equal(1, transport.Calls);
    }

    // ---------------- 阶段判定与候选归一（§7.3/K4）----------------

    [Theory]
    [InlineData(SocketError.HostUnreachable)]
    [InlineData(SocketError.NetworkUnreachable)]
    public void 主机或网络不可达不重试(SocketError error)
    {
        // 这两个错误码既可能出现在连接阶段，也可能是请求发出后连接被重置的形态；
        // 无法判别阶段即按 K4 fail-safe 不重试（否则非幂等 POST 可能重复提交）
        var transport = new ScriptedTransport(SocketErrorFailure(error), "ok");

        var ex = Assert.Throws<WopException>(() =>
            Client(transport, new[] { Backup1, Backup2 }, 3)
                .Execute("POST", "/v1/order", Body(), SecurityLevel.L0));

        // 不可重试 = 原异常原样上抛（不包装成 K22 消息、不切备用）
        Assert.Single(transport.Urls);
        Assert.Same(transport.Script[0], ex);
    }

    [Fact]
    public void 显式传入的传输也按配置的备用网关切换()
    {
        var transport = new ScriptedTransport(ConnectRefused(), "ok");
        var client = Client(new ScriptedTransport("ok"), new[] { Backup1, Backup2 }, 3);

        client.Execute(transport, "POST", "/v1/order", Body(), SecurityLevel.L0);

        Assert.Equal(new[] { Primary + "/v1/order", Backup1 + "/v1/order" }, transport.Urls);
    }

    [Fact]
    public void 等价网关写法归一后去重()
    {
        // 显式 host 大写 + 显式默认端口 → 与主网关同址，归一后不得再占一个候选；
        // 真正的备用仍须被尝试
        var transport = new ScriptedTransport(ConnectRefused(), "ok");

        Client(transport, new[] { "https://PRIMARY.EXAMPLE.COM:443/gateway", Backup1 }, 3)
            .Execute("POST", "/v1/order", Body(), SecurityLevel.L0);

        Assert.Equal(new[] { Primary + "/v1/order", Backup1 + "/v1/order" }, transport.Urls);
    }

    [Fact]
    public void 构建器拒绝非法网关地址()
    {
        var ex = Assert.Throws<WopException>(() =>
            WopClientTests.RsaBuilder().GatewayBaseUrl("http://gw.example.com").Build());
        Assert.Contains("HTTPS", ex.Message);

        var backup = Assert.Throws<WopException>(() =>
            WopClientTests.RsaBuilder()
                .GatewayBaseUrl(Primary)
                .BackupServerRoots(new[] { Backup1, "http://insecure.example.com" })
                .Build());
        Assert.Contains("backupServerRoots[1]", backup.Message);
    }

    [Fact]
    public void 负重试次数被拒绝()
    {
        var ex = Assert.Throws<WopException>(() =>
            WopClientTests.RsaBuilder().MaxRetryCount(-1).Build());
        Assert.Contains("maxRetryCount 须非负", ex.Message);
    }

    static WopException SocketErrorFailure(SocketError error)
    {
        var socket = new SocketException((int)error);
        var http = new HttpRequestException("send failed", socket);
        return new WopException(WopErrorCode.Config, "HTTP 发送失败：" + http.Message, http);
    }

    static WopException ConnectRefused()
    {
        var socket = new SocketException((int)SocketError.ConnectionRefused);
        var http = new HttpRequestException("connection refused", socket);
        return new WopException(WopErrorCode.Config, "HTTP 发送失败：" + http.Message, http);
    }

    static WopException Timeout()
    {
        var inner = new TaskCanceledException("timeout");
        return new WopException(WopErrorCode.Config, "HTTP 发送失败：读超时", inner);
    }
}

/// <summary>
/// 按脚本应答的可重定向传输桩。候选迭代由 WopClient 驱动，每次投递先经
/// <see cref="WithBaseUrl"/> 生成绑定地址的实例，故目标地址由本桩记录。
/// </summary>
sealed class ScriptedTransport : IWopRetargetableTransport
{
    readonly object[] _script;
    readonly string _baseUrl;
    readonly bool _bound;

    public ScriptedTransport(params object[] script) : this(script, "", false)
    {
    }

    ScriptedTransport(object[] script, string baseUrl, bool bound)
    {
        _script = script;
        _baseUrl = baseUrl;
        _bound = bound;
    }

    /// <summary>每次实际投递的目标地址。</summary>
    public List<string> Urls { get; } = new();

    /// <summary>脚本本身（断言耗尽错误保留的是最后一次异常实例）。</summary>
    public IReadOnlyList<object> Script => _script;

    /// <summary>每次实际投递的 x-wop-sign（验证「签名只做一次、跨候选一致」）。</summary>
    public List<string> SignHeaders { get; } = new();

    /// <summary>脚本游标。</summary>
    public int Cursor { get; private set; }

    public TransportResponse Send(RequestDraft draft)
    {
        Urls.Add(_baseUrl + draft.Path);
        SignHeaders.Add(draft.Headers.TryGetValue(WopHeaders.Sign, out var sign) ? sign : "");
        var step = _script[Math.Min(Cursor, _script.Length - 1)];
        Cursor++;
        if (step is "ok")
        {
            return new TransportResponse(200, new Dictionary<string, string>(), Array.Empty<byte>());
        }
        throw (WopException)step;
    }

    public IWopRetargetableTransport WithBaseUrl(string baseUrl) => new Bound(this, baseUrl);

    /// <summary>绑定到某个候选地址的视图：共享脚本游标与记录列表。</summary>
    sealed class Bound : IWopRetargetableTransport
    {
        readonly ScriptedTransport _owner;
        readonly string _baseUrl;

        public Bound(ScriptedTransport owner, string baseUrl)
        {
            _owner = owner;
            _baseUrl = baseUrl;
        }

        public TransportResponse Send(RequestDraft draft)
        {
            _owner.Urls.Add(_baseUrl + draft.Path);
            _owner.SignHeaders.Add(
                draft.Headers.TryGetValue(WopHeaders.Sign, out var sign) ? sign : "");
            var step = _owner._script[Math.Min(_owner.Cursor, _owner._script.Length - 1)];
            _owner.Cursor++;
            if (step is "ok")
            {
                return new TransportResponse(200, new Dictionary<string, string>(), Array.Empty<byte>());
            }
            throw (WopException)step;
        }

        public IWopRetargetableTransport WithBaseUrl(string baseUrl) => _owner.WithBaseUrl(baseUrl);
    }
}

/// <summary>不支持按请求切网关的传输（§7.1 降级路径）。</summary>
sealed class PlainTransport : IWopTransport
{
    public int Calls { get; private set; }

    public TransportResponse Send(RequestDraft draft)
    {
        Calls++;
        return new TransportResponse(200, new Dictionary<string, string>(), Array.Empty<byte>());
    }
}
