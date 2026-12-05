using System.Globalization;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Monitoring;

namespace NetLens.App.ViewModels;

public sealed class ProbeRow(ProbeTarget target) : ViewModelBase
{
    private ProbeStats stats = ProbeStats.From([]);

    public string Host => target.Host;
    public string Label => target.Label;
    public int Sent => stats.Sent;
    public string Loss => stats.Sent == 0 ? string.Empty : stats.LossPercent.ToString("0.#", CultureInfo.CurrentCulture);
    public string Last => stats.LastMs?.ToString(CultureInfo.CurrentCulture) ?? string.Empty;
    public string Min => stats.MinMs?.ToString(CultureInfo.CurrentCulture) ?? string.Empty;
    public string Avg => stats.AvgMs?.ToString("0.#", CultureInfo.CurrentCulture) ?? string.Empty;
    public string Max => stats.MaxMs?.ToString(CultureInfo.CurrentCulture) ?? string.Empty;
    public string Result => stats.LastStatus;

    public void Apply(ProbeStats value)
    {
        stats = value;
        OnPropertyChanged(string.Empty);
    }
}

public sealed class ConnectionRow(ConnectionInfo info) : ViewModelBase
{
    private ConnectionInfo info = info;

    public string Key { get; } = KeyOf(info);
    public string Protocol => info.Protocol;
    public string Local => Endpoint(info.LocalAddress, info.LocalPort);
    public string Remote => info.RemoteAddress is null ? string.Empty : Endpoint(info.RemoteAddress, info.RemotePort);
    public string State => info.State == TcpState.None ? string.Empty : info.State.ToString();
    public uint ProcessId => info.ProcessId;
    public string Process => info.ProcessName;

    public static string KeyOf(ConnectionInfo c) =>
        $"{c.Protocol}|{c.LocalAddress}|{c.LocalPort}|{c.RemoteAddress}|{c.RemotePort}|{c.ProcessId}";

    public bool Matches(string text) =>
        text.Length == 0 || Protocol.Contains(text, StringComparison.OrdinalIgnoreCase)
        || Local.Contains(text, StringComparison.OrdinalIgnoreCase) || Remote.Contains(text, StringComparison.OrdinalIgnoreCase)
        || State.Contains(text, StringComparison.OrdinalIgnoreCase) || Process.Contains(text, StringComparison.OrdinalIgnoreCase)
        || ProcessId.ToString(CultureInfo.InvariantCulture).Contains(text, StringComparison.Ordinal);

    /// <summary>Update the fields that can change while the key stays the same: the state and the process name.</summary>
    public void Update(ConnectionInfo value)
    {
        if (value.State != info.State || value.ProcessName != info.ProcessName)
        {
            info = value;
            OnPropertyChanged(string.Empty);
        }
    }

    private static string Endpoint(System.Net.IPAddress address, ushort port) =>
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{address}]:{port}" : $"{address}:{port}";
}

public sealed class EventRow(NetworkOsEvent e, bool important, Func<ulong, string> adapterName) : ViewModelBase
{
    public string Time => e.Time.ToUniversalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);

    public string Kind => Loc.Instance[e.Kind switch
    {
        NetworkOsEventKind.Route => "EvKindRoute",
        NetworkOsEventKind.Interface => "EvKindInterface",
        _ => "EvKindAddress",
    }];

    public string Change => Loc.Instance[e.Change switch
    {
        NetworkOsChange.Added => "EvAdded",
        NetworkOsChange.Removed => "EvRemoved",
        _ => "EvChanged",
    }];

    public string Adapter => adapterName(e.InterfaceLuid);

    public string Details => e.Kind switch
    {
        NetworkOsEventKind.Interface => (e.Family == 23 ? "IPv6" : "IPv4") + (e.Connected is { } c ? $", connected={c}" : string.Empty),
        _ => e.Address is null ? string.Empty : $"{e.Address}/{e.PrefixLength}",
    };

    public bool IsImportant { get; } = important;
    public string Mark => IsImportant ? "!" : string.Empty;

    /// <summary>Raise the change for all properties, for example after the language changes.</summary>
    public void Refresh() => OnPropertyChanged(string.Empty);
}
