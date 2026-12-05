using System.Net;

namespace NetLens.Core.Analysis;

/// <summary>Маршрут, выбранный ОС (результат GetBestRoute2).</summary>
public sealed record OsRoute(
    IPAddress Destination,
    int PrefixLength,
    IPAddress NextHop,
    ulong InterfaceLuid,
    uint InterfaceIndex,
    IPAddress SourceAddress);

public interface IOsRouteLookup
{
    /// <summary>Спрашивает ОС о лучшем маршруте; null, если маршрута нет (недостижимо).</summary>
    OsRoute? Lookup(IPAddress destination);
}
