using System.Net;

namespace NetLens.Core.Models;

/// <summary>Запись таблицы маршрутов (ActiveStore).</summary>
/// <param name="Destination">Адрес назначения (префикс).</param>
/// <param name="PrefixLength">Длина префикса.</param>
/// <param name="NextHop">Следующий узел; 0.0.0.0 / :: означает on-link.</param>
/// <param name="InterfaceIndex">Индекс интерфейса.</param>
/// <param name="InterfaceLuid">LUID интерфейса.</param>
/// <param name="RouteMetric">Смещение маршрута (поле Metric структуры, RouteMetric в PowerShell).</param>
/// <param name="InterfaceMetric">Метрика интерфейса из GetIpInterfaceTable; null, если не найдена.</param>
/// <param name="Protocol">Источник маршрута (NL_ROUTE_PROTOCOL).</param>
/// <param name="IsPersistent">Записан ли в PersistentStore; null, пока PersistentStore не читается.</param>
/// <param name="ScopeId">Scope ID IPv6 назначения или следующего узла (link-local), иначе 0.</param>
public sealed record RouteEntry(
    IPAddress Destination,
    int PrefixLength,
    IPAddress NextHop,
    uint InterfaceIndex,
    ulong InterfaceLuid,
    uint RouteMetric,
    uint? InterfaceMetric,
    int Protocol,
    bool? IsPersistent,
    uint ScopeId)
{
    /// <summary>Итоговая метрика = метрика маршрута + метрика интерфейса.</summary>
    public uint? TotalMetric => InterfaceMetric is null ? null : RouteMetric + InterfaceMetric.Value;

    public string DestinationPrefix => $"{Destination}/{PrefixLength}";
}
