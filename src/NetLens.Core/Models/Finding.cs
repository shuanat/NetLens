namespace NetLens.Core.Models;

public enum Severity
{
    Info,
    Warning,
    Error,
}

/// <summary>Предупреждение анализатора (F-06).</summary>
/// <param name="Code">Устойчивый код правила, например F06-DEFAULT-MULTI.</param>
/// <param name="RelatedInterfaceLuids">Адаптеры, которые нужно подсветить в интерфейсе.</param>
public sealed record Finding(
    string Code,
    Severity Severity,
    string Title,
    string Details,
    IReadOnlyList<ulong> RelatedInterfaceLuids);
