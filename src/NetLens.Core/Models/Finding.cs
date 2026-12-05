namespace NetLens.Core.Models;

public enum Severity
{
    Info,
    Warning,
    Error,
}

/// <summary>A warning of the analyzer (F-06).</summary>
/// <param name="Code">The stable code of the rule, for example F06-DEFAULT-MULTI.</param>
/// <param name="Args">Values for the message templates. <see cref="Title"/> and <see cref="Details"/> are the English text. The UI builds its own text from <see cref="Code"/> and <c>Args</c>. Null in old files.</param>
/// <param name="RelatedInterfaceLuids">The adapters that the user interface must highlight.</param>
public sealed record Finding(
    string Code,
    Severity Severity,
    string Title,
    string Details,
    IReadOnlyList<ulong> RelatedInterfaceLuids,
    IReadOnlyList<string>? Args = null);
