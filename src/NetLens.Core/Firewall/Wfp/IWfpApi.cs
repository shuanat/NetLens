namespace NetLens.Core.Firewall.Wfp;

/// <summary>A filter of NetLens that the engine found in the Windows Filtering Platform.</summary>
public sealed record WfpStoredFilter(Guid Key, string ProviderData, bool Persistent);

/// <summary>Opens sessions with the filter engine. A fake implementation makes the engine logic testable without real writes.</summary>
public interface IWfpApi
{
    /// <summary>Opens a session. The objects that a dynamic session makes go away when the session closes.</summary>
    IWfpSession Open(bool dynamic);
}

/// <summary>One session with the filter engine. Dispose closes it.</summary>
public interface IWfpSession : IDisposable
{
    void BeginTransaction();

    void Commit();

    void Abort();

    /// <summary>Makes the persistent provider and sublayer of NetLens when they do not exist.</summary>
    void EnsureProviderAndSubLayer();

    void AddFilter(WfpFilterSpec spec, bool persistent);

    /// <summary>Lists the filters of the provider of NetLens.</summary>
    IReadOnlyList<WfpStoredFilter> EnumFilters();

    void DeleteFilter(Guid key);

    /// <summary>Deletes the sublayer. It is not an error when the sublayer does not exist.</summary>
    void DeleteSubLayer();

    /// <summary>Deletes the provider. It is not an error when the provider does not exist.</summary>
    void DeleteProvider();
}
