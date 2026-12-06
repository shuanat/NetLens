namespace NetLens.App.Navigation;

/// <summary>The groups of the sidebar, in the order of the sidebar.</summary>
public enum PageGroup
{
    Network,
    Protection,
    Monitoring,
    History,
}

/// <summary>The pages of the window, in the order of the sidebar. The value is also the index of the page in the page host.</summary>
public enum PageId
{
    Adapters,
    Routes,
    PacketPath,
    Map,
    WindowsFirewall,
    NetLensRules,
    PacketDrops,
    Traffic,
    Probes,
    Connections,
    Events,
    Neighbors,
    Nrpt,
    Journal,
    Snapshots,
    Profiles,
}

/// <summary>
/// The view model flags that a page needs. Only the open page is active, so the pages that are not open run no timer and no read.
/// </summary>
/// <param name="Firewall">The value for <c>FirewallViewModel.IsTabActive</c>.</param>
/// <param name="Wfp">The value for <c>WfpRulesViewModel.IsTabActive</c>.</param>
/// <param name="Monitor">The value for <c>MonitorViewModel.IsTabActive</c>.</param>
/// <param name="MonitorSection">The value for <c>MonitorViewModel.SectionIndex</c>, or -1 if the page is not a monitoring page.</param>
public readonly record struct PageActivation(bool Firewall, bool Wfp, bool Monitor, int MonitorSection);

/// <summary>The rules of the sidebar. This file has no WPF types, so the tests can use it.</summary>
public static class Pages
{
    public static IReadOnlyList<PageId> All { get; } = Enum.GetValues<PageId>();

    public static PageGroup GroupOf(PageId page) => page switch
    {
        <= PageId.Map => PageGroup.Network,
        <= PageId.PacketDrops => PageGroup.Protection,
        <= PageId.Nrpt => PageGroup.Monitoring,
        _ => PageGroup.History,
    };

    /// <summary>The first page of a group. Ctrl+1 to Ctrl+4 open it.</summary>
    public static PageId FirstOf(PageGroup group) => All.First(p => GroupOf(p) == group);

    /// <summary>The next page (step 1) or the previous page (step -1). The last page goes to the first page.</summary>
    public static PageId Step(PageId page, int step)
    {
        var count = All.Count;
        return All[((((int)page + step) % count) + count) % count];
    }

    public static PageActivation Activation(PageId page)
    {
        var protection = GroupOf(page) == PageGroup.Protection;
        var monitoring = GroupOf(page) == PageGroup.Monitoring;
        return new PageActivation(
            Firewall: protection,
            Wfp: page == PageId.NetLensRules,
            Monitor: monitoring,
            MonitorSection: monitoring ? page - PageId.Traffic : -1);
    }
}
