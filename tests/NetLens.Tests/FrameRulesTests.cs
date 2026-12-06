using NetLens.App.Navigation;
using NetLens.App.ViewModels;

namespace NetLens.Tests;

public class PagesTests
{
    [Fact]
    public void EachGroup_HasSixPagesOrLess_AndTheOrderOfTheSidebar()
    {
        var groups = Pages.All.Select(Pages.GroupOf).ToList();

        Assert.Equal(16, Pages.All.Count);
        Assert.Equal(groups.Order(), groups);
        Assert.All(groups.GroupBy(g => g), g => Assert.InRange(g.Count(), 1, 6));
        Assert.Equal(4, groups.Distinct().Count());
    }

    [Theory]
    [InlineData(PageGroup.Network, PageId.Adapters)]
    [InlineData(PageGroup.Protection, PageId.WindowsFirewall)]
    [InlineData(PageGroup.Monitoring, PageId.Traffic)]
    [InlineData(PageGroup.History, PageId.Journal)]
    public void FirstOf_GivesTheFirstPage(PageGroup group, PageId page) => Assert.Equal(page, Pages.FirstOf(group));

    [Theory]
    [InlineData(PageId.Adapters, 1, PageId.Routes)]
    [InlineData(PageId.Profiles, 1, PageId.Adapters)]
    [InlineData(PageId.Adapters, -1, PageId.Profiles)]
    [InlineData(PageId.Traffic, -1, PageId.PacketDrops)]
    public void Step_GoesAround(PageId from, int step, PageId to) => Assert.Equal(to, Pages.Step(from, step));

    [Fact]
    public void OnlyTheOpenPage_IsActive()
    {
        Assert.Equal(new PageActivation(false, false, false, -1), Pages.Activation(PageId.Adapters));
        Assert.Equal(new PageActivation(false, false, false, -1), Pages.Activation(PageId.Journal));
        Assert.Equal(new PageActivation(true, false, false, -1), Pages.Activation(PageId.WindowsFirewall));
        Assert.Equal(new PageActivation(true, true, false, -1), Pages.Activation(PageId.NetLensRules));
        Assert.Equal(new PageActivation(true, false, false, -1), Pages.Activation(PageId.PacketDrops));
    }

    [Theory]
    [InlineData(PageId.Traffic, 0)]
    [InlineData(PageId.Probes, 1)]
    [InlineData(PageId.Connections, 2)]
    [InlineData(PageId.Events, 3)]
    [InlineData(PageId.Neighbors, 4)]
    [InlineData(PageId.Nrpt, 5)]
    public void MonitoringPages_GiveTheSectionOfTheMonitor(PageId page, int section)
    {
        var a = Pages.Activation(page);

        Assert.True(a.Monitor);
        Assert.False(a.Firewall);
        Assert.Equal(section, a.MonitorSection);
    }
}

public class BannerRulesTests
{
    [Fact]
    public void Banners_AreInTheOrderOfPriority_AndTwoAreVisible()
    {
        var (visible, more) = BannerRules.Layout([BannerKind.ChangeResult, BannerKind.ReadErrors, BannerKind.TrialCountdown], expanded: false);

        Assert.Equal([BannerKind.TrialCountdown, BannerKind.ReadErrors], visible);
        Assert.Equal(1, more);
    }

    [Fact]
    public void Expanded_ShowsAll()
    {
        var (visible, more) = BannerRules.Layout([BannerKind.ChangeResult, BannerKind.ReadErrors, BannerKind.ChangeCountdown], expanded: true);

        Assert.Equal(3, visible.Count);
        Assert.Equal(0, more);
    }

    [Fact]
    public void TwoCountdowns_AreAlwaysVisible()
    {
        var (visible, more) = BannerRules.Layout([BannerKind.ReadErrors, BannerKind.TrialCountdown, BannerKind.ChangeCountdown], expanded: false);

        Assert.Equal([BannerKind.ChangeCountdown, BannerKind.TrialCountdown], visible);
        Assert.Equal(1, more);
    }

    [Fact]
    public void NoBanners_GiveNothing()
    {
        var (visible, more) = BannerRules.Layout([], expanded: false);

        Assert.Empty(visible);
        Assert.Equal(0, more);
    }

    [Theory]
    [InlineData(BannerKind.ChangeCountdown, false)]
    [InlineData(BannerKind.TrialCountdown, false)]
    [InlineData(BannerKind.ReadErrors, true)]
    [InlineData(BannerKind.ChangeResult, true)]
    public void OnlyCountdowns_CannotClose(BannerKind kind, bool canClose) => Assert.Equal(canClose, BannerRules.CanClose(kind));

    [Theory]
    [InlineData(55, 54, false)]
    [InlineData(31, 30, true)]
    [InlineData(31, 29, true)]
    [InlineData(30, 29, false)]
    [InlineData(11, 10, true)]
    [InlineData(12, 9, true)]
    [InlineData(10, 9, false)]
    [InlineData(40, 5, true)]
    public void Countdown_IsSaidAt30And10_AlsoIfATickIsLate(int before, int now, bool expected) =>
        Assert.Equal(expected, BannerRules.ShouldAnnounce(before, now));
}
