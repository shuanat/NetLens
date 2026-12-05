using System.Net;
using NetLens.Core;
using NetLens.Core.Changes;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class ProfileTests
{
    private static readonly DateTimeOffset Now = new(2026, 3, 4, 5, 6, 7, TimeSpan.Zero);

    private static NetworkProfile Profile(string name, NetworkSnapshot snapshot, params ulong[] luids) =>
        NetworkProfile.FromSnapshot(snapshot, name, luids, Now);

    // ---- store ----

    [Theory]
    [InlineData("Home", true)]
    [InlineData("дом", true)]
    [InlineData("Office 2", true)]
    [InlineData("vpn-a.b_c", true)]
    [InlineData("", false)]
    [InlineData(" Home", false)]
    [InlineData(".hidden", false)]
    [InlineData("..", false)]
    [InlineData("a/b", false)]
    [InlineData(@"a\b", false)]
    [InlineData("C:x", false)]
    [InlineData("name.", false)]
    [InlineData("name ", false)]
    [InlineData("CON", false)]
    [InlineData("nul", false)]
    [InlineData("com1.txt", false)]
    [InlineData("Home\0", false)]
    public void Names_AreChecked(string name, bool valid)
    {
        Assert.Equal(valid, ProfileStore.IsValidName(name));
    }

    [Fact]
    public void Names_Longer_Than64Characters_AreRefused()
    {
        Assert.True(ProfileStore.IsValidName(new string('a', 64)));
        Assert.False(ProfileStore.IsValidName(new string('a', 65)));
        Assert.False(ProfileStore.IsValidName(null));
    }

    [Fact]
    public void SaveLoadListDelete_Work()
    {
        using var dir = new TempDir();
        var store = new ProfileStore(dir.Path);
        var snapshot = Make.Snapshot([Make.Adapter(1, "Ethernet", dns: ["1.1.1.1"])], [Make.Route("10.1.0.0", 16, "192.168.1.1", persistent: true)]);

        store.Save(Profile("Office", snapshot, 1));
        store.Save(Profile("Home", snapshot, 1));

        Assert.Equal(["Home", "Office"], store.List().Select(p => p.Name));
        Assert.True(store.TryLoad("Office", out var loaded, out var error), error);
        Assert.Equal("Office", loaded!.Name);
        Assert.Equal("Ethernet", Assert.Single(loaded.Adapters).Name);
        Assert.Equal(IPAddress.Parse("1.1.1.1"), Assert.Single(Assert.Single(loaded.Adapters).DnsServers));
        Assert.Equal(IPAddress.Parse("10.1.0.0"), Assert.Single(loaded.Routes).Destination);

        Assert.True(store.Delete("Office"));
        Assert.False(store.Delete("Office"));
        Assert.Equal(["Home"], store.List().Select(p => p.Name));
    }

    [Fact]
    public void Save_WithTheSameName_ReplacesTheProfile_AlsoWithAnotherLetterCase()
    {
        using var dir = new TempDir();
        var store = new ProfileStore(dir.Path);
        store.Save(Profile("Home", Make.Snapshot([Make.Adapter(1, "A")]), 1));

        store.Save(Profile("home", Make.Snapshot([Make.Adapter(1, "B")]), 1));

        Assert.Single(store.List());
        Assert.True(store.TryLoad("HOME", out var loaded, out _));
        Assert.Equal("B", loaded!.Adapters[0].Name);
    }

    [Fact]
    public void Save_WithAnInvalidName_Throws_AndWritesNothing()
    {
        using var dir = new TempDir();
        var store = new ProfileStore(dir.Path);

        Assert.Throws<ArgumentException>(() => store.Save(Profile(@"..\evil", Make.Snapshot(), 1)));
        Assert.Throws<ArgumentException>(() => store.Save(Profile("CON", Make.Snapshot(), 1)));

        Assert.Empty(Directory.GetFileSystemEntries(dir.Path));
    }

    [Fact]
    public void Save_StopsAtTheMaximumNumber_ButStillReplaces()
    {
        using var dir = new TempDir();
        var store = new ProfileStore(dir.Path);
        for (var i = 0; i < ProfileStore.MaxProfiles; i++)
        {
            store.Save(Profile($"p{i}", Make.Snapshot(), 1));
        }

        Assert.Throws<InvalidOperationException>(() => store.Save(Profile("one-more", Make.Snapshot(), 1)));
        store.Save(Profile("p5", Make.Snapshot(), 1));
        Assert.Equal(ProfileStore.MaxProfiles, store.List().Count);
    }

    [Fact]
    public void Load_BadFiles_GiveAReason_AndDoNotStopTheList()
    {
        using var dir = new TempDir();
        var store = new ProfileStore(dir.Path);
        store.Save(Profile("Good", Make.Snapshot(), 1));
        File.WriteAllText(dir.File("Broken.json"), "{ not json");
        File.WriteAllText(dir.File("Newer.json"), """{"SchemaVersion":99,"Name":"Newer","CreatedAtUtc":"2026-01-01T00:00:00Z","Adapters":[],"Routes":[]}""");
        File.WriteAllText(dir.File("Mismatch.json"), """{"SchemaVersion":1,"Name":"Other","CreatedAtUtc":"2026-01-01T00:00:00Z","Adapters":[],"Routes":[]}""");
        File.WriteAllText(dir.File("stray.tmp"), "x");

        Assert.False(store.TryLoad("Broken", out _, out var e1));
        Assert.Contains("Cannot read profile", e1);
        Assert.False(store.TryLoad("Newer", out _, out var e2));
        Assert.Contains("newer", e2);
        Assert.False(store.TryLoad("Mismatch", out _, out var e3));
        Assert.Contains("does not match", e3);
        Assert.False(store.TryLoad("Missing", out _, out var e4));
        Assert.Equal("Profile not found.", e4);
        Assert.False(store.TryLoad(@"..\x", out _, out var e5));
        Assert.Equal("Invalid profile name.", e5);
        Assert.Equal(4, store.List().Count);
    }

    [Fact]
    public void Load_RefusesAFileThatIsTooLarge()
    {
        using var dir = new TempDir();
        var store = new ProfileStore(dir.Path);
        File.WriteAllBytes(dir.File("Huge.json"), new byte[5 * 1024 * 1024]);

        Assert.False(store.TryLoad("Huge", out _, out var error));
        Assert.Contains("too large", error);
    }

    // ---- planner ----

    [Fact]
    public void Apply_ToTheSameState_GivesNothing()
    {
        var snapshot = Make.Snapshot([Make.Adapter(1)], [Make.Route("10.1.0.0", 16, "192.168.1.1")]);

        var result = ProfileApplyPlanner.Build(snapshot, Profile("p", snapshot, 1));

        Assert.Empty(result.Operations);
        Assert.Empty(result.Warnings);
    }

    [Fact]
    public void Apply_ChangesMetricMtuAndDns()
    {
        var saved = Make.Snapshot([Make.Adapter(1, metric: 10, mtu: 1400, dns: ["1.1.1.1"])], []);
        var now = Make.Snapshot([Make.Adapter(1, metric: 25, mtu: 1500, dns: ["8.8.8.8"])], []);

        var ops = ProfileApplyPlanner.Build(now, Profile("p", saved, 1)).Operations;

        Assert.Contains(ops, o => o is SetInterfaceMetricOperation { Metric: 10 });
        Assert.Contains(ops, o => o is SetInterfaceMtuOperation { Mtu: 1400 });
        Assert.Contains(ops, o => o is SetDnsServersOperation d && d.Servers.Single().Equals(IPAddress.Parse("1.1.1.1")));
    }

    [Fact]
    public void Apply_AddsAndDeletesRoutes_OnlyOnTheAdaptersOfTheProfile()
    {
        var saved = Make.Snapshot([Make.Adapter(1)], [Make.Route("10.1.0.0", 16, "192.168.1.1", luid: 1)]);
        var now = Make.Snapshot(
            [Make.Adapter(1), Make.Adapter(2, "Wi-Fi", addresses: ["10.9.0.5/24"], gateways: ["10.9.0.1"])],
            [Make.Route("10.2.0.0", 16, "192.168.1.1", luid: 1), Make.Route("10.3.0.0", 16, "10.9.0.1", luid: 2)]);

        var ops = ProfileApplyPlanner.Build(now, Profile("p", saved, 1)).Operations;

        Assert.Contains(ops, o => o is DeleteRouteOperation d && d.Destination.Equals(IPAddress.Parse("10.2.0.0")));
        Assert.Contains(ops, o => o is AddRouteOperation a && a.Destination.Equals(IPAddress.Parse("10.1.0.0")));
        Assert.DoesNotContain(ops, o => o is DeleteRouteOperation d && d.Destination.Equals(IPAddress.Parse("10.3.0.0")));
    }

    [Fact]
    public void Apply_DoesNotTouchTheRoutesThatWindowsOwns()
    {
        var saved = Make.Snapshot([Make.Adapter(1)], [Make.Route("192.168.1.0", 24, "0.0.0.0", luid: 1, protocol: 2)]);
        var now = Make.Snapshot([Make.Adapter(1)], [Make.Route("192.168.7.0", 24, "0.0.0.0", luid: 1, protocol: 2)]);

        Assert.Empty(ProfileApplyPlanner.Build(now, Profile("p", saved, 1)).Operations);
    }

    [Fact]
    public void FromSnapshot_KeepsOnlyTheChosenAdaptersAndTheirManagedRoutes()
    {
        var snapshot = Make.Snapshot(
            [Make.Adapter(1), Make.Adapter(2, "Wi-Fi")],
            [Make.Route("10.1.0.0", 16, "192.168.1.1", luid: 1), Make.Route("192.168.1.0", 24, "0.0.0.0", luid: 1, protocol: 2), Make.Route("10.2.0.0", 16, "192.168.1.1", luid: 2)]);

        var profile = Profile("p", snapshot, 1);

        Assert.Equal("Ethernet", Assert.Single(profile.Adapters).Name);
        Assert.Equal(IPAddress.Parse("10.1.0.0"), Assert.Single(profile.Routes).Destination);
    }

    [Fact]
    public void Apply_FindsTheAdapterByName_WhenTheLuidIsDifferent()
    {
        var saved = Make.Snapshot([Make.Adapter(1, "Ethernet", metric: 10)], [Make.Route("10.1.0.0", 16, "192.168.1.1", luid: 1)]);
        var now = Make.Snapshot([Make.Adapter(7, "ethernet", metric: 25)], []);

        var ops = ProfileApplyPlanner.Build(now, Profile("p", saved, 1)).Operations;

        Assert.Contains(ops, o => o is SetInterfaceMetricOperation { InterfaceLuid: 7, Metric: 10 });
        Assert.Contains(ops, o => o is AddRouteOperation { InterfaceLuid: 7 });
    }

    [Fact]
    public void Apply_AnAdapterThatIsNotThere_GivesAWarning_AndNoOperation()
    {
        var saved = Make.Snapshot([Make.Adapter(1, "VPN", metric: 10)], []);
        var now = Make.Snapshot([Make.Adapter(2, "Ethernet", metric: 25)], []);

        var result = ProfileApplyPlanner.Build(now, Profile("p", saved, 1));

        Assert.Empty(result.Operations);
        var warning = Assert.Single(result.Warnings);
        Assert.Equal("PR.AdapterMissing", warning.Code);
        Assert.Equal(["VPN"], warning.Args);
    }

    [Fact]
    public void Apply_TwoAdaptersWithTheSameName_AreNotGuessed()
    {
        var saved = Make.Snapshot([Make.Adapter(1, "Ethernet", metric: 10)], []);
        var now = Make.Snapshot([Make.Adapter(7, "Ethernet"), Make.Adapter(8, "Ethernet")], []);

        var result = ProfileApplyPlanner.Build(now, Profile("p", saved, 1));

        Assert.Empty(result.Operations);
        Assert.Single(result.Warnings);
    }

    [Fact]
    public void Apply_TheOperations_PassTheChangePlanner()
    {
        var saved = Make.Snapshot([Make.Adapter(1, metric: 10, mtu: 1400, dns: ["1.1.1.1"])], [Make.Route("10.1.0.0", 16, "192.168.1.1", luid: 1, persistent: true)]);
        var now = Make.Snapshot([Make.Adapter(1)], []);

        var plan = ChangePlanner.Plan(now, ProfileApplyPlanner.Build(now, Profile("p", saved, 1)).Operations);

        Assert.False(plan.HasErrors, string.Join("; ", plan.Issues.Select(i => i.Message.English)));
        Assert.NotEmpty(plan.RollbackOperations);
    }
}
