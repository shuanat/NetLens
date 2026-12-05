using Microsoft.Extensions.Time.Testing;
using NetLens.Core.Changes;

namespace NetLens.Tests;

public class SnapshotStoreTests
{
    private static readonly DateTimeOffset T0 = new(2026, 3, 4, 5, 6, 7, 123, TimeSpan.Zero);

    [Fact]
    public void SaveAndLoad_RoundTrips()
    {
        using var dir = new TempDir();
        var store = new SnapshotStore(dir.Path, time: new FakeTimeProvider(T0));
        var snap = Make.Snapshot();

        var id = store.Save(snap);

        Assert.Equal("20260304T050607123Z", id);
        Assert.True(store.TryLoad(id, out var back, out var error), error);
        Assert.Equal(snap.Routes.Count, back!.Routes.Count);
        Assert.Equal(snap.Adapters[0].Name, back.Adapters[0].Name);
    }

    [Fact]
    public void Save_SameTimestamp_GetsUniqueIds()
    {
        using var dir = new TempDir();
        var store = new SnapshotStore(dir.Path, time: new FakeTimeProvider(T0));

        var ids = Enumerable.Range(0, 5).Select(_ => store.Save(Make.Snapshot())).ToList();

        Assert.Equal(5, ids.Distinct().Count());
        Assert.Equal(5, store.List().Count);
    }

    [Fact]
    public void Save_LeavesNoTempFiles()
    {
        using var dir = new TempDir();
        new SnapshotStore(dir.Path, time: new FakeTimeProvider(T0)).Save(Make.Snapshot());

        Assert.Empty(Directory.GetFiles(dir.Path, "*.tmp"));
    }

    [Fact]
    public void List_IsNewestFirst_AndIgnoresForeignFiles()
    {
        using var dir = new TempDir();
        var clock = new FakeTimeProvider(T0);
        var store = new SnapshotStore(dir.Path, time: clock);
        var first = store.Save(Make.Snapshot());
        clock.Advance(TimeSpan.FromMinutes(1));
        var second = store.Save(Make.Snapshot());
        File.WriteAllText(dir.File("notes.json"), "{}");
        File.WriteAllText(dir.File("readme.txt"), "x");

        var list = store.List();

        Assert.Equal([second, first], list.Select(s => s.Id));
        Assert.Equal(T0.AddMinutes(1), list[0].CreatedAtUtc);
    }

    [Fact]
    public void Retention_KeepsNewest_RemovesOldest()
    {
        using var dir = new TempDir();
        var clock = new FakeTimeProvider(T0);
        var store = new SnapshotStore(dir.Path, maxSnapshots: SnapshotStore.MinSnapshots, time: clock);
        var ids = new List<string>();
        for (var i = 0; i < SnapshotStore.MinSnapshots + 3; i++)
        {
            ids.Add(store.Save(Make.Snapshot()));
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(ids.AsEnumerable().Reverse().Take(SnapshotStore.MinSnapshots), store.List().Select(s => s.Id));
    }

    // A rollback needs the "before" snapshot. A tiny limit would delete it when the next snapshot is saved.
    [Theory]
    [InlineData(1)]
    [InlineData(SnapshotStore.MinSnapshots - 1)]
    [InlineData(0)]
    [InlineData(-5)]
    public void Constructor_RejectsLimitBelowMinimum(int limit)
    {
        using var dir = new TempDir();

        Assert.Throws<ArgumentOutOfRangeException>(() => new SnapshotStore(dir.Path, maxSnapshots: limit));
    }

    [Fact]
    public void Retention_NeverDeletesSnapshotJustSaved_EvenWithClockGoingBack()
    {
        using var dir = new TempDir();
        var clock = new SettableTimeProvider(T0);
        var store = new SnapshotStore(dir.Path, time: clock);
        for (var i = 0; i < 100; i++)
        {
            store.Save(Make.Snapshot());
            clock.Now = clock.Now.AddSeconds(1);
        }

        clock.Now = T0.AddDays(-1);
        var older = store.Save(Make.Snapshot());

        Assert.True(store.TryLoad(older, out _, out _));
    }

    [Fact]
    public void TryLoad_BrokenFile_ReturnsFalse_AndListStillWorks()
    {
        using var dir = new TempDir();
        var store = new SnapshotStore(dir.Path, time: new FakeTimeProvider(T0));
        var good = store.Save(Make.Snapshot());
        File.WriteAllText(dir.File("20260101T000000000Z.json"), "{ not json");

        Assert.False(store.TryLoad("20260101T000000000Z", out var s, out var error));
        Assert.Null(s);
        Assert.Contains("Cannot read", error, StringComparison.Ordinal);
        Assert.True(store.TryLoad(good, out _, out _));
        Assert.Equal(2, store.List().Count);
    }

    [Fact]
    public void TryLoad_NewerSchema_IsRejected()
    {
        using var dir = new TempDir();
        var store = new SnapshotStore(dir.Path, time: new FakeTimeProvider(T0));
        var id = store.Save(Make.Snapshot());
        var path = dir.File(id + ".json");
        File.WriteAllText(path, File.ReadAllText(path).Replace("\"SchemaVersion\": 1", "\"SchemaVersion\": 99", StringComparison.Ordinal));

        Assert.False(store.TryLoad(id, out _, out var error));
        Assert.Contains("newer", error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("../secret")]
    [InlineData("..\\secret")]
    [InlineData("C:\\Windows\\win")]
    [InlineData("20260304T050607123Z.json")]
    [InlineData("20260304T050607123Z-")]
    [InlineData("")]
    [InlineData("abc")]
    public void TryLoad_InvalidId_IsRejected_WithoutTouchingDisk(string id)
    {
        using var dir = new TempDir();
        var store = new SnapshotStore(dir.Path);

        Assert.False(SnapshotStore.IsValidId(id));
        Assert.False(store.TryLoad(id, out _, out var error));
        Assert.Contains("Invalid", error, StringComparison.Ordinal);
    }

    [Fact]
    public void TryLoad_Missing_ReturnsFalse()
    {
        using var dir = new TempDir();

        Assert.False(new SnapshotStore(dir.Path).TryLoad("20260304T050607123Z", out _, out var error));
        Assert.Contains("not found", error, StringComparison.Ordinal);
    }

    [Fact]
    public void List_MissingDirectory_IsEmpty() =>
        Assert.Empty(new SnapshotStore(Path.Combine(Path.GetTempPath(), "netlens-nonexistent-" + Guid.NewGuid().ToString("N"))).List());
}
