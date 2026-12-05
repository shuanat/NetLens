using Microsoft.Extensions.Time.Testing;
using NetLens.Core.Changes;

namespace NetLens.Tests;

public class ChangeJournalTests
{
    private static readonly DateTimeOffset T0 = new(2026, 3, 4, 5, 6, 7, TimeSpan.Zero);

    [Fact]
    public void Append_ThenRead_RoundTrips_WithClockTime()
    {
        using var dir = new TempDir();
        var clock = new FakeTimeProvider(T0);
        var journal = new ChangeJournal(dir.File("journal.jsonl"), clock);
        var id = Guid.NewGuid();

        journal.Append(id, "Add route 198.51.100.0/24", "20260304T050607000Z", ChangeStatus.Applied);
        clock.Advance(TimeSpan.FromSeconds(30));
        journal.Append(id, "Add route 198.51.100.0/24", "20260304T050607000Z", ChangeStatus.Confirmed);

        var read = journal.ReadAll();
        Assert.Equal(0, read.SkippedLines);
        Assert.Equal([ChangeStatus.Applied, ChangeStatus.Confirmed], read.Entries.Select(e => e.Status));
        Assert.Equal(T0, read.Entries[0].TimestampUtc);
        Assert.Equal(T0.AddSeconds(30), read.Entries[1].TimestampUtc);
        Assert.Equal("20260304T050607000Z", read.Entries[0].SnapshotBeforeId);
    }

    [Fact]
    public void LatestPerChange_CollapsesByChangeId_NewestFirst()
    {
        using var dir = new TempDir();
        var clock = new FakeTimeProvider(T0);
        var journal = new ChangeJournal(dir.File("j.jsonl"), clock);
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        journal.Append(a, "A", null, ChangeStatus.Applied);
        clock.Advance(TimeSpan.FromSeconds(1));
        journal.Append(b, "B", null, ChangeStatus.Applied);
        clock.Advance(TimeSpan.FromSeconds(1));
        journal.Append(a, "A", null, ChangeStatus.AutoRolledBack, "timer expired");

        var latest = journal.LatestPerChange();

        Assert.Equal([a, b], latest.Select(e => e.ChangeId));
        Assert.Equal(ChangeStatus.AutoRolledBack, latest[0].Status);
        Assert.Equal("timer expired", latest[0].Error);
    }

    [Fact]
    public void ReadAll_SkipsCorruptLines_AndCountsThem()
    {
        using var dir = new TempDir();
        var path = dir.File("j.jsonl");
        var journal = new ChangeJournal(path, new FakeTimeProvider(T0));
        journal.Append(Guid.NewGuid(), "first", null, ChangeStatus.Applied);
        File.AppendAllText(path, "{ broken\n\n{\"ChangeId\":\"00000000-0000-0000-0000-000000000000\",\"Operation\":\"x\"}\n");
        journal.Append(Guid.NewGuid(), "last", null, ChangeStatus.Failed, "boom");

        var read = journal.ReadAll();

        Assert.Equal(["first", "last"], read.Entries.Select(e => e.Operation));
        Assert.Equal(2, read.SkippedLines);
    }

    [Fact]
    public void Append_EscapesNewlinesInText_SoOneEntryIsOneLine()
    {
        using var dir = new TempDir();
        var path = dir.File("j.jsonl");
        var journal = new ChangeJournal(path, new FakeTimeProvider(T0));

        journal.Append(Guid.NewGuid(), "line1\nline2", null, ChangeStatus.Failed, "err\r\nmore");

        Assert.Single(File.ReadAllLines(path));
        var entry = journal.ReadAll().Entries.Single();
        Assert.Equal("line1\nline2", entry.Operation);
        Assert.Equal("err\r\nmore", entry.Error);
    }

    [Fact]
    public void Append_TruncatesVeryLongText()
    {
        using var dir = new TempDir();
        var journal = new ChangeJournal(dir.File("j.jsonl"), new FakeTimeProvider(T0));

        journal.Append(Guid.NewGuid(), new string('x', 10_000), null, ChangeStatus.Failed, new string('e', 10_000));

        var entry = journal.ReadAll().Entries.Single();
        Assert.True(entry.Operation.Length <= 2001);
        Assert.True(entry.Error!.Length <= 4001);
    }

    [Fact]
    public void Append_IsAppendOnly_PreviousLinesUntouched()
    {
        using var dir = new TempDir();
        var path = dir.File("j.jsonl");
        var journal = new ChangeJournal(path, new FakeTimeProvider(T0));
        journal.Append(Guid.NewGuid(), "one", null, ChangeStatus.Applied);
        var firstLine = File.ReadAllLines(path)[0];

        journal.Append(Guid.NewGuid(), "two", null, ChangeStatus.Applied);

        Assert.Equal(firstLine, File.ReadAllLines(path)[0]);
        Assert.Equal(2, File.ReadAllLines(path).Length);
    }

    [Fact]
    public void Append_InvalidArguments_Throw()
    {
        using var dir = new TempDir();
        var journal = new ChangeJournal(dir.File("j.jsonl"));

        Assert.Throws<ArgumentException>(() => journal.Append(Guid.Empty, "x", null, ChangeStatus.Applied));
        Assert.Throws<ArgumentException>(() => journal.Append(Guid.NewGuid(), " ", null, ChangeStatus.Applied));
    }

    [Fact]
    public void ReadAll_NoFile_IsEmpty() =>
        Assert.Empty(new ChangeJournal(Path.Combine(Path.GetTempPath(), "nolog-" + Guid.NewGuid().ToString("N") + ".jsonl")).ReadAll().Entries);

    [Fact]
    public void Append_CreatesMissingDirectory()
    {
        using var dir = new TempDir();
        var journal = new ChangeJournal(Path.Combine(dir.Path, "sub", "deeper", "j.jsonl"), new FakeTimeProvider(T0));

        journal.Append(Guid.NewGuid(), "x", null, ChangeStatus.Applied);

        Assert.Single(journal.ReadAll().Entries);
    }
}

public class ChangeJournalCrashAndConcurrencyTests
{
    private static readonly DateTimeOffset T0 = new(2026, 3, 4, 5, 6, 7, TimeSpan.Zero);

    // A crash can leave a partial last line. The next entry must stay readable.
    [Fact]
    public void Append_AfterPartialLastLine_KeepsNewEntryReadable()
    {
        using var dir = new TempDir();
        var path = dir.File("j.jsonl");
        var journal = new ChangeJournal(path, new FakeTimeProvider(T0));
        journal.Append(Guid.NewGuid(), "before crash", null, ChangeStatus.Applied);
        File.AppendAllText(path, "{\"ChangeId\":\"5b0e");

        journal.Append(Guid.NewGuid(), "after crash", null, ChangeStatus.Applied);

        var read = journal.ReadAll();
        Assert.Equal(["before crash", "after crash"], read.Entries.Select(e => e.Operation));
        Assert.Equal(1, read.SkippedLines);
    }

    [Fact]
    public void Append_AfterCompleteLines_AddsNoEmptyLines()
    {
        using var dir = new TempDir();
        var path = dir.File("j.jsonl");
        var journal = new ChangeJournal(path, new FakeTimeProvider(T0));

        for (var i = 0; i < 3; i++)
        {
            journal.Append(Guid.NewGuid(), "op" + i, null, ChangeStatus.Applied);
        }

        Assert.Equal(3, File.ReadAllLines(path).Length);
        Assert.All(File.ReadAllLines(path), l => Assert.False(string.IsNullOrWhiteSpace(l)));
    }

    // The UI and the helper write to the same file. Each of them has its own ChangeJournal object.
    [Fact]
    public void Append_FromTwoJournalObjectsInParallel_LosesNoEntry()
    {
        using var dir = new TempDir();
        var path = dir.File("j.jsonl");
        var ui = new ChangeJournal(path, new FakeTimeProvider(T0));
        var helper = new ChangeJournal(path, new FakeTimeProvider(T0));
        const int PerWriter = 300;

        Parallel.Invoke(
            () => Write(ui, "ui", PerWriter),
            () => Write(helper, "helper", PerWriter));

        var read = new ChangeJournal(path).ReadAll();
        Assert.Equal(0, read.SkippedLines);
        Assert.Equal(PerWriter, read.Entries.Count(e => e.Operation.StartsWith("ui", StringComparison.Ordinal)));
        Assert.Equal(PerWriter, read.Entries.Count(e => e.Operation.StartsWith("helper", StringComparison.Ordinal)));
    }

    private static void Write(ChangeJournal journal, string name, int count)
    {
        for (var i = 0; i < count; i++)
        {
            journal.Append(Guid.NewGuid(), $"{name}-{i}", null, ChangeStatus.Applied);
        }
    }
}
