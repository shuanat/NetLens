using NetLens.Core.Monitoring;

namespace NetLens.Tests;

public class TrafficSamplerTests
{
    private sealed class FakeReader : IInterfaceCounterReader
    {
        public List<InterfaceCounters> Rows { get; } = [];

        public IReadOnlyList<InterfaceCounters> Read() => [.. Rows];
    }

    private static InterfaceCounters C(ulong luid, ulong inOctets, ulong outOctets, ulong inPackets = 0, ulong outPackets = 0) =>
        new(luid, inOctets, outOctets, inPackets, outPackets);

    [Fact]
    public void FirstReading_GivesZeroSpeed_NextReadingGivesRate()
    {
        var time = new ManualTime();
        var reader = new FakeReader();
        var sampler = new TrafficSampler(reader, time);

        reader.Rows.Add(C(1, 1000, 500, 10, 5));
        sampler.Sample();
        time.Advance(TimeSpan.FromSeconds(2));
        reader.Rows[0] = C(1, 3000, 1500, 30, 25);
        sampler.Sample();

        var h = sampler.History(1);
        Assert.Equal(2, h.Count);
        Assert.Equal(0, h[0].RxBytesPerSecond);
        Assert.Equal(1000, h[1].RxBytesPerSecond);
        Assert.Equal(500, h[1].TxBytesPerSecond);
        Assert.Equal(10, h[1].RxPacketsPerSecond);
        Assert.Equal(10, h[1].TxPacketsPerSecond);
    }

    [Fact]
    public void CounterThatGoesDown_GivesZero_NotAnUnderflow()
    {
        var time = new ManualTime();
        var reader = new FakeReader();
        var sampler = new TrafficSampler(reader, time);

        reader.Rows.Add(C(1, ulong.MaxValue - 5, 100));
        sampler.Sample();
        time.Advance(TimeSpan.FromSeconds(1));
        reader.Rows[0] = C(1, 10, 100);
        sampler.Sample();

        Assert.Equal(0, sampler.History(1)[1].RxBytesPerSecond);
    }

    [Fact]
    public void History_NeverGrowsBeyondTheCapacity()
    {
        var time = new ManualTime();
        var reader = new FakeReader { Rows = { C(1, 0, 0) } };
        var sampler = new TrafficSampler(reader, time);

        for (var i = 0; i < TrafficSampler.HistoryCapacity + 50; i++)
        {
            sampler.Sample();
            time.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.Equal(TrafficSampler.HistoryCapacity, sampler.History(1).Count);
    }

    [Fact]
    public void InterfaceThatWentAway_IsForgotten_AndStartsAtZeroWhenItReturns()
    {
        var time = new ManualTime();
        var reader = new FakeReader { Rows = { C(1, 100, 100) } };
        var sampler = new TrafficSampler(reader, time);
        sampler.Sample();

        reader.Rows.Clear();
        time.Advance(TimeSpan.FromSeconds(1));
        sampler.Sample();
        Assert.Empty(sampler.Interfaces);

        reader.Rows.Add(C(1, 9000, 9000));
        time.Advance(TimeSpan.FromSeconds(1));
        sampler.Sample();
        Assert.Equal(0, sampler.History(1)[0].RxBytesPerSecond);
    }

    [Fact]
    public void ResetBaseline_KeepsHistory_AndDoesNotAverageOverThePause()
    {
        var time = new ManualTime();
        var reader = new FakeReader { Rows = { C(1, 0, 0) } };
        var sampler = new TrafficSampler(reader, time);
        sampler.Sample();
        time.Advance(TimeSpan.FromSeconds(1));
        reader.Rows[0] = C(1, 1000, 0);
        sampler.Sample();

        sampler.ResetBaseline();
        time.Advance(TimeSpan.FromHours(1));
        reader.Rows[0] = C(1, 3_601_000, 0);
        sampler.Sample();
        Assert.Equal(2, sampler.History(1).Count);

        time.Advance(TimeSpan.FromSeconds(1));
        reader.Rows[0] = C(1, 3_602_000, 0);
        sampler.Sample();
        var h = sampler.History(1);
        Assert.Equal(3, h.Count);
        Assert.Equal(1000, h[2].RxBytesPerSecond);
    }

    [Fact]
    public void SameInstant_GivesZero_NotADivisionByZero()
    {
        var time = new ManualTime();
        var reader = new FakeReader { Rows = { C(1, 0, 0) } };
        var sampler = new TrafficSampler(reader, time);
        sampler.Sample();
        reader.Rows[0] = C(1, 500, 500);
        sampler.Sample();

        Assert.Equal(0, sampler.History(1)[1].RxBytesPerSecond);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void LiveReader_ReturnsInterfacesWithTheLuidOfTheAdapterReader()
    {
        var counters = new IpHelperCounterReader().Read();
        Assert.NotEmpty(counters);
        var adapters = new NetLens.Core.Reading.IpHelperAdapterReader().ReadAdapters();
        Assert.Contains(adapters, a => counters.Any(c => c.InterfaceLuid == a.InterfaceLuid));
    }
}
