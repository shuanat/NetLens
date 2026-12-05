namespace NetLens.Core.Monitoring;

/// <summary>Buffer of fixed size. When it is full, a new item replaces the oldest item. It is safe for use from many threads.</summary>
public sealed class RingBuffer<T>
{
    private readonly T[] items;
    private readonly object gate = new();
    private int start;
    private int count;

    public RingBuffer(int capacity)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        items = new T[capacity];
    }

    public int Capacity => items.Length;

    public int Count
    {
        get
        {
            lock (gate)
            {
                return count;
            }
        }
    }

    public void Add(T item)
    {
        lock (gate)
        {
            if (count < items.Length)
            {
                items[(start + count) % items.Length] = item;
                count++;
            }
            else
            {
                items[start] = item;
                start = (start + 1) % items.Length;
            }
        }
    }

    public void Clear()
    {
        lock (gate)
        {
            Array.Clear(items);
            start = 0;
            count = 0;
        }
    }

    /// <summary>Copy of the items, the oldest first.</summary>
    public T[] ToArray()
    {
        lock (gate)
        {
            var result = new T[count];
            for (var i = 0; i < count; i++)
            {
                result[i] = items[(start + i) % items.Length];
            }

            return result;
        }
    }
}
