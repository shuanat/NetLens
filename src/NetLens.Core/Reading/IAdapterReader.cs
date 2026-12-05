using NetLens.Core.Models;

namespace NetLens.Core.Reading;

public interface IAdapterReader
{
    IReadOnlyList<AdapterInfo> ReadAdapters();
}
