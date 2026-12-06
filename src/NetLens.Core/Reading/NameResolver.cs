using System.Net;

namespace NetLens.Core.Reading;

/// <summary>Asks Windows for the addresses of a DNS name. Only the omnibox uses it, and only after the user presses Enter (N-05).</summary>
public interface INameResolver
{
    Task<IReadOnlyList<IPAddress>> ResolveAsync(string name, CancellationToken cancellationToken);
}

/// <summary>The resolver of Windows. Windows can answer from its cache or send DNS queries.</summary>
public sealed class SystemNameResolver : INameResolver
{
    public async Task<IReadOnlyList<IPAddress>> ResolveAsync(string name, CancellationToken cancellationToken) =>
        await Dns.GetHostAddressesAsync(name, cancellationToken).ConfigureAwait(false);
}
