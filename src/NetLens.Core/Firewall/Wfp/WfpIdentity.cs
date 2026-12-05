using System.Security.Cryptography;

namespace NetLens.Core.Firewall.Wfp;

/// <summary>The fixed identity of the objects that NetLens makes in the Windows Filtering Platform.</summary>
public static class WfpIdentity
{
    /// <summary>The key of the provider of NetLens. Do not change it: an old installation could not find its objects.</summary>
    public static readonly Guid ProviderKey = new("5e0c7a1d-4b8e-4c53-9a0e-6e1f4d7a2b01");

    /// <summary>The key of the sublayer of NetLens.</summary>
    public static readonly Guid SubLayerKey = new("5e0c7a1d-4b8e-4c53-9a0e-6e1f4d7a2b02");

    /// <summary>
    /// The weight of the sublayer. A higher weight is evaluated first. Windows Firewall uses low weights,
    /// so a value in the upper half puts the rules of NetLens before them (R-12).
    /// </summary>
    public const ushort SubLayerWeight = 0x8000;

    public const string ProviderName = "NetLens";
    public const string SubLayerName = "NetLens rules";

    /// <summary>
    /// Makes the key of one filter. The key is the same for the same rule, layer, and phase.
    /// A dynamic filter and a persistent filter of one rule must have different keys, because both exist for a short time.
    /// </summary>
    public static Guid FilterKey(Guid ruleId, WfpLayer layer, bool persistent)
    {
        Span<byte> input = stackalloc byte[18];
        ruleId.TryWriteBytes(input);
        input[16] = (byte)layer;
        input[17] = persistent ? (byte)1 : (byte)0;
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(input, hash);
        return new Guid(hash[..16]);
    }
}
