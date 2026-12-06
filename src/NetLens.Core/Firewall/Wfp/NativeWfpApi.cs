using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;

namespace NetLens.Core.Firewall.Wfp;

/// <summary>
/// The native layer for the Windows Filtering Platform (user mode, <c>fwpuclnt.dll</c>). It has no logic of its own.
/// A caller needs administrator rights. Tests do not call this class on a work machine.
/// </summary>
public sealed class NativeWfpApi : IWfpApi
{
    private const uint AuthnDefault = 0xFFFFFFFF;

    public IWfpSession Open(bool dynamic) => new NativeSession(dynamic);

    internal const uint ErrorAlreadyExists = 0x80320009;
    internal const uint ErrorNotFound = 0x80320008;
    internal const uint ErrorFilterNotFound = 0x80320003;
    internal const uint ErrorProviderNotFound = 0x80320005;
    internal const uint ErrorSubLayerNotFound = 0x80320007;

    internal static void Check(uint status, string call, params uint[] allowed)
    {
        if (status == 0 || Array.IndexOf(allowed, status) >= 0)
        {
            return;
        }

        // The status is a Win32 error or an FWP_E_* value. A 0x8032xxxx value has no text in the Win32 table.
        var text = (status & 0xFFFF0000) == 0x80320000 ? "Windows Filtering Platform error" : new Win32Exception((int)status).Message;
        throw new WfpException(call, status, $"{call} failed with 0x{status:X8}: {text}");
    }

    /// <summary>Owns the native memory of one call. Dispose frees all of it.</summary>
    private sealed unsafe class Arena : IDisposable
    {
        private readonly List<nint> _blocks = [];
        private readonly List<nint> _wfpBlocks = [];

        public T* Alloc<T>(int count = 1)
            where T : unmanaged
        {
            var p = (T*)NativeMemory.AllocZeroed((nuint)(Math.Max(count, 1) * sizeof(T)));
            _blocks.Add((nint)p);
            return p;
        }

        public T* Copy<T>(T value)
            where T : unmanaged
        {
            var p = Alloc<T>();
            *p = value;
            return p;
        }

        public char* Text(string text)
        {
            var p = Alloc<char>(text.Length + 1);
            text.AsSpan().CopyTo(new Span<char>(p, text.Length));
            return p;
        }

        /// <summary>Remembers a block that the platform allocated. The program frees it with <c>FwpmFreeMemory0</c>.</summary>
        public void TrackWfp(void* block) => _wfpBlocks.Add((nint)block);

        public void Dispose()
        {
            foreach (var block in _wfpBlocks)
            {
                var p = (void*)block;
                PInvoke.FwpmFreeMemory0(&p);
            }

            foreach (var block in _blocks)
            {
                NativeMemory.Free((void*)block);
            }

            _blocks.Clear();
            _wfpBlocks.Clear();
        }
    }

    private sealed unsafe class NativeSession : IWfpSession
    {
        private readonly Windows.Win32.FwpmEngineClose0SafeHandle _engine;
        private readonly bool _dynamic;
        private bool _inTransaction;

        public NativeSession(bool dynamic)
        {
            _dynamic = dynamic;
            using var arena = new Arena();
            var session = default(FWPM_SESSION0);
            session.displayData.name = arena.Text("NetLens");
            if (dynamic)
            {
                session.flags = PInvoke.FWPM_SESSION_FLAG_DYNAMIC;
            }

            FWPM_ENGINE_HANDLE raw;
            Check(PInvoke.FwpmEngineOpen0(default, AuthnDefault, null, &session, &raw), "FwpmEngineOpen0");
            _engine = new Windows.Win32.FwpmEngineClose0SafeHandle(raw, ownsHandle: true);
        }

        private FWPM_ENGINE_HANDLE Handle => new(_engine.DangerousGetHandle());

        public void BeginTransaction()
        {
            Check(PInvoke.FwpmTransactionBegin0(Handle, 0), "FwpmTransactionBegin0");
            _inTransaction = true;
        }

        public void Commit()
        {
            Check(PInvoke.FwpmTransactionCommit0(Handle), "FwpmTransactionCommit0");
            _inTransaction = false;
        }

        public void Abort()
        {
            if (!_inTransaction)
            {
                return;
            }

            _inTransaction = false;
            _ = PInvoke.FwpmTransactionAbort0(Handle); // The caller reports the first error. A failed abort does not hide it.
        }

        public void EnsureProviderAndSubLayer()
        {
            using var arena = new Arena();
            var providerKey = arena.Copy(WfpIdentity.ProviderKey);

            var provider = default(FWPM_PROVIDER0);
            provider.providerKey = WfpIdentity.ProviderKey;
            provider.displayData.name = arena.Text(WfpIdentity.ProviderName);
            provider.flags = PInvoke.FWPM_PROVIDER_FLAG_PERSISTENT;
            Check(PInvoke.FwpmProviderAdd0(Handle, &provider, default), "FwpmProviderAdd0", ErrorAlreadyExists);

            var subLayer = default(FWPM_SUBLAYER0);
            subLayer.subLayerKey = WfpIdentity.SubLayerKey;
            subLayer.displayData.name = arena.Text(WfpIdentity.SubLayerName);
            subLayer.flags = PInvoke.FWPM_SUBLAYER_FLAG_PERSISTENT;
            subLayer.providerKey = providerKey;
            subLayer.weight = WfpIdentity.SubLayerWeight;
            Check(PInvoke.FwpmSubLayerAdd0(Handle, &subLayer, default), "FwpmSubLayerAdd0", ErrorAlreadyExists);
        }

        public void AddFilter(WfpFilterSpec spec, bool persistent)
        {
            using var arena = new Arena();
            var providerKey = arena.Copy(WfpIdentity.ProviderKey);
            var data = Encoding.UTF8.GetBytes(spec.ProviderData);
            var dataPtr = arena.Alloc<byte>(data.Length);
            data.CopyTo(new Span<byte>(dataPtr, data.Length));

            var conditions = arena.Alloc<FWPM_FILTER_CONDITION0>(spec.Conditions.Count);
            for (var i = 0; i < spec.Conditions.Count; i++)
            {
                FillCondition(arena, spec.Conditions[i], &conditions[i]);
            }

            var filter = default(FWPM_FILTER0);
            filter.filterKey = spec.Key;
            filter.displayData.name = arena.Text(spec.Name);
            filter.flags = persistent ? FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT : FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_NONE;
            filter.providerKey = providerKey;
            filter.providerData.size = (uint)data.Length;
            filter.providerData.data = dataPtr;
            filter.layerKey = LayerKey(spec.Layer);
            filter.subLayerKey = WfpIdentity.SubLayerKey;
            filter.weight.type = FWP_DATA_TYPE.FWP_UINT8;
            filter.weight.uint8 = spec.Weight;
            filter.numFilterConditions = (uint)spec.Conditions.Count;
            filter.filterCondition = conditions;
            filter.action.type = spec.Permit ? FWP_ACTION_TYPE.FWP_ACTION_PERMIT : FWP_ACTION_TYPE.FWP_ACTION_BLOCK;

            ulong id;
            Check(PInvoke.FwpmFilterAdd0(Handle, &filter, default, &id), "FwpmFilterAdd0");
        }

        public IReadOnlyList<WfpStoredFilter> EnumFilters()
        {
            // The template needs a real layer key: with a zero key, WFP answers FWP_E_LAYER_NOT_FOUND.
            // NetLens adds filters on these layers only.
            var result = new List<WfpStoredFilter>();
            foreach (var layer in Enum.GetValues<WfpLayer>())
            {
                EnumFiltersOnLayer(layer, result);
            }

            return result;
        }

        private void EnumFiltersOnLayer(WfpLayer layer, List<WfpStoredFilter> result)
        {
            using var arena = new Arena();
            var template = default(FWPM_FILTER_ENUM_TEMPLATE0);
            template.providerKey = arena.Copy(WfpIdentity.ProviderKey);
            template.layerKey = LayerKey(layer);
            template.enumType = FWP_FILTER_ENUM_TYPE.FWP_FILTER_ENUM_OVERLAPPING;
            template.actionMask = 0xFFFFFFFF;

            FWPM_FILTER_ENUM_HANDLE enumHandle;
            Check(PInvoke.FwpmFilterCreateEnumHandle0(Handle, &template, &enumHandle), "FwpmFilterCreateEnumHandle0");
            try
            {
                while (true)
                {
                    FWPM_FILTER0** entries = null;
                    uint count = 0;
                    Check(PInvoke.FwpmFilterEnum0(Handle, enumHandle, 100, &entries, &count), "FwpmFilterEnum0");
                    try
                    {
                        for (var i = 0; i < count; i++)
                        {
                            var filter = entries[i];
                            var json = filter->providerData.size == 0
                                ? string.Empty
                                : Encoding.UTF8.GetString(filter->providerData.data, (int)filter->providerData.size);
                            var persistent = (filter->flags & FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT) != 0;
                            result.Add(new WfpStoredFilter(filter->filterKey, json, persistent));
                        }
                    }
                    finally
                    {
                        if (entries != null)
                        {
                            var block = (void*)entries;
                            PInvoke.FwpmFreeMemory0(&block);
                        }
                    }

                    if (count < 100)
                    {
                        break;
                    }
                }
            }
            finally
            {
                _ = PInvoke.FwpmFilterDestroyEnumHandle0(Handle, enumHandle);
            }
        }

        public void DeleteFilter(Guid key) =>
            Check(PInvoke.FwpmFilterDeleteByKey0(Handle, &key), "FwpmFilterDeleteByKey0", ErrorFilterNotFound, ErrorNotFound);

        public void DeleteSubLayer()
        {
            var key = WfpIdentity.SubLayerKey;
            Check(PInvoke.FwpmSubLayerDeleteByKey0(Handle, &key), "FwpmSubLayerDeleteByKey0", ErrorSubLayerNotFound, ErrorNotFound);
        }

        public void DeleteProvider()
        {
            var key = WfpIdentity.ProviderKey;
            Check(PInvoke.FwpmProviderDeleteByKey0(Handle, &key), "FwpmProviderDeleteByKey0", ErrorProviderNotFound, ErrorNotFound);
        }

        public void Dispose()
        {
            if (_inTransaction)
            {
                Abort();
            }

            _engine.Dispose(); // For a dynamic session this removes its filters.
        }

        private static Guid LayerKey(WfpLayer layer) => layer switch
        {
            WfpLayer.ConnectV4 => PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            WfpLayer.ConnectV6 => PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            WfpLayer.RecvAcceptV4 => PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            _ => PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        };

        private static void FillCondition(Arena arena, WfpCondition c, FWPM_FILTER_CONDITION0* target)
        {
            target->matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL;
            switch (c.Field)
            {
                case WfpField.Protocol:
                    target->fieldKey = PInvoke.FWPM_CONDITION_IP_PROTOCOL;
                    target->conditionValue.type = FWP_DATA_TYPE.FWP_UINT8;
                    target->conditionValue.uint8 = c.Protocol;
                    break;
                case WfpField.LocalAddress:
                    target->fieldKey = PInvoke.FWPM_CONDITION_IP_LOCAL_ADDRESS;
                    FillAddress(arena, c, target);
                    break;
                case WfpField.RemoteAddress:
                    target->fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    FillAddress(arena, c, target);
                    break;
                case WfpField.LocalPort:
                    target->fieldKey = PInvoke.FWPM_CONDITION_IP_LOCAL_PORT;
                    FillPort(arena, c, target);
                    break;
                case WfpField.RemotePort:
                    target->fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_PORT;
                    FillPort(arena, c, target);
                    break;
                case WfpField.AppPath:
                    target->fieldKey = PInvoke.FWPM_CONDITION_ALE_APP_ID;
                    FWP_BYTE_BLOB* appId;
                    Check(PInvoke.FwpmGetAppIdFromFileName0(arena.Text(c.Path ?? string.Empty), &appId), "FwpmGetAppIdFromFileName0");
                    arena.TrackWfp(appId);
                    target->conditionValue.type = FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE;
                    target->conditionValue.byteBlob = appId;
                    break;
                default:
                    target->fieldKey = PInvoke.FWPM_CONDITION_IP_LOCAL_INTERFACE;
                    target->conditionValue.type = FWP_DATA_TYPE.FWP_UINT64;
                    target->conditionValue.uint64 = arena.Copy(c.Luid);
                    break;
            }
        }

        private static void FillAddress(Arena arena, WfpCondition c, FWPM_FILTER_CONDITION0* target)
        {
            var address = c.Address ?? IPAddress.Any;
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                var bytes = address.GetAddressBytes();
                var mask = c.PrefixLength == 0 ? 0u : uint.MaxValue << (32 - c.PrefixLength);
                var value = default(FWP_V4_ADDR_AND_MASK);
                value.addr = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3]; // WFP wants host byte order.
                value.mask = mask;
                target->conditionValue.type = FWP_DATA_TYPE.FWP_V4_ADDR_MASK;
                target->conditionValue.v4AddrMask = arena.Copy(value);
            }
            else
            {
                var value = default(FWP_V6_ADDR_AND_MASK);
                address.GetAddressBytes().CopyTo(value.addr.AsSpan());
                value.prefixLength = (byte)c.PrefixLength;
                target->conditionValue.type = FWP_DATA_TYPE.FWP_V6_ADDR_MASK;
                target->conditionValue.v6AddrMask = arena.Copy(value);
            }
        }

        private static void FillPort(Arena arena, WfpCondition c, FWPM_FILTER_CONDITION0* target)
        {
            if (c.PortLow == c.PortHigh)
            {
                target->conditionValue.type = FWP_DATA_TYPE.FWP_UINT16;
                target->conditionValue.uint16 = c.PortLow;
                return;
            }

            var range = default(FWP_RANGE0);
            range.valueLow.type = FWP_DATA_TYPE.FWP_UINT16;
            range.valueLow.uint16 = c.PortLow;
            range.valueHigh.type = FWP_DATA_TYPE.FWP_UINT16;
            range.valueHigh.uint16 = c.PortHigh;
            target->matchType = FWP_MATCH_TYPE.FWP_MATCH_RANGE;
            target->conditionValue.type = FWP_DATA_TYPE.FWP_RANGE_TYPE;
            target->conditionValue.rangeValue = arena.Copy(range);
        }
    }
}

/// <summary>A call of the Windows Filtering Platform failed.</summary>
public sealed class WfpException : Exception
{
    public WfpException(string call, uint status, string message)
        : base(message)
    {
        Call = call;
        Status = status;
    }

    public string Call { get; }

    public uint Status { get; }
}
