namespace NetLens.Core.Monitoring;

/// <summary>Finds events that the user must see first (F-24): the default route changes, an interface appears or goes away, or an interface connects or disconnects.</summary>
public sealed class SignificantChangeDetector
{
    private readonly Dictionary<(ulong Luid, ushort Family), bool> connected = [];

    public bool IsSignificant(NetworkOsEvent e)
    {
        if (e.Change == NetworkOsChange.Initial)
        {
            Remember(e);
            return false;
        }

        switch (e.Kind)
        {
            case NetworkOsEventKind.Route:
                return e.IsDefaultRoute;
            case NetworkOsEventKind.Interface:
                if (e.Change != NetworkOsChange.Changed)
                {
                    if (e.Change == NetworkOsChange.Removed)
                    {
                        connected.Remove((e.InterfaceLuid, e.Family));
                    }
                    else
                    {
                        Remember(e);
                    }

                    return true;
                }

                var key = (e.InterfaceLuid, e.Family);
                var known = connected.TryGetValue(key, out var old);
                Remember(e);
                return known && e.Connected is { } now && now != old;
            default:
                return false;
        }
    }

    private void Remember(NetworkOsEvent e)
    {
        if (e.Kind == NetworkOsEventKind.Interface && e.Connected is { } c)
        {
            connected[(e.InterfaceLuid, e.Family)] = c;
        }
    }
}
