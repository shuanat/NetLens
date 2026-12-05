using System.Text;

namespace NetLens.Core.Firewall.Service;

/// <summary>
/// Keeps the list of all rules of NetLens, with the disabled rules, in <c>wfp-state.json</c>. The WFP store has the enabled rules only.
/// The write is atomic: the program writes a temporary file and moves it over the old file.
/// </summary>
public interface IWfpStateStore
{
    /// <summary>Returns the saved state, or null when there is no file or the file is not valid.</summary>
    WfpSnapshot? Load();

    void Save(WfpSnapshot snapshot);

    void Delete();
}

public sealed class WfpStateStore(string path) : IWfpStateStore
{
    public WfpSnapshot? Load()
    {
        try
        {
            return File.Exists(path) ? WfpJson.Deserialize(File.ReadAllText(path, Encoding.UTF8)) : null;
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or IOException or UnauthorizedAccessException)
        {
            return null; // The coordinator rebuilds the list from the WFP store.
        }
    }

    public void Save(WfpSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var directory = Path.GetDirectoryName(path) ?? throw new InvalidOperationException("The state path has no folder.");
        Directory.CreateDirectory(directory);
        var temp = path + ".tmp";
        File.WriteAllText(temp, WfpJson.Serialize(snapshot), new UTF8Encoding(false));
        File.Move(temp, path, overwrite: true);
    }

    public void Delete()
    {
        File.Delete(path);
        File.Delete(path + ".tmp");
    }
}
