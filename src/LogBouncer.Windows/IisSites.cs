using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using LogBouncer.Core.Control;
using LogBouncer.Core.Following;
using LogBouncer.Core.Watching;

namespace LogBouncer.Windows;

/// <summary>Finds the log folders of the web sites in the IIS configuration. It only ever reads that file.</summary>
public sealed class IisSites(string? configFolder = null) : ISiteSource
{
    private const string DefaultLogs = @"%SystemDrive%\inetpub\logs\LogFiles";

    private readonly string _folder = configFolder ?? Path.Combine(Environment.SystemDirectory, "inetsrv", "config");

    public SiteList Read()
    {
        var file = Path.Combine(_folder, "applicationHost.config");
        if (!File.Exists(file)) return new SiteList([], [ServiceMessage.Of("Iis_Missing")]);
        var warnings = new List<ServiceMessage>();
        if (IsRedirected()) warnings.Add(ServiceMessage.Of("Iis_Shared"));
        // IIS may be saving the file.
        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Parse(Load(stream), warnings);
    }

    internal static XDocument Load(Stream stream)
    {
        using var reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        return XDocument.Load(reader);
    }

    internal static SiteList Parse(XDocument config, List<ServiceMessage> warnings)
    {
        var host = config.Root?.Element("system.applicationHost");
        var folders = new List<LogFolder>();

        // An optional part of IIS. Without it IIS writes no logs, whatever the sites' settings say.
        var modules = config.Root?.Element("system.webServer")?.Element("globalModules")?.Elements("add").Select(m => (string?)m.Attribute("name")).ToArray();
        if (modules is { Length: > 0 } && !modules.Contains("HttpLoggingModule", StringComparer.OrdinalIgnoreCase))
            warnings.Add(ServiceMessage.Of("Iis_NoLogging"));

        var central = host?.Element("log");
        switch ((string?)central?.Attribute("centralLogFileMode"))
        {
            case "CentralW3C":
                var directory = (string?)central.Element("centralW3CLogFile")?.Attribute("directory") ?? DefaultLogs;
                return new SiteList([new LogFolder("W3SVC", Path.Combine(Environment.ExpandEnvironmentVariables(directory), "W3SVC"))], warnings);
            case "CentralBinary":
                warnings.Add(ServiceMessage.Of("Iis_CentralBinary"));
                return new SiteList([], warnings);
        }

        var sites = host?.Element("sites");
        var defaults = sites?.Element("siteDefaults")?.Element("logFile");
        foreach (var site in sites?.Elements("site") ?? [])
        {
            var web = site.Element("bindings")?.Elements("binding").Where(b => (string?)b.Attribute("protocol") is "http" or "https").ToArray() ?? [];
            if (web.Length == 0) continue;
            if ((string?)site.Attribute("id") is not { } id) continue;
            var name = $"W3SVC{id}";
            var title = $"{(string?)site.Attribute("name")} ({name})";
            string? Setting(string attribute) => (string?)site.Element("logFile")?.Attribute(attribute) ?? (string?)defaults?.Attribute(attribute);

            if (string.Equals(Setting("enabled"), "false", StringComparison.OrdinalIgnoreCase))
                warnings.Add(ServiceMessage.Of("Iis_SiteNoLog", title));
            else if (Setting("logFormat") is { } format and not "W3C")
                warnings.Add(ServiceMessage.Of("Iis_SiteFormat", title, format));
            else if (Setting("logTargetW3C") is { } target && !target.Contains("File", StringComparison.OrdinalIgnoreCase))
                warnings.Add(ServiceMessage.Of("Iis_SiteEtwOnly", title));
            else
                folders.Add(new LogFolder(name, Path.Combine(Environment.ExpandEnvironmentVariables(Setting("directory") ?? DefaultLogs), name)) { Bindings = [.. web.Select(BindingOf).OfType<SiteBinding>()] });
        }
        return new SiteList(folders, warnings);
    }

    /// <summary>Null when IIS wrote something unexpected. The names are only shown, so that is no reason for a warning.</summary>
    private static SiteBinding? BindingOf(XElement binding)
    {
        // "address:port:name". An IPv6 address has colons of its own.
        var parts = ((string?)binding.Attribute("bindingInformation") ?? "").Split(':');
        if (parts.Length < 3 || !int.TryParse(parts[^2], NumberStyles.None, CultureInfo.InvariantCulture, out var port)) return null;
        var address = string.Join(':', parts[..^2]);
        var host = parts[^1].Length > 0 ? parts[^1] : address is "" or "*" or "0.0.0.0" or "[::]" ? null : address;
        return new SiteBinding((string)binding.Attribute("protocol")!, host, port);
    }

    private bool IsRedirected()
    {
        var file = Path.Combine(_folder, "redirection.config");
        if (!File.Exists(file)) return false;
        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return string.Equals((string?)Load(stream).Root?.Element("configurationRedirection")?.Attribute("enabled"), "true", StringComparison.OrdinalIgnoreCase);
    }
}
