using System.Security.AccessControl;
using System.Security.Principal;

namespace LogBouncer.Windows;

/// <summary>A folder that only Administrators and SYSTEM can read and change.</summary>
public static class SecureFolder
{
    internal static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    internal static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);

    /// <summary>
    /// Makes the folder, or closes an existing one. Every user can create folders in ProgramData, so one that somebody else
    /// prepared, with settings of their choice in it, is refused.
    /// </summary>
    public static void Ensure(string path)
    {
        var folder = new DirectoryInfo(path);
        if (!folder.Exists)
        {
            folder.Create(Security());
            return;
        }
        if (folder.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new UnauthorizedAccessException($"{path} is a link to another place. Remove it and try again.");
        var current = folder.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        if (IsClosed(current)) return;
        if (!IsTrusted(current)) throw Refuse(path);
        Close(folder, Security(), IsTrusted);
    }

    /// <summary>
    /// Looks at the content before and after closing the folder, because somebody can add a file in between. When the second look
    /// finds one, the folder gets its old permissions back: a closed one would be trusted at the next start.
    /// </summary>
    /// <param name="whileOpen">For tests: runs between the first look and the closing.</param>
    internal static void Close(DirectoryInfo folder, DirectorySecurity closed, Func<SecurityIdentifier, bool> isTrusted, Action? whileOpen = null)
    {
        CheckContent(folder, isTrusted);
        var before = new DirectorySecurity();
        // Only what was set on the object is written back, so the old permissions have to be set, not just read.
        before.SetSecurityDescriptorBinaryForm(folder.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm(), AccessControlSections.Access);
        whileOpen?.Invoke();
        folder.SetAccessControl(closed);
        try
        {
            CheckContent(folder, isTrusted);
        }
        catch
        {
            folder.SetAccessControl(before);
            throw;
        }
    }

    private static void CheckContent(DirectoryInfo folder, Func<SecurityIdentifier, bool> isTrusted)
    {
        foreach (var entry in folder.EnumerateFileSystemInfos("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.None }))
        {
            FileSystemSecurity security = entry is DirectoryInfo d ? d.GetAccessControl(AccessControlSections.Owner) : ((FileInfo)entry).GetAccessControl(AccessControlSections.Owner);
            if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !isTrusted(owner) || entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw Refuse(entry.FullName);
        }
    }

    internal static DirectorySecurity Security()
    {
        var security = new DirectorySecurity();
        security.SetOwner(Administrators);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { Administrators, LocalSystem })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    internal static bool IsClosed(DirectorySecurity security) => security.AreAccessRulesProtected && IsTrusted(security)
        && security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .All(r => r.AccessControlType == AccessControlType.Deny || IsTrusted((SecurityIdentifier)r.IdentityReference));

    private static bool IsTrusted(ObjectSecurity security) => security.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner && IsTrusted(owner);
    internal static bool IsTrusted(SecurityIdentifier sid) => sid == Administrators || sid == LocalSystem;

    private static UnauthorizedAccessException Refuse(string path) =>
        new($"{path} wasn't made by an administrator, so its content can't be trusted. Look at it, remove it and try again.");
}
