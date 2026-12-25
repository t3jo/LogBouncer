using System.Security.Cryptography;
using System.Text;
using LogBouncer.Core.Net;

namespace LogBouncer.Core.Scanning;

/// <summary>
/// Replaces each IP by a code that is the same within one report. The key is random and never stored, so the code can't be
/// turned back by trying every address.
/// </summary>
internal sealed class IpMasker
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);

    public string Mask(IpKey ip) => "ip-" + Convert.ToHexString(HMACSHA256.HashData(_key, Encoding.ASCII.GetBytes(ip.ToString())), 0, 5).ToLowerInvariant();
}
