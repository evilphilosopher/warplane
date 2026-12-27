<#
.SYNOPSIS
    WarpLane Turbo File Sender v1.1.0 (Zero-Install Native .NET Engine)
.DESCRIPTION
    Supports LAN/VPN mode AND Hardened Internet P2P (-Invite "warp://1:...")
    with TLS 1.3 + strict SHA-256 certificate pinning, RTT auto-stream tuning,
    3-tier batching/chunking, adaptive compression, and SHA-256 verification.
#>
param(
    [string]$Source = "",
    [string]$Invite = "",
    [string]$Server = "__DEFAULT_SERVER__",
    [string]$Token  = "__DEFAULT_TOKEN__",
    [string]$CertPin = "",
    [int]$Streams = -1,
    [int]$ChunkMB = 16,
    [double]$MaxMbps = 0,
    [switch]$NoCompress,
    [switch]$VerifyOnly,
    [switch]$VerifyAfter
)

$ErrorActionPreference = "Stop"

if (-not $Invite) {
    if (-not $Server -or $Server.StartsWith("__DEFAULT_") -or -not $Token -or $Token.StartsWith("__DEFAULT_")) {
        $Invite = (Read-Host "Paste Warp Invite Code (warp://1:...)").Trim('"')
    }
}

if (-not $Source) {
    $Source = (Read-Host "Enter full path of folder to send (e.g. D:\MyFolder)").Trim('"')
}

if (-not (Test-Path -LiteralPath $Source -PathType Container)) {
    Write-Host "ERROR: Source directory not found: $Source" -ForegroundColor Red
    exit 1
}

if ($Invite) {
    if (-not $Invite.StartsWith("warp://1:")) {
        Write-Host "ERROR: Invalid Warp Invite Code (expected warp://1:...)" -ForegroundColor Red
        exit 1
    }
    $b64 = $Invite.Substring(9).Trim().Replace("-", "+").Replace("_", "/")
    $pad = (4 - ($b64.Length % 4)) % 4
    if ($pad -gt 0) { $b64 += ("=" * $pad) }
    $json = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) | ConvertFrom-Json
    $scheme = if ($json.s -eq 0) { "http" } else { "https" }
    $h = if ($json.h -match ":") { "[$($json.h)]" } else { "$($json.h)" }
    $Server = "${scheme}://${h}:$($json.p)"
    $Token = "$($json.t)"
    $CertPin = "$($json.fp)"
    if ($Streams -lt 0) { $Streams = 0 }
} elseif ($Streams -lt 0) {
    $Streams = 8
}

$csharpSource = @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace WarpLane {

    internal static class MiniJson {
        public static object Parse(string json) { int idx = 0; return ParseValue(json, ref idx); }
        private static void SkipWs(string s, ref int i) { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++; }
        private static object ParseValue(string s, ref int i) {
            SkipWs(s, ref i);
            if (i >= s.Length) return null;
            char c = s[i];
            if (c == '{') return ParseObject(s, ref i);
            if (c == '[') return ParseArray(s, ref i);
            if (c == '"') return ParseString(s, ref i);
            if (c == 't') { i += 4; return true; }
            if (c == 'f') { i += 5; return false; }
            if (c == 'n') { i += 4; return null; }
            return ParseNumber(s, ref i);
        }
        private static Dictionary<string, object> ParseObject(string s, ref int i) {
            var dict = new Dictionary<string, object>(StringComparer.Ordinal);
            i++;
            while (i < s.Length) {
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == '}') { i++; break; }
                string key = ParseString(s, ref i);
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ':') i++;
                dict[key] = ParseValue(s, ref i);
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ',') i++;
            }
            return dict;
        }
        private static List<object> ParseArray(string s, ref int i) {
            var list = new List<object>();
            i++;
            while (i < s.Length) {
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ']') { i++; break; }
                list.Add(ParseValue(s, ref i));
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ',') i++;
            }
            return list;
        }
        private static string ParseString(string s, ref int i) {
            var sb = new StringBuilder();
            i++;
            while (i < s.Length) {
                char c = s[i++];
                if (c == '"') break;
                if (c == '\\' && i < s.Length) {
                    char e = s[i++];
                    switch (e) {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (i + 4 <= s.Length) { sb.Append((char)Convert.ToInt32(s.Substring(i, 4), 16)); i += 4; }
                            break;
                        default: sb.Append(e); break;
                    }
                } else sb.Append(c);
            }
            return sb.ToString();
        }
        private static object ParseNumber(string s, ref int i) {
            int start = i; bool isFloat = false;
            while (i < s.Length) {
                char c = s[i];
                if ((c >= '0' && c <= '9') || c == '-' || c == '+') i++;
                else if (c == '.' || c == 'e' || c == 'E') { isFloat = true; i++; }
                else break;
            }
            string num = s.Substring(start, i - start);
            if (isFloat) { double d; return double.TryParse(num, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out d) ? d : 0.0; }
            long l; return long.TryParse(num, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out l) ? l : 0L;
        }
        public static string EscapeString(string s) {
            var sb = new StringBuilder(s.Length + 8);
            sb.Append('"');
            for (int i = 0; i < s.Length; i++) {
                char c = s[i];
                switch (c) {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default: if (c < 32) sb.AppendFormat("\\u{0:x4}", (int)c); else sb.Append(c); break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }
    }

    internal class LocalFile { public string FullPath; public string RelPath; public long Size; public long MtimeMs; public string Ext; }
    internal enum WorkKind { Batch, WholeFile, Chunk }
    internal class WorkItem { public WorkKind Kind; public List<LocalFile> BatchFiles; public LocalFile File; public int ChunkIndex; public int TotalChunks; public long ChunkOffset; public int ChunkSize; public int ChunkUnit; public long RawBytes; }

    public class TurboSenderV11 {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint SetThreadExecutionState(uint esFlags);
        private const uint ES_CONTINUOUS = 0x80000000;
        private const uint ES_SYSTEM_REQUIRED = 0x00000001;
        private static readonly DateTime UnixEpoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        private static readonly HashSet<string> IncompressibleExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            ".zip",".7z",".rar",".gz",".bz2",".xz",".zst",".lz4",".mp4",".mkv",".avi",".mov",".webm",".bik",".bk2",
            ".ogg",".opus",".mp3",".aac",".flac",".m4a",".jpg",".jpeg",".png",".webp",".avif",".gif"
        };
        private const long SmallFileMax = 2 * 1024 * 1024;
        private const long MediumFileMax = 32 * 1024 * 1024;
        private const int MaxBatchFiles = 128;
        private const long MaxBatchBytes = 8 * 1024 * 1024;

        private readonly string _sourceRoot, _baseUrl, _token, _certPin, _clientId;
        private int _streams;
        private readonly bool _autoStreams, _enableCompress;
        private readonly int _chunkUnit;
        private readonly double _maxBytesPerSec;
        private readonly object _rateLock = new object();
        private double _rateTokens;
        private readonly Stopwatch _rateSw = Stopwatch.StartNew();
        private double _rateLastSec;
        private long _totalTargetBytes, _alreadyDoneBytes, _sentRawBytes, _sentWireBytes;
        private int _totalTargetFiles, _completedFiles, _retries, _failedItems;
        private volatile bool _fatalStop;
        private string _fatalReason;
        private readonly object _consoleLock = new object();

        public TurboSenderV11(string sourceRoot, string serverUrl, string token, int streams, int chunkMB, bool enableCompress, string certPin, double maxMbps) {
            _sourceRoot = Path.GetFullPath(sourceRoot).TrimEnd('\\', '/');
            _baseUrl = serverUrl.TrimEnd('/');
            _token = token;
            _certPin = (certPin ?? "").Trim().ToLowerInvariant();
            _clientId = Guid.NewGuid().ToString("N");
            _autoStreams = (streams <= 0);
            _streams = _autoStreams ? 8 : Math.Max(1, Math.Min(32, streams));
            _chunkUnit = Math.Max(4, Math.Min(64, chunkMB)) * 1024 * 1024;
            _enableCompress = enableCompress;
            _maxBytesPerSec = maxMbps > 0 ? (maxMbps * 1000000.0 / 8.0) : 0.0;
            _rateLastSec = _rateSw.Elapsed.TotalSeconds;
            try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)12288 | (SecurityProtocolType)3072; }
            catch { try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; } catch { } }
            ServicePointManager.DefaultConnectionLimit = 64;
            ServicePointManager.Expect100Continue = false;
            ServicePointManager.UseNagleAlgorithm = false;
            ServicePointManager.MaxServicePointIdleTime = 120000;
        }

        private static bool ConstantTimeEquals(string a, string b) {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0; for (int i = 0; i < a.Length; i++) diff |= (a[i] ^ b[i]); return diff == 0;
        }
        private bool ValidatePinnedCertificate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors sslErrors) {
            if (string.IsNullOrEmpty(_certPin)) return sslErrors == SslPolicyErrors.None;
            if (cert == null) return false;
            byte[] der = cert.GetRawCertData();
            return ConstantTimeEquals(BytesToHex(Sha256Bytes(der, der.Length)), _certPin);
        }
        private static string FormatBytes(double b) {
            string[] u = { "B", "KB", "MB", "GB", "TB" }; int i = 0;
            while (b >= 1024.0 && i < u.Length - 1) { b /= 1024.0; i++; }
            return string.Format("{0:0.00} {1}", b, u[i]);
        }
        private static string FormatEta(double seconds) {
            if (seconds <= 0 || double.IsNaN(seconds) || double.IsInfinity(seconds)) return "--";
            if (seconds > 359999) return ">99h";
            TimeSpan ts = TimeSpan.FromSeconds(seconds);
            if (ts.TotalHours >= 1) return string.Format("{0}h {1:00}m", (int)ts.TotalHours, ts.Minutes);
            if (ts.TotalMinutes >= 1) return string.Format("{0}m {1:00}s", ts.Minutes, ts.Seconds);
            return string.Format("{0}s", ts.Seconds);
        }
        private static string BytesToHex(byte[] bytes) {
            char[] c = new char[bytes.Length * 2]; const string hex = "0123456789abcdef";
            for (int i = 0; i < bytes.Length; i++) { c[i * 2] = hex[bytes[i] >> 4]; c[i * 2 + 1] = hex[bytes[i] & 0xF]; }
            return new string(c);
        }
        private static byte[] Sha256Bytes(byte[] data, int count) { using (var sha = SHA256.Create()) return sha.ComputeHash(data, 0, count); }
        private static byte[] CompressGzip(byte[] data, int offset, int count) {
            using (var ms = new MemoryStream(Math.Max(256, count / 2))) {
                using (var gz = new GZipStream(ms, CompressionLevel.Fastest, true)) gz.Write(data, offset, count);
                return ms.ToArray();
            }
        }
        private byte[] MaybeCompress(byte[] raw, int rawLen, string ext, out bool isGzip) {
            isGzip = false;
            if (!_enableCompress || rawLen < 1024) return raw;
            if (!string.IsNullOrEmpty(ext) && IncompressibleExts.Contains(ext)) return raw;
            int probeLen = Math.Min(32768, rawLen);
            int probeOff = Math.Max(0, (rawLen - probeLen) / 2);
            if (CompressGzip(raw, probeOff, probeLen).Length >= (int)(probeLen * 0.85)) return raw;
            byte[] fullGz = CompressGzip(raw, 0, rawLen);
            if (fullGz.Length < (int)(rawLen * 0.92)) { isGzip = true; return fullGz; }
            return raw;
        }
        private HttpWebRequest CreateRequest(string method, string pathAndQuery) {
            var req = (HttpWebRequest)WebRequest.Create(_baseUrl + pathAndQuery);
            req.Method = method; req.Proxy = null; req.KeepAlive = true; req.AllowWriteStreamBuffering = false;
            req.Timeout = 120000; req.ReadWriteTimeout = 120000;
            req.Headers["X-Token"] = _token; req.Headers["X-Client-Id"] = _clientId;
            if (!string.IsNullOrEmpty(_certPin)) req.ServerCertificateValidationCallback = ValidatePinnedCertificate;
            return req;
        }
        private string GetJson(string pathAndQuery) {
            var req = CreateRequest("GET", pathAndQuery);
            req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd();
        }
        private string SendPayload(string method, string path, byte[] body, int bodyLen, bool isGzip, Dictionary<string, string> extraHeaders) {
            var req = CreateRequest(method, path);
            req.ContentType = "application/octet-stream"; req.ContentLength = bodyLen;
            if (isGzip) req.Headers["Content-Encoding"] = "gzip";
            if (extraHeaders != null) foreach (var kv in extraHeaders) req.Headers[kv.Key] = kv.Value;
            using (var rs = req.GetRequestStream()) {
                int off = 0;
                while (off < bodyLen) {
                    int n = Math.Min(262144, bodyLen - off);
                    if (_maxBytesPerSec > 0) {
                        while (true) {
                            int waitMs = 0;
                            lock (_rateLock) {
                                double now = _rateSw.Elapsed.TotalSeconds;
                                _rateTokens = Math.Min(_maxBytesPerSec * 0.5, _rateTokens + Math.Max(0.0, now - _rateLastSec) * _maxBytesPerSec);
                                _rateLastSec = now;
                                if (_rateTokens >= n) { _rateTokens -= n; break; }
                                waitMs = Math.Max(5, Math.Min(250, (int)((n - _rateTokens) / _maxBytesPerSec * 1000.0)));
                            }
                            Thread.Sleep(waitMs);
                        }
                    }
                    rs.Write(body, off, n);
                    off += n;
                }
            }
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) return sr.ReadToEnd();
        }
        private double MeasureRttMs() {
            var samples = new List<double>();
            for (int i = 0; i < 4; i++) {
                try { var sw = Stopwatch.StartNew(); GetJson("/api/ping"); sw.Stop(); if (i > 0) samples.Add(sw.Elapsed.TotalMilliseconds); } catch { }
            }
            if (samples.Count == 0) return 10.0;
            samples.Sort(); return samples[samples.Count / 2];
        }
        private bool PerformHandshake(int fileCount, long totalBytes) {
            byte[] raw = Encoding.UTF8.GetBytes(string.Format("{{\"files\":{0},\"total_bytes\":{1},\"client_id\":\"{2}\"}}", fileCount, totalBytes, _clientId));
            bool printed = false; var sw = Stopwatch.StartNew();
            while (sw.Elapsed.TotalSeconds < 180) {
                try {
                    var obj = (Dictionary<string, object>)MiniJson.Parse(SendPayload("POST", "/api/handshake", raw, raw.Length, false, null));
                    string st = obj.ContainsKey("status") ? Convert.ToString(obj["status"]) : "approved";
                    if (st == "approved") { if (printed) Console.WriteLine(" Approved!"); return true; }
                    if (st == "rejected") { Console.WriteLine("\nReceiver REJECTED the transfer."); return false; }
                    if (!printed) { Console.Write("Waiting for receiver to approve transfer..."); printed = true; }
                    Thread.Sleep(1000);
                } catch (WebException wex) {
                    var resp = wex.Response as HttpWebResponse;
                    if (resp != null && (int)resp.StatusCode == 403) { Console.WriteLine("\nTransfer rejected or locked."); return false; }
                    if (resp != null && (int)resp.StatusCode == 404) return true;
                    throw;
                }
            }
            return false;
        }
        private List<LocalFile> ScanLocalFiles(out List<string> emptyDirs) {
            var files = new List<LocalFile>(); emptyDirs = new List<string>();
            int prefixLen = _sourceRoot.Length;
            var stack = new Stack<string>(); stack.Push(_sourceRoot);
            while (stack.Count > 0) {
                string dir = stack.Pop(); string[] subDirs; string[] dirFiles;
                try { subDirs = Directory.GetDirectories(dir); dirFiles = Directory.GetFiles(dir); } catch { continue; }
                if (subDirs.Length == 0 && dirFiles.Length == 0 && dir.Length > prefixLen) {
                    string relDir = dir.Substring(prefixLen).TrimStart('\\', '/').Replace('\\', '/');
                    if (relDir.Length > 0 && !relDir.StartsWith(".warplane_staging", StringComparison.OrdinalIgnoreCase)) emptyDirs.Add(relDir);
                }
                for (int i = 0; i < subDirs.Length; i++) {
                    if (!string.Equals(Path.GetFileName(subDirs[i]), ".warplane_staging", StringComparison.OrdinalIgnoreCase)) stack.Push(subDirs[i]);
                }
                for (int i = 0; i < dirFiles.Length; i++) {
                    try {
                        var fi = new FileInfo(dirFiles[i]);
                        files.Add(new LocalFile {
                            FullPath = fi.FullName, RelPath = fi.FullName.Substring(prefixLen).TrimStart('\\', '/').Replace('\\', '/'),
                            Size = fi.Length, MtimeMs = (long)(fi.LastWriteTimeUtc - UnixEpoch).TotalMilliseconds, Ext = fi.Extension ?? ""
                        });
                    } catch { }
                }
            }
            return files;
        }
        private void SyncEmptyDirs(List<string> emptyDirs) {
            if (emptyDirs.Count == 0) return;
            var sb = new StringBuilder("{\"dirs\":[");
            for (int i = 0; i < emptyDirs.Count; i++) { if (i > 0) sb.Append(','); sb.Append(MiniJson.EscapeString(emptyDirs[i])); }
            sb.Append("]}");
            byte[] raw = Encoding.UTF8.GetBytes(sb.ToString());
            try { SendPayload("POST", "/api/mkdirs", raw, raw.Length, false, null); } catch { }
        }
        private bool IsFatalWebException(WebException wex, out string msg) {
            msg = wex.Message;
            var resp = wex.Response as HttpWebResponse;
            if (resp != null) {
                int code = (int)resp.StatusCode;
                msg = string.Format("HTTP {0}: {1}", code, resp.StatusDescription);
                if (code == 401 || code == 403 || code == 507) return true;
            }
            if (wex.Status == WebExceptionStatus.TrustFailure) { msg = "TLS CERTIFICATE PIN MISMATCH!"; return true; }
            return false;
        }
        private void ExecuteWithRetry(WorkItem item, SemaphoreSlim batchSem) {
            for (int attempt = 1; !_fatalStop && attempt <= 60; attempt++) {
                bool acq = false;
                try {
                    if (item.Kind == WorkKind.Batch) { batchSem.Wait(); acq = true; ExecuteBatch(item); }
                    else if (item.Kind == WorkKind.WholeFile) ExecuteWholeFile(item.File);
                    else ExecuteChunk(item);
                    return;
                } catch (WebException wex) {
                    string msg; if (IsFatalWebException(wex, out msg)) { _fatalReason = msg; _fatalStop = true; return; }
                    if (attempt >= 60) { Interlocked.Increment(ref _failedItems); return; }
                    Interlocked.Increment(ref _retries); Thread.Sleep(Math.Min(30000, 1000 * (1 << Math.Min(5, attempt - 1))));
                } catch {
                    if (attempt >= 60) { Interlocked.Increment(ref _failedItems); return; }
                    Interlocked.Increment(ref _retries); Thread.Sleep(Math.Min(15000, 1000 * Math.Min(attempt, 10)));
                } finally { if (acq) batchSem.Release(); }
            }
        }
        private void ExecuteBatch(WorkItem item) {
            long totalFileBytes = 0; byte[] bundle;
            using (var ms = new MemoryStream((int)Math.Min(16 * 1024 * 1024, item.RawBytes + 65536)))
            using (var bw = new BinaryWriter(ms, Encoding.UTF8, true)) {
                bw.Write((byte)'W'); bw.Write((byte)'P'); bw.Write((byte)'L'); bw.Write((byte)'1');
                bw.Write((uint)item.BatchFiles.Count);
                for (int i = 0; i < item.BatchFiles.Count; i++) {
                    var lf = item.BatchFiles[i]; byte[] data = File.ReadAllBytes(lf.FullPath);
                    byte[] pb = Encoding.UTF8.GetBytes(lf.RelPath); byte[] sha = Sha256Bytes(data, data.Length);
                    bw.Write((uint)pb.Length); bw.Write(pb); bw.Write(lf.MtimeMs); bw.Write((ulong)data.Length); bw.Write(sha);
                    if (data.Length > 0) bw.Write(data); totalFileBytes += data.Length;
                }
                bw.Flush(); bundle = ms.ToArray();
            }
            bool isGzip; byte[] payload = MaybeCompress(bundle, bundle.Length, "", out isGzip);
            SendPayload("POST", "/api/upload-batch", payload, payload.Length, isGzip, null);
            Interlocked.Add(ref _sentRawBytes, totalFileBytes); Interlocked.Add(ref _sentWireBytes, payload.Length); Interlocked.Add(ref _completedFiles, item.BatchFiles.Count);
        }
        private void ExecuteWholeFile(LocalFile lf) {
            byte[] raw = File.ReadAllBytes(lf.FullPath);
            string shaHex = BytesToHex(Sha256Bytes(raw, raw.Length));
            bool isGzip; byte[] payload = MaybeCompress(raw, raw.Length, lf.Ext, out isGzip);
            var h = new Dictionary<string, string> {
                { "X-Rel-Path-B64", Convert.ToBase64String(Encoding.UTF8.GetBytes(lf.RelPath)) },
                { "X-File-Size", raw.Length.ToString() }, { "X-File-Mtime", lf.MtimeMs.ToString() }, { "X-File-SHA256", shaHex }
            };
            SendPayload("PUT", "/api/upload-file", payload, payload.Length, isGzip, h);
            Interlocked.Add(ref _sentRawBytes, raw.Length); Interlocked.Add(ref _sentWireBytes, payload.Length); Interlocked.Increment(ref _completedFiles);
        }
        private void ExecuteChunk(WorkItem item) {
            var lf = item.File; byte[] raw = new byte[item.ChunkSize];
            using (var fs = new FileStream(lf.FullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1024 * 1024)) {
                fs.Seek(item.ChunkOffset, SeekOrigin.Begin); int r = 0;
                while (r < item.ChunkSize) { int n = fs.Read(raw, r, item.ChunkSize - r); if (n <= 0) throw new IOException("EOF"); r += n; }
            }
            string shaHex = BytesToHex(Sha256Bytes(raw, raw.Length));
            bool isGzip; byte[] payload = MaybeCompress(raw, raw.Length, lf.Ext, out isGzip);
            var h = new Dictionary<string, string> {
                { "X-Rel-Path-B64", Convert.ToBase64String(Encoding.UTF8.GetBytes(lf.RelPath)) },
                { "X-File-Size", lf.Size.ToString() }, { "X-File-Mtime", lf.MtimeMs.ToString() },
                { "X-Chunk-Index", item.ChunkIndex.ToString() }, { "X-Total-Chunks", item.TotalChunks.ToString() },
                { "X-Chunk-Offset", item.ChunkOffset.ToString() }, { "X-Chunk-Size", item.ChunkSize.ToString() },
                { "X-Chunk-Unit", item.ChunkUnit.ToString() }, { "X-Chunk-SHA256", shaHex }
            };
            string resp = SendPayload("PUT", "/api/upload-chunk", payload, payload.Length, isGzip, h);
            Interlocked.Add(ref _sentRawBytes, item.ChunkSize); Interlocked.Add(ref _sentWireBytes, payload.Length);
            if (resp != null && resp.IndexOf("\"complete\"", StringComparison.OrdinalIgnoreCase) >= 0) Interlocked.Increment(ref _completedFiles);
        }

        public int RunTransfer() {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
            try {
                Console.WriteLine("======================================================================");
                Console.WriteLine("  WarpLane Turbo Sender v1.1.0  |  3-Tier Engine + TLS 1.3 P2P");
                Console.WriteLine("======================================================================");
                Console.WriteLine("  Source:      " + _sourceRoot);
                Console.WriteLine("  Destination: " + _baseUrl + (string.IsNullOrEmpty(_certPin) ? "" : " (TLS Pinned: " + _certPin.Substring(0, 16) + "...)"));

                List<string> emptyDirs;
                var localFiles = ScanLocalFiles(out emptyDirs);
                long grandTotalBytes = 0; for (int i = 0; i < localFiles.Count; i++) grandTotalBytes += localFiles[i].Size;
                Console.WriteLine(string.Format("Scanned {0:N0} files ({1}), {2} empty dirs", localFiles.Count, FormatBytes(grandTotalBytes), emptyDirs.Count));

                if (!PerformHandshake(localFiles.Count, grandTotalBytes)) return 2;

                if (_autoStreams) {
                    double rtt = MeasureRttMs();
                    _streams = (rtt < 10.0) ? 8 : ((rtt <= 40.0) ? 12 : 16);
                    Console.WriteLine(string.Format("  Auto-Tuned:  {0} streams (median RTT: {1:0.0} ms)", _streams, rtt));
                }

                var stateObj = (Dictionary<string, object>)MiniJson.Parse(GetJson("/api/state"));
                var remoteCompleted = (Dictionary<string, object>)stateObj["completed"];
                var remoteInProgress = (Dictionary<string, object>)stateObj["in_progress"];
                SyncEmptyDirs(emptyDirs);

                _totalTargetFiles = localFiles.Count; _totalTargetBytes = grandTotalBytes;
                var resumedChunkItems = new List<WorkItem>(); var smallFiles = new List<LocalFile>(); var mediumFiles = new List<LocalFile>(); var largeFiles = new List<LocalFile>();
                int skippedFiles = 0; long skippedBytes = 0;

                for (int i = 0; i < localFiles.Count; i++) {
                    var lf = localFiles[i]; object compVal;
                    if (remoteCompleted.TryGetValue(lf.RelPath, out compVal)) {
                        var arr = compVal as List<object>;
                        if (arr != null && arr.Count >= 1 && Convert.ToInt64(arr[0]) == lf.Size) {
                            long rMtime = arr.Count >= 2 ? Convert.ToInt64(arr[1]) : 0;
                            if (rMtime == 0 || Math.Abs(rMtime - lf.MtimeMs) <= 2000) { skippedFiles++; skippedBytes += lf.Size; continue; }
                        }
                    }
                    if (lf.Size < SmallFileMax) smallFiles.Add(lf);
                    else if (lf.Size <= MediumFileMax) mediumFiles.Add(lf);
                    else {
                        object ipObj; HashSet<int> doneSet = null; int useUnit = _chunkUnit;
                        if (remoteInProgress.TryGetValue(lf.RelPath, out ipObj)) {
                            var d = ipObj as Dictionary<string, object>;
                            if (d != null && Convert.ToInt64(d["size"]) == lf.Size && Math.Abs(Convert.ToInt64(d["mtime_ms"]) - lf.MtimeMs) <= 2000) {
                                useUnit = Convert.ToInt32(d["chunk_size"]);
                                doneSet = new HashSet<int>();
                                var dl = d["done"] as List<object>;
                                if (dl != null) for (int k = 0; k < dl.Count; k++) doneSet.Add(Convert.ToInt32(dl[k]));
                            }
                        }
                        if (doneSet != null && doneSet.Count > 0) {
                            int tc = (int)((lf.Size + useUnit - 1) / useUnit);
                            for (int c = 0; c < tc; c++) {
                                long off = (long)c * useUnit; int sz = (int)Math.Min(useUnit, lf.Size - off);
                                if (doneSet.Contains(c)) skippedBytes += sz;
                                else resumedChunkItems.Add(new WorkItem { Kind = WorkKind.Chunk, File = lf, ChunkIndex = c, TotalChunks = tc, ChunkOffset = off, ChunkSize = sz, ChunkUnit = useUnit, RawBytes = sz });
                            }
                        } else largeFiles.Add(lf);
                    }
                }
                _alreadyDoneBytes = skippedBytes; _completedFiles = skippedFiles;
                largeFiles.Sort((a, b) => b.Size.CompareTo(a.Size)); mediumFiles.Sort((a, b) => b.Size.CompareTo(a.Size));

                var batchItems = new List<WorkItem>(); var curBatch = new List<LocalFile>(); long curBatchBytes = 0;
                for (int i = 0; i < smallFiles.Count; i++) {
                    var sf = smallFiles[i];
                    if (curBatch.Count > 0 && (curBatch.Count >= MaxBatchFiles || curBatchBytes + sf.Size > MaxBatchBytes)) {
                        batchItems.Add(new WorkItem { Kind = WorkKind.Batch, BatchFiles = curBatch, RawBytes = curBatchBytes });
                        curBatch = new List<LocalFile>(); curBatchBytes = 0;
                    }
                    curBatch.Add(sf); curBatchBytes += sf.Size;
                }
                if (curBatch.Count > 0) batchItems.Add(new WorkItem { Kind = WorkKind.Batch, BatchFiles = curBatch, RawBytes = curBatchBytes });

                var queue = new ConcurrentQueue<WorkItem>();
                for (int i = 0; i < resumedChunkItems.Count; i++) queue.Enqueue(resumedChunkItems[i]);
                int bIdx = 0, lcc = 0;
                for (int i = 0; i < largeFiles.Count; i++) {
                    var lf = largeFiles[i]; int tc = (int)((lf.Size + _chunkUnit - 1) / _chunkUnit);
                    for (int c = 0; c < tc; c++) {
                        long off = (long)c * _chunkUnit; int sz = (int)Math.Min(_chunkUnit, lf.Size - off);
                        queue.Enqueue(new WorkItem { Kind = WorkKind.Chunk, File = lf, ChunkIndex = c, TotalChunks = tc, ChunkOffset = off, ChunkSize = sz, ChunkUnit = _chunkUnit, RawBytes = sz });
                        if (bIdx < batchItems.Count && (++lcc % 8 == 0)) queue.Enqueue(batchItems[bIdx++]);
                    }
                }
                while (bIdx < batchItems.Count) queue.Enqueue(batchItems[bIdx++]);
                for (int i = 0; i < mediumFiles.Count; i++) queue.Enqueue(new WorkItem { Kind = WorkKind.WholeFile, File = mediumFiles[i], RawBytes = mediumFiles[i].Size });

                if (queue.IsEmpty) { Console.WriteLine("ALL FILES ALREADY UP TO DATE!"); try { SendPayload("POST", "/api/complete", new byte[0], 0, false, null); } catch { } return 0; }

                var sw = Stopwatch.StartNew(); bool done = false; var batchSem = new SemaphoreSlim(Math.Min(2, _streams));
                var reporter = new Thread(() => {
                    long lastRaw = 0; double lastSec = 0;
                    while (!done && !_fatalStop) {
                        Thread.Sleep(1000);
                        double nowSec = sw.Elapsed.TotalSeconds, dt = Math.Max(0.1, nowSec - lastSec);
                        long curRaw = Interlocked.Read(ref _sentRawBytes), curWire = Interlocked.Read(ref _sentWireBytes), dRaw = curRaw - lastRaw;
                        lastRaw = curRaw; lastSec = nowSec;
                        long totalDone = _alreadyDoneBytes + curRaw;
                        double pct = _totalTargetBytes > 0 ? (100.0 * totalDone / _totalTargetBytes) : 100.0;
                        double instMbps = (dRaw * 8.0) / dt / 1e6, instMiBs = dRaw / dt / (1024.0 * 1024.0);
                        double avgRate = nowSec > 1.0 ? curRaw / nowSec : (dRaw / dt);
                        double eta = avgRate > 0 ? Math.Max(0, _totalTargetBytes - totalDone) / avgRate : 0;
                        lock (_consoleLock) Console.Write(string.Format("\r[{0,5:0.0}% | {1}/{2} | {3,5:0.0} Mbps ({4,4:0.0} MiB/s) | Files {5:N0}/{6:N0} | Saved {7} | Retries {8} | ETA {9}]   ",
                            pct, FormatBytes(totalDone), FormatBytes(_totalTargetBytes), instMbps, instMiBs, Volatile.Read(ref _completedFiles), _totalTargetFiles, FormatBytes(Math.Max(0, curRaw - curWire)), Volatile.Read(ref _retries), FormatEta(eta)));
                    }
                });
                reporter.IsBackground = true; reporter.Start();

                int wc = Math.Min(_streams, queue.Count); var workers = new Thread[wc];
                for (int w = 0; w < wc; w++) { workers[w] = new Thread(() => { WorkItem wi; while (!_fatalStop && queue.TryDequeue(out wi)) ExecuteWithRetry(wi, batchSem); }); workers[w].Start(); }
                for (int w = 0; w < wc; w++) workers[w].Join();
                done = true; sw.Stop(); Console.WriteLine();
                if (_fatalStop) { Console.WriteLine("FATAL: " + _fatalReason); return 2; }
                long sr = Interlocked.Read(ref _sentRawBytes); double sc = Math.Max(0.01, sw.Elapsed.TotalSeconds);
                Console.WriteLine(string.Format("DONE: {0} at {1:0.0} Mbps ({2:0.00} MiB/s) | Files: {3:N0}/{4:N0} | Failed: {5}", FormatBytes(sr), (sr * 8.0) / sc / 1e6, sr / sc / 1048576.0, Volatile.Read(ref _completedFiles), _totalTargetFiles, _failedItems));
                if (_failedItems > 0) return 1;
                try { SendPayload("POST", "/api/complete", new byte[0], 0, false, null); } catch { }
                return 0;
            } finally { SetThreadExecutionState(ES_CONTINUOUS); }
        }

        public int RunVerifyOnly() {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
            try {
                List<string> emptyDirs; var localFiles = ScanLocalFiles(out emptyDirs);
                if (!PerformHandshake(localFiles.Count, 0)) return 2;
                var q = new ConcurrentQueue<LocalFile>(localFiles);
                int checkedCnt = 0, okCnt = 0, badCnt = 0; var badList = new ConcurrentBag<string>();
                int wn = Math.Min(4, Math.Max(1, localFiles.Count)); var threads = new Thread[wn];
                for (int w = 0; w < wn; w++) {
                    threads[w] = new Thread(() => {
                        var sb = new StringBuilder(); int bc = 0; long bb = 0;
                        Action flush = () => {
                            if (bc == 0) return;
                            string json = "{\"files\":[" + sb.ToString() + "]}"; sb.Length = 0; int n = bc; bc = 0; bb = 0;
                            try {
                                byte[] raw = Encoding.UTF8.GetBytes(json);
                                var p = (Dictionary<string, object>)MiniJson.Parse(SendPayload("POST", "/api/verify-batch", raw, raw.Length, false, null));
                                Interlocked.Add(ref okCnt, Convert.ToInt32(p["ok"]));
                                var mm = p["mismatches"] as List<object>;
                                if (mm != null && mm.Count > 0) { Interlocked.Add(ref badCnt, mm.Count); for (int m = 0; m < mm.Count; m++) { var md = mm[m] as Dictionary<string, object>; if (md != null) badList.Add(md["path"] + " => " + md["reason"]); } }
                            } catch (Exception ex) { Interlocked.Add(ref badCnt, n); badList.Add("ERROR: " + ex.Message); }
                            int c = Interlocked.Add(ref checkedCnt, n);
                            lock (_consoleLock) Console.Write(string.Format("\rVerified {0:N0}/{1:N0} | OK: {2:N0} | Mismatch: {3}   ", c, localFiles.Count, Volatile.Read(ref okCnt), Volatile.Read(ref badCnt)));
                        };
                        LocalFile lf;
                        while (q.TryDequeue(out lf)) {
                            using (var sha = SHA256.Create())
                            using (var fs = new FileStream(lf.FullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4 * 1024 * 1024)) {
                                if (bc > 0) sb.Append(',');
                                sb.Append("{\"path\":").Append(MiniJson.EscapeString(lf.RelPath)).Append(",\"size\":").Append(lf.Size).Append(",\"sha256\":\"").Append(BytesToHex(sha.ComputeHash(fs))).Append("\"}");
                                bc++; bb += lf.Size; if (bc >= 64 || bb >= 128L * 1024 * 1024) flush();
                            }
                        }
                        flush();
                    });
                    threads[w].Start();
                }
                for (int w = 0; w < wn; w++) threads[w].Join();
                Console.WriteLine(string.Format("\nAudit complete: {0:N0} OK, {1} mismatches.", okCnt, badCnt));
                foreach (var b in badList) Console.WriteLine("  MISMATCH: " + b);
                return badCnt == 0 ? 0 : 1;
            } finally { SetThreadExecutionState(ES_CONTINUOUS); }
        }
    }
}
'@

if (-not ("WarpLane.TurboSenderV11" -as [type])) {
    Add-Type -TypeDefinition $csharpSource -Language CSharp
}

$sender = New-Object WarpLane.TurboSenderV11($Source, $Server, $Token, $Streams, $ChunkMB, (-not $NoCompress.IsPresent), $CertPin, $MaxMbps)
if ($VerifyOnly.IsPresent) { exit $sender.RunVerifyOnly() }
$rc = $sender.RunTransfer()
if ($rc -eq 0 -and $VerifyAfter.IsPresent) { $rc = $sender.RunVerifyOnly() }
exit $rc
