// WarpLane Standalone Native Windows Sender v1.1.0 (C# 5.0 / .NET Framework 4.x)
// Supports LAN/VPN mode AND Hardened Internet P2P (`--invite warp://1:...`) with:
//   - TLS 1.3 + strict SHA-256 certificate pinning (MITM-proof)
//   - Receiver handshake & approval wait + single-peer X-Client-Id
//   - RTT-aware auto-stream tuning (8 / 12 / 16 parallel Keep-Alive streams)
//   - 3-tier engine (WPL1 small batches, whole medium files, 16 MiB striped chunks)
//   - Adaptive 32 KiB entropy-probed GZip + exact chunk resume + batched SHA-256 audit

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
        public static object Parse(string json) {
            int idx = 0;
            return ParseValue(json, ref idx);
        }

        private static void SkipWs(string s, ref int i) {
            while (i < s.Length) {
                char c = s[i];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') i++;
                else break;
            }
        }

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
                object val = ParseValue(s, ref i);
                dict[key] = val;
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
                            if (i + 4 <= s.Length) {
                                int code = Convert.ToInt32(s.Substring(i, 4), 16);
                                sb.Append((char)code);
                                i += 4;
                            }
                            break;
                        default: sb.Append(e); break;
                    }
                } else {
                    sb.Append(c);
                }
            }
            return sb.ToString();
        }

        private static object ParseNumber(string s, ref int i) {
            int start = i;
            bool isFloat = false;
            while (i < s.Length) {
                char c = s[i];
                if ((c >= '0' && c <= '9') || c == '-' || c == '+') { i++; }
                else if (c == '.' || c == 'e' || c == 'E') { isFloat = true; i++; }
                else break;
            }
            string num = s.Substring(start, i - start);
            if (isFloat) {
                double d;
                if (double.TryParse(num, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out d)) return d;
                return 0.0;
            }
            long l;
            if (long.TryParse(num, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out l)) return l;
            return 0L;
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
                    default:
                        if (c < 32) sb.AppendFormat("\\u{0:x4}", (int)c);
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }
    }

    internal class InviteInfo {
        public string BaseUrl;
        public string Token;
        public string CertFingerprint;
        public bool IsTls;

        public static InviteInfo Parse(string code) {
            string s = (code ?? "").Trim();
            const string prefix = "warp://1:";
            if (!s.StartsWith(prefix, StringComparison.Ordinal)) {
                throw new ArgumentException("Invalid invite code (expected 'warp://1:...')");
            }
            string b64 = s.Substring(prefix.Length).Trim().Replace('-', '+').Replace('_', '/');
            int pad = (4 - (b64.Length % 4)) % 4;
            if (pad > 0) b64 += new string('=', pad);
            string json = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
            var obj = (Dictionary<string, object>)MiniJson.Parse(json);
            string host = Convert.ToString(obj["h"]).Trim('[', ']');
            int port = Convert.ToInt32(obj["p"]);
            string tok = Convert.ToString(obj["t"]);
            bool tls = !obj.ContainsKey("s") || Convert.ToInt32(obj["s"]) != 0;
            string fp = obj.ContainsKey("fp") ? Convert.ToString(obj["fp"]).Trim().ToLowerInvariant() : "";
            if (tls && fp.Length != 64) {
                throw new ArgumentException("TLS invite code missing valid 64-char SHA-256 certificate fingerprint.");
            }
            string fmtHost = host.Contains(":") ? "[" + host + "]" : host;
            return new InviteInfo {
                BaseUrl = (tls ? "https://" : "http://") + fmtHost + ":" + port,
                Token = tok,
                CertFingerprint = fp,
                IsTls = tls
            };
        }
    }

    internal class LocalFile {
        public string FullPath;
        public string RelPath;
        public long Size;
        public long MtimeMs;
        public string Ext;
    }

    internal enum WorkKind { Batch, WholeFile, Chunk }

    internal class WorkItem {
        public WorkKind Kind;
        public List<LocalFile> BatchFiles;
        public LocalFile File;
        public int ChunkIndex;
        public int TotalChunks;
        public long ChunkOffset;
        public int ChunkSize;
        public int ChunkUnit;
        public long RawBytes;
    }

    public class TurboSender {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint SetThreadExecutionState(uint esFlags);
        private const uint ES_CONTINUOUS = 0x80000000;
        private const uint ES_SYSTEM_REQUIRED = 0x00000001;

        private static readonly DateTime UnixEpoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        private static readonly HashSet<string> IncompressibleExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst", ".lz4",
            ".mp4", ".mkv", ".avi", ".mov", ".webm", ".bik", ".bk2",
            ".ogg", ".opus", ".mp3", ".aac", ".flac", ".m4a",
            ".jpg", ".jpeg", ".png", ".webp", ".avif", ".gif"
        };

        private const long SmallFileMax = 2 * 1024 * 1024;
        private const long MediumFileMax = 32 * 1024 * 1024;
        private const int MaxBatchFiles = 128;
        private const long MaxBatchBytes = 8 * 1024 * 1024;

        private readonly string _sourceRoot;
        private readonly string _baseUrl;
        private readonly string _token;
        private readonly string _certPin;
        private readonly string _clientId;
        private int _streams;
        private readonly bool _autoStreams;
        private readonly int _chunkUnit;
        private readonly bool _enableCompress;

        private long _totalTargetBytes;
        private long _alreadyDoneBytes;
        private long _sentRawBytes;
        private long _sentWireBytes;
        private int _totalTargetFiles;
        private int _completedFiles;
        private int _retries;
        private int _failedItems;
        private volatile bool _fatalStop;
        private string _fatalReason;
        private readonly object _consoleLock = new object();

        public TurboSender(string sourceRoot, string serverUrl, string token, int streams, int chunkMB, bool enableCompress, string certPin) {
            _sourceRoot = Path.GetFullPath(sourceRoot).TrimEnd('\\', '/');
            _baseUrl = serverUrl.TrimEnd('/');
            _token = token;
            _certPin = (certPin ?? "").Trim().ToLowerInvariant();
            _clientId = Guid.NewGuid().ToString("N");
            _autoStreams = (streams <= 0);
            _streams = _autoStreams ? 8 : Math.Max(1, Math.Min(32, streams));
            _chunkUnit = Math.Max(4, Math.Min(64, chunkMB)) * 1024 * 1024;
            _enableCompress = enableCompress;

            // Enable TLS 1.3 + TLS 1.2 on Windows 10/11 .NET Framework 4.x
            try {
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)12288 | (SecurityProtocolType)3072;
            } catch {
                try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; } catch { }
            }

            ServicePointManager.DefaultConnectionLimit = 64;
            ServicePointManager.Expect100Continue = false;
            ServicePointManager.UseNagleAlgorithm = false;
            ServicePointManager.MaxServicePointIdleTime = 120000;
        }

        private static bool ConstantTimeEquals(string a, string b) {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= (a[i] ^ b[i]);
            return diff == 0;
        }

        private bool ValidatePinnedCertificate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors sslErrors) {
            if (string.IsNullOrEmpty(_certPin)) {
                return sslErrors == SslPolicyErrors.None;
            }
            if (cert == null) return false;
            byte[] der = cert.GetRawCertData();
            string actual = BytesToHex(Sha256Bytes(der, der.Length));
            return ConstantTimeEquals(actual, _certPin);
        }

        private static string FormatBytes(double b) {
            string[] u = { "B", "KB", "MB", "GB", "TB" };
            int i = 0;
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
            char[] c = new char[bytes.Length * 2];
            const string hex = "0123456789abcdef";
            for (int i = 0; i < bytes.Length; i++) {
                c[i * 2] = hex[bytes[i] >> 4];
                c[i * 2 + 1] = hex[bytes[i] & 0xF];
            }
            return new string(c);
        }

        private static byte[] Sha256Bytes(byte[] data, int count) {
            using (var sha = SHA256.Create()) {
                return sha.ComputeHash(data, 0, count);
            }
        }

        private static byte[] CompressGzip(byte[] data, int offset, int count) {
            using (var ms = new MemoryStream(Math.Max(256, count / 2))) {
                using (var gz = new GZipStream(ms, CompressionLevel.Fastest, true)) {
                    gz.Write(data, offset, count);
                }
                return ms.ToArray();
            }
        }

        private byte[] MaybeCompress(byte[] raw, int rawLen, string ext, out bool isGzip) {
            isGzip = false;
            if (!_enableCompress || rawLen < 1024) return raw;
            if (!string.IsNullOrEmpty(ext) && IncompressibleExts.Contains(ext)) return raw;

            int probeLen = Math.Min(32768, rawLen);
            int probeOff = Math.Max(0, (rawLen - probeLen) / 2);
            byte[] probeGz = CompressGzip(raw, probeOff, probeLen);
            if (probeGz.Length >= (int)(probeLen * 0.85)) return raw;

            byte[] fullGz = CompressGzip(raw, 0, rawLen);
            if (fullGz.Length < (int)(rawLen * 0.92)) {
                isGzip = true;
                return fullGz;
            }
            return raw;
        }

        private HttpWebRequest CreateRequest(string method, string pathAndQuery) {
            var req = (HttpWebRequest)WebRequest.Create(_baseUrl + pathAndQuery);
            req.Method = method;
            req.Proxy = null;
            req.KeepAlive = true;
            req.AllowWriteStreamBuffering = false;
            req.Timeout = 120000;
            req.ReadWriteTimeout = 120000;
            req.Headers["X-Token"] = _token;
            req.Headers["X-Client-Id"] = _clientId;
            if (!string.IsNullOrEmpty(_certPin)) {
                req.ServerCertificateValidationCallback = ValidatePinnedCertificate;
            }
            return req;
        }

        private string GetJson(string pathAndQuery) {
            var req = CreateRequest("GET", pathAndQuery);
            req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                return sr.ReadToEnd();
            }
        }

        private string SendPayload(string method, string path, byte[] body, int bodyLen, bool isGzip, Dictionary<string, string> extraHeaders) {
            var req = CreateRequest(method, path);
            req.ContentType = "application/octet-stream";
            req.ContentLength = bodyLen;
            if (isGzip) req.Headers["Content-Encoding"] = "gzip";
            if (extraHeaders != null) {
                foreach (var kv in extraHeaders) req.Headers[kv.Key] = kv.Value;
            }
            using (var rs = req.GetRequestStream()) {
                if (bodyLen > 0) rs.Write(body, 0, bodyLen);
            }
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                return sr.ReadToEnd();
            }
        }

        private double MeasureRttMs() {
            var samples = new List<double>();
            for (int i = 0; i < 4; i++) {
                try {
                    var sw = Stopwatch.StartNew();
                    GetJson("/api/ping");
                    sw.Stop();
                    if (i > 0) samples.Add(sw.Elapsed.TotalMilliseconds); // skip TLS handshake warmup
                } catch { }
            }
            if (samples.Count == 0) return 10.0;
            samples.Sort();
            return samples[samples.Count / 2];
        }

        private bool PerformHandshake(int fileCount, long totalBytes) {
            string body = string.Format("{{\"files\":{0},\"total_bytes\":{1},\"client_id\":\"{2}\"}}", fileCount, totalBytes, _clientId);
            byte[] raw = Encoding.UTF8.GetBytes(body);
            bool printedWait = false;
            var sw = Stopwatch.StartNew();

            while (sw.Elapsed.TotalSeconds < 180) {
                try {
                    string resp = SendPayload("POST", "/api/handshake", raw, raw.Length, false, null);
                    var obj = (Dictionary<string, object>)MiniJson.Parse(resp);
                    string st = obj.ContainsKey("status") ? Convert.ToString(obj["status"]) : "approved";
                    if (st == "approved") {
                        if (printedWait) Console.WriteLine(" Approved!");
                        return true;
                    }
                    if (st == "rejected") {
                        Console.WriteLine("\nReceiver REJECTED the transfer.");
                        return false;
                    }
                    if (!printedWait) {
                        Console.Write("Waiting for receiver to approve transfer...");
                        printedWait = true;
                    }
                    Thread.Sleep(1000);
                } catch (WebException wex) {
                    var resp = wex.Response as HttpWebResponse;
                    if (resp != null && (int)resp.StatusCode == 403) {
                        Console.WriteLine("\nTransfer rejected or session locked to another peer.");
                        return false;
                    }
                    if (resp != null && (int)resp.StatusCode == 404) {
                        // Backward compatibility with v1.0.0 LAN servers without /api/handshake
                        return true;
                    }
                    throw;
                }
            }
            Console.WriteLine("\nTimed out waiting for receiver approval.");
            return false;
        }

        private List<LocalFile> ScanLocalFiles(out List<string> emptyDirs) {
            var files = new List<LocalFile>();
            emptyDirs = new List<string>();
            int prefixLen = _sourceRoot.Length;

            var stack = new Stack<string>();
            stack.Push(_sourceRoot);
            while (stack.Count > 0) {
                string dir = stack.Pop();
                string[] subDirs;
                string[] dirFiles;
                try {
                    subDirs = Directory.GetDirectories(dir);
                    dirFiles = Directory.GetFiles(dir);
                } catch (Exception ex) {
                    Console.WriteLine("WARN: Cannot read directory " + dir + ": " + ex.Message);
                    continue;
                }

                if (subDirs.Length == 0 && dirFiles.Length == 0 && dir.Length > prefixLen) {
                    string relDir = dir.Substring(prefixLen).TrimStart('\\', '/').Replace('\\', '/');
                    if (relDir.Length > 0 && !relDir.StartsWith(".warplane_staging", StringComparison.OrdinalIgnoreCase)) {
                        emptyDirs.Add(relDir);
                    }
                }

                for (int i = 0; i < subDirs.Length; i++) {
                    string name = Path.GetFileName(subDirs[i]);
                    if (string.Equals(name, ".warplane_staging", StringComparison.OrdinalIgnoreCase)) continue;
                    stack.Push(subDirs[i]);
                }

                for (int i = 0; i < dirFiles.Length; i++) {
                    try {
                        var fi = new FileInfo(dirFiles[i]);
                        string rel = fi.FullName.Substring(prefixLen).TrimStart('\\', '/').Replace('\\', '/');
                        long mtimeMs = (long)(fi.LastWriteTimeUtc - UnixEpoch).TotalMilliseconds;
                        files.Add(new LocalFile {
                            FullPath = fi.FullName,
                            RelPath = rel,
                            Size = fi.Length,
                            MtimeMs = mtimeMs,
                            Ext = fi.Extension ?? ""
                        });
                    } catch (Exception ex) {
                        Console.WriteLine("WARN: Skipping unreadable file " + dirFiles[i] + ": " + ex.Message);
                    }
                }
            }
            return files;
        }

        private void SyncEmptyDirs(List<string> emptyDirs) {
            if (emptyDirs.Count == 0) return;
            var sb = new StringBuilder();
            sb.Append("{\"dirs\":[");
            for (int i = 0; i < emptyDirs.Count; i++) {
                if (i > 0) sb.Append(',');
                sb.Append(MiniJson.EscapeString(emptyDirs[i]));
            }
            sb.Append("]}");
            byte[] raw = Encoding.UTF8.GetBytes(sb.ToString());
            try { SendPayload("POST", "/api/mkdirs", raw, raw.Length, false, null); } catch { }
        }

        private bool IsFatalWebException(WebException wex, out string msg) {
            msg = wex.Message;
            var resp = wex.Response as HttpWebResponse;
            if (resp != null) {
                int code = (int)resp.StatusCode;
                try {
                    using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) {
                        msg = string.Format("HTTP {0}: {1}", code, sr.ReadToEnd());
                    }
                } catch {
                    msg = string.Format("HTTP {0}: {1}", code, resp.StatusDescription);
                }
                if (code == 401 || code == 403 || code == 507) return true;
            }
            if (wex.Status == WebExceptionStatus.TrustFailure) {
                msg = "TLS CERTIFICATE PIN MISMATCH! Possible MITM attack.";
                return true;
            }
            return false;
        }

        private void ExecuteWithRetry(WorkItem item, SemaphoreSlim batchSem) {
            int maxRetries = 60;
            int attempt = 0;
            while (!_fatalStop) {
                attempt++;
                bool acquiredBatch = false;
                try {
                    if (item.Kind == WorkKind.Batch) {
                        batchSem.Wait();
                        acquiredBatch = true;
                        ExecuteBatch(item);
                    } else if (item.Kind == WorkKind.WholeFile) {
                        ExecuteWholeFile(item.File);
                    } else {
                        ExecuteChunk(item);
                    }
                    return;
                } catch (WebException wex) {
                    string msg;
                    if (IsFatalWebException(wex, out msg)) {
                        _fatalReason = msg;
                        _fatalStop = true;
                        return;
                    }
                    if (attempt >= maxRetries) {
                        Interlocked.Increment(ref _failedItems);
                        lock (_consoleLock) Console.WriteLine("\nFAILED (" + DescribeItem(item) + "): " + msg);
                        return;
                    }
                    Interlocked.Increment(ref _retries);
                    Thread.Sleep(Math.Min(30000, 1000 * (1 << Math.Min(5, attempt - 1))));
                } catch (Exception ex) {
                    if (attempt >= maxRetries) {
                        Interlocked.Increment(ref _failedItems);
                        lock (_consoleLock) Console.WriteLine("\nFAILED (" + DescribeItem(item) + "): " + ex.Message);
                        return;
                    }
                    Interlocked.Increment(ref _retries);
                    Thread.Sleep(Math.Min(15000, 1000 * Math.Min(attempt, 10)));
                } finally {
                    if (acquiredBatch) batchSem.Release();
                }
            }
        }

        private static string DescribeItem(WorkItem item) {
            if (item.Kind == WorkKind.Batch) return "batch(" + item.BatchFiles.Count + " files)";
            if (item.Kind == WorkKind.WholeFile) return item.File.RelPath;
            return string.Format("{0} chunk {1}/{2}", item.File.RelPath, item.ChunkIndex + 1, item.TotalChunks);
        }

        private void ExecuteBatch(WorkItem item) {
            long totalFileBytes = 0;
            byte[] bundle;
            using (var ms = new MemoryStream((int)Math.Min(16 * 1024 * 1024, item.RawBytes + 65536)))
            using (var bw = new BinaryWriter(ms, Encoding.UTF8, true)) {
                bw.Write((byte)'W'); bw.Write((byte)'P'); bw.Write((byte)'L'); bw.Write((byte)'1');
                bw.Write((uint)item.BatchFiles.Count);
                for (int i = 0; i < item.BatchFiles.Count; i++) {
                    var lf = item.BatchFiles[i];
                    byte[] data = File.ReadAllBytes(lf.FullPath);
                    byte[] pathBytes = Encoding.UTF8.GetBytes(lf.RelPath);
                    byte[] sha = Sha256Bytes(data, data.Length);
                    bw.Write((uint)pathBytes.Length);
                    bw.Write(pathBytes);
                    bw.Write(lf.MtimeMs);
                    bw.Write((ulong)data.Length);
                    bw.Write(sha);
                    if (data.Length > 0) bw.Write(data);
                    totalFileBytes += data.Length;
                }
                bw.Flush();
                bundle = ms.ToArray();
            }

            bool isGzip;
            byte[] payload = MaybeCompress(bundle, bundle.Length, "", out isGzip);
            SendPayload("POST", "/api/upload-batch", payload, payload.Length, isGzip, null);

            Interlocked.Add(ref _sentRawBytes, totalFileBytes);
            Interlocked.Add(ref _sentWireBytes, payload.Length);
            Interlocked.Add(ref _completedFiles, item.BatchFiles.Count);
        }

        private void ExecuteWholeFile(LocalFile lf) {
            byte[] raw = File.ReadAllBytes(lf.FullPath);
            string shaHex = BytesToHex(Sha256Bytes(raw, raw.Length));
            bool isGzip;
            byte[] payload = MaybeCompress(raw, raw.Length, lf.Ext, out isGzip);

            var headers = new Dictionary<string, string> {
                { "X-Rel-Path-B64", Convert.ToBase64String(Encoding.UTF8.GetBytes(lf.RelPath)) },
                { "X-File-Size", raw.Length.ToString() },
                { "X-File-Mtime", lf.MtimeMs.ToString() },
                { "X-File-SHA256", shaHex }
            };
            SendPayload("PUT", "/api/upload-file", payload, payload.Length, isGzip, headers);

            Interlocked.Add(ref _sentRawBytes, raw.Length);
            Interlocked.Add(ref _sentWireBytes, payload.Length);
            Interlocked.Increment(ref _completedFiles);
        }

        private void ExecuteChunk(WorkItem item) {
            var lf = item.File;
            byte[] raw = new byte[item.ChunkSize];
            using (var fs = new FileStream(lf.FullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1024 * 1024)) {
                fs.Seek(item.ChunkOffset, SeekOrigin.Begin);
                int readTotal = 0;
                while (readTotal < item.ChunkSize) {
                    int n = fs.Read(raw, readTotal, item.ChunkSize - readTotal);
                    if (n <= 0) throw new IOException("Unexpected EOF reading " + lf.RelPath);
                    readTotal += n;
                }
            }

            string shaHex = BytesToHex(Sha256Bytes(raw, raw.Length));
            bool isGzip;
            byte[] payload = MaybeCompress(raw, raw.Length, lf.Ext, out isGzip);

            var headers = new Dictionary<string, string> {
                { "X-Rel-Path-B64", Convert.ToBase64String(Encoding.UTF8.GetBytes(lf.RelPath)) },
                { "X-File-Size", lf.Size.ToString() },
                { "X-File-Mtime", lf.MtimeMs.ToString() },
                { "X-Chunk-Index", item.ChunkIndex.ToString() },
                { "X-Total-Chunks", item.TotalChunks.ToString() },
                { "X-Chunk-Offset", item.ChunkOffset.ToString() },
                { "X-Chunk-Size", item.ChunkSize.ToString() },
                { "X-Chunk-Unit", item.ChunkUnit.ToString() },
                { "X-Chunk-SHA256", shaHex }
            };
            string respJson = SendPayload("PUT", "/api/upload-chunk", payload, payload.Length, isGzip, headers);

            Interlocked.Add(ref _sentRawBytes, item.ChunkSize);
            Interlocked.Add(ref _sentWireBytes, payload.Length);
            if (respJson != null && respJson.IndexOf("\"complete\"", StringComparison.OrdinalIgnoreCase) >= 0) {
                Interlocked.Increment(ref _completedFiles);
            }
        }

        public int RunTransfer() {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
            try {
                Console.WriteLine("======================================================================");
                Console.WriteLine("  WarpLane Native Sender v1.1.0  |  3-Tier Engine + TLS 1.3 P2P");
                Console.WriteLine("======================================================================");
                Console.WriteLine("  Source:      " + _sourceRoot);
                Console.WriteLine("  Destination: " + _baseUrl + (string.IsNullOrEmpty(_certPin) ? "" : " (TLS Pinned: " + _certPin.Substring(0, 16) + "...)"));

                Console.Write("Scanning local folder... ");
                List<string> emptyDirs;
                var localFiles = ScanLocalFiles(out emptyDirs);
                long grandTotalBytes = 0;
                for (int i = 0; i < localFiles.Count; i++) grandTotalBytes += localFiles[i].Size;
                Console.WriteLine(string.Format("{0:N0} files ({1}), {2} empty dirs", localFiles.Count, FormatBytes(grandTotalBytes), emptyDirs.Count));

                if (!PerformHandshake(localFiles.Count, grandTotalBytes)) {
                    return 2;
                }

                if (_autoStreams) {
                    double rtt = MeasureRttMs();
                    if (rtt < 10.0) _streams = 8;
                    else if (rtt <= 40.0) _streams = 12;
                    else _streams = 16;
                    Console.WriteLine(string.Format("  Auto-Tuned:  {0} streams (measured median RTT: {1:0.0} ms)", _streams, rtt));
                } else {
                    Console.WriteLine("  Streams:     " + _streams + " parallel Keep-Alive workers");
                }
                Console.WriteLine("  Chunk Size:  " + (_chunkUnit / (1024 * 1024)) + " MiB  |  Adaptive GZip: " + (_enableCompress ? "ON" : "OFF"));
                Console.WriteLine("----------------------------------------------------------------------");

                Console.Write("Querying server resume state... ");
                string stateText = GetJson("/api/state");
                var stateObj = (Dictionary<string, object>)MiniJson.Parse(stateText);
                var remoteCompleted = (Dictionary<string, object>)stateObj["completed"];
                var remoteInProgress = (Dictionary<string, object>)stateObj["in_progress"];
                long remoteFreeBytes = Convert.ToInt64(stateObj["free_bytes"]);
                Console.WriteLine(string.Format("{0:N0} already completed, {1} partial large files | Server free: {2}",
                    remoteCompleted.Count, remoteInProgress.Count, FormatBytes(remoteFreeBytes)));

                SyncEmptyDirs(emptyDirs);

                _totalTargetFiles = localFiles.Count;
                _totalTargetBytes = grandTotalBytes;

                var resumedChunkItems = new List<WorkItem>();
                var smallFiles = new List<LocalFile>();
                var mediumFiles = new List<LocalFile>();
                var largeFiles = new List<LocalFile>();

                int skippedFiles = 0;
                long skippedBytes = 0;
                int resumedChunksSkipped = 0;

                for (int i = 0; i < localFiles.Count; i++) {
                    var lf = localFiles[i];
                    object compVal;
                    if (remoteCompleted.TryGetValue(lf.RelPath, out compVal)) {
                        var arr = compVal as List<object>;
                        if (arr != null && arr.Count >= 1) {
                            long rSize = Convert.ToInt64(arr[0]);
                            long rMtime = arr.Count >= 2 ? Convert.ToInt64(arr[1]) : 0;
                            if (rSize == lf.Size && (rMtime == 0 || Math.Abs(rMtime - lf.MtimeMs) <= 2000)) {
                                skippedFiles++;
                                skippedBytes += lf.Size;
                                continue;
                            }
                        }
                    }

                    if (lf.Size < SmallFileMax) {
                        smallFiles.Add(lf);
                    } else if (lf.Size <= MediumFileMax) {
                        mediumFiles.Add(lf);
                    } else {
                        object ipObj;
                        HashSet<int> doneSet = null;
                        int useUnit = _chunkUnit;
                        if (remoteInProgress.TryGetValue(lf.RelPath, out ipObj)) {
                            var ipDict = ipObj as Dictionary<string, object>;
                            if (ipDict != null) {
                                long ipSize = Convert.ToInt64(ipDict["size"]);
                                long ipMtime = Convert.ToInt64(ipDict["mtime_ms"]);
                                int ipUnit = Convert.ToInt32(ipDict["chunk_size"]);
                                if (ipSize == lf.Size && Math.Abs(ipMtime - lf.MtimeMs) <= 2000 && ipUnit > 0) {
                                    useUnit = ipUnit;
                                    doneSet = new HashSet<int>();
                                    var doneList = ipDict["done"] as List<object>;
                                    if (doneList != null) {
                                        for (int d = 0; d < doneList.Count; d++) doneSet.Add(Convert.ToInt32(doneList[d]));
                                    }
                                }
                            }
                        }

                        if (doneSet != null && doneSet.Count > 0) {
                            int totalChunks = (int)((lf.Size + useUnit - 1) / useUnit);
                            for (int c = 0; c < totalChunks; c++) {
                                long off = (long)c * useUnit;
                                int sz = (int)Math.Min(useUnit, lf.Size - off);
                                if (doneSet.Contains(c)) {
                                    skippedBytes += sz;
                                    resumedChunksSkipped++;
                                } else {
                                    resumedChunkItems.Add(new WorkItem {
                                        Kind = WorkKind.Chunk,
                                        File = lf,
                                        ChunkIndex = c,
                                        TotalChunks = totalChunks,
                                        ChunkOffset = off,
                                        ChunkSize = sz,
                                        ChunkUnit = useUnit,
                                        RawBytes = sz
                                    });
                                }
                            }
                        } else {
                            largeFiles.Add(lf);
                        }
                    }
                }

                _alreadyDoneBytes = skippedBytes;
                _completedFiles = skippedFiles;

                largeFiles.Sort((a, b) => b.Size.CompareTo(a.Size));
                mediumFiles.Sort((a, b) => b.Size.CompareTo(a.Size));

                var batchItems = new List<WorkItem>();
                var curBatch = new List<LocalFile>();
                long curBatchBytes = 0;
                for (int i = 0; i < smallFiles.Count; i++) {
                    var sf = smallFiles[i];
                    if (curBatch.Count > 0 && (curBatch.Count >= MaxBatchFiles || curBatchBytes + sf.Size > MaxBatchBytes)) {
                        batchItems.Add(new WorkItem { Kind = WorkKind.Batch, BatchFiles = curBatch, RawBytes = curBatchBytes });
                        curBatch = new List<LocalFile>();
                        curBatchBytes = 0;
                    }
                    curBatch.Add(sf);
                    curBatchBytes += sf.Size;
                }
                if (curBatch.Count > 0) {
                    batchItems.Add(new WorkItem { Kind = WorkKind.Batch, BatchFiles = curBatch, RawBytes = curBatchBytes });
                }

                var queue = new ConcurrentQueue<WorkItem>();
                for (int i = 0; i < resumedChunkItems.Count; i++) queue.Enqueue(resumedChunkItems[i]);

                int bIdx = 0;
                int largeChunkCount = 0;
                for (int i = 0; i < largeFiles.Count; i++) {
                    var lf = largeFiles[i];
                    int totalChunks = (int)((lf.Size + _chunkUnit - 1) / _chunkUnit);
                    for (int c = 0; c < totalChunks; c++) {
                        long off = (long)c * _chunkUnit;
                        int sz = (int)Math.Min(_chunkUnit, lf.Size - off);
                        queue.Enqueue(new WorkItem {
                            Kind = WorkKind.Chunk,
                            File = lf,
                            ChunkIndex = c,
                            TotalChunks = totalChunks,
                            ChunkOffset = off,
                            ChunkSize = sz,
                            ChunkUnit = _chunkUnit,
                            RawBytes = sz
                        });
                        largeChunkCount++;
                        if (bIdx < batchItems.Count && (largeChunkCount % 8 == 0)) {
                            queue.Enqueue(batchItems[bIdx++]);
                        }
                    }
                }
                while (bIdx < batchItems.Count) queue.Enqueue(batchItems[bIdx++]);
                for (int i = 0; i < mediumFiles.Count; i++) {
                    queue.Enqueue(new WorkItem { Kind = WorkKind.WholeFile, File = mediumFiles[i], RawBytes = mediumFiles[i].Size });
                }

                long remainingBytes = Math.Max(0, _totalTargetBytes - _alreadyDoneBytes);
                Console.WriteLine(string.Format("Plan: Skipped {0:N0} files + {1} chunks ({2}) | Remaining: {3}",
                    skippedFiles, resumedChunksSkipped, FormatBytes(skippedBytes), FormatBytes(remainingBytes)));
                Console.WriteLine(string.Format("      Tier1 Small: {0:N0} files in {1} batches | Tier2 Med: {2:N0} | Tier3 Large: {3:N0} files ({4:N0} chunks)",
                    smallFiles.Count, batchItems.Count, mediumFiles.Count, largeFiles.Count + (resumedChunkItems.Count > 0 ? 1 : 0), resumedChunkItems.Count + largeChunkCount));

                if (queue.IsEmpty) {
                    Console.WriteLine("\nALL FILES ALREADY UP TO DATE! Nothing to transfer.");
                    try { SendPayload("POST", "/api/complete", new byte[0], 0, false, null); } catch { }
                    return 0;
                }

                Console.WriteLine("Starting transfer... (Press Ctrl+C to pause anytime; re-run to resume seamlessly)\n");

                var sw = Stopwatch.StartNew();
                bool done = false;
                var batchSem = new SemaphoreSlim(Math.Min(2, _streams));

                var reporter = new Thread(() => {
                    long lastRaw = 0;
                    double lastSec = 0;
                    while (!done && !_fatalStop) {
                        Thread.Sleep(1000);
                        double nowSec = sw.Elapsed.TotalSeconds;
                        double dt = Math.Max(0.1, nowSec - lastSec);
                        long curRaw = Interlocked.Read(ref _sentRawBytes);
                        long curWire = Interlocked.Read(ref _sentWireBytes);
                        long dRaw = curRaw - lastRaw;
                        lastRaw = curRaw;
                        lastSec = nowSec;

                        long totalDone = _alreadyDoneBytes + curRaw;
                        double pct = _totalTargetBytes > 0 ? (100.0 * totalDone / _totalTargetBytes) : 100.0;
                        double instMbps = (dRaw * 8.0) / dt / 1e6;
                        double instMiBs = dRaw / dt / (1024.0 * 1024.0);
                        double avgRawRate = nowSec > 1.0 ? curRaw / nowSec : (dRaw / dt);
                        double eta = avgRawRate > 0 ? Math.Max(0, _totalTargetBytes - totalDone) / avgRawRate : 0;
                        long saved = Math.Max(0, curRaw - curWire);

                        string line = string.Format(
                            "\r[{0,5:0.0}% | {1}/{2} | {3,5:0.0} Mbps ({4,4:0.0} MiB/s) | Files {5:N0}/{6:N0} | Saved {7} | Retries {8} | ETA {9}]   ",
                            pct, FormatBytes(totalDone), FormatBytes(_totalTargetBytes),
                            instMbps, instMiBs,
                            Volatile.Read(ref _completedFiles), _totalTargetFiles,
                            FormatBytes(saved), Volatile.Read(ref _retries), FormatEta(eta));

                        lock (_consoleLock) Console.Write(line);
                    }
                });
                reporter.IsBackground = true;
                reporter.Start();

                int workerCount = Math.Min(_streams, queue.Count);
                var workers = new Thread[workerCount];
                for (int w = 0; w < workerCount; w++) {
                    workers[w] = new Thread(() => {
                        WorkItem wi;
                        while (!_fatalStop && queue.TryDequeue(out wi)) ExecuteWithRetry(wi, batchSem);
                    });
                    workers[w].Start();
                }

                for (int w = 0; w < workerCount; w++) workers[w].Join();
                done = true;
                sw.Stop();

                Console.WriteLine();
                if (_fatalStop) {
                    Console.WriteLine("\nSTOPPED DUE TO FATAL SERVER ERROR: " + _fatalReason);
                    return 2;
                }

                long sentRaw = Interlocked.Read(ref _sentRawBytes);
                long sentWire = Interlocked.Read(ref _sentWireBytes);
                double secs = Math.Max(0.01, sw.Elapsed.TotalSeconds);
                double avgMbps = (sentRaw * 8.0) / secs / 1e6;
                double avgMiBs = sentRaw / secs / (1024.0 * 1024.0);
                Console.WriteLine("======================================================================");
                Console.WriteLine(string.Format("  Session Transferred: {0} raw ({1} wire, saved {2})",
                    FormatBytes(sentRaw), FormatBytes(sentWire), FormatBytes(Math.Max(0, sentRaw - sentWire))));
                Console.WriteLine(string.Format("  Average Speed:       {0:0.0} Mbps ({1:0.00} MiB/s) in {2}",
                    avgMbps, avgMiBs, FormatEta(secs)));
                Console.WriteLine(string.Format("  Files Completed:     {0:N0} / {1:N0}  |  Retries: {2}  |  Failed: {3}",
                    Volatile.Read(ref _completedFiles), _totalTargetFiles, Volatile.Read(ref _retries), Volatile.Read(ref _failedItems)));
                Console.WriteLine("======================================================================");

                if (_failedItems > 0) {
                    Console.WriteLine("Some items failed after max retries. Re-run to resume them!");
                    return 1;
                }
                try { SendPayload("POST", "/api/complete", new byte[0], 0, false, null); } catch { }
                Console.WriteLine("TRANSFER COMPLETE! Every byte was SHA-256 verified on arrival.");
                return 0;
            } finally {
                SetThreadExecutionState(ES_CONTINUOUS);
            }
        }

        public int RunVerifyOnly() {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
            try {
                Console.WriteLine("======================================================================");
                Console.WriteLine("  WarpLane Full End-to-End SHA-256 Audit");
                Console.WriteLine("======================================================================");
                List<string> emptyDirs;
                var localFiles = ScanLocalFiles(out emptyDirs);
                if (!PerformHandshake(localFiles.Count, 0)) return 2;
                Console.WriteLine(string.Format("Auditing {0:N0} files against {1}...", localFiles.Count, _baseUrl));

                var q = new ConcurrentQueue<LocalFile>(localFiles);
                int checkedCnt = 0;
                int okCnt = 0;
                int badCnt = 0;
                var badList = new ConcurrentBag<string>();
                int workersN = Math.Min(4, Math.Max(1, localFiles.Count));
                var threads = new Thread[workersN];
                var sw = Stopwatch.StartNew();

                for (int w = 0; w < workersN; w++) {
                    threads[w] = new Thread(() => {
                        var batchSb = new StringBuilder();
                        int batchCount = 0;
                        long batchBytes = 0;
                        Action flushBatch = () => {
                            if (batchCount == 0) return;
                            string json = "{\"files\":[" + batchSb.ToString() + "]}";
                            batchSb.Length = 0;
                            int sentN = batchCount;
                            batchCount = 0;
                            batchBytes = 0;
                            try {
                                byte[] raw = Encoding.UTF8.GetBytes(json);
                                string resp = SendPayload("POST", "/api/verify-batch", raw, raw.Length, false, null);
                                var parsed = (Dictionary<string, object>)MiniJson.Parse(resp);
                                int okHere = Convert.ToInt32(parsed["ok"]);
                                Interlocked.Add(ref okCnt, okHere);
                                var mm = parsed["mismatches"] as List<object>;
                                if (mm != null && mm.Count > 0) {
                                    Interlocked.Add(ref badCnt, mm.Count);
                                    for (int m = 0; m < mm.Count; m++) {
                                        var md = mm[m] as Dictionary<string, object>;
                                        if (md != null) badList.Add(md["path"] + " => " + md["reason"]);
                                    }
                                }
                            } catch (Exception ex) {
                                Interlocked.Add(ref badCnt, sentN);
                                badList.Add("verify-batch(" + sentN + " files) => ERROR: " + ex.Message);
                            }
                            int c = Interlocked.Add(ref checkedCnt, sentN);
                            lock (_consoleLock) {
                                Console.Write(string.Format("\rVerified {0:N0}/{1:N0} | OK: {2:N0} | Mismatch: {3}   ",
                                    c, localFiles.Count, Volatile.Read(ref okCnt), Volatile.Read(ref badCnt)));
                            }
                        };

                        LocalFile lf;
                        while (q.TryDequeue(out lf)) {
                            try {
                                string localSha;
                                using (var sha = SHA256.Create())
                                using (var fs = new FileStream(lf.FullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4 * 1024 * 1024)) {
                                    localSha = BytesToHex(sha.ComputeHash(fs));
                                }
                                if (batchCount > 0) batchSb.Append(',');
                                batchSb.Append("{\"path\":");
                                batchSb.Append(MiniJson.EscapeString(lf.RelPath));
                                batchSb.Append(",\"size\":");
                                batchSb.Append(lf.Size);
                                batchSb.Append(",\"sha256\":\"");
                                batchSb.Append(localSha);
                                batchSb.Append("\"}");
                                batchCount++;
                                batchBytes += lf.Size;
                                if (batchCount >= 64 || batchBytes >= 128L * 1024 * 1024) flushBatch();
                            } catch (Exception ex) {
                                Interlocked.Increment(ref badCnt);
                                Interlocked.Increment(ref checkedCnt);
                                badList.Add(lf.RelPath + " => LOCAL ERROR: " + ex.Message);
                            }
                        }
                        flushBatch();
                    });
                    threads[w].Start();
                }
                for (int w = 0; w < workersN; w++) threads[w].Join();
                Console.WriteLine();
                Console.WriteLine(string.Format("Audit complete in {0}: {1:N0} OK, {2} mismatches.", FormatEta(sw.Elapsed.TotalSeconds), okCnt, badCnt));
                foreach (var b in badList) Console.WriteLine("  MISMATCH: " + b);
                return badCnt == 0 ? 0 : 1;
            } finally {
                SetThreadExecutionState(ES_CONTINUOUS);
            }
        }
    }

    internal static class Program {
        private static void PrintUsage() {
            Console.WriteLine("WarpLane Native Sender v1.1.0");
            Console.WriteLine();
            Console.WriteLine("Usage (Internet P2P — Recommended):");
            Console.WriteLine("  WarpLane-Sender.exe --source <folder> --invite \"warp://1:...\"");
            Console.WriteLine();
            Console.WriteLine("Usage (LAN / VPN):");
            Console.WriteLine("  WarpLane-Sender.exe --source <folder> --server <http://IP:8899> --token <token> [--streams 8]");
            Console.WriteLine();
            Console.WriteLine("Options:");
            Console.WriteLine("  -s, --source <path>    Local folder to send");
            Console.WriteLine("  -i, --invite <code>    One-time Warp Invite Code (warp://1:...) with pinned TLS 1.3");
            Console.WriteLine("  -u, --server <url>     WarpLane LAN/VPN server URL");
            Console.WriteLine("  -t, --token <token>    Access token (not needed when --invite is used)");
            Console.WriteLine("      --cert-pin <hex>   Optional 64-hex SHA-256 TLS cert pin");
            Console.WriteLine("  -n, --streams <int>    Parallel streams (0 = Auto RTT-tuned, default: 0 for invite, 8 for LAN)");
            Console.WriteLine("  -c, --chunk-mb <int>   Large-file chunk size in MiB (default: 16)");
            Console.WriteLine("      --no-compress      Disable adaptive GZip compression");
            Console.WriteLine("      --verify-only      Audit SHA-256 hashes without transferring");
            Console.WriteLine("      --verify-after     Run full SHA-256 audit immediately after transfer");
            Console.WriteLine("  -h, --help             Show this help message");
        }

        public static int Main(string[] args) {
            string source = "";
            string invite = "";
            string server = "";
            string token = "";
            string certPin = "";
            int streams = -1;
            int chunkMB = 16;
            bool noCompress = false;
            bool verifyOnly = false;
            bool verifyAfter = false;
            bool interactive = (args.Length == 0);

            for (int i = 0; i < args.Length; i++) {
                string a = args[i];
                if (a == "-h" || a == "--help") { PrintUsage(); return 0; }
                else if ((a == "-s" || a == "--source") && i + 1 < args.Length) source = args[++i];
                else if ((a == "-i" || a == "--invite") && i + 1 < args.Length) invite = args[++i];
                else if ((a == "-u" || a == "--server") && i + 1 < args.Length) server = args[++i];
                else if ((a == "-t" || a == "--token") && i + 1 < args.Length) token = args[++i];
                else if (a == "--cert-pin" && i + 1 < args.Length) certPin = args[++i];
                else if ((a == "-n" || a == "--streams") && i + 1 < args.Length) int.TryParse(args[++i], out streams);
                else if ((a == "-c" || a == "--chunk-mb") && i + 1 < args.Length) int.TryParse(args[++i], out chunkMB);
                else if (a == "--no-compress") noCompress = true;
                else if (a == "--verify-only") verifyOnly = true;
                else if (a == "--verify-after") verifyAfter = true;
                else if (!a.StartsWith("-") && string.IsNullOrEmpty(source)) source = a;
            }

            if (interactive) {
                Console.WriteLine("======================================================================");
                Console.WriteLine("  WarpLane Native Sender v1.1.0 — Interactive Mode");
                Console.WriteLine("======================================================================");
                Console.Write("Source folder (you can drag & drop folder here): ");
                source = (Console.ReadLine() ?? "").Trim().Trim('"');
                Console.Write("Paste Warp Invite Code (warp://1:...) OR Server URL: ");
                string target = (Console.ReadLine() ?? "").Trim().Trim('"');
                if (target.StartsWith("warp://", StringComparison.OrdinalIgnoreCase)) {
                    invite = target;
                } else {
                    server = target.TrimEnd('/');
                    if (!server.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !server.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) {
                        server = "http://" + server;
                    }
                    Console.Write("Access Token: ");
                    token = (Console.ReadLine() ?? "").Trim();
                }
                Console.Write("Parallel Streams [Auto]: ");
                string stIn = (Console.ReadLine() ?? "").Trim();
                if (!string.IsNullOrEmpty(stIn)) int.TryParse(stIn, out streams);
                Console.WriteLine();
            }

            if (!string.IsNullOrEmpty(invite)) {
                try {
                    var inv = InviteInfo.Parse(invite);
                    server = inv.BaseUrl;
                    token = inv.Token;
                    certPin = inv.CertFingerprint;
                    if (streams < 0) streams = 0; // Auto RTT-tuned for Internet P2P!
                } catch (Exception ex) {
                    Console.Error.WriteLine("ERROR parsing invite code: " + ex.Message);
                    return 1;
                }
            } else if (streams < 0) {
                streams = 8;
            }

            if (string.IsNullOrEmpty(source) || string.IsNullOrEmpty(server) || string.IsNullOrEmpty(token)) {
                Console.Error.WriteLine("ERROR: Provide --source and either --invite or (--server + --token).");
                PrintUsage();
                return 1;
            }

            if (!Directory.Exists(source)) {
                Console.Error.WriteLine("ERROR: Source directory not found: " + source);
                return 1;
            }

            int rc = 0;
            try {
                var sender = new TurboSender(source, server, token, streams, chunkMB, !noCompress, certPin);
                if (verifyOnly) {
                    rc = sender.RunVerifyOnly();
                } else {
                    rc = sender.RunTransfer();
                    if (rc == 0 && verifyAfter) rc = sender.RunVerifyOnly();
                }
            } catch (Exception ex) {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                rc = 2;
            }

            if (interactive) {
                Console.WriteLine("\nPress any key to exit...");
                Console.ReadKey(true);
            }
            return rc;
        }
    }
}
