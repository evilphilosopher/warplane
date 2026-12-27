// WarpLane Native Windows Sender v1.2.0 (C# 5.0 / .NET Framework 4.x)
// Dual-Mode Single Binary (~55 KB, zero external dependencies):
//   - Double-click (or --gui): Sleek Native Dark-Mode Desktop GUI with Drag & Drop,
//     auto-detected warp:// TLS 1.3 Invite badges, live GDI+ throughput sparkline,
//     Pause/Resume, and real-time Bandwidth Limiter.
//   - CLI arguments (--source, --invite, --server, --max-mbps, etc.): Fast headless CLI.
//
// Build:
//   csc.exe /nologo /optimize+ /platform:anycpu /target:exe \
//     /r:System.Windows.Forms.dll /r:System.Drawing.dll \
//     /out:WarpLane-Sender.exe WarpLaneSender.cs

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Windows.Forms;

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

    internal class InviteInfo {
        public string Host;
        public int Port;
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
                Host = host,
                Port = port,
                BaseUrl = (tls ? "https://" : "http://") + fmtHost + ":" + port,
                Token = tok,
                CertFingerprint = fp,
                IsTls = tls
            };
        }
    }

    internal class BandwidthLimiter {
        private readonly object _lock = new object();
        private double _bytesPerSec; // 0 = unlimited
        private double _tokens;
        private readonly Stopwatch _sw = Stopwatch.StartNew();
        private double _lastSec;

        public BandwidthLimiter(double maxMbps) {
            SetLimitMbps(maxMbps);
            _lastSec = _sw.Elapsed.TotalSeconds;
        }

        public void SetLimitMbps(double maxMbps) {
            lock (_lock) {
                _bytesPerSec = maxMbps > 0 ? (maxMbps * 1000000.0 / 8.0) : 0.0;
                _tokens = _bytesPerSec > 0 ? Math.Min(_tokens, _bytesPerSec * 0.5) : 0.0;
            }
        }

        public void Acquire(int bytes, Func<bool> isCancelled) {
            while (!isCancelled()) {
                int sleepMs = 0;
                lock (_lock) {
                    if (_bytesPerSec <= 0) return;
                    double now = _sw.Elapsed.TotalSeconds;
                    double dt = Math.Max(0.0, now - _lastSec);
                    _lastSec = now;
                    _tokens = Math.Min(_bytesPerSec * 0.5, _tokens + dt * _bytesPerSec);
                    if (_tokens >= bytes) {
                        _tokens -= bytes;
                        return;
                    }
                    double needed = bytes - _tokens;
                    sleepMs = Math.Max(5, Math.Min(250, (int)(needed / _bytesPerSec * 1000.0)));
                }
                Thread.Sleep(sleepMs);
            }
        }
    }

    internal class TransferProgressSnapshot {
        public double Pct;
        public long DoneBytes;
        public long TotalBytes;
        public double InstMbps;
        public double InstMiBs;
        public double PeakMbps;
        public int CompletedFiles;
        public int TotalFiles;
        public long SavedBytes;
        public int Retries;
        public double EtaSeconds;
        public bool Paused;
        public string StatusText;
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
        private readonly BandwidthLimiter _limiter;

        private readonly ManualResetEventSlim _pauseGate = new ManualResetEventSlim(true);
        private volatile bool _cancelled;
        private volatile bool _paused;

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
        private double _peakMbps;
        private readonly object _consoleLock = new object();

        public Action<string> OnLog;
        internal Action<TransferProgressSnapshot> OnProgress;

        public TurboSender(string sourceRoot, string serverUrl, string token, int streams, int chunkMB, bool enableCompress, string certPin, double maxMbps) {
            _sourceRoot = Path.GetFullPath(sourceRoot).TrimEnd('\\', '/');
            _baseUrl = serverUrl.TrimEnd('/');
            _token = token;
            _certPin = (certPin ?? "").Trim().ToLowerInvariant();
            _clientId = Guid.NewGuid().ToString("N");
            _autoStreams = (streams <= 0);
            _streams = _autoStreams ? 8 : Math.Max(1, Math.Min(32, streams));
            _chunkUnit = Math.Max(4, Math.Min(64, chunkMB)) * 1024 * 1024;
            _enableCompress = enableCompress;
            _limiter = new BandwidthLimiter(maxMbps);

            try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)12288 | (SecurityProtocolType)3072; }
            catch { try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; } catch { } }
            ServicePointManager.DefaultConnectionLimit = 64;
            ServicePointManager.Expect100Continue = false;
            ServicePointManager.UseNagleAlgorithm = false;
            ServicePointManager.MaxServicePointIdleTime = 120000;
        }

        public void SetMaxMbps(double maxMbps) { _limiter.SetLimitMbps(maxMbps); }
        public void SetPaused(bool paused) {
            _paused = paused;
            if (paused) _pauseGate.Reset();
            else _pauseGate.Set();
        }
        public bool IsPaused { get { return _paused; } }
        public void Cancel() {
            _cancelled = true;
            _pauseGate.Set();
        }

        private void Log(string msg) {
            if (OnLog != null) OnLog(msg);
            else lock (_consoleLock) Console.WriteLine(msg);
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

        public static string FormatBytes(double b) {
            string[] u = { "B", "KB", "MB", "GB", "TB" }; int i = 0;
            while (b >= 1024.0 && i < u.Length - 1) { b /= 1024.0; i++; }
            return string.Format("{0:0.00} {1}", b, u[i]);
        }

        public static string FormatEta(double seconds) {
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
                const int slice = 256 * 1024; // 256 KiB slices for smooth live throttling
                while (off < bodyLen) {
                    if (_cancelled) throw new OperationCanceledException("Transfer cancelled");
                    int n = Math.Min(slice, bodyLen - off);
                    _limiter.Acquire(n, () => _cancelled);
                    if (_cancelled) throw new OperationCanceledException("Transfer cancelled");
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
            string body = string.Format("{{\"files\":{0},\"total_bytes\":{1},\"client_id\":\"{2}\"}}", fileCount, totalBytes, _clientId);
            byte[] raw = Encoding.UTF8.GetBytes(body);
            bool printedWait = false;
            var sw = Stopwatch.StartNew();
            while (!_cancelled && sw.Elapsed.TotalSeconds < 180) {
                try {
                    string resp = SendPayload("POST", "/api/handshake", raw, raw.Length, false, null);
                    var obj = (Dictionary<string, object>)MiniJson.Parse(resp);
                    string st = obj.ContainsKey("status") ? Convert.ToString(obj["status"]) : "approved";
                    if (st == "approved") {
                        if (printedWait) Log("Receiver APPROVED transfer!");
                        return true;
                    }
                    if (st == "rejected") { Log("Receiver REJECTED the transfer."); return false; }
                    if (!printedWait) { Log("Waiting for receiver to approve transfer..."); printedWait = true; }
                    Thread.Sleep(1000);
                } catch (WebException wex) {
                    var resp = wex.Response as HttpWebResponse;
                    if (resp != null && (int)resp.StatusCode == 403) { Log("Transfer rejected or session locked to another peer."); return false; }
                    if (resp != null && (int)resp.StatusCode == 404) return true;
                    throw;
                }
            }
            Log(_cancelled ? "Cancelled during handshake." : "Timed out waiting for receiver approval.");
            return false;
        }

        internal static List<LocalFile> ScanDirectory(string rootDir, out List<string> emptyDirs, out int smallCnt, out int medCnt, out int largeCnt, out long totalBytes) {
            var files = new List<LocalFile>();
            emptyDirs = new List<string>();
            smallCnt = 0; medCnt = 0; largeCnt = 0; totalBytes = 0;
            string cleanRoot = Path.GetFullPath(rootDir).TrimEnd('\\', '/');
            int prefixLen = cleanRoot.Length;

            var stack = new Stack<string>();
            stack.Push(cleanRoot);
            while (stack.Count > 0) {
                string dir = stack.Pop();
                string[] subDirs; string[] dirFiles;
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
                        long sz = fi.Length;
                        totalBytes += sz;
                        if (sz < SmallFileMax) smallCnt++;
                        else if (sz <= MediumFileMax) medCnt++;
                        else largeCnt++;
                        files.Add(new LocalFile {
                            FullPath = fi.FullName,
                            RelPath = fi.FullName.Substring(prefixLen).TrimStart('\\', '/').Replace('\\', '/'),
                            Size = sz,
                            MtimeMs = (long)(fi.LastWriteTimeUtc - UnixEpoch).TotalMilliseconds,
                            Ext = fi.Extension ?? ""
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
                try { using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8)) msg = string.Format("HTTP {0}: {1}", code, sr.ReadToEnd()); }
                catch { msg = string.Format("HTTP {0}: {1}", code, resp.StatusDescription); }
                if (code == 401 || code == 403 || code == 507) return true;
            }
            if (wex.Status == WebExceptionStatus.TrustFailure) { msg = "TLS CERTIFICATE PIN MISMATCH! Possible MITM attack."; return true; }
            return false;
        }

        private void ExecuteWithRetry(WorkItem item, SemaphoreSlim batchSem) {
            for (int attempt = 1; !_fatalStop && !_cancelled && attempt <= 60; attempt++) {
                _pauseGate.Wait();
                if (_cancelled || _fatalStop) return;
                bool acq = false;
                try {
                    if (item.Kind == WorkKind.Batch) { batchSem.Wait(); acq = true; ExecuteBatch(item); }
                    else if (item.Kind == WorkKind.WholeFile) ExecuteWholeFile(item.File);
                    else ExecuteChunk(item);
                    return;
                } catch (OperationCanceledException) {
                    return;
                } catch (WebException wex) {
                    string msg; if (IsFatalWebException(wex, out msg)) { _fatalReason = msg; _fatalStop = true; return; }
                    if (attempt >= 60) { Interlocked.Increment(ref _failedItems); Log("FAILED (" + DescribeItem(item) + "): " + msg); return; }
                    Interlocked.Increment(ref _retries); Thread.Sleep(Math.Min(30000, 1000 * (1 << Math.Min(5, attempt - 1))));
                } catch (Exception ex) {
                    if (_cancelled) return;
                    if (attempt >= 60) { Interlocked.Increment(ref _failedItems); Log("FAILED (" + DescribeItem(item) + "): " + ex.Message); return; }
                    Interlocked.Increment(ref _retries); Thread.Sleep(Math.Min(15000, 1000 * Math.Min(attempt, 10)));
                } finally { if (acq) batchSem.Release(); }
            }
        }

        private static string DescribeItem(WorkItem item) {
            if (item.Kind == WorkKind.Batch) return "batch(" + item.BatchFiles.Count + " files)";
            if (item.Kind == WorkKind.WholeFile) return item.File.RelPath;
            return string.Format("{0} chunk {1}/{2}", item.File.RelPath, item.ChunkIndex + 1, item.TotalChunks);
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
                Log("======================================================================");
                Log("  WarpLane Native Sender v1.2.0  |  3-Tier Engine + TLS 1.3 P2P");
                Log("======================================================================");
                Log("  Source:      " + _sourceRoot);
                Log("  Destination: " + _baseUrl + (string.IsNullOrEmpty(_certPin) ? "" : " (TLS Pinned: " + _certPin.Substring(0, 16) + "...)"));

                List<string> emptyDirs; int sc, mc, lc; long grandTotalBytes;
                var localFiles = ScanDirectory(_sourceRoot, out emptyDirs, out sc, out mc, out lc, out grandTotalBytes);
                Log(string.Format("Scanned {0:N0} files ({1}), {2} empty dirs", localFiles.Count, FormatBytes(grandTotalBytes), emptyDirs.Count));

                if (!PerformHandshake(localFiles.Count, grandTotalBytes)) return 2;

                if (_autoStreams) {
                    double rtt = MeasureRttMs();
                    _streams = (rtt < 10.0) ? 8 : ((rtt <= 40.0) ? 12 : 16);
                    Log(string.Format("  Auto-Tuned:  {0} streams (measured median RTT: {1:0.0} ms)", _streams, rtt));
                } else {
                    Log("  Streams:     " + _streams + " parallel Keep-Alive workers");
                }
                Log("  Chunk Size:  " + (_chunkUnit / (1024 * 1024)) + " MiB  |  Adaptive GZip: " + (_enableCompress ? "ON" : "OFF"));

                string stateText = GetJson("/api/state");
                var stateObj = (Dictionary<string, object>)MiniJson.Parse(stateText);
                var remoteCompleted = (Dictionary<string, object>)stateObj["completed"];
                var remoteInProgress = (Dictionary<string, object>)stateObj["in_progress"];
                long remoteFreeBytes = Convert.ToInt64(stateObj["free_bytes"]);
                Log(string.Format("Resume state: {0:N0} already done, {1} partial large files | Dest free: {2}",
                    remoteCompleted.Count, remoteInProgress.Count, FormatBytes(remoteFreeBytes)));

                SyncEmptyDirs(emptyDirs);

                _totalTargetFiles = localFiles.Count; _totalTargetBytes = grandTotalBytes;
                var resumedChunkItems = new List<WorkItem>(); var smallFiles = new List<LocalFile>(); var mediumFiles = new List<LocalFile>(); var largeFiles = new List<LocalFile>();
                int skippedFiles = 0; long skippedBytes = 0; int resumedChunksSkipped = 0;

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
                                if (doneSet.Contains(c)) { skippedBytes += sz; resumedChunksSkipped++; }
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

                Log(string.Format("Plan: Skipped {0:N0} files + {1} chunks ({2}) | Remaining: {3}",
                    skippedFiles, resumedChunksSkipped, FormatBytes(skippedBytes), FormatBytes(Math.Max(0, _totalTargetBytes - _alreadyDoneBytes))));

                if (queue.IsEmpty) {
                    Log("ALL FILES ALREADY UP TO DATE! Nothing to transfer.");
                    try { SendPayload("POST", "/api/complete", new byte[0], 0, false, null); } catch { }
                    if (OnProgress != null) OnProgress(new TransferProgressSnapshot { Pct = 100.0, DoneBytes = _totalTargetBytes, TotalBytes = _totalTargetBytes, CompletedFiles = _totalTargetFiles, TotalFiles = _totalTargetFiles, StatusText = "Up to date!" });
                    return 0;
                }

                var sw = Stopwatch.StartNew(); bool done = false; var batchSem = new SemaphoreSlim(Math.Min(2, _streams));
                var reporter = new Thread(() => {
                    long lastRaw = 0; double lastSec = 0;
                    while (!done && !_fatalStop && !_cancelled) {
                        Thread.Sleep(500);
                        double nowSec = sw.Elapsed.TotalSeconds, dt = Math.Max(0.1, nowSec - lastSec);
                        long curRaw = Interlocked.Read(ref _sentRawBytes), curWire = Interlocked.Read(ref _sentWireBytes), dRaw = curRaw - lastRaw;
                        lastRaw = curRaw; lastSec = nowSec;
                        long totalDone = _alreadyDoneBytes + curRaw;
                        double pct = _totalTargetBytes > 0 ? (100.0 * totalDone / _totalTargetBytes) : 100.0;
                        double instMbps = (dRaw * 8.0) / dt / 1e6;
                        double instMiBs = dRaw / dt / (1024.0 * 1024.0);
                        if (instMbps > _peakMbps) _peakMbps = instMbps;
                        double avgRate = nowSec > 1.0 ? curRaw / nowSec : (dRaw / dt);
                        double eta = avgRate > 0 ? Math.Max(0, _totalTargetBytes - totalDone) / avgRate : 0;
                        long saved = Math.Max(0, curRaw - curWire);

                        if (OnProgress != null) {
                            OnProgress(new TransferProgressSnapshot {
                                Pct = Math.Min(100.0, pct), DoneBytes = totalDone, TotalBytes = _totalTargetBytes,
                                InstMbps = instMbps, InstMiBs = instMiBs, PeakMbps = _peakMbps,
                                CompletedFiles = Volatile.Read(ref _completedFiles), TotalFiles = _totalTargetFiles,
                                SavedBytes = saved, Retries = Volatile.Read(ref _retries), EtaSeconds = eta,
                                Paused = _paused, StatusText = _paused ? "Paused" : "Transferring..."
                            });
                        } else {
                            lock (_consoleLock) Console.Write(string.Format(
                                "\r[{0,5:0.0}% | {1}/{2} | {3,5:0.0} Mbps ({4,4:0.0} MiB/s) | Files {5:N0}/{6:N0} | Saved {7} | Retries {8} | ETA {9}]   ",
                                pct, FormatBytes(totalDone), FormatBytes(_totalTargetBytes), instMbps, instMiBs,
                                Volatile.Read(ref _completedFiles), _totalTargetFiles, FormatBytes(saved), Volatile.Read(ref _retries), FormatEta(eta)));
                        }
                    }
                });
                reporter.IsBackground = true; reporter.Start();

                int wc = Math.Min(_streams, queue.Count); var workers = new Thread[wc];
                for (int w = 0; w < wc; w++) { workers[w] = new Thread(() => { WorkItem wi; while (!_fatalStop && !_cancelled && queue.TryDequeue(out wi)) ExecuteWithRetry(wi, batchSem); }); workers[w].Start(); }
                for (int w = 0; w < wc; w++) workers[w].Join();
                done = true; sw.Stop();
                if (OnProgress == null) Console.WriteLine();

                if (_cancelled) { Log("Transfer cancelled by user (progress saved on server — re-run anytime to resume!)."); return 3; }
                if (_fatalStop) { Log("STOPPED DUE TO FATAL SERVER ERROR: " + _fatalReason); return 2; }

                long sentRaw = Interlocked.Read(ref _sentRawBytes), sentWire = Interlocked.Read(ref _sentWireBytes);
                double secs = Math.Max(0.01, sw.Elapsed.TotalSeconds);
                double avgMbps = (sentRaw * 8.0) / secs / 1e6, avgMiBs = sentRaw / secs / 1048576.0;
                Log("======================================================================");
                Log(string.Format("  Session Transferred: {0} raw ({1} wire, saved {2})", FormatBytes(sentRaw), FormatBytes(sentWire), FormatBytes(Math.Max(0, sentRaw - sentWire))));
                Log(string.Format("  Average Speed:       {0:0.0} Mbps ({1:0.00} MiB/s) in {2}", avgMbps, avgMiBs, FormatEta(secs)));
                Log(string.Format("  Files Completed:     {0:N0} / {1:N0}  |  Retries: {2}  |  Failed: {3}", Volatile.Read(ref _completedFiles), _totalTargetFiles, Volatile.Read(ref _retries), Volatile.Read(ref _failedItems)));
                Log("======================================================================");

                if (OnProgress != null) {
                    OnProgress(new TransferProgressSnapshot {
                        Pct = _failedItems == 0 ? 100.0 : (_totalTargetBytes > 0 ? 100.0 * (_alreadyDoneBytes + sentRaw) / _totalTargetBytes : 0),
                        DoneBytes = _alreadyDoneBytes + sentRaw, TotalBytes = _totalTargetBytes,
                        InstMbps = avgMbps, InstMiBs = avgMiBs, PeakMbps = Math.Max(_peakMbps, avgMbps),
                        CompletedFiles = Volatile.Read(ref _completedFiles), TotalFiles = _totalTargetFiles,
                        SavedBytes = Math.Max(0, sentRaw - sentWire), Retries = Volatile.Read(ref _retries), EtaSeconds = 0,
                        StatusText = _failedItems == 0 ? "Transfer Complete!" : "Finished with errors"
                    });
                }

                if (_failedItems > 0) return 1;
                try { SendPayload("POST", "/api/complete", new byte[0], 0, false, null); } catch { }
                Log("TRANSFER COMPLETE! Every byte was SHA-256 verified on arrival.");
                return 0;
            } finally {
                SetThreadExecutionState(ES_CONTINUOUS);
            }
        }

        public int RunVerifyOnly() {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
            try {
                Log("======================================================================");
                Log("  WarpLane Full End-to-End SHA-256 Audit");
                Log("======================================================================");
                List<string> emptyDirs; int sc, mc, lc; long tb;
                var localFiles = ScanDirectory(_sourceRoot, out emptyDirs, out sc, out mc, out lc, out tb);
                if (!PerformHandshake(localFiles.Count, 0)) return 2;
                Log(string.Format("Auditing {0:N0} files against {1}...", localFiles.Count, _baseUrl));

                var q = new ConcurrentQueue<LocalFile>(localFiles);
                int checkedCnt = 0, okCnt = 0, badCnt = 0; var badList = new ConcurrentBag<string>();
                int wn = Math.Min(4, Math.Max(1, localFiles.Count)); var threads = new Thread[wn];
                var sw = Stopwatch.StartNew();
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
                            if (OnProgress != null) {
                                OnProgress(new TransferProgressSnapshot {
                                    Pct = localFiles.Count > 0 ? 100.0 * c / localFiles.Count : 100.0,
                                    CompletedFiles = okCnt, TotalFiles = localFiles.Count,
                                    StatusText = string.Format("Auditing SHA-256 ({0:N0}/{1:N0})...", c, localFiles.Count)
                                });
                            } else {
                                lock (_consoleLock) Console.Write(string.Format("\rVerified {0:N0}/{1:N0} | OK: {2:N0} | Mismatch: {3}   ", c, localFiles.Count, Volatile.Read(ref okCnt), Volatile.Read(ref badCnt)));
                            }
                        };
                        LocalFile lf;
                        while (!_cancelled && q.TryDequeue(out lf)) {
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
                if (OnProgress == null) Console.WriteLine();
                Log(string.Format("Audit complete in {0}: {1:N0} OK, {2} mismatches.", FormatEta(sw.Elapsed.TotalSeconds), okCnt, badCnt));
                foreach (var b in badList) Log("  MISMATCH: " + b);
                return badCnt == 0 ? 0 : 1;
            } finally { SetThreadExecutionState(ES_CONTINUOUS); }
        }
    }

    // -----------------------------------------------------------------------
    // Native Dark-Mode Desktop GUI (WinForms + Custom GDI+ Sparkline)
    // -----------------------------------------------------------------------

    internal class ModernProgressBar : Control {
        private double _percent;
        public double Percent {
            get { return _percent; }
            set { _percent = Math.Max(0.0, Math.Min(100.0, value)); Invalidate(); }
        }
        public ModernProgressBar() {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);
            Height = 20;
        }
        protected override void OnPaint(PaintEventArgs e) {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var rect = new Rectangle(0, 0, Width - 1, Height - 1);
            using (var bg = new SolidBrush(Color.FromArgb(10, 16, 28))) g.FillRectangle(bg, rect);
            int fw = (int)((Width - 2) * (_percent / 100.0));
            if (fw > 1) {
                var fillRect = new Rectangle(1, 1, fw, Height - 2);
                using (var br = new LinearGradientBrush(fillRect, Color.FromArgb(59, 130, 246), Color.FromArgb(16, 185, 129), 0f)) {
                    g.FillRectangle(br, fillRect);
                }
            }
            using (var pen = new Pen(Color.FromArgb(30, 45, 71))) g.DrawRectangle(pen, rect);
            string txt = string.Format("{0:0.0}%", _percent);
            using (var fnt = new Font("Segoe UI", 8.5f, FontStyle.Bold)) {
                var sz = g.MeasureString(txt, fnt);
                g.DrawString(txt, fnt, Brushes.White, (Width - sz.Width) / 2f, (Height - sz.Height) / 2f);
            }
        }
    }

    internal class SparklineControl : Control {
        private readonly Queue<double> _points = new Queue<double>();
        private const int MaxPts = 60;
        public SparklineControl() {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);
            for (int i = 0; i < MaxPts; i++) _points.Enqueue(0.0);
        }
        public void Push(double mbps) {
            _points.Enqueue(Math.Max(0.0, mbps));
            while (_points.Count > MaxPts) _points.Dequeue();
            Invalidate();
        }
        public void Reset() {
            _points.Clear();
            for (int i = 0; i < MaxPts; i++) _points.Enqueue(0.0);
            Invalidate();
        }
        protected override void OnPaint(PaintEventArgs e) {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var bg = new SolidBrush(Color.FromArgb(6, 10, 18))) g.FillRectangle(bg, ClientRectangle);
            using (var border = new Pen(Color.FromArgb(30, 45, 71))) g.DrawRectangle(border, 0, 0, Width - 1, Height - 1);

            double[] arr = _points.ToArray();
            double maxV = 20.0;
            for (int i = 0; i < arr.Length; i++) if (arr[i] > maxV) maxV = arr[i];
            maxV *= 1.15;

            using (var gridPen = new Pen(Color.FromArgb(24, 36, 56)) { DashStyle = DashStyle.Dash }) {
                for (int i = 1; i <= 3; i++) {
                    int y = Height * i / 4;
                    g.DrawLine(gridPen, 1, y, Width - 2, y);
                }
            }
            using (var fnt = new Font("Segoe UI", 7.5f))
            using (var br = new SolidBrush(Color.FromArgb(100, 116, 139))) {
                g.DrawString(string.Format("{0:0} Mbps", maxV), fnt, br, 6, 4);
            }

            if (arr.Length < 2) return;
            var pts = new PointF[arr.Length];
            float step = (float)(Width - 4) / (arr.Length - 1);
            for (int i = 0; i < arr.Length; i++) {
                float x = 2 + i * step;
                float y = (float)(Height - 4 - (arr[i] / maxV) * (Height - 10));
                pts[i] = new PointF(x, y);
            }
            using (var path = new GraphicsPath()) {
                path.AddLines(pts);
                path.AddLine(pts[pts.Length - 1].X, Height - 2, pts[0].X, Height - 2);
                path.CloseFigure();
                using (var fill = new LinearGradientBrush(ClientRectangle, Color.FromArgb(75, 16, 185, 129), Color.FromArgb(0, 16, 185, 129), 90f)) {
                    g.FillPath(fill, path);
                }
            }
            using (var linePen = new Pen(Color.FromArgb(16, 185, 129), 2f)) {
                g.DrawLines(linePen, pts);
            }
        }
    }

    internal class SenderForm : Form {
        private static readonly Color ColBg = Color.FromArgb(7, 11, 19);
        private static readonly Color ColCard = Color.FromArgb(15, 23, 38);
        private static readonly Color ColInput = Color.FromArgb(10, 16, 28);
        private static readonly Color ColText = Color.FromArgb(230, 237, 247);
        private static readonly Color ColMuted = Color.FromArgb(139, 155, 180);
        private static readonly Color ColGreen = Color.FromArgb(16, 185, 129);
        private static readonly Color ColBlue = Color.FromArgb(59, 130, 246);
        private static readonly Color ColAmber = Color.FromArgb(245, 158, 11);
        private static readonly Color ColRed = Color.FromArgb(220, 38, 38);

        private TextBox _txtSource, _txtInvite, _txtServer, _txtToken;
        private Label _lblScan, _lblInviteStatus, _lblPill;
        private Label _lblKpiSpeed, _lblKpiSpeedSub, _lblKpiData, _lblKpiDataSub, _lblKpiFiles, _lblKpiFilesSub, _lblKpiSaved, _lblKpiSavedSub;
        private ComboBox _cmbStreams, _cmbChunk, _cmbThrottle;
        private CheckBox _chkCompress, _chkVerifyAfter;
        private Button _btnStart, _btnPause, _btnCancel, _btnVerify;
        private ModernProgressBar _progBar;
        private SparklineControl _spark;
        private RichTextBox _txtLog;

        private TurboSender _activeSender;
        private Thread _workerThread;

        public SenderForm() {
            Text = "WarpLane Sender v1.2.0";
            Size = new Size(840, 740);
            MinimumSize = new Size(760, 660);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = ColBg;
            ForeColor = ColText;
            Font = new Font("Segoe UI", 9f);
            AllowDrop = true;
            DragEnter += (s, e) => { if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy; };
            DragDrop += OnFolderDrop;
            FormClosing += (s, e) => { if (_activeSender != null) _activeSender.Cancel(); };

            BuildLayout();
        }

        private Panel MakeCard(int x, int y, int w, int h, AnchorStyles anchor) {
            var p = new Panel { Left = x, Top = y, Width = w, Height = h, BackColor = ColCard, Anchor = anchor };
            p.Paint += (s, e) => { using (var pen = new Pen(Color.FromArgb(30, 45, 71))) e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1); };
            Controls.Add(p);
            return p;
        }

        private Button MakeBtn(string text, Color bg, int x, int y, int w, int h, EventHandler click) {
            var b = new Button {
                Text = text, Left = x, Top = y, Width = w, Height = h, BackColor = bg, ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat, Font = new Font("Segoe UI", 9f, FontStyle.Bold), Cursor = Cursors.Hand
            };
            b.FlatAppearance.BorderSize = 0;
            b.Click += click;
            return b;
        }

        private void BuildLayout() {
            int pad = 16;
            int w = ClientSize.Width - pad * 2;

            // Header
            var lblTitle = new Label { Text = "WarpLane Sender", Left = pad, Top = 12, AutoSize = true, Font = new Font("Segoe UI", 16f, FontStyle.Bold), ForeColor = ColText };
            var lblVer = new Label { Text = "v1.2.0 • 3-Tier Engine", Left = 205, Top = 20, AutoSize = true, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), ForeColor = Color.FromArgb(96, 165, 250) };
            _lblPill = new Label {
                Text = "● READY", Left = ClientSize.Width - 140, Top = 16, Width = 124, Height = 24,
                TextAlign = ContentAlignment.MiddleCenter, BackColor = Color.FromArgb(21, 31, 48), ForeColor = ColMuted,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            Controls.AddRange(new Control[] { lblTitle, lblVer, _lblPill });

            // Card 1: Source Folder (Drag & Drop)
            var cSrc = MakeCard(pad, 52, w, 78, AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right);
            cSrc.Controls.Add(new Label { Text = "SOURCE FOLDER  (Drag & drop a folder anywhere onto this window)", Left = 12, Top = 8, AutoSize = true, Font = new Font("Segoe UI", 7.5f, FontStyle.Bold), ForeColor = ColMuted });
            _txtSource = new TextBox { Left = 12, Top = 28, Width = w - 122, Height = 24, BackColor = ColInput, ForeColor = ColText, BorderStyle = BorderStyle.FixedSingle, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            _txtSource.TextChanged += (s, e) => TriggerPreviewScan();
            var btnBrowse = MakeBtn("Browse...", Color.FromArgb(24, 35, 54), w - 102, 26, 90, 26, OnBrowseFolder);
            btnBrowse.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _lblScan = new Label { Text = "Pick or drop a folder to see file count & tier breakdown.", Left = 12, Top = 55, AutoSize = true, ForeColor = ColMuted, Font = new Font("Segoe UI", 8f) };
            cSrc.Controls.AddRange(new Control[] { _txtSource, btnBrowse, _lblScan });

            // Card 2: Destination (Invite Code OR LAN URL+Token)
            var cDst = MakeCard(pad, 138, w, 124, AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right);
            cDst.Controls.Add(new Label { Text = "DESTINATION  —  Paste a one-time Warp Invite Code (warp://1:...) OR enter LAN URL + Token", Left = 12, Top = 8, AutoSize = true, Font = new Font("Segoe UI", 7.5f, FontStyle.Bold), ForeColor = ColMuted });
            cDst.Controls.Add(new Label { Text = "Warp Invite:", Left = 12, Top = 31, Width = 78, ForeColor = ColMuted });
            _txtInvite = new TextBox { Left = 92, Top = 28, Width = w - 106, BackColor = ColInput, ForeColor = Color.FromArgb(96, 165, 250), BorderStyle = BorderStyle.FixedSingle, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            _txtInvite.TextChanged += OnInviteChanged;
            _lblInviteStatus = new Label { Text = "Paste warp://1:... for pinned TLS 1.3 Internet P2P, or use LAN URL below.", Left = 92, Top = 53, AutoSize = true, ForeColor = ColMuted, Font = new Font("Segoe UI", 8f) };

            cDst.Controls.Add(new Label { Text = "LAN URL:", Left = 12, Top = 82, Width = 78, ForeColor = ColMuted });
            _txtServer = new TextBox { Left = 92, Top = 79, Width = 280, BackColor = ColInput, ForeColor = ColText, BorderStyle = BorderStyle.FixedSingle, Text = "http://192.168.1.50:8899" };
            cDst.Controls.Add(new Label { Text = "Token:", Left = 386, Top = 82, Width = 46, ForeColor = ColMuted });
            _txtToken = new TextBox { Left = 434, Top = 79, Width = w - 448, BackColor = ColInput, ForeColor = ColGreen, BorderStyle = BorderStyle.FixedSingle, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            cDst.Controls.AddRange(new Control[] { _txtInvite, _lblInviteStatus, _txtServer, _txtToken });

            // Card 3: Performance & Options
            var cOpt = MakeCard(pad, 270, w, 66, AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right);
            cOpt.Controls.Add(new Label { Text = "Streams:", Left = 12, Top = 12, AutoSize = true, ForeColor = ColMuted });
            _cmbStreams = new ComboBox { Left = 68, Top = 9, Width = 104, DropDownStyle = ComboBoxStyle.DropDownList, BackColor = ColInput, ForeColor = ColText };
            _cmbStreams.Items.AddRange(new object[] { "Auto (RTT)", "4", "8", "12", "16" }); _cmbStreams.SelectedIndex = 0;

            cOpt.Controls.Add(new Label { Text = "Chunk:", Left = 186, Top = 12, AutoSize = true, ForeColor = ColMuted });
            _cmbChunk = new ComboBox { Left = 232, Top = 9, Width = 76, DropDownStyle = ComboBoxStyle.DropDownList, BackColor = ColInput, ForeColor = ColText };
            _cmbChunk.Items.AddRange(new object[] { "8 MiB", "16 MiB", "32 MiB" }); _cmbChunk.SelectedIndex = 1;

            cOpt.Controls.Add(new Label { Text = "Speed Cap (Live):", Left = 322, Top = 12, AutoSize = true, ForeColor = ColMuted });
            _cmbThrottle = new ComboBox { Left = 424, Top = 9, Width = 104, DropDownStyle = ComboBoxStyle.DropDownList, BackColor = ColInput, ForeColor = ColText };
            _cmbThrottle.Items.AddRange(new object[] { "Unlimited", "50 Mbps", "100 Mbps", "250 Mbps", "500 Mbps" }); _cmbThrottle.SelectedIndex = 0;
            _cmbThrottle.SelectedIndexChanged += (s, e) => { if (_activeSender != null) _activeSender.SetMaxMbps(GetSelectedMaxMbps()); };

            _chkCompress = new CheckBox { Text = "Adaptive GZip Compression", Left = 14, Top = 39, AutoSize = true, Checked = true, ForeColor = ColText };
            _chkVerifyAfter = new CheckBox { Text = "Full SHA-256 Audit After Transfer", Left = 210, Top = 39, AutoSize = true, Checked = false, ForeColor = ColText };
            cOpt.Controls.AddRange(new Control[] { _cmbStreams, _cmbChunk, _cmbThrottle, _chkCompress, _chkVerifyAfter });

            // Action buttons row
            _btnStart = MakeBtn("▶  Start Transfer", ColGreen, pad, 346, 165, 36, OnStartClick);
            _btnPause = MakeBtn("⏸  Pause", ColAmber, pad + 175, 346, 110, 36, OnPauseClick); _btnPause.Enabled = false;
            _btnCancel = MakeBtn("■  Cancel", ColRed, pad + 295, 346, 100, 36, OnCancelClick); _btnCancel.Enabled = false;
            _btnVerify = MakeBtn("✓  Verify SHA-256 Only", Color.FromArgb(24, 35, 54), pad + 405, 346, 175, 36, OnVerifyClick);
            Controls.AddRange(new Control[] { _btnStart, _btnPause, _btnCancel, _btnVerify });

            // Card 4: Live Progress, 4 KPIs & GDI+ Sparkline
            var cLive = MakeCard(pad, 392, w, 178, AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right);
            _progBar = new ModernProgressBar { Left = 12, Top = 10, Width = w - 24, Height = 20, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            cLive.Controls.Add(_progBar);

            int kpiW = (w - 42) / 4;
            MakeKpi(cLive, 12, 38, kpiW, "LIVE SPEED", ColGreen, out _lblKpiSpeed, out _lblKpiSpeedSub, "0.0 Mbps", "0.00 MiB/s • Peak 0.0");
            MakeKpi(cLive, 12 + (kpiW + 6) * 1, 38, kpiW, "PROGRESS & ETA", ColBlue, out _lblKpiData, out _lblKpiDataSub, "0 B / 0 B", "ETA --");
            MakeKpi(cLive, 12 + (kpiW + 6) * 2, 38, kpiW, "FILES COMPLETED", ColText, out _lblKpiFiles, out _lblKpiFilesSub, "0 / 0", "Retries: 0");
            MakeKpi(cLive, 12 + (kpiW + 6) * 3, 38, kpiW, "COMPRESSION SAVED", Color.FromArgb(167, 139, 250), out _lblKpiSaved, out _lblKpiSavedSub, "0 B", "Adaptive 32 KiB Probe");

            _spark = new SparklineControl { Left = 12, Top = 104, Width = w - 24, Height = 64, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            cLive.Controls.Add(_spark);

            // Activity Log
            _txtLog = new RichTextBox {
                Left = pad, Top = 578, Width = w, Height = ClientSize.Height - 592,
                BackColor = Color.FromArgb(5, 8, 15), ForeColor = Color.FromArgb(185, 199, 218),
                Font = new Font("Consolas", 8.5f), BorderStyle = BorderStyle.FixedSingle, ReadOnly = true,
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };
            Controls.Add(_txtLog);
        }

        private void MakeKpi(Panel parent, int x, int y, int w, string title, Color accent, out Label lblVal, out Label lblSub, string v0, string s0) {
            var p = new Panel { Left = x, Top = y, Width = w, Height = 58, BackColor = ColInput };
            p.Paint += (s, e) => { using (var pen = new Pen(Color.FromArgb(30, 45, 71))) e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1); };
            p.Controls.Add(new Label { Text = title, Left = 4, Top = 4, Width = w - 8, TextAlign = ContentAlignment.MiddleCenter, Font = new Font("Segoe UI", 6.8f, FontStyle.Bold), ForeColor = ColMuted });
            lblVal = new Label { Text = v0, Left = 4, Top = 18, Width = w - 8, TextAlign = ContentAlignment.MiddleCenter, Font = new Font("Segoe UI", 11.5f, FontStyle.Bold), ForeColor = accent };
            lblSub = new Label { Text = s0, Left = 4, Top = 39, Width = w - 8, TextAlign = ContentAlignment.MiddleCenter, Font = new Font("Segoe UI", 7.3f), ForeColor = ColMuted };
            p.Controls.AddRange(new Control[] { lblVal, lblSub });
            parent.Controls.Add(p);
        }

        private void AppendLog(string msg) {
            if (InvokeRequired) { try { BeginInvoke((Action)(() => AppendLog(msg))); } catch { } return; }
            _txtLog.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg + "\r\n");
            _txtLog.SelectionStart = _txtLog.TextLength;
            _txtLog.ScrollToCaret();
        }

        private void OnFolderDrop(object sender, DragEventArgs e) {
            var paths = (string[])e.Data.GetData(DataFormats.FileDrop);
            if (paths != null && paths.Length > 0) {
                string p = Directory.Exists(paths[0]) ? paths[0] : Path.GetDirectoryName(paths[0]);
                if (!string.IsNullOrEmpty(p)) _txtSource.Text = p;
            }
        }

        private void OnBrowseFolder(object sender, EventArgs e) {
            using (var dlg = new FolderBrowserDialog()) {
                dlg.Description = "Select folder to transfer with WarpLane";
                if (Directory.Exists(_txtSource.Text)) dlg.SelectedPath = _txtSource.Text;
                if (dlg.ShowDialog() == DialogResult.OK) _txtSource.Text = dlg.SelectedPath;
            }
        }

        private void TriggerPreviewScan() {
            string path = _txtSource.Text.Trim().Trim('"');
            if (!Directory.Exists(path)) { _lblScan.Text = "Folder does not exist yet."; _lblScan.ForeColor = ColMuted; return; }
            _lblScan.Text = "Scanning folder...";
            ThreadPool.QueueUserWorkItem(_ => {
                try {
                    List<string> ed; int sc, mc, lc; long tb;
                    var fl = TurboSender.ScanDirectory(path, out ed, out sc, out mc, out lc, out tb);
                    string summary = string.Format("Ready: {0:N0} files ({1})  •  Small: {2:N0} | Med: {3:N0} | Large: {4:N0}", fl.Count, TurboSender.FormatBytes(tb), sc, mc, lc);
                    BeginInvoke((Action)(() => { _lblScan.Text = summary; _lblScan.ForeColor = ColGreen; }));
                } catch { }
            });
        }

        private void OnInviteChanged(object sender, EventArgs e) {
            string txt = _txtInvite.Text.Trim();
            if (string.IsNullOrEmpty(txt)) {
                _lblInviteStatus.Text = "Paste warp://1:... for pinned TLS 1.3 Internet P2P, or use LAN URL below.";
                _lblInviteStatus.ForeColor = ColMuted;
                return;
            }
            try {
                var inv = InviteInfo.Parse(txt);
                _lblInviteStatus.Text = string.Format("✓ Valid TLS 1.3 Pinned P2P Invite  •  {0}:{1}  •  Pin {2}...", inv.Host, inv.Port, inv.CertFingerprint.Substring(0, 14));
                _lblInviteStatus.ForeColor = ColGreen;
            } catch (Exception ex) {
                _lblInviteStatus.Text = "✕ " + ex.Message;
                _lblInviteStatus.ForeColor = Color.FromArgb(248, 113, 113);
            }
        }

        private double GetSelectedMaxMbps() {
            string s = Convert.ToString(_cmbThrottle.SelectedItem ?? "Unlimited");
            if (s.StartsWith("50 ")) return 50;
            if (s.StartsWith("100 ")) return 100;
            if (s.StartsWith("250 ")) return 250;
            if (s.StartsWith("500 ")) return 500;
            return 0;
        }

        private int GetSelectedStreams() {
            string s = Convert.ToString(_cmbStreams.SelectedItem ?? "Auto");
            int n; return int.TryParse(s, out n) ? n : 0;
        }

        private int GetSelectedChunkMB() {
            string s = Convert.ToString(_cmbChunk.SelectedItem ?? "16 MiB");
            if (s.StartsWith("8")) return 8;
            if (s.StartsWith("32")) return 32;
            return 16;
        }

        private void SetRunningUi(bool running, string pillText, Color pillFg) {
            if (InvokeRequired) { BeginInvoke((Action)(() => SetRunningUi(running, pillText, pillFg))); return; }
            _btnStart.Enabled = !running;
            _btnVerify.Enabled = !running;
            _btnPause.Enabled = running;
            _btnCancel.Enabled = running;
            _btnPause.Text = "⏸  Pause";
            _lblPill.Text = pillText;
            _lblPill.ForeColor = pillFg;
        }

        private void RunJob(bool verifyOnly) {
            string src = _txtSource.Text.Trim().Trim('"');
            if (!Directory.Exists(src)) { MessageBox.Show("Please select a valid source folder first.", "WarpLane Sender", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }

            string server, token, certPin = "";
            string invTxt = _txtInvite.Text.Trim();
            if (!string.IsNullOrEmpty(invTxt)) {
                try {
                    var inv = InviteInfo.Parse(invTxt);
                    server = inv.BaseUrl; token = inv.Token; certPin = inv.CertFingerprint;
                } catch (Exception ex) {
                    MessageBox.Show("Invalid Warp Invite Code:\n" + ex.Message, "WarpLane Sender", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
            } else {
                server = _txtServer.Text.Trim();
                token = _txtToken.Text.Trim();
                if (string.IsNullOrEmpty(server) || string.IsNullOrEmpty(token)) {
                    MessageBox.Show("Paste a Warp Invite Code OR enter LAN Server URL and Token.", "WarpLane Sender", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
            }

            int streams = GetSelectedStreams();
            int chunkMB = GetSelectedChunkMB();
            double maxMbps = GetSelectedMaxMbps();
            bool compress = _chkCompress.Checked;
            bool verifyAfter = _chkVerifyAfter.Checked;

            _spark.Reset();
            _progBar.Percent = 0;
            SetRunningUi(true, verifyOnly ? "● AUDITING" : "● SENDING", ColGreen);

            _activeSender = new TurboSender(src, server, token, streams, chunkMB, compress, certPin, maxMbps);
            _activeSender.OnLog = AppendLog;
            _activeSender.OnProgress = snap => {
                try {
                    BeginInvoke((Action)(() => {
                        _progBar.Percent = snap.Pct;
                        _lblKpiSpeed.Text = string.Format("{0:0.0} Mbps", snap.InstMbps);
                        _lblKpiSpeedSub.Text = string.Format("{0:0.00} MiB/s • Peak {1:0.0}", snap.InstMiBs, snap.PeakMbps);
                        if (snap.TotalBytes > 0) {
                            _lblKpiData.Text = TurboSender.FormatBytes(snap.DoneBytes) + " / " + TurboSender.FormatBytes(snap.TotalBytes);
                            _lblKpiDataSub.Text = "ETA " + TurboSender.FormatEta(snap.EtaSeconds);
                        }
                        _lblKpiFiles.Text = string.Format("{0:N0} / {1:N0}", snap.CompletedFiles, snap.TotalFiles);
                        _lblKpiFilesSub.Text = "Retries: " + snap.Retries;
                        _lblKpiSaved.Text = TurboSender.FormatBytes(snap.SavedBytes);
                        _spark.Push(snap.InstMbps);
                    }));
                } catch { }
            };

            _workerThread = new Thread(() => {
                int rc = 0;
                try {
                    if (verifyOnly) rc = _activeSender.RunVerifyOnly();
                    else {
                        rc = _activeSender.RunTransfer();
                        if (rc == 0 && verifyAfter) rc = _activeSender.RunVerifyOnly();
                    }
                } catch (Exception ex) {
                    AppendLog("ERROR: " + ex.Message);
                    rc = 2;
                } finally {
                    _activeSender = null;
                    string pill = rc == 0 ? "● COMPLETE" : (rc == 3 ? "● CANCELLED" : "● ERROR");
                    Color col = rc == 0 ? ColGreen : (rc == 3 ? ColAmber : Color.FromArgb(248, 113, 113));
                    SetRunningUi(false, pill, col);
                }
            });
            _workerThread.IsBackground = true;
            _workerThread.Start();
        }

        private void OnStartClick(object sender, EventArgs e) { RunJob(false); }
        private void OnVerifyClick(object sender, EventArgs e) { RunJob(true); }
        private void OnPauseClick(object sender, EventArgs e) {
            if (_activeSender == null) return;
            bool next = !_activeSender.IsPaused;
            _activeSender.SetPaused(next);
            _btnPause.Text = next ? "▶  Resume" : "⏸  Pause";
            _lblPill.Text = next ? "● PAUSED" : "● SENDING";
            _lblPill.ForeColor = next ? ColAmber : ColGreen;
            AppendLog(next ? "Transfer PAUSED — click Resume anytime." : "Transfer RESUMED!");
        }
        private void OnCancelClick(object sender, EventArgs e) {
            if (_activeSender != null) { _activeSender.Cancel(); AppendLog("Cancelling transfer..."); }
        }
    }

    internal static class Program {
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetConsoleWindow();
        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        private static void PrintUsage() {
            Console.WriteLine("WarpLane Native Sender v1.2.0");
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
            Console.WriteLine("  -t, --token <token>    Access token (not needed with --invite)");
            Console.WriteLine("      --cert-pin <hex>   Optional 64-hex SHA-256 TLS cert pin");
            Console.WriteLine("  -n, --streams <int>    Parallel streams (0 = Auto RTT-tuned)");
            Console.WriteLine("  -c, --chunk-mb <int>   Large-file chunk size in MiB (default: 16)");
            Console.WriteLine("      --max-mbps <num>   Optional upload speed cap in Mbps (0 = unlimited)");
            Console.WriteLine("      --no-compress      Disable adaptive GZip compression");
            Console.WriteLine("      --verify-only      Audit SHA-256 hashes without transferring");
            Console.WriteLine("      --verify-after     Run full SHA-256 audit immediately after transfer");
            Console.WriteLine("      --gui              Launch Native Dark-Mode Desktop GUI (default when double-clicked)");
            Console.WriteLine("  -h, --help             Show this help message");
        }

        [STAThread]
        public static int Main(string[] args) {
            bool launchGui = (args.Length == 0);
            for (int i = 0; i < args.Length; i++) {
                if (args[i] == "--gui") { launchGui = true; break; }
            }

            if (launchGui) {
                try {
                    IntPtr hwnd = GetConsoleWindow();
                    if (hwnd != IntPtr.Zero) ShowWindow(hwnd, 0); // Hide black console window
                } catch { }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new SenderForm());
                return 0;
            }

            string source = "", invite = "", server = "", token = "", certPin = "";
            int streams = -1, chunkMB = 16;
            double maxMbps = 0;
            bool noCompress = false, verifyOnly = false, verifyAfter = false;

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
                else if (a == "--max-mbps" && i + 1 < args.Length) double.TryParse(args[++i], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out maxMbps);
                else if (a == "--no-compress") noCompress = true;
                else if (a == "--verify-only") verifyOnly = true;
                else if (a == "--verify-after") verifyAfter = true;
                else if (!a.StartsWith("-") && string.IsNullOrEmpty(source)) source = a;
            }

            if (!string.IsNullOrEmpty(invite)) {
                try {
                    var inv = InviteInfo.Parse(invite);
                    server = inv.BaseUrl; token = inv.Token; certPin = inv.CertFingerprint;
                    if (streams < 0) streams = 0;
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

            try {
                var sender = new TurboSender(source, server, token, streams, chunkMB, !noCompress, certPin, maxMbps);
                if (verifyOnly) return sender.RunVerifyOnly();
                int rc = sender.RunTransfer();
                if (rc == 0 && verifyAfter) rc = sender.RunVerifyOnly();
                return rc;
            } catch (Exception ex) {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                return 2;
            }
        }
    }
}
