using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Enumeration;
using Windows.Devices.WiFiDirect;
using Windows.Storage.Streams;
using Buffer = System.Buffer;

namespace FuseOS.Win;

internal static class WinInput
{
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, INPUT[] inputs, int size);

    [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public InputUnion U; }
    [StructLayout(LayoutKind.Explicit)] struct InputUnion { [FieldOffset(0)] public MOUSEINPUT mi; }
    [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr extra; }

    public static void Init() { try { SetProcessDPIAware(); } catch { } }

    public static void Move(ushort nx, ushort ny) => Emit(nx, ny, 0x8001, 0);
    public static void Button(byte btn, bool down, ushort nx, ushort ny)
    {
        uint flag = btn == 2 ? (down ? 0x0008U : 0x0010U) : (down ? 0x0002U : 0x0004U);
        Emit(nx, ny, 0x8001 | flag, 0);
    }
    public static void Scroll(short dy) => Emit(0, 0, 0x0800, (uint)(dy * 120));

    private static void Emit(int dx, int dy, uint flags, uint data)
    {
        var arr = new[] { new INPUT { type = 0, U = new InputUnion { mi = new MOUSEINPUT { dx = dx, dy = dy, dwFlags = flags, mouseData = data } } } };
        SendInput(1, arr, Marshal.SizeOf<INPUT>());
    }
}

internal sealed class FuseWindowsApp
{
    private readonly string _pairPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".fuseos_v3_pair.json");
    private byte[]? _psk;
    private string _pairedName = "";

    private BluetoothLEAdvertisementWatcher? _watcher;
    private BluetoothLEDevice? _bleDev;
    private GattCharacteristic? _rxChar;
    private GattCharacteristic? _txChar;
    private readonly BleReassembler _bleReasm = new();
    private int _bleChunkLen = 180;
    private bool _bleConnected;
    private bool _ptaPaused;

    private ECDiffieHellman? _pairPriv, _authPriv;
    private string _pairPub = "", _pairRemotePub = "", _pairRemoteName = "", _authPub = "";
    private byte[]? _pairShared, _authNonce, _sesKey, _cid;
    private TransportCryptoState? _bleCrypto, _udpCrypto;
    private bool _authenticated;

    private WiFiDirectDevice? _wfdDev;
    private WiFiDirectAdvertisementPublisher? _wfdPub;
    private WiFiDirectConnectionListener? _wfdListener;
    private UdpClient? _udp;
    private IPEndPoint? _udpPeer;
    private bool _wfdActive;
    private readonly FuseLedbat _ledbat = new();
    private uint _fecBlockSeq;
    private readonly Dictionary<string, (byte[] idBytes, List<(long offset, int length, byte[] hash, byte[] bytes)> chunks)> _pendingOffers = new();

    private Process? _ffmpegProc;
    private bool _streaming;
    private uint _frameId;

    public async Task RunAsync()
    {
        WinInput.Init();
        LoadPair();
        Console.WriteLine($"[FuseOS v3] Realtek RTL8821CE Pure-Radio Engine | Paired: {(_psk != null ? _pairedName : "No")}");
        Console.WriteLine("[Commands] yes | clip <text> | wfd | stream on | stream off | send <path> | wfd off | unpair | quit");

        StartBleWatcher();
        _ = Task.Run(ConsoleLoop);
        await Task.Delay(Timeout.Infinite);
    }

    private void LoadPair()
    {
        if (!File.Exists(_pairPath)) return;
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(_pairPath));
            _psk = FuseCrypto.B64uDec(doc.RootElement.GetProperty("psk").GetString()!);
            _pairedName = doc.RootElement.GetProperty("name").GetString() ?? "Android";
        }
        catch { }
    }

    private void SavePair(byte[] psk, string name)
    {
        _psk = psk; _pairedName = name;
        File.WriteAllText(_pairPath, JsonSerializer.Serialize(new { psk = FuseCrypto.B64uEnc(psk), name }));
    }

    // Read-only active 5 GHz non-DFS channel query (NEVER sends data over or modifies normal Wi-Fi!).
    private static int GetReadOnlySccFreqMhz()
    {
        try
        {
            var p = Process.Start(new ProcessStartInfo("netsh", "wlan show interfaces") { RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true });
            var text = p?.StandardOutput.ReadToEnd() ?? "";
            p?.WaitForExit(2000);
            var m = Regex.Match(text, @"Channel\s*:\s*(\d+)");
            if (m.Success && int.TryParse(m.Groups[1].Value, out int ch))
            {
                int freq = ch switch { 36 => 5180, 40 => 5200, 44 => 5220, 48 => 5240, 149 => 5745, 153 => 5765, 157 => 5785, 161 => 5805, _ => 0 };
                if (freq > 0) return freq;
            }
        }
        catch { }
        return 5180; // Default non-DFS Ch 36 (keeps 2.4 GHz clean for RTL8821CE BT 4.2!)
    }

    private void StartBleWatcher()
    {
        if (_ptaPaused) return;
        _watcher?.Stop();
        _watcher = new BluetoothLEAdvertisementWatcher { ScanningMode = BluetoothLEScanningMode.Active }; // Required for ScanResponse HMAC tag!
        _watcher.Received += OnBleAdv;
        _watcher.Start();
        Console.WriteLine("[BLE] Active scan started (BT 4.2 RTL8821CE compatible)...");
    }

    private void OnBleAdv(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
    {
        if (_bleConnected || _ptaPaused) return;
        var hasSvc = args.Advertisement.ServiceUuids.Any(u => u == FuseProtocol.ServiceUuid);
        var mData = args.Advertisement.ManufacturerData.FirstOrDefault(m => m.CompanyId == FuseProtocol.ManufId);
        if (!hasSvc && mData == null) return;

        byte[] tag = mData?.Data.ToArray() ?? [];
        bool matchPaired = _psk != null && FuseCrypto.MatchesBleTag(_psk, tag);
        bool matchUnpaired = _psk == null && (tag.SequenceEqual(FuseProtocol.UnpairedTag) || hasSvc);
        if (!matchPaired && !matchUnpaired) return;

        _watcher?.Stop();
        _ = ConnectBleAsync(args.BluetoothAddress, matchPaired);
    }

    private async Task ConnectBleAsync(ulong btAddr, bool isPaired)
    {
        try
        {
            Console.WriteLine($"[BLE] Connecting to {btAddr:X}...");
            _bleDev = await BluetoothLEDevice.FromBluetoothAddressAsync(btAddr);
            if (_bleDev == null) { StartBleWatcher(); return; }

            try
            {
                using var gattSes = await GattSession.FromDeviceIdAsync(_bleDev.BluetoothDeviceId);
                _bleChunkLen = Math.Clamp(gattSes.MaxPduSize - 5, 18, 240);
            }
            catch { _bleChunkLen = 18; }

            var svcs = await _bleDev.GetGattServicesForUuidAsync(FuseProtocol.ServiceUuid, BluetoothCacheMode.Uncached);
            if (svcs.Status != GattCommunicationStatus.Success || svcs.Services.Count == 0) { StartBleWatcher(); return; }
            var svc = svcs.Services[0];

            var rxRes = await svc.GetCharacteristicsForUuidAsync(FuseProtocol.CharRxUuid, BluetoothCacheMode.Uncached);
            var txRes = await svc.GetCharacteristicsForUuidAsync(FuseProtocol.CharTxUuid, BluetoothCacheMode.Uncached);
            _rxChar = rxRes.Characteristics.FirstOrDefault();
            _txChar = txRes.Characteristics.FirstOrDefault();
            if (_rxChar == null || _txChar == null) { StartBleWatcher(); return; }

            _txChar.ValueChanged += (_, ev) =>
            {
                var full = _bleReasm.Feed(ev.CharacteristicValue.ToArray());
                if (full != null && full.Length > 0) HandleBleMessage(full[0], full[1..]);
            };
            await _txChar.WriteClientCharacteristicConfigurationDescriptorAsync(GattClientCharacteristicConfigurationDescriptorValue.Notify);

            _bleDev.ConnectionStatusChanged += (d, _) =>
            {
                if (d.ConnectionStatus == BluetoothConnectionStatus.Disconnected)
                {
                    _bleConnected = false; _authenticated = false;
                    Console.WriteLine("[BLE] Disconnected.");
                    if (!_wfdActive) StartBleWatcher();
                }
            };
            _bleConnected = true;
            Console.WriteLine($"[BLE] Linked (chunk={_bleChunkLen}B).");
            if (isPaired) await SendAuthInitAsync();
            else await SendPairInitAsync();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[BLE] Error: {ex.Message}");
            StartBleWatcher();
        }
    }

    private async Task SendBleAsync(byte kind, byte[] body)
    {
        if (_rxChar == null || !_bleConnected) return;
        var wrapped = new byte[1 + body.Length]; wrapped[0] = kind; Buffer.BlockCopy(body, 0, wrapped, 1, body.Length);
        foreach (var part in BleChunker.Split(wrapped, _bleChunkLen))
        {
            var r = await _rxChar.WriteValueWithResultAsync(part.AsBuffer(), GattWriteOption.WriteWithoutResponse);
            if (r.Status != GattCommunicationStatus.Success)
                await _rxChar.WriteValueWithResultAsync(part.AsBuffer(), GattWriteOption.WriteWithResponse);
        }
    }

    private Task SendBleJsonAsync(object obj) =>
        SendBleAsync(FuseProtocol.BleKindHandshake, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj)));

    private async Task SendPairInitAsync()
    {
        (_pairPriv, _pairPub) = FuseCrypto.GenP256();
        await SendBleJsonAsync(new { kind = "pair:init", pub = _pairPub, name = Environment.MachineName });
    }

    private async Task SendAuthInitAsync()
    {
        (_authPriv, _authPub) = FuseCrypto.GenP256();
        _authNonce = FuseCrypto.RandBytes(16);
        _cid = FuseCrypto.RandBytes(8);
        var cidHex = Convert.ToHexString(_cid).ToLowerInvariant();
        var nB64 = FuseCrypto.B64uEnc(_authNonce);
        var tag = FuseCrypto.HmacSha256(_psk!, Encoding.UTF8.GetBytes($"ai|{_authPub}|{nB64}|{cidHex}"));
        await SendBleJsonAsync(new { kind = "auth:init", pub = _authPub, nonce = nB64, cid = cidHex, tag = FuseCrypto.B64uEnc(tag) });
    }

    private void HandleBleMessage(byte kind, byte[] body)
    {
        if (kind == FuseProtocol.BleKindHandshake)
        {
            using var doc = JsonDocument.Parse(body);
            _ = HandleHandshakeAsync(doc.RootElement.Clone());
        }
        else if (kind == FuseProtocol.BleKindFrame && _bleCrypto != null)
        {
            var opened = _bleCrypto.Open(body);
            if (opened.HasValue) HandleLane(opened.Value.Lane, opened.Value.Payload);
        }
    }

    private async Task HandleHandshakeAsync(JsonElement msg)
    {
        var k = msg.GetProperty("kind").GetString();
        if (k == "pair:ack" && _pairPriv != null)
        {
            _pairRemotePub = msg.GetProperty("pub").GetString()!;
            _pairRemoteName = msg.GetProperty("name").GetString() ?? "Android";
            _pairShared = FuseCrypto.EcdhSharedX32(_pairPriv, _pairRemotePub);
            Console.WriteLine($"\n=== PAIR: {_pairRemoteName} | VERIFY 6-DIGIT SAS: {FuseCrypto.ComputeSas6Digit(_pairPub, _pairRemotePub)} ===");
            Console.WriteLine("Tap Approve on Android and type 'yes' here:");
        }
        else if (k == "pair:approved")
        {
            Console.WriteLine("[PAIR] Android user approved! Type 'yes' to confirm trust.");
        }
        else if (k == "auth:ack" && _psk != null && _authPriv != null && _authNonce != null && _cid != null)
        {
            var remPub = msg.GetProperty("pub").GetString()!;
            var remNonceB64 = msg.GetProperty("nonce").GetString()!;
            var cidHex = Convert.ToHexString(_cid).ToLowerInvariant();
            var exp = FuseCrypto.HmacSha256(_psk, Encoding.UTF8.GetBytes($"aa|{remPub}|{remNonceB64}|{FuseCrypto.B64uEnc(_authNonce)}|{cidHex}"));
            if (!CryptographicOperations.FixedTimeEquals(exp, FuseCrypto.B64uDec(msg.GetProperty("tag").GetString()!))) return;
            var sharedX = FuseCrypto.EcdhSharedX32(_authPriv, remPub);
            _sesKey = FuseCrypto.DeriveSessionKey(sharedX, _psk, _authNonce, FuseCrypto.B64uDec(remNonceB64), _cid);
            _bleCrypto = new TransportCryptoState(_sesKey, _cid, FuseProtocol.TransportBle);
            _udpCrypto = new TransportCryptoState(_sesKey, _cid, FuseProtocol.TransportUdpWfd);
            _authenticated = true;
            Console.WriteLine($"[FuseOS] ★ AUTO-FUSED over invisible BLE with '{_pairedName}'! (Normal Wi-Fi untouched)");
        }
    }

    // --- True Concurrent WinRT Wi-Fi Direct (Zero Router, Zero Primary Wi-Fi Disconnect!) ---
    private async Task StartConcurrentWfdAsync()
    {
        if (!_authenticated) { Console.WriteLine("[WFD] Connect BLE first."); return; }
        int freq = GetReadOnlySccFreqMhz();
        Console.WriteLine($"[WFD] Requesting Android non-DFS 5 GHz concurrent group ({freq} MHz SCC)...");
        await SendCtrlAsync(new { kind = "wfd:req", freqMhz = freq, udpPort = FuseProtocol.UdpDataPort });
    }

    private async Task ConnectWinRtWfdAsync(string groupName, string mac, int udpPort)
    {
        try
        {
            string sel = WiFiDirectDevice.GetDeviceSelector(WiFiDirectDeviceSelectorType.AssociationEndpoint);
            var list = await DeviceInformation.FindAllAsync(sel);
            var target = list.FirstOrDefault(d =>
                (!string.IsNullOrEmpty(mac) && d.Id.Contains(mac, StringComparison.OrdinalIgnoreCase)) ||
                d.Name.Contains(groupName, StringComparison.OrdinalIgnoreCase) ||
                d.Name.Contains("DIRECT-FS-", StringComparison.OrdinalIgnoreCase));

            if (target != null)
            {
                var cp = new WiFiDirectConnectionParameters { GroupOwnerIntent = 0 };
                cp.PreferenceOrderedConfigurationMethods.Add(WiFiDirectConfigurationMethod.PushButton);
                _wfdDev = await WiFiDirectDevice.FromIdAsync(target.Id, cp);
                var pair = _wfdDev.GetConnectionEndpointPairs().FirstOrDefault();
                if (pair != null)
                {
                    BindUdpAndChallenge(pair.LocalHostName.CanonicalName, pair.RemoteHostName.CanonicalName, udpPort);
                    return;
                }
            }
            Console.WriteLine("[WFD] Endpoint lookup empty on RTL8821CE — falling back to Windows Autonomous GO...");
            await StartWindowsAutonomousGoFallbackAsync();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WFD] WinRT client connect failed ({ex.Message}) — switching to Windows Autonomous GO...");
            await StartWindowsAutonomousGoFallbackAsync();
        }
    }

    private async Task StartWindowsAutonomousGoFallbackAsync()
    {
        _wfdPub = new WiFiDirectAdvertisementPublisher();
        _wfdPub.Advertisement.IsAutonomousGroupOwnerEnabled = true;
        _wfdPub.Advertisement.ListenStateDiscoverability = WiFiDirectAdvertisementListenStateDiscoverability.Intensive;
        _wfdPub.Advertisement.LegacySettings.IsEnabled = true;
        var suffix = Convert.ToHexString(FuseCrypto.RandBytes(2));
        var pass = FuseCrypto.B64uEnc(FuseCrypto.RandBytes(12));
        _wfdPub.Advertisement.LegacySettings.Ssid = $"DIRECT-FS-{suffix}";
        _wfdPub.Advertisement.LegacySettings.Passphrase.Password = pass;

        _wfdListener = new WiFiDirectConnectionListener();
        _wfdListener.ConnectionRequested += async (_, e) =>
        {
            var req = e.GetConnectionRequest();
            _wfdDev = await WiFiDirectDevice.FromIdAsync(req.DeviceInformation.Id);
            var pair = _wfdDev.GetConnectionEndpointPairs().FirstOrDefault();
            if (pair != null) BindUdpAndChallenge(pair.LocalHostName.CanonicalName, pair.RemoteHostName.CanonicalName, FuseProtocol.UdpDataPort);
        };
        _wfdPub.Start();
        await SendCtrlAsync(new { kind = "wfd:connect_to_win", ssid = _wfdPub.Advertisement.LegacySettings.Ssid, pass, udpPort = FuseProtocol.UdpDataPort });
    }

    private void BindUdpAndChallenge(string localIp, string remoteIp, int remotePort)
    {
        _udp?.Dispose();
        _udp = new UdpClient(new IPEndPoint(IPAddress.Parse(localIp), FuseProtocol.UdpDataPort));
        _udp.Client.SendBufferSize = 1024 * 1024;
        _udp.Client.ReceiveBufferSize = 1024 * 1024;
        _udpPeer = new IPEndPoint(IPAddress.Parse(remoteIp), remotePort);
        _ = Task.Run(UdpRxLoopAsync);

        var tok = FuseCrypto.RandBytes(8);
        var chall = new byte[9]; chall[0] = 0x10; Buffer.BlockCopy(tok, 0, chall, 1, 8);
        SendUdpRaw(FuseProtocol.LanePath, chall);
        Console.WriteLine($"[WFD] ★ Virtual Adapter bound {localIp} -> {remoteIp}:{remotePort} (Normal Wi-Fi untouched!)");
    }

    private async Task UdpRxLoopAsync()
    {
        while (_udp != null)
        {
            try
            {
                var res = await _udp.ReceiveAsync();
                if (_udpCrypto == null) continue;
                var opened = _udpCrypto.Open(res.Buffer);
                if (!opened.HasValue) continue;
                var f = opened.Value;
                if (f.Lane == FuseProtocol.LanePath && f.Payload.Length == 9)
                {
                    if (f.Payload[0] == 0x10)
                    {
                        var resp = new byte[9]; resp[0] = 0x11; Buffer.BlockCopy(f.Payload, 1, resp, 1, 8);
                        SendUdpRaw(FuseProtocol.LanePath, resp);
                    }
                    else if (f.Payload[0] == 0x11 && !_wfdActive)
                    {
                        _wfdActive = true;
                        _ptaPaused = true;
                        _watcher?.Stop(); // RTL8821CE PTA coexistence: quiet BLE while 5 GHz WFD screams!
                        Console.WriteLine("[WFD] ★ CONCURRENT 5 GHz UDP+FEC VALIDATED! (BLE paused for RTL8821CE antenna purity)");
                    }
                }
                else if (f.Lane == FuseProtocol.LaneAck && f.Payload.Length == 12)
                {
                    uint echoTx = BinaryPrimitives.ReadUInt32BigEndian(f.Payload.AsSpan(0, 4));
                    uint remRx = BinaryPrimitives.ReadUInt32BigEndian(f.Payload.AsSpan(4, 4));
                    int acked = BinaryPrimitives.ReadInt32BigEndian(f.Payload.AsSpan(8, 4));
                    _ledbat.OnAck(acked, remRx, echoTx);
                }
                else HandleLane(f.Lane, f.Payload);
            }
            catch { break; }
        }
    }

    private void SendUdpRaw(byte lane, byte[] payload)
    {
        if (_udp == null || _udpPeer == null || _udpCrypto == null) return;
        var sealedFrame = _udpCrypto.Seal(lane, payload);
        _udp.Send(sealedFrame, sealedFrame.Length, _udpPeer);
    }

    private void SendUdpFec(byte lane, byte[] innerPlain)
    {
        if (!_wfdActive) return;
        var wrapped = new byte[1 + innerPlain.Length];
        wrapped[0] = lane;
        Buffer.BlockCopy(innerPlain, 0, wrapped, 1, innerPlain.Length);

        int maxItem = FuseProtocol.UdpMtuPayload - 20;
        var parts = new List<byte[]>();
        for (int o = 0; o < wrapped.Length; o += maxItem)
        {
            int len = Math.Min(maxItem, wrapped.Length - o);
            parts.Add(wrapped[o..(o + len)]);
        }
        int maxLen = parts.Max(p => p.Length + 2);
        var padded = parts.Select(p =>
        {
            var b = new byte[maxLen];
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(0, 2), (ushort)p.Length);
            Buffer.BlockCopy(p, 0, b, 2, p.Length);
            return b;
        }).ToList();

        int r = _ledbat.RecommendedParity(padded.Count);
        var enc = FuseFec.EncodeBlock(padded, r);
        uint bid = ++_fecBlockSeq;
        for (int i = 0; i < enc.Count; i++)
        {
            var wire = FuseFec.PackShard(bid, padded.Count, r, i, i < parts.Count ? parts[i].Length + 2 : 0, enc[i]);
            SendUdpRaw(lane, wire);
            _ledbat.OnSend(wire.Length);
        }
    }

    private async Task SendCtrlAsync(object obj)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj));
        if (_wfdActive) SendUdpRaw(FuseProtocol.LaneCtrl, bytes);
        else if (_bleCrypto != null) await SendBleAsync(FuseProtocol.BleKindFrame, _bleCrypto.Seal(FuseProtocol.LaneCtrl, bytes));
    }

    private void HandleLane(byte lane, byte[] p)
    {
        if (lane == FuseProtocol.LaneReflex && p.Length >= 3)
        {
            byte op = p[0];
            if (op == 0x01 && p.Length >= 5) WinInput.Move(BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(1, 2)), BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(3, 2)));
            else if (op == 0x02 && p.Length >= 7) WinInput.Button(p[1], p[2] == 1, BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(3, 2)), BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(5, 2)));
            else if (op == 0x03) WinInput.Scroll(BinaryPrimitives.ReadInt16BigEndian(p.AsSpan(1, 2)));
        }
        else if (lane == FuseProtocol.LaneCtrl)
        {
            using var doc = JsonDocument.Parse(p);
            var root = doc.RootElement;
            var k = root.GetProperty("kind").GetString();
            if (k == "clip") Console.WriteLine($"[CLIP <- Android] {root.GetProperty("text").GetString()}");
            else if (k == "wfd:ready") _ = ConnectWinRtWfdAsync(root.GetProperty("name").GetString()!, root.GetProperty("mac").GetString() ?? "", root.GetProperty("udpPort").GetInt32());
            else if (k == "screen:start") StartH264Stream();
            else if (k == "screen:stop" || k == "wfd:stop") StopH264Stream();
            else if (k == "media:idr") Console.WriteLine("[VIDEO] IDR requested by decoder");
            else if (k == "file:need") _ = SendNeededChunksAsync(root.GetProperty("id").GetString()!, root.GetProperty("indices").EnumerateArray().Select(x => x.GetInt32()).ToList());
            else if (k == "file:verified") Console.WriteLine($"[FILE] Verified: {root.GetProperty("verified").GetBoolean()}");
        }
    }

    private async Task SendFileFastCdcAsync(string path)
    {
        if (!File.Exists(path)) { Console.WriteLine("[FILE] Not found."); return; }
        if (!_wfdActive) { Console.WriteLine("[FILE] Run 'wfd' first for 5 GHz UDP+FEC."); return; }
        var (root, chunks) = FuseFastCdc.ChunkFile(path);
        var id = Convert.ToHexString(FuseCrypto.RandBytes(6)).ToLowerInvariant();
        _pendingOffers[id] = (Encoding.ASCII.GetBytes(id), chunks);
        await SendCtrlAsync(new
        {
            kind = "file:manifest",
            id,
            name = Path.GetFileName(path),
            root = Convert.ToHexString(root).ToLowerInvariant(),
            leaves = chunks.Select(c => Convert.ToHexString(c.hash).ToLowerInvariant()).ToArray(),
            offsets = chunks.Select(c => c.offset).ToArray(),
            lengths = chunks.Select(c => c.length).ToArray()
        });
        Console.WriteLine($"[FILE] FastCDC manifest sent ({chunks.Count} chunks). Waiting for delta mask...");
    }

    private async Task SendNeededChunksAsync(string id, List<int> indices)
    {
        if (!_pendingOffers.TryGetValue(id, out var offer)) return;
        Console.WriteLine($"[FILE] Sending {indices.Count}/{offer.chunks.Count} missing Merkle leaves via UDP+FEC...");
        foreach (int idx in indices)
        {
            var c = offer.chunks[idx];
            while (!_ledbat.CanSend(c.bytes.Length)) await Task.Delay(2);
            var pkt = new byte[1 + offer.idBytes.Length + 4 + c.bytes.Length];
            pkt[0] = (byte)offer.idBytes.Length;
            Buffer.BlockCopy(offer.idBytes, 0, pkt, 1, offer.idBytes.Length);
            BinaryPrimitives.WriteInt32BigEndian(pkt.AsSpan(1 + offer.idBytes.Length, 4), idx);
            Buffer.BlockCopy(c.bytes, 0, pkt, 1 + offer.idBytes.Length + 4, c.bytes.Length);
            SendUdpFec(FuseProtocol.LaneBulk, pkt);
        }
        _pendingOffers.Remove(id);
    }

    // Hardware MediaFoundation H.264 Annex-B streamer (built into Windows 10/11, zero B-frames!).
    private void StartH264Stream()
    {
        if (_streaming || !_wfdActive) return;
        _streaming = true;
        _ = Task.Run(() =>
        {
            try
            {
                _ffmpegProc = Process.Start(new ProcessStartInfo("ffmpeg",
                    "-loglevel quiet -f gdigrab -framerate 60 -i desktop -vf scale=1280:-2 -c:v h264_mf -b:v 8M -g 60 -bf 0 -f h264 -")
                { RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true });
                var stdout = _ffmpegProc!.StandardOutput.BaseStream;
                var buf = new byte[65536];
                var acc = new MemoryStream();
                while (_streaming)
                {
                    int n = stdout.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    acc.Write(buf, 0, n);
                    var bytes = acc.ToArray();
                    int start = FindStartCode(bytes, 0);
                    if (start < 0) continue;
                    int next = FindStartCode(bytes, start + 3);
                    while (next >= 0)
                    {
                        EmitNal(bytes[start..next]);
                        start = next;
                        next = FindStartCode(bytes, start + 3);
                    }
                    acc = new MemoryStream();
                    acc.Write(bytes, start, bytes.Length - start);
                }
            }
            catch (Exception ex) { Console.WriteLine($"[VIDEO] Needs ffmpeg on PATH ({ex.Message})"); }
            finally { _streaming = false; }
        });
        Console.WriteLine("[VIDEO] Hardware MediaFoundation H.264 stream started (Lane 2 UDP+FEC).");
    }

    private void EmitNal(byte[] nal)
    {
        if (nal.Length < 5) return;
        int off = nal[2] == 1 ? 3 : 4;
        int nalType = nal[off] & 0x1F;
        byte flags = (byte)((nalType == 5 ? 0x01 : 0) | ((nalType is 7 or 8) ? 0x04 : 0));
        uint fid = ++_frameId;
        const int sliceSize = 1040;
        int total = (nal.Length + sliceSize - 1) / sliceSize;
        for (int i = 0; i < total; i++)
        {
            int s = i * sliceSize, len = Math.Min(sliceSize, nal.Length - s);
            var pkt = new byte[11 + len];
            BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(0, 4), fid);
            pkt[4] = flags;
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(5, 2), (ushort)i);
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(7, 2), (ushort)total);
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(9, 2), 60);
            Buffer.BlockCopy(nal, s, pkt, 11, len);
            SendUdpFec(FuseProtocol.LaneMedia, pkt);
        }
    }

    private static int FindStartCode(byte[] b, int from)
    {
        for (int i = from; i <= b.Length - 4; i++)
            if (b[i] == 0 && b[i + 1] == 0 && (b[i + 2] == 1 || (b[i + 2] == 0 && b[i + 3] == 1))) return i;
        return -1;
    }

    private void StopH264Stream() { _streaming = false; try { _ffmpegProc?.Kill(true); } catch { } _ffmpegProc = null; }

    private void StopWfd()
    {
        StopH264Stream();
        _wfdActive = false; _ptaPaused = false;
        _udp?.Dispose(); _udp = null; _udpPeer = null;
        _wfdDev?.Dispose(); _wfdDev = null;
        _wfdPub?.Stop(); _wfdPub = null;
        StartBleWatcher();
    }

    private async Task ConsoleLoop()
    {
        while (true)
        {
            var line = Console.ReadLine()?.Trim() ?? "";
            if (line == "yes" && _pairShared != null)
            {
                SavePair(FuseCrypto.DerivePsk(_pairShared, _pairPub, _pairRemotePub), _pairRemoteName);
                _pairShared = null;
                await SendBleJsonAsync(new { kind = "pair:confirm", name = Environment.MachineName });
                await SendAuthInitAsync();
            }
            else if (line.StartsWith("clip ")) await SendCtrlAsync(new { kind = "clip", text = line[5..] });
            else if (line == "wfd") await StartConcurrentWfdAsync();
            else if (line == "wfd off") { await SendCtrlAsync(new { kind = "wfd:stop" }); StopWfd(); }
            else if (line == "stream on") StartH264Stream();
            else if (line == "stream off") StopH264Stream();
            else if (line.StartsWith("send ")) await SendFileFastCdcAsync(line[5..].Trim('"'));
            else if (line == "unpair") { if (File.Exists(_pairPath)) File.Delete(_pairPath); _psk = null; StopWfd(); }
            else if (line == "quit") { StopWfd(); Environment.Exit(0); }
        }
    }
}

internal static class Program
{
    static async Task Main() => await new FuseWindowsApp().RunAsync();
}

Part 3 — Run Commands & One-Time RTL8821CE Tuning

1.  Android (fuseos-android/): Push to GitHub → grab FuseOS-v3-debug-apk from
    Actions (or Run in Android Studio). Drag the FuseOS tile into your Control
    Center next to Wi-Fi/Bluetooth. Leave Mobile Hotspot OFF.
2.  Windows (fuseos-win/): Requires .NET 8 SDK (and ffmpeg on PATH for hardware
    h264_mf screen streaming):
    cd fuseos-win
    dotnet run
3.  Recommended 1-time RTL8821CE driver fix (prevents sleep drops): Device
    Manager → Network adapters → Realtek RTL8821CE 802.11ac PCIe Adapter → Power
    Management → uncheck "Allow the computer to turn off this device to save
    power".
4.  First run: Open both → verify 6-digit SAS → tap Approve on phone + type yes
    on PC → type wfd → both devices stay on their existing Wi-Fi/internet while
    FuseOS binds a private non-DFS 5 GHz UDP+FEC virtual link and sleeps BLE
    advertising to eliminate antenna contention.
