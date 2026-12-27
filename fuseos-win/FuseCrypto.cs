using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace FuseOS.Win;

public static class FuseProtocol
{
    public static readonly Guid ServiceUuid = Guid.Parse("f05e0001-0000-1000-8000-00805f9b34fb");
    public static readonly Guid CharRxUuid = Guid.Parse("f05e0002-0000-1000-8000-00805f9b34fb");
    public static readonly Guid CharTxUuid = Guid.Parse("f05e0003-0000-1000-8000-00805f9b34fb");
    public const ushort ManufId = 0xFFFF;
    public static readonly byte[] UnpairedTag = Encoding.ASCII.GetBytes("FUSE0003");

    public const byte LaneReflex = 0;
    public const byte LaneCtrl = 1;
    public const byte LaneMedia = 2;
    public const byte LaneBulk = 3;
    public const byte LanePath = 4;
    public const byte LaneAck = 5;

    public const byte TransportBle = 0;
    public const byte TransportUdpWfd = 2;

    public const byte BleKindHandshake = 0x01;
    public const byte BleKindFrame = 0x02;

    public const int HeaderLen = 22;
    public const ulong DirWinToAnd = 0UL;
    public const ulong DirAndToWin = 1UL << 63;
    public const ulong SeqMask = (1UL << 63) - 1UL;

    public const int UdpDataPort = 45557;
    public const int UdpMtuPayload = 1140;

    public static readonly int[] NonDfs5GhzFreqs = [5180, 5200, 5220, 5240, 5745, 5765, 5785, 5805];
}

public readonly record struct OpenedFrame(byte Lane, byte TransportId, uint TxMs, byte[] Payload);

public static class FuseCrypto
{
    public static string B64uEnc(byte[] data) =>
        Convert.ToBase64String(data).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    public static byte[] B64uDec(string text)
    {
        var s = text.Trim().Replace('-', '+').Replace('_', '/');
        var pad = (s.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
        return Convert.FromBase64String(s + pad);
    }

    public static byte[] RandBytes(int n) => RandomNumberGenerator.GetBytes(n);

    public static byte[] HmacSha256(byte[] key, byte[] msg) => HMACSHA256.HashData(key, msg);

    public static byte[] Hkdf32(byte[] salt, byte[] ikm, byte[] info) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt.Length == 0 ? new byte[32] : salt, info);

    public static (ECDiffieHellman priv, string pubB64u) GenP256()
    {
        var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var q = ecdh.ExportParameters(false).Q;
        var raw = new byte[65];
        raw[0] = 0x04;
        Buffer.BlockCopy(q.X!, 0, raw, 1 + (32 - q.X!.Length), q.X.Length);
        Buffer.BlockCopy(q.Y!, 0, raw, 33 + (32 - q.Y!.Length), q.Y.Length);
        return (ecdh, B64uEnc(raw));
    }

    public static byte[] EcdhSharedX32(ECDiffieHellman priv, string peerPubB64u)
    {
        var raw = B64uDec(peerPubB64u);
        if (raw.Length != 65 || raw[0] != 0x04) throw new InvalidOperationException("Invalid P-256 point");
        var p = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = raw[1..33], Y = raw[33..65] }
        };
        using var peer = ECDiffieHellman.Create(p);
        return priv.DeriveRawSecretAgreement(peer.PublicKey);
    }

    public static byte[] DerivePsk(byte[] sharedX, string pubA, string pubB)
    {
        var pair = new[] { pubA, pubB };
        Array.Sort(pair, StringComparer.Ordinal);
        return Hkdf32([], sharedX, Encoding.UTF8.GetBytes($"fuse-psk-v3|{pair[0]}|{pair[1]}"));
    }

    public static string ComputeSas6Digit(string pubA, string pubB)
    {
        var pair = new[] { pubA, pubB };
        Array.Sort(pair, StringComparer.Ordinal);
        var d = SHA256.HashData(Encoding.UTF8.GetBytes($"fuse-sas-v3|{pair[0]}|{pair[1]}"));
        var v = BinaryPrimitives.ReadUInt32BigEndian(d.AsSpan(0, 4));
        return ((v % 900_000U) + 100_000U).ToString();
    }

    public static byte[] DeriveSessionKey(byte[] sharedX, byte[] psk, byte[] nonceW, byte[] nonceA, byte[] cid)
    {
        var salt = new byte[nonceW.Length + nonceA.Length];
        Buffer.BlockCopy(nonceW, 0, salt, 0, nonceW.Length);
        Buffer.BlockCopy(nonceA, 0, salt, nonceW.Length, nonceA.Length);
        var ikm = new byte[sharedX.Length + psk.Length];
        Buffer.BlockCopy(sharedX, 0, ikm, 0, sharedX.Length);
        Buffer.BlockCopy(psk, 0, ikm, sharedX.Length, psk.Length);
        var prefix = Encoding.UTF8.GetBytes("fuse-ses-v3|");
        var info = new byte[prefix.Length + cid.Length];
        Buffer.BlockCopy(prefix, 0, info, 0, prefix.Length);
        Buffer.BlockCopy(cid, 0, info, prefix.Length, cid.Length);
        return Hkdf32(salt, ikm, info);
    }

    public static bool MatchesBleTag(byte[] psk, byte[] tag)
    {
        if (tag.Length != 8) return false;
        long epoch = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 60;
        for (long off = -1; off <= 1; off++)
        {
            var exp = HmacSha256(psk, Encoding.UTF8.GetBytes($"fuse-ble-v3|{epoch + off}"))[..8];
            if (CryptographicOperations.FixedTimeEquals(exp, tag)) return true;
        }
        return false;
    }

    public static uint MonotonicMs32() => (uint)Environment.TickCount64;
}

public sealed class ReplayWindow256
{
    private ulong _highest;
    private readonly ulong[] _words = new ulong[4];

    public bool Check(ulong seq)
    {
        if (seq == 0) return false;
        if (seq > _highest) return true;
        var off = (int)(_highest - seq);
        if (off >= 256) return false;
        return ((_words[off / 64] >> (off % 64)) & 1UL) == 0UL;
    }

    public void Mark(ulong seq)
    {
        if (seq > _highest)
        {
            var diff = seq - _highest;
            if (diff >= 256) Array.Clear(_words);
            else
            {
                int shift = (int)diff, whole = shift / 64, rem = shift % 64;
                for (int i = 3; i >= 0; i--)
                {
                    int src = i - whole;
                    ulong v = src >= 0 ? _words[src] << rem : 0UL;
                    if (rem > 0 && src - 1 >= 0) v |= _words[src - 1] >> (64 - rem);
                    _words[i] = v;
                }
            }
            _words[0] |= 1UL;
            _highest = seq;
        }
        else
        {
            int off = (int)(_highest - seq);
            if (off is >= 0 and < 256) _words[off / 64] |= 1UL << (off % 64);
        }
    }
}

public sealed class TransportCryptoState : IDisposable
{
    private readonly AesGcm _aead;
    private readonly byte[] _cid;
    private readonly byte _tid;
    private ulong _txSeq;
    private readonly ReplayWindow256 _rx = new();
    private readonly object _lock = new();

    public TransportCryptoState(byte[] key, byte[] cid, byte tid)
    {
        _aead = new AesGcm(key, 16);
        _cid = cid;
        _tid = tid;
    }

    public byte[] Seal(byte lane, byte[] plain, uint? txMs = null)
    {
        lock (_lock)
        {
            ulong dirCounter = FuseProtocol.DirWinToAnd | (++_txSeq & FuseProtocol.SeqMask);
            var outBuf = new byte[FuseProtocol.HeaderLen + plain.Length + 16];
            outBuf[0] = lane;
            outBuf[1] = _tid;
            Buffer.BlockCopy(_cid, 0, outBuf, 2, 8);
            BinaryPrimitives.WriteUInt64BigEndian(outBuf.AsSpan(10, 8), dirCounter);
            BinaryPrimitives.WriteUInt32BigEndian(outBuf.AsSpan(18, 4), txMs ?? FuseCrypto.MonotonicMs32());

            var nonce = new byte[12];
            nonce[3] = _tid;
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4, 8), dirCounter);

            _aead.Encrypt(nonce, plain, outBuf.AsSpan(FuseProtocol.HeaderLen, plain.Length),
                outBuf.AsSpan(FuseProtocol.HeaderLen + plain.Length, 16), outBuf.AsSpan(0, FuseProtocol.HeaderLen));
            return outBuf;
        }
    }

    public OpenedFrame? Open(byte[] frame)
    {
        if (frame.Length < FuseProtocol.HeaderLen + 16) return null;
        lock (_lock)
        {
            var header = frame.AsSpan(0, FuseProtocol.HeaderLen);
            byte lane = header[0], tid = header[1];
            if (tid != _tid || !header.Slice(2, 8).SequenceEqual(_cid)) return null;
            ulong dirCounter = BinaryPrimitives.ReadUInt64BigEndian(header.Slice(10, 8));
            if ((dirCounter & (1UL << 63)) != FuseProtocol.DirAndToWin) return null;
            ulong seq = dirCounter & FuseProtocol.SeqMask;
            if (!_rx.Check(seq)) return null;
            uint txMs = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(18, 4));

            var nonce = new byte[12];
            nonce[3] = tid;
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4, 8), dirCounter);

            int ctLen = frame.Length - FuseProtocol.HeaderLen - 16;
            var plain = new byte[ctLen];
            try
            {
                _aead.Decrypt(nonce, frame.AsSpan(FuseProtocol.HeaderLen, ctLen),
                    frame.AsSpan(FuseProtocol.HeaderLen + ctLen, 16), plain, header);
            }
            catch { return null; }
            _rx.Mark(seq);
            return new OpenedFrame(lane, tid, txMs, plain);
        }
    }

    public void Dispose() => _aead.Dispose();
}

public static class BleChunker
{
    public static List<byte[]> Split(byte[] payload, int maxData)
    {
        int step = Math.Clamp(maxData, 18, 240);
        if (payload.Length == 0) return [new byte[] { 0x03, 0x00 }];
        int total = (payload.Length + step - 1) / step;
        var res = new List<byte[]>(total);
        for (int i = 0; i < total; i++)
        {
            byte flags = (byte)((i == 0 ? 0x01 : 0) | (i == total - 1 ? 0x02 : 0));
            int len = Math.Min(step, payload.Length - i * step);
            var part = new byte[2 + len];
            part[0] = flags; part[1] = (byte)(i & 0xFF);
            Buffer.BlockCopy(payload, i * step, part, 2, len);
            res.Add(part);
        }
        return res;
    }
}

public sealed class BleReassembler
{
    private MemoryStream _ms = new();
    private bool _active;
    private int _expectedSeq;

    public byte[]? Feed(byte[] pkt)
    {
        if (pkt.Length < 2) return null;
        byte flags = pkt[0], seq = pkt[1];
        if ((flags & 0x01) != 0)
        {
            _ms = new MemoryStream();
            _ms.Write(pkt, 2, pkt.Length - 2);
            _active = true;
            _expectedSeq = (seq + 1) & 0xFF;
        }
        else if (_active && seq == _expectedSeq)
        {
            _ms.Write(pkt, 2, pkt.Length - 2);
            _expectedSeq = (seq + 1) & 0xFF;
        }
        else { _ms = new MemoryStream(); _active = false; return null; }

        if ((flags & 0x02) != 0)
        {
            var data = _ms.ToArray();
            _ms = new MemoryStream();
            _active = false;
            return data;
        }
        return null;
    }
}
