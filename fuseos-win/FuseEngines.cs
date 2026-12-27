using System.Buffers.Binary;
using System.Security.Cryptography;

namespace FuseOS.Win;

public static class FuseFec
{
    private const int Poly = 0x11D;
    private static readonly int[] Exp = new int[512];
    private static readonly int[] Log = new int[256];
    private static readonly byte[][] MulTbl = new byte[256][];
    public const int ShardHeaderLen = 10;

    static FuseFec()
    {
        int x = 1;
        for (int i = 0; i < 255; i++)
        {
            Exp[i] = x; Log[x] = i; x <<= 1;
            if ((x & 0x100) != 0) x ^= Poly;
        }
        for (int i = 255; i < 512; i++) Exp[i] = Exp[i - 255];
        for (int a = 0; a < 256; a++)
        {
            MulTbl[a] = new byte[256];
            if (a == 0) continue;
            for (int b = 1; b < 256; b++) MulTbl[a][b] = (byte)Exp[Log[a] + Log[b]];
        }
    }

    private static int Mul(int a, int b) => (a == 0 || b == 0) ? 0 : Exp[Log[a] + Log[b]];
    private static int Inv(int a) => Exp[255 - Log[a]];
    private static int Cauchy(int row, int col, int parityCount) => Inv(row ^ (parityCount + col));

    private static void MulAddRow(byte[] dst, byte[] src, int coeff)
    {
        if (coeff == 0) return;
        if (coeff == 1) { for (int i = 0; i < dst.Length; i++) dst[i] ^= src[i]; return; }
        var t = MulTbl[coeff];
        for (int i = 0; i < dst.Length; i++) dst[i] ^= t[src[i]];
    }

    public static List<byte[]> EncodeBlock(List<byte[]> dataShards, int parityCount)
    {
        int k = dataShards.Count, len = dataShards[0].Length;
        var outList = new List<byte[]>(k + parityCount);
        outList.AddRange(dataShards);
        for (int r = 0; r < parityCount; r++)
        {
            var p = new byte[len];
            for (int c = 0; c < k; c++) MulAddRow(p, dataShards[c], Cauchy(r, c, parityCount));
            outList.Add(p);
        }
        return outList;
    }

    public static byte[] PackShard(uint blockId, int k, int r, int idx, int origLen, byte[] data)
    {
        var buf = new byte[ShardHeaderLen + data.Length];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(0, 4), blockId);
        buf[4] = (byte)k; buf[5] = (byte)r; buf[6] = (byte)idx; buf[7] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(8, 2), (ushort)origLen);
        Buffer.BlockCopy(data, 0, buf, ShardHeaderLen, data.Length);
        return buf;
    }
}

public static class FuseFastCdc
{
    public const int MinSize = 16 * 1024;
    public const int AvgSize = 64 * 1024;
    public const int MaxSize = 256 * 1024;
    private const ulong MaskS = 0xFFFF_8000_0000_0000UL;
    private const ulong MaskL = 0xFFFE_0000_0000_0000UL;
    private static readonly ulong[] Gear = new ulong[256];

    static FuseFastCdc()
    {
        ulong s = 0xF05E_FCDC_2026_0001UL;
        unchecked
        {
            for (int i = 0; i < 256; i++)
            {
                s += 0x9E37_79B9_7F4A_7C15UL;
                ulong z = s;
                z = (z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9UL;
                z = (z ^ (z >> 27)) * 0x94D0_49BB_1331_11EBUL;
                Gear[i] = z ^ (z >> 31);
            }
        }
    }

    public static byte[] HashLeaf(byte[] data, int off = 0, int len = -1)
    {
        if (len < 0) len = data.Length - off;
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        sha.AppendData(new byte[] { 0x00 });
        sha.AppendData(data.AsSpan(off, len));
        return sha.GetHashAndReset();
    }

    public static byte[] ComputeMerkleRoot(List<byte[]> leaves)
    {
        if (leaves.Count == 0) return SHA256.HashData([]);
        var lvl = leaves;
        while (lvl.Count > 1)
        {
            var next = new List<byte[]>((lvl.Count + 1) / 2);
            for (int i = 0; i < lvl.Count; i += 2)
            {
                if (i + 1 < lvl.Count)
                {
                    using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    sha.AppendData(new byte[] { 0x01 });
                    sha.AppendData(lvl[i]);
                    sha.AppendData(lvl[i + 1]);
                    next.Add(sha.GetHashAndReset());
                }
                else next.Add(lvl[i]);
            }
            lvl = next;
        }
        return lvl[0];
    }

    public static (byte[] root, List<(long offset, int length, byte[] hash, byte[] bytes)> chunks) ChunkFile(string path)
    {
        var data = File.ReadAllBytes(path);
        var outChunks = new List<(long, int, byte[], byte[])>();
        var leaves = new List<byte[]>();
        int off = 0;
        while (off < data.Length)
        {
            int rem = data.Length - off;
            int cut = rem <= MinSize ? rem : FindCut(data, off, rem);
            var slice = data[off..(off + cut)];
            var h = HashLeaf(slice);
            leaves.Add(h);
            outChunks.Add((off, cut, h, slice));
            off += cut;
        }
        return (ComputeMerkleRoot(leaves), outChunks);
    }

    private static int FindCut(byte[] buf, int off, int avail)
    {
        int limit = Math.Min(avail, MaxSize), norm = Math.Min(limit, AvgSize);
        ulong fp = 0; int i = MinSize;
        unchecked
        {
            while (i < norm) { fp = (fp << 1) + Gear[buf[off + i]]; if ((fp & MaskS) == 0) return i + 1; i++; }
            while (i < limit) { fp = (fp << 1) + Gear[buf[off + i]]; if ((fp & MaskL) == 0) return i + 1; i++; }
        }
        return limit;
    }
}

public sealed class FuseLedbat
{
    private readonly double[] _buckets = Enumerable.Repeat(double.PositiveInfinity, 12).ToArray();
    private int _idx;
    private long _lastRoll = Environment.TickCount64;
    private double _cwnd = 32 * FuseProtocol.UdpMtuPayload;
    private long _inFlight;
    public double LossEwma { get; private set; }
    private readonly object _lock = new();

    public bool CanSend(int bytes) { lock (_lock) return _inFlight + bytes <= _cwnd; }
    public void OnSend(int bytes) { lock (_lock) _inFlight += bytes; }

    public void OnAck(int bytesAcked, uint remoteRxMs, uint echoTxMs)
    {
        lock (_lock)
        {
            _inFlight = Math.Max(0, _inFlight - bytesAcked);
            double owd = unchecked((int)(remoteRxMs - echoTxMs));
            long now = Environment.TickCount64;
            if (now - _lastRoll >= 10_000) { _idx = (_idx + 1) % 12; _buckets[_idx] = double.PositiveInfinity; _lastRoll = now; }
            if (owd < _buckets[_idx]) _buckets[_idx] = owd;
            double q = Math.Max(0, owd - _buckets.Min());
            double off = Math.Clamp((5.0 - q) / 5.0, -1.0, 1.0);
            _cwnd = Math.Clamp(_cwnd + off * bytesAcked * (FuseProtocol.UdpMtuPayload / _cwnd),
                4 * FuseProtocol.UdpMtuPayload, 8 * 1024 * 1024);
            LossEwma *= 0.985;
        }
    }

    public int RecommendedParity(int k) => LossEwma switch
    {
        < 0.002 => 1, < 0.02 => Math.Min(k, 2), < 0.06 => Math.Min(k, 4), < 0.12 => Math.Min(k, 6), _ => Math.Min(k, 8)
    };
}
