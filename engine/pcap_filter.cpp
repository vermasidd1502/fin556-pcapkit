// pcap_filter.cpp - THIS IS HFT! NOT SHEEPLE CODING!!!
//
// Pass 1 of the two-pass pipeline: read raw exchange captures once, keep only the packets a study needs, and write
// ONE smaller .pcap.zst that the existing parsers (itch_fast3 / itch_noii / mdp3_fast3) read unchanged.
//
//   K reader threads   mmap + libzstd, whole 10-minute files in parallel (hft3::ReaderPool, preallocated blocks)
//        | SPSC rings, consumed in file order
//   1 filter thread    pcap -> link -> IPv4/IPv6 -> UDP -> feed rule (no allocation per packet, no syscalls)
//        | SPSC ring of 8 MB blocks (kept pcap records)
//   1 compress thread  ZSTD streaming compression (CPU only, never touches a file)
//        | SPSC ring of compressed blocks
//   1 writer thread    the ONLY thread that calls write()
//
// Feed rules (packet-level: a packet is kept whole, so sequence numbers and message order stay intact):
//   --feed itch   MoldUDP64. Keep a packet if any ITCH message in it is a system/directory message (S, R, H, Y, L,
//                 V, W, K, J, h) or belongs to a wanted symbol (stock locate learned from the R directory messages).
//   --feed mdp3   CME MDP 3.0. Keep a packet if its UDP port's channel (port % 1000) is in --channels.
// A/B feed copies: the second copy of the same (stream, sequence, count) is dropped (--keep-dups to keep them).
//
// Usage:
//   pcap_filter --feed itch --symbols symbols.txt --out xnas_20250402.pcap.zst [--readers 8] [--level 3] -- files...
//   pcap_filter --feed mdp3 --channels 318,382 --out glbx_20250402.pcap.zst -- files...
// Prints counts and sizes only.


#include <map>
#include <unordered_map>

#include "pipeline3.hpp"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

extern "C" {   // libzstd compression API (declared here: the VM has libzstd.so.1 but not always its header)
typedef struct ZSTD_CCtx_s ZSTD_CCtx;
ZSTD_CCtx *ZSTD_createCCtx(void);
size_t ZSTD_freeCCtx(ZSTD_CCtx *cctx);
size_t ZSTD_CCtx_setParameter(ZSTD_CCtx *cctx, int param, int value);
size_t ZSTD_compressStream2(ZSTD_CCtx *cctx, ZSTD_outBuffer *output, ZSTD_inBuffer *input, int endOp);
}
static constexpr int ZSTD_c_compressionLevel = 100, ZSTD_c_nbWorkers = 400, ZSTD_e_continue = 0, ZSTD_e_end = 2;

static inline u16 be16(const u8 *p) { return (u16)(p[0] << 8 | p[1]); }
static inline u32 le32(const u8 *p) { u32 v; memcpy(&v, p, 4); return v; }
static inline u64 be64(const u8 *p) { u64 v = 0; for (int i = 0; i < 8; i++) v = v << 8 | p[i]; return v; }

static bool is_magic(const u8 *p, bool &le, bool &nano) {
    u32 m = le32(p);
    if (m == 0xa1b2c3d4) { le = true; nano = false; return true; }
    if (m == 0xa1b23c4d) { le = true; nano = true; return true; }
    if (m == 0xd4c3b2a1) { le = false; nano = false; return true; }
    if (m == 0x4d3cb2a1) { le = false; nano = true; return true; }
    return false;
}

// ------------------------------------------------------------------------------ duplicate (A/B) suppression
// direct-mapped table of recent (stream, seq, count) keys, preallocated (32 MB), O(1), no allocation per packet.
// A and B copies arrive microseconds apart, so the slot still holds the first copy's key. A collision only means a
// duplicate is kept, which is harmless: the parsers de-duplicate by sequence number anyway.
struct Dedup {
    static constexpr size_t BITS = 22, N = size_t(1) << BITS;
    std::unique_ptr<u64[]> slot{new u64[N]()};
    u64 dropped = 0;
    bool first_time(u64 stream, u64 seq, u64 count) {
        u64 key = (stream * 0x9E3779B97F4A7C15ull) ^ (seq << 16 | (count & 0xFFFF));
        key |= 1;   // never 0 (0 = empty slot)
        u64 &s = slot[(key ^ (key >> 29)) * 0xBF58476D1CE4E5B9ull >> (64 - BITS)];
        if (s == key) { dropped++; return false; }
        s = key;
        return true;
    }
};

// ------------------------------------------------------------------------------ compress + write stages
struct Sink {
    hft3::Chan raw{16, 8u << 20}, cmp{16, 9u << 20};   // 8 MB pcap blocks in, compressed blocks out
    std::thread tc, tw;
    int fd = -1, level = 3, workers = 0;
    u64 bytes_in = 0, bytes_out = 0;
    hft3::Blk *cur = nullptr;

    void open(const std::string &path) {
        fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) { perror(path.c_str()); _exit(2); }
        tc = std::thread([this] { compress(); });
        tw = std::thread([this] { write_out(); });
    }
    void put(const u8 *p, size_t n) {   // filter thread: append bytes to the current raw block
        if (!cur) { cur = raw.empty.pop(); cur->len = 0; }
        if (cur->len + n > raw.bsize) { cur->flags = 0; raw.full.push(cur); cur = raw.empty.pop(); cur->len = 0; }
        memcpy(cur->data + cur->len, p, n);
        cur->len += n;
        bytes_in += n;
    }
    void finish() {
        if (cur && cur->len) { cur->flags = 0; raw.full.push(cur); cur = nullptr; }
        hft3::Blk *e = cur ? cur : raw.empty.pop();
        e->len = 0; e->flags = hft3::F_END; raw.full.push(e);
        tc.join(); tw.join();
        ::close(fd);
    }
    void compress() {   // CPU only
        ZSTD_CCtx *cc = ZSTD_createCCtx();
        ZSTD_CCtx_setParameter(cc, ZSTD_c_compressionLevel, level);
        if (workers > 0) ZSTD_CCtx_setParameter(cc, ZSTD_c_nbWorkers, workers);   // ignored if libzstd is single-threaded
        hft3::Blk *o = cmp.empty.pop(); o->len = 0;
        auto ship = [&] { if (o->len) { o->flags = 0; cmp.full.push(o); o = cmp.empty.pop(); o->len = 0; } };
        for (;;) {
            hft3::Blk *b = raw.full.pop();
            bool end = b->flags & hft3::F_END;
            ZSTD_inBuffer in{b->data, b->len, 0};
            for (;;) {
                ZSTD_outBuffer out{o->data + o->len, cmp.bsize - o->len, 0};
                size_t r = ZSTD_compressStream2(cc, &out, &in, end ? ZSTD_e_end : ZSTD_e_continue);
                if (ZSTD_isError(r)) { fprintf(stderr, "zstd compress error %s\n", ZSTD_getErrorName(r)); _exit(8); }
                o->len += out.pos;
                if (o->len > cmp.bsize - (1u << 20)) ship();
                if (end ? r == 0 : in.pos == in.size) break;
            }
            raw.recycle(b);
            if (end) { ship(); o->len = 0; o->flags = hft3::F_END; cmp.full.push(o); break; }
        }
        ZSTD_freeCCtx(cc);
    }
    void write_out() {   // the only thread with write() calls
        for (;;) {
            hft3::Blk *b = cmp.full.pop();
            bool end = b->flags & hft3::F_END;
            for (size_t off = 0; off < b->len;) {
                ssize_t w = ::write(fd, b->data + off, b->len - off);
                if (w < 0) { if (errno == EINTR) continue; perror("write"); _exit(9); }
                off += (size_t)w;
            }
            bytes_out += b->len;
            cmp.recycle(b);
            if (end) return;
        }
    }
};

// ------------------------------------------------------------------------------ message-level ITCH (--msg-level)
// Re-sequences MoldUDP64 exactly like the parsers (A/B duplicates, re-order window 2048, gaps), keeps only wanted
// messages, and writes each surviving group as a new MoldUDP64 packet: same session, same headers, a fresh
// contiguous sequence number per session. Downstream parsers then see a gap-free stream of only our messages.
// Input gaps/overlaps are counted here (they cannot be seen downstream any more).
struct MsgLevel {
    struct Span { u32 off, len; };
    struct Pend { u64 count; std::vector<u8> rec; size_t mold; std::vector<Span> sp; };
    struct Sess { bool init = false; u64 next = 0, out_next = 1; std::map<u64, Pend> pend; };
    std::unordered_map<u64, Sess> sessions;
    Sink *sink;
    const u8 *want_loc, *sys_type;
    bool nano = false, le = true;
    size_t window = 2048;
    u64 dup = 0, held = 0, gap = 0, overlap = 0, msgs_in = 0, msgs_out = 0, pk_out = 0;
    std::vector<u8> buf;   // reused output record

    void emit(Sess &S, u64 seq, u64 count, const u8 *rec, size_t mold, const std::vector<Span> &sp) {
        if (seq + count <= S.next) { dup++; return; }
        size_t skip = 0;
        if (S.next > seq) { overlap += S.next - seq; skip = S.next - seq; }
        S.next = seq + count;
        // collect wanted messages
        buf.resize(16 + mold + 20);
        u16 kept = 0;
        for (size_t k = skip; k < sp.size(); k++) {
            const u8 *m = rec + 16 + mold + sp[k].off;
            msgs_in++;
            if (sp[k].len < 3 || !(sys_type[m[0]] || want_loc[be16(m + 1)])) continue;
            size_t at = buf.size();
            buf.resize(at + 2 + sp[k].len);
            buf[at] = (u8)(sp[k].len >> 8); buf[at + 1] = (u8)sp[k].len;
            memcpy(buf.data() + at + 2, m, sp[k].len);
            kept++;
        }
        if (!kept) return;
        memcpy(buf.data(), rec, 16 + mold + 10);           // pcap record header + link/IP/UDP headers + session id
        u64 os = S.out_next; S.out_next += kept;
        for (int i = 0; i < 8; i++) buf[16 + mold + 10 + i] = (u8)(os >> (56 - 8 * i));
        buf[16 + mold + 18] = (u8)(kept >> 8); buf[16 + mold + 19] = (u8)kept;
        size_t incl = buf.size() - 16, udp_len = buf.size() - 16 - (mold - 8);
        // patch lengths: pcap incl/orig, UDP length, IPv4 total length or IPv6 payload length (checksums unused)
        auto w32 = [&](u8 *p, u32 v) { if (le) memcpy(p, &v, 4); else { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; } };
        w32(buf.data() + 8, (u32)incl); w32(buf.data() + 12, (u32)incl);
        u8 *u = buf.data() + 16 + mold - 8;
        u[4] = (u8)(udp_len >> 8); u[5] = (u8)udp_len; u[6] = u[7] = 0;   // UDP checksum 0 = not computed
        ip_patch(buf.data() + 16, mold - 8, udp_len);
        sink->put(buf.data(), buf.size());
        msgs_out += kept; pk_out++;
    }
    // find the IP header in front of UDP at offset `udp` (record data starts at d) and fix its length field
    size_t ip_off = 0; bool ip_v6 = false;
    void ip_patch(u8 *d, size_t udp, size_t udp_len) {
        if (ip_v6) { size_t L = udp_len; d[ip_off + 4] = (u8)(L >> 8); d[ip_off + 5] = (u8)L; }
        else { size_t L = udp - ip_off + udp_len; d[ip_off + 2] = (u8)(L >> 8); d[ip_off + 3] = (u8)L; d[ip_off + 10] = d[ip_off + 11] = 0; }
    }
    void drain(Sess &S) {
        while (!S.pend.empty()) {
            auto it = S.pend.begin();
            if (it->first > S.next) break;
            u64 k = it->first;
            Pend p = std::move(it->second);
            S.pend.erase(it);
            emit(S, k, p.count, p.rec.data(), p.mold, p.sp);
        }
    }
    void push(u64 key, u64 seq, u64 count, const u8 *rec, size_t rec_len, size_t mold, const std::vector<Span> &sp) {
        Sess &S = sessions[key];
        if (!S.init) { S.init = true; S.next = seq; }
        if (seq + count <= S.next) { dup++; return; }
        if (seq > S.next) {
            if (S.pend.count(seq)) { dup++; return; }
            Pend p; p.count = count; p.rec.assign(rec, rec + rec_len); p.mold = mold; p.sp = sp;
            S.pend.emplace(seq, std::move(p));
            held++;
            if (S.pend.size() > window) { u64 k = S.pend.begin()->first; gap += k - S.next; S.next = k; drain(S); }
            return;
        }
        emit(S, seq, count, rec, mold, sp);
        drain(S);
    }
    void flush() {
        for (auto &kv : sessions) {
            Sess &S = kv.second;
            while (!S.pend.empty()) {
                auto it = S.pend.begin();
                u64 k = it->first;
                if (k > S.next) { gap += k - S.next; S.next = k; }
                Pend p = std::move(it->second);
                S.pend.erase(it);
                emit(S, k, p.count, p.rec.data(), p.mold, p.sp);
            }
        }
    }
};

int main(int argc, char **argv) {
    std::string feed, out, symfile, chans;
    int readers = 8, level = 3, zworkers = 0;
    bool keep_dups = false, msg_level = false;
    std::vector<std::string> files;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--") { for (int j = i + 1; j < argc; j++) files.push_back(argv[j]); break; }
        else if (a == "--feed" && i + 1 < argc) feed = argv[++i];
        else if (a == "--out" && i + 1 < argc) out = argv[++i];
        else if (a == "--symbols" && i + 1 < argc) symfile = argv[++i];
        else if (a == "--channels" && i + 1 < argc) chans = argv[++i];
        else if (a == "--readers" && i + 1 < argc) readers = atoi(argv[++i]);
        else if (a == "--level" && i + 1 < argc) level = atoi(argv[++i]);
        else if (a == "--zstd-workers" && i + 1 < argc) zworkers = atoi(argv[++i]);
        else if (a == "--keep-dups") keep_dups = true;
        else if (a == "--msg-level") msg_level = true;
        else { files.clear(); feed.clear(); break; }
    }
    bool itch = feed == "itch", mdp3 = feed == "mdp3";
    if ((!itch && !mdp3) || out.empty() || files.empty() || (itch && symfile.empty()) || (mdp3 && chans.empty())) {
        fprintf(stderr, "usage: pcap_filter --feed itch --symbols FILE | --feed mdp3 --channels 318,382  --out OUT.pcap.zst"
                        " [--msg-level] [--readers 8] [--level 3] [--zstd-workers 0] [--keep-dups] -- files...\n");
        return 1;
    }

    // wanted symbols: 8-byte space-padded keys, compared as one u64
    std::vector<u64> want_sym;
    if (itch) {
        FILE *f = fopen(symfile.c_str(), "r");
        if (!f) { perror(symfile.c_str()); return 1; }
        char line[256];
        while (fgets(line, sizeof line, f)) {
            char k[8]; memset(k, ' ', 8);
            int n = 0;
            for (char *c = line; *c && n < 8; c++) {
                if (*c == '#') break;
                if (*c == ' ' || *c == '\t' || *c == '\n' || *c == '\r' || *c == ',') { if (n) break; continue; }
                k[n++] = *c;
            }
            if (n) { u64 v; memcpy(&v, k, 8); want_sym.push_back(v); }
        }
        fclose(f);
        std::sort(want_sym.begin(), want_sym.end());
        want_sym.erase(std::unique(want_sym.begin(), want_sym.end()), want_sym.end());
    }
    bool want_chan[1000] = {};
    if (mdp3) for (const char *c = chans.c_str(); *c;) { int v = atoi(c); if (v >= 0 && v < 1000) want_chan[v] = true; while (*c && *c != ',') c++; if (*c) c++; }
    static u8 want_loc[65536];   // stock locate -> 1 if wanted (filled from R messages)
    static bool sys_type[256];
    for (u8 t : {'S', 'R', 'H', 'Y', 'L', 'V', 'W', 'K', 'J', 'h'}) sys_type[t] = true;

    hft3::ReaderPool rp(files, readers);
    Sink sink;
    sink.level = level; sink.workers = zworkers;
    sink.open(out);
    MsgLevel ML;
    ML.sink = &sink; ML.want_loc = want_loc; ML.sys_type = (const u8 *)sys_type;
    std::vector<MsgLevel::Span> spans;
    spans.reserve(256);
    rp.start();
    hft3::MultiStream in(rp);

    auto t0 = std::chrono::steady_clock::now(), tl = t0;
    Dedup dd;
    bool le = true, nano = false, have_hdr = false;
    u8 first_hdr[24];
    u32 network = 1;
    u64 npk = 0, kept = 0, non_udp = 0, wanted_locs = 0, nfiles = 0;
    auto rd32 = [&](const u8 *p) -> u32 { return le ? le32(p) : (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; };
    for (;;) {
        const u8 *m4 = in.peek(4);
        if (!m4) break;
        bool l2, n2;
        if (is_magic(m4, l2, n2)) {
            const u8 *fh = in.peek(24);
            if (!fh) break;
            if (!have_hdr) { memcpy(first_hdr, fh, 24); sink.put(fh, 24); }
            else if (memcmp(first_hdr, fh, 4) != 0 || memcmp(first_hdr + 20, fh + 20, 4) != 0) {
                fprintf(stderr, "input files differ in pcap format (magic or link type): split the run\n"); _exit(3);
            }
            le = l2; nano = n2;
            network = rd32(fh + 20) & 0x0FFFFFFF;
            in.consume(24);
            have_hdr = true;
            nfiles++;
            continue;
        }
        if (!have_hdr) { fprintf(stderr, "input is not a classic pcap stream\n"); _exit(3); }
        const u8 *h = in.peek(16);
        if (!h) break;
        u32 incl = rd32(h + 8);
        if (incl > (1u << 20)) { fprintf(stderr, "corrupt record length %u\n", incl); _exit(4); }
        h = in.peek(16 + (size_t)incl);
        if (!h) { fprintf(stderr, "warning: truncated last record\n"); break; }
        const u8 *d = h + 16;
        size_t n = incl;
        npk++;
        if ((npk & 0xFFFFF) == 0) {
            auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration<double>(now - tl).count() > 20) {
                tl = now;
                fprintf(stderr, "  ... pcap_filter: %llu packets, %llu kept, %zu/%zu files, %.0fs\n", (unsigned long long)npk,
                        (unsigned long long)kept, in.files_done(), files.size(), std::chrono::duration<double>(now - t0).count());
            }
        }
        // ---- link / IP / UDP (same decoding as the parsers)
        size_t off, udp;
        u32 et;
        if (network == 1) {
            if (n < 14) { non_udp++; in.consume(16 + n); continue; }
            et = be16(d + 12); off = 14;
            while ((et == 0x8100 || et == 0x88A8 || et == 0x9100) && n >= off + 4) { et = be16(d + off + 2); off += 4; }
        } else if (network == 113 && n >= 16) { et = be16(d + 14); off = 16; }
        else if (network == 276 && n >= 20) { et = be16(d); off = 20; }
        else if ((network == 101 || network == 12) && n >= 1) { et = (d[0] >> 4 == 4) ? 0x0800 : 0x86DD; off = 0; }
        else { non_udp++; in.consume(16 + n); continue; }
        bool ok = false;
        if (et == 0x0800 && n >= off + 20 && d[off + 9] == 17 && !(((d[off + 6] & 0x3F) << 8) | d[off + 7])) { udp = off + (d[off] & 0x0F) * 4; ok = true; }
        else if (et == 0x86DD && n >= off + 40 && d[off + 6] == 17) { udp = off + 40; ok = true; }
        if (!ok || n < udp + 8) { non_udp++; in.consume(16 + n); continue; }
        u16 dport = be16(d + udp + 2);
        size_t ulen = be16(d + udp + 4);
        size_t plen = ulen >= 8 ? std::min(ulen - 8, n - udp - 8) : 0;
        const u8 *pl = d + udp + 8;

        bool keep = false;
        u64 stream = 0, seq = 0, count = 1;
        if (mdp3) {
            int ch = dport % 1000;
            if (want_chan[ch] && plen >= 12) { keep = true; stream = (u64)ch; seq = le32(pl); }
        } else if (plen >= 20) {
            count = be16(pl + 18);
            if (count != 0 && count != 0xFFFF) {
                seq = be64(pl + 10);
                u64 sess = 1469598103934665603ull;   // FNV-1a of the 10-byte session id
                for (int i = 0; i < 10; i++) sess = (sess ^ pl[i]) * 1099511628211ull;
                stream = sess;
                size_t pos = 20;
                spans.clear();
                for (u64 i = 0; i < count && pos + 2 <= plen; i++) {   // same span rules as the parsers
                    size_t ln = be16(pl + pos);
                    pos += 2;
                    if (pos + ln > plen) break;
                    spans.push_back(MsgLevel::Span{(u32)pos, (u32)ln});
                    const u8 *m = pl + pos;
                    pos += ln;
                    if (ln < 3) continue;
                    u8 t = m[0];
                    u16 loc = be16(m + 1);
                    if (t == 'R' && ln >= 19 && !want_loc[loc]) {
                        u64 k; memcpy(&k, m + 11, 8);
                        if (std::binary_search(want_sym.begin(), want_sym.end(), k)) { want_loc[loc] = 1; wanted_locs++; }
                    }
                    if (sys_type[t] || want_loc[loc]) keep = true;   // no early exit: every R must be seen
                }
            }
        }
        if (msg_level && itch) {
            if (plen >= 20 && count != 0 && count != 0xFFFF) {
                ML.ip_off = off; ML.ip_v6 = et == 0x86DD; ML.le = le;
                ML.push(stream, seq, count, h, 16 + n, udp + 8, spans);
            }
        } else if (keep && (keep_dups || dd.first_time(stream, seq, count))) { sink.put(h, 16 + n); kept++; }
        in.consume(16 + n);
    }
    in.drain();
    rp.join();
    if (msg_level && itch) { ML.flush(); kept = ML.pk_out; }
    sink.finish();
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    fprintf(stderr, "pcap_filter %s: %llu files, %llu packets, kept %llu (%.2f%%), dup copies dropped %llu, non_udp %llu",
            feed.c_str(), (unsigned long long)nfiles, (unsigned long long)npk, (unsigned long long)kept,
            npk ? 100.0 * kept / npk : 0.0, (unsigned long long)dd.dropped, (unsigned long long)non_udp);
    if (itch) fprintf(stderr, ", wanted symbols %zu, matched locates %llu", want_sym.size(), (unsigned long long)wanted_locs);
    if (msg_level && itch)
        fprintf(stderr, "\n  message level: %llu of %llu messages kept (%.2f%%); input dup %llu, held %llu, gap msgs %llu, overlap msgs %llu",
                (unsigned long long)ML.msgs_out, (unsigned long long)ML.msgs_in, ML.msgs_in ? 100.0 * ML.msgs_out / ML.msgs_in : 0.0,
                (unsigned long long)ML.dup, (unsigned long long)ML.held, (unsigned long long)ML.gap, (unsigned long long)ML.overlap);
    fprintf(stderr, "\n  kept pcap %.1f MB -> %.1f MB compressed, %.1fs\n", sink.bytes_in / 1e6, sink.bytes_out / 1e6, secs);
    return 0;
}
