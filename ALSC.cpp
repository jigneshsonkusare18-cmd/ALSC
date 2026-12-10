// =============================================================================
//  ALSC-2  (Adaptive Lightweight State Cipher, version 2)
//  Educational / EXPERIMENTAL authenticated cipher + analysis toolkit.
//  NOT AUDITED. DO NOT USE TO PROTECT REAL SECRETS.
//
//  Build :  g++ -O2 -std=c++17 -Wall -Wextra -o alsc2 alsc2.cpp
//  Run   :  ./alsc2            (interactive menu)
//           ./alsc2 sample     (runs automatic sample encryption & decryption)
//           ./alsc2 help       (command-line options)
//           ./alsc2 guide      (user guide & input instructions)
// =============================================================================
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <cerrno>
#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#endif
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using u8 = uint8_t;
using Bytes = std::vector<u8>;

// ----------------------------------------------------------------------------
//  Cipher definition
// ----------------------------------------------------------------------------
static const int STATE_BYTES = 32;
static const int KEY_BYTES = 16;
static const int NONCE_BYTES = 16;
static const int TAG_BYTES = 16;
static const int DEFAULT_ROUNDS = 24;

struct State {
    std::array<u8, STATE_BYTES> s{};
};

static inline u8 rotl8(u8 x, int k) { return (u8)((x << k) | (x >> (8 - k))); }
static inline u8 RC(int r, int i) { return (u8)(r * 0x9D + i * 0x35 + 0x5B); }
static inline u8 CONSTB(int i) { return (u8)(i * 0xA7 + 0x3D); }
static inline int PI(int i) { return (7 * i + 3) & 31; }

static std::string hx(u8 b) {
    static const char* d = "0123456789ABCDEF";
    std::string s(2, '0');
    s[0] = d[b >> 4];
    s[1] = d[b & 15];
    return s;
}
static std::string hexs(const u8* p, size_t n, bool sp = true) {
    std::string r;
    for (size_t i = 0; i < n; i++) {
        if (i && sp) r += ' ';
        r += hx(p[i]);
    }
    return r;
}
static std::string hexs(const Bytes& b, bool sp = true) { return hexs(b.data(), b.size(), sp); }
static std::string bin8(u8 x) {
    std::string s(8, '0');
    for (int i = 0; i < 8; i++) s[7 - i] = (x >> i & 1) ? '1' : '0';
    return s;
}
static Bytes parseHex(const std::string& in, const std::string& what) {
    std::string h;
    for (char c : in) {
        if (c == ' ' || c == ':' || c == '-' || c == '\t' || c == '\r' || c == '\n') continue;
        h += c;
    }
    if (h.size() >= 2 && h[0] == '0' && (h[1] == 'x' || h[1] == 'X')) h = h.substr(2);
    if (h.size() % 2) throw std::runtime_error(what + ": hex text must have an even number of digits");
    Bytes out;
    for (size_t i = 0; i < h.size(); i += 2) {
        auto v = [&](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            throw std::runtime_error(what + ": '" + std::string(1, c) + "' is not a hex digit");
        };
        out.push_back((u8)(v(h[i]) * 16 + v(h[i + 1])));
    }
    return out;
}
static Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
static int popcnt8(u8 x) {
    int count = 0;
    while (x != 0) {
        x = static_cast<u8>(x & static_cast<u8>(x - 1));
        ++count;
    }
    return count;
}

// ----------------------------------------------------------------------------
//  Trace (intermediate step output)
// ----------------------------------------------------------------------------
struct Trace {
    std::ostream* os = &std::cout;
    int level = 1;
    int calls = 0;
    bool rowDone = false;
};

static void pstate(std::ostream& o, const std::string& label, const u8* p, int n = 32, const std::string& ind = "    ") {
    o << ind << label << "\n";
    for (int i = 0; i < n; i += 16) {
        o << ind << "  [" << std::setw(2) << i << "] ";
        for (int j = i; j < std::min(n, i + 16); j++) o << hx(p[j]) << (j + 1 < std::min(n, i + 16) ? " " : "");
        o << "\n";
    }
}

// ----------------------------------------------------------------------------
//  The permutation
// ----------------------------------------------------------------------------
static void permute_round(State& st, int r, Trace* tr, bool detail) {
    auto& s = st.s;
    std::ostream* o = tr ? tr->os : nullptr;
    if (detail) *o << "      --- round " << r << ", layer 1: adaptive multiply  s[i] = s[i]*(s[(i+11)%32]|1) + rc(r,i)  mod 256\n";
    for (int i = 0; i < 32; i++) {
        int j = (i + 11) & 31;
        int m = s[j] | 1;
        int rc = RC(r, i);
        int old = s[i];
        int sj = s[j];
        int raw = old * m + rc;
        s[i] = (u8)raw;
        if (detail)
            *o << "        i=" << std::setw(2) << i << "  s[i]=" << std::setw(3) << old << "  j=" << std::setw(2) << j
               << "  s[j]=" << std::setw(3) << sj << "  m=s[j]|1=" << std::setw(3) << m
               << "  rc=" << std::setw(3) << rc << "  " << old << "*" << m << "+" << rc << "=" << raw
               << "  mod256=" << std::setw(3) << (int)s[i] << " (0x" << hx(s[i]) << ")\n";
    }
    if (detail) pstate(*o, "state after layer 1:", s.data(), 32, "      ");
    if (detail) *o << "      --- round " << r << ", layer 2: xor-rotate  s[i] ^= rotl(s[(i+1)%32], 3)\n";
    for (int i = 0; i < 32; i++) {
        int j = (i + 1) & 31;
        u8 rot = rotl8(s[j], 3);
        u8 old = s[i];
        s[i] = old ^ rot;
        if (detail)
            *o << "        i=" << std::setw(2) << i << "  s[i]=" << std::setw(3) << (int)old << "  j=" << std::setw(2) << j
               << "  s[j]=" << std::setw(3) << (int)s[j] << "  " << bin8(s[j]) << " -> rotl3 " << bin8(rot) << " (" << std::setw(3)
               << (int)rot << ")  xor -> " << std::setw(3) << (int)s[i] << " (0x" << hx(s[i]) << ")\n";
    }
    if (detail) pstate(*o, "state after layer 2:", s.data(), 32, "      ");
    std::array<u8, 32> t{};
    for (int i = 0; i < 32; i++) t[i] = s[PI(i)];
    s = t;
    if (detail) {
        *o << "      --- round " << r << ", layer 3: shuffle  new[i] = old[(7*i+3) mod 32]\n        ";
        for (int i = 0; i < 32; i++) *o << i << "<-" << PI(i) << (i == 31 ? "" : (i % 8 == 7 ? "\n        " : "  "));
        *o << "\n";
        pstate(*o, "state after layer 3 (end of round):", s.data(), 32, "      ");
    }
}

static void permute(State& st, int rounds, Trace* tr = nullptr, const std::string& name = "") {
    if (tr) {
        tr->calls++;
        *tr->os << "\n  >> Permutation call #" << tr->calls << (name.empty() ? "" : " (" + name + ")") << ", " << rounds << " rounds\n";
        pstate(*tr->os, "input state:", st.s.data());
    }
    for (int r = 0; r < rounds; r++) {
        bool detail = tr && (tr->level >= 2 || (!tr->rowDone && r == 0));
        permute_round(st, r, tr, detail);
        if (tr && r == 0 && !tr->rowDone) tr->rowDone = true;
        if (tr && !detail)
            *tr->os << "      round " << std::setw(2) << r << " done, rate bytes s[0..7] = " << hexs(st.s.data(), 8) << "\n";
        else if (tr && detail && tr->level < 2)
            *tr->os << "      (row-by-row detail is printed for round 0 of the first call only; use detail level 2 for all rounds)\n";
    }
    if (tr) pstate(*tr->os, "output state:", st.s.data());
}

static void permute_inv(State& st, int rounds) {
    static int INV[256];
    static bool init = false;
    if (!init) {
        for (int x = 1; x < 256; x += 2)
            for (int y = 1; y < 256; y += 2)
                if ((x * y) % 256 == 1) INV[x] = y;
        init = true;
    }
    auto& s = st.s;
    for (int r = rounds - 1; r >= 0; r--) {
        std::array<u8, 32> t{};
        for (int i = 0; i < 32; i++) t[PI(i)] = s[i];
        s = t;
        for (int i = 31; i >= 0; i--) s[i] ^= rotl8(s[(i + 1) & 31], 3);
        for (int i = 31; i >= 0; i--) {
            int m = s[(i + 11) & 31] | 1;
            s[i] = (u8)(((int)s[i] - RC(r, i)) * INV[m]);
        }
    }
}

// ----------------------------------------------------------------------------
//  Authenticated encryption / decryption
// ----------------------------------------------------------------------------
struct AeadResult {
    Bytes out;
    Bytes tag;
};

static AeadResult aead_run(bool dec, const Bytes& key, const Bytes& nonce, const Bytes& ad, const Bytes& in, int rounds,
                           Trace* tr = nullptr) {
    if (key.size() != KEY_BYTES) throw std::runtime_error("key must be exactly 16 bytes (32 hex digits)");
    if (nonce.size() != NONCE_BYTES) throw std::runtime_error("nonce must be exactly 16 bytes (32 hex digits)");
    State st;
    Bytes loaded;
    loaded.insert(loaded.end(), key.begin(), key.end());
    loaded.insert(loaded.end(), nonce.begin(), nonce.end());
    for (int i = 0; i < 32; i++) st.s[i] = loaded[i] ^ CONSTB(i);
    st.s[31] ^= (u8)rounds;
    
    permute(st, rounds, tr, "init 1");
    for (int i = 0; i < 16; i++) st.s[8 + i] ^= key[i];
    permute(st, rounds, tr, "init 2");

    Bytes adp = ad;
    adp.push_back(0x80);
    while (adp.size() % 8) adp.push_back(0);
    for (size_t b = 0; b < adp.size(); b += 8) {
        for (int i = 0; i < 8; i++) st.s[i] ^= adp[b + i];
        permute(st, rounds, tr, "absorb AD");
    }
    st.s[31] ^= 1;

    Bytes out;
    size_t pos = 0;
    while (pos < in.size()) {
        size_t n = std::min<size_t>(8, in.size() - pos);
        for (size_t i = 0; i < n; i++) {
            u8 x = in[pos + i], ks = st.s[i];
            u8 y = x ^ ks;
            u8 p = dec ? y : x;
            out.push_back(y);
            st.s[i] ^= p;
        }
        if (n < 8) {
            st.s[n] ^= 0x80;
            st.s[31] ^= 2;
        }
        permute(st, rounds, tr, "message block");
        pos += n;
    }
    if (in.size() % 8 == 0) {
        st.s[0] ^= 0x80;
        st.s[31] ^= 2;
        permute(st, rounds, tr, "final padding block");
    }

    for (int i = 0; i < 16; i++) st.s[8 + i] ^= key[i];
    permute(st, rounds, tr, "tag 1");
    Bytes tag(st.s.begin(), st.s.begin() + 8);
    permute(st, rounds, tr, "tag 2");
    tag.insert(tag.end(), st.s.begin(), st.s.begin() + 8);
    return {out, tag};
}

static bool ct_equal(const Bytes& a, const Bytes& b) {
    if (a.size() != b.size()) return false;
    u8 d = 0;
    for (size_t i = 0; i < a.size(); i++) d |= a[i] ^ b[i];
    return d == 0;
}
static Bytes encrypt_pkg(const Bytes& key, const Bytes& nonce, const Bytes& ad, const Bytes& pt, int rounds, Trace* tr = nullptr) {
    AeadResult r = aead_run(false, key, nonce, ad, pt, rounds, tr);
    Bytes o = r.out;
    o.insert(o.end(), r.tag.begin(), r.tag.end());
    return o;
}
static bool decrypt_pkg(const Bytes& key, const Bytes& nonce, const Bytes& ad, const Bytes& ctTag, int rounds, Bytes& pt, Trace* tr = nullptr) {
    if (ctTag.size() < TAG_BYTES) return false;
    Bytes ct(ctTag.begin(), ctTag.end() - TAG_BYTES), tag(ctTag.end() - TAG_BYTES, ctTag.end());
    AeadResult r = aead_run(true, key, nonce, ad, ct, rounds, tr);
    bool ok = ct_equal(r.tag, tag);
    if (ok) pt = r.out;
    return ok;
}

// ----------------------------------------------------------------------------
//  Utilities & Input Helpers
// ----------------------------------------------------------------------------
static Bytes randomBytes(size_t n) {
    std::random_device rd;
    Bytes b(n);
    for (auto& x : b) x = (u8)rd();
    return b;
}
static Bytes demoKey() {
    Bytes k(16);
    for (int i = 0; i < 16; i++) k[i] = (u8)(i * 17 + 5);
    return k;
}
static Bytes demoNonce() {
    Bytes k(16);
    for (int i = 0; i < 16; i++) k[i] = (u8)(i * 29 + 101);
    return k;
}
static std::string readLine(const std::string& prompt, const std::string& def = "") {
    std::cout << prompt;
    if (!def.empty()) std::cout << " [" << def << "]";
    std::cout << ": " << std::flush;
    std::string s;
    if (!std::getline(std::cin, s)) { std::cout << "\n"; std::exit(0); }
    if (s.empty()) return def;
    return s;
}

// ----------------------------------------------------------------------------
//  Sample Demonstration Runner
// ----------------------------------------------------------------------------
static void runSampleInputDemo() {
    std::cout << "\n=======================================================================\n";
    std::cout << "          ALSC-2 BUILT-IN SAMPLE INPUT DEMONSTRATION                   \n";
    std::cout << "=======================================================================\n";

    // 1. Define Sample Inputs
    Bytes sampleKey = demoKey();
    Bytes sampleNonce = demoNonce();
    Bytes sampleAd = toBytes("hdr");
    Bytes samplePlaintext = toBytes("HELLO");
    int rounds = 24;

    std::cout << " [1] SAMPLE INPUT PARAMETERS:\n";
    std::cout << "   - Key (16B / 32 hex) : " << hexs(sampleKey, false) << "\n";
    std::cout << "   - Nonce (16B / 32 hex): " << hexs(sampleNonce, false) << "\n";
    std::cout << "   - Associated Data    : header (\"hdr\")\n";
    std::cout << "   - Message (Plaintext): \"HELLO\"\n";
    std::cout << "   - Permutation Rounds : " << rounds << "\n\n";

    // 2. Run Encryption
    std::cout << " [2] RUNNING ENCRYPTION...\n";
    Bytes pkg = encrypt_pkg(sampleKey, sampleNonce, sampleAd, samplePlaintext, rounds);
    
    Bytes ct(pkg.begin(), pkg.end() - TAG_BYTES);
    Bytes tag(pkg.end() - TAG_BYTES, pkg.end());
    
    std::cout << "   -> Ciphertext (hex)  : " << hexs(ct, false) << "\n";
    std::cout << "   -> Authentication Tag: " << hexs(tag, false) << "\n";
    
    Bytes fullPackage = sampleNonce;
    fullPackage.insert(fullPackage.end(), pkg.begin(), pkg.end());
    std::cout << "   -> Complete Package  : " << hexs(fullPackage, false) << "\n\n";

    // 3. Run Decryption
    std::cout << " [3] RUNNING DECRYPTION (Using same key, nonce, AD, and package)...\n";
    Bytes decryptedPlaintext;
    bool success = decrypt_pkg(sampleKey, sampleNonce, sampleAd, pkg, rounds, decryptedPlaintext);

    if (success) {
        std::string decStr(decryptedPlaintext.begin(), decryptedPlaintext.end());
        std::cout << "   -> [SUCCESS] Tag verified! Decrypted message: \"" << decStr << "\"\n";
    } else {
        std::cout << "   -> [FAILED] Authentication error!\n";
    }

    // 4. Test Tamper Resistance (Negative Test)
    std::cout << "\n [4] RUNNING TAMPER RESISTANCE TEST (Modifying 1 bit of ciphertext)...\n";
    Bytes tamperedPkg = pkg;
    tamperedPkg[0] ^= 0x01; // flip a bit
    Bytes failedPlaintext;
    bool tamperSuccess = decrypt_pkg(sampleKey, sampleNonce, sampleAd, tamperedPkg, rounds, failedPlaintext);

    if (!tamperSuccess) {
        std::cout << "   -> [SUCCESS] Tampered package correctly REJECTED by authentication tag!\n";
    } else {
        std::cout << "   -> [FAILED] Tampered package was incorrectly accepted!\n";
    }
    std::cout << "=======================================================================\n\n";
}

// ----------------------------------------------------------------------------
//  Cryptanalysis Experiments (Separated Output Functions)
// ----------------------------------------------------------------------------
struct Rng {
    std::mt19937_64 g;
    explicit Rng(uint64_t seed) : g(seed) {}
    u8 byte() { return (u8)(g() & 255); }
    Bytes bytes(size_t n) { Bytes b(n); for (auto& x : b) x = byte(); return b; }
    uint32_t below(uint32_t n) { return (uint32_t)(g() % n); }
};

static std::string f(double v, int w = 7, int p = 4) {
    std::ostringstream s;
    s << std::fixed << std::setprecision(p) << std::setw(w) << v;
    return s.str();
}

struct PermRoundStat {
    double mean = 0, sd = 0, minHD = 0, maxHD = 0, byteChanged = 0, satMean = 0, satMax = 0, satPass = 0, dep = 0;
};

static std::vector<PermRoundStat> analyzePermutationSeparate(std::ostream& o, int rounds, int T, Rng& rng) {
    const int NB = 256;
    std::vector<uint32_t> cnt((size_t)rounds * NB * NB, 0);
    std::vector<double> hdsum(rounds, 0), hdsq(rounds, 0), bsum(rounds, 0);
    std::vector<int> hdmin(rounds, 257), hdmax(rounds, 0);
    long long N = (long long)NB * T;
    for (int b = 0; b < NB; b++) {
        for (int t = 0; t < T; t++) {
            State x, y;
            for (auto& v : x.s) v = rng.byte();
            y = x;
            y.s[b / 8] ^= (u8)(1 << (b % 8));
            for (int r = 0; r < rounds; r++) {
                permute_round(x, r, nullptr, false);
                permute_round(y, r, nullptr, false);
                int hd = 0, bytes = 0;
                for (int k = 0; k < 32; k++) {
                    u8 d = x.s[k] ^ y.s[k];
                    if (d) {
                        bytes++;
                        for (int bit = 0; bit < 8; bit++)
                            if (d >> bit & 1) { cnt[((size_t)r * NB + b) * NB + k * 8 + bit]++; hd++; }
                    }
                }
                hdsum[r] += hd; hdsq[r] += (double)hd * hd; bsum[r] += bytes;
                hdmin[r] = std::min(hdmin[r], hd); hdmax[r] = std::max(hdmax[r], hd);
            }
        }
    }
    double sigma = std::sqrt(0.25 / T), tol = 3 * sigma;
    std::vector<PermRoundStat> st(rounds);
    for (int r = 0; r < rounds; r++) {
        PermRoundStat& s = st[r];
        s.mean = hdsum[r] / (double)N / 256.0;
        double m = hdsum[r] / N;
        s.sd = std::sqrt(std::max(0.0, hdsq[r] / N - m * m));
        s.minHD = hdmin[r]; s.maxHD = hdmax[r];
        s.byteChanged = bsum[r] / (double)N / 32.0;
        double sumdev = 0, maxdev = 0; int pass = 0, nz = 0;
        for (int b = 0; b < NB; b++)
            for (int j = 0; j < NB; j++) {
                uint32_t c = cnt[((size_t)r * NB + b) * NB + j];
                double p = (double)c / T, dev = std::fabs(p - 0.5);
                sumdev += dev; maxdev = std::max(maxdev, dev);
                if (dev <= tol) pass++;
                if (c > 0) nz++;
            }
        s.satMean = sumdev / (NB * NB); s.satMax = maxdev; s.satPass = 100.0 * pass / (NB * NB); s.dep = 100.0 * nz / (NB * NB);
    }
    o << "\n===============================================================================\n";
    o << " [RESULT 1/4] PERMUTATION DIFFUSION & STRICT AVALANCHE CRITERION (SAC)\n";
    o << "===============================================================================\n";
    o << "  Input bit flips: 256 bit positions x " << T << " random states = " << N << " trials per round.\n";
    o << "  SAC tolerance: |p - 0.5| <= 3*sqrt(0.25/" << T << ") = " << f(tol, 0, 4) << "\n\n";
    o << "  Round | mean HD/256 | sd(bits) | min HD | max HD | bytes changed | SAC mean|p-.5| | SAC max | SAC pass% | dependency%\n";
    o << "  ------+-------------+----------+--------+--------+---------------+----------------+---------+-----------+------------\n";
    for (int r = 0; r < rounds; r++) {
        PermRoundStat& s = st[r];
        o << "  " << std::setw(5) << (r + 1) << " | " << f(s.mean, 11, 4) << " | " << f(s.sd, 8, 2) << " | " << std::setw(6) << (int)s.minHD << " | "
          << std::setw(6) << (int)s.maxHD << " | " << f(s.byteChanged, 13, 4) << " | " << f(s.satMean, 14, 4) << " | " << f(s.satMax, 7, 3) << " | "
          << f(s.satPass, 9, 2) << " | " << f(s.dep, 10, 2) << "\n";
    }
    return st;
}

struct CipherStats {
    double keyCt = 0, keyTag = 0, keyMin = 1, keyMax = 0, nonceCt = 0, nonceTag = 0, adCt = 0, adTag = 0;
};

static void analyzeCipherSeparate(std::ostream& o, int rounds, int N, int L, Rng& rng, CipherStats& cs) {
    auto enc = [&](const Bytes& k, const Bytes& n, const Bytes& ad, const Bytes& pt) { return encrypt_pkg(k, n, ad, pt, rounds); };
    auto hdRange = [](const Bytes& a, const Bytes& b, size_t from, size_t to) {
        int h = 0;
        for (size_t i = from; i < to; i++) h += popcnt8(a[i] ^ b[i]);
        return h;
    };
    size_t ctLen = L;
    struct Acc { double ct = 0, tag = 0; long n = 0; std::vector<double> perBit; double mn = 1, mx = 0; };
    auto run = [&](const char* name, int nbits, int which, Acc& acc) {
        acc.perBit.assign(nbits, 0);
        for (int t = 0; t < N; t++) {
            Bytes k = rng.bytes(16), n = rng.bytes(16), ad = rng.bytes(8), pt = rng.bytes(L);
            Bytes base = enc(k, n, ad, pt);
            for (int b = 0; b < nbits; b++) {
                Bytes k2 = k, n2 = n, a2 = ad;
                if (which == 0) k2[b / 8] ^= (u8)(1 << (b % 8));
                else if (which == 1) n2[b / 8] ^= (u8)(1 << (b % 8));
                else a2[b / 8] ^= (u8)(1 << (b % 8));
                Bytes x = enc(k2, n2, a2, pt);
                double hc = hdRange(base, x, 0, ctLen) / (8.0 * ctLen), ht = hdRange(base, x, ctLen, ctLen + 16) / 128.0;
                double all = (hc * 8.0 * ctLen + ht * 128.0) / (8.0 * ctLen + 128.0);
                acc.ct += hc; acc.tag += ht; acc.n++; acc.perBit[b] += all / N;
                acc.mn = std::min(acc.mn, all); acc.mx = std::max(acc.mx, all);
            }
        }
        (void)name;
    };
    Acc ak, an, aa;
    run("key", 128, 0, ak); run("nonce", 128, 1, an); run("ad", 64, 2, aa);
    
    o << "\n===============================================================================\n";
    o << " [RESULT 2/4] CIPHER-LEVEL CONFUSION & AVALANCHE (Key, Nonce, AD)\n";
    o << "===============================================================================\n";
    auto rep = [&](const char* title, Acc& a, int nb) {
        o << "  " << title << " (" << nb << " bits x " << N << " random trials, message " << L << " B):\n"
          << "    ciphertext bits changed : " << f(a.ct / a.n, 0, 4) << "   (ideal 0.5)\n"
          << "    tag bits changed        : " << f(a.tag / a.n, 0, 4) << "   (ideal 0.5)\n"
          << "    worst single trial      : " << f(a.mn, 0, 4) << " .. " << f(a.mx, 0, 4) << "\n\n";
    };
    rep("KEY avalanche [CONFUSION]", ak, 128);
    rep("NONCE avalanche [UNIQUENESS]", an, 128);
    rep("ASSOCIATED-DATA avalanche [AUTHENTICATION]", aa, 64);
    cs.keyCt = ak.ct / ak.n; cs.keyTag = ak.tag / ak.n; cs.nonceCt = an.ct / an.n; cs.adTag = aa.tag / aa.n;
}

static void analyzeKeystreamSeparate(std::ostream& o, int rounds, Rng& rng) {
    int KS = 65536;
    Bytes k = rng.bytes(16), n = rng.bytes(16);
    Bytes ks = encrypt_pkg(k, n, {}, Bytes(KS, 0), rounds);
    ks.resize(KS);
    long ones = 0; std::vector<long> hist(256, 0);
    for (u8 b : ks) { ones += popcnt8(b); hist[b]++; }
    double e = KS / 256.0, chi = 0, ent = 0;
    for (int i = 0; i < 256; i++) {
        chi += (hist[i] - e) * (hist[i] - e) / e;
        if (hist[i]) { double p = (double)hist[i] / KS; ent -= p * std::log2(p); }
    }
    double mean = 0; for (u8 b : ks) mean += b; mean /= KS;
    double num = 0, den = 0;
    for (int i = 0; i < KS - 1; i++) num += (ks[i] - mean) * (ks[i + 1] - mean);
    for (int i = 0; i < KS; i++) den += (ks[i] - mean) * (ks[i] - mean);
    double serial = num / den;

    o << "\n===============================================================================\n";
    o << " [RESULT 3/4] KEYSTREAM STATISTICAL RANDOMNESS TESTS\n";
    o << "===============================================================================\n";
    o << "  Sample size: " << KS << " bytes (all-zero plaintext, random key & nonce)\n"
      << "    fraction of 1-bits    : " << f((double)ones / (8.0 * KS), 0, 5) << "   (ideal 0.5)\n"
      << "    Shannon entropy       : " << f(ent, 0, 5) << " bits/byte   (ideal 8.0)\n"
      << "    chi-square, 255 dof   : " << f(chi, 0, 1) << "   (expected 255 +- 22.6)\n"
      << "    mean byte value       : " << f(mean, 0, 2) << "   (ideal 127.5)\n"
      << "    lag-1 serial corr     : " << f(serial, 0, 5) << "   (ideal 0.0)\n\n";
}

static void analyzeIntegritySeparate(std::ostream& o, int rounds, int N, Rng& rng) {
    int tot = 0, acc = 0, rt = 0, rtn = 0;
    auto enc = [&](const Bytes& k, const Bytes& n, const Bytes& ad, const Bytes& pt) { return encrypt_pkg(k, n, ad, pt, rounds); };
    for (int t = 0; t < N * 4; t++) {
        Bytes kk = rng.bytes(16), nn = rng.bytes(16), ad = rng.bytes(rng.below(12)), pt = rng.bytes(rng.below(100));
        Bytes c = enc(kk, nn, ad, pt), back;
        rtn++;
        if (decrypt_pkg(kk, nn, ad, c, rounds, back) && back == pt) rt++;
        int bit = (int)rng.below((uint32_t)c.size() * 8);
        c[bit / 8] ^= (u8)(1 << (bit % 8));
        tot++;
        if (decrypt_pkg(kk, nn, ad, c, rounds, back)) acc++;
    }
    o << "\n===============================================================================\n";
    o << " [RESULT 4/4] INTEGRITY & FORGERY RESISTANCE VERIFICATION\n";
    o << "===============================================================================\n";
    o << "  Valid round trips successful : " << rt << "/" << rtn << "\n"
      << "  Tampered messages accepted   : " << acc << "/" << tot << "  (MUST be 0 for secure AEAD)\n\n";
}

static void runAnalyze(int rounds, int T, int M, uint64_t seed, int L, const std::string& file) {
    Rng rng(seed);
    std::ostringstream ss;
    ss << "===============================================================================\n";
    ss << "  ALSC-2 FULL CRYPTANALYSIS REPORT SUITE\n";
    ss << "  rounds = " << rounds << ", trials = " << T << ", ctrials = " << M << ", seed = " << seed << "\n";
    ss << "===============================================================================\n";
    
    analyzePermutationSeparate(ss, rounds, T, rng);
    CipherStats cs;
    Rng rng2(seed);
    analyzeCipherSeparate(ss, rounds, M, L, rng2, cs);
    Rng rng3(seed);
    analyzeKeystreamSeparate(ss, rounds, rng3);
    Rng rng4(seed);
    analyzeIntegritySeparate(ss, rounds, M, rng4);

    std::cout << ss.str();
    if (!file.empty()) {
        std::ofstream out(file);
        if (!out) throw std::runtime_error("cannot write report file " + file);
        out << ss.str();
        std::cout << "\nReport saved successfully to " << file << "\n";
    }
}

static int selfTest(std::ostream& o) {
    int fail = 0;
    auto ok = [&](const std::string& name, bool c) { o << "  [" << (c ? "PASS" : "FAIL") << "] " << name << "\n"; if (!c) fail++; };
    Bytes key = demoKey(), nonce = demoNonce(), ad = toBytes("hdr"), pt = toBytes("HELLO");
    Bytes c = encrypt_pkg(key, nonce, ad, pt, DEFAULT_ROUNDS);
    ok("known-answer test (ciphertext CB B2 CE 2F 04)", hexs(Bytes(c.begin(), c.begin() + 5), false) == "CBB2CE2F04");
    ok("known-answer test (tag 7B1751A550E146C47A2B54F3108D6902)", hexs(Bytes(c.end() - 16, c.end()), false) == "7B1751A550E146C47A2B54F3108D6902");
    Bytes back;
    ok("decrypt returns HELLO", decrypt_pkg(key, nonce, ad, c, DEFAULT_ROUNDS, back) && back == pt);
    Rng rng(12345);
    bool rtOk = true;
    for (int L = 0; L <= 70; L++) {
        Bytes p = rng.bytes(L), a = rng.bytes(L % 5), k = rng.bytes(16), n = rng.bytes(16), b2;
        Bytes cc = encrypt_pkg(k, n, a, p, DEFAULT_ROUNDS);
        if (!(decrypt_pkg(k, n, a, cc, DEFAULT_ROUNDS, b2) && b2 == p)) rtOk = false;
    }
    ok("round trip, lengths 0..70", rtOk);
    int acc = 0;
    for (size_t i = 0; i < c.size() * 8; i++) { Bytes d = c; d[i / 8] ^= (u8)(1 << (i % 8)); Bytes b3; if (decrypt_pkg(key, nonce, ad, d, DEFAULT_ROUNDS, b3)) acc++; }
    ok("every single-bit change of ciphertext/tag rejected", acc == 0);
    { Bytes a2 = toBytes("hdq"), b3; ok("changed associated data rejected", !decrypt_pkg(key, nonce, a2, c, DEFAULT_ROUNDS, b3)); }
    { Bytes n2 = nonce; n2[0] ^= 1; Bytes b3; ok("changed nonce rejected", !decrypt_pkg(key, n2, ad, c, DEFAULT_ROUNDS, b3)); }
    { Bytes k2 = key; k2[0] ^= 1; Bytes b3; ok("changed key rejected", !decrypt_pkg(k2, nonce, ad, c, DEFAULT_ROUNDS, b3)); }
    bool bij = true;
    for (int t = 0; t < 200; t++) { State s; for (auto& v : s.s) v = rng.byte(); State x = s; permute(x, DEFAULT_ROUNDS); permute_inv(x, DEFAULT_ROUNDS); if (x.s != s.s) bij = false; }
    ok("permutation is invertible (200 random states)", bij);
    return fail;
}

static void printGuide() {
    std::cout << R"(
=============================================================================
 ALSC-2 USER GUIDE & INPUT FORMAT INSTRUCTIONS
=============================================================================
 INPUT FORMAT SPECIFICATIONS:
   1. Secret Key:
      - Length: Exactly 16 bytes = 32 hexadecimal characters.
      - Example: 0123456789ABCDEF0123456789ABCDEF
      - Shorthands: Enter 'random' to generate a fresh key, or 'demo' for test key.

   2. Public Nonce:
      - Length: Exactly 16 bytes = 32 hexadecimal characters.
      - Example: FEDCBA9876543210FEDCBA9876543210
      - Shorthand: Enter 'random' to auto-generate a non-repeating nonce.

   3. Associated Data (AD):
      - Format: Free-text header or metadata string (e.g. "Header-v1").
      - Optional: Leave blank if no additional header authentication is needed.

   4. Message Input:
      - Text mode ('t'): Plain text string (e.g. "Hello World!").
      - Hex mode ('h'): Hexadecimal byte string (e.g. 48656C6C6F).

   5. Package (for Decryption):
      - Concatenated hex string: Nonce (32 hex) + Ciphertext + Tag (32 hex).
=============================================================================
)";
}

static void printFormulaGuide() {
    std::cout << R"(
=============================================================================
 ALSC-2 FORMULA & WORKFLOW CHEAT SHEET
=============================================================================
 PARAMETERS:
   Key K             : 16 bytes = 128 bits
   Nonce N           : 16 bytes = 128 bits
   State S           : 32 bytes = 256 bits
   Rate              : 8 bytes = 64 bits per block
   Tag               : 16 bytes = 128 bits
=============================================================================
)";
}

static void showPackage(const Bytes& nonce, const Bytes& ctTag) {
    Bytes ct(ctTag.begin(), ctTag.end() - TAG_BYTES), tag(ctTag.end() - TAG_BYTES, ctTag.end());
    std::cout << "\n+---------------- ENCRYPTION RESULT ----------------\n";
    std::cout << "| Nonce      : " << hexs(nonce, false) << "\n";
    std::cout << "| Ciphertext : " << (ct.empty() ? "(empty)" : hexs(ct, false)) << "\n";
    std::cout << "| Tag        : " << hexs(tag, false) << "\n";
    Bytes pkg = nonce; pkg.insert(pkg.end(), ctTag.begin(), ctTag.end());
    std::cout << "| PACKAGE (Give this + Key to receiver):\n|   " << hexs(pkg, false) << "\n";
    std::cout << "+---------------------------------------------------\n";
}

static void showPlain(const Bytes& pt) {
    std::string txt;
    bool printable = true;
    for (u8 b : pt) { if (b < 32 || b > 126) { printable = false; txt += '.'; } else txt += (char)b; }
    std::cout << "\n+---------------- DECRYPTION RESULT ----------------\n";
    std::cout << "| Hex  : " << (pt.empty() ? "(empty)" : hexs(pt)) << "\n";
    std::cout << "| Text : " << txt << (printable ? "" : " (non-printable bytes shown as '.')") << "\n";
    std::cout << "+---------------------------------------------------\n";
}

static int getInt(const std::string& s, int lo, int hi, const std::string& what) {
    try {
        size_t p = 0; long v = std::stol(s, &p);
        if (p != s.size() || v < lo || v > hi) throw 1;
        return (int)v;
    } catch (...) { throw std::runtime_error(what + " must be a whole number between " + std::to_string(lo) + " and " + std::to_string(hi)); }
}

static void doEncrypt(const Bytes& key, const Bytes& nonce, const Bytes& ad, const Bytes& pt, int rounds, int traceLevel) {
    Trace tr; tr.level = traceLevel;
    Bytes c = encrypt_pkg(key, nonce, ad, pt, rounds, traceLevel > 0 ? &tr : nullptr);
    showPackage(nonce, c);
}

static bool doDecrypt(const Bytes& key, const Bytes& pkg, const Bytes& ad, int rounds, int traceLevel) {
    if (pkg.size() < NONCE_BYTES + TAG_BYTES) throw std::runtime_error("package too short: needs nonce (16 B) + tag (16 B) at least");
    Bytes nonce(pkg.begin(), pkg.begin() + NONCE_BYTES), rest(pkg.begin() + NONCE_BYTES, pkg.end()), pt;
    Trace tr; tr.level = traceLevel;
    bool ok = decrypt_pkg(key, nonce, ad, rest, rounds, pt, traceLevel > 0 ? &tr : nullptr);
    if (ok) showPlain(pt);
    else std::cout << "\n*** AUTHENTICATION FAILED: Wrong key, modified data, or wrong parameters. Nothing decrypted. ***\n";
    return ok;
}

static void runDemo(int level) {
    Bytes key = demoKey(), nonce = demoNonce(), ad = toBytes("hdr"), pt = toBytes("HELLO");
    std::cout << "\n--- WORKED PRESENTATION DEMO (Encrypting 'HELLO') ---\n";
    Trace tr; tr.level = level;
    Bytes c = encrypt_pkg(key, nonce, ad, pt, DEFAULT_ROUNDS, &tr);
    showPackage(nonce, c);
    std::cout << "\nNow attempting decryption with identical parameters:\n";
    Trace tr2; tr2.level = level;
    Bytes back;
    bool ok = decrypt_pkg(key, nonce, ad, c, DEFAULT_ROUNDS, back, &tr2);
    if (ok) showPlain(back);
}

// ----------------------------------------------------------------------------
//  Interactive UI Engine
// ----------------------------------------------------------------------------
static void menu() {
    std::cout << "\n=======================================================================\n";
    std::cout << "  ALSC-2 EDUCATIONAL CIPHER & CRYPTANALYSIS TOOLKIT (User-Friendly Edition)\n";
    std::cout << "  EXPERIMENTAL DESIGN - FOR EDUCATIONAL USE ONLY\n";
    std::cout << "=======================================================================\n";
    
    while (true) {
        std::cout << "\n---------------------------- MAIN MENU ----------------------------\n";
        std::cout << " [1] Encrypt a message      (Interactive input with format guidance)\n";
        std::cout << " [2] Decrypt a package      (Enter package hex & key)\n";
        std::cout << " [3] Worked presentation demo (Step-by-step trace of 'HELLO')\n";
        std::cout << " [4] Run Sample Input Demo  (Automatic demonstration with sample data)\n";
        std::cout << " [5] Cryptanalysis Suite    (View individual cryptanalysis results)\n";
        std::cout << " [6] Run Self-Test Suite    (Known-answer, round-trip, & tamper checks)\n";
        std::cout << " [7] User Guide & Input Instructions\n";
        std::cout << " [8] Formula & Workflow Cheat Sheet\n";
        std::cout << " [0] Exit\n";
        std::cout << "-------------------------------------------------------------------\n";
        
        std::string c = readLine("Select option", "1");
        try {
            if (c == "0") {
                std::cout << "Exiting ALSC-2 toolkit. Goodbye!\n";
                return;
            }
            else if (c == "1") {
                std::cout << "\n--- ENCRYPTION INPUT SETUP ---\n";
                std::string ks = readLine(" Key (32 hex digits, 'random', or 'demo')", "random");
                Bytes key = (ks == "random") ? randomBytes(16) : (ks == "demo") ? demoKey() : parseHex(ks, "key");
                if (ks == "random") std::cout << "  -> Generated Key: " << hexs(key, false) << "\n";

                std::string ns = readLine(" Nonce (32 hex digits or 'random')", "random");
                Bytes nonce = (ns == "random") ? randomBytes(16) : parseHex(ns, "nonce");

                std::string adStr = readLine(" Associated Data (optional header)", "");
                Bytes ad = toBytes(adStr);

                std::string mode = readLine(" Message mode ('t' for text string, 'h' for hex bytes)", "t");
                Bytes pt = (mode == "h") ? parseHex(readLine(" Message Hex"), "message") 
                                         : toBytes(readLine(" Message Text"));

                int rounds = getInt(readLine(" Permutation rounds (1-64)", "24"), 1, 64, "rounds");
                int lv = getInt(readLine(" Trace detail level (0-2)", "0"), 0, 2, "trace level");

                doEncrypt(key, nonce, ad, pt, rounds, lv);
            }
            else if (c == "2") {
                std::cout << "\n--- DECRYPTION INPUT SETUP ---\n";
                Bytes key = parseHex(readLine(" Key (32 hex digits)"), "key");
                Bytes pkg = parseHex(readLine(" Package Hex (Nonce[32hex] + Ciphertext + Tag[32hex])"), "package");
                Bytes ad = toBytes(readLine(" Associated Data (must match encryption AD)", ""));
                int rounds = getInt(readLine(" Permutation rounds (1-64)", "24"), 1, 64, "rounds");
                int lv = getInt(readLine(" Trace detail level (0-2)", "0"), 0, 2, "trace level");

                bool success = doDecrypt(key, pkg, ad, rounds, lv);
                if (success) {
                    std::cout << "  -> Status: Decryption successful & tag verified!\n";
                }
            }
            else if (c == "3") {
                int lv = getInt(readLine("Trace detail level (0-2)", "1"), 0, 2, "level");
                runDemo(lv);
            }
            else if (c == "4") {
                runSampleInputDemo();
            }
            else if (c == "5") {
                while (true) {
                    std::cout << "\n================= CRYPTANALYSIS SUBMENU =================\n";
                    std::cout << " [1] Result 1: Permutation Diffusion & SAC Analysis\n";
                    std::cout << " [2] Result 2: Cipher Confusion & Avalanche\n";
                    std::cout << " [3] Result 3: Keystream Statistical Randomness\n";
                    std::cout << " [4] Result 4: Integrity & Tamper Resistance\n";
                    std::cout << " [5] Run All & Export Report to File\n";
                    std::cout << " [0] Return to Main Menu\n";
                    std::string subC = readLine("Select option", "1");
                    if (subC == "0") break;

                    int rounds = getInt(readLine(" Rounds", "24"), 1, 64, "rounds");
                    uint64_t seed = (uint64_t)getInt(readLine(" Random seed", "1"), 0, 2000000000, "seed");

                    if (subC == "1") {
                        int T = getInt(readLine(" Trials per bit", "200"), 20, 5000, "trials");
                        Rng rng(seed);
                        std::ostringstream oss;
                        analyzePermutationSeparate(oss, rounds, T, rng);
                        std::cout << oss.str();
                    } else if (subC == "2") {
                        int M = getInt(readLine(" Cipher trials", "100"), 10, 2000, "trials");
                        Rng rng(seed);
                        CipherStats cs;
                        std::ostringstream oss;
                        analyzeCipherSeparate(oss, rounds, M, 64, rng, cs);
                        std::cout << oss.str();
                    } else if (subC == "3") {
                        Rng rng(seed);
                        std::ostringstream oss;
                        analyzeKeystreamSeparate(oss, rounds, rng);
                        std::cout << oss.str();
                    } else if (subC == "4") {
                        int M = getInt(readLine(" Integrity trials", "100"), 10, 2000, "trials");
                        Rng rng(seed);
                        std::ostringstream oss;
                        analyzeIntegritySeparate(oss, rounds, M, rng);
                        std::cout << oss.str();
                    } else if (subC == "5") {
                        int T = getInt(readLine(" Trials per bit", "200"), 20, 5000, "trials");
                        int M = getInt(readLine(" Cipher trials", "100"), 10, 2000, "trials");
                        std::string file = readLine(" Report file name", "alsc2_analysis.txt");
                        runAnalyze(rounds, T, M, seed, 64, file);
                    }
                }
            }
            else if (c == "6") {
                std::cout << "\n--- RUNNING SELF-TEST SUITE ---\n";
                int failures = selfTest(std::cout);
                if (failures == 0) std::cout << "\n  [SUCCESS] ALL SELF-TESTS PASSED PERFECTLY!\n";
                else std::cout << "\n  [FAILURE] SOME TESTS FAILED (" << failures << ").\n";
            }
            else if (c == "7") { printGuide(); }
            else if (c == "8") { printFormulaGuide(); }
            else { std::cout << "  Invalid option. Choose 0-8.\n"; }
        } catch (const std::exception& e) {
            std::cout << "\n  [ERROR]: " << e.what() << "\n\n";
        }
    }
}

// ----------------------------------------------------------------------------
//  Command Line Interface Options
// ----------------------------------------------------------------------------
struct Opts {
    std::map<std::string, std::string> kv;
    bool verbose = false, detail = false;
    std::string cmd;
};

static Opts parseArgs(int argc, char** argv) {
    Opts o;
    if (argc > 1) o.cmd = argv[1];
    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--verbose") { o.verbose = true; continue; }
        if (a == "--detail") { o.verbose = true; o.detail = true; continue; }
        if (a.rfind("--", 0) == 0) {
            if (i + 1 >= argc) throw std::runtime_error("option " + a + " needs a value");
            o.kv[a.substr(2)] = argv[++i];
        } else throw std::runtime_error("unexpected argument '" + a + "'");
    }
    return o;
}

static void printHelp() {
    std::cout << "ALSC-2 Educational Cipher Toolkit\n"
                 "Usage:\n"
                 "  ./alsc2                       Interactive menu mode\n"
                 "  ./alsc2 sample                Run built-in sample input demo\n"
                 "  ./alsc2 enc     [--key HEX|random] [--nonce HEX|random] [--ad TEXT] (--text TEXT | --hex HEX)\n"
                 "  ./alsc2 dec      --key HEX --data PACKAGE_HEX [--ad TEXT]\n"
                 "  ./alsc2 demo                  Worked HELLO example\n"
                 "  ./alsc2 selftest              Run verification tests\n";
}

int main(int argc, char** argv) {
    try {
        if (argc < 2) { menu(); return 0; }
        Opts o = parseArgs(argc, argv);
        auto get = [&](const std::string& k, const std::string& d = "") { auto it = o.kv.find(k); return it == o.kv.end() ? d : it->second; };
        int rounds = getInt(get("rounds", "24"), 1, 64, "--rounds");
        int level = o.detail ? 2 : (o.verbose ? 1 : 0);

        if (o.cmd == "help" || o.cmd == "--help" || o.cmd == "-h") printHelp();
        else if (o.cmd == "sample") runSampleInputDemo();
        else if (o.cmd == "guide") printGuide();
        else if (o.cmd == "formulas") printFormulaGuide();
        else if (o.cmd == "selftest") { int fl = selfTest(std::cout); return fl ? 1 : 0; }
        else if (o.cmd == "demo") runDemo(o.detail ? 2 : 1);
        else if (o.cmd == "enc") {
            std::string ks = get("key", "demo");
            Bytes key = ks == "random" ? randomBytes(16) : parseHex(ks, "--key");
            std::string ns = get("nonce", "demo");
            Bytes nonce = ns == "random" ? randomBytes(16) : parseHex(ns, "--nonce");
            Bytes pt;
            if (o.kv.count("hex")) pt = parseHex(get("hex"), "--hex");
            else if (o.kv.count("text")) pt = toBytes(get("text"));
            else pt = toBytes("HELLO"); // default sample text
            doEncrypt(key, nonce, toBytes(get("ad", "hdr")), pt, rounds, level);
        } else if (o.cmd == "dec") {
            if (!o.kv.count("key") || !o.kv.count("data")) throw std::runtime_error("dec needs --key HEX and --data PACKAGE_HEX");
            return doDecrypt(parseHex(get("key"), "--key"), parseHex(get("data"), "--data"), toBytes(get("ad")), rounds, level) ? 0 : 2;
        } else { std::cerr << "unknown command '" << o.cmd << "'\n"; printHelp(); return 1; }
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
    return 0;
}