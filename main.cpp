// ============================================================================
// SleepAnywhere - rest anywhere in ATS through the game's native resting screen
// ============================================================================
//
// Pressing the hotkey (default F8) opens the same RESTING screen the game
// itself shows on rest-area triggers, built by the native UI loader and
// pushed onto the native window stack. There is intentionally no fallback:
// either the real screen opens, or nothing happens.
//
// All native addresses are resolved at load time by scanning the game's
// .text section for instruction patterns; no offsets are hardcoded.
// RIP-relative operands are extracted from the matched instructions, so
// data objects are located exactly the way the game itself locates them.
// If a game update breaks a pattern, only the feature behind it disables
// itself - the plugin never writes, hooks or patches game memory, it only
// ever calls existing code the way the game does.
//
// Multiplayer: resting is refused in Convoy sessions (type byte at
// session+0xb is 8/9), and also when the session cannot be verified at all.

#include <windows.h>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <vector>

#include "include/scssdk_telemetry.h"

namespace {

// ------------------------------------------------------------ configuration -

struct Config {
    int  hotkeyVk         = VK_F8;
    bool requireStopped   = true;
    bool requireEngineOff = true;
    bool requireLightsOff = true;
    bool notifyReady      = true;
    bool notifyDenied     = true;
    int  notifyType       = 2;   // the style the game itself uses for guidance hints
    char notifyText[128]  = "You can rest - press F8";
};
Config g_cfg;

scs_log_t g_log = nullptr;

void Log(const char* fmt, ...) {
    if (!g_log) return;
    char buf[512];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_log(SCS_LOG_TYPE_message, buf);
}

// ---------------------------------------------------- native function types -

// open_screen(ui, 1) - builds /ui/time_skip.sii through the native .sii
// loader and pushes it on the window stack, exactly like a rest-area trigger.
// ui = [[game_singleton]+0x31b0]+0x30.
typedef void (*OpenScreenFn)(void* ui, uint8_t flag);

// hint(mgr=ui+0xd8, &text, params, type, params, 3, 0, type, 0xffff, 0, &dedupe)
// Native top-center gameplay hint display. text = locale key "@@...@@" or plain
// text, params = the game's shared empty-params object.
typedef void (*HintFn)(void* mgr, const char** text, void* params, int type,
                       void* s5, int s6, int s7, int s8, uint64_t s9, void* s10, void* s11);

// -------------------------------------------------------- signature scanning -
//
// Instruction patterns scanned in .text (?? = any byte). Long enough to be
// unique and to survive recompilation of unrelated code. Several patterns
// double as validators: the structure offsets they bake in (+0x31b0, +0x30,
// the session type byte at +0xb) are correct by construction when matched.

// open_screen: prologue through the virtual dispatch of the .sii loader.
const char* SIG_OPEN_SCREEN =
    "40 57 48 83 EC 40 48 8B F9 84 D2 0F 84 ?? ?? ?? ?? B9 04 00 00 00 48 89 5C 24 50"
    " E8 ?? ?? ?? ?? 48 8D 1D ?? ?? ?? ?? 48 8B C8 48 8B D3 4C 8B 00 41 FF 50 20 84 C0"
    " 0F 84 ?? ?? ?? ?? 48 8D 05";

// hint display function prologue.
const char* SIG_HINT =
    "44 89 4C 24 20 4C 89 44 24 18 48 89 54 24 10 55 57 41 56 48 83 EC 60"
    " 80 79 38 00 4D 8B F0 4C 8B C2 49 63 E9 48 8B F9";

// The hint empty-params object, from a site that also loads the economy
// pointer (the extra bytes keep the pattern unique; only params is used):
//   call ... ; mov rax,[rip+x] ; lea r14,[rip+y] <- params ; test rax,rax ...
const char* SIG_HINT_PARAMS =
    "E8 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 4C 8D 35 ?? ?? ?? ?? 48 85 C0 0F 84"
    " ?? ?? ?? ?? 8B 90 74 04 00 00 85 D2";

// Game singleton slot. The UI chain itself is inside the pattern, so a match
// validates the offsets used by UiObject():
//   mov rax,[rip+x] ; mov rcx,[rax+0x31b0] ; mov rax,[rcx+0x30] ; cmp [rax+0x10],0
const char* SIG_GAME_CHAIN =
    "48 8B 05 ?? ?? ?? ?? 48 8B 88 B0 31 00 00 48 8B 41 30 83 78 10 00";

// Session pointer slot, from a tiny self-contained helper that itself reads
// the type byte at session+0xb:
//   mov rax,[rip+x] ; test rax,rax ; jz ; cmp byte [rax+0xb],1 ; jne ; mov al,1 ; ret ; xor al,al ; ret
const char* SIG_SESSION =
    "48 8B 05 ?? ?? ?? ?? 48 85 C0 74 09 80 78 0B 01 75 03 B0 01 C3 32 C0 C3";

struct Sig {
    std::vector<int> bytes;   // -1 = wildcard byte
};

Sig ParseSig(const char* hex) {
    Sig s;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    while (*hex) {
        while (*hex == ' ') ++hex;
        if (!*hex) break;
        if (hex[0] == '?') {
            s.bytes.push_back(-1);
            ++hex;
            if (*hex == '?') ++hex;   // tolerate both "?" and "??"
        } else {
            s.bytes.push_back((nib(hex[0]) << 4) | nib(hex[1]));
            hex += 2;
        }
    }
    return s;
}

// First match of sig in [start, start+size), or 0.
uintptr_t ScanSig(uintptr_t start, size_t size, const Sig& sig) {
    if (!start || sig.bytes.empty() || size <= sig.bytes.size()) return 0;
    const uint8_t* cur = reinterpret_cast<const uint8_t*>(start);
    const uint8_t* end = cur + size - sig.bytes.size();
    const uint8_t first = static_cast<uint8_t>(sig.bytes[0]);
    while (cur < end) {
        const uint8_t* hit = static_cast<const uint8_t*>(memchr(cur, first, end - cur));
        if (!hit) break;
        bool ok = true;
        for (size_t j = 1; j < sig.bytes.size(); j++) {
            if (sig.bytes[j] >= 0 && hit[j] != static_cast<uint8_t>(sig.bytes[j])) { ok = false; break; }
        }
        if (ok) return reinterpret_cast<uintptr_t>(hit);
        cur = hit + 1;
    }
    return 0;
}

// Computes the target of a rip-relative instruction: rel32 sits relOff bytes
// into the instruction and is relative to the instruction end.
uintptr_t RipTarget(uintptr_t instrStart, size_t instrLen, size_t relOff) {
    const int32_t rel = *reinterpret_cast<const int32_t*>(instrStart + relOff);
    return instrStart + instrLen + rel;
}

// ---------------------------------------------------------------- resolution -

OpenScreenFn g_openScreen = nullptr;
HintFn       g_hint       = nullptr;
uintptr_t    g_base        = 0;
uintptr_t    g_gameSlot    = 0;   // memory location holding the game singleton
uintptr_t    g_sessionSlot = 0;   // memory location holding the session object
uintptr_t    g_hintParams  = 0;   // the shared empty-params object (lea target)

std::atomic<bool> g_screenOk{false};
std::atomic<bool> g_hintOk{false};
std::atomic<bool> g_resolved{false};
std::atomic<bool> g_pendingRest{false};
std::atomic<bool> g_pendingDenied{false};

// Resolves every native address by pattern scanning. Runs once, lazily,
// on the first frame / hotkey press.
void ResolveNatives() {
    g_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    if (!g_base) return;

    // locate the .text section of the main module
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_base);
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(g_base + dos->e_lfanew);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    uintptr_t textStart = 0;
    size_t    textSize  = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (memcmp(sec[i].Name, ".text", 5) == 0) {
            textStart = g_base + sec[i].VirtualAddress;
            textSize  = sec[i].Misc.VirtualSize;
            break;
        }
    }
    if (!textStart) {
        Log("SleepAnywhere: could not locate the .text section, plugin disabled");
        g_resolved.store(true);
        return;
    }

    if (uintptr_t m = ScanSig(textStart, textSize, ParseSig(SIG_OPEN_SCREEN))) {
        g_openScreen = reinterpret_cast<OpenScreenFn>(m);
    }
    if (uintptr_t m = ScanSig(textStart, textSize, ParseSig(SIG_HINT))) {
        g_hint = reinterpret_cast<HintFn>(m);
    }
    if (uintptr_t m = ScanSig(textStart, textSize, ParseSig(SIG_HINT_PARAMS))) {
        g_hintParams = RipTarget(m + 12, 7, 3);   // lea r14,[rip+x]
    }
    if (uintptr_t m = ScanSig(textStart, textSize, ParseSig(SIG_GAME_CHAIN))) {
        g_gameSlot = RipTarget(m, 7, 3);          // mov rax,[rip+x]
    }
    if (uintptr_t m = ScanSig(textStart, textSize, ParseSig(SIG_SESSION))) {
        g_sessionSlot = RipTarget(m, 7, 3);       // mov rax,[rip+x]
    }

    g_screenOk.store(g_openScreen != nullptr && g_gameSlot != 0);
    g_hintOk.store(g_hint != nullptr && g_hintParams != 0);
    Log("SleepAnywhere: scan results - screen=%d hint=%d game=%d session=%d params=%d",
        (int)g_screenOk.load(), (int)g_hintOk.load(),
        g_gameSlot != 0, g_sessionSlot != 0, g_hintParams != 0);
    if (!g_screenOk.load())
        Log("SleepAnywhere: native rest screen unavailable (game update?) - plugin disabled");
    if (!g_sessionSlot)
        Log("SleepAnywhere: session info unresolved - resting disabled as a multiplayer precaution");
    g_resolved.store(true);
}

// ------------------------------------------------------------- native calls -

// [[game_singleton]+0x31b0]+0x30 - both offsets validated by the pattern.
void* UiObject() {
    if (!g_gameSlot) return nullptr;
    void* game = *reinterpret_cast<void**>(g_gameSlot);
    void* mgr  = game ? *reinterpret_cast<void**>(reinterpret_cast<char*>(game) + 0x31b0) : nullptr;
    return mgr ? *reinterpret_cast<void**>(reinterpret_cast<char*>(mgr) + 0x30) : nullptr;
}

// Posts a native gameplay hint (top-center). Must run on the game thread.
void PostHint(const char* text) {
    void* ui = UiObject();
    if (!ui || !g_hintOk.load()) return;
    void* params = reinterpret_cast<void*>(g_hintParams);
    const char* key = text;
    struct { uint8_t flag; uint8_t pad[3]; int32_t id; } dedupe = { 0, {0,0,0}, 0 };
    const int t = g_cfg.notifyType;
    g_hint(reinterpret_cast<char*>(ui) + 0xd8, &key, params, t,
           params, 3, 0, t, 0xffffull, nullptr, &dedupe);
}

bool MultiplayerSession() {
    if (!g_sessionSlot) return false;
    uintptr_t sess = *reinterpret_cast<uintptr_t*>(g_sessionSlot);
    if (!sess) return false;
    uint8_t type = *reinterpret_cast<uint8_t*>(sess + 0xb);
    return type == 8 || type == 9;
}

// Opens the native resting screen. Runs on the game thread (frame_end).
void DoRest() {
    if (!g_sessionSlot) {
        Log("SleepAnywhere: refusing to rest - cannot verify the session type (multiplayer precaution)");
        return;
    }
    if (MultiplayerSession()) {
        Log("SleepAnywhere: refusing to rest in multiplayer session");
        return;
    }
    void* ui = UiObject();
    if (!ui) { Log("SleepAnywhere: no ui object (in menu?)"); return; }
    g_openScreen(ui, 1);
    Log("SleepAnywhere: rest screen opened");
}

// ---------------------------------------------------------- telemetry state -

std::atomic<bool>     g_running{false};
std::atomic<bool>     g_gameActive{false};
std::atomic<float>    g_speed{999.0f};
std::atomic<bool>     g_engineOn{true};
std::atomic<uint32_t> g_lightsOn{1};   // bitmask: bit0 parking, bit1 low, bit2 high
HANDLE                g_worker = nullptr;
HINSTANCE             g_hinst = nullptr;

bool RestConditionsMet() {
    if (g_cfg.requireStopped   && fabsf(g_speed.load()) > 0.5f) return false;
    if (g_cfg.requireEngineOff && g_engineOn.load())            return false;
    if (g_cfg.requireLightsOff && g_lightsOn.load() != 0)       return false;
    return true;
}

// Denial message composed on the worker thread and consumed on the game
// thread (single-producer single-consumer, guarded by g_pendingDenied).
char g_deniedMsg[256] = {};

void OnHotkey() {
    if (!g_resolved.load()) ResolveNatives();
    if (!g_screenOk.load()) return;   // scan results already logged

    if (!RestConditionsMet()) {
        // compose the "what's missing" list, then let the game thread notify
        const char* parts[3];
        int n = 0;
        if (g_cfg.requireStopped && fabsf(g_speed.load()) > 0.5f) {
            parts[n++] = "stop the truck";
            Log("SleepAnywhere: truck is moving (%.1f m/s) - stop first", g_speed.load());
        }
        if (g_cfg.requireEngineOff && g_engineOn.load()) {
            parts[n++] = "turn off the engine";
            Log("SleepAnywhere: engine is running - switch it off first");
        }
        if (g_cfg.requireLightsOff && g_lightsOn.load() != 0) {
            parts[n++] = "turn off the lights";
            Log("SleepAnywhere: lights are on - switch them off first");
        }
        strncpy(g_deniedMsg, "You cannot rest yet", sizeof(g_deniedMsg) - 1);
        g_deniedMsg[sizeof(g_deniedMsg) - 1] = 0;
        for (int i = 0; i < n; i++) {
            strncat(g_deniedMsg, i ? ", " : " - ", sizeof(g_deniedMsg) - strlen(g_deniedMsg) - 1);
            strncat(g_deniedMsg, parts[i], sizeof(g_deniedMsg) - strlen(g_deniedMsg) - 1);
        }
        if (g_cfg.notifyDenied && n > 0) g_pendingDenied.store(true);
        return;
    }
    g_pendingRest.store(true);
}

DWORD WINAPI WorkerThread(LPVOID) {
    bool keyWasDown = false;
    while (g_running.load()) {
        bool down = (GetAsyncKeyState(g_cfg.hotkeyVk) & 0x8000) != 0;
        if (down && !keyWasDown && g_gameActive.load()) OnHotkey();
        keyWasDown = down;
        Sleep(33);
    }
    return 0;
}

// ------------------------------------------------------------ sdk plumbing -

void LoadConfig() {
    char path[MAX_PATH] = {};
    GetModuleFileNameA(g_hinst, path, MAX_PATH);
    char* slash = strrchr(path, '\\');
    if (slash) strcpy(slash + 1, "SleepAnywhere.ini");

    g_cfg.hotkeyVk         = GetPrivateProfileIntA("sleep", "hotkey_vk",          g_cfg.hotkeyVk, path);
    g_cfg.requireStopped   = GetPrivateProfileIntA("sleep", "require_stopped",    1, path) != 0;
    g_cfg.requireEngineOff = GetPrivateProfileIntA("sleep", "require_engine_off", 1, path) != 0;
    g_cfg.requireLightsOff = GetPrivateProfileIntA("sleep", "require_lights_off", 1, path) != 0;
    g_cfg.notifyReady      = GetPrivateProfileIntA("sleep", "notify_ready",       1, path) != 0;
    g_cfg.notifyDenied     = GetPrivateProfileIntA("sleep", "notify_denied",      1, path) != 0;
    g_cfg.notifyType       = GetPrivateProfileIntA("sleep", "notify_type",        2, path);
    GetPrivateProfileStringA("sleep", "notify_text", g_cfg.notifyText, g_cfg.notifyText,
                             (DWORD)sizeof(g_cfg.notifyText), path);
}

SCSAPI_VOID FrameEnd(const scs_event_t, const void*, const scs_context_t) {
    if (!g_resolved.load()) ResolveNatives();
    if (g_pendingRest.exchange(false) && g_screenOk.load()) DoRest();
    if (g_pendingDenied.exchange(false)) {
        PostHint(g_deniedMsg);
        Log("SleepAnywhere: denial hint posted");
    }

    // rest-ready notification: fires once when all conditions become true
    if (g_cfg.notifyReady && g_hintOk.load()
        && g_gameActive.load() && !MultiplayerSession()) {
        static bool wasReady = false;
        const bool ready = RestConditionsMet();
        if (ready && !wasReady) {
            PostHint(g_cfg.notifyText);
            Log("SleepAnywhere: rest-ready hint posted");
        }
        wasReady = ready;
    }
}

SCSAPI_VOID ChannelSpeed(const scs_string_t, const scs_u32_t, const scs_value_t* const value, const scs_context_t) {
    if (value && value->type == SCS_VALUE_TYPE_float)
        g_speed.store(value->value_float.value);
}

SCSAPI_VOID ChannelEngine(const scs_string_t, const scs_u32_t, const scs_value_t* const value, const scs_context_t) {
    if (value && value->type == SCS_VALUE_TYPE_bool)
        g_engineOn.store(value->value_bool.value != 0);
}

// One callback for parking / low / high beam - context carries the bit index.
SCSAPI_VOID ChannelLight(const scs_string_t, const scs_u32_t, const scs_value_t* const value, const scs_context_t ctx) {
    if (!value || value->type != SCS_VALUE_TYPE_bool) return;
    const uint32_t bit = 1u << (uint32_t)(uintptr_t)ctx;
    if (value->value_bool.value) g_lightsOn.fetch_or(bit);
    else                         g_lightsOn.fetch_and(~bit);
}

SCSAPI_VOID EventPaused(const scs_event_t, const void*, const scs_context_t) {
    g_gameActive.store(false);
}

SCSAPI_VOID EventStarted(const scs_event_t, const void*, const scs_context_t) {
    g_gameActive.store(true);
}

} // namespace

extern "C" __declspec(dllexport)
SCSAPI_RESULT scs_telemetry_init(const scs_u32_t version, const scs_telemetry_init_params_t* const params) {
    if (version != SCS_TELEMETRY_VERSION_1_00 && version != SCS_TELEMETRY_VERSION_1_01)
        return SCS_RESULT_unsupported;
    const scs_telemetry_init_params_v100_t* p = static_cast<const scs_telemetry_init_params_v100_t*>(params);
    g_log = p->common.log;
    Log("SleepAnywhere: init (game %s %u.%u)", p->common.game_name ? p->common.game_name : "?",
        SCS_GET_MAJOR_VERSION(p->common.game_version), SCS_GET_MINOR_VERSION(p->common.game_version));

    LoadConfig();

    p->register_for_channel("truck.speed", SCS_U32_NIL, SCS_VALUE_TYPE_float,
                            SCS_TELEMETRY_CHANNEL_FLAG_none, ChannelSpeed, nullptr);
    p->register_for_channel("truck.engine.enabled", SCS_U32_NIL, SCS_VALUE_TYPE_bool,
                            SCS_TELEMETRY_CHANNEL_FLAG_none, ChannelEngine, nullptr);
    p->register_for_channel("truck.light.parking", SCS_U32_NIL, SCS_VALUE_TYPE_bool,
                            SCS_TELEMETRY_CHANNEL_FLAG_none, ChannelLight, (void*)(uintptr_t)0);
    p->register_for_channel("truck.light.beam.low", SCS_U32_NIL, SCS_VALUE_TYPE_bool,
                            SCS_TELEMETRY_CHANNEL_FLAG_none, ChannelLight, (void*)(uintptr_t)1);
    p->register_for_channel("truck.light.beam.high", SCS_U32_NIL, SCS_VALUE_TYPE_bool,
                            SCS_TELEMETRY_CHANNEL_FLAG_none, ChannelLight, (void*)(uintptr_t)2);
    p->register_for_event(SCS_TELEMETRY_EVENT_frame_end, FrameEnd, nullptr);
    p->register_for_event(SCS_TELEMETRY_EVENT_paused, EventPaused, nullptr);
    p->register_for_event(SCS_TELEMETRY_EVENT_started, EventStarted, nullptr);

    g_running.store(true);
    g_worker = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
    return SCS_RESULT_ok;
}

extern "C" __declspec(dllexport)
SCSAPI_VOID scs_telemetry_shutdown(void) {
    g_running.store(false);
    if (g_worker) { WaitForSingleObject(g_worker, 6000); CloseHandle(g_worker); g_worker = nullptr; }
    g_pendingRest.store(false);
    g_log = nullptr;
}

BOOL APIENTRY DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) { g_hinst = hinst; DisableThreadLibraryCalls(hinst); }
    return TRUE;
}
