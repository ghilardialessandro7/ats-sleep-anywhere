# SleepAnywhere

**Rest anywhere in American Truck Simulator â€” through the game's own native resting screen.**

Free and open source, forever. No overlays, no hooks, no memory patching, no imitation UI:
this plugin calls the same code the game itself runs when you park in a rest area.
When you press the hotkey, what opens *is* the real RESTING screen â€” the hours slider,
the mandatory-break display, the fatigue simulation, the job timers â€” because it literally
is the game's screen, opened through the game's own code path.

```
stop the truck  ->  engine off  ->  lights off  ->  a hint appears  ->  F8  ->  sleep
```

<!-- TODO: drop a 15-second GIF here. Nothing sells this plugin like watching
     the native hint appear and the real RESTING screen open in the middle of nowhere. -->

---

## Why this exists

Real truckers don't plan their lives around designated parking bays. They pull over,
kill the engine, switch off the lights, and sleep in the cab. American Truck Simulator
already simulates all of this â€” fatigue, mandatory breaks, sleeping in your own berth â€”
but only lets you use it where a rest-area trigger happens to exist.

SleepAnywhere removes the trigger, not the simulation. Everything else stays exactly
as SCS designed it.

## Features

- **The native RESTING screen, anywhere.** Not a clone, not a lookalike â€” the actual
  `/ui/time_skip.sii` window, built by the game's own UI loader and pushed onto the
  game's own window stack, through the same code path a rest-area trigger uses.
- **Rest-ready hint.** The moment your cab becomes a valid bedroom, a native gameplay
  hint appears at the top center of the screen â€” the same guidance system the game uses for its
  own tutorials. No mods-menu clutter, no custom rendering.
- **Honest feedback.** Press the hotkey too early and the hint tells you exactly what's
  missing: `You cannot rest yet - turn off the engine, turn off the lights`. Never a
  modal dialog, never anything that blocks your view of the road.
- **Realistic conditions, configurable.** Truck stopped, engine off, lights off â€”
  all required by default, all individually toggleable.
- **Multiplayer protection that actually protects.** The plugin reads the session type
  and flatly refuses to rest in Convoy. If it cannot *verify* the session type at all,
  it refuses too â€” the safe default, always.
- **Survives game updates.** No hardcoded offsets: every native address is found at load
  time by pattern-scanning the game's code section. Small patches usually change nothing;
  bigger ones might invalidate one pattern â€” and then *only that feature* switches off,
  cleanly, while everything else keeps working. Details below.
- **Fails safe, never fails hard.** The plugin never writes to game memory, never hooks,
  never patches. It only ever *calls* code that already exists, exactly the way the game
  itself calls it. If anything is missing, you get a log line â€” not a crash.
- **Tiny and transparent.** One C++ file, a few hundred lines you can read in one sitting,
  zero dependencies beyond the official telemetry SDK. In a scene full of closed binaries,
  this one you can audit yourself before you drop it into your game.

## Installation

1. Download `SleepAnywhere.dll` and `SleepAnywhere.ini` from the
   [Releases](../../releases) page.
2. Copy both into `<ATS install>\bin\win_x64\plugins\`
   (create the `plugins` folder if it doesn't exist).
3. Start the game, then open `Documents\American Truck Simulator\game.log.txt`
   and look for:

   ```
   SleepAnywhere: scan results - screen=1 hint=1 game=1 session=1 params=1
   ```

   Every `1` is a native feature the plugin successfully located inside your game build.
4. In game: pull over, engine off, lights off â€” watch for the hint â€” press **F8**.

## Configuration

Everything lives in `SleepAnywhere.ini` next to the DLL. Restart the game after editing.

```ini
[sleep]
hotkey_vk=0x77           ; virtual-key code, 0x77 = F8 (0x78 = F9, ...)
require_stopped=1        ; truck must be stopped
require_engine_off=1     ; engine must be off
require_lights_off=1     ; parking / low / high beams must be off
notify_ready=1           ; hint when rest becomes available
notify_denied=1          ; hint listing what's missing when rest is denied
notify_type=2            ; native hint style id (2 = the game's own guidance style)
notify_text=You can rest - press F8
```

Key codes: [Microsoft virtual-key codes](https://learn.microsoft.com/en-us/windows/win32/inputdev/virtual-key-codes).
`notify_text` also accepts an in-game `@@locale_key@@` if you want a translated string instead of plain text.

There is deliberately no "instant rest" option: either the real native screen opens —
with its own hours slider, its own rules, its own consequences — or nothing happens at all.

## Compatibility

| Game | Platform | Status |
|---|---|---|
| American Truck Simulator 1.62.x | Windows 64-bit | verified |

Because the plugin scans for instruction *patterns* rather than fixed offsets, it will
keep working through most minor game updates untouched. If SCS ever changes the relevant
functions themselves, the scan results line in the log tells you exactly which feature
stepped aside â€” and the rest of the plugin keeps doing its job.

**ETS2:** not supported yet, but the technique is identical and the research groundwork
exists (see credits). Porting is a matter of re-finding the patterns â€” the tooling is
right here in the repo.

## Building from source

No Visual Studio, no build system, no ceremony. Requirements: the portable
[zig](https://ziglang.org/) toolchain (0.14.0), extracted into the project folder as
`zig-windows-x86_64-0.14.0`. Then:

```
.\build.ps1              build + verify
.\build.ps1 -Install     also copy into the game's plugins folder
.\build.ps1 -Package     also produce the release zip in .\release\
```

`build.ps1` deliberately clears the compiler cache before every build (zig can serve
stale objects otherwise) and verifies afterwards that the finished DLL actually contains
the expected feature strings — a build you can't trust is worse than no build.

The bare compile command, if you prefer doing it by hand, is a single translation unit:

```
zig c++ -shared -O2 -o SleepAnywhere.dll main.cpp
```

The official SCS telemetry SDK headers are in `include/`. That's the whole build.

## How it works â€” the technical story

Most gameplay plugins stop at the telemetry SDK, because the SDK only lets you *read*
the game. SleepAnywhere goes one careful step further: it locates and *calls* three
pieces of the game's own code.

**Nothing is hardcoded.** At load time the plugin parses the PE headers of `amtrucks.exe`,
finds the `.text` section, and scans it for instruction patterns â€” long byte sequences
with wildcards over the operands that shift between builds. Five independent patterns:

| pattern finds | what it unlocks |
|---|---|
| `open_screen` prologue + UI dispatch | the native resting screen |
| hint-display prologue | top-center native gameplay hints |
| one site referencing the hint params object | the empty-params object needed to post hints |
| the `game -> +0x31b0 -> +0x30` chain | the UI manager chain â€” and the match *validates the offsets themselves*, because they are literally inside the pattern bytes |
| a tiny session-type helper | the multiplayer check â€” and it too validates the `+0xb` type byte by construction |

RIP-relative operands are extracted straight from the matched instructions, so the data
addresses (game singleton, economy object, session object) are computed exactly the way
the game computes them â€” no pointers are ever guessed.

**Why this design survives updates:** recompiling the game shuffles addresses but rarely
rewrites these small, stable functions. A pattern match proves â€” byte by byte â€” that the
code being called is still the code we think it is, including the structure offsets baked
into the instructions. When a pattern stops matching, the feature behind it bows out and
the log says so, in plain words. This is the difference between a plugin that dies every
patch Tuesday and one that degrades like a gentleman.

**What it never does:** write to game memory, detour functions, patch bytes, inject
rendering, touch the network, or interfere with jobs/economy state beyond asking the
game to simulate rest â€” which the game then does, with its own rules, its own fatigue
model, and its own consequences.

The `tools/` folder contains the reversing utilities used for this research (an Iced-based
disassembler wrapper, cross-reference scanners, pattern uniqueness checkers). They exist
so that *anyone* can port the plugin to a future game version â€” including you, especially
if the original author is busy drinking coffee somewhere.

## FAQ

**Is this cheating?**
It changes *where* you can rest, not *what* resting does. Fatigue, mandatory break rules,
job timers and everything else are still simulated by the game itself. Whether that fits
your personal realism standard is your call â€” that's why every condition is configurable.

**Will it get me banned in Convoy multiplayer?**
The plugin refuses to operate in multiplayer sessions at all â€” and when it can't verify
the session type, it refuses too. You physically cannot trigger it there.

**Does it write to my game files or savegame?**
No. It changes nothing on disk. Rest is simulated by the game exactly as if you had used
a rest area.

**A game update came out. What now?**
Most small updates won't affect it at all â€” that's the point of the pattern scanning.
If something did break, check `game.log.txt`: the scan line tells you which feature is
missing. Updates to the plugin will be posted on the Releases page.

**Why free? What's the catch?**
There is none. It's a few hundred lines of code built on public research and the official
SDK, and the trucking-sim community deserves nice things without a paywall. The catch,
if you want one: you now owe the world one act of kindness. Any language is fine.

## Credits

- [tmshchk/ets2-park-rest-anywhere](https://github.com/tmshchk/ets2-park-rest-anywhere) â€”
  prior open-source research on the native `time_skip` / economy / session internals on ETS2,
  which confirmed the approach and part of the ATS research.
- [SCS Software telemetry SDK](https://modding.scssoft.com/wiki/Documentation/Engine/Telemetry) â€”
  the official plugin interface this mod is built on.
- [Iced](https://github.com/icedland/iced) â€” the disassembler library behind the reversing tools.
- Everyone who documents game internals in the open so the next person doesn't start from zero.

## Disclaimer

Not affiliated with, endorsed by, or connected to SCS Software in any way.
American Truck Simulator is a trademark of SCS Software. This plugin modifies no game
files and is used entirely at your own discretion.

## License

MIT â€” use it, learn from it, port it, ship it. Credit appreciated, never required.
