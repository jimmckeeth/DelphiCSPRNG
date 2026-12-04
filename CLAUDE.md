# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Delphi library that wraps each OS's native CSPRNG behind one interface (`ICSPRNGProvider`), plus one optional, independent unit: `Holon.ValidateRNG` (a subset of the NIST SP 800-22 statistical tests). Tested on Win32, Win64, Android64 and Linux64. macOS/iOS compile but have never run on real Apple hardware.

`README.md` is the detailed design doc: per-platform API choices, caveats, bias notes and a history of fixed bugs. `docs/rng-validate-plan.md` holds the design reasoning for the optional unit. Keep the README up to date when behavior changes, because it documents the behavior method by method.

## Build and test

The projects are RAD Studio `.dproj` files (ProjectVersion 20.5 = RAD Studio 12). `CSPRNG.Delphi.groupproj` groups the sample apps and the test project. To build from a shell, load the RAD Studio environment, then run MSBuild:

```
call "C:\Program Files (x86)\Embarcadero\Studio\23.0\bin\rsvars.bat"
msbuild tests\CSPRNG.Tests.dproj /p:Config=Debug /p:Platform=Win64
```

- Compiled units and the runtime package go to `lib\$(Platform)\$(Config)\` (repo root); executables go to `bin\$(Platform)\$(Config)\` (repo root). All output paths are relative, so the repo builds the same after a move or clone. For example, the test runner is `bin\Win64\Debug\Holon.CSPRNG.Tests.exe`. Every project's unit search path also puts `lib\$(Platform)\$(Config)` first, so an already-built DCU there is reused instead of recompiling from source.
- Tests use DUnitX (`$(DUnitX)` is on the unit search path). The console runner writes NUnit XML (`dunitx-results.xml`) next to the exe. It pauses for Enter at the end unless you pass `--exitbehavior:Continue` or build with `CI` defined.
- To run a single fixture or test: `Holon.CSPRNG.Tests.exe --run:<UnitName>.<FixtureClass>.<TestMethod>`. A namespace prefix also works, e.g. `--run:Holon.ValidateRNG.Tests`.
- Defining `TESTINSIGHT` switches the runner to the TestInsight IDE plugin instead of the console.
- Test project platforms: Win32, Win64, Linux64. Linux64 needs PAServer.

## Architecture

- **`Holon.CSPRNG.Interfaces`**: defines `ICSPRNGProvider` and `ECSPRNGError`. Every exception the library raises is `ECSPRNGError` or a descendant.
- **`Holon.CSPRNG.GetCSPRNGProvider`**: the only factory. It picks a provider at compile time with a single `{$IF Defined(MSWINDOWS)} / {$ELSEIF MACOS} / {$ELSEIF LINUX} / {$ELSEIF POSIX}` chain. The order matters: `POSIX` is also defined on macOS, iOS and Linux, and separate `{$IFDEF}` blocks once produced duplicate declarations. Keep the chain mutually exclusive.
- **`TCSPRNGProviderBase`** (`Provider.Base`): implements every interface method on top of one abstract method, `GetBytes`. A new platform provider only overrides `GetBytes`. Conversions are explicitly little-endian. `GetUInt64` uses rejection sampling through the pure, directly tested `TryReduceUInt64`. The other integer getters use `mod (max+1)`.
- **Providers**: Windows uses `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`. Apple uses `SecRandomCopyBytes`, one unit for both macOS and iOS. `TCSPRNGProviderPosix` reads `/dev/urandom` and is used directly on Android. `TCSPRNGProviderLinux` descends from it, tries `getrandom(2)` first, and calls `inherited GetBytes` as the fallback. Keep Linux-specific code out of the Posix unit.
- **`Holon.ValidateRNG`**: has no back-reference from the core. `TRandomnessTests.RunSuite` never raises for input that is too short; it reports `PValue = -1` for any test it skipped. The formulas were checked exactly against NIST's worked examples, so keep those test vectors when changing the math.

## Repo state notes

- The units were renamed from `Holon.CSRNG.*` to `Holon.CSPRNG.*`. Stale `Holon.CSRNG.*.dcu` files may still sit in `src/`; they are build artifacts, not sources. The `.dproj` file names (`CSPRNG.Tests.dproj`, `CSPRNG_sample.dproj`, `CSPRNG_FMX.dproj`) differ from their `MainSource` `.dpr` names (`Holon.CSPRNG.*.dpr`).
- `AGENTS.md` (repo root) describes the Kai MCP server for RAD Studio. When it is available, prefer its IDE-buffer tools (`getEditorLines`, `applyEdit`, `addFileToProject`, …) over direct disk edits for files that are open in the IDE, so unsaved IDE changes aren't overwritten. When adding a unit, also add it to the `.dpr` `uses` clause and the `.dproj`.
