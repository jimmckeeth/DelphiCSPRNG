{ DelphiCSPRNG - shared compiler configuration for the algorithm units
  (Holon.CSPRNG.Algorithms.*). Include it right after the "unit X;" line.

  Delphi 10.3 or later only. }

// The algorithms are modular arithmetic by design: overflow and range checks must
// stay off in these units whatever the project's Debug settings are.
{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}
{$POINTERMATH ON}

// HOLON_CSPRNG_FAST_LE: little-endian target on which unaligned 32/64-bit loads and
// stores are cheap and legal, so byte buffers may be read and written as PCardinal /
// PUInt64. Every Delphi target today qualifies (x86, x64, ARM64). Define
// HOLON_CSPRNG_PORTABLE to force the byte-wise path (used to test it).
{$IFNDEF HOLON_CSPRNG_PORTABLE}
  {$IF defined(CPUX86) or defined(CPUX64) or defined(CPUARM64)}
    {$DEFINE HOLON_CSPRNG_FAST_LE}
  {$ENDIF}
{$ENDIF}

// Assembly kernels (today: the SSE2 ChaCha kernel). Only Delphi's Windows compilers
// (dcc32, dcc64) accept inline assembler; the LLVM-based Linux64, Android and Apple
// compilers do not, so those targets always use the Pascal kernels. Define
// HOLON_CSPRNG_PUREPASCAL to disable every assembly kernel.
{$IFNDEF HOLON_CSPRNG_PUREPASCAL}
  {$IF defined(MSWINDOWS) and defined(CPUX86)}
    {$DEFINE HOLON_CSPRNG_ASM_X86}
  {$ENDIF}
  {$IF defined(MSWINDOWS) and defined(CPUX64)}
    {$DEFINE HOLON_CSPRNG_ASM_X64}
    // name used inside the shared ChaChaPascal-generated SSE2 include
    {$DEFINE HOLON_CHACHA_SSE2_X64}
  {$ENDIF}
{$ENDIF}

// Linux64 has no inline assembler, so its SHA-NI SHA-256 kernel comes from a static
// library, libholonsha256ni.a, which is not in the source tree: download it from the
// GitHub release or build it (src/native/README.md). It is opt-in: define
// HOLON_CSPRNG_SHANI_LINUX in the project's Linux64 options and put the library's
// folder on its search path. Without the define the Pascal kernel is used and no
// library is needed. The define is ignored on other targets and with
// HOLON_CSPRNG_PUREPASCAL.
{$IF defined(HOLON_CSPRNG_PUREPASCAL) or not (defined(LINUX) and defined(CPUX64))}
  {$UNDEF HOLON_CSPRNG_SHANI_LINUX}
{$ENDIF}
