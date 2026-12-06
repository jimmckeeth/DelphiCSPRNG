unit Holon.CSPRNG.Algorithms.ChaCha;

{ DelphiCSPRNG - ChaCha-based CSPRNG.

  Ported from ChaChaPascal (Holon.ChaCha, Holon.ChaCha.Random, commit 62b4796).
  ChaCha was designed by Daniel J. Bernstein: https://cr.yp.to/chacha.html

  Primitives: state setup (RFC 8439 / original DJB layout), the block function for
  8, 12 or 20 rounds, and a kernel registry so platform-specific kernels can replace
  the portable Pascal one. On Win32/Win64 an SSE2 kernel (four blocks per step,
  ChaChaPascal's Holon.ChaCha.SSE2) is registered and made active when the CPU
  supports it.

  Generator: Bernstein's "fast-key-erasure" RNG
  (https://blog.cr.yp.to/20170723-random.html), the construction behind OpenBSD
  arc4random:

    * A 32-byte key K is the only long-lived secret.
    * A refill generates RANDOM_BUFFER_BLOCKS blocks of ChaCha keystream under K
      (nonce 0, counter 0). The first 32 bytes immediately replace K and are wiped;
      the rest is handed out.
    * Every byte handed out is wiped from the buffer, so compromising the process
      later reveals nothing about earlier output (backtracking resistance).
    * Requests larger than the buffer are generated straight into the caller's
      memory: block 0 becomes the next key, blocks 1.. are output.
    * In entropy-seeded mode, fresh entropy is mixed into K every ReseedInterval
      bytes, on Reseed, and in a forked child (see Holon.CSPRNG.Algorithms.Base).

  A deterministic instance created from a 32-byte seed produces exactly the same
  stream as ChaChaPascal's TChaChaRandom.CreateDeterministic with that seed.

  SPDX-License-Identifier: AGPL-3.0-or-later }

{$I Holon.CSPRNG.inc}

interface

uses
  System.SysUtils,
  Holon.CSPRNG.Interfaces,
  Holon.CSPRNG.Algorithms.Base;

const
  CHACHA_BLOCK_SIZE = 64;
  CHACHA_KEY_SIZE = 32;
  CHACHA_KEY_SIZE_128 = 16;
  CHACHA_NONCE_SIZE_ORIGINAL = 8;
  CHACHA_NONCE_SIZE_IETF = 12;

  // "expand 32-byte k" and "expand 16-byte k"
  CHACHA_SIGMA: array[0..3] of Cardinal = ($61707865, $3320646E, $79622D32, $6B206574);
  CHACHA_TAU: array[0..3] of Cardinal = ($61707865, $3120646E, $79622D36, $6B206574);

  RANDOM_BUFFER_BLOCKS = 16;                         // 1 KiB buffer
  RANDOM_BUFFER_SIZE = RANDOM_BUFFER_BLOCKS * CHACHA_BLOCK_SIZE;

type
  EChaChaError = class(ECSPRNGError);

  TChaChaState = array[0..15] of Cardinal;
  TChaChaKey = array[0..CHACHA_KEY_SIZE - 1] of Byte;

  /// <summary>
  /// Number of rounds. ChaCha20 is the standard; ChaCha12 and ChaCha8 trade security
  /// margin for speed (no practical attack is known on either).
  /// </summary>
  TChaChaRounds = (crChaCha8, crChaCha12, crChaCha20);

  /// <summary>
  /// Kernel signature. Processes Blocks consecutive 64-byte blocks starting at the
  /// counter held in State[12..13] (treated as one 64-bit little-endian counter) and
  /// leaves State advanced by Blocks.
  /// Input = nil  -> write raw keystream to Output.
  /// Input <> nil -> Output := Input xor keystream (Input = Output is allowed).
  /// Input/Output need not be aligned.
  /// </summary>
  TChaChaBlocksProc = procedure(var State: TChaChaState; DoubleRounds: Integer;
    Input, Output: PByte; Blocks: NativeUInt);

  TChaChaKernel = record
    Name: string;
    Blocks: TChaChaBlocksProc;
  end;

  /// <summary>
  /// ChaCha fast-key-erasure CSPRNG. Every ICSPRNGProvider method works on it; see
  /// ISeedableCSPRNG for seeding control. Not thread-safe.
  /// </summary>
  TChaChaCSPRNG = class(TSeededCSPRNGBase)
  private
    FRounds: TChaChaRounds;
    FDoubleRounds: Integer;
    FAvail: Integer;      // unread bytes at the end of FBuffer
    FKey: TChaChaKey;
    FBuffer: array[0..RANDOM_BUFFER_SIZE - 1] of Byte;
    procedure InitKeyState(out State: TChaChaState);
    procedure Refill;
    procedure GenerateDirect(Dst: PByte; Len: NativeUInt);
  protected
    procedure InitFromSeed(const Seed; Len: Integer); override;
    procedure MixEntropy(const Data; Len: Integer); override;
    procedure Generate(var Buffer; Count: NativeUInt); override;
    procedure WipeState; override;
    function SeedSize: Integer; override;
    function AlgorithmName: String; override;
  public
    /// <summary>
    /// Seeded from Entropy, or from the OS provider (Holon.CSPRNG.GetCSPRNGProvider)
    /// when Entropy is nil.
    /// </summary>
    constructor Create(Rounds: TChaChaRounds = crChaCha20;
      const Entropy: ICSPRNGProvider = nil);
    /// <summary>
    /// Reproducible stream from a fixed seed. A 32-byte seed is used directly as the
    /// key (matching ChaChaPascal's CreateDeterministic); any other non-empty length is
    /// folded into an all-zero key with the same one-way mixing step AddEntropy uses.
    /// For tests, simulations and reproducible procedural content - never derive
    /// secrets from a seed that is not itself secret and random.
    /// </summary>
    constructor CreateDeterministic(const Seed: TBytes;
      Rounds: TChaChaRounds = crChaCha20);
    property Rounds: TChaChaRounds read FRounds;
  end;

var
  /// <summary>
  /// The active kernel. Selected at unit initialisation; change it only before other
  /// threads start using the library.
  /// </summary>
  ChaChaBlocks: TChaChaBlocksProc;

function ChaChaDoubleRounds(Rounds: TChaChaRounds): Integer; inline;
function ChaChaRoundCount(Rounds: TChaChaRounds): Integer;

function Rotl32(X: Cardinal; N: Byte): Cardinal; inline;
function LoadLE32(P: PByte): Cardinal; {$IFDEF HOLON_CSPRNG_FAST_LE}inline;{$ENDIF}
procedure StoreLE32(P: PByte; V: Cardinal); {$IFDEF HOLON_CSPRNG_FAST_LE}inline;{$ENDIF}

/// <summary>
/// Fills State for the given key (16 or 32 bytes) and nonce (8 or 12 bytes). With an
/// 8-byte nonce Counter is a 64-bit block counter (DJB layout); with a 12-byte nonce it
/// must fit in 32 bits (RFC 8439 layout).
/// </summary>
procedure ChaChaInitState(out State: TChaChaState; Key: PByte; KeyLen: Integer;
  Nonce: PByte; NonceLen: Integer; Counter: UInt64);

/// <summary>Raw block function: Output := permutation(Input) + Input.</summary>
procedure ChaChaBlockWords(const Input: TChaChaState; out Output: TChaChaState;
  DoubleRounds: Integer);

/// <summary>
/// XOR (or, with Src = nil, generate) Len bytes of keystream. Whole blocks go through
/// ChaChaBlocks; a trailing partial block discards the rest of its keystream. State
/// ends advanced past every block touched.
/// </summary>
procedure ChaChaXorStream(var State: TChaChaState; DoubleRounds: Integer;
  Src, Dst: PByte; Len: NativeUInt);

/// <summary>The portable reference kernel. Always available.</summary>
procedure ChaChaBlocksPas(var State: TChaChaState; DoubleRounds: Integer;
  Input, Output: PByte; Blocks: NativeUInt);

/// <summary>
/// Kernel registry. The most recently registered kernel whose MakeActive flag was set
/// becomes active.
/// </summary>
procedure ChaChaRegisterKernel(const Name: string; Proc: TChaChaBlocksProc;
  MakeActive: Boolean);
function ChaChaKernelCount: Integer;
function ChaChaKernelAt(Index: Integer): TChaChaKernel;
function ChaChaSelectKernel(const Name: string): Boolean;
function ChaChaActiveKernelName: string;

{$IF defined(HOLON_CSPRNG_ASM_X86) or defined(HOLON_CSPRNG_ASM_X64)}
/// <summary>
/// SSE2 kernel (Win32/Win64): four blocks per step, any remaining 1-3 blocks through
/// the Pascal kernel. Registered as 'SSE2' when the CPU supports SSE2.
/// </summary>
procedure ChaChaBlocksSSE2(var State: TChaChaState; DoubleRounds: Integer;
  Input, Output: PByte; Blocks: NativeUInt);
{$ENDIF}

/// <summary>True if the SSE2 kernel is compiled in and the CPU supports it.</summary>
function ChaChaSSE2Available: Boolean;

implementation

var
  Kernels: array of TChaChaKernel;
  ActiveKernel: Integer = -1;

function ChaChaDoubleRounds(Rounds: TChaChaRounds): Integer;
begin
  case Rounds of
    crChaCha8: Result := 4;
    crChaCha12: Result := 6;
  else
    Result := 10;
  end;
end;

function ChaChaRoundCount(Rounds: TChaChaRounds): Integer;
begin
  Result := ChaChaDoubleRounds(Rounds) * 2;
end;

function Rotl32(X: Cardinal; N: Byte): Cardinal;
begin
  Result := (X shl N) or (X shr (32 - N));
end;

function LoadLE32(P: PByte): Cardinal;
begin
{$IFDEF HOLON_CSPRNG_FAST_LE}
  Result := PCardinal(P)^;
{$ELSE}
  Result := Cardinal(P[0]) or (Cardinal(P[1]) shl 8) or (Cardinal(P[2]) shl 16) or
    (Cardinal(P[3]) shl 24);
{$ENDIF}
end;

procedure StoreLE32(P: PByte; V: Cardinal);
begin
{$IFDEF HOLON_CSPRNG_FAST_LE}
  PCardinal(P)^ := V;
{$ELSE}
  P[0] := Byte(V);
  P[1] := Byte(V shr 8);
  P[2] := Byte(V shr 16);
  P[3] := Byte(V shr 24);
{$ENDIF}
end;

procedure ChaChaInitState(out State: TChaChaState; Key: PByte; KeyLen: Integer;
  Nonce: PByte; NonceLen: Integer; Counter: UInt64);
var
  i: Integer;
begin
  case KeyLen of
    CHACHA_KEY_SIZE:
      begin
        for i := 0 to 3 do
          State[i] := CHACHA_SIGMA[i];
        for i := 0 to 7 do
          State[4 + i] := LoadLE32(Key + 4 * i);
      end;
    CHACHA_KEY_SIZE_128:
      begin
        for i := 0 to 3 do
          State[i] := CHACHA_TAU[i];
        for i := 0 to 3 do
        begin
          State[4 + i] := LoadLE32(Key + 4 * i);
          State[8 + i] := State[4 + i];
        end;
      end;
  else
    raise EChaChaError.CreateFmt('ChaCha key must be 16 or 32 bytes, got %d', [KeyLen]);
  end;

  case NonceLen of
    CHACHA_NONCE_SIZE_ORIGINAL:
      begin
        State[12] := Cardinal(Counter);
        State[13] := Cardinal(Counter shr 32);
        State[14] := LoadLE32(Nonce);
        State[15] := LoadLE32(Nonce + 4);
      end;
    CHACHA_NONCE_SIZE_IETF:
      begin
        if Counter > $FFFFFFFF then
          raise EChaChaError.Create('IETF ChaCha counter must fit in 32 bits');
        State[12] := Cardinal(Counter);
        State[13] := LoadLE32(Nonce);
        State[14] := LoadLE32(Nonce + 4);
        State[15] := LoadLE32(Nonce + 8);
      end;
  else
    raise EChaChaError.CreateFmt('ChaCha nonce must be 8 or 12 bytes, got %d', [NonceLen]);
  end;
end;

procedure ChaChaBlockWords(const Input: TChaChaState; out Output: TChaChaState;
  DoubleRounds: Integer);
var
  x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15: Cardinal;
  i: Integer;
begin
  x0 := Input[0]; x1 := Input[1]; x2 := Input[2]; x3 := Input[3];
  x4 := Input[4]; x5 := Input[5]; x6 := Input[6]; x7 := Input[7];
  x8 := Input[8]; x9 := Input[9]; x10 := Input[10]; x11 := Input[11];
  x12 := Input[12]; x13 := Input[13]; x14 := Input[14]; x15 := Input[15];
  for i := 1 to DoubleRounds do
  begin
    {$I Holon.CSPRNG.Algorithms.ChaCha.DoubleRound.inc}
  end;
  Output[0] := x0 + Input[0]; Output[1] := x1 + Input[1];
  Output[2] := x2 + Input[2]; Output[3] := x3 + Input[3];
  Output[4] := x4 + Input[4]; Output[5] := x5 + Input[5];
  Output[6] := x6 + Input[6]; Output[7] := x7 + Input[7];
  Output[8] := x8 + Input[8]; Output[9] := x9 + Input[9];
  Output[10] := x10 + Input[10]; Output[11] := x11 + Input[11];
  Output[12] := x12 + Input[12]; Output[13] := x13 + Input[13];
  Output[14] := x14 + Input[14]; Output[15] := x15 + Input[15];
end;

procedure ChaChaBlocksPas(var State: TChaChaState; DoubleRounds: Integer;
  Input, Output: PByte; Blocks: NativeUInt);
var
  x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15: Cardinal;
  i: Integer;
  K: TChaChaState;
begin
  while Blocks > 0 do
  begin
    x0 := State[0]; x1 := State[1]; x2 := State[2]; x3 := State[3];
    x4 := State[4]; x5 := State[5]; x6 := State[6]; x7 := State[7];
    x8 := State[8]; x9 := State[9]; x10 := State[10]; x11 := State[11];
    x12 := State[12]; x13 := State[13]; x14 := State[14]; x15 := State[15];
    for i := 1 to DoubleRounds do
    begin
      {$I Holon.CSPRNG.Algorithms.ChaCha.DoubleRound.inc}
    end;
    K[0] := x0 + State[0]; K[1] := x1 + State[1];
    K[2] := x2 + State[2]; K[3] := x3 + State[3];
    K[4] := x4 + State[4]; K[5] := x5 + State[5];
    K[6] := x6 + State[6]; K[7] := x7 + State[7];
    K[8] := x8 + State[8]; K[9] := x9 + State[9];
    K[10] := x10 + State[10]; K[11] := x11 + State[11];
    K[12] := x12 + State[12]; K[13] := x13 + State[13];
    K[14] := x14 + State[14]; K[15] := x15 + State[15];

    if Input = nil then
    begin
{$IFDEF HOLON_CSPRNG_FAST_LE}
      for i := 0 to 15 do
        PCardinal(Output)[i] := K[i];
{$ELSE}
      for i := 0 to 15 do
        StoreLE32(Output + 4 * i, K[i]);
{$ENDIF}
    end
    else
    begin
{$IFDEF HOLON_CSPRNG_FAST_LE}
      for i := 0 to 15 do
        PCardinal(Output)[i] := PCardinal(Input)[i] xor K[i];
{$ELSE}
      for i := 0 to 15 do
        StoreLE32(Output + 4 * i, LoadLE32(Input + 4 * i) xor K[i]);
{$ENDIF}
      Inc(Input, CHACHA_BLOCK_SIZE);
    end;
    Inc(Output, CHACHA_BLOCK_SIZE);

    State[12] := State[12] + 1;
    if State[12] = 0 then
      State[13] := State[13] + 1;
    Dec(Blocks);
  end;
  Wipe(K, SizeOf(K));
end;

procedure ChaChaXorStream(var State: TChaChaState; DoubleRounds: Integer;
  Src, Dst: PByte; Len: NativeUInt);
var
  Full: NativeUInt;
  i: Integer;
  Tmp: array[0..CHACHA_BLOCK_SIZE - 1] of Byte;
begin
  Full := Len div CHACHA_BLOCK_SIZE;
  if Full > 0 then
  begin
    ChaChaBlocks(State, DoubleRounds, Src, Dst, Full);
    if Src <> nil then
      Inc(Src, Full * CHACHA_BLOCK_SIZE);
    Inc(Dst, Full * CHACHA_BLOCK_SIZE);
    Dec(Len, Full * CHACHA_BLOCK_SIZE);
  end;
  if Len > 0 then
  begin
    ChaChaBlocks(State, DoubleRounds, nil, @Tmp[0], 1);
    if Src = nil then
      Move(Tmp[0], Dst^, Len)
    else
      for i := 0 to Integer(Len) - 1 do
        Dst[i] := Src[i] xor Tmp[i];
    Wipe(Tmp, SizeOf(Tmp));
  end;
end;

{ ---- SSE2 kernel (Win32 / Win64) ---- }

{$IF defined(HOLON_CSPRNG_ASM_X86) or defined(HOLON_CSPRNG_ASM_X64)}

type
  // Layout is fixed: the generated assembly addresses it by offset.
  TChaChaSSE2Args = packed record
    Input: array[0..63] of Cardinal;   // offset 0: word w, lane j at [w * 4 + j]
    Scratch: array[0..63] of Cardinal; // offset 256
    Save: array[0..39] of Cardinal;    // offset 512: caller's xmm6..xmm15 (x64)
    Dst: PByte;                        // offset 672
    Src: PByte;
    DoubleRounds: NativeInt;
  end;
  PChaChaSSE2Args = ^TChaChaSSE2Args;

{$IF SizeOf(TChaChaSSE2Args) <> 672 + 3 * SizeOf(Pointer)}
  {$MESSAGE FATAL 'TChaChaSSE2Args layout changed: it must match the generated assembly'}
{$ENDIF}

// Generated by tools/gen_sse2.py (shared with ChaChaPascal); do not edit by hand.
{$I Holon.CSPRNG.Algorithms.ChaCha.SSE2.inc}

procedure ChaChaBlocksSSE2(var State: TChaChaState; DoubleRounds: Integer;
  Input, Output: PByte; Blocks: NativeUInt);
var
  A: TChaChaSSE2Args;
begin
  if Blocks >= 4 then
  begin
    for var i := 0 to 15 do
      for var j := 0 to 3 do
        A.Input[i * 4 + j] := State[i];
    A.DoubleRounds := DoubleRounds;
    var Ctr := UInt64(State[12]) or (UInt64(State[13]) shl 32);
    while Blocks >= 4 do
    begin
      // words 12 and 13 hold a 64-bit counter: lane j is block Ctr + j
      for var j := 0 to 3 do
      begin
        var C := Ctr + UInt64(j);
        A.Input[48 + j] := Cardinal(C);
        A.Input[52 + j] := Cardinal(C shr 32);
      end;
      A.Src := Input;
      A.Dst := Output;
      ChaChaSSE2Core4(@A);
      Inc(Output, 4 * CHACHA_BLOCK_SIZE);
      if Input <> nil then
        Inc(Input, 4 * CHACHA_BLOCK_SIZE);
      Inc(Ctr, 4);
      Dec(Blocks, 4);
    end;
    State[12] := Cardinal(Ctr);
    State[13] := Cardinal(Ctr shr 32);
    Wipe(A, SizeOf(A));
  end;
  if Blocks > 0 then
    ChaChaBlocksPas(State, DoubleRounds, Input, Output, Blocks);
end;

function CPUHasSSE2: Boolean;
begin
{$IFDEF CPUX64}
  Result := True; // part of the x86-64 baseline
{$ELSE}
  {$WARN SYMBOL_PLATFORM OFF} // GetCPUID exists only on x86/x64, which is all this compiles for
  Result := (GetCPUID(1).EDX and (1 shl 26)) <> 0;
  {$WARN SYMBOL_PLATFORM ON}
{$ENDIF}
end;

function ChaChaSSE2Available: Boolean;
begin
  Result := CPUHasSSE2;
end;

{$ELSE}

function ChaChaSSE2Available: Boolean;
begin
  Result := False;
end;

{$ENDIF}

{ ---- kernel registry ---- }

procedure ChaChaRegisterKernel(const Name: string; Proc: TChaChaBlocksProc;
  MakeActive: Boolean);
var
  n: Integer;
begin
  n := Length(Kernels);
  SetLength(Kernels, n + 1);
  Kernels[n].Name := Name;
  Kernels[n].Blocks := Proc;
  if MakeActive or (ActiveKernel < 0) then
  begin
    ActiveKernel := n;
    ChaChaBlocks := Proc;
  end;
end;

function ChaChaKernelCount: Integer;
begin
  Result := Length(Kernels);
end;

function ChaChaKernelAt(Index: Integer): TChaChaKernel;
begin
  Result := Kernels[Index];
end;

function ChaChaSelectKernel(const Name: string): Boolean;
var
  i: Integer;
begin
  for i := 0 to High(Kernels) do
    if SameText(Kernels[i].Name, Name) then
    begin
      ActiveKernel := i;
      ChaChaBlocks := Kernels[i].Blocks;
      Exit(True);
    end;
  Result := False;
end;

function ChaChaActiveKernelName: string;
begin
  if ActiveKernel >= 0 then
    Result := Kernels[ActiveKernel].Name
  else
    Result := '';
end;

{ TChaChaCSPRNG }

constructor TChaChaCSPRNG.Create(Rounds: TChaChaRounds; const Entropy: ICSPRNGProvider);
begin
  inherited Create;
  FRounds := Rounds;
  FDoubleRounds := ChaChaDoubleRounds(Rounds);
  StartSeeded(Entropy);
end;

constructor TChaChaCSPRNG.CreateDeterministic(const Seed: TBytes; Rounds: TChaChaRounds);
begin
  inherited Create;
  FRounds := Rounds;
  FDoubleRounds := ChaChaDoubleRounds(Rounds);
  StartDeterministic(Seed);
end;

function TChaChaCSPRNG.AlgorithmName: String;
begin
  Result := 'ChaCha' + IntToStr(ChaChaRoundCount(FRounds));
end;

function TChaChaCSPRNG.SeedSize: Integer;
begin
  Result := CHACHA_KEY_SIZE;
end;

procedure TChaChaCSPRNG.WipeState;
begin
  Wipe(FKey, SizeOf(FKey));
  Wipe(FBuffer, SizeOf(FBuffer));
  FAvail := 0;
end;

procedure TChaChaCSPRNG.InitFromSeed(const Seed; Len: Integer);
begin
  WipeState;
  if Len = CHACHA_KEY_SIZE then
    Move(Seed, FKey[0], CHACHA_KEY_SIZE)
  else
    MixEntropy(Seed, Len); // fold into the all-zero key
end;

procedure TChaChaCSPRNG.InitKeyState(out State: TChaChaState);
var
  Zero: UInt64;
begin
  Zero := 0;
  ChaChaInitState(State, @FKey[0], CHACHA_KEY_SIZE, @Zero, CHACHA_NONCE_SIZE_ORIGINAL, 0);
end;

procedure TChaChaCSPRNG.MixEntropy(const Data; Len: Integer);
var
  State: TChaChaState;
  Block: array[0..CHACHA_BLOCK_SIZE - 1] of Byte;
  i: Integer;
  Chunk: Integer;
  P: PByte;
begin
  // New key = keystream(K)[0..31] xor data, folded 32 bytes at a time. The keystream
  // step makes the new key unrelated to the old one even when the data is
  // attacker-chosen; buffered output is discarded.
  P := @Data;
  repeat
    InitKeyState(State);
    ChaChaBlocks(State, FDoubleRounds, nil, @Block[0], 1);
    Chunk := Len;
    if Chunk > CHACHA_KEY_SIZE then
      Chunk := CHACHA_KEY_SIZE;
    for i := 0 to Chunk - 1 do
      Block[i] := Block[i] xor P[i];
    Move(Block[0], FKey[0], CHACHA_KEY_SIZE);
    Inc(P, Chunk);
    Dec(Len, Chunk);
  until Len <= 0;
  Wipe(Block, SizeOf(Block));
  Wipe(State, SizeOf(State));
  Wipe(FBuffer, SizeOf(FBuffer));
  FAvail := 0;
end;

procedure TChaChaCSPRNG.Refill;
var
  State: TChaChaState;
begin
  InitKeyState(State);
  ChaChaBlocks(State, FDoubleRounds, nil, @FBuffer[0], RANDOM_BUFFER_BLOCKS);
  Wipe(State, SizeOf(State));
  Move(FBuffer[0], FKey[0], CHACHA_KEY_SIZE);
  Wipe(FBuffer[0], CHACHA_KEY_SIZE);
  FAvail := RANDOM_BUFFER_SIZE - CHACHA_KEY_SIZE;
end;

procedure TChaChaCSPRNG.GenerateDirect(Dst: PByte; Len: NativeUInt);
var
  State: TChaChaState;
  Block0: array[0..CHACHA_BLOCK_SIZE - 1] of Byte;
begin
  InitKeyState(State);
  ChaChaBlocks(State, FDoubleRounds, nil, @Block0[0], 1);
  // State now sits at counter 1: the caller's bytes never overlap the next key.
  ChaChaXorStream(State, FDoubleRounds, nil, Dst, Len);
  Move(Block0[0], FKey[0], CHACHA_KEY_SIZE);
  Wipe(Block0, SizeOf(Block0));
  Wipe(State, SizeOf(State));
end;

procedure TChaChaCSPRNG.Generate(var Buffer; Count: NativeUInt);
var
  Dst, Src: PByte;
  n: NativeUInt;
begin
  Dst := @Buffer;

  if Count > NativeUInt(RANDOM_BUFFER_SIZE - CHACHA_KEY_SIZE) then
  begin
    // Large request: use what is buffered, then generate in place.
    n := NativeUInt(FAvail);
    if n > 0 then
    begin
      Src := @FBuffer[RANDOM_BUFFER_SIZE - FAvail];
      Move(Src^, Dst^, n);
      Wipe(Src^, n);
      FAvail := 0;
      Inc(Dst, n);
      Dec(Count, n);
    end;
    GenerateDirect(Dst, Count);
    Exit;
  end;

  while Count > 0 do
  begin
    if FAvail = 0 then
      Refill;
    n := NativeUInt(FAvail);
    if n > Count then
      n := Count;
    Src := @FBuffer[RANDOM_BUFFER_SIZE - FAvail];
    Move(Src^, Dst^, n);
    Wipe(Src^, n);
    Dec(FAvail, Integer(n));
    Inc(Dst, n);
    Dec(Count, n);
  end;
end;

initialization
  ChaChaRegisterKernel('Pascal', ChaChaBlocksPas, True);
{$IF defined(HOLON_CSPRNG_ASM_X86) or defined(HOLON_CSPRNG_ASM_X64)}
  if CPUHasSSE2 then
    ChaChaRegisterKernel('SSE2', ChaChaBlocksSSE2, True);
{$ENDIF}

end.
