unit Holon.CSPRNG.Algorithms.ISAAC;

{ DelphiCSPRNG - ISAAC and ISAAC-64 CSPRNGs.

  ISAAC ("Indirection, Shift, Accumulate, Add, and Count") was designed by Bob Jenkins
  in 1996 and placed in the public domain: https://burtleburtle.net/bob/rand/isaac.html
  The block functions and randinit below are direct transcriptions of Jenkins'
  rand.c (32-bit) and isaac64.c (64-bit) with RANDSIZL = 8, and are checked against
  his published randvect.txt / randseed.txt and against isaac64.c built from source
  (see tests/vectors/isaac/).

  Output order. Jenkins' rand() macro hands out a block from randrsl[255] down to
  randrsl[0], starting with the block randinit produced. The generators here do the
  same, and serialize each word little-endian, so GetUInt32 on a deterministic
  TIsaacCSPRNG returns exactly the sequence of randseed.txt for the same seed.

  Security notes. ISAAC has no known practical attack in its 30 years, and Jenkins
  offers a prize for a bias, but it has no security proof and is not a standardized
  DRBG (it is not in NIST SP 800-90A). Known results: Aumasson (2006) identified sets
  of weak internal states, which a randinit-seeded state lands in only with negligible
  probability. Unlike the ChaCha generator, ISAAC does not erase past state, so a
  memory disclosure can expose earlier output until the next reseed (each word is
  wiped from the result buffer as it is handed out, but mm[] stays). Jenkins
  recommends seeding from a strong source; entropy-seeded instances use the full
  8192-bit (ISAAC) or 16384-bit (ISAAC-64) seed from the OS provider.

  SPDX-License-Identifier: AGPL-3.0-or-later (this unit); ISAAC itself is public
  domain. }

{$I Holon.CSPRNG.inc}

interface

uses
  System.SysUtils,
  Holon.CSPRNG.Interfaces,
  Holon.CSPRNG.Algorithms.Base;

const
  ISAAC_RANDSIZL = 8;
  ISAAC_RANDSIZ = 1 shl ISAAC_RANDSIZL; // 256 words per block

type
  /// <summary>32-bit ISAAC state (Jenkins' randctx without randcnt).</summary>
  TIsaacCtx = record
    rsl: array[0..ISAAC_RANDSIZ - 1] of UInt32;  // results / seed input
    mem: array[0..ISAAC_RANDSIZ - 1] of UInt32;  // internal state
    a, b, c: UInt32;
  end;

  /// <summary>64-bit ISAAC-64 state.</summary>
  TIsaac64Ctx = record
    rsl: array[0..ISAAC_RANDSIZ - 1] of UInt64;
    mem: array[0..ISAAC_RANDSIZ - 1] of UInt64;
    a, b, c: UInt64;
  end;

  /// <summary>
  /// ISAAC CSPRNG (32-bit words). Every ICSPRNGProvider method works on it; see
  /// ISeedableCSPRNG for seeding control. Not thread-safe.
  /// </summary>
  TIsaacCSPRNG = class(TSeededCSPRNGBase)
  private
    FCtx: TIsaacCtx;
    FCnt: Integer;        // unread words left in FCtx.rsl (read from the top down)
    FPartial: UInt32;     // word being handed out a byte at a time
    FPartialLeft: Integer;
  protected
    procedure InitFromSeed(const Seed; Len: Integer); override;
    procedure MixEntropy(const Data; Len: Integer); override;
    procedure Generate(var Buffer; Count: NativeUInt); override;
    procedure WipeState; override;
    function SeedSize: Integer; override;
    function AlgorithmName: String; override;
  public
    /// <summary>
    /// Seeded with 1024 bytes from Entropy, or from the OS provider
    /// (Holon.CSPRNG.GetCSPRNGProvider) when Entropy is nil.
    /// </summary>
    constructor Create(const Entropy: ICSPRNGProvider = nil);
    /// <summary>
    /// Reproducible stream from a fixed seed, exactly as Jenkins' randinit(TRUE): the
    /// seed bytes are copied into randrsl[] (little-endian words, zero-padded to 1024
    /// bytes). Longer seeds are XOR-folded into the 1024 bytes.
    /// </summary>
    constructor CreateDeterministic(const Seed: TBytes);
  end;

  /// <summary>ISAAC-64 CSPRNG (64-bit words). Same API and semantics as TIsaacCSPRNG.</summary>
  TIsaac64CSPRNG = class(TSeededCSPRNGBase)
  private
    FCtx: TIsaac64Ctx;
    FCnt: Integer;
    FPartial: UInt64;
    FPartialLeft: Integer;
  protected
    procedure InitFromSeed(const Seed; Len: Integer); override;
    procedure MixEntropy(const Data; Len: Integer); override;
    procedure Generate(var Buffer; Count: NativeUInt); override;
    procedure WipeState; override;
    function SeedSize: Integer; override;
    function AlgorithmName: String; override;
  public
    /// <summary>Seeded with 2048 bytes from Entropy, or from the OS provider.</summary>
    constructor Create(const Entropy: ICSPRNGProvider = nil);
    /// <summary>As TIsaacCSPRNG.CreateDeterministic, with a 2048-byte seed block.</summary>
    constructor CreateDeterministic(const Seed: TBytes);
  end;

/// <summary>
/// Jenkins' randinit. UseSeed = True takes the seed from Ctx.rsl; False ignores it.
/// Resets a, b, c and leaves the first block of results in Ctx.rsl.
/// </summary>
procedure IsaacInit(var Ctx: TIsaacCtx; UseSeed: Boolean);
procedure Isaac64Init(var Ctx: TIsaac64Ctx; UseSeed: Boolean);

/// <summary>
/// The block functions (rand.c isaac(), isaac64.c isaac64()): one call produces the
/// next 256 results in Ctx.rsl. Portable Pascal on every platform: hand-written x86
/// and x64 assembly was measured at parity or slower (the algorithm is bound by the
/// latency of its dependent memory loads), so it was removed; see docs/benchmarks.md.
/// </summary>
procedure IsaacBlock(var Ctx: TIsaacCtx);
procedure Isaac64Block(var Ctx: TIsaac64Ctx);

implementation

{ ---- 32-bit ISAAC ---- }

procedure IsaacBlock(var Ctx: TIsaacCtx);
var
  a, b, x, y: UInt32;
  i: Integer;
begin
  // rand.c: m walks mm[0..255]; m2 is mm[i + 128] in the first half and mm[i - 128] in
  // the second, i.e. mm[(i + 128) and 255] throughout. ind(mm, x) masks x with
  // (RANDSIZ-1) shl 2 as a byte offset, which as a word index is (x shr 2) and 255;
  // ind(mm, y shr RANDSIZL) is likewise (y shr 10) and 255.
  Inc(Ctx.c);
  a := Ctx.a;
  b := Ctx.b + Ctx.c;
  i := 0;
  while i < ISAAC_RANDSIZ do
  begin
    x := Ctx.mem[i];
    a := (a xor (a shl 13)) + Ctx.mem[(i + 128) and 255];
    y := Ctx.mem[(x shr 2) and 255] + a + b;
    Ctx.mem[i] := y;
    b := Ctx.mem[(y shr 10) and 255] + x;
    Ctx.rsl[i] := b;

    x := Ctx.mem[i + 1];
    a := (a xor (a shr 6)) + Ctx.mem[(i + 129) and 255];
    y := Ctx.mem[(x shr 2) and 255] + a + b;
    Ctx.mem[i + 1] := y;
    b := Ctx.mem[(y shr 10) and 255] + x;
    Ctx.rsl[i + 1] := b;

    x := Ctx.mem[i + 2];
    a := (a xor (a shl 2)) + Ctx.mem[(i + 130) and 255];
    y := Ctx.mem[(x shr 2) and 255] + a + b;
    Ctx.mem[i + 2] := y;
    b := Ctx.mem[(y shr 10) and 255] + x;
    Ctx.rsl[i + 2] := b;

    x := Ctx.mem[i + 3];
    a := (a xor (a shr 16)) + Ctx.mem[(i + 131) and 255];
    y := Ctx.mem[(x shr 2) and 255] + a + b;
    Ctx.mem[i + 3] := y;
    b := Ctx.mem[(y shr 10) and 255] + x;
    Ctx.rsl[i + 3] := b;

    Inc(i, 4);
  end;
  Ctx.b := b;
  Ctx.a := a;
end;

procedure IsaacMix(var a, b, c, d, e, f, g, h: UInt32); inline;
begin
  a := a xor (b shl 11); d := d + a; b := b + c;
  b := b xor (c shr 2);  e := e + b; c := c + d;
  c := c xor (d shl 8);  f := f + c; d := d + e;
  d := d xor (e shr 16); g := g + d; e := e + f;
  e := e xor (f shl 10); h := h + e; f := f + g;
  f := f xor (g shr 4);  a := a + f; g := g + h;
  g := g xor (h shl 8);  b := b + g; h := h + a;
  h := h xor (a shr 9);  c := c + h; a := a + b;
end;

procedure IsaacInit(var Ctx: TIsaacCtx; UseSeed: Boolean);
var
  a, b, c, d, e, f, g, h: UInt32;
  i: Integer;
begin
  Ctx.a := 0;
  Ctx.b := 0;
  Ctx.c := 0;
  a := $9E3779B9; // the golden ratio
  b := a; c := a; d := a; e := a; f := a; g := a; h := a;
  for i := 0 to 3 do // scramble it
    IsaacMix(a, b, c, d, e, f, g, h);

  i := 0;
  while i < ISAAC_RANDSIZ do
  begin
    if UseSeed then // use all the information in the seed
    begin
      a := a + Ctx.rsl[i];     b := b + Ctx.rsl[i + 1];
      c := c + Ctx.rsl[i + 2]; d := d + Ctx.rsl[i + 3];
      e := e + Ctx.rsl[i + 4]; f := f + Ctx.rsl[i + 5];
      g := g + Ctx.rsl[i + 6]; h := h + Ctx.rsl[i + 7];
    end;
    IsaacMix(a, b, c, d, e, f, g, h);
    Ctx.mem[i] := a;     Ctx.mem[i + 1] := b; Ctx.mem[i + 2] := c; Ctx.mem[i + 3] := d;
    Ctx.mem[i + 4] := e; Ctx.mem[i + 5] := f; Ctx.mem[i + 6] := g; Ctx.mem[i + 7] := h;
    Inc(i, 8);
  end;

  if UseSeed then // a second pass makes all of the seed affect all of mem
  begin
    i := 0;
    while i < ISAAC_RANDSIZ do
    begin
      a := a + Ctx.mem[i];     b := b + Ctx.mem[i + 1];
      c := c + Ctx.mem[i + 2]; d := d + Ctx.mem[i + 3];
      e := e + Ctx.mem[i + 4]; f := f + Ctx.mem[i + 5];
      g := g + Ctx.mem[i + 6]; h := h + Ctx.mem[i + 7];
      IsaacMix(a, b, c, d, e, f, g, h);
      Ctx.mem[i] := a;     Ctx.mem[i + 1] := b; Ctx.mem[i + 2] := c; Ctx.mem[i + 3] := d;
      Ctx.mem[i + 4] := e; Ctx.mem[i + 5] := f; Ctx.mem[i + 6] := g; Ctx.mem[i + 7] := h;
      Inc(i, 8);
    end;
  end;

  IsaacBlock(Ctx); // fill in the first set of results
end;

{ ---- 64-bit ISAAC-64 ---- }

procedure Isaac64Block(var Ctx: TIsaac64Ctx);
var
  a, b, x, y: UInt64;
  i: Integer;
begin
  // isaac64.c: as the 32-bit version, with 8-byte words: ind(mm, x) is
  // mm[(x shr 3) and 255] and ind(mm, y shr RANDSIZL) is mm[(y shr 11) and 255].
  Inc(Ctx.c);
  a := Ctx.a;
  b := Ctx.b + Ctx.c;
  i := 0;
  while i < ISAAC_RANDSIZ do
  begin
    x := Ctx.mem[i];
    a := (not (a xor (a shl 21))) + Ctx.mem[(i + 128) and 255];
    y := Ctx.mem[(x shr 3) and 255] + a + b;
    Ctx.mem[i] := y;
    b := Ctx.mem[(y shr 11) and 255] + x;
    Ctx.rsl[i] := b;

    x := Ctx.mem[i + 1];
    a := (a xor (a shr 5)) + Ctx.mem[(i + 129) and 255];
    y := Ctx.mem[(x shr 3) and 255] + a + b;
    Ctx.mem[i + 1] := y;
    b := Ctx.mem[(y shr 11) and 255] + x;
    Ctx.rsl[i + 1] := b;

    x := Ctx.mem[i + 2];
    a := (a xor (a shl 12)) + Ctx.mem[(i + 130) and 255];
    y := Ctx.mem[(x shr 3) and 255] + a + b;
    Ctx.mem[i + 2] := y;
    b := Ctx.mem[(y shr 11) and 255] + x;
    Ctx.rsl[i + 2] := b;

    x := Ctx.mem[i + 3];
    a := (a xor (a shr 33)) + Ctx.mem[(i + 131) and 255];
    y := Ctx.mem[(x shr 3) and 255] + a + b;
    Ctx.mem[i + 3] := y;
    b := Ctx.mem[(y shr 11) and 255] + x;
    Ctx.rsl[i + 3] := b;

    Inc(i, 4);
  end;
  Ctx.b := b;
  Ctx.a := a;
end;

procedure Isaac64Mix(var a, b, c, d, e, f, g, h: UInt64); inline;
begin
  a := a - e; f := f xor (h shr 9);  h := h + a;
  b := b - f; g := g xor (a shl 9);  a := a + b;
  c := c - g; h := h xor (b shr 23); b := b + c;
  d := d - h; a := a xor (c shl 15); c := c + d;
  e := e - a; b := b xor (d shr 14); d := d + e;
  f := f - b; c := c xor (e shl 20); e := e + f;
  g := g - c; d := d xor (f shr 17); f := f + g;
  h := h - d; e := e xor (g shl 14); g := g + h;
end;

procedure Isaac64Init(var Ctx: TIsaac64Ctx; UseSeed: Boolean);
var
  a, b, c, d, e, f, g, h: UInt64;
  i: Integer;
begin
  Ctx.a := 0;
  Ctx.b := 0;
  Ctx.c := 0;
  a := UInt64($9E3779B97F4A7C13); // the golden ratio
  b := a; c := a; d := a; e := a; f := a; g := a; h := a;
  for i := 0 to 3 do
    Isaac64Mix(a, b, c, d, e, f, g, h);

  i := 0;
  while i < ISAAC_RANDSIZ do
  begin
    if UseSeed then
    begin
      a := a + Ctx.rsl[i];     b := b + Ctx.rsl[i + 1];
      c := c + Ctx.rsl[i + 2]; d := d + Ctx.rsl[i + 3];
      e := e + Ctx.rsl[i + 4]; f := f + Ctx.rsl[i + 5];
      g := g + Ctx.rsl[i + 6]; h := h + Ctx.rsl[i + 7];
    end;
    Isaac64Mix(a, b, c, d, e, f, g, h);
    Ctx.mem[i] := a;     Ctx.mem[i + 1] := b; Ctx.mem[i + 2] := c; Ctx.mem[i + 3] := d;
    Ctx.mem[i + 4] := e; Ctx.mem[i + 5] := f; Ctx.mem[i + 6] := g; Ctx.mem[i + 7] := h;
    Inc(i, 8);
  end;

  if UseSeed then
  begin
    i := 0;
    while i < ISAAC_RANDSIZ do
    begin
      a := a + Ctx.mem[i];     b := b + Ctx.mem[i + 1];
      c := c + Ctx.mem[i + 2]; d := d + Ctx.mem[i + 3];
      e := e + Ctx.mem[i + 4]; f := f + Ctx.mem[i + 5];
      g := g + Ctx.mem[i + 6]; h := h + Ctx.mem[i + 7];
      Isaac64Mix(a, b, c, d, e, f, g, h);
      Ctx.mem[i] := a;     Ctx.mem[i + 1] := b; Ctx.mem[i + 2] := c; Ctx.mem[i + 3] := d;
      Ctx.mem[i + 4] := e; Ctx.mem[i + 5] := f; Ctx.mem[i + 6] := g; Ctx.mem[i + 7] := h;
      Inc(i, 8);
    end;
  end;

  Isaac64Block(Ctx);
end;

{ ---- seed loading (little-endian, independent of the CPU's byte order) ---- }

procedure LoadSeed32(var rsl: array of UInt32; const Seed; Len: Integer);
var
  P: PByte;
  i, Words: Integer;
begin
  FillChar(rsl[0], Length(rsl) * SizeOf(UInt32), 0);
  P := @Seed;
  Words := Length(rsl);
  // Bytes past the 1024th fold back onto the start with XOR.
  for i := 0 to Len - 1 do
    rsl[(i div 4) mod Words] := rsl[(i div 4) mod Words] xor
      (UInt32(P[i]) shl (8 * (i and 3)));
end;

procedure LoadSeed64(var rsl: array of UInt64; const Seed; Len: Integer);
var
  P: PByte;
  i, Words: Integer;
begin
  FillChar(rsl[0], Length(rsl) * SizeOf(UInt64), 0);
  P := @Seed;
  Words := Length(rsl);
  for i := 0 to Len - 1 do
    rsl[(i div 8) mod Words] := rsl[(i div 8) mod Words] xor
      (UInt64(P[i]) shl (8 * (i and 7)));
end;

{ TIsaacCSPRNG }

constructor TIsaacCSPRNG.Create(const Entropy: ICSPRNGProvider);
begin
  inherited Create;
  StartSeeded(Entropy);
end;

constructor TIsaacCSPRNG.CreateDeterministic(const Seed: TBytes);
begin
  inherited Create;
  StartDeterministic(Seed);
end;

function TIsaacCSPRNG.AlgorithmName: String;
begin
  Result := 'ISAAC';
end;

function TIsaacCSPRNG.SeedSize: Integer;
begin
  Result := ISAAC_RANDSIZ * SizeOf(UInt32);
end;

procedure TIsaacCSPRNG.WipeState;
begin
  Wipe(FCtx, SizeOf(FCtx));
  FPartial := 0;
  FPartialLeft := 0;
  FCnt := 0;
end;

procedure TIsaacCSPRNG.InitFromSeed(const Seed; Len: Integer);
begin
  WipeState;
  LoadSeed32(FCtx.rsl, Seed, Len);
  IsaacInit(FCtx, True);
  FCnt := ISAAC_RANDSIZ;
end;

procedure TIsaacCSPRNG.MixEntropy(const Data; Len: Integer);
var
  Fresh: array[0..ISAAC_RANDSIZ - 1] of UInt32;
  i: Integer;
begin
  // New seed block = the whole current secret state (mem, the unread results and the
  // a/b/c registers) xor the new data, run through randinit again. The new state
  // depends on everything the old one held, so mixing never loses entropy.
  LoadSeed32(Fresh, Data, Len);
  for i := 0 to ISAAC_RANDSIZ - 1 do
    FCtx.rsl[i] := FCtx.rsl[i] xor FCtx.mem[i] xor Fresh[i];
  FCtx.rsl[0] := FCtx.rsl[0] xor FCtx.a;
  FCtx.rsl[1] := FCtx.rsl[1] xor FCtx.b;
  FCtx.rsl[2] := FCtx.rsl[2] xor FCtx.c;
  Wipe(Fresh, SizeOf(Fresh));
  IsaacInit(FCtx, True);
  FCnt := ISAAC_RANDSIZ;
  FPartial := 0;
  FPartialLeft := 0;
end;

procedure TIsaacCSPRNG.Generate(var Buffer; Count: NativeUInt);
var
  Dst: PByte;
  W: UInt32;
  n, k: Integer;
begin
  Dst := @Buffer;

  // Finish a word that an earlier call started handing out byte by byte.
  while (FPartialLeft > 0) and (Count > 0) do
  begin
    Dst^ := Byte(FPartial);
    FPartial := FPartial shr 8;
    Dec(FPartialLeft);
    Inc(Dst);
    Dec(Count);
  end;

  // Whole words, read from the top of the result block down, as rand() does. Each run
  // copies as many words as the block holds, then wipes them in one go.
  while Count >= SizeOf(UInt32) do
  begin
    if FCnt = 0 then
    begin
      IsaacBlock(FCtx);
      FCnt := ISAAC_RANDSIZ;
    end;
    n := Integer(Count div SizeOf(UInt32));
    if n > FCnt then
      n := FCnt;
    for k := 1 to n do
    begin
      W := FCtx.rsl[FCnt - k];
{$IFDEF HOLON_CSPRNG_FAST_LE}
      PUInt32(Dst)^ := W;
{$ELSE}
      Dst[0] := Byte(W); Dst[1] := Byte(W shr 8);
      Dst[2] := Byte(W shr 16); Dst[3] := Byte(W shr 24);
{$ENDIF}
      Inc(Dst, SizeOf(UInt32));
    end;
    Dec(FCnt, n);
    Wipe(FCtx.rsl[FCnt], NativeUInt(n) * SizeOf(UInt32));
    Dec(Count, NativeUInt(n) * SizeOf(UInt32));
  end;

  // A trailing partial word: keep the rest of it for the next call.
  if Count > 0 then
  begin
    if FCnt = 0 then
    begin
      IsaacBlock(FCtx);
      FCnt := ISAAC_RANDSIZ;
    end;
    Dec(FCnt);
    FPartial := FCtx.rsl[FCnt];
    FCtx.rsl[FCnt] := 0;
    FPartialLeft := SizeOf(UInt32);
    while Count > 0 do
    begin
      Dst^ := Byte(FPartial);
      FPartial := FPartial shr 8;
      Dec(FPartialLeft);
      Inc(Dst);
      Dec(Count);
    end;
  end;
end;

{ TIsaac64CSPRNG }

constructor TIsaac64CSPRNG.Create(const Entropy: ICSPRNGProvider);
begin
  inherited Create;
  StartSeeded(Entropy);
end;

constructor TIsaac64CSPRNG.CreateDeterministic(const Seed: TBytes);
begin
  inherited Create;
  StartDeterministic(Seed);
end;

function TIsaac64CSPRNG.AlgorithmName: String;
begin
  Result := 'ISAAC-64';
end;

function TIsaac64CSPRNG.SeedSize: Integer;
begin
  Result := ISAAC_RANDSIZ * SizeOf(UInt64);
end;

procedure TIsaac64CSPRNG.WipeState;
begin
  Wipe(FCtx, SizeOf(FCtx));
  FPartial := 0;
  FPartialLeft := 0;
  FCnt := 0;
end;

procedure TIsaac64CSPRNG.InitFromSeed(const Seed; Len: Integer);
begin
  WipeState;
  LoadSeed64(FCtx.rsl, Seed, Len);
  Isaac64Init(FCtx, True);
  FCnt := ISAAC_RANDSIZ;
end;

procedure TIsaac64CSPRNG.MixEntropy(const Data; Len: Integer);
var
  Fresh: array[0..ISAAC_RANDSIZ - 1] of UInt64;
  i: Integer;
begin
  LoadSeed64(Fresh, Data, Len);
  for i := 0 to ISAAC_RANDSIZ - 1 do
    FCtx.rsl[i] := FCtx.rsl[i] xor FCtx.mem[i] xor Fresh[i];
  FCtx.rsl[0] := FCtx.rsl[0] xor FCtx.a;
  FCtx.rsl[1] := FCtx.rsl[1] xor FCtx.b;
  FCtx.rsl[2] := FCtx.rsl[2] xor FCtx.c;
  Wipe(Fresh, SizeOf(Fresh));
  Isaac64Init(FCtx, True);
  FCnt := ISAAC_RANDSIZ;
  FPartial := 0;
  FPartialLeft := 0;
end;

procedure TIsaac64CSPRNG.Generate(var Buffer; Count: NativeUInt);
var
  Dst: PByte;
  W: UInt64;
  n, k: Integer;
{$IFNDEF HOLON_CSPRNG_FAST_LE}
  i: Integer;
{$ENDIF}
begin
  Dst := @Buffer;

  while (FPartialLeft > 0) and (Count > 0) do
  begin
    Dst^ := Byte(FPartial);
    FPartial := FPartial shr 8;
    Dec(FPartialLeft);
    Inc(Dst);
    Dec(Count);
  end;

  while Count >= SizeOf(UInt64) do
  begin
    if FCnt = 0 then
    begin
      Isaac64Block(FCtx);
      FCnt := ISAAC_RANDSIZ;
    end;
    n := Integer(Count div SizeOf(UInt64));
    if n > FCnt then
      n := FCnt;
    for k := 1 to n do
    begin
      W := FCtx.rsl[FCnt - k];
{$IFDEF HOLON_CSPRNG_FAST_LE}
      PUInt64(Dst)^ := W;
{$ELSE}
      for i := 0 to 7 do
        Dst[i] := Byte(W shr (8 * i));
{$ENDIF}
      Inc(Dst, SizeOf(UInt64));
    end;
    Dec(FCnt, n);
    Wipe(FCtx.rsl[FCnt], NativeUInt(n) * SizeOf(UInt64));
    Dec(Count, NativeUInt(n) * SizeOf(UInt64));
  end;

  if Count > 0 then
  begin
    if FCnt = 0 then
    begin
      Isaac64Block(FCtx);
      FCnt := ISAAC_RANDSIZ;
    end;
    Dec(FCnt);
    FPartial := FCtx.rsl[FCnt];
    FCtx.rsl[FCnt] := 0;
    FPartialLeft := SizeOf(UInt64);
    while Count > 0 do
    begin
      Dst^ := Byte(FPartial);
      FPartial := FPartial shr 8;
      Dec(FPartialLeft);
      Inc(Dst);
      Dec(Count);
    end;
  end;
end;

end.
