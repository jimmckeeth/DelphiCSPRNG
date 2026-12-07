unit Holon.CSPRNG.Tests.ISAAC;

{ Known-answer tests for Holon.CSPRNG.Algorithms.ISAAC, against Bob Jenkins' published
  vectors (randvect.txt, randseed.txt) and ISAAC-64 vectors from his isaac64.c built
  from source. See tests/vectors/isaac/README.md. }

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Holon.CSPRNG.Algorithms.ISAAC;

type
  [TestFixture]
  TIsaacTests = class
  public
    [Test]
    procedure RandVect;
    [Test]
    procedure RandSeed_GetUInt32;
    [Test]
    procedure RandSeed_GetBytesAnyChunking;
    [Test]
    procedure Isaac64Zero;
    [Test]
    procedure Isaac64Text_GetUInt64;
    [Test]
    procedure Isaac64Text_GetBytesAnyChunking;
    [Test]
    procedure LongSeedIsFolded;
    [Test]
    procedure ProviderNames;
  end;

implementation

uses
  Holon.CSPRNG,
  Holon.CSPRNG.Interfaces;

{$I vectors\ISAACVectors.inc}

const
  // randtest.c's seed string (its sizeof includes the trailing NUL, which is zero
  // like the rest of the padding, so it makes no difference).
  RANDTEST_SEED = 'This is <i>not</i> the right mytext.';

function SeedBytes: TBytes;
begin
  Result := TEncoding.ASCII.GetBytes(RANDTEST_SEED);
end;

{ TIsaacTests }

procedure TIsaacTests.RandVect;
var
  Ctx: TIsaacCtx;
begin
  FillChar(Ctx, SizeOf(Ctx), 0);
  IsaacInit(Ctx, True);
  for var Blk := 0 to 1 do
  begin
    IsaacBlock(Ctx);
    for var j := 0 to ISAAC_RANDSIZ - 1 do
      if Ctx.rsl[j] <> ISAAC_RANDVECT[Blk * ISAAC_RANDSIZ + j] then
        Assert.Fail(Format('randvect block %d word %d: expected %.8x, got %.8x',
          [Blk, j, ISAAC_RANDVECT[Blk * ISAAC_RANDSIZ + j], Ctx.rsl[j]]));
  end;
  Assert.Pass;
end;

procedure TIsaacTests.RandSeed_GetUInt32;
begin
  var Rng: ICSPRNGProvider := TIsaacCSPRNG.CreateDeterministic(SeedBytes);
  for var i := 0 to High(ISAAC_RANDSEED) do
  begin
    var V := Rng.GetUInt32;
    if V <> ISAAC_RANDSEED[i] then
      Assert.Fail(Format('randseed value %d: expected %.8x, got %.8x',
        [i, ISAAC_RANDSEED[i], V]));
  end;
  Assert.Pass;
end;

procedure TIsaacTests.RandSeed_GetBytesAnyChunking;
const
  // Odd sizes on purpose: they split words across calls and cross block boundaries.
  Chunks: array[0..7] of Integer = (1, 3, 5, 1000, 7, 2, 4096, 13);
begin
  var Expected: TBytes;
  SetLength(Expected, Length(ISAAC_RANDSEED) * 4);
  for var i := 0 to High(ISAAC_RANDSEED) do
    PUInt32(@Expected[4 * i])^ := ISAAC_RANDSEED[i]; // little-endian test host
  var Rng: ICSPRNGProvider := TIsaacCSPRNG.CreateDeterministic(SeedBytes);
  var Pos := 0;
  var k := 0;
  while Pos < Length(Expected) do
  begin
    var n := Chunks[k mod Length(Chunks)];
    if Pos + n > Length(Expected) then
      n := Length(Expected) - Pos;
    var Got := Rng.GetBytes(n);
    for var j := 0 to n - 1 do
      if Got[j] <> Expected[Pos + j] then
        Assert.Fail(Format('byte %d differs (chunk %d)', [Pos + j, n]));
    Inc(Pos, n);
    Inc(k);
  end;
  Assert.Pass;
end;

procedure TIsaacTests.Isaac64Zero;
var
  Ctx: TIsaac64Ctx;
begin
  FillChar(Ctx, SizeOf(Ctx), 0);
  Isaac64Init(Ctx, True);
  for var Blk := 0 to 1 do
  begin
    Isaac64Block(Ctx);
    for var j := 0 to ISAAC_RANDSIZ - 1 do
      if Ctx.rsl[j] <> ISAAC64_ZERO[Blk * ISAAC_RANDSIZ + j] then
        Assert.Fail(Format('isaac64 block %d word %d: expected %.16x, got %.16x',
          [Blk, j, ISAAC64_ZERO[Blk * ISAAC_RANDSIZ + j], Ctx.rsl[j]]));
  end;
  Assert.Pass;
end;

procedure TIsaacTests.Isaac64Text_GetUInt64;
begin
  var Rng: ICSPRNGProvider := TIsaac64CSPRNG.CreateDeterministic(SeedBytes);
  for var i := 0 to High(ISAAC64_TEXT) do
  begin
    var V := Rng.GetUInt64;
    if V <> ISAAC64_TEXT[i] then
      Assert.Fail(Format('isaac64 text value %d: expected %.16x, got %.16x',
        [i, ISAAC64_TEXT[i], V]));
  end;
  Assert.Pass;
end;

procedure TIsaacTests.Isaac64Text_GetBytesAnyChunking;
const
  Chunks: array[0..7] of Integer = (1, 3, 9, 1000, 7, 2, 8192, 15);
begin
  var Expected: TBytes;
  SetLength(Expected, Length(ISAAC64_TEXT) * 8);
  for var i := 0 to High(ISAAC64_TEXT) do
    PUInt64(@Expected[8 * i])^ := ISAAC64_TEXT[i];
  var Rng: ICSPRNGProvider := TIsaac64CSPRNG.CreateDeterministic(SeedBytes);
  var Pos := 0;
  var k := 0;
  while Pos < Length(Expected) do
  begin
    var n := Chunks[k mod Length(Chunks)];
    if Pos + n > Length(Expected) then
      n := Length(Expected) - Pos;
    var Got := Rng.GetBytes(n);
    for var j := 0 to n - 1 do
      if Got[j] <> Expected[Pos + j] then
        Assert.Fail(Format('byte %d differs (chunk %d)', [Pos + j, n]));
    Inc(Pos, n);
    Inc(k);
  end;
  Assert.Pass;
end;

procedure TIsaacTests.LongSeedIsFolded;
begin
  // Bytes past the seed block XOR into the start, so they still change the output.
  var Long: TBytes;
  SetLength(Long, 1025);
  FillChar(Long[0], Length(Long), 0);
  var Zero: ICSPRNGProvider := TIsaacCSPRNG.CreateDeterministic(Copy(Long, 0, 1024));
  Long[1024] := 1;
  var Folded: ICSPRNGProvider := TIsaacCSPRNG.CreateDeterministic(Long);
  Assert.AreNotEqual(Zero.GetUInt64, Folded.GetUInt64);
end;

procedure TIsaacTests.ProviderNames;
begin
  var P: ICSPRNGProvider := TIsaac64CSPRNG.Create;
  Assert.StartsWith('ISAAC-64 seeded from ', P.GetProvider);
  var D: ICSPRNGProvider := TIsaacCSPRNG.CreateDeterministic(SeedBytes);
  Assert.AreEqual('ISAAC (deterministic seed)', D.GetProvider);
end;

end.
