unit Holon.CSPRNG.Tests.Seeded;

{ Behavior every seedable algorithm must share, run over each one through the
  Holon.CSPRNG.Algorithms factory. }

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Holon.CSPRNG.Interfaces,
  Holon.CSPRNG.Algorithms;

type
  [TestFixture]
  TSeededTests = class
  private
    procedure ForEachSeeded(const Check: TProc<TCSPRNGAlgorithm, string>);
  public
    [Test]
    procedure SameSeed_SameStream;
    [Test]
    procedure DifferentSeed_DifferentStream;
    [Test]
    procedure ChunkingDoesNotChangeStream;
    [Test]
    procedure AddEntropy_ChangesStreamDeterministically;
    [Test]
    procedure Reseed_LeavesDeterministicMode;
    [Test]
    procedure EntropySeeded_InstancesDiffer;
    [Test]
    procedure ReseedInterval_TriggersReseed;
    [Test]
    procedure Getters_StayInRange;
    [Test]
    procedure NegativeCount_Raises;
    [Test]
    procedure System_CannotBeSeeded;
    [Test]
    procedure AlgorithmNames_RoundTrip;
    [Test]
    procedure PassesValidateRNGSuite;
    [Test]
    procedure ForkDetection_Method;
    [Test]
    procedure ForkedChild_GetsDifferentStream;
    [Test]
    procedure ForkDetectionOff_ChildRepeatsParent;
  end;

implementation

uses
{$IFDEF POSIX}
  Posix.Unistd,
  Posix.SysWait,
{$ENDIF}
  Holon.CSPRNG.Algorithms.Base,
  Holon.CSPRNG.Algorithms.ChaCha,
  Holon.ValidateRNG,
  Holon.CSPRNG.Tests.Helpers;

function TestSeed(Tag: Byte): TBytes;
begin
  SetLength(Result, 32);
  for var i := 0 to 31 do
    Result[i] := Byte(i * 7 + Tag);
end;

procedure TSeededTests.ForEachSeeded(const Check: TProc<TCSPRNGAlgorithm, string>);
begin
  for var A := Succ(caSystem) to High(TCSPRNGAlgorithm) do
    Check(A, CSPRNG_ALGORITHM_NAMES[A]);
end;

procedure TSeededTests.SameSeed_SameStream;
begin
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      var X := CreateDeterministicCSPRNG(A, TestSeed(1));
      var Y := CreateDeterministicCSPRNG(A, TestSeed(1));
      Assert.AreEqual(BytesToHex(X.GetBytes(5000)), BytesToHex(Y.GetBytes(5000)), Name);
    end);
end;

procedure TSeededTests.DifferentSeed_DifferentStream;
begin
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      var X := CreateDeterministicCSPRNG(A, TestSeed(1));
      var Y := CreateDeterministicCSPRNG(A, TestSeed(2));
      Assert.AreNotEqual(BytesToHex(X.GetBytes(64)), BytesToHex(Y.GetBytes(64)), Name);
    end);
end;

procedure TSeededTests.ChunkingDoesNotChangeStream;
const
  Total = 6000;
begin
  // ISAAC only. ChaCha's fast-key-erasure design re-keys on every request larger than
  // its buffer and discards nothing else, so its deterministic output depends on the
  // sequence of request sizes (the same sequence always gives the same bytes; the
  // ChaChaPascal vectors pin that down per request plan). HMAC_DRBG likewise runs its
  // Update step after every Generate request (see Holon.CSPRNG.Tests.HMACDRBG).
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      if not (A in [caISAAC, caISAAC64]) then
        Exit;
      var Bulk := CreateDeterministicCSPRNG(A, TestSeed(3)).GetBytes(Total);
      var X := CreateDeterministicCSPRNG(A, TestSeed(3));
      var Pieces: TBytes;
      SetLength(Pieces, Total);
      var Pos := 0;
      var n := 1;
      while Pos < Total do
      begin
        if Pos + n > Total then
          n := Total - Pos;
        X.FillBytes(Pieces[Pos], n);
        Inc(Pos, n);
        n := (n * 5 + 3) mod 1500 + 1; // 1, 9, 49, 249, ... mixed sizes
      end;
      Assert.AreEqual(BytesToHex(Bulk), BytesToHex(Pieces), Name);
    end);
end;

procedure TSeededTests.AddEntropy_ChangesStreamDeterministically;
begin
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      var Plain := CreateDeterministicCSPRNG(A, TestSeed(4));
      var X := CreateDeterministicCSPRNG(A, TestSeed(4));
      var Y := CreateDeterministicCSPRNG(A, TestSeed(4));
      Plain.GetBytes(10);
      X.GetBytes(10);
      Y.GetBytes(10);
      X.AddEntropy(TBytes.Create(1, 2, 3));
      Y.AddEntropy(TBytes.Create(1, 2, 3));
      var SX := BytesToHex(X.GetBytes(64));
      Assert.AreEqual(SX, BytesToHex(Y.GetBytes(64)), Name + ': AddEntropy not deterministic');
      Assert.AreNotEqual(SX, BytesToHex(Plain.GetBytes(64)), Name + ': AddEntropy had no effect');
      Assert.IsTrue(X.IsDeterministic, Name);
    end);
end;

procedure TSeededTests.Reseed_LeavesDeterministicMode;
begin
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      var X := CreateDeterministicCSPRNG(A, TestSeed(5));
      var Y := CreateDeterministicCSPRNG(A, TestSeed(5));
      X.Reseed;
      Assert.IsFalse(X.IsDeterministic, Name);
      Assert.AreNotEqual(BytesToHex(X.GetBytes(64)), BytesToHex(Y.GetBytes(64)), Name);
      Assert.Contains(X.GetProvider, 'seeded from', Name);
    end);
end;

procedure TSeededTests.EntropySeeded_InstancesDiffer;
begin
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      var X := CreateCSPRNG(A);
      var Y := CreateCSPRNG(A);
      Assert.AreNotEqual(BytesToHex(X.GetBytes(32)), BytesToHex(Y.GetBytes(32)), Name);
      var S: ISeedableCSPRNG;
      Assert.IsTrue(Supports(X, ISeedableCSPRNG, S), Name);
      Assert.IsFalse(S.IsDeterministic, Name);
    end);
end;

type
  // Counts how often the seeded generator asks for entropy.
  TCountingProvider = class(TInterfacedObject, ICSPRNGProvider)
  private
    FInner: ICSPRNGProvider;
  public
    Calls: Integer;
    constructor Create;
    function GetBytes(const Count: Integer): TBytes;
    procedure FillBytes(var Buffer; const Count: Integer);
    function GetUInt32(const max: UInt32 = High(UInt32)): UInt32;
    function GetInt32(const min: Int32 = Low(Int32); const max: Int32 = High(Int32)): Int32;
    function GetInt64(const min: Int64 = Low(Int64); const max: Int64 = High(Int64)): Int64;
    function GetUInt64(const max: UInt64 = High(UInt64)): UInt64;
    function GetFloat: Double;
    function GetBase64(const len: Integer = 1024): String;
    function GetProvider: String;
  end;

constructor TCountingProvider.Create;
begin
  inherited Create;
  FInner := CreateCSPRNG(caSystem);
end;

function TCountingProvider.GetBytes(const Count: Integer): TBytes;
begin
  Inc(Calls);
  Result := FInner.GetBytes(Count);
end;

procedure TCountingProvider.FillBytes(var Buffer; const Count: Integer);
begin
  Inc(Calls);
  FInner.FillBytes(Buffer, Count);
end;

function TCountingProvider.GetUInt32(const max: UInt32): UInt32;
begin
  Result := FInner.GetUInt32(max);
end;

function TCountingProvider.GetInt32(const min, max: Int32): Int32;
begin
  Result := FInner.GetInt32(min, max);
end;

function TCountingProvider.GetInt64(const min, max: Int64): Int64;
begin
  Result := FInner.GetInt64(min, max);
end;

function TCountingProvider.GetUInt64(const max: UInt64): UInt64;
begin
  Result := FInner.GetUInt64(max);
end;

function TCountingProvider.GetFloat: Double;
begin
  Result := FInner.GetFloat;
end;

function TCountingProvider.GetBase64(const len: Integer): String;
begin
  Result := FInner.GetBase64(len);
end;

function TCountingProvider.GetProvider: String;
begin
  Result := 'counting';
end;

procedure TSeededTests.ReseedInterval_TriggersReseed;
begin
  var Counter := TCountingProvider.Create;
  var Entropy: ICSPRNGProvider := Counter;
  var Rng := TChaChaCSPRNG.Create(crChaCha20, Entropy);
  try
    Assert.AreEqual(1, Counter.Calls, 'initial seed');
    Rng.ReseedInterval := 1000;
    Rng.GetBytes(999);
    Assert.AreEqual(1, Counter.Calls);
    Rng.GetBytes(1);   // reaches the interval
    Rng.GetBytes(1);   // the next call reseeds
    Assert.AreEqual(2, Counter.Calls, 'reseed after the interval');
    Assert.Contains(Rng.GetProvider, 'seeded from counting');
  finally
    Rng.Free;
  end;
end;

procedure TSeededTests.Getters_StayInRange;
begin
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      var X := CreateCSPRNG(A);
      for var i := 1 to 2000 do
      begin
        Assert.IsTrue(X.GetUInt32(6) <= 6, Name);
        var I32 := X.GetInt32(-5, 5);
        Assert.IsTrue((I32 >= -5) and (I32 <= 5), Name);
        var I64 := X.GetInt64(-1000000000000, 3);
        Assert.IsTrue((I64 >= -1000000000000) and (I64 <= 3), Name);
        Assert.IsTrue(X.GetUInt64(1000) <= 1000, Name);
        var F := X.GetFloat;
        Assert.IsTrue((F >= 0) and (F < 1), Name);
      end;
      Assert.AreEqual<Integer>(40, Length(X.GetBase64(30)), Name);
    end);
end;

procedure TSeededTests.NegativeCount_Raises;
begin
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      var X := CreateCSPRNG(A);
      var Raised := False;
      try
        X.GetBytes(-1);
      except
        on ECSPRNGError do
          Raised := True;
      end;
      Assert.IsTrue(Raised, Name + ': GetBytes(-1) did not raise ECSPRNGError');
      Assert.AreEqual<Integer>(0, Length(X.GetBytes(0)), Name);
    end);
end;

procedure TSeededTests.System_CannotBeSeeded;
begin
  Assert.WillRaise(
    procedure
    begin
      CreateDeterministicCSPRNG(caSystem, TestSeed(0));
    end, ECSPRNGError);
  Assert.IsFalse(Supports(CreateCSPRNG(caSystem), ISeedableCSPRNG));
end;

procedure TSeededTests.AlgorithmNames_RoundTrip;
var
  Parsed: TCSPRNGAlgorithm;
begin
  for var A := Low(TCSPRNGAlgorithm) to High(TCSPRNGAlgorithm) do
  begin
    Assert.IsTrue(TryStrToCSPRNGAlgorithm(LowerCase(CSPRNG_ALGORITHM_NAMES[A]), Parsed));
    Assert.IsTrue(Parsed = A);
  end;
  Assert.IsFalse(TryStrToCSPRNGAlgorithm('RC4', Parsed));
end;

procedure TSeededTests.PassesValidateRNGSuite;
begin
  // A sanity check, not a proof of quality: a broken generator (stuck bits, short
  // cycles, byte-order mix-ups) fails these NIST SP 800-22 tests decisively.
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      var X := CreateDeterministicCSPRNG(A, TestSeed(9));
      var Results := TRandomnessTests.RunSuite(X, 1000000); // 1 Mbit
      for var R in Results do
        if R.PValue >= 0 then
          Assert.IsTrue(R.PValue >= 0.0001,
            Format('%s: %s p=%g', [Name, R.TestName, R.PValue]));
    end);
end;

procedure TSeededTests.ForkDetection_Method;
begin
{$IFDEF POSIX}
  Assert.AreEqual('by pthread_atfork', ForkDetectionMethod);
{$ELSE}
  Assert.AreEqual('not needed (no fork)', ForkDetectionMethod);
{$ENDIF}
end;

{$IFDEF POSIX}
// Forks; the child writes its next 32 bytes from Rng to a pipe and exits at once.
// Returns the parent's next 32 bytes and the child's.
procedure ForkAndCompare(const Rng: ICSPRNGProvider; out Parent, Child: TBytes);
var
  Fds: TPipeDescriptors;
  Status: Integer;
begin
  Rng.GetBytes(1); // make sure the instance is fully set up before the fork
  Assert.AreEqual(0, pipe(Fds), 'pipe');
  var Pid := fork;
  Assert.IsTrue(Pid >= 0, 'fork');
  if Pid = 0 then
  begin
    var B := Rng.GetBytes(32);
    __write(Fds.WriteDes, @B[0], 32);
    _exit(0);
  end;
  __close(Fds.WriteDes);
  Parent := Rng.GetBytes(32);
  SetLength(Child, 32);
  var Got := 0;
  while Got < 32 do
  begin
    var n := __read(Fds.ReadDes, @Child[Got], 32 - Got);
    if n <= 0 then
      Break;
    Inc(Got, n);
  end;
  __close(Fds.ReadDes);
  waitpid(Pid, @Status, 0);
  Assert.AreEqual(32, Got, 'child output');
end;
{$ENDIF}

procedure TSeededTests.ForkedChild_GetsDifferentStream;
begin
{$IFDEF POSIX}
  ForEachSeeded(
    procedure(A: TCSPRNGAlgorithm; Name: string)
    begin
      var Parent, Child: TBytes;
      ForkAndCompare(CreateCSPRNG(A), Parent, Child);
      Assert.AreNotEqual(BytesToHex(Parent), BytesToHex(Child),
        Name + ': the forked child repeated the parent''s output');
    end);
{$ELSE}
  Assert.Pass('Windows has no fork');
{$ENDIF}
end;

procedure TSeededTests.ForkDetectionOff_ChildRepeatsParent;
begin
{$IFDEF POSIX}
  // Control for the test above: with detection off, parent and child share the
  // copied state and must print the same bytes. If they did not, the test above
  // could pass without detecting anything.
  var Rng := CreateCSPRNG(caChaCha20);
  (Rng as TSeededCSPRNGBase).ForkDetection := False;
  var Parent, Child: TBytes;
  ForkAndCompare(Rng, Parent, Child);
  Assert.AreEqual(BytesToHex(Parent), BytesToHex(Child));
{$ELSE}
  Assert.Pass('Windows has no fork');
{$ENDIF}
end;

end.
