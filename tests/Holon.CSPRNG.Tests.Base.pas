unit Holon.CSPRNG.Tests.Base;

{ Tests for TCSPRNGProviderBase's conversions, driven by a stub whose FillBytes returns
  a fixed, caller-chosen byte pattern so edge cases (all zero, all $FF) are hit exactly
  instead of hoping random data happens to land on them. }

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Holon.CSPRNG.Interfaces,
  Holon.CSPRNG.Provider.Base;

type
  /// <summary>Repeats Pattern forever.</summary>
  TPatternProvider = class(TCSPRNGProviderBase)
  private
    FPattern: TBytes;
    FPos: Integer;
  public
    constructor Create(const Pattern: TBytes);
    procedure FillBytes(var Buffer; const Count: Integer); override;
    function GetProvider: String; override;
  end;

  [TestFixture]
  TCSPRNGBaseTests = class
  public
    [Test]
    procedure GetFloat_AllOnes_IsBelowOne;
    [Test]
    procedure GetFloat_AllZero_IsZero;
    [Test]
    procedure GetFloat_Uses53Bits;
    [Test]
    procedure GetUInt32_LittleEndian;
    [Test]
    procedure GetUInt64_LittleEndian;
    [Test]
    procedure TryReduceUInt32_RejectsLeftoverRegion;
    [Test]
    procedure TryReduceUInt32_AcceptsAndReduces;
    [Test]
    procedure TryReduceUInt32_NoRejectionWhenRangeDividesEvenly;
    [Test]
    procedure GetUInt32_RejectsBiasedDraw;
    [Test]
    procedure GetInt32_FullRange_IsMinPlusOffset;
    [Test]
    procedure GetInt64_FullRange_IsMinPlusOffset;
    [Test]
    procedure GetInt32_SmallRange_HitsEveryValue;
    [Test]
    procedure FillBytes_OSProvider_FillsAndRejectsNegative;
  end;

implementation

uses
  Holon.CSPRNG;

{ TPatternProvider }

constructor TPatternProvider.Create(const Pattern: TBytes);
begin
  inherited Create;
  FPattern := Pattern;
end;

procedure TPatternProvider.FillBytes(var Buffer; const Count: Integer);
var
  P: PByte;
  i: Integer;
begin
  P := @Buffer;
  for i := 0 to Count - 1 do
  begin
    P[i] := FPattern[FPos];
    FPos := (FPos + 1) mod Length(FPattern);
  end;
end;

function TPatternProvider.GetProvider: String;
begin
  Result := 'Pattern stub';
end;

{ TCSPRNGBaseTests }

procedure TCSPRNGBaseTests.GetFloat_AllOnes_IsBelowOne;
var
  P: ICSPRNGProvider;
begin
  P := TPatternProvider.Create(TBytes.Create($FF));
  var F := P.GetFloat;
  Assert.IsTrue(F < 1.0, 'GetFloat must never return 1.0');
  Assert.AreEqual(Double(1.0 - 1.0 / 9007199254740992.0), F, 0, 'Largest value is 1 - 2^-53');
end;

procedure TCSPRNGBaseTests.GetFloat_AllZero_IsZero;
var
  P: ICSPRNGProvider;
begin
  P := TPatternProvider.Create(TBytes.Create(0));
  Assert.AreEqual(Double(0.0), P.GetFloat, 0);
end;

procedure TCSPRNGBaseTests.GetFloat_Uses53Bits;
var
  P: ICSPRNGProvider;
begin
  // Bytes little-endian: only bit 11 set (value 2^11) => (2^11 shr 11) * 2^-53 = 2^-53.
  P := TPatternProvider.Create(TBytes.Create(0, $08, 0, 0, 0, 0, 0, 0));
  Assert.AreEqual(Double(1.0 / 9007199254740992.0), P.GetFloat, 0);
end;

procedure TCSPRNGBaseTests.GetUInt32_LittleEndian;
var
  P: ICSPRNGProvider;
begin
  P := TPatternProvider.Create(TBytes.Create($01, $02, $03, $04));
  Assert.AreEqual(UInt32($04030201), P.GetUInt32);
end;

procedure TCSPRNGBaseTests.GetUInt64_LittleEndian;
var
  P: ICSPRNGProvider;
begin
  P := TPatternProvider.Create(TBytes.Create($01, $02, $03, $04, $05, $06, $07, $08));
  Assert.AreEqual(UInt64($0807060504030201), P.GetUInt64);
end;

procedure TCSPRNGBaseTests.TryReduceUInt32_RejectsLeftoverRegion;
var
  Reduced: UInt32;
begin
  // 2^32 mod 6 = 4, so the top 4 values (High-3 .. High) must be rejected.
  Assert.IsFalse(TCSPRNGProviderBase.TryReduceUInt32(High(UInt32), 5, Reduced));
  Assert.IsFalse(TCSPRNGProviderBase.TryReduceUInt32(High(UInt32) - 3, 5, Reduced));
end;

procedure TCSPRNGBaseTests.TryReduceUInt32_AcceptsAndReduces;
var
  Reduced: UInt32;
begin
  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt32(0, 5, Reduced));
  Assert.AreEqual(UInt32(0), Reduced);
  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt32(13, 5, Reduced));
  Assert.AreEqual(UInt32(1), Reduced);
  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt32(High(UInt32) - 4, 5, Reduced));
  Assert.AreEqual(UInt32(5), Reduced);
end;

procedure TCSPRNGBaseTests.TryReduceUInt32_NoRejectionWhenRangeDividesEvenly;
var
  Reduced: UInt32;
begin
  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt32(High(UInt32), 1, Reduced));
  Assert.AreEqual(UInt32(1), Reduced);
  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt32(High(UInt32), 255, Reduced));
  Assert.AreEqual(UInt32(255), Reduced);
end;

procedure TCSPRNGBaseTests.GetUInt32_RejectsBiasedDraw;
var
  P: ICSPRNGProvider;
begin
  // First draw is $FFFFFFFF (rejected for max=5), the second is 7 => 7 mod 6 = 1.
  P := TPatternProvider.Create(TBytes.Create($FF, $FF, $FF, $FF, 7, 0, 0, 0));
  Assert.AreEqual(UInt32(1), P.GetUInt32(5));
end;

procedure TCSPRNGBaseTests.GetInt32_FullRange_IsMinPlusOffset;
var
  P: ICSPRNGProvider;
begin
  // Offset $FFFFFFFF from Low(Int32) is High(Int32); offset 0 would be Low(Int32).
  P := TPatternProvider.Create(TBytes.Create($FF, $FF, $FF, $FF));
  Assert.AreEqual(High(Int32), P.GetInt32);
end;

procedure TCSPRNGBaseTests.GetInt64_FullRange_IsMinPlusOffset;
var
  P: ICSPRNGProvider;
begin
  // Offset 2^63 from Low(Int64) is 0.
  P := TPatternProvider.Create(TBytes.Create(0, 0, 0, 0, 0, 0, 0, $80));
  Assert.AreEqual(Int64(0), P.GetInt64);
end;

procedure TCSPRNGBaseTests.GetInt32_SmallRange_HitsEveryValue;
var
  Seen: array[-3..3] of Boolean;
begin
  var P := GetCSPRNGProvider;
  FillChar(Seen, SizeOf(Seen), 0);
  for var i := 1 to 2000 do
  begin
    var V := P.GetInt32(-3, 3);
    Assert.IsTrue((V >= -3) and (V <= 3), 'Out of range');
    Seen[V] := True;
  end;
  for var v := -3 to 3 do
    Assert.IsTrue(Seen[v], 'Value never produced: ' + IntToStr(v));
end;

procedure TCSPRNGBaseTests.FillBytes_OSProvider_FillsAndRejectsNegative;
var
  Buf: array[0..63] of Byte;
begin
  var P := GetCSPRNGProvider;
  FillChar(Buf, SizeOf(Buf), 0);
  P.FillBytes(Buf, SizeOf(Buf));
  var NonZero := 0;
  for var b in Buf do
    if b <> 0 then
      Inc(NonZero);
  Assert.IsTrue(NonZero > 32, 'FillBytes left the buffer (nearly) unfilled');
  P.FillBytes(Buf, 0); // must be a no-op, not an error
  Assert.WillRaise(
    procedure
    begin
      P.FillBytes(Buf, -1);
    end, ECSPRNGError);
end;

end.
