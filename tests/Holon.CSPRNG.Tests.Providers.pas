unit Holon.CSPRNG.Tests.Providers;

interface

uses
  SysUtils,
  DUnitX.TestFramework,
  Holon.CSPRNG,
  Holon.CSPRNG.Interfaces;

type

  [TestFixture]
  TCSPRNGProviderTests = class
  private
    FCSPRNGProvider: ICSPRNGProvider;
  public
    [Setup]
    procedure Setup;
    [TearDown]
    procedure TearDown;

    [Test]
    procedure TestGetBytes_Length;
    [Test]
    procedure TestGetBytes_Randomness;

    [Test]
    procedure TestPadBytes_EmptyArrayTo4;
    [Test]
    procedure TestPadBytes_ExactLengthTo4;
    [Test]
    procedure TestPadBytes_LongArrayTo4;
    [Test]
    procedure TestPadBytes_ShortArrayTo4;
    [Test]
    procedure TestPadBytes_ShortArrayTo8;
    [Test]
    procedure TestPadBytes_ExactLengthTo8;
    [Test]
    procedure TestPadBytes_LongArrayTo8;
    [Test]
    procedure TestPadBytes_EmptyArrayTo8;

    // Called once per value from TestGetUInt32_Cases: [TestCase] changed meaning between the
    // DUnitX bundled with Delphi and DUnitX 2.x, so the cases are spelled out instead.
    procedure TestGetUInt32(const ExpectedMax: string);
    [Test]
    procedure TestGetUInt32_Cases;
    [Test]
    procedure TestGetUInt32_DefaultRange_NotDegenerate;
    [Test]
    procedure TestGetInt32_DefaultRange_NotDegenerate;

    [Test]
    procedure TestTryReduceUInt64_RejectsLeftoverRegion;
    [Test]
    procedure TestTryReduceUInt64_AcceptsAndReducesValidValues;
    [Test]
    procedure TestTryReduceUInt64_NoRejectionWhenRangeDividesEvenly;

    [Test]
    procedure TestGetBytes_NegativeCount_RaisesECSPRNGError;

    // Called once per value from TestGetInt64_Cases: [TestCase] changed meaning between the
    // DUnitX bundled with Delphi and DUnitX 2.x, so the cases are spelled out instead.
    procedure TestGetInt64(const ExpectedMax: string);
    [Test]
    procedure TestGetInt64_Cases;

    // Called once per value from TestGetInt32_Cases: [TestCase] changed meaning between the
    // DUnitX bundled with Delphi and DUnitX 2.x, so the cases are spelled out instead.
    procedure TestGetInt32(const ExpectedMax: string);
    [Test]
    procedure TestGetInt32_Cases;
    [Test]
    procedure TestGetInt32_NegativeRange;
    [Test]
    procedure TestGetInt32_MinGreaterThanMax_RaisesECSPRNGError;
    [Test]
    procedure TestGetInt64_NegativeRange;
    [Test]
    procedure TestGetInt64_FullRange_NotDegenerate;
    [Test]
    procedure TestGetInt64_MinGreaterThanMax_RaisesECSPRNGError;

    // Called once per value from TestGetUInt64_Cases: [TestCase] changed meaning between the
    // DUnitX bundled with Delphi and DUnitX 2.x, so the cases are spelled out instead.
    procedure TestGetUInt64(const ExpectedMax: string);
    [Test]
    procedure TestGetUInt64_Cases;

    // Called once per value from TestGetBase64_CustomLength_Cases: [TestCase] changed meaning between the
    // DUnitX bundled with Delphi and DUnitX 2.x, so the cases are spelled out instead.
    procedure TestGetBase64_CustomLength(const Len: string);
    [Test]
    procedure TestGetBase64_CustomLength_Cases;
    [Test]
    procedure TestGetBase64_Length;
    [Test]
    procedure TestGetBase64_Randomness;
    [Test]
    procedure TestGetBase64_ValidEncoding;

    [Test]
    procedure TestGetFloat_Range;
  end;

implementation

uses
  System.Math,
  System.NetEncoding,
  System.Generics.Collections,
  System.Classes,
  Holon.CSPRNG.Provider.Base;

{ TCSPRNGProviderTests }

procedure TCSPRNGProviderTests.TestGetUInt32_Cases;
begin
  TestGetUInt32('123456'); // UInt32_DefaultRange
  TestGetUInt32('20'); // UInt32_SmallRange
end;

procedure TCSPRNGProviderTests.TestGetInt64_Cases;
begin
  TestGetInt64('9223372036854775807'); // Int64_DefaultRange
  TestGetInt64('1000000'); // Int64_SmallRange
  TestGetInt64('5'); // Int64_SingleValue
end;

procedure TCSPRNGProviderTests.TestGetInt32_Cases;
begin
  TestGetInt32('2147483647'); // Int32_DefaultRange
  TestGetInt32('100'); // Int32_SmallRange
  TestGetInt32('5'); // Int32_SingleValue
end;

procedure TCSPRNGProviderTests.TestGetUInt64_Cases;
begin
  TestGetUInt64('$FFFFFFFFFFFFFFFF'); // UInt64_DefaultRange
  TestGetUInt64('1000000'); // UInt64_SmallRange
  TestGetUInt64('5'); // UInt64_SingleValue
end;

procedure TCSPRNGProviderTests.TestGetBase64_CustomLength_Cases;
begin
  TestGetBase64_CustomLength('64'); // Len64
  TestGetBase64_CustomLength('512'); // Len512
  TestGetBase64_CustomLength('2048'); // Len2048
end;


procedure TCSPRNGProviderTests.Setup;
begin
  FCSPRNGProvider := GetCSPRNGProvider;
end;

procedure TCSPRNGProviderTests.TearDown;
begin
  FCSPRNGProvider := nil;
end;

procedure TCSPRNGProviderTests.TestGetBytes_Length;
const
  ByteCount = 1024;
var
  Bytes: TBytes;
begin
  Bytes := FCSPRNGProvider.GetBytes(ByteCount);
  Assert.AreEqual(UInt64(ByteCount), UInt64(Length(Bytes)),
    'Incorrect number of bytes generated');
end;

procedure TCSPRNGProviderTests.TestGetBytes_Randomness;
const
  ByteCount = 1024 * 1024; // 1MB of data
begin
  var Bytes := FCSPRNGProvider.GetBytes(ByteCount);

  var Frequencies := TDictionary<Byte, Integer>.Create;
  for var Byte in Bytes do
  begin
    var Frequency: Integer;
    if Frequencies.TryGetValue(Byte, Frequency) then
      Frequencies[Byte] := Frequency + 1
    else
      Frequencies.Add(Byte, 1);
  end;

  // Roughly check for uniform distribution (this is not a perfect statistical test)
  for var Frequency in Frequencies.Values do
    Assert.IsTrue(Frequency > ByteCount * 0.9 / 256, 'Insufficient randomness detected'); // 10% tolerance
end;


procedure TCSPRNGProviderTests.TestGetUInt32(const ExpectedMax: string);
begin
  var MaxVal: Cardinal := StrToInt(ExpectedMax);

  for var i := 1 to 1000 do
  begin
    var Value := FCSPRNGProvider.GetUInt32(MaxVal);
    Assert.IsTrue(Value <= MaxVal, 'UInt32 above maximum');
  end;
end;

procedure TCSPRNGProviderTests.TestGetUInt32_DefaultRange_NotDegenerate;
const
  SampleCount = 30;
var
  FirstValue, Value: UInt32;
  AllSame: Boolean;
  i: Integer;
begin
  // Regression test: GetUInt32 (and GetInt32, below) used to always return 0 whenever
  // max + 1 was a power of two - including the default, no-argument call - because the 4
  // random bytes were routed through ToUInt64 (an 8-byte conversion) instead of ToUInt32.
  // A real CSPRNG returning the same value 30 times in a row is practically impossible
  // (~1/2^32 per repeat), so this reliably catches that failure mode without needing a
  // mockable random source.
  FirstValue := FCSPRNGProvider.GetUInt32;
  AllSame := True;
  for i := 1 to SampleCount - 1 do
  begin
    Value := FCSPRNGProvider.GetUInt32;
    if Value <> FirstValue then
      AllSame := False;
  end;
  Assert.IsFalse(AllSame, 'GetUInt32 (default range) returned the same value ' +
    IntToStr(SampleCount) + ' times in a row');
end;

procedure TCSPRNGProviderTests.TestGetInt32_DefaultRange_NotDegenerate;
const
  SampleCount = 30;
var
  FirstValue, Value: Int32;
  AllSame: Boolean;
  i: Integer;
begin
  FirstValue := FCSPRNGProvider.GetInt32;
  AllSame := True;
  for i := 1 to SampleCount - 1 do
  begin
    Value := FCSPRNGProvider.GetInt32;
    if Value <> FirstValue then
      AllSame := False;
  end;
  Assert.IsFalse(AllSame, 'GetInt32 (default range) returned the same value ' +
    IntToStr(SampleCount) + ' times in a row');
end;

procedure TCSPRNGProviderTests.TestTryReduceUInt64_RejectsLeftoverRegion;
var
  Reduced: UInt64;
begin
  // Regression test for the original GetUInt64 bug: with max = 5 (RangeSize = 6), the
  // top 4 values of the UInt64 range [High(UInt64)-3 .. High(UInt64)] don't divide evenly
  // into whole cycles of 6 and must be rejected. The old division-based implementation
  // didn't reject them, so e.g. Value = High(UInt64) used to reduce to 6 - one past max.
  Assert.IsFalse(TCSPRNGProviderBase.TryReduceUInt64(High(UInt64), 5, Reduced),
    'High(UInt64) should be rejected for max=5 (this is the exact input that used to produce an out-of-range 6)');
  Assert.IsFalse(TCSPRNGProviderBase.TryReduceUInt64(High(UInt64) - 3, 5, Reduced),
    'High(UInt64)-3 should still be inside the rejected leftover region for max=5');
end;

procedure TCSPRNGProviderTests.TestTryReduceUInt64_AcceptsAndReducesValidValues;
var
  Reduced: UInt64;
begin
  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt64(0, 5, Reduced), 'Value 0 should be accepted for max=5');
  Assert.AreEqual(UInt64(0), Reduced);

  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt64(5, 5, Reduced), 'Value 5 should be accepted for max=5');
  Assert.AreEqual(UInt64(5), Reduced);

  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt64(6, 5, Reduced), 'Value 6 should be accepted for max=5');
  Assert.AreEqual(UInt64(0), Reduced, 'Value 6 mod RangeSize(6) should reduce to 0');

  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt64(High(UInt64) - 4, 5, Reduced),
    'High(UInt64)-4 is just below the rejected leftover region for max=5 and should be accepted');
  Assert.IsTrue(Reduced <= 5, 'Reduced value must never exceed max');
end;

procedure TCSPRNGProviderTests.TestTryReduceUInt64_NoRejectionWhenRangeDividesEvenly;
var
  Reduced: UInt64;
begin
  // max=1 => RangeSize=2, which divides 2^64 with no remainder, so nothing should ever
  // be rejected - every UInt64 value, including the topmost one, must be accepted.
  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt64(High(UInt64), 1, Reduced),
    'RangeSize=2 divides 2^64 evenly, so High(UInt64) should never be rejected');
  Assert.AreEqual(UInt64(1), Reduced);

  Assert.IsTrue(TCSPRNGProviderBase.TryReduceUInt64(0, 1, Reduced));
  Assert.AreEqual(UInt64(0), Reduced);
end;

procedure TCSPRNGProviderTests.TestGetBytes_NegativeCount_RaisesECSPRNGError;
begin
  Assert.WillRaise(
    procedure
    begin
      FCSPRNGProvider.GetBytes(-1);
    end,
    ECSPRNGError);
end;

procedure TCSPRNGProviderTests.TestGetUInt64(const ExpectedMax: string);
var
  MaxVal, Value: UInt64;
  i: Integer;
begin
  MaxVal := StrToUInt64(ExpectedMax);

  for i := 1 to 1000 do
  begin
    Value := FCSPRNGProvider.GetUInt64(MaxVal);
    Assert.IsTrue(Value >= 0, 'UInt64 below minimum (0)');
    Assert.IsTrue(Value <= MaxVal, 'UInt64 above maximum');
  end;
end;

procedure TCSPRNGProviderTests.TestGetInt32(const ExpectedMax: string);
var
  MaxVal, Value: Int32;
  i: Integer;
begin
  MaxVal := StrToInt(ExpectedMax);

  for i := 1 to 1000 do
  begin
    Value := FCSPRNGProvider.GetInt32(0, MaxVal);
    Assert.IsTrue(Value >= 0, 'Int32 below minimum (0)');
    Assert.IsTrue(Value <= MaxVal, 'Int32 above maximum');
  end;
end;

procedure TCSPRNGProviderTests.TestGetInt32_NegativeRange;
var
  Value: Int32;
begin
  for var i := 1 to 1000 do
  begin
    Value := FCSPRNGProvider.GetInt32(-100, -1);
    Assert.IsTrue(Value >= -100, 'Int32 below minimum (-100)');
    Assert.IsTrue(Value <= -1, 'Int32 above maximum (-1)');
  end;
end;

procedure TCSPRNGProviderTests.TestGetInt32_MinGreaterThanMax_RaisesECSPRNGError;
begin
  Assert.WillRaise(
    procedure
    begin
      FCSPRNGProvider.GetInt32(1, 0);
    end,
    ECSPRNGError);
end;

procedure TCSPRNGProviderTests.TestGetInt64_NegativeRange;
var
  Value: Int64;
begin
  for var i := 1 to 1000 do
  begin
    Value := FCSPRNGProvider.GetInt64(-100, -1);
    Assert.IsTrue(Value >= -100, 'Int64 below minimum (-100)');
    Assert.IsTrue(Value <= -1, 'Int64 above maximum (-1)');
  end;
end;

procedure TCSPRNGProviderTests.TestGetInt64_FullRange_NotDegenerate;
const
  SampleCount = 30;
var
  FirstValue, Value: Int64;
  AllSame: Boolean;
begin
  // Regression guard for the full-range special case (min = Low(Int64), max =
  // High(Int64)), where RangeSize would be 2^64 and can't be represented in UInt64.
  FirstValue := FCSPRNGProvider.GetInt64;
  AllSame := True;
  for var i := 1 to SampleCount - 1 do
  begin
    Value := FCSPRNGProvider.GetInt64;
    if Value <> FirstValue then
      AllSame := False;
  end;
  Assert.IsFalse(AllSame, 'GetInt64 (default range) returned the same value ' +
    IntToStr(SampleCount) + ' times in a row');
end;

procedure TCSPRNGProviderTests.TestGetInt64_MinGreaterThanMax_RaisesECSPRNGError;
begin
  Assert.WillRaise(
    procedure
    begin
      FCSPRNGProvider.GetInt64(1, 0);
    end,
    ECSPRNGError);
end;

procedure TCSPRNGProviderTests.TestGetInt64(const ExpectedMax: string);
var
  MaxVal, Value: Int64;
  i: Integer;
begin
  MaxVal := StrToInt64(ExpectedMax);

  for i := 1 to 1000 do
  begin
    Value := FCSPRNGProvider.GetInt64(0, MaxVal);
    Assert.IsTrue(Value >= 0, 'Int64 below minimum (0)');
    Assert.IsTrue(Value <= MaxVal, 'Int64 above maximum');
  end;
end;

procedure TCSPRNGProviderTests.TestGetFloat_Range;
begin
  for var i := 1 to 1000 do
  begin
    var Value := FCSPRNGProvider.GetFloat;
    Assert.IsTrue(Value >= 0, 'Float below 0');
    Assert.IsTrue(Value < 1, 'Float not strictly less than 1');
  end;
end;

procedure TCSPRNGProviderTests.TestPadBytes_ShortArrayTo4;
begin
  var InputBytes: TBytes := [ $1, $2 ];
  var ExpectedBytes: TBytes := [ $0, $0, $1, $2 ];
  var ResultBytes := TCSPRNGProviderBase.PadBytes(InputBytes, SizeOf(UInt32));
  Assert.AreEqual(ExpectedBytes, ResultBytes);
end;

procedure TCSPRNGProviderTests.TestPadBytes_ExactLengthTo4;
begin
  var InputBytes: TBytes := [ $1, $2, $3, $4 ];
  var ExpectedBytes: TBytes := [ $1, $2, $3, $4 ];
  var ResultBytes := TCSPRNGProviderBase.PadBytes(InputBytes, SizeOf(UInt32));
  Assert.AreEqual(ExpectedBytes, ResultBytes);
end;

procedure TCSPRNGProviderTests.TestPadBytes_LongArrayTo4;
begin
  var InputBytes: TBytes := [ $1, $2, $3, $4, $5, $6 ];
  var ExpectedBytes: TBytes := [ $1, $2, $3, $4 ];
  var ResultBytes := TCSPRNGProviderBase.PadBytes(InputBytes, SizeOf(UInt32));
  Assert.AreEqual(ExpectedBytes, ResultBytes);
end;

procedure TCSPRNGProviderTests.TestPadBytes_EmptyArrayTo4;
begin
  var InputBytes: TBytes := [];
  var ExpectedBytes: TBytes := [ $0, $0, $0, $0 ];
  var ResultBytes := TCSPRNGProviderBase.PadBytes(InputBytes, SizeOf(UInt32));
  Assert.AreEqual(ExpectedBytes, ResultBytes);
end;

procedure TCSPRNGProviderTests.TestPadBytes_ShortArrayTo8;
begin
  var InputBytes: TBytes := [$1, $2, $3, $4];
  var ExpectedBytes: TBytes := [$0, $0, $0, $0, $1, $2, $3, $4];
  var ResultBytes := TCSPRNGProviderBase.PadBytes(InputBytes, SizeOf(UInt64));
  Assert.AreEqual(ExpectedBytes, ResultBytes, 'Incorrect padding: ShortArrayTo8');
end;

procedure TCSPRNGProviderTests.TestPadBytes_ExactLengthTo8;
begin
  var InputBytes: TBytes := [$1, $2, $3, $4, $5, $6, $7, $8];
  var ExpectedBytes: TBytes := [$1, $2, $3, $4, $5, $6, $7, $8];
  var ResultBytes := TCSPRNGProviderBase.PadBytes(InputBytes, SizeOf(UInt64));
  Assert.AreEqual(ExpectedBytes, ResultBytes, 'Incorrect padding: ExactLengthTo8');
end;

procedure TCSPRNGProviderTests.TestPadBytes_LongArrayTo8;
begin
  var InputBytes: TBytes := [$1, $2, $3, $4, $5, $6, $7, $8, $9, $A];
  var ExpectedBytes: TBytes := [$1, $2, $3, $4, $5, $6, $7, $8];
  var ResultBytes := TCSPRNGProviderBase.PadBytes(InputBytes, SizeOf(UInt64));
  Assert.AreEqual(ExpectedBytes, ResultBytes, 'Incorrect padding: LongArrayTo8');
end;

procedure TCSPRNGProviderTests.TestPadBytes_EmptyArrayTo8;
begin
  var InputBytes: TBytes := [];
  var ExpectedBytes: TBytes := [$0, $0, $0, $0, $0, $0, $0, $0];
  var ResultBytes := TCSPRNGProviderBase.PadBytes(InputBytes, SizeOf(UInt64));
  Assert.AreEqual(ExpectedBytes, ResultBytes, 'Incorrect padding: EmptyArrayTo8');
end;

procedure TCSPRNGProviderTests.TestGetBase64_Length;
begin
  var Bytes := TNetEncoding.Base64.DecodeStringToBytes(FCSPRNGProvider.GetBase64(1024));
  Assert.AreEqual(UInt64(1024), UInt64(Length(Bytes)), 'Incorrect Base64 string length');
end;

function GetBase64EncodedLength(ByteLength: Integer): Integer;
begin
  Result := ((ByteLength + 2) div 3) * 4;
end;

procedure TCSPRNGProviderTests.TestGetBase64_CustomLength(const Len: String);
var
  Base64String: string;
  iLen: Integer;
  ExpectedLength: Integer;
begin
  iLen := StrToInt(Len);
  Base64String := FCSPRNGProvider.GetBase64(iLen);

  // Calculate expected length with padding
  ExpectedLength := GetBase64EncodedLength(iLen);

  Assert.AreEqual(ExpectedLength, Length(Base64String),
    'Incorrect Base64 string length for custom length: ' + Len);
end;

procedure TCSPRNGProviderTests.TestGetBase64_Randomness;
var
  Strings: TStringList;
  Base64String: string;
  i: Integer;
begin
  Strings := TStringList.Create;
  try
    for i := 1 to 100 do
    begin
      Base64String := FCSPRNGProvider.GetBase64(64);
      Assert.IsTrue(Strings.IndexOf(Base64String) < 0, 'Duplicate Base64 string generated');
      Strings.Add(Base64String);
    end;
  finally
    Strings.Free;
  end;
end;

procedure TCSPRNGProviderTests.TestGetBase64_ValidEncoding;
var
  Bytes: TBytes;
begin
  var Base64String := FCSPRNGProvider.GetBase64;
  var Encoding := TBase64Encoding.Create(0);
  try
    try
      Bytes := Encoding.DecodeStringToBytes(Base64String);
    except
      on E: Exception do
        Assert.Fail('Invalid Base64 encoding: ' + E.Message);
    end;
  Assert.AreEqual(Base64String, Encoding.EncodeBytesToString(Bytes),
    'Failed round trip back to Base64.');
  finally
    Encoding.Free;
  end;
end;

initialization
  TDUnitX.Options.ExitBehavior := TDUnitXExitBehavior.Pause
end.

