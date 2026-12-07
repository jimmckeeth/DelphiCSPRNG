unit Holon.CSPRNG.Provider.Base;

// The conversions below rely on modular (wraparound) UInt32/UInt64 arithmetic and on
// reinterpreting signed values as unsigned bit patterns, so they must compile the same
// regardless of the project's overflow/range-check settings.
{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}

interface

uses
  System.SysUtils, Holon.CSPRNG.Interfaces,
  System.NetEncoding;

type
  /// <summary>
  /// Abstract base class for CSPRNG providers. Implements every method of ICSPRNGProvider in
  /// terms of the single abstract GetBytes method that each platform-specific subclass must
  /// implement.
  /// </summary>
  TCSPRNGProviderBase = class abstract(TInterfacedObject, ICSPRNGProvider)
  private
    function NextUInt32: UInt32; inline;
    function NextUInt64: UInt64; inline;
  public
    /// <summary>
    /// Fills Count bytes of Buffer with cryptographically secure random bytes. This is the
    /// one method every provider and algorithm must implement: it must fill exactly Count
    /// bytes or raise. Count is never negative here (callers validate it), and may be 0.
    /// </summary>
    procedure FillBytes(var Buffer; const Count: Integer); virtual; abstract;

    /// <summary>
    /// Generates the specified number of cryptographically secure random bytes. Always
    /// returns exactly Count bytes or raises ECSPRNGError (for a negative Count, or if the
    /// underlying source fails).
    /// </summary>
    function GetBytes(const Count: Integer): TBytes;

    /// <summary>
    /// Generates a cryptographically secure random Double uniformly distributed in
    /// [0, 1), with 53 bits of precision (every representable multiple of 2^-53).
    /// </summary>
    function GetFloat: Double;

    /// <summary>
    /// Generates a cryptographically secure random unsigned 32-bit integer in the
    /// range [0, max], with no modulo bias (rejection sampling).
    /// </summary>
    function GetUInt32(const max: UInt32 = High(UInt32)): UInt32;

    /// <summary>
    /// Generates a cryptographically secure random integer in the range [min, max],
    /// which may include negative values. Defaults to the full Int32 range. min must
    /// be less than or equal to max. No modulo bias (rejection sampling).
    /// </summary>
    function GetInt32(const min: Int32 = Low(Int32); const max: Int32 = High(Int32)): Int32;

    /// <summary>
    /// Generates a cryptographically secure random integer in the range [min, max],
    /// which may include negative values. Defaults to the full Int64 range. min must
    /// be less than or equal to max. No modulo bias (rejection sampling).
    /// </summary>
    function GetInt64(const min: Int64 = Low(Int64); const max: Int64 = High(Int64)): Int64;

    /// <summary>
    /// Generates a cryptographically secure random unsigned 64-bit integer in the
    /// range [0, max]. Uses rejection sampling (rather than a plain modulo) so the
    /// result is uniformly distributed with no modulo bias and can never exceed max.
    /// </summary>
    function GetUInt64(const max: UInt64 = High(UInt64)): UInt64;

    /// <summary>
    /// Generates len cryptographically secure random bytes and returns them
    /// Base64-encoded. Note that len is the number of source bytes, not the length
    /// of the resulting string.
    /// </summary>
    function GetBase64(const len: Integer = 1024): String;

    /// <summary>
    /// Returns the name of the current provider or algorithm.
    /// </summary>
    function GetProvider: String; virtual; abstract;

    // Helpers

    /// <summary>
    /// Interprets Bytes as a little-endian 32-bit unsigned integer, zero-padding or
    /// truncating it to 4 bytes first via PadBytes.
    /// </summary>
    class function ToUInt32(const Bytes: TBytes): UInt32; static;

    /// <summary>
    /// Interprets Bytes as a little-endian 32-bit signed integer, zero-padding or
    /// truncating it to 4 bytes first via PadBytes.
    /// </summary>
    class function ToInt32(const Bytes: TBytes): Int32; static;

    /// <summary>
    /// Interprets Bytes as a little-endian 64-bit signed integer, zero-padding or
    /// truncating it to 8 bytes first via PadBytes.
    /// </summary>
    class function ToInt64(const Bytes: TBytes): Int64; static;

    /// <summary>
    /// Interprets Bytes as a little-endian 64-bit unsigned integer, zero-padding or
    /// truncating it to 8 bytes first via PadBytes.
    /// </summary>
    class function ToUInt64(const Bytes: TBytes): UInt64; static;

    /// <summary>
    /// Returns Bytes resized to exactly PadLength bytes: if Bytes is shorter, the result
    /// is zero-padded at the start (the most-significant end, given the little-endian
    /// interpretation used by ToUInt32/ToInt32/ToInt64/ToUInt64); if longer, it is
    /// truncated to the first PadLength bytes. In normal use this is a no-op, since every
    /// provider's GetBytes always returns exactly the number of bytes requested.
    /// </summary>
    class function PadBytes(const Bytes: TBytes; PadLength: Integer): TBytes; static;

    /// <summary>
    /// The single-draw core of GetUInt64's rejection sampling, split out so it can be
    /// unit-tested directly against hand-picked worst-case Value inputs rather than only
    /// via statistical sampling of real random data (some biased/out-of-range outcomes,
    /// like the one this replaced, occur for only a handful of UInt64 values out of 2^64,
    /// far too rare to reliably catch by generating real random draws in a test run).
    /// Returns False if Value falls in the "leftover" cycle at the top of the UInt64
    /// range and must be discarded and redrawn; otherwise returns True and sets Reduced
    /// to Value reduced into [0, max] with no modulo bias. max must not be High(UInt64)
    /// (that case needs no reduction at all - see GetUInt64) or 0.
    /// </summary>
    class function TryReduceUInt64(const Value, max: UInt64; out Reduced: UInt64): Boolean; static;

    /// <summary>
    /// The 32-bit twin of TryReduceUInt64, used by GetUInt32 and GetInt32. max must not
    /// be High(UInt32) or 0.
    /// </summary>
    class function TryReduceUInt32(const Value, max: UInt32; out Reduced: UInt32): Boolean; static;
  end;

implementation

{ TCSPRNGProviderBase }

function TCSPRNGProviderBase.GetBytes(const Count: Integer): TBytes;
begin
  if Count < 0 then
    raise ECSPRNGError.Create('Count must be zero or greater');
  SetLength(Result, Count);
  if Count > 0 then
    FillBytes(Result[0], Count);
end;

function TCSPRNGProviderBase.NextUInt32: UInt32;
var
  B: array[0..3] of Byte;
begin
  FillBytes(B, SizeOf(B));
  // Explicit little-endian assembly, so the result is the same on any byte order.
  Result := UInt32(B[0]) or (UInt32(B[1]) shl 8) or (UInt32(B[2]) shl 16) or
            (UInt32(B[3]) shl 24);
end;

function TCSPRNGProviderBase.NextUInt64: UInt64;
var
  B: array[0..7] of Byte;
begin
  FillBytes(B, SizeOf(B));
  Result := UInt64(B[0]) or (UInt64(B[1]) shl 8) or (UInt64(B[2]) shl 16) or
            (UInt64(B[3]) shl 24) or (UInt64(B[4]) shl 32) or (UInt64(B[5]) shl 40) or
            (UInt64(B[6]) shl 48) or (UInt64(B[7]) shl 56);
end;

function TCSPRNGProviderBase.GetUInt32(const max: UInt32 = High(UInt32)): UInt32;
begin
  if max = 0 then
    Exit(0);
  if max = High(UInt32) then
    Exit(NextUInt32);
  repeat
  until TryReduceUInt32(NextUInt32, max, Result);
end;

function TCSPRNGProviderBase.GetInt32(const min: Int32 = Low(Int32); const max: Int32 = High(Int32)): Int32;
var
  Span, Offset: UInt32;
begin
  if min > max then
    raise ECSPRNGError.Create('min must be less than or equal to max');

  // max - min always fits in a UInt32 (it is at most 2^32 - 1), computed with
  // wraparound on the two's complement bit patterns.
  Span := UInt32(max) - UInt32(min);
  Offset := GetUInt32(Span);

  // min + Offset is always in [min, max]; the wraparound addition gives the right
  // bit pattern even when min is negative.
  Result := Int32(UInt32(min) + Offset);
end;

function TCSPRNGProviderBase.GetInt64(const min: Int64 = Low(Int64); const max: Int64 = High(Int64)): Int64;
var
  Span: UInt64;
begin
  if min > max then
    raise ECSPRNGError.Create('min must be less than or equal to max');

  // UInt64(max) and UInt64(min) are same-size bit-pattern reinterpretations (two's
  // complement), so this wraparound subtraction/addition correctly computes max - min
  // and min + offset even though min may be negative.
  Span := UInt64(max) - UInt64(min);
  Result := Int64(UInt64(min) + GetUInt64(Span));
end;

function TCSPRNGProviderBase.GetUInt64(const max: UInt64 = High(UInt64)): UInt64;
begin
  if max = 0 then
    Exit(0);
  // Full range: every 64-bit value is in range, so no reduction is needed (and max + 1
  // would overflow).
  if max = High(UInt64) then
    Exit(NextUInt64);
  repeat
  until TryReduceUInt64(NextUInt64, max, Result);
end;

class function TCSPRNGProviderBase.TryReduceUInt64(const Value, max: UInt64; out Reduced: UInt64): Boolean;
var
  RangeSize, Threshold: UInt64;
begin
  RangeSize := max + 1;

  // Reject draws that fall in the partial "leftover" cycle at the top of the UInt64
  // range, so that "Value mod RangeSize" is uniformly distributed across [0, max] with
  // no modulo bias and can never exceed max.
  // ((High(UInt64) mod RangeSize) + 1) mod RangeSize, computed with UInt64 wraparound,
  // equals exactly (2^64 mod RangeSize) - i.e. the size of that leftover cycle -
  // without ever needing to represent 2^64 itself.
  Threshold := High(UInt64) - ((High(UInt64) mod RangeSize + 1) mod RangeSize);

  Result := Value <= Threshold;
  if Result then
    Reduced := Value mod RangeSize;
end;

class function TCSPRNGProviderBase.TryReduceUInt32(const Value, max: UInt32; out Reduced: UInt32): Boolean;
var
  RangeSize, Threshold: UInt32;
begin
  // Same construction as TryReduceUInt64, in 32 bits.
  RangeSize := max + 1;
  Threshold := High(UInt32) - ((High(UInt32) mod RangeSize + 1) mod RangeSize);
  Result := Value <= Threshold;
  if Result then
    Reduced := Value mod RangeSize;
end;


class function TCSPRNGProviderBase.PadBytes(const Bytes: TBytes; PadLength: Integer): TBytes;
begin
  if Length(Bytes) < PadLength then
  begin
    SetLength(Result, PadLength);
    FillChar(Result[0], PadLength, 0); // Fill with zeros
    if Length(Bytes) > 0 then // Only move bytes if the input array is not empty
      Move(Bytes[0], Result[PadLength - Length(Bytes)], Length(Bytes));
  end
  else
    Result := Copy(Bytes, 0, PadLength); // Copy only the required bytes
end;

class function TCSPRNGProviderBase.ToUInt32(const Bytes: TBytes): UInt32;
begin
  var localBytes := PadBytes(Bytes, SizeOf(UInt32));

  // Combine bytes using bit shifting to avoid potential endianness issues
  Result := UInt32(localBytes[0]) +
            (UInt32(localBytes[1]) shl 8) +
            (UInt32(localBytes[2]) shl 16) +
            (UInt32(localBytes[3]) shl 24);
end;

class function TCSPRNGProviderBase.ToInt32(const Bytes: TBytes): Int32;
var
  localBytes: TBytes;
begin
  localBytes := PadBytes(Bytes, SizeOf(Int32));

  // Combine bytes using bit shifting to avoid potential endianness issues
  Result := Int32(localBytes[0]) +
            (Int32(localBytes[1]) shl 8) +
            (Int32(localBytes[2]) shl 16) +
            (Int32(localBytes[3]) shl 24);
end;

class function TCSPRNGProviderBase.ToInt64(const Bytes: TBytes): Int64;
var
  localBytes: TBytes;
begin
  localBytes := PadBytes(Bytes, SizeOf(Int64));

  // Combine bytes using bit shifting
  Result := Int64(localBytes[0]) +
            (Int64(localBytes[1]) shl 8) +
            (Int64(localBytes[2]) shl 16) +
            (Int64(localBytes[3]) shl 24) +
            (Int64(localBytes[4]) shl 32) +
            (Int64(localBytes[5]) shl 40) +
            (Int64(localBytes[6]) shl 48) +
            (Int64(localBytes[7]) shl 56);
end;

class function TCSPRNGProviderBase.ToUInt64(const Bytes: TBytes): UInt64;
var
  localBytes: TBytes;
begin
  localBytes := PadBytes(Bytes, SizeOf(UInt64));

  // Combine bytes using bit shifting
  Result := UInt64(localBytes[0]) +
            (UInt64(localBytes[1]) shl 8) +
            (UInt64(localBytes[2]) shl 16) +
            (UInt64(localBytes[3]) shl 24) +
            (UInt64(localBytes[4]) shl 32) +
            (UInt64(localBytes[5]) shl 40) +
            (UInt64(localBytes[6]) shl 48) +
            (UInt64(localBytes[7]) shl 56);
end;

function TCSPRNGProviderBase.GetFloat: Double;
const
  TwoPowMinus53 = 1.0 / 9007199254740992.0; // 2^-53, exact in a Double
begin
  // The top 53 bits give an integer in [0, 2^53), and every such integer is exactly
  // representable, so the result is uniform over the multiples of 2^-53 in [0, 1) and
  // can never round up to 1.0.
  Result := (NextUInt64 shr 11) * TwoPowMinus53;
end;

function TCSPRNGProviderBase.GetBase64(const len: Integer = 1024): String;
var
  Bytes: TBytes;
begin
  Bytes := GetBytes(len);
  var Encoding := TBase64Encoding.Create(0);
  try
    Result := Encoding.EncodeBytesToString(Bytes); // Convert to Base64
  finally
    Encoding.Free;
  end;
end;

end.
