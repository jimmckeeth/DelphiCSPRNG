unit Holon.CSPRNG.Tests.Helpers;

interface

uses
  System.SysUtils;

function HexToBytes(const Hex: string): TBytes;
function BytesToHex(const Bytes: TBytes): string; overload;
function BytesToHex(const Buffer; Count: Integer): string; overload;

implementation

function HexToBytes(const Hex: string): TBytes;
begin
  if Odd(Length(Hex)) then
    raise EArgumentException.Create('Odd-length hex string');
  SetLength(Result, Length(Hex) div 2);
  for var i := 0 to High(Result) do
    Result[i] := StrToInt('$' + Copy(Hex, 2 * i + 1, 2));
end;

function BytesToHex(const Buffer; Count: Integer): string;
const
  Digits: array[0..15] of Char = '0123456789abcdef';
var
  P: PByte;
begin
  P := @Buffer;
  SetLength(Result, 2 * Count);
  for var i := 0 to Count - 1 do
  begin
    Result[2 * i + 1] := Digits[P[i] shr 4];
    Result[2 * i + 2] := Digits[P[i] and 15];
  end;
end;

function BytesToHex(const Bytes: TBytes): string;
begin
  if Length(Bytes) = 0 then
    Exit('');
  Result := BytesToHex(Bytes[0], Length(Bytes));
end;

end.
