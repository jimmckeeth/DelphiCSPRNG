unit Holon.CSPRNG.VCL;

interface

uses
  System.SysUtils, System.Classes,
  Holon.CSPRNG, Holon.CSPRNG.Interfaces;

type
  /// <summary>
  /// Drops Holon.CSPRNG.GetCSPRNGProvider on a form/data module as a non-visual
  /// component, so it can be wired up at design time and shared like any other
  /// component reference. Implements ICSPRNGProvider itself by delegating every
  /// method to the platform provider, which is created lazily on first use.
  /// </summary>
  TCSPRNG = class(TComponent, ICSPRNGProvider)
  private
    FProvider: ICSPRNGProvider;
    FLength: Integer;
    function Provider: ICSPRNGProvider;
    function GetBase64String: string;
    procedure SetLength(const Value: Integer);
    function GetInteger: NativeInt;
    function GetUint: NativeUInt;
  protected
  public
    /// <summary>
    /// Generates the specified number of cryptographically secure random bytes.
    /// </summary>
    function GetBytes(const Count: Integer): TBytes;

    /// <summary>
    /// Generates a cryptographically secure random unsigned 32-bit integer in the
    /// range [0, max].
    /// </summary>
    function GetUInt32(const max: UInt32 = High(UInt32)): UInt32;

    /// <summary>
    /// Generates a cryptographically secure random 32-bit integer in the range [0, max].
    /// Note that despite the "signed" type, this never returns a negative value; max
    /// must be zero or greater.
    /// </summary>
    function GetInt32(const max: Int32 = High(Int32)): Int32;

    /// <summary>
    /// Generates a cryptographically secure random 64-bit integer in the range [0, max].
    /// Note that despite the "signed" type, this never returns a negative value; max
    /// must be zero or greater.
    /// </summary>
    function GetInt64(const max: Int64 = High(Int64)): Int64;

    /// <summary>
    /// Generates a cryptographically secure random unsigned 64-bit integer in the
    /// range [0, max].
    /// </summary>
    function GetUInt64(const max: UInt64 = High(UInt64)): UInt64;

    /// <summary>
    /// Generates a cryptographically secure random Double in the range [0, 1).
    /// </summary>
    function GetFloat: Double;

    /// <summary>
    /// Generates len cryptographically secure random bytes and returns them
    /// Base64-encoded. Note that len is the number of source bytes, not the length
    /// of the resulting string.
    /// </summary>
    function GetBase64(const len: Integer = 1024): String;
  published
    //property RandomBase64: string read GetBase64String;
    property RandomUinteger: NativeUInt read GetUint stored false;
    property RandomInteger: NativeInt read GetInteger stored false;
    property RadnomFloat: Double read GetFloat stored False;
    property Length: Integer read FLength write SetLength;
  end;

procedure Register;

implementation

{ TCSPRNG }

function TCSPRNG.Provider: ICSPRNGProvider;
begin
  if FProvider = nil then
    FProvider := GetCSPRNGProvider;
  Result := FProvider;
end;

procedure TCSPRNG.SetLength(const Value: Integer);
begin
  FLength := Value;
end;

function TCSPRNG.GetBase64String: string;
begin
  Result := GetBase64(FLength);
end;

function TCSPRNG.GetBytes(const Count: Integer): TBytes;
begin
  Result := Provider.GetBytes(Count);
end;

function TCSPRNG.GetUint: NativeUInt;
begin
  {$IFDEF CPU64BITS}
    Result := GetUInt64()
  {$ELSE}
    Result := GetUInt32();
  {$ENDIF}
end;

function TCSPRNG.GetUInt32(const max: UInt32 = High(UInt32)): UInt32;
begin
  Result := Provider.GetUInt32(max);
end;

function TCSPRNG.GetInt32(const max: Int32 = High(Int32)): Int32;
begin
  Result := Provider.GetInt32(max);
end;

function TCSPRNG.GetInt64(const max: Int64 = High(Int64)): Int64;
begin
  Result := Provider.GetInt64(max);
end;

function TCSPRNG.GetInteger: NativeInt;
begin
  {$IFDEF CPU64BITS}
    Result := GetInt64()
  {$ELSE}
    Result := GetInt32();
  {$ENDIF}
end;

function TCSPRNG.GetUInt64(const max: UInt64 = High(UInt64)): UInt64;
begin
  Result := Provider.GetUInt64(max);
end;

function TCSPRNG.GetFloat: Double;
begin
  Result := Provider.GetFloat;
end;

function TCSPRNG.GetBase64(const len: Integer = 1024): String;
begin
  Result := Provider.GetBase64(len);
end;

procedure Register;
begin
  RegisterComponents('Holon', [TCSPRNG]);
end;

end.
