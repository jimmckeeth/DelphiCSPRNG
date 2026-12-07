unit Holon.TCSPRNG;

interface

uses
  System.SysUtils, System.Classes,
  Holon.CSPRNG, Holon.CSPRNG.Interfaces, Holon.CSPRNG.Algorithms;

type
  /// <summary>
  /// Drops Holon.CSPRNG.GetCSPRNGProvider on a form/data module as a non-visual
  /// component, so it can be wired up at design time and shared like any other
  /// component reference. Implements ICSPRNGProvider itself by delegating every
  /// method to the generator chosen by Algorithm (the OS provider by default),
  /// which is created lazily on first use. Not thread-safe when Algorithm is a
  /// seeded generator: give each thread its own component or provider.
  /// </summary>
  TCSPRNG = class(TComponent, ICSPRNGProvider)
  private
    FProvider: ICSPRNGProvider;
    FAlgorithm: TCSPRNGAlgorithm;
    function Provider: ICSPRNGProvider;
    procedure SetAlgorithm(const Value: TCSPRNGAlgorithm);
    function GetInteger: NativeInt;
    function GetUint: NativeUInt;
  protected
  public
    /// <summary>
    /// Generates the specified number of cryptographically secure random bytes.
    /// </summary>
    function GetBytes(const Count: Integer): TBytes;

    /// <summary>
    /// Fills Count bytes of Buffer with cryptographically secure random bytes.
    /// </summary>
    procedure FillBytes(var Buffer; const Count: Integer);

    /// <summary>
    /// Generates a cryptographically secure random unsigned 32-bit integer in the
    /// range [0, max].
    /// </summary>
    function GetUInt32(const max: UInt32 = High(UInt32)): UInt32;

    /// <summary>
    /// Generates a cryptographically secure random 32-bit integer in the range
    /// [min, max], which may include negative values. Defaults to the full Int32
    /// range. min must be less than or equal to max.
    /// </summary>
    function GetInt32(const min: Int32 = Low(Int32); const max: Int32 = High(Int32)): Int32;

    /// <summary>
    /// Generates a cryptographically secure random 64-bit integer in the range
    /// [min, max], which may include negative values. Defaults to the full Int64
    /// range. min must be less than or equal to max.
    /// </summary>
    function GetInt64(const min: Int64 = Low(Int64); const max: Int64 = High(Int64)): Int64;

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

    /// <summary>
    /// Returns the name of the current generator, e.g. "BCryptGenRandom" or
    /// "ChaCha20 seeded from BCryptGenRandom".
    /// </summary>
    function GetProvider: String;

  published
    /// <summary>
    /// The generator to use. caSystem (default) is the OS provider; the others are
    /// user-space generators seeded from it. Changing it discards the current
    /// generator.
    /// </summary>
    property Algorithm: TCSPRNGAlgorithm read FAlgorithm write SetAlgorithm default caSystem;
    property RandomUinteger: NativeUInt read GetUint stored false;
    property RandomInteger: NativeInt read GetInteger stored false;
    property RandomFloat: Double read GetFloat stored false;
    property ProviderName: string read GetProvider stored false;
  end;

procedure Register;

implementation

{ TCSPRNG }

function TCSPRNG.Provider: ICSPRNGProvider;
begin
  if FProvider = nil then
    FProvider := CreateCSPRNG(FAlgorithm);
  Result := FProvider;
end;

procedure TCSPRNG.SetAlgorithm(const Value: TCSPRNGAlgorithm);
begin
  if Value <> FAlgorithm then
  begin
    FAlgorithm := Value;
    FProvider := nil;
  end;
end;

function TCSPRNG.GetBytes(const Count: Integer): TBytes;
begin
  Result := Provider.GetBytes(Count);
end;

procedure TCSPRNG.FillBytes(var Buffer; const Count: Integer);
begin
  Provider.FillBytes(Buffer, Count);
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

function TCSPRNG.GetInt32(const min: Int32 = Low(Int32); const max: Int32 = High(Int32)): Int32;
begin
  Result := Provider.GetInt32(min, max);
end;

function TCSPRNG.GetInt64(const min: Int64 = Low(Int64); const max: Int64 = High(Int64)): Int64;
begin
  Result := Provider.GetInt64(min, max);
end;

function TCSPRNG.GetInteger: NativeInt;
begin
  {$IFDEF CPU64BITS}
    Result := GetInt64()
  {$ELSE}
    Result := GetInt32();
  {$ENDIF}
end;

function TCSPRNG.GetProvider: String;
begin
  Result := Provider.GetProvider;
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
