unit Holon.CSPRNG.Provider.Windows;

interface

{$IFDEF MSWINDOWS}

uses
  System.SysUtils,
  Winapi.Windows,
  Holon.CSPRNG.Interfaces,
  Holon.CSPRNG.Provider.Base;

type
  /// <summary>
  /// Windows implementation of the CSPRNG provider, using the CNG (Cryptography API: Next
  /// Generation) BCryptGenRandom function with the BCRYPT_USE_SYSTEM_PREFERRED_RNG flag -
  /// Microsoft's documented recommendation when the caller has no specific reason to pin a
  /// particular RNG algorithm, letting Windows itself choose (and potentially change,
  /// across OS updates) its preferred implementation. This also means there's no algorithm
  /// provider handle to open/close: every call is self-contained.
  /// </summary>
  TWindowsCSPRNGProvider = class(TCSPRNGProviderBase, ICSPRNGProvider)
  public
    /// <summary>
    /// Fills Buffer with cryptographically secure random bytes using BCryptGenRandom.
    /// </summary>
    procedure FillBytes(var Buffer; const Count: Integer); override;

    /// <summary>
    /// Returns the name of the current provider. This is fixed based on platform.
    /// </summary>
    function GetProvider: String; override;

  end;

implementation

type
  NTSTATUS = LongInt; // declared here because Winapi.Windows lacks it before Delphi 10.4

const
  BCRYPT_USE_SYSTEM_PREFERRED_RNG = $00000002;

function BCryptGenRandom(hAlgorithm: PVOID; pbBuffer: PBYTE;
  cbBuffer: ULONG; dwFlags: ULONG): NTSTATUS; stdcall; external 'bcrypt.dll';

const
  STATUS_SUCCESS = 0; // NTSTATUS Success value


{ TWindowsCSPRNGProvider }

procedure TWindowsCSPRNGProvider.FillBytes(var Buffer; const Count: Integer);
begin
  if Count < 0 then
    raise ECSPRNGError.Create('Count must be zero or greater');
  if Count = 0 then
    Exit;

  // hAlgorithm must be NULL when BCRYPT_USE_SYSTEM_PREFERRED_RNG is set.
  if BCryptGenRandom(nil, @Buffer, ULONG(Count), BCRYPT_USE_SYSTEM_PREFERRED_RNG) <> STATUS_SUCCESS then
    raise ECSPRNGError.Create('Failed to generate random bytes');
end;

function TWindowsCSPRNGProvider.GetProvider: String;
begin
  Result := 'Windows BCryptGenRandom BCRYPT_USE_SYSTEM_PREFERRED_RNG';
end;

{$ELSE}
implementation
{$ENDIF}

end.
