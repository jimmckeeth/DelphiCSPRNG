unit Holon.CSPRNG.Provider.Apple;

interface

{$IFDEF MACOS}

uses
  Holon.CSPRNG.Provider.Base, Holon.CSPRNG.Interfaces,
  Macapi.CoreFoundation, Macapi.Security, SysUtils;

type
  /// <summary>
  /// macOS and iOS implementation of the CSPRNG provider. Both platforms intentionally
  /// share this single unit rather than duplicating near-identical code: Delphi's compiler
  /// defines the MACOS symbol for both macOS and iOS, and both expose the same Security
  /// framework API.
  /// </summary>
  TCSPRNGProviderApple = class(TCSPRNGProviderBase)
  public
    /// <summary>
    /// Fills Buffer with cryptographically secure random bytes using SecRandomCopyBytes, Apple's
    /// documented and recommended CSPRNG API (Security framework). This is preferred over
    /// reading /dev/urandom directly: it performs no file I/O, cannot fail due to
    /// App Sandbox file-system entitlements, and never blocks.
    /// </summary>
    procedure FillBytes(var Buffer; const Count: Integer); override;

    /// <summary>
    /// Returns the name of the current provider. This is fixed based on platform.
    /// </summary>
    function GetProvider: String; override;
  end;

implementation

{ TCSPRNGProviderApple }

procedure TCSPRNGProviderApple.FillBytes(var Buffer; const Count: Integer);
var
  Status: Integer;
begin
  if Count < 0 then
    raise ECSPRNGError.Create('Count must be zero or greater');
  if Count = 0 then
    Exit;

  Status := SecRandomCopyBytes(kSecRandomDefault, Count, @Buffer);

  if Status <> errSecSuccess then
    raise ECSPRNGError.Create('Unable to generate random bytes using SecRandomCopyBytes');
end;

function TCSPRNGProviderApple.GetProvider: String;
begin
  Result := 'Apple SecRandomCopyBytes';
end;

{$ELSE}
implementation
{$ENDIF}

end.
