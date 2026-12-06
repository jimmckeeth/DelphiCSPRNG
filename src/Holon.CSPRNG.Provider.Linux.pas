unit Holon.CSPRNG.Provider.Linux;

interface

{$IFDEF LINUX}

uses
  SysUtils, Holon.CSPRNG.Interfaces, Holon.CSPRNG.Provider.Posix;

type
  /// <summary>
  /// Linux64 implementation of the CSPRNG provider. Descends from TCSPRNGProviderPosix
  /// purely to reuse its /dev/urandom implementation as a fallback; this override tries
  /// the modern getrandom(2) syscall first, which Android does not get (see
  /// Holon.CSPRNG.Provider.Posix for why), keeping platform-specific behavior out of the
  /// shared Android/generic-POSIX unit.
  /// </summary>
  TCSPRNGProviderLinux = class(TCSPRNGProviderPosix)
  public
    /// <summary>
    /// Generates cryptographically secure random bytes, preferring the getrandom(2)
    /// syscall (Linux kernel 3.17+ / glibc 2.25+), which - unlike reading /dev/urandom
    /// directly - blocks until the kernel's CSPRNG is fully seeded, and does not depend
    /// on /dev being mounted (relevant in minimal containers/chroots). Falls back to the
    /// inherited /dev/urandom implementation if the kernel doesn't support getrandom
    /// (pre-3.17) or the call fails.
    /// </summary>
    procedure FillBytes(var Buffer; const Count: Integer); override;

    /// <summary>
    /// Returns the name of the current provider. This is fixed based on platform.
    /// </summary>
    function GetProvider: String; override;

  end;

implementation

function getrandom(Buf: Pointer; BufLen: NativeUInt; Flags: Cardinal): NativeInt; cdecl;
  external 'libc.so.6' name 'getrandom';

{ TCSPRNGProviderLinux }

procedure TCSPRNGProviderLinux.FillBytes(var Buffer; const Count: Integer);
begin
  if Count < 0 then
    raise ECSPRNGError.Create('Count must be zero or greater');
  if Count = 0 then
    Exit;

  if getrandom(@Buffer, NativeUInt(Count), 0) = Count then
    Exit;

  // Fall back to /dev/urandom if the kernel doesn't support getrandom (pre-3.17) or the
  // call was interrupted/incomplete.
  inherited FillBytes(Buffer, Count);
end;

function TCSPRNGProviderLinux.GetProvider: String;
var
  test: Byte;
begin
  if getrandom(@test, 1, 0) = 1 then
    Result := 'Linux libc.so.6 getrandom'
  else
    Result := inherited GetProvider;
end;

{$ELSE}
implementation
{$ENDIF}

end.
