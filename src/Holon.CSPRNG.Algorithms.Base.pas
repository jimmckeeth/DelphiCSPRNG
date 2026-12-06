unit Holon.CSPRNG.Algorithms.Base;

{ DelphiCSPRNG - common base for the user-space CSPRNG algorithms (ChaCha, ISAAC,
  ISAAC-64).

  Each algorithm runs in one of two modes:

    * Entropy-seeded (the default constructor): seeded from an ICSPRNGProvider,
      normally the OS provider from Holon.CSPRNG.GetCSPRNGProvider. Fresh entropy is
      mixed in every ReseedInterval bytes and, on POSIX, in a forked child.
    * Deterministic (CreateDeterministic): seeded from caller-supplied bytes. The
      output is a reproducible function of the seed (and of any AddEntropy data);
      nothing is mixed in automatically. Calling Reseed switches the instance to
      entropy-seeded mode.

  Fork detection (POSIX). A forked child starts with a copy of the parent's state,
  so without a check both would produce the same "random" bytes. This unit registers
  a pthread_atfork child handler that bumps a process-wide fork counter; every
  FillBytes compares the instance's copy of the counter with it, which is a single
  memory read. Only if the handler cannot be registered does it fall back to calling
  getpid() on every request (a system call: glibc has not cached the pid since 2.25).
  A child created by a raw clone() system call that bypasses libc's fork() is not
  detected; Delphi code and every libc-based fork(), including posix_spawn's, go
  through the handler. See ForkDetectionMethod.

  Instances are NOT thread-safe. Give each thread its own instance.

  SPDX-License-Identifier: AGPL-3.0-or-later }

{$I Holon.CSPRNG.inc}

interface

uses
  System.SysUtils,
  Holon.CSPRNG.Interfaces,
  Holon.CSPRNG.Provider.Base;

const
  /// <summary>Default number of output bytes between automatic reseeds.</summary>
  DEFAULT_RESEED_INTERVAL = UInt64(16) * 1024 * 1024;

type
  /// <summary>
  /// Base class for the seedable algorithms. A descendant implements the five abstract
  /// methods; this class handles argument checks, reseed scheduling, fork detection and
  /// the ISeedableCSPRNG plumbing. Every ICSPRNGProvider getter comes from
  /// TCSPRNGProviderBase on top of FillBytes.
  /// </summary>
  TSeededCSPRNGBase = class abstract(TCSPRNGProviderBase, ISeedableCSPRNG)
  private
    FEntropy: ICSPRNGProvider;
    FDeterministic: Boolean;
    FSinceReseed: UInt64;
    FReseedInterval: UInt64;
    FForkDetection: Boolean;
    FPid: Integer;
    FForkGeneration: Integer;
    procedure CheckHealthSlow;
    procedure NoteProcess;
    function ForkedSinceSeeding: Boolean;
    function EntropySource: ICSPRNGProvider;
  protected
    /// <summary>Replaces the whole state with one derived from Seed.</summary>
    procedure InitFromSeed(const Seed; Len: Integer); virtual; abstract;
    /// <summary>
    /// Mixes Len bytes of Data into the current state, so that the new state depends on
    /// both. Must never reduce the entropy already held. Len is at least 1.
    /// </summary>
    procedure MixEntropy(const Data; Len: Integer); virtual; abstract;
    /// <summary>Writes Count (at least 1) output bytes to Buffer.</summary>
    procedure Generate(var Buffer; Count: NativeUInt); virtual; abstract;
    /// <summary>Zeroes every secret held by the instance.</summary>
    procedure WipeState; virtual; abstract;
    /// <summary>Bytes of entropy taken from the entropy source to seed or reseed.</summary>
    function SeedSize: Integer; virtual; abstract;
    /// <summary>Algorithm name for GetProvider, e.g. 'ChaCha20'.</summary>
    function AlgorithmName: String; virtual; abstract;

    /// <summary>
    /// Constructor body for entropy-seeded mode. Entropy = nil means the OS provider.
    /// Descendants call this from their own constructors once the state is allocated.
    /// </summary>
    procedure StartSeeded(const Entropy: ICSPRNGProvider);
    /// <summary>Constructor body for deterministic mode.</summary>
    procedure StartDeterministic(const Seed: TBytes);
  public
    destructor Destroy; override;

    procedure FillBytes(var Buffer; const Count: Integer); override;
    function GetProvider: String; override;

    { ISeedableCSPRNG }
    procedure Reseed;
    procedure AddEntropy(const Data: TBytes); overload;
    /// <summary>Untyped overload of AddEntropy, for callers that hold raw memory.</summary>
    procedure AddEntropy(const Data; Count: Integer); overload;
    function GetIsDeterministic: Boolean;
    property IsDeterministic: Boolean read GetIsDeterministic;

    /// <summary>
    /// Output bytes between automatic reseeds in entropy-seeded mode. 0 disables
    /// automatic reseeding. Ignored in deterministic mode.
    /// </summary>
    property ReseedInterval: UInt64 read FReseedInterval write FReseedInterval;

    /// <summary>
    /// POSIX only: reseed in a forked child before it produces output, so parent and
    /// child never share a stream. Enabled by default. Costs one memory read per call
    /// (see ForkDetectionMethod). Ignored on Windows (no fork) and in deterministic mode.
    /// </summary>
    property ForkDetection: Boolean read FForkDetection write FForkDetection;
  end;

/// <summary>
/// Zeroes Count bytes. FillChar is an out-of-line RTL call that the compiler does not
/// remove as a dead store, which is what key erasure needs.
/// </summary>
procedure Wipe(var Buffer; Count: NativeUInt);

/// <summary>
/// How forks are detected in this process: 'by pthread_atfork' (normal on POSIX),
/// 'by getpid per call' (fallback if the handler could not be registered) or
/// 'not needed (no fork)' on Windows.
/// </summary>
function ForkDetectionMethod: string;

implementation

uses
{$IFDEF POSIX}
  Posix.Base,
  Posix.Unistd,
{$ENDIF}
  Holon.CSPRNG;

{$IFDEF POSIX}
type
  TForkHandler = procedure; cdecl;

// Declared here rather than taken from Posix.Pthread, which omits it on Android
// (bionic has had it since API level 12).
function pthread_atfork(Prepare, Parent, Child: TForkHandler): Integer; cdecl;
  external libpthread name _PU + 'pthread_atfork';

var
  // Bumped in the child by ForkChild. Only ever compared for equality, so wrapping
  // is harmless.
  GForkGeneration: Integer = 0;
  GAtForkRegistered: Boolean = False;

procedure ForkChild; cdecl;
begin
  // Runs in the child, single-threaded, before fork() returns there.
  Inc(GForkGeneration);
end;
{$ENDIF}

function ForkDetectionMethod: string;
begin
{$IFDEF POSIX}
  if GAtForkRegistered then
    Result := 'by pthread_atfork'
  else
    Result := 'by getpid per call';
{$ELSE}
  Result := 'not needed (no fork)';
{$ENDIF}
end;

procedure Wipe(var Buffer; Count: NativeUInt);
begin
  if Count > 0 then
    FillChar(Buffer, Count, 0);
end;

function CurrentPid: Integer; inline;
begin
{$IFDEF POSIX}
  Result := getpid;
{$ELSE}
  Result := 0;
{$ENDIF}
end;

{ TSeededCSPRNGBase }

procedure TSeededCSPRNGBase.NoteProcess;
begin
{$IFDEF POSIX}
  FForkGeneration := GForkGeneration;
  if not GAtForkRegistered then
    FPid := CurrentPid;
{$ENDIF}
end;

function TSeededCSPRNGBase.ForkedSinceSeeding: Boolean;
begin
{$IFDEF POSIX}
  if GAtForkRegistered then
    Result := FForkGeneration <> GForkGeneration
  else
    Result := CurrentPid <> FPid;
{$ELSE}
  Result := False;
{$ENDIF}
end;

procedure TSeededCSPRNGBase.StartSeeded(const Entropy: ICSPRNGProvider);
var
  Seed: TBytes;
begin
  FEntropy := Entropy;
  FDeterministic := False;
  FReseedInterval := DEFAULT_RESEED_INTERVAL;
  FForkDetection := True;
  Seed := EntropySource.GetBytes(SeedSize);
  try
    InitFromSeed(Seed[0], Length(Seed));
  finally
    Wipe(Seed[0], Length(Seed));
  end;
  FSinceReseed := 0;
  NoteProcess;
end;

procedure TSeededCSPRNGBase.StartDeterministic(const Seed: TBytes);
begin
  if Length(Seed) = 0 then
    raise ECSPRNGError.CreateFmt('%s: the seed must not be empty', [AlgorithmName]);
  FDeterministic := True;
  FReseedInterval := DEFAULT_RESEED_INTERVAL;
  FForkDetection := True;
  InitFromSeed(Seed[0], Length(Seed));
  FSinceReseed := 0;
  NoteProcess;
end;

destructor TSeededCSPRNGBase.Destroy;
begin
  WipeState;
  inherited;
end;

function TSeededCSPRNGBase.EntropySource: ICSPRNGProvider;
begin
  if FEntropy = nil then
    FEntropy := GetCSPRNGProvider;
  Result := FEntropy;
end;

procedure TSeededCSPRNGBase.CheckHealthSlow;
begin
  if FForkDetection and ForkedSinceSeeding then
  begin
    Reseed;
    Exit;
  end;
  if (FReseedInterval > 0) and (FSinceReseed >= FReseedInterval) then
    Reseed;
end;

procedure TSeededCSPRNGBase.FillBytes(var Buffer; const Count: Integer);
begin
  if Count < 0 then
    raise ECSPRNGError.Create('Count must be zero or greater');
  if Count = 0 then
    Exit;
  if not FDeterministic then
  begin
    if ((FReseedInterval > 0) and (FSinceReseed >= FReseedInterval))
      {$IFDEF POSIX} or (FForkDetection and ForkedSinceSeeding){$ENDIF} then
      CheckHealthSlow;
    Inc(FSinceReseed, UInt64(Count));
  end;
  Generate(Buffer, NativeUInt(Count));
end;

procedure TSeededCSPRNGBase.Reseed;
var
  Seed: TBytes;
begin
  Seed := EntropySource.GetBytes(SeedSize);
  try
    MixEntropy(Seed[0], Length(Seed));
  finally
    Wipe(Seed[0], Length(Seed));
  end;
  FDeterministic := False;
  FSinceReseed := 0;
  NoteProcess;
end;

procedure TSeededCSPRNGBase.AddEntropy(const Data: TBytes);
begin
  if Length(Data) > 0 then
    MixEntropy(Data[0], Length(Data));
end;

procedure TSeededCSPRNGBase.AddEntropy(const Data; Count: Integer);
begin
  if Count < 0 then
    raise ECSPRNGError.Create('Count must be zero or greater');
  if Count > 0 then
    MixEntropy(Data, Count);
end;

function TSeededCSPRNGBase.GetIsDeterministic: Boolean;
begin
  Result := FDeterministic;
end;

function TSeededCSPRNGBase.GetProvider: String;
begin
  if FDeterministic then
    Result := AlgorithmName + ' (deterministic seed)'
  else
    Result := AlgorithmName + ' seeded from ' + EntropySource.GetProvider;
end;

{$IFDEF POSIX}
initialization
  GAtForkRegistered := pthread_atfork(nil, nil, ForkChild) = 0;
{$ENDIF}

end.
