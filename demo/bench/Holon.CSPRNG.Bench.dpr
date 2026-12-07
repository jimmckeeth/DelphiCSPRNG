program Holon.CSPRNG.Bench;

{ Throughput benchmark for the OS provider and the user-space algorithms.

  Build the Release configuration for meaningful numbers:

  Run: bin\Win64\Release\Holon.CSPRNG.Bench.exe [-quick] [-pause] }

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  System.Classes,
  System.StrUtils,
  System.Diagnostics,
  Holon.CSPRNG,
  Holon.CSPRNG.Interfaces,
  Holon.CSPRNG.Algorithms,
  Holon.CSPRNG.Algorithms.Base,
  Holon.CSPRNG.Algorithms.ChaCha,
  Holon.CSPRNG.Algorithms.ISAAC,
  Holon.CSPRNG.Algorithms.HMACDRBG;

var
  // multiplies how much work each timed run does
  // the -quick param changes to 1
  Scale: Integer = 4;

  // each figure is the best of Reps runs, to filter out noise
  Reps: Integer = 7;

function Platform: string;
begin
{$IF defined(MSWINDOWS) and defined(CPUX64)}
  Result := 'Win64';
{$ELSEIF defined(MSWINDOWS)}
  Result := 'Win32';
{$ELSEIF defined(LINUX)}
  Result := 'Linux64';
{$ELSE}
  Result := 'other';
{$ENDIF}
end;

{$IF defined(CPUX86) or defined(CPUX64)}
{$WARN SYMBOL_PLATFORM OFF} // GetCPUID / TCPUIDRec exist only on x86 and x64

function CPUIDString(const Regs: array of UInt32): string;
begin
  var B: TBytes;
  SetLength(B, Length(Regs) * 4);
  for var i := 0 to High(Regs) do
    Move(Regs[i], B[i * 4], 4);
  Result := TEncoding.ANSI.GetString(B).Replace(#0, '');
end;

procedure ReportCPU;
begin
  var Leaf0 := GetCPUID(0);
  var Vendor := Trim(CPUIDString([Leaf0.EBX, Leaf0.EDX, Leaf0.ECX]));
  var Brand := '';
  if GetCPUID($80000000).EAX >= $80000004 then
    for var Leaf: UInt32 := $80000002 to $80000004 do
    begin
      var R := GetCPUID(Leaf);
      Brand := Brand + CPUIDString([R.EAX, R.EBX, R.ECX, R.EDX]);
    end;
  var L1 := GetCPUID(1);
  var Family := (L1.EAX shr 8) and $F;
  var Model := (L1.EAX shr 4) and $F;
  if Family = $F then
    Inc(Family, (L1.EAX shr 20) and $FF);
  if Family >= 6 then
    Model := Model or (((L1.EAX shr 16) and $F) shl 4);
  var L7: TCPUIDRec;
  if Leaf0.EAX >= 7 then
    L7 := GetCPUID(7, 0)
  else
    FillChar(L7, SizeOf(L7), 0);
  var Features :=
    IfThen(L1.EDX and (1 shl 26) <> 0, ' SSE2') +
    IfThen(L1.ECX and (1 shl 9) <> 0, ' SSSE3') +
    IfThen(L1.ECX and (1 shl 19) <> 0, ' SSE4.1') +
    IfThen(L1.ECX and (1 shl 28) <> 0, ' AVX') +
    IfThen(L7.EBX and (1 shl 5) <> 0, ' AVX2') +
    IfThen(L7.EBX and (1 shl 16) <> 0, ' AVX-512F') +
    IfThen(L1.ECX and (1 shl 25) <> 0, ' AES-NI') +
    IfThen(L7.EBX and (1 shl 29) <> 0, ' SHA') +
    IfThen(L1.ECX and (1 shl 30) <> 0, ' RDRAND') +
    IfThen(L7.EBX and (1 shl 18) <> 0, ' RDSEED');
  Writeln('CPU:      ', Trim(Brand));
  Writeln(Format('          %s, family %d model %d stepping %d, %d logical processors',
    [Vendor, Family, Model, L1.EAX and $F, TThread.ProcessorCount]));
  Writeln('Features:', Features);
end;
{$WARN SYMBOL_PLATFORM ON}
{$ELSE}
procedure ReportCPU;
begin
  Writeln(Format('CPU:      %d logical processors (CPUID not available on this architecture)',
    [TThread.ProcessorCount]));
end;
{$ENDIF}

procedure Line(const Name: string; MBps: Double; const Extra: string = '');
begin
  Writeln(Format('  %-34s %9.1f MB/s  %s', [Name, MBps, Extra]));
end;

function MBps(Bytes: Int64; const SW: TStopwatch): Double;
begin
  Result := Bytes / (1024.0 * 1024.0) / (SW.Elapsed.TotalSeconds);
end;

procedure BenchIsaacKernel(const Name: string);
var
  Ctx: TIsaacCtx;
begin
  FillChar(Ctx, SizeOf(Ctx), 1);
  var N := 20000 * Scale;
  var Best := 0.0;
  for var r := 1 to Reps do
  begin
    var SW := TStopwatch.StartNew;
    for var i := 1 to N do
      IsaacBlock(Ctx);
    SW.Stop;
    var V := MBps(Int64(N) * SizeOf(Ctx.rsl), SW);
    if V > Best then
      Best := V;
  end;
  Line(Name, Best, Format('(%x)', [Ctx.rsl[0]]));
end;

procedure BenchIsaac64Kernel(const Name: string);
var
  Ctx: TIsaac64Ctx;
begin
  FillChar(Ctx, SizeOf(Ctx), 1);
  var N := 20000 * Scale;
  var Best := 0.0;
  for var r := 1 to Reps do
  begin
    var SW := TStopwatch.StartNew;
    for var i := 1 to N do
      Isaac64Block(Ctx);
    SW.Stop;
    var V := MBps(Int64(N) * SizeOf(Ctx.rsl), SW);
    if V > Best then
      Best := V;
  end;
  Line(Name, Best, Format('(%x)', [Ctx.rsl[0]]));
end;

procedure BenchChaChaKernel(const Name: string; Rounds: TChaChaRounds);
var
  State: TChaChaState;
  Buf: array[0..1023] of Byte;
begin
  FillChar(State, SizeOf(State), 1);
  var N := 5000 * Scale;
  var Best := 0.0;
  for var r := 1 to Reps do
  begin
    var SW := TStopwatch.StartNew;
    for var i := 1 to N do
      ChaChaBlocks(State, ChaChaDoubleRounds(Rounds), nil, @Buf[0], 16);
    SW.Stop;
    var V := MBps(Int64(N) * SizeOf(Buf), SW);
    if V > Best then
      Best := V;
  end;
  Line(Name, Best, Format('(%x)', [Buf[0]]));
end;

procedure BenchSHA2(const Name: string; Kind: TSHA2Kind);
var
  C: TSHA2Context;
  Buf: array[0..1023] of Byte;
  Digest: array[0..SHA2_MAX_DIGEST_SIZE - 1] of Byte;
begin
  FillChar(Buf, SizeOf(Buf), 7);
  var N := 2000 * Scale;
  var Best := 0.0;
  for var r := 1 to Reps do
  begin
    SHA2Init(C, Kind);
    var SW := TStopwatch.StartNew;
    for var i := 1 to N do
      SHA2Update(C, @Buf[0], SizeOf(Buf));
    SW.Stop;
    var V := MBps(Int64(N) * SizeOf(Buf), SW);
    if V > Best then
      Best := V;
  end;
  SHA2Final(C, @Digest[0]);
  Line(Name, Best, Format('(%x)', [Digest[0]]));
end;

procedure BenchProvider(A: TCSPRNGAlgorithm);
const
  Chunk = 64 * 1024;
var
  Buf: array[0..Chunk - 1] of Byte;
begin
  var P := CreateCSPRNG(A);
  var Total: Int64 := Int64(4) * 1024 * 1024 * Scale;
  var Bulk := 0.0;
  for var r := 1 to Reps do
  begin
    var SW := TStopwatch.StartNew;
    var Done: Int64 := 0;
    while Done < Total do
    begin
      P.FillBytes(Buf, Chunk);
      Inc(Done, Chunk);
    end;
    SW.Stop;
    var V := MBps(Total, SW);
    if V > Bulk then
      Bulk := V;
  end;

  var N := 250000 * Scale;
  var Acc: UInt32 := 0;
  var NsPerCall := 1E99;
  for var r := 1 to Reps do
  begin
    var SW := TStopwatch.StartNew;
    for var i := 1 to N do
      Acc := Acc xor P.GetUInt32;
    SW.Stop;
    var V := SW.Elapsed.TotalMilliseconds * 1E6 / N;
    if V < NsPerCall then
      NsPerCall := V;
  end;
  Line(CSPRNG_ALGORITHM_NAMES[A] + ' FillBytes(64 KiB)', Bulk,
    Format('GetUInt32: %6.1f ns/call (%x)', [NsPerCall, Acc]));
end;

begin
  try
    if FindCmdLineSwitch('quick') then
      Scale := 1;
    Writeln(Format('DelphiCSPRNG benchmark - %s, compiler %.1f, %s, best of %d', [Platform,
      CompilerVersion, {$IFDEF DEBUG}'DEBUG build (numbers not representative)'{$ELSE}'release build'{$ENDIF}, Reps]));
    Writeln('OS:       ', TOSVersion.ToString);
    ReportCPU;
    Writeln('ChaCha:   active kernel ', ChaChaActiveKernelName);
    if SHA256NICompiledIn then
      Writeln('SHA-256:  active kernel ', SHA256ActiveKernelName)
    else
      Writeln('SHA-256:  active kernel ', SHA256ActiveKernelName, ' (SHA-NI kernel not compiled in)');
    Writeln('Fork:     detection ', ForkDetectionMethod);
    Writeln;
    Writeln('Block kernels:');
    BenchIsaacKernel('ISAAC block');
    BenchIsaac64Kernel('ISAAC-64 block');
    for var k := 0 to ChaChaKernelCount - 1 do
    begin
      ChaChaSelectKernel(ChaChaKernelAt(k).Name);
      BenchChaChaKernel('ChaCha20 x16 blocks, ' + ChaChaKernelAt(k).Name, crChaCha20);
      BenchChaChaKernel('ChaCha12 x16 blocks, ' + ChaChaKernelAt(k).Name, crChaCha12);
      BenchChaChaKernel('ChaCha8 x16 blocks, ' + ChaChaKernelAt(k).Name, crChaCha8);
    end;
    ChaChaSelectKernel(ChaChaKernelAt(ChaChaKernelCount - 1).Name);
    for var k := 0 to SHA256KernelCount - 1 do
    begin
      SHA256SelectKernel(SHA256KernelAt(k).Name);
      BenchSHA2('SHA-256 hash, ' + SHA256KernelAt(k).Name, skSHA256);
    end;
    SHA256SelectKernel(SHA256KernelAt(SHA256KernelCount - 1).Name);
    BenchSHA2('SHA-512 hash, Pascal', skSHA512);
    Writeln;
    Writeln('Generators (entropy-seeded, through ICSPRNGProvider):');
    for var A := Low(TCSPRNGAlgorithm) to High(TCSPRNGAlgorithm) do
      BenchProvider(A);
  except
    on E: Exception do
      Writeln(E.ClassName, ': ', E.Message);
  end;
  if FindCmdLineSwitch('pause') then
  begin
    Writeln;
    Writeln('Done.. press <Enter> key to quit.');
    Readln;
  end;
end.
