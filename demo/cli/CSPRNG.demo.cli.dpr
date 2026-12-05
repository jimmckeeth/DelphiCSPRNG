<<<<<<<< HEAD:demo/cli/CSPRNG.demo.cli.dpr
program CSPRNG.demo.cli;
========
program Holon.CSPRNG_sample;
>>>>>>>> 11a378df021a055f90fb91beb4e09b131ebc7b71:demo/cli/Holon.CSPRNG_sample.dpr

{$APPTYPE CONSOLE}

{$R *.res}

uses
  System.SysUtils,
<<<<<<<< HEAD:demo/cli/CSPRNG.demo.cli.dpr
  Holon.CSPRNG,
  Holon.CSPRNG.Interfaces,
  Holon.ValidateRNG;
========
  Holon.CSPRNG in '..\src\Holon.CSPRNG.pas',
  Holon.CSPRNG.Provider.Windows in '..\src\Holon.CSPRNG.Provider.Windows.pas',
  Holon.CSPRNG.Interfaces in '..\src\Holon.CSPRNG.Interfaces.pas',
  Holon.CSPRNG.Provider.Base in '..\src\Holon.CSPRNG.Provider.Base.pas',
  Holon.CSPRNG.Provider.Posix in '..\src\Holon.CSPRNG.Provider.Posix.pas',
  Holon.CSPRNG.Provider.Linux in '..\src\Holon.CSPRNG.Provider.Linux.pas',
  Holon.CSPRNG.Provider.Apple in '..\src\Holon.CSPRNG.Provider.Apple.pas',
  Holon.SecureMemory in '..\src\Holon.SecureMemory.pas',
  Holon.SecureMemory.Platform in '..\src\Holon.SecureMemory.Platform.pas',
  Holon.ValidateRNG in '..\src\Holon.ValidateRNG.pas';
>>>>>>>> 11a378df021a055f90fb91beb4e09b131ebc7b71:demo/cli/Holon.CSPRNG_sample.dpr

begin
  try
    var rnd := Holon.CSPRNG.GetCSPRNGProvider;
    for var b in rnd.GetBytes(1000) do
    begin
      write(IntToHex(b, 2).ToLower);
    end;
    Writeln;
    const limit = 5;
    writeln(' - Float -');
    for var i := 0 to limit do Writeln(rnd.GetFloat);
    writeln(' - UInt32(max) -');
    for var i := 0 to limit do Writeln(rnd.GetUInt32);
    writeln(' - UInt32(quarter) -');
    for var i := 0 to limit do Writeln(rnd.GetUInt32(High(UInt32) div 4));
    writeln(' - UInt32(small) -');
    for var i := 0 to limit do Writeln(rnd.GetUInt32($F0));


    writeln(' - Int32(full range, incl. negative) -');
    for var i := 0 to limit do Writeln(rnd.GetInt32());
    writeln(' - Int32(0..quarter) -');
    for var i := 0 to limit do Writeln(rnd.GetInt32(0, High(Int32) div 2));
    writeln(' - Int32(0..small) -');
    for var i := 0 to limit do Writeln(rnd.GetInt32(0, $F0));
    writeln(' - Int32(-100..100) -');
    for var i := 0 to limit do Writeln(rnd.GetInt32(-100, 100));

    writeln(' - UInt64(max) -');
    for var i := 0 to limit do Writeln(rnd.GetUInt64);
    writeln(' - UInt64(quarter) -');
    for var i := 0 to limit do Writeln(rnd.GetUInt64(High(UInt64) div 4));
    writeln(' - UInt64(small) -');
    for var i := 0 to limit do Writeln(rnd.GetUInt64($F0));

    writeln(' - Int64(full range, incl. negative) -');
    for var i := 0 to limit do Writeln(rnd.GetInt64);
    writeln(' - Int64(0..quarter) -');
    for var i := 0 to limit do Writeln(rnd.GetInt64(0, High(Int64) div 4));
    writeln(' - Int64(0..small) -');
    for var i := 0 to limit do Writeln(rnd.GetInt64(0, $F0));
    writeln(' - Int64(-100..100) -');
    for var i := 0 to limit do Writeln(rnd.GetInt64(-100, 100));

    writeln(' - Holon.ValidateRNG (NIST SP 800-22 subset) -');
    var TestResults := TRandomnessTests.RunSuite(rnd, 40000); // 40,000 bits = 5,000 bytes
    for var TR in TestResults do
    begin
      if TR.PValue = -1 then
        Writeln(Format('  %-32s SKIPPED (%s)', [TR.TestName, TR.Detail]))
      else if TR.Passed then
        Writeln(Format('  %-32s p=%.6f PASS (%s)', [TR.TestName, TR.PValue, TR.Detail]))
      else
        Writeln(Format('  %-32s p=%.6f FAIL (%s)', [TR.TestName, TR.PValue, TR.Detail]));
    end;
  except
    on E: Exception do
      Writeln(E.ClassName, ': ', E.Message);
  end;
  Writeln;
  Writeln('Done!');
  Readln;
end.
