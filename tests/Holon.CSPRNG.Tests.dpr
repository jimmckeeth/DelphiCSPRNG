program Holon.CSPRNG.Tests;

{$IFNDEF TESTINSIGHT}
{$APPTYPE CONSOLE}
{$ENDIF}
{$STRONGLINKTYPES ON}
uses
  System.SysUtils,
  {$IFDEF TESTINSIGHT}
  TestInsight.DUnitX,
  {$ELSE}
  DUnitX.Loggers.Console,
  DUnitX.Loggers.Xml.NUnit,
  {$ENDIF }
  DUnitX.TestFramework,
  Holon.CSPRNG.Tests.Providers in 'Holon.CSPRNG.Tests.Providers.pas',
  Holon.ValidateRNG.Tests in 'Holon.ValidateRNG.Tests.pas',
  Holon.ValidateRNG in '..\src\Holon.ValidateRNG.pas',
  Holon.CSPRNG.Interfaces in '..\src\Holon.CSPRNG.Interfaces.pas',
  Holon.CSPRNG in '..\src\Holon.CSPRNG.pas',
  Holon.CSPRNG.Provider.Base in '..\src\Holon.CSPRNG.Provider.Base.pas',
  Holon.CSPRNG.Provider.Windows in '..\src\Holon.CSPRNG.Provider.Windows.pas',
  Holon.CSPRNG.Provider.Posix in '..\src\Holon.CSPRNG.Provider.Posix.pas',
  Holon.CSPRNG.Provider.Linux in '..\src\Holon.CSPRNG.Provider.Linux.pas',
  Holon.CSPRNG.Provider.Apple in '..\src\Holon.CSPRNG.Provider.Apple.pas',
  Holon.CSPRNG.Tests.Base in 'Holon.CSPRNG.Tests.Base.pas',
  Holon.CSPRNG.Algorithms.Base in '..\src\Holon.CSPRNG.Algorithms.Base.pas',
  Holon.CSPRNG.Algorithms.ChaCha in '..\src\Holon.CSPRNG.Algorithms.ChaCha.pas',
  Holon.CSPRNG.Tests.Helpers in 'Holon.CSPRNG.Tests.Helpers.pas',
  Holon.CSPRNG.Tests.ChaCha in 'Holon.CSPRNG.Tests.ChaCha.pas',
  Holon.CSPRNG.Algorithms.ISAAC in '..\src\Holon.CSPRNG.Algorithms.ISAAC.pas',
  Holon.CSPRNG.Algorithms.HMACDRBG in '..\src\Holon.CSPRNG.Algorithms.HMACDRBG.pas',
  Holon.CSPRNG.Tests.ISAAC in 'Holon.CSPRNG.Tests.ISAAC.pas',
  Holon.CSPRNG.Tests.HMACDRBG in 'Holon.CSPRNG.Tests.HMACDRBG.pas',
  Holon.CSPRNG.Algorithms in '..\src\Holon.CSPRNG.Algorithms.pas',
  Holon.CSPRNG.Tests.Seeded in 'Holon.CSPRNG.Tests.Seeded.pas';

{ keep comment here to protect the following conditional from being removed by the IDE when adding a unit }
{$IFNDEF TESTINSIGHT}
var
  runner: ITestRunner;
  results: IRunResults;
  logger: ITestLogger;
  nunitLogger : ITestLogger;
{$ENDIF}
begin
{$IFDEF TESTINSIGHT}
  TestInsight.DUnitX.RunRegisteredTests;
{$ELSE}
  try
    //Check command line options, will exit if invalid
    TDUnitX.CheckCommandLine;
    //Create the test runner
    runner := TDUnitX.CreateRunner;
    //Tell the runner to use RTTI to find Fixtures
    runner.UseRTTI := True;
    //When true, Assertions must be made during tests;
    runner.FailsOnNoAsserts := False;

    //tell the runner how we will log things
    //Log to the console window if desired
{$IF Declared(TDunitXConsoleMode)}
    if TDUnitX.Options.ConsoleMode <> TDunitXConsoleMode.Off then
    begin
      logger := TDUnitXConsoleLogger.Create(TDUnitX.Options.ConsoleMode = TDunitXConsoleMode.Quiet);
      runner.AddLogger(logger);
    end;
{$ELSE}
    // Older DUnitX (e.g. the copy bundled with Delphi 10.3) has no ConsoleMode option.
    logger := TDUnitXConsoleLogger.Create(True);
    runner.AddLogger(logger);
{$IFEND}
    //Generate an NUnit compatible XML File
    nunitLogger := TDUnitXXMLNUnitFileLogger.Create(TDUnitX.Options.XMLOutputFile);
    runner.AddLogger(nunitLogger);

    //Run tests
    results := runner.Execute;
    if not results.AllPassed then
      System.ExitCode := EXIT_ERRORS;

    {$IFNDEF CI}
    //We don't want this happening when running under CI.
    if TDUnitX.Options.ExitBehavior = TDUnitXExitBehavior.Pause then
    begin
      System.Write('Done.. press <Enter> key to quit.');
      System.Readln;
    end;
    {$ENDIF}
  except
    on E: Exception do
      System.Writeln(E.ClassName, ': ', E.Message);
  end;
{$ENDIF}
end.
