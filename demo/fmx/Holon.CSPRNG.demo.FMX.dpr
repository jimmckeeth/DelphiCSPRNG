program Holon.CSPRNG.demo.FMX;

uses
  System.StartUpCopy,
  FMX.Forms,
  Holon.CSPRNG.demo.FMX.Main in 'Holon.CSPRNG.demo.FMX.Main.pas' {CSPRNGDemoForm};

{$R *.res}

begin
  Application.Initialize;
  Application.CreateForm(TCSPRNGDemoForm, CSPRNGDemoForm);
  Application.Run;
end.
