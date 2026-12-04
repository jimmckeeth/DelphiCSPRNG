program CSPRNG.demo.FMX;

uses
  System.StartUpCopy,
  FMX.Forms,
  Holon.CSPRNG.demo.FMX.Main in 'Holon.CSPRNG.demo.FMX.Main.pas' {Form28};

{$R *.res}

begin
  Application.Initialize;
  Application.CreateForm(TForm28, Form28);
  Application.Run;
end.
