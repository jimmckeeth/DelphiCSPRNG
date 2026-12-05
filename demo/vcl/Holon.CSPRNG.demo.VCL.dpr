program Holon.CSPRNG.demo.VCL;



uses
  Vcl.Forms,
  Holon.CSPRNG.demo.VCL.main in 'Holon.CSPRNG.demo.VCL.main.pas' {Form1};

{$R *.res}

begin
  Application.Initialize;
  Application.MainFormOnTaskbar := True;
  Application.CreateForm(TForm1, Form1);
  Application.Run;
end.
