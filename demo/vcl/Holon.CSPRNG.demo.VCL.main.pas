unit Holon.CSPRNG.demo.VCL.main;

interface

uses
  Winapi.Windows, Winapi.Messages, System.SysUtils, System.Variants, System.Classes, Vcl.Graphics,
  Vcl.Controls, Vcl.Forms, Vcl.Dialogs, Holon.CSPRNG.VCL;

type
  TForm1 = class(TForm)
    CSPRNG1: TCSPRNG;
  private
    { Private declarations }
  public
    { Public declarations }
  end;

var
  Form1: TForm1;

implementation

{$R *.dfm}

end.
