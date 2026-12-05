unit Holon.CSPRNG.demo.VCL.main;

interface

uses
  Winapi.Windows, Winapi.Messages, System.SysUtils, System.Variants, System.Classes, Vcl.Graphics,
  Vcl.Controls, Vcl.Forms, Vcl.Dialogs, Holon.CSPRNG.VCL, Vcl.ExtCtrls,
  Vcl.StdCtrls, Vcl.Grids;

type
  TForm1 = class(TForm)
    CSPRNG1: TCSPRNG;
    Timer1: TTimer;
    StringGrid1: TStringGrid;
    procedure Timer1Timer(Sender: TObject);
    procedure FormCreate(Sender: TObject);
  private
    { Private declarations }
  public
    { Public declarations }
  end;

var
  Form1: TForm1;

implementation

{$R *.dfm}

procedure TForm1.FormCreate(Sender: TObject);
begin
  StringGrid1.Cells[0, 0] := 'Type';
  StringGrid1.Cells[1, 0] := 'Value';
  StringGrid1.Cells[0, 1] := 'UInt64';
  StringGrid1.Cells[0, 2] := 'Int64';
  StringGrid1.Cells[0, 3] := 'Double';
  StringGrid1.Cells[0, 4] := 'Base64';


end;

procedure TForm1.Timer1Timer(Sender: TObject);
begin
  StringGrid1.Cells[1, 1] := CSPRNG1.GetUInt64.ToString;
  StringGrid1.Cells[1, 2] := CSPRNG1.GetInt64.ToString;
  StringGrid1.Cells[1, 3] := CSPRNG1.GetFloat.ToString;
  StringGrid1.Cells[1, 4] := CSPRNG1.GetBase64(10);
end;

end.
