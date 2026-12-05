unit Holon.CSPRNG.demo.FMX.Main;

interface

uses
  System.SysUtils, System.Types, System.UITypes, System.Classes, System.Variants,
  FMX.Types, FMX.Controls, FMX.Forms, FMX.Graphics, FMX.Dialogs,

  Holon.CSPRNG, Holon.CSPRNG.Interfaces, FMX.Memo.Types, FMX.ScrollBox, FMX.Memo,
  FMX.Controls.Presentation, FMX.StdCtrls, FMX.Layouts, FMX.Edit, FMX.EditBox,
  FMX.SpinBox;

type
  TCSPRNGDemoForm = class(TForm)
    Button1: TButton;
    Memo1: TMemo;
    Button2: TButton;
    SpinBox1: TSpinBox;
    Layout1: TLayout;
    Button3: TButton;
    Button4: TButton;
    Button5: TButton;
    Button6: TButton;
    Button7: TButton;
    procedure FormCreate(Sender: TObject);
    procedure Button1Click(Sender: TObject);
    procedure Button2Click(Sender: TObject);
    procedure Button3Click(Sender: TObject);
    procedure Button4Click(Sender: TObject);
    procedure Button5Click(Sender: TObject);
    procedure Button6Click(Sender: TObject);
    procedure Button7Click(Sender: TObject);
  private
    { Private declarations }
    rng: ICSPRNGProvider;
    procedure ShowValues(const AGetValue: TFunc<string>);
  public
    { Public declarations }
  end;

var
  CSPRNGDemoForm: TCSPRNGDemoForm;

implementation

{$R *.fmx}

function BytesToHexStr(const Bytes: TBytes): string;
var
  b: Byte;
begin
  Result := '';
  for b in Bytes do
    Result := Result + IntToHex(b, 2);
end;

procedure TCSPRNGDemoForm.ShowValues(const AGetValue: TFunc<string>);
var
  s: TStringList;
  i: Integer;
begin
  s := TStringList.Create;
  try
    for i := 0 to Pred(Trunc(SpinBox1.Value)) do
      s.Add(AGetValue());
    Memo1.Lines.Text := s.CommaText;
  finally
    s.Free;
  end;
end;

procedure TCSPRNGDemoForm.Button1Click(Sender: TObject);
begin
  // GetBase64
  Memo1.Lines.Text := rng.GetBase64(Trunc(SpinBox1.Value));
end;

procedure TCSPRNGDemoForm.Button2Click(Sender: TObject);
begin
  // GetUInt32
  ShowValues(
    function: string
    begin
      Result := rng.GetUInt32.ToString;
    end);
end;

procedure TCSPRNGDemoForm.Button3Click(Sender: TObject);
begin
  // GetFloat
  ShowValues(
    function: string
    begin
      Result := rng.GetFloat.ToString;
    end);
end;

procedure TCSPRNGDemoForm.Button4Click(Sender: TObject);
begin
  // GetBytes
  Memo1.Lines.Text := BytesToHexStr(rng.GetBytes(Trunc(SpinBox1.Value)));
end;

procedure TCSPRNGDemoForm.Button5Click(Sender: TObject);
begin
  // GetInt32
  ShowValues(
    function: string
    begin
      Result := rng.GetInt32.ToString;
    end);
end;

procedure TCSPRNGDemoForm.Button6Click(Sender: TObject);
begin
  // GetInt64
  ShowValues(
    function: string
    begin
      Result := rng.GetInt64.ToString;
    end);
end;

procedure TCSPRNGDemoForm.Button7Click(Sender: TObject);
begin
  // GetUInt64
  ShowValues(
    function: string
    begin
      Result := rng.GetUInt64.ToString;
    end);
end;

procedure TCSPRNGDemoForm.FormCreate(Sender: TObject);
begin
  rng := GetCSPRNGProvider;
end;

end.
