object Form1: TForm1
  Left = 0
  Top = 0
  Caption = 'CSPRNG Demo'
  ClientHeight = 145
  ClientWidth = 311
  Color = clBtnFace
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  OnCreate = FormCreate
  TextHeight = 15
  object StringGrid1: TStringGrid
    Left = 0
    Top = 0
    Width = 311
    Height = 145
    Align = alClient
    ColCount = 2
    Options = [goFixedVertLine, goFixedHorzLine, goVertLine, goHorzLine, goFixedRowDefAlign]
    TabOrder = 0
    ColWidths = (
      64
      229)
  end
  object CSPRNG1: TCSPRNG
    Left = 152
    Top = 64
  end
  object Timer1: TTimer
    Interval = 500
    OnTimer = Timer1Timer
    Left = 208
    Top = 64
  end
end
