unit Holon.CSPRNG.Tests.HMACDRBG;

{ Tests for Holon.CSPRNG.Algorithms.HMACDRBG:

    * SHA-2: FIPS 180-4 example digests, and every variant against the RTL's
      independent THashSHA2 on random messages fed in random chunks;
    * the SHA-256 kernels (Pascal, and SHA-NI where the CPU has it) against each
      other on random states and block counts; the SHA-2, HMAC and CAVP tests run
      once per kernel;
    * HMAC: RFC 4231 test case 2, and the RTL's THashSHA2.GetHMACAsBytes on random
      keys (including keys longer than a block) and messages;
    * HMAC_DRBG: 384 NIST CAVP vectors (every SHA-2 variant, with and without
      reseed, personalization and additional input; tests/vectors/hmacdrbg);
    * THmacDrbgCSPRNG: its output is the DRBG's Generate requests, personalization
      and the request and reseed limits. }

// the test inputs come from a wrapping LCG
{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}

interface

uses
  System.SysUtils,
  DUnitX.TestFramework,
  Holon.CSPRNG.Algorithms.HMACDRBG;

type
  [TestFixture]
  THmacDrbgTests = class
  public
    [Test]
    procedure SHA256Kernels_Agree;
    [Test]
    procedure SHA256_SHANIActiveWhenAvailable;
    [Test]
    procedure SHA2_FIPSExamples;
    [Test]
    procedure SHA2_MatchesRTL;
    [Test]
    procedure HMAC_RFC4231;
    [Test]
    procedure HMAC_MatchesRTL;
    [Test]
    procedure CAVP_Vectors;
    [Test]
    procedure Generator_IsDrbgRequests;
    [Test]
    procedure Generator_Personalization;
    [Test]
    procedure Generator_AddEntropyIsReseed;
    [Test]
    procedure RequestLimit_Raises;
    [Test]
    procedure ReseedLimit_Raises;
    [Test]
    procedure ProviderName;
  end;

implementation

uses
  System.Hash,
  Holon.CSPRNG.Interfaces,
  Holon.CSPRNG.Provider.Base,
  Holon.CSPRNG.Tests.Helpers;

type
  THmacDrbgVector = record
    Hash: TSHA2Kind;
    Reseed: Boolean;
    Name: string;
    Entropy, Nonce, Personalization: string;
    EntropyReseed, AdditionalReseed: string;
    Additional1, Additional2: string;
    Returned: string;
  end;

{$I vectors\HMACDRBGVectors.inc}

const
  RTL_VERSION: array[TSHA2Kind] of THashSHA2.TSHA2Version = (
    THashSHA2.TSHA2Version.SHA224, THashSHA2.TSHA2Version.SHA256,
    THashSHA2.TSHA2Version.SHA384, THashSHA2.TSHA2Version.SHA512,
    THashSHA2.TSHA2Version.SHA512_224, THashSHA2.TSHA2Version.SHA512_256);

  // FIPS 180-4 / NIST CSRC example digests of '', 'abc' and the two-block message
  FIPS_EMPTY: array[TSHA2Kind] of string = (
    'd14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    '38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da' +
    '274edebfe76f65fbd51ad2f14898b95b',
    'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce' +
    '47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e',
    '6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4',
    'c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a');
  FIPS_ABC: array[TSHA2Kind] of string = (
    '23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7',
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed' +
    '8086072ba1e7cc2358baeca134c825a7',
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a' +
    '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    '4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa',
    '53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23');
  FIPS_LONG_MSG = 'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno' +
    'ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu';
  FIPS_LONG: array[TSHA2Kind] of string = (
    'c97ca9a559850ce97a04a96def6d99a9e0e0e2ab14e6b8df265fc0b3',
    'cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1',
    '09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712' +
    'fcc7c71a557e2db966c3e9fa91746039',
    '8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018' +
    '501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909',
    '23fec5bb94d60b23308192640b0c453335d664734fe40e7268674af9',
    '3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a');

function Ascii(const S: string): TBytes;
begin
  Result := TEncoding.ASCII.GetBytes(S);
end;

// A simple, reproducible pseudo-random byte source for building test inputs.
var
  GTestRand: UInt64 = $243F6A8885A308D3;

function NextTestByte: Byte;
begin
  GTestRand := GTestRand * UInt64(6364136223846793005) + UInt64(1442695040888963407);
  Result := Byte(GTestRand shr 56);
end;

function TestBytes(Len: Integer): TBytes;
begin
  SetLength(Result, Len);
  for var i := 0 to Len - 1 do
    Result[i] := NextTestByte;
end;

function RTLHash(Kind: TSHA2Kind; const Data: TBytes): TBytes;
begin
  var H := THashSHA2.Create(RTL_VERSION[Kind]);
  if Length(Data) > 0 then
    H.Update(Data[0], Length(Data));
  Result := H.HashAsBytes;
end;

{ A fixed entropy source: returns 0, 1, 2, ... }
type
  TFixedEntropy = class(TCSPRNGProviderBase)
  public
    procedure FillBytes(var Buffer; const Count: Integer); override;
    function GetProvider: String; override;
  end;

procedure TFixedEntropy.FillBytes(var Buffer; const Count: Integer);
var
  P: PByte;
begin
  P := @Buffer;
  for var i := 0 to Count - 1 do
    P[i] := Byte(i);
end;

function TFixedEntropy.GetProvider: String;
begin
  Result := 'fixed';
end;

function Counting(Len: Integer): TBytes;
begin
  SetLength(Result, Len);
  for var i := 0 to Len - 1 do
    Result[i] := Byte(i);
end;

procedure DoSHA2_FIPSExamples; forward;
procedure DoSHA2_MatchesRTL; forward;
procedure DoHMAC_RFC4231; forward;
procedure DoHMAC_MatchesRTL; forward;
procedure DoCAVP_Vectors; forward;

// Runs Check once with each registered SHA-256 kernel active, then restores the
// kernel that was active before.
procedure ForEachSHA256Kernel(const Check: TProc<string>);
begin
  var Was := SHA256ActiveKernelName;
  try
    for var i := 0 to SHA256KernelCount - 1 do
    begin
      var Name := SHA256KernelAt(i).Name;
      Assert.IsTrue(SHA256SelectKernel(Name));
      Check(Name);
    end;
  finally
    SHA256SelectKernel(Was);
  end;
end;

{ THmacDrbgTests }

procedure THmacDrbgTests.SHA256Kernels_Agree;
var
  Ref, Got: array[0..7] of Cardinal;
begin
  for var Trial := 0 to 199 do
  begin
    var Blocks := 1 + NextTestByte mod 20;
    var Data := TestBytes(64 * Blocks);
    var Start := TestBytes(32);
    Move(Start[0], Ref, 32);
    SHA256BlocksPas(@Ref[0], @Data[0], Blocks);
    for var k := 0 to SHA256KernelCount - 1 do
    begin
      Move(Start[0], Got, 32);
      SHA256KernelAt(k).Blocks(@Got[0], @Data[0], Blocks);
      Assert.AreEqual(BytesToHex(Ref, 32), BytesToHex(Got, 32),
        Format('%s, trial %d, %d blocks', [SHA256KernelAt(k).Name, Trial, Blocks]));
    end;
  end;
end;

procedure THmacDrbgTests.SHA256_SHANIActiveWhenAvailable;
begin
  // On Linux64 built with HOLON_CSPRNG_SHANI_LINUX this also proves the static library
  // linked; built without it, only the Pascal kernel may be registered.
  if not SHA256NICompiledIn then
    Assert.IsFalse(SHA256NIAvailable, 'SHA-NI reported without being compiled in');
  Assert.AreEqual('Pascal', SHA256KernelAt(0).Name);
  if SHA256NIAvailable then
  begin
    Assert.AreEqual(2, SHA256KernelCount);
    Assert.AreEqual('SHA-NI', SHA256ActiveKernelName);
  end
  else
  begin
    Assert.AreEqual(1, SHA256KernelCount);
    Assert.AreEqual('Pascal', SHA256ActiveKernelName);
  end;
end;

procedure THmacDrbgTests.SHA2_FIPSExamples;
begin
  ForEachSHA256Kernel(
    procedure(Kernel: string)
    begin
      DoSHA2_FIPSExamples;
    end);
end;

procedure DoSHA2_FIPSExamples;
begin
  for var K := Low(TSHA2Kind) to High(TSHA2Kind) do
  begin
    Assert.AreEqual(FIPS_EMPTY[K], BytesToHex(SHA2Bytes(K, nil)), SHA2_KIND_NAMES[K] + ' empty');
    Assert.AreEqual(FIPS_ABC[K], BytesToHex(SHA2Bytes(K, Ascii('abc'))), SHA2_KIND_NAMES[K] + ' abc');
    var Msg := FIPS_LONG_MSG;
    if not (K in [skSHA384, skSHA512, skSHA512_224, skSHA512_256]) then
      Msg := 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq';
    if K in [skSHA224, skSHA256] then
      Assert.AreEqual(BytesToHex(RTLHash(K, Ascii(Msg))), BytesToHex(SHA2Bytes(K, Ascii(Msg))),
        SHA2_KIND_NAMES[K] + ' 448-bit message')
    else
      Assert.AreEqual(FIPS_LONG[K], BytesToHex(SHA2Bytes(K, Ascii(Msg))),
        SHA2_KIND_NAMES[K] + ' 896-bit message');
  end;
  // the 896-bit message through SHA-224/256 too (two-block padding edge)
  Assert.AreEqual(FIPS_LONG[skSHA224], BytesToHex(SHA2Bytes(skSHA224, Ascii(FIPS_LONG_MSG))));
  Assert.AreEqual(FIPS_LONG[skSHA256], BytesToHex(SHA2Bytes(skSHA256, Ascii(FIPS_LONG_MSG))));
end;

procedure THmacDrbgTests.SHA2_MatchesRTL;
begin
  ForEachSHA256Kernel(
    procedure(Kernel: string)
    begin
      DoSHA2_MatchesRTL;
    end);
end;

procedure DoSHA2_MatchesRTL;
var
  C: TSHA2Context;
  Digest: array[0..SHA2_MAX_DIGEST_SIZE - 1] of Byte;
begin
  // every length from 0 to 300 covers each padding case (including the one where the
  // length field spills into an extra block) for both block sizes
  for var K := Low(TSHA2Kind) to High(TSHA2Kind) do
    for var Len := 0 to 300 do
    begin
      var Msg := TestBytes(Len);
      var Expected := BytesToHex(RTLHash(K, Msg));
      Assert.AreEqual(Expected, BytesToHex(SHA2Bytes(K, Msg)),
        Format('%s, %d bytes', [SHA2_KIND_NAMES[K], Len]));
      // the same message in random-sized pieces
      SHA2Init(C, K);
      var Pos := 0;
      while Pos < Len do
      begin
        var n := 1 + NextTestByte mod 150;
        if Pos + n > Len then
          n := Len - Pos;
        SHA2Update(C, @Msg[Pos], n);
        Inc(Pos, n);
      end;
      SHA2Final(C, @Digest[0]);
      Assert.AreEqual(Expected, BytesToHex(Digest, SHA2DigestSize(K)),
        Format('%s, %d bytes in pieces', [SHA2_KIND_NAMES[K], Len]));
    end;
end;

procedure THmacDrbgTests.HMAC_RFC4231;
begin
  ForEachSHA256Kernel(
    procedure(Kernel: string)
    begin
      DoHMAC_RFC4231;
    end);
end;

procedure DoHMAC_RFC4231;
begin
  // RFC 4231 test case 2
  var Key := Ascii('Jefe');
  var Data := Ascii('what do ya want for nothing?');
  Assert.AreEqual('a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44',
    BytesToHex(HMACBytes(skSHA224, Key, Data)));
  Assert.AreEqual('5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    BytesToHex(HMACBytes(skSHA256, Key, Data)));
  Assert.AreEqual('af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e' +
    '8e2240ca5e69e2c78b3239ecfab21649',
    BytesToHex(HMACBytes(skSHA384, Key, Data)));
  Assert.AreEqual('164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554' +
    '9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737',
    BytesToHex(HMACBytes(skSHA512, Key, Data)));
end;

procedure THmacDrbgTests.HMAC_MatchesRTL;
begin
  ForEachSHA256Kernel(
    procedure(Kernel: string)
    begin
      DoHMAC_MatchesRTL;
    end);
end;

procedure DoHMAC_MatchesRTL;
begin
  for var K := Low(TSHA2Kind) to High(TSHA2Kind) do
    for var Trial := 0 to 99 do
    begin
      // key lengths up to 300 bytes: below, at and above both block sizes
      var Key := TestBytes(Trial * 3);
      var Data := TestBytes(NextTestByte + NextTestByte);
      Assert.AreEqual(
        BytesToHex(THashSHA2.GetHMACAsBytes(Data, Key, RTL_VERSION[K])),
        BytesToHex(HMACBytes(K, Key, Data)),
        Format('%s, key %d bytes, data %d bytes', [SHA2_KIND_NAMES[K], Length(Key), Length(Data)]));
    end;
end;

procedure THmacDrbgTests.CAVP_Vectors;
begin
  ForEachSHA256Kernel(
    procedure(Kernel: string)
    begin
      DoCAVP_Vectors;
    end);
end;

procedure DoCAVP_Vectors;
var
  D: THmacDrbg;
begin
  // CAVP procedure: Instantiate, [Reseed], Generate (discarded), Generate (checked)
  for var V in HMAC_DRBG_VECTORS do
  begin
    var Expected := HexToBytes(V.Returned);
    var Output: TBytes;
    SetLength(Output, Length(Expected));
    HmacDrbgInstantiate(D, V.Hash, HexToBytes(V.Entropy), HexToBytes(V.Nonce),
      HexToBytes(V.Personalization));
    if V.Reseed then
      HmacDrbgReseed(D, HexToBytes(V.EntropyReseed), HexToBytes(V.AdditionalReseed));
    HmacDrbgGenerate(D, @Output[0], Length(Output), HexToBytes(V.Additional1));
    HmacDrbgGenerate(D, @Output[0], Length(Output), HexToBytes(V.Additional2));
    Assert.AreEqual(V.Returned, BytesToHex(Output), V.Name + ', ' + SHA256ActiveKernelName);
  end;
  HmacDrbgWipe(D);
end;

procedure THmacDrbgTests.Generator_IsDrbgRequests;
var
  D: THmacDrbg;
begin
  // A deterministic generator's stream is the DRBG's Generate requests: 1 KiB at a
  // time for small reads, up to 64 KiB straight into the caller's buffer for large
  // ones.
  for var K in [skSHA256, skSHA512] do
  begin
    var Seed := TestBytes(55);
    var G := THmacDrbgCSPRNG.CreateDeterministic(Seed, K) as ISeedableCSPRNG;
    HmacDrbgInstantiate(D, K, Seed, nil, nil);

    var Expected, Got: TBytes;
    SetLength(Expected, HMAC_DRBG_BUFFER_SIZE);
    HmacDrbgGenerate(D, @Expected[0], HMAC_DRBG_BUFFER_SIZE, nil);
    // two statements: the operands of + are not evaluated in a fixed order
    Got := G.GetBytes(10);
    Got := Got + G.GetBytes(HMAC_DRBG_BUFFER_SIZE - 10);
    Assert.AreEqual(BytesToHex(Expected), BytesToHex(Got), SHA2_KIND_NAMES[K] + ' buffered');

    SetLength(Expected, 70000);
    HmacDrbgGenerate(D, @Expected[0], HMAC_DRBG_MAX_REQUEST, nil);
    HmacDrbgGenerate(D, @Expected[HMAC_DRBG_MAX_REQUEST], 70000 - HMAC_DRBG_MAX_REQUEST, nil);
    Got := G.GetBytes(70000);
    Assert.AreEqual(BytesToHex(Expected), BytesToHex(Got), SHA2_KIND_NAMES[K] + ' direct');
  end;
  HmacDrbgWipe(D);
end;

procedure THmacDrbgTests.Generator_Personalization;
var
  D: THmacDrbg;
begin
  // Entropy-seeded: 32 bytes entropy input + 16 bytes nonce from the source, then the
  // personalization string.
  var Pers := Ascii('DelphiCSPRNG test');
  var G := THmacDrbgCSPRNG.Create(skSHA256, Pers, TFixedEntropy.Create) as ISeedableCSPRNG;
  var Seed := Counting(HMAC_DRBG_SEED_SIZE);
  HmacDrbgInstantiate(D, skSHA256, Copy(Seed, 0, 32), Copy(Seed, 32, 16), Pers);
  var Expected: TBytes;
  SetLength(Expected, HMAC_DRBG_BUFFER_SIZE);
  HmacDrbgGenerate(D, @Expected[0], HMAC_DRBG_BUFFER_SIZE, nil); // one 1 KiB request
  HmacDrbgWipe(D);
  SetLength(Expected, 64);
  Assert.AreEqual(BytesToHex(Expected), BytesToHex(G.GetBytes(64)));
  Assert.IsFalse(G.IsDeterministic);

  var NoPers := THmacDrbgCSPRNG.Create(skSHA256, nil, TFixedEntropy.Create) as ISeedableCSPRNG;
  Assert.AreNotEqual(BytesToHex(Expected), BytesToHex(NoPers.GetBytes(64)));
end;

procedure THmacDrbgTests.Generator_AddEntropyIsReseed;
var
  D: THmacDrbg;
begin
  var Seed := TestBytes(48);
  var Extra := TestBytes(40);
  var G := THmacDrbgCSPRNG.CreateDeterministic(Seed, skSHA512) as ISeedableCSPRNG;
  G.GetBytes(5);          // a request is made, then 5 bytes consumed
  G.AddEntropy(Extra);    // reseed: the rest of the buffer is discarded

  HmacDrbgInstantiate(D, skSHA512, Seed, nil, nil);
  var Expected: TBytes;
  SetLength(Expected, HMAC_DRBG_BUFFER_SIZE);
  HmacDrbgGenerate(D, @Expected[0], HMAC_DRBG_BUFFER_SIZE, nil);
  HmacDrbgReseed(D, Extra, nil);
  HmacDrbgGenerate(D, @Expected[0], HMAC_DRBG_BUFFER_SIZE, nil);
  HmacDrbgWipe(D);
  Assert.AreEqual(BytesToHex(Copy(Expected, 0, 100)), BytesToHex(G.GetBytes(100)));
end;

procedure THmacDrbgTests.RequestLimit_Raises;
var
  D: THmacDrbg;
begin
  var Buf: TBytes;
  SetLength(Buf, HMAC_DRBG_MAX_REQUEST + 1);
  HmacDrbgInstantiate(D, skSHA256, TestBytes(32), TestBytes(16), nil);
  var Raised := False;
  try
    HmacDrbgGenerate(D, @Buf[0], HMAC_DRBG_MAX_REQUEST + 1, nil);
  except
    on ECSPRNGError do
      Raised := True;
  end;
  Assert.IsTrue(Raised, 'a request over 2^19 bits must be refused');
  HmacDrbgGenerate(D, @Buf[0], HMAC_DRBG_MAX_REQUEST, nil); // the maximum itself is fine
  HmacDrbgWipe(D);
end;

procedure THmacDrbgTests.ReseedLimit_Raises;
var
  D: THmacDrbg;
  Buf: array[0..31] of Byte;
begin
  HmacDrbgInstantiate(D, skSHA256, TestBytes(32), TestBytes(16), nil);
  D.ReseedCounter := HMAC_DRBG_RESEED_LIMIT;
  HmacDrbgGenerate(D, @Buf[0], 32, nil); // request number 2^48 is still allowed
  var Raised := False;
  try
    HmacDrbgGenerate(D, @Buf[0], 32, nil);
  except
    on ECSPRNGError do
      Raised := True;
  end;
  Assert.IsTrue(Raised, 'past 2^48 requests a reseed is required');
  HmacDrbgReseed(D, TestBytes(32), nil);
  HmacDrbgGenerate(D, @Buf[0], 32, nil);
  HmacDrbgWipe(D);
end;

procedure THmacDrbgTests.ProviderName;
begin
  var G: ICSPRNGProvider := THmacDrbgCSPRNG.CreateDeterministic(TestBytes(48), skSHA512);
  Assert.AreEqual('HMAC_DRBG (SHA-512) (deterministic seed)', G.GetProvider);
  G := THmacDrbgCSPRNG.Create(skSHA256, nil, TFixedEntropy.Create);
  Assert.AreEqual('HMAC_DRBG (SHA-256) seeded from fixed', G.GetProvider);
end;

end.
