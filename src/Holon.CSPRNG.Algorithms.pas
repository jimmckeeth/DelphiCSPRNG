unit Holon.CSPRNG.Algorithms;

{ DelphiCSPRNG - factory for the user-space CSPRNG algorithms.

  Holon.CSPRNG.GetCSPRNGProvider stays the plain OS-provider factory; this unit adds a
  choice of algorithm. caSystem is the OS provider itself; every other algorithm is
  seeded from it (or runs from a caller-supplied deterministic seed).

  SPDX-License-Identifier: AGPL-3.0-or-later }

interface

uses
  System.SysUtils,
  Holon.CSPRNG.Interfaces;

type
  /// <summary>The generators CreateCSPRNG can build.</summary>
  TCSPRNGAlgorithm = (
    caSystem,          // the OS provider (BCryptGenRandom, getrandom, SecRandomCopyBytes, ...)
    caChaCha20,        // ChaCha20 fast-key-erasure generator
    caChaCha12,        // ChaCha12 fast-key-erasure generator
    caChaCha8,         // ChaCha8 fast-key-erasure generator
    caISAAC,           // Bob Jenkins' ISAAC (32-bit words)
    caISAAC64,         // Bob Jenkins' ISAAC-64 (64-bit words)
    caHmacDrbgSHA256,  // NIST SP 800-90A HMAC_DRBG with SHA-256
    caHmacDrbgSHA512); // NIST SP 800-90A HMAC_DRBG with SHA-512

const
  CSPRNG_ALGORITHM_NAMES: array[TCSPRNGAlgorithm] of string = (
    'System', 'ChaCha20', 'ChaCha12', 'ChaCha8', 'ISAAC', 'ISAAC-64',
    'HMAC-DRBG-SHA256', 'HMAC-DRBG-SHA512');

/// <summary>
/// A new generator of the given algorithm, seeded from the OS provider (caSystem
/// returns the OS provider itself). Each call returns a new, independent instance;
/// instances of the seedable algorithms are not thread-safe.
/// </summary>
function CreateCSPRNG(Algorithm: TCSPRNGAlgorithm = caSystem): ICSPRNGProvider;

/// <summary>
/// A new generator whose output is a reproducible function of Seed (any non-empty
/// length; see each algorithm's CreateDeterministic for how the seed is used).
/// Raises ECSPRNGError for caSystem, which cannot be seeded.
/// </summary>
function CreateDeterministicCSPRNG(Algorithm: TCSPRNGAlgorithm;
  const Seed: TBytes): ISeedableCSPRNG;

/// <summary>Parses a name from CSPRNG_ALGORITHM_NAMES (case-insensitive).</summary>
function TryStrToCSPRNGAlgorithm(const Name: string; out Algorithm: TCSPRNGAlgorithm): Boolean;

implementation

uses
  Holon.CSPRNG,
  Holon.CSPRNG.Algorithms.ChaCha,
  Holon.CSPRNG.Algorithms.ISAAC,
  Holon.CSPRNG.Algorithms.HMACDRBG;

function CreateCSPRNG(Algorithm: TCSPRNGAlgorithm): ICSPRNGProvider;
begin
  case Algorithm of
    caChaCha20: Result := TChaChaCSPRNG.Create(crChaCha20);
    caChaCha12: Result := TChaChaCSPRNG.Create(crChaCha12);
    caChaCha8:  Result := TChaChaCSPRNG.Create(crChaCha8);
    caISAAC:    Result := TIsaacCSPRNG.Create;
    caISAAC64:  Result := TIsaac64CSPRNG.Create;
    caHmacDrbgSHA256: Result := THmacDrbgCSPRNG.Create(skSHA256);
    caHmacDrbgSHA512: Result := THmacDrbgCSPRNG.Create(skSHA512);
  else
    Result := GetCSPRNGProvider;
  end;
end;

function CreateDeterministicCSPRNG(Algorithm: TCSPRNGAlgorithm;
  const Seed: TBytes): ISeedableCSPRNG;
begin
  case Algorithm of
    caChaCha20: Result := TChaChaCSPRNG.CreateDeterministic(Seed, crChaCha20);
    caChaCha12: Result := TChaChaCSPRNG.CreateDeterministic(Seed, crChaCha12);
    caChaCha8:  Result := TChaChaCSPRNG.CreateDeterministic(Seed, crChaCha8);
    caISAAC:    Result := TIsaacCSPRNG.CreateDeterministic(Seed);
    caISAAC64:  Result := TIsaac64CSPRNG.CreateDeterministic(Seed);
    caHmacDrbgSHA256: Result := THmacDrbgCSPRNG.CreateDeterministic(Seed, skSHA256);
    caHmacDrbgSHA512: Result := THmacDrbgCSPRNG.CreateDeterministic(Seed, skSHA512);
  else
    raise ECSPRNGError.Create('The System provider cannot be seeded deterministically');
  end;
end;

function TryStrToCSPRNGAlgorithm(const Name: string; out Algorithm: TCSPRNGAlgorithm): Boolean;
begin
  for var A := Low(TCSPRNGAlgorithm) to High(TCSPRNGAlgorithm) do
    if SameText(Name, CSPRNG_ALGORITHM_NAMES[A]) then
    begin
      Algorithm := A;
      Exit(True);
    end;
  Result := False;
end;

end.
