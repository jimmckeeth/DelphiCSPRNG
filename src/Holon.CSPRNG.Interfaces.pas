unit Holon.CSPRNG.Interfaces;

interface

uses SysUtils;

type
  /// <summary>
  /// Raised for CSPRNG-specific errors, such as the platform's random number source
  /// failing or an invalid parameter (e.g. a negative byte count). Catch this instead of
  /// the generic Exception to distinguish CSPRNG failures from unrelated errors.
  /// </summary>
  ECSPRNGError = class(Exception);

  /// <summary>
  /// Cross-platform interface to a cryptographically secure pseudo-random number generator.
  /// Obtain an instance via Holon.CSPRNG.GetCSPRNGProvider, which selects the correct
  /// platform-specific implementation (Windows CNG, /dev/urandom or getrandom(2) on
  /// Linux/Android, or the Security framework on macOS/iOS) at compile time.
  /// </summary>
  ICSPRNGProvider = interface
    ['{09C47996-D94D-45B0-9B87-63C9BD59C505}']
    /// <summary>
    /// Generates the specified number of cryptographically secure random bytes.
    /// </summary>
    function GetBytes(const Count: Integer): TBytes;

    /// <summary>
    /// Fills Count bytes of Buffer with cryptographically secure random bytes, without
    /// allocating. Count must be zero or greater.
    /// </summary>
    procedure FillBytes(var Buffer; const Count: Integer);

    /// <summary>
    /// Generates a cryptographically secure random unsigned 32-bit integer in the
    /// range [0, max].
    /// </summary>
    function GetUInt32(const max: UInt32 = High(UInt32)): UInt32;

    /// <summary>
    /// Generates a cryptographically secure random 32-bit integer in the range
    /// [min, max], which may include negative values. Defaults to the full Int32
    /// range. min must be less than or equal to max.
    /// </summary>
    function GetInt32(const min: Int32 = Low(Int32); const max: Int32 = High(Int32)): Int32;

    /// <summary>
    /// Generates a cryptographically secure random 64-bit integer in the range
    /// [min, max], which may include negative values. Defaults to the full Int64
    /// range. min must be less than or equal to max.
    /// </summary>
    function GetInt64(const min: Int64 = Low(Int64); const max: Int64 = High(Int64)): Int64;

    /// <summary>
    /// Generates a cryptographically secure random unsigned 64-bit integer in the
    /// range [0, max].
    /// </summary>
    function GetUInt64(const max: UInt64 = High(UInt64)): UInt64;

    /// <summary>
    /// Generates a cryptographically secure random Double in the range [0, 1).
    /// </summary>
    function GetFloat: Double;

    /// <summary>
    /// Generates len cryptographically secure random bytes and returns them
    /// Base64-encoded. Note that len is the number of source bytes, not the length
    /// of the resulting string.
    /// </summary>
    function GetBase64(const len: Integer = 1024): String;

    /// <summary>
    /// Returns the name of the current provider. This is fixed based on platform.
    /// </summary>
    function GetProvider: String;
  end;

  /// <summary>
  /// Implemented by the user-space algorithms in Holon.CSPRNG.Algorithms.* (ChaCha,
  /// ISAAC, ISAAC-64). They run either seeded from the OS provider (the default) or from
  /// an explicit seed, in which case the output is a deterministic, reproducible stream.
  /// Query it with Supports(Provider, ISeedableCSPRNG). Instances are not thread-safe.
  /// </summary>
  ISeedableCSPRNG = interface(ICSPRNGProvider)
    ['{1C375CD2-44F6-4DB4-9E4C-D6B31F8445C1}']
    /// <summary>
    /// Mixes fresh entropy from the OS provider into the state. A deterministic instance
    /// stops being deterministic once this is called.
    /// </summary>
    procedure Reseed;

    /// <summary>
    /// Mixes caller-supplied data into the state. This never reduces the existing
    /// entropy, and on a deterministic instance the result stays deterministic.
    /// </summary>
    procedure AddEntropy(const Data: TBytes);

    /// <summary>
    /// True while the output depends only on the seed and AddEntropy data (created
    /// deterministically and never reseeded from the OS).
    /// </summary>
    function GetIsDeterministic: Boolean;
    property IsDeterministic: Boolean read GetIsDeterministic;
  end;


implementation

end.
