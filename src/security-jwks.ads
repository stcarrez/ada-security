-----------------------------------------------------------------------
--  security-jwks -- JSON Web Key Set (JWKS) support
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Ada.Calendar;
with Ada.Containers.Indefinite_Hashed_Maps;
with Ada.Containers.Vectors;
with Ada.Finalization;
with Ada.Strings.Hash;
with Ada.Strings.Unbounded;
with Util.Beans.Objects;

with Security.JWT;

--  = JSON Web Key Set =
--  The `Security.JWKS` package retrieves and parses a JSON Web Key Set (JWKS)
--  as defined by RFC 7517.  The key set is published by an OpenID Connect
--  issuer at the `jwks_uri` advertised in the OpenID configuration document
--  (see the `Security.JWKS.Discovery` child package to retrieve it).
--
--  The key set is retrieved with:
--
--    Keys : constant Security.JWKS.Key_Set := Security.JWKS.Get_Key_Set (JWKS_URI);
--
--  and the keys can then be enumerated or selected by key identifier (`kid`)
--  and algorithm (`alg`):
--
--    Key : constant Security.JWKS.Key := Security.JWKS.Get_Key (Keys, 1);
--    Pos : constant Natural := Security.JWKS.Find_Key (Keys, "key-id", "RS256");
--
--  == Caching the key sets ==
--  The `Key_Manager` type holds a cache of the retrieved key sets so that the
--  `jwks_uri` is not fetched on each authentication.  The key manager is not
--  a global variable: declare one instance and pass it around:
--
--    Manager : Security.JWKS.Key_Manager;
--    ...
--    Keys : constant Security.JWKS.Key_Set := Security.JWKS.Get_Key_Set (Manager, JWKS_URI);
--
--  The cache can be saved to and loaded from a file, so that a restarted
--  application still has the provider keys:
--
--    Security.JWKS.Load (Manager, "config/jwks-cache.json");
--    ...
--    Security.JWKS.Save (Manager, "config/jwks-cache.json");
--
--  == Cache file format ==
--  The cache file is a JSON document with the following members:
--
--    * `version`: the format version (currently `1`),
--    * `entries`: an array with one element per cached `jwks_uri`.  Each element
--      has the `uri` member (the `jwks_uri` the key set was retrieved from), the
--      `expires` member (the absolute expiration date of the cached key set, as a
--      Unix timestamp in seconds, so that the entry expires at the same date
--      whatever the date at which the file is loaded), and the `jwks` member (the
--      raw JWKS document as received from the server).
--
--  On `Load`, entries whose `expires` date is past are ignored.  The file only
--  contains public keys.
--
--  == JWT signature verification ==
--  The `Verify` operations verify the signature of a JWT token with the keys
--  of a key set (or of the issuer, retrieved with the key manager):
--
--    Token : constant Security.JWT.Token := Security.JWT.Decode (ID_Token);
--    Ok    : constant Boolean := Security.JWKS.Verify (Keys, Token, Issuer);
--
--  The `alg` header selects the algorithm (`RS256`, `ES256`, `EdDSA`) and, with
--  the `kid` header, the key.  The verification done by the authentication
--  providers can be disabled with `Set_Verify_Signature (Keys, False)`.
--
--  @include security-jwks-discovery.ads
package Security.JWKS is

   --  Raised when a document cannot be retrieved (HTTP error) or parsed
   --  (invalid JSON content).
   Retrieve_Error : exception;

   --  ------------------------------
   --  JSON Web Key (RFC 7517, section 4)
   --  ------------------------------
   type Key is private;

   --  Get the key type (`kty`): `RSA`, `EC` or `OKP`.
   function Get_Key_Type (From : in Key) return String;

   --  Get the public key use (`use`): `sig` or `enc`.
   function Get_Key_Use (From : in Key) return String;

   --  Get the algorithm (`alg`) the key is intended for: `RS256`, `ES256`, `EdDSA`, ...
   function Get_Algorithm (From : in Key) return String;

   --  Get the key identifier (`kid`).
   function Get_Key_ID (From : in Key) return String;

   --  Get the curve name (`crv`) for `EC` and `OKP` keys: `P-256`, `Ed25519`, ...
   function Get_Curve (From : in Key) return String;

   --  Get the RSA modulus (`n`), base64url encoded as received in the JWK.
   function Get_Modulus (From : in Key) return String;

   --  Get the RSA exponent (`e`), base64url encoded as received in the JWK.
   function Get_Exponent (From : in Key) return String;

   --  Get the x coordinate of an `EC` key or the public key of an `OKP` key
   --  (`x`), base64url encoded as received in the JWK.
   function Get_X (From : in Key) return String;

   --  Get the y coordinate of an `EC` key (`y`), base64url encoded as received in the JWK.
   function Get_Y (From : in Key) return String;

   --  ------------------------------
   --  JSON Web Key Set (RFC 7517, section 5)
   --  ------------------------------
   type Key_Set is private;

   --  Get the URI from which the key set was retrieved.
   function Get_URI (From : in Key_Set) return String;

   --  Get the number of keys in the set.
   function Length (From : in Key_Set) return Natural;

   --  Get the key at the given index (1 .. Length).
   function Get_Key (From : in Key_Set; Index : in Positive) return Key;

   --  Find a key by its key identifier (`kid`) and optionally the algorithm (`alg`).
   --  Returns the key index (1 .. Length) or 0 when no key matches.
   function Find_Key (From   : in Key_Set;
                     Key_ID : in String;
                     Alg    : in String := "") return Natural;

   --  ------------------------------
   --  Retrieve the key set
   --  ------------------------------
   --  Retrieve the JWKS document from the given `jwks_uri` and parse the keys.
   --  The key set is not cached: each call performs a new HTTP request.
   --  Raises `Retrieve_Error` if the document cannot be retrieved or parsed.
   function Get_Key_Set (JWKS_URI : in String) return Key_Set;

   --  ------------------------------
   --  Key manager with a key set cache
   --  ------------------------------
   --  The `Key_Manager` holds a cache of the key sets retrieved so far.  Declare
   --  one instance (it is not a global variable) and use it to retrieve the key
   --  sets.
   type Key_Manager is tagged limited private;

   --  Default timeout for the HTTP requests that retrieve the documents.
   DEFAULT_TIMEOUT : constant Duration := 10.0;

   --  Set the timeout used by the HTTP client when the key manager retrieves
   --  a document (`jwks_uri`, OpenID configuration).
   procedure Set_Timeout (Keys    : in out Key_Manager;
                          Timeout : in Duration);

   --  Get the timeout used by the HTTP client when the key manager retrieves
   --  a document.
   function Get_Timeout (Keys : in Key_Manager) return Duration;

   --  Get the key set for the given `jwks_uri`.  The cached key set is returned
   --  when it is present and not expired; otherwise the `jwks_uri` is fetched
   --  (outside of the cache lock, concurrent fetches are allowed) and stored
   --  in the cache.
   --  Raises `Retrieve_Error` if the document cannot be retrieved or parsed.
   function Get_Key_Set (Keys : in out Key_Manager;
                         JWKS_URI : in String) return Key_Set;

   --  Load the cached key sets from the given file.  Each entry holds an
   --  absolute `expires` Unix timestamp; expired entries are ignored.
   --  A missing or invalid file is not an error: the cache is simply left
   --  unchanged.
   procedure Load (Keys : in out Key_Manager;
                   Path : in String);

   --  Save the cached (non expired) key sets into the given file.  Each entry
   --  is saved with an absolute `expires` Unix timestamp so that the entry
   --  expires at the same date whatever the date at which the file is loaded.
   --  The file is written atomically (temporary file + rename) and contains
   --  only public keys.
   procedure Save (Keys : in out Key_Manager;
                   Path : in String);

   --  Enable or disable the JWT signature verification.  When disabled, the
   --  `Verify` operations that take a key manager skip the signature check.
   --  The verification is enabled by default.
   procedure Set_Verify_Signature (Keys    : in out Key_Manager;
                                   Enabled : in Boolean);

   --  Returns True when the JWT signature verification is enabled.
   function Get_Verify_Signature (Keys : in Key_Manager) return Boolean;

   --  ------------------------------
   --  JWT signature verification
   --  ------------------------------
   --  Verify the signature of the JWT token with the keys of the key set.
   --  The `alg` header selects the algorithm and, with the `kid` header, the
   --  key of the set.  Returns False when the algorithm is not supported
   --  (`RS256`, `ES256` and `EdDSA` are supported), when no key matches, or
   --  when the signature is invalid.
   function Verify (From : in Security.JWT.Token;
                    Keys : in Key_Set) return Boolean;

   --  Retrieve the keys of the issuer (OpenID configuration discovery and
   --  `jwks_uri`) using the key manager and verify the signature of the given
   --  decoded token (`From`, the `id_token` decoded by `Security.JWT.Decode`).
   --  When an unknown `kid` is found, the key set is refreshed once (rate
   --  limited) to handle the provider key rotation.
   --  Returns False when the document cannot be retrieved, the algorithm is not
   --  supported, no key matches or the signature is invalid.
   function Verify (Keys   : in out Key_Manager;
                    From   : in Security.JWT.Token;
                    Issuer : in String) return Boolean;

private

   use Ada.Strings.Unbounded;

   type Key is record
      Key_Type : Unbounded_String;  --  kty
      Key_Use  : Unbounded_String;  --  use
      Alg      : Unbounded_String;  --  alg
      Key_ID   : Unbounded_String;  --  kid
      Curve    : Unbounded_String;  --  crv
      N        : Unbounded_String;  --  n   (RSA modulus)
      E        : Unbounded_String;  --  e   (RSA exponent)
      X        : Unbounded_String;  --  x   (EC/OKP x coordinate)
      Y        : Unbounded_String;  --  y   (EC y coordinate)
   end record;

   package Key_Vectors is new Ada.Containers.Vectors (Positive, Key);

   type Key_Set is record
      URI  : Unbounded_String;
      Keys : Key_Vectors.Vector;
   end record;

   --  One cached JWKS document.
   type Cache_Entry is record
      Set          : Key_Set;
      Document     : Unbounded_String;       --  raw JWKS document
      Expires      : Ada.Calendar.Time;      --  expiration of the cached key set
      Last_Refresh : Ada.Calendar.Time;      --  rate limit for the key rotation refresh
   end record;

   package Cache_Map is
     new Ada.Containers.Indefinite_Hashed_Maps (Key_Type        => String,
                                                Element_Type    => Cache_Entry,
                                                Hash            => Ada.Strings.Hash,
                                                Equivalent_Keys => "=",
                                                "="             => "=");

   package Entry_Vectors is new Ada.Containers.Vectors (Positive, Cache_Entry);

   --  The key cache.  It only manages the map of key sets: the HTTP requests
   --  and the file I/O are done outside of this protected type so that web
   --  requests are never blocked on I/O.
   protected type Key_Cache is

      --  Get the cached key set for the URI.  **Found** is set to True when a
      --  non expired key set is present.
      procedure Get (JWKS_URI : in String;
                     Set      : out Key_Set;
                     Found    : out Boolean);

      --  Store a key set in the cache, keeping the entry with the latest
      --  expiration date.
      procedure Store (JWKS_URI : in String;
                       Set      : in Key_Set;
                       Document : in String;
                       Expires  : in Ada.Calendar.Time);

      --  Rate limited check for a key set refresh (used when a key `kid` is
      --  unknown to handle the provider key rotation): **Allowed** is True at
      --  most once per refresh interval for a given URI.
      procedure Check_Refresh (JWKS_URI : in String;
                               Allowed  : out Boolean);

      --  Get a snapshot of all the cache entries (used by `Save`).
      procedure Get_Entries (Into : in out Entry_Vectors.Vector);

   private
      Entries : Cache_Map.Map;
   end Key_Cache;

   type Key_Manager is new Ada.Finalization.Limited_Controlled with record
      --  The key set cache.
      Cache   : Key_Cache;

      --  The timeout of the HTTP client used to retrieve the documents.
      Timeout : Duration := DEFAULT_TIMEOUT;

      --  Whether the JWT signature verification is enabled.
      Verify_Signature : Boolean := True;
   end record;

   --  Parse a JWKS document (object tree) into a key set.
   function Parse_Key_Set (Doc      : in Util.Beans.Objects.Object;
                           JWKS_URI : in String) return Key_Set;

   --  Retrieve the JSON document from the URI with the HTTP client configured
   --  with the key manager timeout, and parse it into an object tree (the same
   --  JSON parser as `Util.Serialize.IO.JSON`).  **Document** receives the raw
   --  body and **Max_Age** the `max-age` of the `Cache-Control` header (or a
   --  default value).
   procedure Get_JSON (Keys     : in out Key_Manager;
                       URI      : in String;
                       Root     : out Util.Beans.Objects.Object;
                       Document : out Unbounded_String;
                       Max_Age  : out Duration);

end Security.JWKS;
