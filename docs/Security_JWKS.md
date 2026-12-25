# JSON Web Key Set
The `Security.JWKS` package retrieves and parses a JSON Web Key Set (JWKS)
as defined by [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517).  The key set is published by an OpenID Connect
issuer at the `jwks_uri` advertised in the OpenID configuration document
(see the `Security.JWKS.Discovery` child package to retrieve it).

The key set is retrieved with:

```Ada
Keys : constant Security.JWKS.Key_Set := Security.JWKS.Get_Key_Set (JWKS_URI);
```

and the keys can then be enumerated or selected by key identifier (`kid`)
and algorithm (`alg`):

```Ada
Key : constant Security.JWKS.Key := Security.JWKS.Get_Key (Keys, 1);
Pos : constant Natural := Security.JWKS.Find_Key (Keys, "key-id", "RS256");
```

## Caching the key sets
The `Key_Manager` type holds a cache of the retrieved key sets so that the
`jwks_uri` is not fetched on each authentication.  The key manager is not
a global variable: declare one instance and pass it around:

```Ada
Manager : Security.JWKS.Key_Manager;
...
Keys : constant Security.JWKS.Key_Set := Security.JWKS.Get_Key_Set (Manager, JWKS_URI);
```

The cache can be saved to and loaded from a file, so that a restarted
application still has the provider keys:

```Ada
Security.JWKS.Load (Manager, "config/jwks-cache.json");
...
Security.JWKS.Save (Manager, "config/jwks-cache.json");
```

## Cache file format
The cache file is a JSON document with the following members:

  * `version`: the format version (currently `1`),
  * `entries`: an array with one element per cached `jwks_uri`.  Each element
  has the `uri` member (the `jwks_uri` the key set was retrieved from), the
  `expires` member (the absolute expiration date of the cached key set, as a
  Unix timestamp in seconds, so that the entry expires at the same date
  whatever the date at which the file is loaded), and the `jwks` member (the
  raw JWKS document as received from the server).

On `Load`, entries whose `expires` date is past are ignored.  The file only
contains public keys.

## JWT signature verification
The `Verify` operations verify the signature of a JWT token with the keys
of a key set (or of the issuer, retrieved with the key manager):

```Ada
Token : constant Security.JWT.Token := Security.JWT.Decode (ID_Token);
Ok    : constant Boolean := Security.JWKS.Verify (Keys, Token, Issuer);
```

The `alg` header selects the algorithm (`RS256`, `ES256`, `EdDSA`) and, with
the `kid` header, the key.  The verification done by the authentication
providers can be disabled with `Set_Verify_Signature (Keys, False)`.

## OpenID configuration discovery
The `Security.JWKS.Discovery` package retrieves the OpenID configuration
document of an issuer as defined by [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) (section 4): the document is
published at `<issuer>/.well-known/openid-configuration` and advertises,
among others, the `jwks_uri` at which the issuer JSON Web Key Set is
published (see `Security.JWKS.Get_Key_Set`).

```Ada
Manager  : Security.JWKS.Key_Manager;
Config   : constant Util.Beans.Objects.Object
  := Security.JWKS.Discovery.Get_OpenID_Configuration
       (Manager, "https://accounts.google.com");
JWKS_URI : constant String := Security.JWKS.Discovery.Get_JWKS_URI (Config);
```

The parsed document is an `Util.Beans.Objects.Object` tree that can be
navigated with dot-paths, for example with `Util.Beans.Objects.Paths`:

```Ada
Paths.Get_String (Config, "jwks_uri", "")
```

The document is not cached: each call to `Get_OpenID_Configuration` performs
a new HTTP request.

