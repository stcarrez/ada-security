# JSON Web Token
JSON Web Token (JWT) is a compact URL-safe means of representing claims to be transferred
between two parties.  A JWT token is returned by an authorization server.  It contains
useful information that allows to verify the authentication and identify the user.

The `Security.JWT` package implements the decoding and encoding part of JWT defined in:
JSON Web Token (JWT), [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519).

A list of pre-defined ID tokens are returned in the JWT token claims and used for
the OpenID Connect.  This is specified in
OpenID Connect Basic Client Profile 1.0 - draft 26,
http://openid.net/specs/openid-connect-basic-1_0.html

To extract a JWT token, you can use the following steps:

```Ada
 Token : constant Security.JWT
    := Security.JWT.Decode (Jwt_Token);
```

and you can access one of the JWT fields by using the `Get_<Field>` functions:

```Ada
 Issuer : constant String
    := Security.JWT.Get_Issuer (Token);
 Claim  : constant String
    := Security.JWT.Get_Claim (Token, "name");
```

To verify the signature of a token, use the `Verify` operation of the signature
algorithm package that matches the token `alg` header.  The signature is checked
on the exact received bytes and the `alg` header is verified first:

```Ada
 Ok : constant Boolean := Security.JWT.RS256.Verify (Token, Public_Key);
```

## RS256 signature
The `Security.JWT.RS256` package signs and verifies a JWT token with the
RS256 algorithm: RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518, section 3.3) using
an RSA key pair.

The RSA public key is typically obtained from the `n` and `e` members of a
JSON Web Key (JWK, [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)) published by the issuer, loaded with
`Util.Encoders.RSA.Load_Public_Key`:

```Ada
Pub : constant Util.Encoders.RSA.Public_Key
  := Util.Encoders.RSA.Load_Public_Key (N => N_Bytes, E => E_Bytes);
Ok  : constant Boolean := Security.JWT.RS256.Verify (Token, Pub);
```

## EdDSA signature
The `Security.JWT.EdDSA` package signs and verifies a JWT token with the
EdDSA algorithm (Ed25519, RFC 8037) using an Ed25519 key pair.

The Ed25519 public key is the `x` member of an Edwards-curve JSON Web Key
(JWK, RFC 8037) published by the issuer, loaded with
`Util.Encoders.Ed25519.Load_Public_Key` from the raw 32-byte key:

```Ada
Pub : constant Util.Encoders.Ed25519.Public_Key
  := Util.Encoders.Ed25519.Load_Public_Key (X_Bytes);
Ok  : constant Boolean := Security.JWT.EdDSA.Verify (Token, Pub);
```

## ES256 signature
The `Security.JWT.ES256` package signs and verifies a JWT token with the
ES256 algorithm: ECDSA over the NIST P-256 curve (secp256r1) with SHA-256
(RFC 7518, section 3.4).  The signature is the raw 64-byte `r || s` form
(each component big-endian, 32 bytes) as required by JWS.

The P-256 public key is built from the `x` and `y` members of an elliptic-curve
JSON Web Key (JWK, RFC 7518 section 6.2.1) as the 65-byte uncompressed point
`0x04 || x || y`, loaded with `Util.Encoders.ECDSA.Load_Public_Key`:

```Ada
Pub : constant Util.Encoders.ECDSA.Public_Key
  := Util.Encoders.ECDSA.Load_Public_Key (Point_Bytes);
Ok  : constant Boolean := Security.JWT.ES256.Verify (Token, Pub);
```

