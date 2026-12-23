-----------------------------------------------------------------------
--  security-oauth-jwt-es256 -- OAuth JSON Web Token signed with ES256
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Util.Encoders.ECDSA;

--  === ES256 signature ===
--  The `Security.OAuth.JWT.ES256` package signs and verifies a JWT token with the
--  ES256 algorithm: ECDSA over the NIST P-256 curve (secp256r1) with SHA-256
--  (RFC 7518, section 3.4).  The signature is the raw 64-byte `r || s` form
--  (each component big-endian, 32 bytes) as required by JWS.
--
--  The P-256 public key is built from the `x` and `y` members of an elliptic-curve
--  JSON Web Key (JWK, RFC 7518 section 6.2.1) as the 65-byte uncompressed point
--  `0x04 || x || y`, loaded with `Util.Encoders.ECDSA.Load_Public_Key`:
--
--    Pub : constant Util.Encoders.ECDSA.Public_Key
--      := Util.Encoders.ECDSA.Load_Public_Key (Point_Bytes);
--    Ok  : constant Boolean := Security.OAuth.JWT.ES256.Verify (Token, Pub);
package Security.OAuth.JWT.ES256 is

   --  Sign the JWT token with the ES256 algorithm and the given P-256 private key
   --  (the 32-byte scalar).  The JWT type is set to `JWT` and the algorithm set to
   --  `ES256`.  The `kid` header, if set with `Set_Key_ID`, is kept.
   --  The signed token is encoded in the token so that `Verify` can be called on it.
   function Sign (From : in out Token;
                  Key  : in Util.Encoders.ECDSA.Private_Key) return String;

   --  Verify the signature of the JWT token with the ES256 algorithm and the given
   --  P-256 public key.  The token must have been decoded by the
   --  `Security.OAuth.JWT.Decode` operation or signed by the `Sign` operation.
   --  Returns True only when the token header declares the `ES256` algorithm
   --  and the signature is valid for the encoded header and claims parts.
   function Verify (From : in Token;
                   Key  : in Util.Encoders.ECDSA.Public_Key) return Boolean;

end Security.OAuth.JWT.ES256;
