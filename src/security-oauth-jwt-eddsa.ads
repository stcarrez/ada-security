-----------------------------------------------------------------------
--  security-oauth-jwt-eddsa -- OAuth JSON Web Token signed with EdDSA
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Util.Encoders.Ed25519;

--  === EdDSA signature ===
--  The `Security.OAuth.JWT.EdDSA` package signs and verifies a JWT token with the
--  EdDSA algorithm (Ed25519, RFC 8037) using an Ed25519 key pair.
--
--  The Ed25519 public key is the `x` member of an Edwards-curve JSON Web Key
--  (JWK, RFC 8037) published by the issuer, loaded with
--  `Util.Encoders.Ed25519.Load_Public_Key` from the raw 32-byte key:
--
--    Pub : constant Util.Encoders.Ed25519.Public_Key
--      := Util.Encoders.Ed25519.Load_Public_Key (X_Bytes);
--    Ok  : constant Boolean := Security.OAuth.JWT.EdDSA.Verify (Token, Pub);
package Security.OAuth.JWT.EdDSA is

   --  Sign the JWT token with the EdDSA algorithm and the given Ed25519 private
   --  key (the 32-byte seed).  The JWT type is set to `JWT` and the algorithm set
   --  to `EdDSA`.  The `kid` header, if set with `Set_Key_ID`, is kept.
   --  The signed token is encoded in the token so that `Verify` can be called on it.
   function Sign (From : in out Token;
                  Key  : in Util.Encoders.Ed25519.Private_Key) return String;

   --  Verify the signature of the JWT token with the EdDSA algorithm and the given
   --  Ed25519 public key.  The token must have been decoded by the
   --  `Security.OAuth.JWT.Decode` operation or signed by the `Sign` operation.
   --  Returns True only when the token header declares the `EdDSA` algorithm
   --  and the signature is valid for the encoded header and claims parts.
   function Verify (From : in Token;
                   Key  : in Util.Encoders.Ed25519.Public_Key) return Boolean;

end Security.OAuth.JWT.EdDSA;
