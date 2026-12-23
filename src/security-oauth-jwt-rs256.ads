-----------------------------------------------------------------------
--  security-oauth-jwt-rs256 -- OAuth JSON Web Token signed with RS256
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Util.Encoders.RSA;

--  === RS256 signature ===
--  The `Security.OAuth.JWT.RS256` package signs and verifies a JWT token with the
--  RS256 algorithm: RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518, section 3.3) using
--  an RSA key pair.
--
--  The RSA public key is typically obtained from the `n` and `e` members of a
--  JSON Web Key (JWK, RFC 7517) published by the issuer, loaded with
--  `Util.Encoders.RSA.Load_Public_Key`:
--
--    Pub : constant Util.Encoders.RSA.Public_Key
--      := Util.Encoders.RSA.Load_Public_Key (N => N_Bytes, E => E_Bytes);
--    Ok  : constant Boolean := Security.OAuth.JWT.RS256.Verify (Token, Pub);
package Security.OAuth.JWT.RS256 is

   --  Sign the JWT token with the RS256 algorithm and the given RSA private key.
   --  The JWT type is set to `JWT` and the algorithm set to `RS256`.  The `kid`
   --  header, if set with `Set_Key_ID`, is kept.
   --  The signed token is encoded in the token so that `Verify` can be called on it.
   function Sign (From : in out Token;
                  Key  : in Util.Encoders.RSA.Private_Key) return String;

   --  Verify the signature of the JWT token with the RS256 algorithm and the given
   --  RSA public key.  The token must have been decoded by the
   --  `Security.OAuth.JWT.Decode` operation or signed by the `Sign` operation.
   --  Returns True only when the token header declares the `RS256` algorithm
   --  and the signature is valid for the encoded header and claims parts.
   function Verify (From : in Token;
                   Key  : in Util.Encoders.RSA.Public_Key) return Boolean;

end Security.OAuth.JWT.RS256;
