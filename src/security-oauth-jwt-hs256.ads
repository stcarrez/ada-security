-----------------------------------------------------------------------
--  security-oauth-jwt-hs256 -- OAuth JSON Web Token signed with HS256
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

package Security.OAuth.JWT.HS256 is

   --  Sign the JWT token with the HS256 algorithm and the given secret.
   --  The JWT type is set to `JWT` and the algorithm set to `HS256`.
   --  The signed token is encoded in the token so that `Verify` can be
   --  called on it.
   function Sign (From   : in out Token;
                  Secret : in String) return String;

   --  Verify the signature of the JWT token with the HS256 algorithm and the
   --  given secret.  The token must have been decoded by the
   --  `Security.OAuth.JWT.Decode` operation or signed by the `Sign` operation.
   --  Returns True only when the token header declares the `HS256` algorithm
   --  and the signature matches the HMAC-SHA256 of the encoded header and
   --  claims parts.
   function Verify (From   : in Token;
                   Secret : in String) return Boolean;

end Security.OAuth.JWT.HS256;
