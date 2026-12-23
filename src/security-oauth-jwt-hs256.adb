-----------------------------------------------------------------------
--  security-oauth-jwt-hs256 -- OAuth JSON Web Token signed with HS256
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with Ada.Strings.Unbounded;
with Util.Encoders;
with Util.Encoders.HMAC.SHA256;
with Util.Strings;

package body Security.OAuth.JWT.HS256 is

   --  ------------------------------
   --  Sign the JWT token with the HS256 algorithm and the given secret.
   --  The JWT type is set to `JWT` and the algorithm set to `HS256`.
   --  ------------------------------
   function Sign (From : in out Token; Secret : in String) return String is
   begin
      From.Header.Set ("alg", "HS256");
      From.Header.Set ("typ", "JWT");
      declare
         Hdr_B64    : constant String := Encode_Part (From.Header);
         Claims_B64 : constant String := Encode_Part (From.Claims);
         To_Sign    : constant String := Hdr_B64 & "." & Claims_B64;
         Signature  : constant String
           := Strip_Padding (Util.Encoders.HMAC.SHA256.Sign_Base64 (Secret, To_Sign, True));
         Result     : constant String := To_Sign & "." & Signature;
      begin
         --  Keep the encoded token so that Verify can check the signature on the
         --  exact produced bytes.
         From.Content := Ada.Strings.Unbounded.To_Unbounded_String (Result);
         return Result;
      end;
   end Sign;

   --  ------------------------------
   --  Verify the signature of the JWT token with the HS256 algorithm and the
   --  given secret.
   --  ------------------------------
   function Verify (From   : in Token;
                    Secret : in String) return Boolean is
      Content : constant String := Ada.Strings.Unbounded.To_String (From.Content);
      Pos1    : constant Natural := Util.Strings.Index (Content, '.');
      Pos2    : constant Natural := Util.Strings.Index (Content, '.', Pos1 + 1);
   begin
      --  Only a HS256 token can be verified with a shared secret.  Checking the
      --  header algorithm prevents the algorithm confusion attack (eg. verifying
      --  a RS256 token as HS256) and rejects the 'none' algorithm.
      if From.Header.Get ("alg", "") /= "HS256" then
         return False;
      end if;
      if Pos1 = 0 or else Pos2 = 0 or else Pos2 >= Content'Last then
         return False;
      end if;
      if Util.Strings.Index (Content, '.', Pos2 + 1) /= 0 then
         return False;
      end if;
      declare
         To_Sign  : constant String := Content (Content'First .. Pos2 - 1);
         Sig_Part : constant String := Content (Pos2 + 1 .. Content'Last);
         Expected : constant String
           := Strip_Padding (Util.Encoders.HMAC.SHA256.Sign_Base64 (Secret, To_Sign, True));
      begin
         return Secure_Equal (Strip_Padding (Sig_Part), Expected);
      end;
   end Verify;

end Security.OAuth.JWT.HS256;
