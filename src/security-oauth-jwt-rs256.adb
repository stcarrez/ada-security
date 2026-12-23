-----------------------------------------------------------------------
--  security-oauth-jwt-rs256 -- OAuth JSON Web Token signed with RS256
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with Ada.Streams;
with Ada.Strings.Unbounded;
with Util.Encoders;
with Util.Strings;

package body Security.OAuth.JWT.RS256 is

   --  View a string as a stream element array (byte) without copy.
   function To_Bytes (S : in String) return Ada.Streams.Stream_Element_Array;

   function To_Bytes (S : in String) return Ada.Streams.Stream_Element_Array is
      Result : Ada.Streams.Stream_Element_Array (1 .. S'Length);
      for Result'Address use S'Address;
      pragma Import (Ada, Result);
   begin
      return Result;
   end To_Bytes;

   --  ------------------------------
   --  Sign the JWT token with the RS256 algorithm and the given RSA private key.
   --  ------------------------------
   function Sign (From : in out Token;
                  Key  : in Util.Encoders.RSA.Private_Key) return String is
      E : constant Util.Encoders.Encoder := Util.Encoders.Create ("base64url");
   begin
      From.Header.Set ("alg", "RS256");
      From.Header.Set ("typ", "JWT");
      declare
         Hdr_B64    : constant String := Encode_Part (From.Header);
         Claims_B64 : constant String := Encode_Part (From.Claims);
         To_Sign    : constant String := Hdr_B64 & "." & Claims_B64;
         Signature  : constant Ada.Streams.Stream_Element_Array
           := Util.Encoders.RSA.Sign (Key, To_Bytes (To_Sign), Util.Encoders.RSA.SHA_256);
         Result     : constant String
           := To_Sign & "." & Strip_Padding (E.Encode_Binary (Signature));
      begin
         --  Keep the encoded token so that Verify can check the signature on the
         --  exact produced bytes.
         From.Content := Ada.Strings.Unbounded.To_Unbounded_String (Result);
         return Result;
      end;
   end Sign;

   --  ------------------------------
   --  Verify the signature of the JWT token with the RS256 algorithm and the
   --  given RSA public key.
   --  ------------------------------
   function Verify (From : in Token;
                   Key  : in Util.Encoders.RSA.Public_Key) return Boolean is
      Content : constant String := Ada.Strings.Unbounded.To_String (From.Content);
      Pos1    : constant Natural := Util.Strings.Index (Content, '.');
      Pos2    : constant Natural := Util.Strings.Index (Content, '.', Pos1 + 1);
   begin
      --  Only a RS256 token can be verified with an RSA public key.  Checking the
      --  header algorithm prevents the algorithm confusion attack (eg. verifying
      --  a HS256 token as RS256) and rejects the 'none' algorithm.
      if From.Header.Get ("alg", "") /= "RS256" then
         return False;
      end if;
      if Pos1 = 0 or else Pos2 = 0 or else Pos2 >= Content'Last then
         return False;
      end if;
      if Util.Strings.Index (Content, '.', Pos2 + 1) /= 0 then
         return False;
      end if;
      declare
         To_Sign   : constant String := Content (Content'First .. Pos2 - 1);
         Sig_Part  : constant String := Content (Pos2 + 1 .. Content'Last);
         Decoder   : constant Util.Encoders.Decoder
           := Util.Encoders.Create (Util.Encoders.BASE_64_URL);
         Sig_Bytes : constant Ada.Streams.Stream_Element_Array
           := Decoder.Decode_Binary (Sig_Part);
      begin
         return Util.Encoders.RSA.Verify (Key, To_Bytes (To_Sign), Sig_Bytes,
                                          Util.Encoders.RSA.SHA_256);
      end;
   exception
      when others =>
         --  Invalid base64url signature or malformed token.
         return False;
   end Verify;

end Security.OAuth.JWT.RS256;
