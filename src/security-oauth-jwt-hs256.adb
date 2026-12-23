-----------------------------------------------------------------------
--  security-oauth-jwt-hs256 -- OAuth JSON Web Token signed with HS256
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with Ada.Strings.Unbounded;
with Interfaces;
with Util.Properties;
with Util.Encoders;
with Util.Encoders.HMAC.SHA256;
with Util.Streams.Texts;
with Util.Strings;
with Util.Serialize.IO.JSON;

package body Security.OAuth.JWT.HS256 is

   function To_JSON (Prop : in Util.Properties.Manager) return String;
   function Strip_Padding (B : in String) return String;
   function To_Base64 (Part : in String) return String;
   function Secure_Equal (A : in String; B : in String) return Boolean;

   function To_JSON (Prop : in Util.Properties.Manager) return String is
      procedure To_JSON (Name : in String;
                         Item : in Util.Properties.Value);

      Buffer : aliased Util.Streams.Texts.Print_Stream;
      Output : Util.Serialize.IO.JSON.Output_Stream;
      procedure To_JSON (Name : in String;
                         Item : in Util.Properties.Value) is
      begin
         Output.Write_Entity (Name, Item);
      end To_JSON;
   begin
      Buffer.Initialize (Size => 10000);
      Output.Initialize (Buffer'Unchecked_Access);
      Output.Start_Document;
      Output.Start_Entity ("");
      Prop.Iterate (To_JSON'Access);
      Output.End_Entity ("");
      Output.End_Document;
      return Util.Streams.Texts.To_String (Buffer);
   end To_JSON;

   --  ------------------------------
   --  Strip the trailing '=' padding of a base64/base64url encoded string.
   --  ------------------------------
   function Strip_Padding (B : in String) return String is
   begin
      if B'Length > 0 and then B (B'Last) = '=' then
         if B'Length > 1 and then B (B'Last - 1) = '=' then
            return B (B'First .. B'Last - 2);
         end if;
         return B (B'First .. B'Last - 1);
      end if;
      return B;
   end Strip_Padding;

   --  ------------------------------
   --  Encode the part in base64url without the '=' padding.
   --  ------------------------------
   function To_Base64 (Part : in String) return String is
      E : constant Util.Encoders.Encoder := Util.Encoders.Create ("base64url");
   begin
      return Strip_Padding (E.Encode (Part));
   end To_Base64;

   --  ------------------------------
   --  Compare two strings in constant time to avoid timing attacks when
   --  comparing a signature.
   --  ------------------------------
   function Secure_Equal (A : in String; B : in String) return Boolean is
      use type Interfaces.Unsigned_8;
      Diff : Interfaces.Unsigned_8 := 0;
   begin
      if A'Length /= B'Length then
         return False;
      end if;
      for I in 0 .. A'Length - 1 loop
         Diff := Diff or (Interfaces.Unsigned_8 (Character'Pos (A (A'First + I)))
                            xor Interfaces.Unsigned_8 (Character'Pos (B (B'First + I))));
      end loop;
      return Diff = 0;
   end Secure_Equal;

   --  ------------------------------
   --  Sign the JWT token with the HS256 algorithm and the given secret.
   --  The JWT type is set to `JWT` and the algorithm set to `HS256`.
   --  ------------------------------
   function Sign (From : in out Token; Secret : in String) return String is
   begin
      From.Header.Set ("alg", "HS256");
      From.Header.Set ("typ", "JWT");
      declare
         Hdr        : constant String := To_JSON (From.Header);
         Claims     : constant String := To_JSON (From.Claims);
         Hdr_B64    : constant String := To_Base64 (Hdr);
         Claims_B64 : constant String := To_Base64 (Claims);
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
