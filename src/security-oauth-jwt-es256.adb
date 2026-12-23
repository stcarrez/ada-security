-----------------------------------------------------------------------
--  security-oauth-jwt-es256 -- OAuth JSON Web Token signed with ES256
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with Ada.Streams;
with Ada.Strings.Unbounded;
with Util.Encoders;
with Util.Encoders.DER;
with Util.Strings;

package body Security.OAuth.JWT.ES256 is

   use type Ada.Streams.Stream_Element;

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
   --  Convert a DER encoded ECDSA signature SEQUENCE { r, s } into the raw
   --  64-byte r || s form required by JWS (each component big-endian on 32 bytes).
   --  Raises Encoding_Error if the signature is not a valid DER sequence of
   --  two integers that fit in 32 bytes.
   --  ------------------------------
   function Der_To_Raw (Sig : in Ada.Streams.Stream_Element_Array)
                        return Ada.Streams.Stream_Element_Array;

   function Der_To_Raw (Sig : in Ada.Streams.Stream_Element_Array)
                        return Ada.Streams.Stream_Element_Array is
      use type Ada.Streams.Stream_Element_Offset;
      Pos    : Ada.Streams.Stream_Element_Offset := Sig'First;
      Tag    : Util.Encoders.DER.Tag_Type;
      Len    : Ada.Streams.Stream_Element_Offset;
      Result : Ada.Streams.Stream_Element_Array (1 .. 2 * Util.Encoders.ECDSA.Key_Size);

      --  Copy the big-endian integer content into the right-aligned 32-byte
      --  half of the result, stripping the leading 0x00 byte of DER integers.
      procedure Put_Integer (Content : in     Ada.Streams.Stream_Element_Array;
                             Into    : in out Ada.Streams.Stream_Element_Array);

      procedure Put_Integer (Content : in     Ada.Streams.Stream_Element_Array;
                             Into    : in out Ada.Streams.Stream_Element_Array) is
         First : Ada.Streams.Stream_Element_Offset := Content'First;
      begin
         while First < Content'Last and then Content (First) = 0 loop
            First := First + 1;
         end loop;
         if Content'Last - First + 1 > Into'Length then
            raise Util.Encoders.Encoding_Error with "ECDSA integer too large";
         end if;
         Into (Into'First + Into'Length - (Content'Last - First + 1) .. Into'Last)
           := Content (First .. Content'Last);
      end Put_Integer;
   begin
      Util.Encoders.DER.Get_Header (Sig, Pos, Tag, Len);
      Util.Encoders.DER.Check_Tag (Tag, Util.Encoders.DER.TAG_SEQUENCE,
                                  "Invalid ECDSA signature: expected SEQUENCE");
      if Pos + Len - 1 /= Sig'Last then
         raise Util.Encoders.Encoding_Error with "Trailing data in ECDSA signature";
      end if;
      declare
         R : constant Ada.Streams.Stream_Element_Array
           := Util.Encoders.DER.Get_Integer (Sig, Pos);
         S : constant Ada.Streams.Stream_Element_Array
           := Util.Encoders.DER.Get_Integer (Sig, Pos);
      begin
         Result := [others => 0];
         Put_Integer (R, Result (1 .. 32));
         Put_Integer (S, Result (33 .. 64));
      end;
      return Result;
   end Der_To_Raw;

   --  ------------------------------
   --  Sign the JWT token with the ES256 algorithm and the given P-256 private key.
   --  ------------------------------
   function Sign (From : in out Token;
                  Key  : in Util.Encoders.ECDSA.Private_Key) return String is
      E : constant Util.Encoders.Encoder := Util.Encoders.Create ("base64url");
   begin
      From.Header.Set ("alg", "ES256");
      From.Header.Set ("typ", "JWT");
      declare
         Hdr_B64    : constant String := Encode_Part (From.Header);
         Claims_B64 : constant String := Encode_Part (From.Claims);
         To_Sign    : constant String := Hdr_B64 & "." & Claims_B64;
         Der_Sig    : constant Ada.Streams.Stream_Element_Array
           := Util.Encoders.ECDSA.Sign (Key, To_Bytes (To_Sign));
         Raw_Sig    : constant Ada.Streams.Stream_Element_Array := Der_To_Raw (Der_Sig);
         Result     : constant String
           := To_Sign & "." & Strip_Padding (E.Encode_Binary (Raw_Sig));
      begin
         --  Keep the encoded token so that Verify can check the signature on the
         --  exact produced bytes.
         From.Content := Ada.Strings.Unbounded.To_Unbounded_String (Result);
         return Result;
      end;
   end Sign;

   --  ------------------------------
   --  Verify the signature of the JWT token with the ES256 algorithm and the
   --  given P-256 public key.
   --  ------------------------------
   function Verify (From : in Token;
                   Key  : in Util.Encoders.ECDSA.Public_Key) return Boolean is
      Content : constant String := Ada.Strings.Unbounded.To_String (From.Content);
      Pos1    : constant Natural := Util.Strings.Index (Content, '.');
      Pos2    : constant Natural := Util.Strings.Index (Content, '.', Pos1 + 1);
   begin
      --  Only an ES256 token can be verified with a P-256 public key.  Checking the
      --  header algorithm prevents the algorithm confusion attack and rejects
      --  the 'none' algorithm.
      if From.Header.Get ("alg", "") /= "ES256" then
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
         --  ECDSA.Verify accepts the raw 64-byte r || s form used by JWS.
         return Util.Encoders.ECDSA.Verify (Key, To_Bytes (To_Sign), Sig_Bytes);
      end;
   exception
      when others =>
         --  Invalid base64url signature or malformed token.
         return False;
   end Verify;

end Security.OAuth.JWT.ES256;
