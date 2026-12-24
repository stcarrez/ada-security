-----------------------------------------------------------------------
--  Security-oayth-jwt-tests - Unit tests for JSON Web Token
--  Copyright (C) 2013, 2015 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Ada.Calendar;
with Ada.Calendar.Formatting;
with Ada.Streams;

with Util.Encoders;
with Util.Encoders.RSA;
with Util.Encoders.Ed25519;
with Util.Encoders.ECDSA;
with Util.Strings;
with Util.Test_Caller;
with Security.JWT.HS256;
with Security.JWT.RS256;
with Security.JWT.EdDSA;
with Security.JWT.ES256;

package body Security.JWT.Tests is

   --  Decode a base64url string into bytes.  A fresh decoder must be created
   --  for each decode because the base64 decoder keeps its decoding state
   --  between calls.
   function B64_Decode (S : in String) return Ada.Streams.Stream_Element_Array is
      D : constant Util.Encoders.Decoder
        := Util.Encoders.Create (Util.Encoders.BASE_64_URL);
   begin
      return D.Decode_Binary (S);
   end B64_Decode;

   package Caller is new Util.Test_Caller (Test, "Security.JWT");

   --  A JWT token returned by Google+.
   K : constant String := "eyJhbGciOiJSUzI1NiIsImtpZCI6IjVmOTBlMWExMGE4YzgwZWJhZWNmYzM4NzBjZDl"
     & "lMGVhMGI3ZDVmZGMifQ.eyJpc3MiOiJhY2NvdW50cy5nb29nbGUuY29tIiwiYXRfaGFzaCI6Im9Ka19EYnFvb1"
     & "FVc0FhY3k2cnkxeHciLCJhdWQiOiI4NzI2NTU5OTQwMTQuYXBwcy5nb29nbGV1c2VyY29udGVudC5jb20iLCJz"
     & "dWIiOiIxMDgzNjA3MDMwOTk3MDg5Nzg4NzAiLCJlbWFpbF92ZXJpZmllZCI6InRydWUiLCJhenAiOiI4NzI2NT"
     & "U5OTQwMTQuYXBwcy5nb29nbGV1c2VyY29udGVudC5jb20iLCJlbWFpbCI6InN0ZXBoYW5lLmNhcnJlekBnbWFp"
     & "bC5jb20iLCJpYXQiOjEzNjg5NjgyMzMsImV4cCI6MTM2ODk3MjEzM30.UL1qp2wmleV-ED2A_hlqgDLIGgJB3f"
     & "_N7fiz1CgttJcwbmMVwhag3ox2WE9C1KwXhrjwT8eigZ0WkDys5WO1dYs2G1QbDZPnsYYMyHK9XpycaDMEKtVZ"
     & "C4C6DkB1SrBHbN0Tv6ExWpszzp1JEL8nZnHd3T_AA3paqONnkvQw_yo";

   --  The RSA test key modulus (N) as an hexadecimal string.
   RSA_N : constant String := "afaef1d8291e0e1329aae09c95fc4e034adb24cea2baa4ea7094dc5aecfb1389f0"
     & "8cb1fdd75df0df7f3a89dff204db6985b07cd75d2899a2ad7c587cb64ad6a7c245"
     & "cb9422a89c01781ec6a9d6fec7ffb9cda9ab74d448075d5832f22bff3a0210e399"
     & "ac65465ae1a79679e7da12845910ebce8bde7213340bd512890b1afb7678e6ff73"
     & "fb59615186f56864548f0f3e633c952d92488c004d4b92fa7600e2ec51239baba8"
     & "ba3eaff7283a7d945570195839b440673f78be9641f442f580b2ea63245435590e"
     & "31bd2bbe5535fe6753c0a7490bc095a1edc681edcb5961ae74f73f4c6495624aa1"
     & "aa4148e381cc050b64caa53431ad9ac1b6bac27158d8d7adad";

   --  The RSA test key private exponent (D) as an hexadecimal string.
   RSA_D : constant String := "1df17162e84f2912f70d1acf5578f54af65d377ec8998b36320e0d28aa2f78fb0f"
     & "b6cb377a979650617cf6b6e6a7114680f4bdb26f3c564335d275ba7bcf719a9230"
     & "172c9e63a2835597d9406556737c108d0f181c077a6756ef8b6f5f34570cb71833"
     & "bf005be76d8284d12e452ad6c7df6c717dc1622c07b8e48e0e31885dc7611e2d50"
     & "4f322320e40052c2f8fd712234b7a19eb3724453e23b48d0ad74299bedefac6781"
     & "bc2993238f22dffed7fa6c9a079ea4e941950278af8cd0e7fc8313f161fb6dd83f"
     & "afb101ecdd25078871452a5f85000cd2561ea89f43083e633ad668c14893e47ce0"
     & "876f52962467923e95cddb454aeb5da8b19e924edc2feaf879";

   --  Another RSA modulus used as a wrong key in the tests.
   OTHER_RSA_N : constant String := "bcba2fe1262ab67ce89b803fbe1fa18dc409f376d7dfbaa65c397225f201455a82"
     & "a873e0eba51813f233bc6ba768b68de062edb5ec1d045918a8f0b851190e2e1539"
     & "90367f53b8a764aaec9314d64ca0d0684adc5ad89c3d808fb4cd8906bb4a45899a"
     & "543bf72754352f1a4b683586c930845b9cf8bc4c0df670d265701f84a61f2f48d1"
     & "17926f53a9e0a7e33db4d538a4dcf1950715cc4e426d5b1187703ab167c910373b"
     & "cb049b2ea0d5e9116d9b531bd5afc81d98cc419b3389207082dba333a25f052ae1"
     & "34bbc59fc3896fc5c444329609662a1c15677939179287ae4917aad2385b880680"
     & "3f1cc8a79474151842bbbbeb8533c674300286c6f98b1fb039";

   --  A RS256 JWT signed with the RSA test key (reference vector verified with OpenSSL).
   K_RS256 : constant String := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlc"
     & "i5leGFtcGxlLmNvbSIsInN1YiI6IjEyMzQ1Njc4OTAiLCJhdWQiOiJteS1hcHAifQ."
     & "K_N1DC6KcAdnkzCOxNKEMDHzFfC8v01-8dGOmuok_EooysTM6fvDluCsl3H8aD8iSF"
     & "I4wSIMbQ5bbdKozOb-Sl3DEmM1MFDhqsHc1dZarhmRrb0HK6om5lmXd61Ku47zE4Np"
     & "Fy6jmsd5Gws5H0mZPdziAFKyyXQD-s3HZJSImu3fxZEd6tMSj1Uj4OnvEpOdovh2mm"
     & "nBEzGaSNGDPTK7UsXUMe-3slP1YlvumhxDIG-be-58gIMFUQsXk9dLaqS3r_U9y59g"
     & "s0pZAnK95oqTT1v9G2Q-3350isFt4BVOj1xyTRQVMraLJ5q4Buv6bRZLkIoSkb8pBS"
     & "a5guDk7jpKQg";

   --  An Ed25519 test key: the private seed and the public key in base64url.
   ED_SEED : constant String := "BFy8FlNzpDGoTQ0LvxrVgIGX0DR0htv263-Fj5et9cA";
   ED_PUB  : constant String := "VYvuPVprQsIqa2m_zMPd2JLGT5kKHc8d0rz8BRr4bhM";

   --  Another Ed25519 seed used as a wrong key in the tests (32 zero bytes).
   OTHER_ED_SEED : constant String := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

   --  An EdDSA JWT signed with the Ed25519 test key (reference vector verified
   --  with OpenSSL).
   K_EDDSA : constant String :=
     "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6IjEyMzQ1Njc4OTAiLCJhdWQiOiJteS1hcHAifQ."
     & "W8aj7frxmzqhPIKB9zLyO2uQ48p-ZR66-6XwUTO5wbMHNJCDeNFUkllZklOYPZPm6BaCrGr79UpZyC5Iz16UCQ";

   --  A P-256 (secp256r1) test key: the private scalar (d) and the public point
   --  (0x04 || x || y) in base64url.
   EC_D   : constant String := "m49rH-QNFyuqx9wFPflTFxzhbn12ahFmMDZH2hh1Vgc";
   EC_PUB : constant String :=
     "BI_hWOKGFIRESToq3Tr4ni7KelAI9gTgVd2ciVHgeyTC8TJzD7DI7He4R5PBYC0gdyAMHpqSEZvAWLtOTMRRSBs";

   --  Another P-256 scalar used as a wrong key in the tests (32 bytes of 0x01).
   OTHER_EC_D : constant String := "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

   --  An ES256 JWT signed with the P-256 test key (reference vector verified
   --  with OpenSSL).
   K_ES256 : constant String :=
     "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6IjEyMzQ1Njc4OTAiLCJhdWQiOiJteS1hcHAifQ."
     & "EU98k1z0dvJhra5jQzi9cACbw9PsO28xNKM7PFAzMLS8TklyHyrSKhL9C72IoL4HXhcHIc55QqmZXtzeCOCUag";

   procedure Test_Operation (T : in out Test) is
      R : Token;
   begin
      R := Decode (K);
      Util.Tests.Assert_Equals (T, Value, Get (R), "Extraction failed");
   end Test_Operation;

   procedure Test_Time_Operation (T : in out Test) is
      R : Token;
   begin
      R := Decode (K);
      Util.Tests.Assert_Equals (T, Value, Ada.Calendar.Formatting.Image (Get (R)),
                                "Extraction failed");
   end Test_Time_Operation;

   procedure Test_Get_Issuer is
     new Test_Operation (Get_Issuer, "accounts.google.com");
   procedure Test_Get_Audience is
     new Test_Operation (Get_Audience, "872655994014.apps.googleusercontent.com");
   procedure Test_Get_Subject is
     new Test_Operation (Get_Subject, "108360703099708978870");
   procedure Test_Get_Authorized_Presenters is
     new Test_Operation (Get_Authorized_Presenters, "872655994014.apps.googleusercontent.com");
   procedure Test_Get_Expiration is
     new Test_Time_Operation (Get_Expiration, "2013-05-19 14:02:13");
   procedure Test_Get_Issued_At is
     new Test_Time_Operation (Get_Issued_At, "2013-05-19 12:57:13");

   procedure Add_Tests (Suite : in Util.Tests.Access_Test_Suite) is
   begin
      Caller.Add_Test (Suite, "Test Security.JWT.Decode",
                       Test_Get_Issuer'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.Get_Issuer",
                       Test_Get_Issuer'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.Get_Audience",
                       Test_Get_Audience'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.Get_Subject",
                       Test_Get_Subject'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.Get_Authorized_Presenters",
                       Test_Get_Authorized_Presenters'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.Get_Expiration",
                       Test_Get_Expiration'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.Get_Authentication_Time",
                       Test_Get_Issued_At'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.Decode (error)",
                       Test_Decode_Error'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.Decode exception leaks",
                       Test_Decode_Exception_Leaks'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.HS256 Sign/Verify",
                       Test_HS256'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.RS256 Sign/Verify",
                       Test_RS256'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.EdDSA Sign/Verify",
                       Test_EdDSA'Access);
      Caller.Add_Test (Suite, "Test Security.JWT.ES256 Sign/Verify",
                       Test_ES256'Access);

   end Add_Tests;

   --  ------------------------------
   --  Test the HS256 Sign and Verify operations.
   --  ------------------------------
   procedure Test_HS256 (T : in out Test) is
      Secret : constant String := "a-very-secret-key";
      Wrong  : constant String := "another-secret";
      Tok    : Token;
   begin
      Set_Issuer (Tok, "https://issuer.example.com");
      Set_Subject (Tok, "1234567890");
      Set_Audience (Tok, "my-app");
      Set_Validity (Tok, 3600.0);

      --  Sign the token, decode the result and verify the signature.
      declare
         Signed  : constant String := HS256.Sign (Tok, Secret);
         Decoded : constant Token := Decode (Signed);
      begin
         T.Assert (HS256.Verify (Decoded, Secret),
                   "HS256 signature verification failed");
         T.Assert (not HS256.Verify (Decoded, Wrong),
                   "HS256 signature verified with a wrong secret");
         --  The token updated by Sign keeps the encoded content.
         T.Assert (HS256.Verify (Tok, Secret),
                   "HS256 verification on the signed token failed");
      end;

      --  A RS256 token must not be verified as a HS256 token.
      T.Assert (not HS256.Verify (Decode (K), Secret),
                "RS256 token was verified as HS256");

      --  A tampered signature must not verify.
      declare
         Signed : constant String := HS256.Sign (Tok, Secret);
         Pos    : constant Natural := Util.Strings.Rindex (Signed, '.');
         Bad    : String := Signed;
      begin
         --  Flip the first char of the signature part (the last char only
         --  carries padding bits of the base64url encoding).
         Bad (Pos + 1) := (if Bad (Pos + 1) = 'A' then 'B' else 'A');
         T.Assert (not HS256.Verify (Decode (Bad), Secret),
                   "Tampered signature was verified");
      end;

      --  A token with too many parts is rejected by Decode.
      begin
         declare
            R : constant Token := Decode (HS256.Sign (Tok, Secret) & ".extra");
            pragma Unreferenced (R);
         begin
            T.Fail ("Decode accepted a token with too many parts");
         end;
      exception
         when Invalid_Token =>
            null;
      end;
   end Test_HS256;

   --  ------------------------------
   --  Test the RS256 Sign and Verify operations.
   --  ------------------------------
   procedure Test_RS256 (T : in out Test) is
      Hex_Dec   : constant Util.Encoders.Decoder := Util.Encoders.Create ("hex");
      Pub       : constant Util.Encoders.RSA.Public_Key
        := Util.Encoders.RSA.Load_Public_Key (Hex_Dec.Decode_Binary (RSA_N),
                                             Hex_Dec.Decode_Binary ("010001"));
      Priv      : constant Util.Encoders.RSA.Private_Key
        := Util.Encoders.RSA.Load_Private_Key (Hex_Dec.Decode_Binary (RSA_N),
                                              Hex_Dec.Decode_Binary (RSA_D));
      Other_Pub : constant Util.Encoders.RSA.Public_Key
        := Util.Encoders.RSA.Load_Public_Key (Hex_Dec.Decode_Binary (OTHER_RSA_N),
                                             Hex_Dec.Decode_Binary ("010001"));
   begin
      --  Verify a RS256 token produced by a reference implementation (OpenSSL).
      declare
         Decoded : constant Token := Decode (K_RS256);
      begin
         Util.Tests.Assert_Equals (T, "RS256", Get_Header (Decoded, "alg"),
                                   "Invalid alg header");
         Util.Tests.Assert_Equals (T, "https://issuer.example.com", Get_Issuer (Decoded),
                                   "Invalid issuer");
         Util.Tests.Assert_Equals (T, "1234567890", Get_Subject (Decoded),
                                   "Invalid subject");
         T.Assert (RS256.Verify (Decoded, Pub), "RS256 reference token not verified");
         T.Assert (not RS256.Verify (Decoded, Other_Pub),
                   "RS256 reference token verified with a wrong key");
      end;

      --  Sign a token with the private key and verify it with the public key.
      declare
         Tok : Token;
      begin
         Set_Issuer (Tok, "https://issuer.example.com");
         Set_Subject (Tok, "1234567890");
         Set_Audience (Tok, "my-app");
         Set_Validity (Tok, 3600.0);
         --  The iat/exp claims are NumericDate values in seconds (RFC 7519).
         declare
            use type Ada.Calendar.Time;
            Now : constant Ada.Calendar.Time := Ada.Calendar.Clock;
         begin
            T.Assert (abs (Get_Expiration (Tok) - (Now + 3600.0)) < 2.0,
                      "Invalid expiration claim value");
            T.Assert (abs (Get_Issued_At (Tok) - Now) < 2.0,
                      "Invalid issued at claim value");
         end;
         declare
            Signed  : constant String := RS256.Sign (Tok, Priv);
            Decoded : constant Token := Decode (Signed);
         begin
            T.Assert (RS256.Verify (Decoded, Pub), "RS256 signature verification failed");
            T.Assert (not RS256.Verify (Decoded, Other_Pub),
                      "RS256 signature verified with a wrong key");
            --  The token updated by Sign keeps the encoded content.
            T.Assert (RS256.Verify (Tok, Pub),
                      "RS256 verification on the signed token failed");

            --  A HS256 token must not be verified as RS256.
            declare
               Hs : Token;
            begin
               Set_Issuer (Hs, "https://issuer.example.com");
               T.Assert (not RS256.Verify (Decode (HS256.Sign (Hs, "secret")), Pub),
                         "HS256 token was verified as RS256");
            end;

            --  A tampered signature must not verify.
            declare
               Pos : constant Natural := Util.Strings.Rindex (Signed, '.');
               Bad : String := Signed;
            begin
               --  Flip the first char of the signature part (the last char only
               --  carries padding bits of the base64url encoding).
               Bad (Pos + 1) := (if Bad (Pos + 1) = 'A' then 'B' else 'A');
               T.Assert (not RS256.Verify (Decode (Bad), Pub),
                         "Tampered signature was verified");
            end;
         end;
      end;
   end Test_RS256;

   --  ------------------------------
   --  Test the EdDSA Sign and Verify operations.
   --  ------------------------------
   procedure Test_EdDSA (T : in out Test) is
      Priv    : constant Util.Encoders.Ed25519.Private_Key
        := Util.Encoders.Ed25519.Load_Private_Key (B64_Decode (ED_SEED));
      Pub     : constant Util.Encoders.Ed25519.Public_Key
        := Util.Encoders.Ed25519.Load_Public_Key (B64_Decode (ED_PUB));
      Other   : constant Util.Encoders.Ed25519.Public_Key
        := Util.Encoders.Ed25519.Get_Public_Key
          (Util.Encoders.Ed25519.Load_Private_Key (B64_Decode (OTHER_ED_SEED)));
   begin
      --  Verify an EdDSA token produced by a reference implementation (OpenSSL).
      declare
         Decoded : constant Token := Decode (K_EDDSA);
      begin
         Util.Tests.Assert_Equals (T, "EdDSA", Get_Header (Decoded, "alg"),
                                   "Invalid alg header");
         Util.Tests.Assert_Equals (T, "https://issuer.example.com", Get_Issuer (Decoded),
                                   "Invalid issuer");
         T.Assert (EdDSA.Verify (Decoded, Pub), "EdDSA reference token not verified");
         T.Assert (not EdDSA.Verify (Decoded, Other),
                   "EdDSA reference token verified with a wrong key");
         --  An EdDSA token must not be verified as HS256.
         T.Assert (not HS256.Verify (Decoded, "secret"),
                   "EdDSA token was verified as HS256");
      end;

      --  Sign a token with the private key and verify it with the public key.
      declare
         Tok : Token;
      begin
         Set_Issuer (Tok, "https://issuer.example.com");
         Set_Subject (Tok, "1234567890");
         Set_Audience (Tok, "my-app");
         Set_Validity (Tok, 3600.0);
         declare
            Signed  : constant String := EdDSA.Sign (Tok, Priv);
            Decoded : constant Token := Decode (Signed);
         begin
            T.Assert (EdDSA.Verify (Decoded, Pub), "EdDSA signature verification failed");
            T.Assert (not EdDSA.Verify (Decoded, Other),
                      "EdDSA signature verified with a wrong key");
            --  The token updated by Sign keeps the encoded content.
            T.Assert (EdDSA.Verify (Tok, Pub),
                      "EdDSA verification on the signed token failed");

            --  A tampered signature must not verify.
            declare
               Pos : constant Natural := Util.Strings.Rindex (Signed, '.');
               Bad : String := Signed;
            begin
               --  Flip the first char of the signature part (the last char only
               --  carries padding bits of the base64url encoding).
               Bad (Pos + 1) := (if Bad (Pos + 1) = 'A' then 'B' else 'A');
               T.Assert (not EdDSA.Verify (Decode (Bad), Pub),
                         "Tampered signature was verified");
            end;
         end;
      end;
   end Test_EdDSA;

   --  ------------------------------
   --  Test the ES256 Sign and Verify operations.
   --  ------------------------------
   procedure Test_ES256 (T : in out Test) is
      Priv    : constant Util.Encoders.ECDSA.Private_Key
        := Util.Encoders.ECDSA.Load_Private_Key (B64_Decode (EC_D));
      Pub     : constant Util.Encoders.ECDSA.Public_Key
        := Util.Encoders.ECDSA.Load_Public_Key (B64_Decode (EC_PUB));
      Other   : constant Util.Encoders.ECDSA.Public_Key
        := Util.Encoders.ECDSA.Get_Public_Key
          (Util.Encoders.ECDSA.Load_Private_Key (B64_Decode (OTHER_EC_D)));
   begin
      --  Verify an ES256 token produced by a reference implementation (OpenSSL).
      declare
         Decoded : constant Token := Decode (K_ES256);
      begin
         Util.Tests.Assert_Equals (T, "ES256", Get_Header (Decoded, "alg"),
                                   "Invalid alg header");
         Util.Tests.Assert_Equals (T, "https://issuer.example.com", Get_Issuer (Decoded),
                                   "Invalid issuer");
         T.Assert (ES256.Verify (Decoded, Pub), "ES256 reference token not verified");
         T.Assert (not ES256.Verify (Decoded, Other),
                   "ES256 reference token verified with a wrong key");
         --  An ES256 token must not be verified as HS256.
         T.Assert (not HS256.Verify (Decoded, "secret"),
                   "ES256 token was verified as HS256");
      end;

      --  Sign a token with the private key and verify it with the public key.
      declare
         Tok : Token;
      begin
         Set_Issuer (Tok, "https://issuer.example.com");
         Set_Subject (Tok, "1234567890");
         Set_Audience (Tok, "my-app");
         Set_Validity (Tok, 3600.0);
         declare
            Signed  : constant String := ES256.Sign (Tok, Priv);
            Decoded : constant Token := Decode (Signed);
         begin
            --  The signature part is the raw 64-byte r || s form: 86 base64url chars.
            T.Assert (Util.Strings.Rindex (Signed, '.') = Signed'Last - 86,
                      "Invalid ES256 signature length");
            T.Assert (ES256.Verify (Decoded, Pub), "ES256 signature verification failed");
            T.Assert (not ES256.Verify (Decoded, Other),
                      "ES256 signature verified with a wrong key");
            --  The token updated by Sign keeps the encoded content.
            T.Assert (ES256.Verify (Tok, Pub),
                      "ES256 verification on the signed token failed");

            --  A tampered signature must not verify.
            declare
               Pos : constant Natural := Util.Strings.Rindex (Signed, '.');
               Bad : String := Signed;
            begin
               --  Flip the first char of the signature part (the last char only
               --  carries padding bits of the base64url encoding).
               Bad (Pos + 1) := (if Bad (Pos + 1) = 'A' then 'B' else 'A');
               T.Assert (not ES256.Verify (Decode (Bad), Pub),
                         "Tampered signature was verified");
            end;
         end;
      end;
   end Test_ES256;

   --  A JWT with a valid base64url/JSON header but invalid claims: the exp claim
   --  is not a number.
   K_BAD_EXP : constant String :=
     "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJleHAiOiJhYmMifQ.AAAA";

   --  A JWT without any exp claim.
   K_NO_EXP : constant String :=
     "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0In0.AAAA";

   --  ------------------------------
   --  Test Decode operation with errors.
   --  ------------------------------
   procedure Test_Decode_Error (T : in out Test) is
      K : constant String := "eyJhbxGciOiJSUzI1NiIsImtpZCI6IjVmOTBlMWExMGE4YzgwZWJhZWNmYzM4NzBjZDl"
        & "lMGVhMGI3ZDVmZGMifQ.eyJpc3xMiOiJhY2NvdW50cy5nb29nbGUuY29tIiwiYXRfaGFzaCI6Im9Ka19EYnFvb1"
        & "FVc0FhY3k2cnkxeHciLCJhdWQiOiI4NzI2NTU5OTQwMTQuYXBwcy5nb29nbGV1c2VyY29udGVudC5jb20iLCJz"
        & "dWIiOiIxMDgzNjA3MDMwOTk3MDg5Nzg4NzAiLCJlbWFpbF92ZXJpZmllZCI6InRydWUiLCJhenAiOiI4NzI2NT"
        & "U5OTQwMTQuYXBwcy5nb29nbGV1c2VyY29udGVudC5jb20iLCJlbWFpbCI6InN0ZXBoYW5lLmNhcnJlekBnbWFp"
        & "bC5jb20iLCJpYXQiOjEzNjg5NjgyMzMsImV4cCI6MTM2ODk3MjEzM30.UL1qp2wmleV-ED2A_hlqgDLIGgJB3f"
        & "_N7fiz1CgttJcwbmMVwhag3ox2WE9C1KwXhrjwT8eigZ0WkDys5WO1dYs2G1QbDZPnsYYMyHK9XpycaDMEKtVZ"
        & "C4C6DkB1SrBHbN0Tv6ExWpszzp1JEL8nZnHd3T_AA3paqONnkvQw_yx";
      R : Token;
      pragma Unreferenced (R);
   begin
      R := Decode (K);
      T.Fail ("No exception raised");
      T.Assert (False, "Bad");

   exception
      when Invalid_Token =>
         null;
   end Test_Decode_Error;

   --  ------------------------------
   --  Test that Decode raises Invalid_Token (and not another exception) on
   --  malformed base64url parts, and that the claim getters raise Invalid_Token
   --  on missing or non-numeric claims.
   --  ------------------------------
   procedure Test_Decode_Exception_Leaks (T : in out Test) is
      procedure Check_Invalid (Content : in String);

      procedure Check_Invalid (Content : in String) is
         R : Token;
         pragma Unreferenced (R);
      begin
         R := Decode (Content);
         T.Fail ("Decode did not raise Invalid_Token");
      exception
         when Invalid_Token =>
            null;
         when others =>
            T.Fail ("Decode raised another exception instead of Invalid_Token");
      end Check_Invalid;
   begin
      --  Invalid base64url characters in the parts.
      Check_Invalid ("!!!.@@@.###");
      --  Valid base64url but invalid JSON content.
      Check_Invalid ("aGVhZA.cG9w.c2ln");
      --  Non-numeric exp claim: Get_Expiration must raise Invalid_Token.
      --  (the call is made in the statement part because a block's handlers do
      --  not cover exceptions raised while elaborating its declarative part)
      declare
         R : constant Token := Decode (K_BAD_EXP);
         E : Ada.Calendar.Time;
         pragma Unreferenced (E);
      begin
         E := Get_Expiration (R);
         T.Fail ("Get_Expiration did not raise on a non-numeric exp claim");
      exception
         when Invalid_Token =>
            null;
         when others =>
            T.Fail ("Get_Expiration raised another exception instead of Invalid_Token");
      end;
      --  Missing exp claim: Get_Expiration must raise Invalid_Token.
      declare
         R : constant Token := Decode (K_NO_EXP);
         E : Ada.Calendar.Time;
         pragma Unreferenced (E);
      begin
         E := Get_Expiration (R);
         T.Fail ("Get_Expiration did not raise on a missing exp claim");
      exception
         when Invalid_Token =>
            null;
         when others =>
            T.Fail ("Get_Expiration raised another exception instead of Invalid_Token");
      end;
   end Test_Decode_Exception_Leaks;

end Security.JWT.Tests;
