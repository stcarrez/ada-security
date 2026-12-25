-----------------------------------------------------------------------
--  security-jwks-tests - Tests for the JSON Web Key Set support
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Ada.Directories;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;

with Util.Beans.Objects;
with Util.Files;
with Util.Beans.Objects.Paths;
with Util.Http.Clients.Mockups;
with Util.Test_Caller;

with Security.JWKS.Discovery;
package body Security.JWKS.Tests is

   package Caller is new Util.Test_Caller (Test, "Security.JWKS");

   procedure Add_Tests (Suite : in Util.Tests.Access_Test_Suite) is
   begin
      Caller.Add_Test (Suite, "Test Security.JWKS.Discovery.OpenID_Configuration",
                       Test_OpenID_Configuration'Access);
      Caller.Add_Test (Suite, "Test Security.JWKS.Get_Key_Set",
                       Test_Get_Key_Set'Access);
      Caller.Add_Test (Suite, "Test Security.JWKS.Key_Manager",
                       Test_Key_Manager'Access);
   end Add_Tests;

   --  ------------------------------
   --  Test the retrieval of the OpenID configuration document (RFC 8414).
   --  ------------------------------
   procedure Test_OpenID_Configuration (T : in out Test) is
      Path : constant String := Util.Tests.Get_Path ("regtests/files/jwks/");
   begin
      Util.Tests.Assert_Equals
        (T, "https://accounts.google.com/.well-known/openid-configuration",
         Security.JWKS.Discovery.Get_Configuration_URI ("https://accounts.google.com"),
         "Invalid configuration URI");
      Util.Tests.Assert_Equals
        (T, "https://accounts.google.com/.well-known/openid-configuration",
         Security.JWKS.Discovery.Get_Configuration_URI ("https://accounts.google.com/"),
         "Invalid configuration URI with trailing slash");

      Util.Http.Clients.Mockups.Register;
      Util.Http.Clients.Mockups.Set_File (Path & "openid-configuration.json");
      declare
         Manager : Security.JWKS.Key_Manager;
         Config  : constant Util.Beans.Objects.Object
           := Security.JWKS.Discovery.Get_OpenID_Configuration
             (Manager, "https://accounts.google.com");
      begin
         --  The key manager records the HTTP timeout.
         T.Assert (Security.JWKS.Get_Timeout (Manager) = Security.JWKS.DEFAULT_TIMEOUT,
                   "Invalid default timeout");
         Security.JWKS.Set_Timeout (Manager, 5.0);
         T.Assert (Security.JWKS.Get_Timeout (Manager) = 5.0,
                   "Invalid timeout after Set_Timeout");

         Util.Tests.Assert_Equals
           (T, "https://accounts.google.com",
            Util.Beans.Objects.Paths.Get_String (Config, "issuer", ""), "Invalid issuer");
         Util.Tests.Assert_Equals
           (T, "RS256",
            Util.Beans.Objects.Paths.Get_String
              (Config, "id_token_signing_alg_values_supported.0", ""),
            "Invalid dot-path on array element");
         Util.Tests.Assert_Equals
           (T, "https://accounts.google.com/oauth2/v3/certs",
            Security.JWKS.Discovery.Get_JWKS_URI (Config), "Invalid jwks_uri");
      end;
   end Test_OpenID_Configuration;

   --  ------------------------------
   --  Test the retrieval and the parsing of a JWKS document (RFC 7517).
   --  ------------------------------
   procedure Test_Get_Key_Set (T : in out Test) is
      Path : constant String := Util.Tests.Get_Path ("regtests/files/jwks/");
      URI  : constant String := "https://accounts.google.com/oauth2/v3/certs";
   begin
      Util.Http.Clients.Mockups.Register;
      Util.Http.Clients.Mockups.Set_File (Path & "jwks.json");
      declare
         Set : constant Security.JWKS.Key_Set := Security.JWKS.Get_Key_Set (URI);
         K   : Security.JWKS.Key;
      begin
         Util.Tests.Assert_Equals (T, URI, Security.JWKS.Get_URI (Set), "Invalid key set URI");
         Util.Tests.Assert_Equals (T, 3, Security.JWKS.Length (Set), "Invalid key count");

         K := Security.JWKS.Get_Key (Set, 1);
         Util.Tests.Assert_Equals (T, "RSA", Security.JWKS.Get_Key_Type (K), "Invalid kty");
         Util.Tests.Assert_Equals (T, "sig", Security.JWKS.Get_Key_Use (K), "Invalid use");
         Util.Tests.Assert_Equals (T, "RS256", Security.JWKS.Get_Algorithm (K), "Invalid alg");
         Util.Tests.Assert_Equals (T, "rsa-key-1", Security.JWKS.Get_Key_ID (K), "Invalid kid");
         Util.Tests.Assert_Equals (T, "AQAB", Security.JWKS.Get_Exponent (K), "Invalid e");
         T.Assert (Security.JWKS.Get_Modulus (K)'Length > 0, "Missing RSA modulus");

         K := Security.JWKS.Get_Key (Set, 2);
         Util.Tests.Assert_Equals (T, "EC", Security.JWKS.Get_Key_Type (K), "Invalid kty");
         Util.Tests.Assert_Equals (T, "P-256", Security.JWKS.Get_Curve (K), "Invalid crv");
         Util.Tests.Assert_Equals (T, "ec-key-1", Security.JWKS.Get_Key_ID (K), "Invalid kid");
         T.Assert (Security.JWKS.Get_X (K)'Length > 0, "Missing EC x coordinate");
         T.Assert (Security.JWKS.Get_Y (K)'Length > 0, "Missing EC y coordinate");

         K := Security.JWKS.Get_Key (Set, 3);
         Util.Tests.Assert_Equals (T, "OKP", Security.JWKS.Get_Key_Type (K), "Invalid kty");
         Util.Tests.Assert_Equals (T, "Ed25519", Security.JWKS.Get_Curve (K), "Invalid crv");
         Util.Tests.Assert_Equals (T, "EdDSA", Security.JWKS.Get_Algorithm (K), "Invalid alg");

         Util.Tests.Assert_Equals (T, 1, Security.JWKS.Find_Key (Set, "rsa-key-1"), "kid not found");
         Util.Tests.Assert_Equals (T, 2, Security.JWKS.Find_Key (Set, "ec-key-1", "ES256"),
                                   "kid+alg not found");
         Util.Tests.Assert_Equals (T, 0, Security.JWKS.Find_Key (Set, "ec-key-1", "RS256"),
                                   "wrong alg must not match");
         Util.Tests.Assert_Equals (T, 0, Security.JWKS.Find_Key (Set, "unknown"), "unknown kid");
      end;
   end Test_Get_Key_Set;

   --  ------------------------------
   --  Test the key manager cache: cache hit, save and load.
   --  ------------------------------
   procedure Test_Key_Manager (T : in out Test) is
      Path       : constant String := Util.Tests.Get_Path ("regtests/files/jwks/");
      URI        : constant String := "https://accounts.google.com/oauth2/v3/certs";
      Cache_File : constant String := "jwks-cache-test.json";
      Manager    : Security.JWKS.Key_Manager;
   begin
      Util.Http.Clients.Mockups.Register;
      Security.JWKS.Set_Timeout (Manager, 30.0);
      T.Assert (Security.JWKS.Get_Timeout (Manager) = 30.0, "Invalid timeout");

      --  First call: the JWKS document is fetched (3 keys).
      Util.Http.Clients.Mockups.Set_File (Path & "jwks.json");
      declare
         Set : constant Security.JWKS.Key_Set := Security.JWKS.Get_Key_Set (Manager, URI);
      begin
         Util.Tests.Assert_Equals (T, 3, Security.JWKS.Length (Set), "Invalid key count");
      end;

      --  Second call: another document is registered but the cached key set
      --  must be returned (still 3 keys).
      Util.Http.Clients.Mockups.Set_File (Path & "jwks2.json");
      declare
         Set : constant Security.JWKS.Key_Set := Security.JWKS.Get_Key_Set (Manager, URI);
      begin
         Util.Tests.Assert_Equals (T, 3, Security.JWKS.Length (Set), "Cache was not used");
         Util.Tests.Assert_Equals (T, 2, Security.JWKS.Find_Key (Set, "ec-key-1"),
                                   "Cached key not found");
      end;

      --  Save the cache and load it into a second key manager: the key set
      --  must be available without any HTTP fetch (jwks2.json has only 1 key).
      Security.JWKS.Save (Manager, Cache_File);

      --  The cache file must contain an absolute expiration timestamp.
      declare
         Content : Ada.Strings.Unbounded.Unbounded_String;
      begin
         Util.Files.Read_File (Cache_File, Content, 1_000_000);
         T.Assert (Ada.Strings.Fixed.Index (Ada.Strings.Unbounded.To_String (Content),
                                            """expires""") > 0,
                   "Cache file must contain an absolute expires timestamp");
      end;
      declare
         Manager2 : Security.JWKS.Key_Manager;
      begin
         Security.JWKS.Load (Manager2, Cache_File);
         declare
            Set : constant Security.JWKS.Key_Set := Security.JWKS.Get_Key_Set (Manager2, URI);
         begin
            Util.Tests.Assert_Equals (T, 3, Security.JWKS.Length (Set), "Saved cache not loaded");
            Util.Tests.Assert_Equals (T, 2, Security.JWKS.Find_Key (Set, "ec-key-1"),
                                      "Loaded key not found");
         end;
      end;
      Ada.Directories.Delete_File (Cache_File);

      --  Loading a missing file must not raise.
      declare
         Manager3 : Security.JWKS.Key_Manager;
      begin
         Security.JWKS.Load (Manager3, "jwks-cache-does-not-exist.json");
      end;
   end Test_Key_Manager;

end Security.JWKS.Tests;
