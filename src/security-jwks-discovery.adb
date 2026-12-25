-----------------------------------------------------------------------
--  security-jwks-discovery -- OpenID configuration discovery
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Ada.Strings.Unbounded;

with Util.Beans.Objects.Paths;
package body Security.JWKS.Discovery is

   --  ------------------------------
   --  Get the URI of the OpenID configuration document of the issuer.
   --  ------------------------------
   function Get_Configuration_URI (Issuer : in String) return String is
   begin
      if Issuer'Length > 0 and then Issuer (Issuer'Last) = '/' then
         return Issuer & ".well-known/openid-configuration";
      else
         return Issuer & "/.well-known/openid-configuration";
      end if;
   end Get_Configuration_URI;

   --  ------------------------------
   --  Retrieve the OpenID configuration document of the issuer and parse it.
   --  ------------------------------
   function Get_OpenID_Configuration (Keys   : in out Key_Manager;
                                      Issuer : in String) return Util.Beans.Objects.Object is
      Result   : Util.Beans.Objects.Object;
      Document : Ada.Strings.Unbounded.Unbounded_String;
      Max_Age  : Duration;
   begin
      Keys.Get_JSON (Get_Configuration_URI (Issuer), Result, Document, Max_Age);
      pragma Unreferenced (Document, Max_Age);
      return Result;
   end Get_OpenID_Configuration;

   --  ------------------------------
   --  Get the `jwks_uri` member of a parsed OpenID configuration document.
   --  ------------------------------
   function Get_JWKS_URI (Config : in Util.Beans.Objects.Object) return String is
   begin
      return Util.Beans.Objects.Paths.Get_String (Config, "jwks_uri", "");
   end Get_JWKS_URI;

end Security.JWKS.Discovery;
