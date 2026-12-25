-----------------------------------------------------------------------
--  security-jwks-discovery -- OpenID configuration discovery
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Util.Beans.Objects;

--  == OpenID configuration discovery ==
--  The `Security.JWKS.Discovery` package retrieves the OpenID configuration
--  document of an issuer as defined by RFC 8414 (section 4): the document is
--  published at `<issuer>/.well-known/openid-configuration` and advertises,
--  among others, the `jwks_uri` at which the issuer JSON Web Key Set is
--  published (see `Security.JWKS.Get_Key_Set`).
--
--    Manager  : Security.JWKS.Key_Manager;
--    Config   : constant Util.Beans.Objects.Object
--      := Security.JWKS.Discovery.Get_OpenID_Configuration
--           (Manager, "https://accounts.google.com");
--    JWKS_URI : constant String := Security.JWKS.Discovery.Get_JWKS_URI (Config);
--
--  The parsed document is an `Util.Beans.Objects.Object` tree that can be
--  navigated with dot-paths, for example with `Util.Beans.Objects.Paths`:
--
--    Paths.Get_String (Config, "jwks_uri", "")
--
--  The document is not cached: each call to `Get_OpenID_Configuration` performs
--  a new HTTP request.
package Security.JWKS.Discovery is

   --  Get the URI of the OpenID configuration document of the issuer:
   --  `<issuer>/.well-known/openid-configuration`.
   function Get_Configuration_URI (Issuer : in String) return String;

   --  Retrieve the OpenID configuration document (RFC 8414) of the issuer and
   --  parse it into an object tree, using the given key manager: its HTTP
   --  timeout is applied to the request (see `Security.JWKS.Set_Timeout`).
   --  Raises `Security.JWKS.Retrieve_Error` if the document cannot be
   --  retrieved or parsed.
   function Get_OpenID_Configuration (Keys   : in out Key_Manager;
                                      Issuer : in String) return Util.Beans.Objects.Object;

   --  Get the `jwks_uri` member of a parsed OpenID configuration document.
   function Get_JWKS_URI (Config : in Util.Beans.Objects.Object) return String;

end Security.JWKS.Discovery;
