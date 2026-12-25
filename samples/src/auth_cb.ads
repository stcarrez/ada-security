-----------------------------------------------------------------------
--  auth_cb -- Authentication callback examples
--  Copyright (C) 2013 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with AWS.Response;
with AWS.Status;
with Util.Properties;
with Security.Auth;
with Security.JWKS;
package Auth_CB is

   --  Implement the first step of authentication: discover the authentication provider,
   --  create the authorization request and redirect the user to the authorization server.
   --  Some authorization data is saved in the session for the verify process.
   --  The authorization provider is defined according to the base URI which is configured
   --  by the <tt>Auth_Config</tt> properties.  The following names are recognized:
   --
   --    yahoo gitlab github facebook google-plus
   --
   --  Each authorization provider has its own set of configuration parameter which defines
   --  what implementation to use (OAuth 2.0 or OpenID Connect) and how to configure and
   --  connect to the server.

   function Get_Authorization (Request : in AWS.Status.Data) return AWS.Response.Data;

   --  Second step of authentication: verify the authorization response.  The authorization
   --  data saved in the session is extracted and checked against the response.  If it matches
   --  the response is verified to check if the authentication succeeded or not.
   --  The user is then redirected to the success page.
   function Verify_Authorization (Request : in AWS.Status.Data) return AWS.Response.Data;

   --  Display information about the current user.
   function User_Info (Request : in AWS.Status.Data) return AWS.Response.Data;

   type Auth_Config is new Util.Properties.Manager and Security.Auth.Parameters with null record;

   overriding
   function Get_Parameter (Params : in Auth_Config;
                           Name   : in String) return String;

   Config : Auth_Config;

   --  The key manager used to verify the `id_token` signatures of the OpenID
   --  Connect providers.  It is created by the application (never by the
   --  `Security.Auth.OAuth` package) and passed to the `Verify` operation.
   Keys : Security.JWKS.Key_Manager;

end Auth_CB;
