-----------------------------------------------------------------------
--  security-auth-oauth -- OAuth based authentication
--  Copyright (C) 2013, 2020 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with Security.JWT;
with Security.JWKS;
with Security.OAuth.Clients;
private package Security.Auth.OAuth is

   --  ------------------------------
   --  OAuth Manager
   --  ------------------------------
   --  The <b>Manager</b> provides the core operations for the OAuth authorization process.
   type Manager is abstract new Security.Auth.Manager with private;

   --  Initialize the authentication realm.
   overriding
   procedure Initialize (Realm     : in out Manager;
                         Params    : in Parameters'Class;
                         Provider  : in String);

   --  Discover the authentication provider that must be used to authenticate the user.
   --  The <b>Name</b> can be an URL or an alias that identifies the provider.
   --  A cached provider can be returned.  For OAuth 2.0 providers, the discovery step
   --  records the provider URL in the end point.
   overriding
   procedure Discover (Realm  : in out Manager;
                       Name   : in String;
                       Result : out End_Point);

   --  Associate the application (relying party) with the authentication provider.
   --  The association can be cached.  For OAuth 2.0 providers, the association holds
   --  the state and nonce that are used to build the authentication URL.
   overriding
   procedure Associate (Realm  : in out Manager;
                        OP     : in End_Point;
                        Result : out Association);

   --  Get the authentication URL to which the user must be redirected for authentication
   --  by the authentication server.
   overriding
   function Get_Authentication_URL (Realm : in Manager;
                                    OP    : in End_Point;
                                    Assoc : in Association) return String;

   --  Verify the authentication result.  The <b>Keys</b> key manager is passed
   --  by the caller and used to verify the `id_token` signature of the OpenID
   --  Connect providers when the verification is enabled (see
   --  `Security.JWKS.Set_Verify_Signature`).
   overriding
   procedure Verify (Realm   : in out Manager;
                     Assoc   : in Association;
                     Request : in Parameters'Class;
                     Keys    : in out Security.JWKS.Key_Manager;
                     Result  : out Authentication);

   --  Verify the OAuth access token and retrieve information about the user.
   procedure Verify_Access_Token (Realm   : in Manager;
                                  Assoc   : in Association;
                                  Request : in Parameters'Class;
                                  Token   : in Security.OAuth.Clients.Access_Token_Access;
                                  Keys    : in out Security.JWKS.Key_Manager;
                                  Result  : in out Authentication) is abstract;

private

   type Manager is abstract new Security.Auth.Manager with record
      Return_To : Unbounded_String;
      Realm     : Unbounded_String;
      Scope     : Unbounded_String;
      Issuer    : Unbounded_String;
      App       : Security.OAuth.Clients.Application;
   end record;

   --  Verify the `id_token` of an OpenID Connect provider: check the algorithm
   --  allow-list (always), verify the signature with the key manager when the
   --  verification is enabled, and validate the expiration dates, the issuer,
   --  the audience and the nonce claims.
   --  Returns True and the decoded token when the `id_token` is valid; otherwise
   --  sets the authentication result and returns False.
   function Verify_ID_Token (Realm    : in Manager;
                            Keys     : in out Security.JWKS.Key_Manager;
                            ID_Token : in String;
                            Assoc    : in Association;
                            Info     : out Security.JWT.Token;
                            Result   : in out Authentication) return Boolean;

end Security.Auth.OAuth;
