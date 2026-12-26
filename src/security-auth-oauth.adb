-----------------------------------------------------------------------
--  security-auth-oauth -- OAuth based authentication
--  Copyright (C) 2013, 2017, 2020 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with Ada.Calendar;

with Util.Log.Loggers;
package body Security.Auth.OAuth is

   Log : constant Util.Log.Loggers.Logger := Util.Log.Loggers.Create ("Security.Auth.OAuth");

   --  ------------------------------
   --  OAuth Manager
   --  ------------------------------
   --  The <b>Manager</b> provides the core operations for the OAuth authorization process.

   --  ------------------------------
   --  Initialize the authentication realm.
   --  ------------------------------
   overriding
   procedure Initialize (Realm     : in out Manager;
                         Params    : in Parameters'Class;
                         Provider  : in String) is
   begin
      Realm.App.Set_Application_Identifier (Params.Get_Parameter (Provider & ".client_id"));
      Realm.App.Set_Application_Secret (Params.Get_Parameter (Provider & ".secret"));
      Realm.App.Set_Application_Callback (Params.Get_Parameter (Provider & ".callback_url"));
      Realm.App.Set_Provider_URI (Params.Get_Parameter (Provider & ".request_url"));
      Realm.Realm := To_Unbounded_String (Params.Get_Parameter (Provider & ".realm"));
      Realm.Scope := To_Unbounded_String (Params.Get_Parameter (Provider & ".scope"));
      Realm.Issuer := To_Unbounded_String (Params.Get_Parameter (Provider & ".issuer"));
   end Initialize;

   --  ------------------------------
   --  Discover the authentication provider that must be used to authenticate the user.
   --  The <b>Name</b> can be an URL or an alias that identifies the provider.
   --  For OAuth 2.0 providers, the discovery step records the provider URL in the end point.
   --  ------------------------------
   overriding
   procedure Discover (Realm  : in out Manager;
                       Name   : in String;
                       Result : out End_Point) is
      pragma Unreferenced (Realm);
   begin
      Result.URL := To_Unbounded_String (Name);
   end Discover;

   --  ------------------------------
   --  Associate the application (relying party) with the authentication provider.
   --  The association can be cached.  For OAuth 2.0 providers, the association holds
   --  the state and nonce that are used to build the authentication URL.
   --  ------------------------------
   overriding
   procedure Associate (Realm  : in out Manager;
                        OP     : in End_Point;
                        Result : out Association) is
      pragma Unreferenced (Realm, OP);
   begin
      Result.Assoc_Handle := To_Unbounded_String (Security.OAuth.Clients.Create_Nonce (128));
      Result.Nonce := To_Unbounded_String (Security.OAuth.Clients.Create_Nonce (256));
   end Associate;

   --  ------------------------------
   --  Get the authentication URL to which the user must be redirected for authentication
   --  by the authentication server.
   --  ------------------------------
   overriding
   function Get_Authentication_URL (Realm : in Manager;
                                    OP    : in End_Point;
                                    Assoc : in Association) return String is
      Result : Unbounded_String := OP.URL;
      State  : constant String := Realm.App.Get_State (To_String (Assoc.Assoc_Handle));
      Params : constant String := Realm.App.Get_Auth_Params (State, To_String (Realm.Scope));
   begin
      if Index (Result, "?") > 0 then
         Append (Result, "&");
      else
         Append (Result, "?");
      end if;
      Append (Result, Params);
      Append (Result, "&");
      Append (Result, Security.OAuth.RESPONSE_TYPE);
      Append (Result, "=code");
      Append (Result, "&");
      Append (Result, Security.OAuth.NONCE_TOKEN);
      Append (Result, "=");
      Append (Result, Assoc.Nonce);

      Log.Debug ("Params = {0}", Params);
      return To_String (Result);
   end Get_Authentication_URL;

   --  ------------------------------
   --  Verify the authentication result
   --  ------------------------------
   overriding
   procedure Verify (Realm   : in out Manager;
                     Assoc   : in Association;
                     Request : in Parameters'Class;
                     Keys    : in out Security.JWKS.Key_Manager;
                     Result  : out Authentication) is
      State : constant String := Request.Get_Parameter (Security.OAuth.STATE);
      Code  : constant String := Request.Get_Parameter (Security.OAuth.CODE);
      Error : constant String := Request.Get_Parameter (Security.OAuth.ERROR_DESCRIPTION);
   begin
      if Error'Length /= 0 then
         Set_Result (Result, CANCEL, "Authentication refused: " & Error);
         return;
      end if;

      --  First, verify that the state parameter matches our internal state.
      if not Realm.App.Is_Valid_State (To_String (Assoc.Assoc_Handle), State) then
         Set_Result (Result, INVALID_SIGNATURE, "invalid OAuth state parameter");
         return;
      end if;

      --  Get the access token from the authorization code.
      declare
         use type Security.OAuth.Clients.Access_Token_Access;

         Acc : constant Security.OAuth.Clients.Access_Token_Access
           := Realm.App.Request_Access_Token (Code);
      begin
         if Acc = null then
            Set_Result (Result, INVALID_SIGNATURE, "cannot change the code to an access_token");
            return;
         end if;

         --  Last step, verify the access token and get the user identity.
         Manager'Class (Realm).Verify_Access_Token (Assoc, Request, Acc, Keys, Result);
      end;

   end Verify;

   --  ------------------------------
   --  Verify the `id_token` of an OpenID Connect provider.
   --  ------------------------------
   function Verify_ID_Token (Realm    : in Manager;
                            Keys     : in out Security.JWKS.Key_Manager;
                            ID_Token : in String;
                            Assoc    : in Association;
                            Info     : out Security.JWT.Token;
                            Result   : in out Authentication) return Boolean is
      use type Ada.Calendar.Time;
   begin
      begin
         Info := Security.JWT.Decode (ID_Token);
      exception
         when Security.JWT.Invalid_Token =>
            Set_Result (Result, INVALID_SIGNATURE, "invalid id_token");
            return False;
      end;

      --  The algorithm must be one we support: reject `none` and HMAC based ones.
      declare
         Alg : constant String := Security.JWT.Get_Header (Info, "alg");
      begin
         if Alg /= "RS256" and then Alg /= "ES256" and then Alg /= "EdDSA" then
            Set_Result (Result, INVALID_SIGNATURE, "unsupported id_token algorithm " & Alg);
            return False;
         end if;
      end;

      --  Verify the signature with the key manager when the verification is enabled.
      if Keys.Get_Verify_Signature then
         if not Security.JWKS.Verify (Keys, Info, To_String (Realm.Issuer)) then
            Set_Result (Result, INVALID_SIGNATURE, "invalid id_token signature");
            return False;
         end if;
      else
         Log.Warn ("The id_token signature verification is disabled");
      end if;

      --  Check the expiration and not-before dates.
      declare
         Now : constant Ada.Calendar.Time := Ada.Calendar.Clock;
      begin
         begin
            if Security.JWT.Get_Expiration (Info) < Now then
               Set_Result (Result, INVALID_SIGNATURE, "the id_token is expired");
               return False;
            end if;
            if Security.JWT.Get_Not_Before (Info) > Now then
               Set_Result (Result, INVALID_SIGNATURE, "the id_token is not yet valid");
               return False;
            end if;
         exception
            when Security.JWT.Invalid_Token =>
               Set_Result (Result, INVALID_SIGNATURE,
                           "the id_token has invalid dates");
               return False;
         end;
      end;

      --  Verify the issuer.
      if Security.JWT.Get_Issuer (Info) /= To_String (Realm.Issuer) then
         Set_Result (Result, INVALID_SIGNATURE,
                     "the id_token was not generated by the expected authority");
         return False;
      end if;

      --  Verify the audience.
      if not Security.JWT.Has_Audience (Info, Realm.App.Get_Application_Identifier) then
         Set_Result (Result, INVALID_SIGNATURE,
                     "the id_token was granted for another application");
         return False;
      end if;

      --  Verify the nonce.
      if Security.JWT.Get_Claim (Info, "nonce") /= To_String (Assoc.Nonce) then
         Set_Result (Result, INVALID_SIGNATURE,
                     "the id_token was not generated with the expected nonce");
         return False;
      end if;
      return True;
   end Verify_ID_Token;

end Security.Auth.OAuth;
