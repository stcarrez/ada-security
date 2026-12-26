-----------------------------------------------------------------------
--  security-auth-oauth-yahoo -- Yahoo! OAuth based authentication
--  Copyright (C) 2013, 2014, 2020 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with Util.Log.Loggers;
with Security.JWT;
package body Security.Auth.OAuth.Yahoo is

   use Util.Log;

   Log : constant Loggers.Logger := Util.Log.Loggers.Create ("Security.Auth.OAuth.Yahoo");

   --  ------------------------------
   --  Verify the OAuth access token and retrieve information about the user.
   --  ------------------------------
   overriding
   procedure Verify_Access_Token (Realm   : in Manager;
                                  Assoc   : in Association;
                                  Request : in Parameters'Class;
                                  Token   : in Security.OAuth.Clients.Access_Token_Access;
                                  Keys    : in out Security.JWKS.Key_Manager;
                                  Result  : in out Authentication) is
      pragma Unreferenced (Request);
   begin
      --  The token returned by Yahoo! must contain an id_token.
      if not (Token.all in Security.OAuth.Clients.OpenID_Token'Class) then
         Log.Warn ("Invalid token instance created: missing the id_token");
         Set_Result (Result, INVALID_SIGNATURE, "invalid access token returned");
         return;
      end if;

      --  The id_token is a JWT token that must be decoded and verified.
      --  See https://developer.yahoo.com/oauth2/guide/openid_connect/decode_id_token.html
      --  It contains information to identify the user.
      declare
         T : constant Security.OAuth.Clients.OpenID_Token_Access :=
           Security.OAuth.Clients.OpenID_Token'Class (Token.all)'Access;
         Info : Security.JWT.Token;
      begin
         --  Verify the id_token signature (when enabled in the key manager) and
         --  the expiration, issuer, audience and nonce claims.
         if not Verify_ID_Token (Security.Auth.OAuth.Manager (Realm), Keys,
                                 T.Get_Id_Token, Assoc, Info, Result)
         then
            return;
         end if;
         Result.Identity := Realm.Issuer;
         Append (Result.Identity, "/");
         Append (Result.Identity, Security.JWT.Get_Subject (Info));
         Result.Claimed_Id := Result.Identity;
         Result.First_Name := To_Unbounded_String (JWT.Get_Claim (Info, "name", ""));
         Result.Last_Name := To_Unbounded_String (JWT.Get_Claim (Info, "family_name", ""));
         Result.Gender := To_Unbounded_String (JWT.Get_Claim (Info, "gender", ""));
         Result.Nickname := To_Unbounded_String (JWT.Get_Claim (Info, "nickname", ""));
         Result.Full_Name := To_Unbounded_String (JWT.Get_Claim (Info, "name", ""));

         --  The email is optional and depends on the scope.
         Result.Email := To_Unbounded_String (JWT.Get_Claim (Info, "email", ""));
         Set_Result (Result, AUTHENTICATED, "authenticated");
      end;
   end Verify_Access_Token;

end Security.Auth.OAuth.Yahoo;
