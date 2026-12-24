-----------------------------------------------------------------------
--  Security-oayth-jwt-tests - Unit tests for JSON Web Token
--  Copyright (C) 2013 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with Util.Tests;

package Security.JWT.Tests is

   procedure Add_Tests (Suite : in Util.Tests.Access_Test_Suite);

   type Test is new Util.Tests.Test with null record;

   --  Test Decode operation with errors.
   procedure Test_Decode_Error (T : in out Test);

   --  Test that Decode and the claim getters raise Invalid_Token and no other
   --  exception on malformed input.
   procedure Test_Decode_Exception_Leaks (T : in out Test);

   --  Test the HS256 Sign and Verify operations.
   procedure Test_HS256 (T : in out Test);

   --  Test the RS256 Sign and Verify operations.
   procedure Test_RS256 (T : in out Test);

   --  Test the EdDSA Sign and Verify operations.
   procedure Test_EdDSA (T : in out Test);

   --  Test the ES256 Sign and Verify operations.
   procedure Test_ES256 (T : in out Test);

   generic
      with function Get (From : in Token) return String;
      Value : String;
   procedure Test_Operation (T : in out Test);

   generic
      with function Get (From : in Token) return Ada.Calendar.Time;
      Value : String;
   procedure Test_Time_Operation (T : in out Test);

end Security.JWT.Tests;
