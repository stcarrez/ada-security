-----------------------------------------------------------------------
--  security-jwks-tests - Tests for the JSON Web Key Set support
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Util.Tests;
package Security.JWKS.Tests is

   procedure Add_Tests (Suite : in Util.Tests.Access_Test_Suite);

   type Test is new Util.Tests.Test with null record;

   procedure Test_OpenID_Configuration (T : in out Test);

   procedure Test_Get_Key_Set (T : in out Test);

   procedure Test_Key_Manager (T : in out Test);

   procedure Test_Verify (T : in out Test);

end Security.JWKS.Tests;
