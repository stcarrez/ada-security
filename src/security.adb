-----------------------------------------------------------------------
--  security -- Security
--  Copyright (C) 2010, 2011, 2012, 2015, 2017, 2018, 2019, 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Interfaces;

package body Security is

   function Log_Filter (Item : in String) return String is separate;

   --  ------------------------------
   --  Compare two strings in constant time to avoid timing attacks when
   --  comparing a signature, a MAC or a secret.
   --  ------------------------------
   function Secure_Equal (A : in String; B : in String) return Boolean is
      use type Interfaces.Unsigned_8;
      Diff : Interfaces.Unsigned_8 := 0;
   begin
      if A'Length /= B'Length then
         return False;
      end if;
      for I in 0 .. A'Length - 1 loop
         Diff := Diff or (Interfaces.Unsigned_8 (Character'Pos (A (A'First + I)))
                            xor Interfaces.Unsigned_8 (Character'Pos (B (B'First + I))));
      end loop;
      return Diff = 0;
   end Secure_Equal;

end Security;
