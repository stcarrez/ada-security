-----------------------------------------------------------------------
--  security-random -- Random numbers for nonce, secret keys, token generation
--  Copyright (C) 2017, 2022, 2023, 2025, 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Util.Encoders.Random;

package body Security.Random is

   --  ------------------------------
   --  Initialize the random generator.
   --  ------------------------------
   overriding
   procedure Initialize (Gen : in out Generator) is
   begin
      --  Reseed the secure generator with a fresh ChaCha20 key and nonce.
      Gen.Rand.Reseed;
   end Initialize;

   --  ------------------------------
   --  Fill the array with random numbers.
   --  ------------------------------
   procedure Generate (Gen  : in out Generator;
                       Into : out Ada.Streams.Stream_Element_Array) is
   begin
      Gen.Rand.Generate (Into);
   end Generate;

   procedure Generate (Gen  : in out Generator;
                       Into : out String) is
   begin
      Util.Encoders.Random.Generate (Gen => Gen.Rand, Into => Into);
   end Generate;

   --  ------------------------------
   --  Generate a random sequence of bits and convert the result
   --  into a string in base64url.
   --  ------------------------------
   function Generate (Gen  : in out Generator'Class;
                      Bits : in Positive) return String is
   begin
      return Util.Encoders.Random.Generate (Gen => Gen.Rand, Bits => Bits);
   end Generate;

   --  ------------------------------
   --  Generate a random sequence of bits, convert the result
   --  into a string in base64url and append it to the buffer.
   --  ------------------------------
   procedure Generate (Gen  : in out Generator'Class;
                       Bits : in Positive;
                       Into : in out Ada.Strings.Unbounded.Unbounded_String) is
   begin
      Util.Encoders.Random.Generate (Gen  => Gen.Rand,
                                     Bits => Bits,
                                     Into => Into);
   end Generate;

end Security.Random;
