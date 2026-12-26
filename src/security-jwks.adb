-----------------------------------------------------------------------
--  security-jwks -- JSON Web Key Set (JWKS) support
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------
with Ada.Characters.Handling;
with Ada.Directories;
with Ada.Exceptions;
with Ada.Streams;
with Ada.Strings.Fixed;

with Util.Dates;
with Util.Encoders;
with Util.Encoders.ECDSA;
with Util.Encoders.Ed25519;
with Util.Encoders.RSA;
with Util.Files;
with Util.Http.Clients;
with Util.Log.Loggers;
with Util.Serialize.IO;
with Util.Serialize.IO.JSON;

with Security.JWT.EdDSA;
with Security.JWT.ES256;
with Security.JWT.RS256;
with Security.JWKS.Discovery;
package body Security.JWKS is

   Log : constant Util.Log.Loggers.Logger := Util.Log.Loggers.Create ("Security.JWKS");

   use type Util.Dates.Nanosecond_Type;

   function B64URL_Decode (S : in String) return Ada.Streams.Stream_Element_Array;
   function Escape_JSON (S : in String) return String;
   function From_Unix_Seconds (V : in Long_Long_Integer) return Ada.Calendar.Time;
   function To_Unix_Seconds (T : in Ada.Calendar.Time) return Long_Long_Integer;
   function Get_Max_Age (Header : in String) return Duration;

   --  Default cache duration when the server does not send a Cache-Control header.
   DEFAULT_MAX_AGE : constant Duration := 3600.0;

   --  Minimum delay between two refreshes of the same key set (key rotation).
   REFRESH_INTERVAL : constant Duration := 60.0;

   --  ------------------------------
   --  Get the key type (`kty`).
   --  ------------------------------
   function Get_Key_Type (From : in Key) return String is
   begin
      return To_String (From.Key_Type);
   end Get_Key_Type;

   --  ------------------------------
   --  Get the public key use (`use`).
   --  ------------------------------
   function Get_Key_Use (From : in Key) return String is
   begin
      return To_String (From.Key_Use);
   end Get_Key_Use;

   --  ------------------------------
   --  Get the algorithm (`alg`) the key is intended for.
   --  ------------------------------
   function Get_Algorithm (From : in Key) return String is
   begin
      return To_String (From.Alg);
   end Get_Algorithm;

   --  ------------------------------
   --  Get the key identifier (`kid`).
   --  ------------------------------
   function Get_Key_ID (From : in Key) return String is
   begin
      return To_String (From.Key_ID);
   end Get_Key_ID;

   --  ------------------------------
   --  Get the curve name (`crv`).
   --  ------------------------------
   function Get_Curve (From : in Key) return String is
   begin
      return To_String (From.Curve);
   end Get_Curve;

   --  ------------------------------
   --  Get the RSA modulus (`n`).
   --  ------------------------------
   function Get_Modulus (From : in Key) return String is
   begin
      return To_String (From.N);
   end Get_Modulus;

   --  ------------------------------
   --  Get the RSA exponent (`e`).
   --  ------------------------------
   function Get_Exponent (From : in Key) return String is
   begin
      return To_String (From.E);
   end Get_Exponent;

   --  ------------------------------
   --  Get the x coordinate (`x`).
   --  ------------------------------
   function Get_X (From : in Key) return String is
   begin
      return To_String (From.X);
   end Get_X;

   --  ------------------------------
   --  Get the y coordinate (`y`).
   --  ------------------------------
   function Get_Y (From : in Key) return String is
   begin
      return To_String (From.Y);
   end Get_Y;

   --  ------------------------------
   --  Get the URI from which the key set was retrieved.
   --  ------------------------------
   function Get_URI (From : in Key_Set) return String is
   begin
      return To_String (From.URI);
   end Get_URI;

   --  ------------------------------
   --  Get the number of keys in the set.
   --  ------------------------------
   function Length (From : in Key_Set) return Natural is
   begin
      return Natural (From.Keys.Length);
   end Length;

   --  ------------------------------
   --  Get the key at the given index.
   --  ------------------------------
   function Get_Key (From : in Key_Set; Index : in Positive) return Key is
   begin
      return From.Keys.Element (Index);
   end Get_Key;

   --  ------------------------------
   --  Find a key by its key identifier and optionally the algorithm.
   --  ------------------------------
   function Find_Key (From   : in Key_Set;
                      Key_ID : in String;
                      Alg    : in String := "") return Natural is
   begin
      for I in 1 .. Natural (From.Keys.Length) loop
         declare
            K : constant Key := From.Keys.Element (I);
         begin
            if Get_Key_ID (K) = Key_ID
              and then (Alg'Length = 0 or else Get_Algorithm (K) = Alg)
            then
               return I;
            end if;
         end;
      end loop;
      return 0;
   end Find_Key;

   --  ------------------------------
   --  Get the `max-age` directive of a `Cache-Control` header value.
   --  ------------------------------
   function Get_Max_Age (Header : in String) return Duration is
      Tag   : constant String := "max-age=";
      Lower : String := Header;
      Pos   : Natural;
   begin
      for I in Lower'Range loop
         Lower (I) := Ada.Characters.Handling.To_Lower (Lower (I));
      end loop;
      Pos := Ada.Strings.Fixed.Index (Lower, Tag);
      if Pos = 0 then
         return DEFAULT_MAX_AGE;
      end if;
      declare
         First : constant Natural := Pos + Tag'Length;
         Last  : Natural := First;
      begin
         while Last <= Lower'Last and then Lower (Last) in '0' .. '9' loop
            Last := Last + 1;
         end loop;
         if Last = First then
            return DEFAULT_MAX_AGE;
         end if;
         return Duration'Value (Lower (First .. Last - 1));
      end;
   end Get_Max_Age;

   --  ------------------------------
   --  Convert a time to Unix epoch seconds.
   --  ------------------------------
   function To_Unix_Seconds (T : in Ada.Calendar.Time) return Long_Long_Integer is
   begin
      return Long_Long_Integer (Util.Dates.To_Nanoseconds (T) / 1_000_000_000);
   end To_Unix_Seconds;

   --  ------------------------------
   --  Convert Unix epoch seconds to a time.
   --  ------------------------------
   function From_Unix_Seconds (V : in Long_Long_Integer) return Ada.Calendar.Time is
   begin
      return Util.Dates.To_Ada_Time (Util.Dates.Nanosecond_Type (V) * 1_000_000_000);
   end From_Unix_Seconds;

   --  ------------------------------
   --  Escape a string for inclusion in a JSON string literal.
   --  ------------------------------
   function Escape_JSON (S : in String) return String is
      Result : Unbounded_String;
   begin
      for C of S loop
         case C is
            when '"' | '\' =>
               Append (Result, '\');
               Append (Result, C);
            when others =>
               Append (Result, C);
         end case;
      end loop;
      return To_String (Result);
   end Escape_JSON;

   --  ------------------------------
   --  Set the timeout used by the HTTP client when the key manager retrieves
   --  a document.
   --  ------------------------------
   procedure Set_Timeout (Keys    : in out Key_Manager;
                          Timeout : in Duration) is
   begin
      Keys.Timeout := Timeout;
   end Set_Timeout;

   --  ------------------------------
   --  Get the timeout used by the HTTP client when the key manager retrieves
   --  a document.
   --  ------------------------------
   function Get_Timeout (Keys : in Key_Manager) return Duration is
   begin
      return Keys.Timeout;
   end Get_Timeout;

   --  ------------------------------
   --  Enable or disable the JWT signature verification.
   --  ------------------------------
   procedure Set_Verify_Signature (Keys    : in out Key_Manager;
                                   Enabled : in Boolean) is
   begin
      Keys.Verify_Signature := Enabled;
   end Set_Verify_Signature;

   --  ------------------------------
   --  Returns True when the JWT signature verification is enabled.
   --  ------------------------------
   function Get_Verify_Signature (Keys : in Key_Manager) return Boolean is
   begin
      return Keys.Verify_Signature;
   end Get_Verify_Signature;

   --  ------------------------------
   --  Decode a base64url JWK member into a byte array.
   --  ------------------------------
   function B64URL_Decode (S : in String) return Ada.Streams.Stream_Element_Array is
      Dec : constant Util.Encoders.Decoder := Util.Encoders.Create (Util.Encoders.BASE_64_URL);
   begin
      return Dec.Decode_Binary (S);
   end B64URL_Decode;

   --  ------------------------------
   --  Verify the signature of the JWT token with the keys of the key set.
   --  ------------------------------
   function Verify (From : in Security.JWT.Token;
                    Keys : in Key_Set) return Boolean is
      use type Ada.Streams.Stream_Element_Offset;

      Alg : constant String := Security.JWT.Get_Header (From, "alg");
      Kid : constant String := Security.JWT.Get_Header (From, "kid");
      Pos : constant Natural := Find_Key (Keys, Kid, Alg);
   begin
      if Pos = 0 then
         return False;
      end if;
      declare
         K : constant Key := Get_Key (Keys, Pos);
      begin
         if Alg = "RS256" and then Get_Key_Type (K) = "RSA" then
            declare
               Pub : constant Util.Encoders.RSA.Public_Key
                 := Util.Encoders.RSA.Load_Public_Key (B64URL_Decode (Get_Modulus (K)),
                                                        B64URL_Decode (Get_Exponent (K)));
            begin
               return Security.JWT.RS256.Verify (From, Pub);
            end;
         elsif Alg = "ES256" and then Get_Key_Type (K) = "EC"
           and then Get_Curve (K) = "P-256"
         then
            declare
               X     : constant Ada.Streams.Stream_Element_Array := B64URL_Decode (Get_X (K));
               Y     : constant Ada.Streams.Stream_Element_Array := B64URL_Decode (Get_Y (K));
               Point : Ada.Streams.Stream_Element_Array (1 .. 1 + X'Length + Y'Length);
               Pub   : Util.Encoders.ECDSA.Public_Key;
            begin
               Point (1) := 16#04#;
               Point (2 .. 1 + X'Length) := X;
               Point (2 + X'Length .. Point'Last) := Y;
               Pub := Util.Encoders.ECDSA.Load_Public_Key (Point);
               return Security.JWT.ES256.Verify (From, Pub);
            end;
         elsif Alg = "EdDSA" and then Get_Key_Type (K) = "OKP"
           and then Get_Curve (K) = "Ed25519"
         then
            declare
               Pub : constant Util.Encoders.Ed25519.Public_Key
                 := Util.Encoders.Ed25519.Load_Public_Key (B64URL_Decode (Get_X (K)));
            begin
               return Security.JWT.EdDSA.Verify (From, Pub);
            end;
         else
            return False;
         end if;
      end;
   exception
      when Util.Encoders.Encoding_Error =>
         return False;
   end Verify;

   --  ------------------------------
   --  Retrieve the issuer keys with the key manager and verify the id_token.
   --  ------------------------------
   function Verify (Keys   : in out Key_Manager;
                    From   : in Security.JWT.Token;
                    Issuer : in String) return Boolean is
      Alg : constant String := Security.JWT.Get_Header (From, "alg");
   begin
      if Alg /= "RS256" and then Alg /= "ES256" and then Alg /= "EdDSA" then
         Log.Warn ("Unsupported id_token algorithm {0}", Alg);
         return False;
      end if;
      declare
         Issuer_URI : constant String :=
           (if Ada.Strings.Fixed.Index (Issuer, "://") > 0 then Issuer
            else "https://" & Issuer);
         JWKS_URI   : String (1 .. 512);
         Len        : Natural;
         Set        : Key_Set;
         Pos        : Natural;
      begin
         declare
            Config : constant Util.Beans.Objects.Object
              := Security.JWKS.Discovery.Get_OpenID_Configuration (Keys, Issuer_URI);
         begin
            declare
               URI : constant String := Security.JWKS.Discovery.Get_JWKS_URI (Config);
            begin
               if URI'Length = 0 or else URI'Length > JWKS_URI'Length then
                  return False;
               end if;
               JWKS_URI (1 .. URI'Length) := URI;
               Len := URI'Length;
            end;
         end;
         Set := Get_Key_Set (Keys, JWKS_URI (1 .. Len));
         Pos := Find_Key (Set, Security.JWT.Get_Header (From, "kid"), Alg);
         if Pos = 0 then
            --  Unknown kid: allow one rate-limited refresh (key rotation).
            declare
               Allowed : Boolean;
            begin
               Keys.Cache.Check_Refresh (JWKS_URI (1 .. Len), Allowed);
               if Allowed then
                  Set := Get_Key_Set (Keys, JWKS_URI (1 .. Len));
                  Pos := Find_Key (Set, Security.JWT.Get_Header (From, "kid"), Alg);
               end if;
            end;
         end if;
         if Pos = 0 then
            return False;
         end if;
         return Verify (From, Set);
      end;
   exception
      when Retrieve_Error =>
         Log.Warn ("Cannot retrieve the issuer keys of {0}", Issuer);
         return False;
   end Verify;

   --  ------------------------------
   --  Retrieve the JSON document from the URI with the HTTP client configured
   --  with the key manager timeout, and parse it into an object tree.
   --  ------------------------------
   procedure Get_JSON (Keys     : in out Key_Manager;
                       URI      : in String;
                       Root     : out Util.Beans.Objects.Object;
                       Document : out Unbounded_String;
                       Max_Age  : out Duration) is
      Client   : Util.Http.Clients.Client;
      Response : Util.Http.Clients.Response;
   begin
      Client.Set_Timeout (Timeout => Keys.Timeout);
      Log.Info ("GET {0}", URI);
      Client.Get (URL => URI, Reply => Response);
      if Response.Get_Status /= Util.Http.SC_OK then
         Log.Warn ("Cannot GET {0}: status is {1}",
                   URI, Natural'Image (Response.Get_Status));
         raise Retrieve_Error with "Cannot retrieve " & URI;
      end if;
      Document := To_Unbounded_String (Response.Get_Body);
      Max_Age  := Get_Max_Age (Response.Get_Header ("Cache-Control"));
      begin
         Util.Serialize.IO.JSON.Parse (Response.Get_Body, Root);
      exception
         when Util.Serialize.IO.Parse_Error =>
            Log.Warn ("Invalid JSON content from {0}", URI);
            raise Retrieve_Error with "Invalid JSON content from " & URI;
      end;
   end Get_JSON;

   --  ------------------------------
   --  Parse a JWKS document (object tree) into a key set.
   --  ------------------------------
   function Parse_Key_Set (Doc      : in Util.Beans.Objects.Object;
                           JWKS_URI : in String) return Key_Set is
      use Util.Beans.Objects;

      Keys   : constant Util.Beans.Objects.Object := Get_Value (Doc, "keys");
      Result : Key_Set;
   begin
      Result.URI := To_Unbounded_String (JWKS_URI);
      for I in 1 .. Get_Count (Keys) loop
         declare
            K_Obj : constant Util.Beans.Objects.Object := Get_Value (Keys, I);
            K     : Key;
         begin
            K.Key_Type := To_Unbounded_String (Get_String (K_Obj, "kty", ""));
            K.Key_Use  := To_Unbounded_String (Get_String (K_Obj, "use", ""));
            K.Alg      := To_Unbounded_String (Get_String (K_Obj, "alg", ""));
            K.Key_ID   := To_Unbounded_String (Get_String (K_Obj, "kid", ""));
            K.Curve    := To_Unbounded_String (Get_String (K_Obj, "crv", ""));
            K.N        := To_Unbounded_String (Get_String (K_Obj, "n", ""));
            K.E        := To_Unbounded_String (Get_String (K_Obj, "e", ""));
            K.X        := To_Unbounded_String (Get_String (K_Obj, "x", ""));
            K.Y        := To_Unbounded_String (Get_String (K_Obj, "y", ""));
            Result.Keys.Append (K);
         end;
      end loop;
      return Result;
   end Parse_Key_Set;

   --  ------------------------------
   --  Retrieve the JWKS document from the given `jwks_uri` and parse the keys.
   --  ------------------------------
   function Get_Key_Set (JWKS_URI : in String) return Key_Set is
      Manager : Key_Manager;
   begin
      return Get_Key_Set (Manager, JWKS_URI);
   end Get_Key_Set;

   --  ------------------------------
   --  Get the key set for the given `jwks_uri`, using the cache of the key manager.
   --  ------------------------------
   function Get_Key_Set (Keys     : in out Key_Manager;
                         JWKS_URI : in String) return Key_Set is
      use type Ada.Calendar.Time;

      Set   : Key_Set;
      Found : Boolean;
   begin
      Keys.Cache.Get (JWKS_URI, Set, Found);
      if Found then
         return Set;
      end if;

      --  Not cached (or expired): fetch the URI outside of the cache lock.
      --  Several requests may fetch the same URI at the same time.
      declare
         Root     : Util.Beans.Objects.Object;
         Document : Unbounded_String;
         Max_Age  : Duration;
      begin
         Keys.Get_JSON (JWKS_URI, Root, Document, Max_Age);
         Set := Parse_Key_Set (Root, JWKS_URI);
         Keys.Cache.Store (JWKS_URI, Set, To_String (Document),
                           Ada.Calendar.Clock + Max_Age);
         return Set;
      end;
   end Get_Key_Set;

   --  ------------------------------
   --  Load the cached key sets from the given file.
   --  ------------------------------
   procedure Load (Keys : in out Key_Manager;
                   Path : in String) is
      use Util.Beans.Objects;

      Content : Unbounded_String;
      Root    : Util.Beans.Objects.Object;
   begin
      if not Ada.Directories.Exists (Path) then
         return;
      end if;
      begin
         Util.Files.Read_File (Path => Path, Into => Content, Max_Size => 10_000_000);
      exception
         when E : others =>
            Log.Warn ("Cannot read the JWKS cache file {0}: {1}",
                      Path, Ada.Exceptions.Exception_Message (E));
            return;
      end;
      begin
         Util.Serialize.IO.JSON.Parse (To_String (Content), Root);
      exception
         when Util.Serialize.IO.Parse_Error =>
            Log.Warn ("Invalid JSON in the JWKS cache file {0}", Path);
            return;
      end;
      declare
         Entries : constant Util.Beans.Objects.Object := Get_Value (Root, "entries");
         Now     : constant Long_Long_Integer := To_Unix_Seconds (Ada.Calendar.Clock);
      begin
         for I in 1 .. Get_Count (Entries) loop
            declare
               E       : constant Util.Beans.Objects.Object := Get_Value (Entries, I);
               URI     : constant String := Get_String (E, "uri", "");
               Exp_Obj : constant Util.Beans.Objects.Object := Get_Value (E, "expires");
               Doc     : constant Util.Beans.Objects.Object := Get_Value (E, "jwks");
            begin
               --  The expiration is an absolute Unix timestamp: skip expired entries.
               if URI'Length > 0 and then not Is_Null (Exp_Obj) and then not Is_Null (Doc)
                 and then To_Long_Long_Integer (Exp_Obj) > Now
               then
                  Keys.Cache.Store (URI, Parse_Key_Set (Doc, URI),
                                    Util.Serialize.IO.JSON.To_JSON (Doc),
                                    From_Unix_Seconds (To_Long_Long_Integer (Exp_Obj)));
               end if;
            end;
         end loop;
      end;
   end Load;

   --  ------------------------------
   --  Save the cached (non expired) key sets into the given file.
   --  ------------------------------
   procedure Save (Keys : in out Key_Manager;
                   Path : in String) is
      use type Ada.Calendar.Time;

      Entries : Entry_Vectors.Vector;
      Now     : constant Ada.Calendar.Time := Ada.Calendar.Clock;
      Buffer  : Unbounded_String;
      First   : Boolean := True;
   begin
      --  Take a snapshot of the cache (the file I/O is done outside of the lock).
      Keys.Cache.Get_Entries (Entries);
      Append (Buffer, "{""version"":1,""entries"":[");
      for I in 1 .. Natural (Entries.Length) loop
         declare
            E : constant Cache_Entry := Entries.Element (I);
         begin
            if E.Expires > Now then
               if not First then
                  Append (Buffer, ",");
               end if;
               First := False;
               Append (Buffer, "{""uri"":""" & Escape_JSON (Get_URI (E.Set))
                       & """,""expires"":"
                       & Long_Long_Integer'Image (To_Unix_Seconds (E.Expires))
                       & ",""jwks"":" & To_String (E.Document) & "}");
            end if;
         end;
      end loop;
      Append (Buffer, "]}");

      --  Atomic write: write a temporary file then rename it.
      declare
         Tmp : constant String := Path & ".tmp";
      begin
         Util.Files.Write_File (Path => Tmp, Content => To_String (Buffer));
         Ada.Directories.Rename (Tmp, Path);
      exception
         when E : others =>
            Log.Warn ("Cannot save the JWKS cache file {0}: {1}",
                      Path, Ada.Exceptions.Exception_Message (E));
      end;
   end Save;

   protected body Key_Cache is

      --  ------------------------------
      --  Get the cached key set for the URI.
      --  ------------------------------
      procedure Get (JWKS_URI : in String;
                     Set      : out Key_Set;
                     Found    : out Boolean) is
         use type Ada.Calendar.Time;

         Pos : constant Cache_Map.Cursor := Entries.Find (JWKS_URI);
      begin
         if Cache_Map.Has_Element (Pos)
           and then Cache_Map.Element (Pos).Expires > Ada.Calendar.Clock
         then
            Set   := Cache_Map.Element (Pos).Set;
            Found := True;
         else
            Set   := (URI => To_Unbounded_String (""), Keys => Key_Vectors.Empty_Vector);
            Found := False;
         end if;
      end Get;

      --  ------------------------------
      --  Store a key set in the cache, keeping the entry with the latest
      --  expiration date.
      --  ------------------------------
      procedure Store (JWKS_URI : in String;
                       Set      : in Key_Set;
                       Document : in String;
                       Expires  : in Ada.Calendar.Time) is
         use type Ada.Calendar.Time;

         Pos : constant Cache_Map.Cursor := Entries.Find (JWKS_URI);
      begin
         if Cache_Map.Has_Element (Pos) then
            if Cache_Map.Element (Pos).Expires >= Expires then
               return;
            end if;
            declare
               E : Cache_Entry := Cache_Map.Element (Pos);
            begin
               E.Set      := Set;
               E.Document := To_Unbounded_String (Document);
               E.Expires  := Expires;
               Entries.Replace_Element (Pos, E);
            end;
         else
            Entries.Insert (JWKS_URI,
                            (Set          => Set,
                             Document     => To_Unbounded_String (Document),
                             Expires      => Expires,
                             Last_Refresh => Ada.Calendar.Clock - 31_536_000.0));
         end if;
      end Store;

      --  ------------------------------
      --  Rate limited check for a key set refresh.
      --  ------------------------------
      procedure Check_Refresh (JWKS_URI : in String;
                               Allowed  : out Boolean) is
         use type Ada.Calendar.Time;

         Now : constant Ada.Calendar.Time := Ada.Calendar.Clock;
         Pos : constant Cache_Map.Cursor := Entries.Find (JWKS_URI);
      begin
         if Cache_Map.Has_Element (Pos)
           and then Now - Cache_Map.Element (Pos).Last_Refresh < REFRESH_INTERVAL
         then
            Allowed := False;
         else
            Allowed := True;
            if Cache_Map.Has_Element (Pos) then
               declare
                  E : Cache_Entry := Cache_Map.Element (Pos);
               begin
                  E.Last_Refresh := Now;
                  Entries.Replace_Element (Pos, E);
               end;
            end if;
         end if;
      end Check_Refresh;

      --  ------------------------------
      --  Get a snapshot of all the cache entries.
      --  ------------------------------
      procedure Get_Entries (Into : in out Entry_Vectors.Vector) is
      begin
         Into.Clear;
         for C in Entries.Iterate loop
            Into.Append (Cache_Map.Element (C));
         end loop;
      end Get_Entries;

   end Key_Cache;

end Security.JWKS;
