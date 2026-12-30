-----------------------------------------------------------------------
--  security-log_filter -- Emit sensitive data in logs
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

separate (Security)

function Log_Filter (Item : in String) return String is
begin
   return Item;
end Log_Filter;
