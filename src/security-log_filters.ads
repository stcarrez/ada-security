-----------------------------------------------------------------------
--  security-log_filters -- Log filter for sensitive data
--  Copyright (C) 2026 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

with Util.Log.Filters;

private package Security.Log_Filters is
   new Util.Log.Filters (Transform => Security.Log_Filter);
