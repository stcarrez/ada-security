-----------------------------------------------------------------------
--  security -- Security
--  Copyright (C) 2010, 2011, 2012, 2015, 2017, 2018, 2019 Stephane Carrez
--  Written by Stephane Carrez (Stephane.Carrez@gmail.com)
--  SPDX-License-Identifier: Apache-2.0
-----------------------------------------------------------------------

private with Util.Encoders;

--  = Security =
--  The `Security` package provides a security framework that allows
--  an application to use OAuth 2.0 or OpenID Connect security frameworks.  This security
--  framework was first developed within the Ada Server Faces project.
--  It was moved to a separate project so that it can easily be used with AWS.
--  This package defines abstractions that are close or similar to Java
--  security package.
--
--  The security framework uses the following abstractions:
--
--  * **Policy and policy manager**:
--    The `Policy` defines and implements the set of security rules that specify how to
--    protect the system or resources.  The `Policy_Manager` maintains the security policies.
--
--  * **Principal**:
--    The `Principal` is the entity that can be authenticated.  A principal is obtained
--    after successful authentication of a user or of a system through an authorization process.
--    The OAuth 2.0 or OpenID Connect authentication processes generate such security principal.
--
--  * **Permission**:
--    The `Permission` represents an access to a system or application resource.
--    A permission is checked by using the security policy manager.  The policy manager uses a
--    security controller to enforce the permission.
--
--  The `Security_Context` holds the contextual information that the security controller
--  can use to verify the permission.  The security context is associated with a principal and
--  a set of policy context.
--
--  == Overview ==
--  An application will create a security policy manager and register one or several security
--  policies (yellow).  The framework defines a simple role based security policy and an URL
--  security policy intended to provide security in web applications.  The security policy manager
--  reads some security policy configuration file which allows the security policies to configure
--  and create the security controllers.  These controllers will enforce the security according
--  to the application security rules.  All these components are built only once when
--  an application starts.
--
--  A user is authenticated through an authentication system which creates a `Principal`
--  instance that identifies the user (green).  The security framework provides two authentication
--  systems: OAuth 2.0 and OpenID Connect.
--
--  [images/ModelOverview.png]
--
--  When a permission must be enforced, a security context is created and linked to the
--  `Principal` instance (blue).  Additional security policy context can be added depending
--  on the application context.  To check the permission, the security policy manager is called
--  and it will ask a security controller to verify the permission.
--
--  The framework allows an application to plug its own security policy, its own policy context,
--  its own principal and authentication mechanism.
--
--  @include security-permissions.ads
--
--  == Principal ==
--  A principal is created by using either the [Security_Auth OAuth/OpenID Connect],
--  the [Security_OAuth OAuth] or another authentication mechanism.  The authentication produces
--  an object that must implement the `Principal` interface.  For example:
--
--    P : Security.Auth.Principal_Access := Security.Auth.Create_Principal (Auth);
--
--  or
--
--    P : Security.OAuth.Clients.Access_Token_Access := Security.OAuth.Clients.Create_Access_Token
--
--  The principal is then stored in a security context.
--
--  @include security-contexts.ads
--
package Security is

   --  ------------------------------
   --  Principal
   --  ------------------------------
   type Principal is limited interface;
   type Principal_Access is access all Principal'Class;

   --  Get the principal name.
   function Get_Name (From : in Principal) return String is abstract;

private

   --  Compare two strings in constant time to avoid timing attacks when
   --  comparing a signature, a MAC or a secret.  Visible to the child
   --  packages of `Security` (OAuth, JWT, Auth, ...).
   function Secure_Equal (A : in String; B : in String) return Boolean;

   function Log_Filter (Item : in String) return String;

   Log_Secret : Util.Encoders.Secret_Key (Length => 64);

end Security;
