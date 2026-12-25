Version 1.7.0  - Under development
  - Add JWT support in `Security.JWT` with HS256, RS256, EdDSA and ES256 signatures
    (`Sign`/`Verify`).
  - Add `Security.JWKS` package to retrieve the OpenID configuration (RFC 8414,
    `Security.JWKS.Discovery.Get_OpenID_Configuration`) and the JSON Web Key Set
    (RFC 7517, `Security.JWKS.Get_Key_Set`) published by an issuer.  The
    `Security.JWKS.Key_Manager` type caches the key sets (no global variable),
    with load/save of the cache in a file, a configurable HTTP timeout
    (`Set_Timeout`) and a signature verification enable flag
    (`Set_Verify_Signature`).  `Security.JWKS.Verify` verifies a JWT signature
    with a key set (RS256, ES256, EdDSA).
  - The OpenID Connect providers (Google+, Yahoo!) now verify the `id_token`
    signature (and the `exp`/`nbf` claims) in `Security.Auth.Verify` when a
    `Security.JWKS.Key_Manager` is passed and the verification is enabled.
  - Remove the OpenID 2.0 support (`Security.Auth.OpenID`, `PROVIDER_OPENID`).
    Use the OAuth 2.0 / OpenID Connect providers instead (Facebook, Google+, Yahoo!,
    GitHub).

Version 1.6.0  - Jun 2026
  - Fix #11: Ada.Calendar.Conversions.To_Struct_Timespec is deprecated
  - Add JWT HS256 support.

Version 1.5.1  - Aug 2024
  - Cleanup build environment to drop configure

Version 1.5.0   - Jul 2023
  - Add Create function for API key grant types

Version 1.4.1   - Aug 2022
  - Fix Alire GNAT project to build in debug mode
  - Fix Security.Random that generates shorter random string

Version 1.4.0   - Dec 2020
  - Add support to authenticate with Gitlab and GitHub
  - Update Yahoo! authenticate to use OpenId connect
  - Update the AWS demo to add Gitlab and Github

Version 1.3.1   - Nov 2020
  - Fix AWS example

Version 1.3.0   - May 2020
  - Add support to extend the authenticate manager and allow to
    use custom authentication through the Set_Default_Factory operation.

Version 1.2.1   - Dec 2019
  - Cleanup the build process

Version 1.2.0   - Jul 2018
  - OAuth 2.0 server implementation (RFC 6749)
  - Improvement of the role based security policy

Version 1.1.2   - Dec 2015
  - Improvement of configure and installation process with gprinstall (if available)

Version 1.1.1   - Jul 2014
  - Fix minor configuration issue with GNAT 2014

Version 1.1     - Mar 2014
  - New authentication framework that supports OpenID, OpenID Connect, OAuth, Facebook login
  - AWS demo for a Google, Yahoo!, Facebook, Google+ authentication
  - Support to extract JSON Web Token (JWT)
  - Support for the creation of Debian packages

Version 1.0     - Jan 2013
  - OpenID implementation based on Ada Server Faces
  - OAuth 2.0 client implementation
  - Security policy core implementation
