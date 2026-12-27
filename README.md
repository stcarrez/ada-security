# Ada Security Library

[![Alire](https://img.shields.io/endpoint?url=https://alire.ada.dev/badges/security.json)](https://alire.ada.dev/crates/security)
[![Ada 2012](https://img.shields.io/badge/2012-inside-green?logo=ada&logoColor=white&logoSize=auto)](https://adaic.org/ada-resources/standards/ada12)
[![Build Status](https://img.shields.io/endpoint?url=https://porion.vacs.fr/porion/api/v1/projects/ada-security/badges/build.json)](https://porion.vacs.fr/porion/projects/view/ada-security/summary)
[![Test Status](https://img.shields.io/endpoint?url=https://porion.vacs.fr/porion/api/v1/projects/ada-security/badges/tests.json)](https://porion.vacs.fr/porion/projects/view/ada-securit/xunits)
[![Coverage](https://img.shields.io/endpoint?url=https://porion.vacs.fr/porion/api/v1/projects/ada-security/badges/coverage.json)](https://porion.vacs.fr/porion/projects/view/ada-security/summary)
[![Documentation Status](https://readthedocs.org/projects/ada-security/badge/?version=latest)](https://ada-security.readthedocs.io/en/latest/?badge=latest)
[![Download](https://img.shields.io/badge/download-1.5.1-brightgreen.svg)](http://download.vacs.fr/ada-security/ada-security-1.5.1.tar.gz)
[![License](https://img.shields.io/badge/license-APACHE2-blue.svg)](LICENSE)
[![GitLab](https://img.shields.io/badge/repo-GitLab-6C488A.svg)](https://gitlab.com/stcarrez/ada-security)
[![Commits](https://img.shields.io/github/commits-since/stcarrez/ada-security/1.5.1.svg)](Commits)

Ada Security provides a security framework which allows applications to define
and enforce security policies. This framework allows users to authenticate by using
[OAuth 2.0](https://oauth.net/2/) and [OpenID Connect](https://openid.net/connect/) protocols.
It allows a web application to integrate easily with Yahoo!, Gitlab, Github, Facebook and
Google+ authentication systems.
The Ada05 library includes:

* An OAuth 2.0 client authentication,
* An OpenID Connect authentication framework,
* An OAuth 2.0 server authentication framework,
* A JSON Web Token (JWT) support with HS256, RS256, EdDSA and ES256 signatures,
* A policy based security framework to protect the resources

![Ada Security Overview](https://github.com/stcarrez/ada-security/wiki/images/AdaSecurity.jpg)

The Ada Security library is used by the
[Ada Web Application](https://gitlab.com/stcarrez/ada-awa)
and the [OpenAPI Ada library](https://github.com/stcarrez/swagger-ada)
to provide authentication and access control to users within the web applications.

## JSON Web Token

The `Security.JWT` package decodes and encodes JSON Web Tokens
([RFC 7519](https://tools.ietf.org/html/rfc7519)) and provides accessors for the
registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `auth_time`, `jti`, `azp`)
as well as any custom claim.  Signature algorithms are provided by child packages;
verification always runs on the exact received token bytes and checks that the `alg`
header matches the expected algorithm before checking the signature:

* `Security.JWT.HS256`: HMAC-SHA-256 with a shared secret,
* `Security.JWT.RS256`: RSA RSASSA-PKCS1-v1_5 with SHA-256,
* `Security.JWT.EdDSA`: Ed25519 ([RFC 8037](https://tools.ietf.org/html/rfc8037)),
* `Security.JWT.ES256`: ECDSA over P-256 with SHA-256 (raw `r || s` JWS form).

```ada
declare
   Token : constant Security.JWT.Token := Security.JWT.Decode (Jwt_Token);
begin
   if Security.JWT.RS256.Verify (Token, Public_Key) then
      --  The signature is valid.
   end if;
end;
```

## Version 1.7.0  - Under development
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

## Version 1.6.0  - Jun 2026
  - Fix #11: Ada.Calendar.Conversions.To_Struct_Timespec is deprecated
  - Add JWT HS256 support.

[List all versions](https://gitlab.com/stcarrez/ada-security/blob/master/NEWS.md)

## Using with Alire

If you are using [Alire](https://alire.ada.dev/) in your project, run the following command
within your [Alire](https://alire.ada.dev/) project to use the library:

```
alr with security
```

## Using without Alire

If you don't have [Alire](https://alire.ada.dev/) or want to build and install the library
on a specific place, run a `setup` command to configure the build as well as installation
directory.
For a detailed description on how you can configure, build and install the library
refer to the [Installation](https://ada-security.readthedocs.io/en/latest/Installation/) guide.
Otherwise, you can easily configure and build the library with the steps described below.

The `HAVE_ALIRE` configuration allows you to disable the build with [Alire](https://alire.ada.dev/):

```
make setup BUILD=debug PREFIX=/build/install HAVE_ALIRE=no
```

Since this build method does not verify that all dependencies are met, make sure that you
have already built and install the following components and they are available to `gprbuild`
through `ADA_PROJECT_PATH` if needed:

* [Ada Utility Library](https://gitlab.com/stcarrez/ada-util/)

Then build, run the unit tests and install by using:

```
make
make test
make install
```

To use the installed libraries, make sure your `ADA_PROJECT_PATH` contains the directory
where you installed the libraries (configured by the `PREFIX=<path>` option in the setup phase).
The installed GNAT projects are the same as those used when using [Alire](https://alire.ada.dev/).


## Running the tests

The unit tests are built and executed with:

```
make test
```

## Samples

The package provides a simple AWS server that illustrates the OAuth 2.0 and OpenID Connect
authentication.  Because OAuth2 relies exclusively on HTTPS, you must use an AWS
server that has the SSL support.  Build it as follows:

```
cd samples
alr build
```

Before launching the demo server, you must update the 'samples.properties' file
and change the lines that contain PUT-HERE-YOUR-FACEBOOK-xxx with your client ID
and client secrets.  This change
is required by the OAuth and OpenID Connect framework only.
Then, run the server:
```
   bin/auth_demo
```
and redirect your browser to:
```
   http://localhost:8080/atlas/login.html
```
# Documentation

The Ada Security sources as well as a wiki documentation is provided on:

- [Ada Security Programmer's Guide](https://ada-security.readthedocs.io/en/latest/)
- [Overview](https://gitlab.com/stcarrez/ada-security/wiki)
- [Security Overview](https://gitlab.com/stcarrez/ada-security/wiki/Security)


# Other Documentation

The OAuth literature is quite complete on the Internet and there are several good tutorials and
documentation.
- [Facebook Login](https://developers.facebook.com/docs/facebook-login/manually-build-a-login-flow)
- [Using OAuth 2.0 to Access Google APIs](https://developers.google.com/identity/protocols/OAuth2)
- [Yahoo OAuth 2.0 Guide](https://developer.yahoo.com/oauth2/guide/)
- [Salesforce OAuth 2.0 Guide](https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/intro_understanding_authentication.htm)
(this is a good guide if you want to learn)

# References

- [RFC 6749: The OAuth 2.0 Authorization Framework](https://tools.ietf.org/html/rfc6749)
- [RFC 6750: The OAuth 2.0 Authorization Framework: Bearer Token Usage](https://tools.ietf.org/html/rfc6750)
- [RFC 6819: OAuth 2.0 Threat Model and Security Considerations](https://tools.ietf.org/html/rfc6819)
- [RFC 7515: JSON Web Signature (JWS)](https://tools.ietf.org/html/rfc7515)
- [RFC 7518: JSON Web Algorithms (JWA)](https://tools.ietf.org/html/rfc7518)
- [RFC 7519: JSON Web Token (JWT)](https://tools.ietf.org/html/rfc7519)
- [RFC 8037: CFRG Elliptic Curve Diffie-Hellman and Signatures in JSON Object Notation](https://tools.ietf.org/html/rfc8037)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)

# Sites Using Ada Security

* [Java 2 Ada](https://blog.vacs.fr/)
* [Ada France](https://www.ada-france.org/adafr/index.html)
* [Atlas](https://demo.vacs.fr/atlas/index.html)
* [Jason Project Manager](https://vdo.vacs.fr/vdo/index.html)
* [Porion Build Manager](https://porion.vacs.fr/porion/index.html)
* [Twinlife Development](https://dev.twin.life/index.html)
