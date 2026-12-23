# Introduction

Ada Security provides a security framework which allows applications to define
and enforce security policies. This framework allows users to authenticate by using
[OpenID Authentication 2.0](http://openid.net/specs/openid-authentication-2_0.html)
as well as [OAuth 2.0](http://oauth.net/2/) protocol.
It allows a web application to integrate easily with Yahoo!, Facebook and
Google+ authentication systems.
The Ada05 library includes:

  * An OpenID client authentication,
  * An OAuth 2.0 client authentication,
  * An OpenID Connect authentication framework,
  * An OAuth 2.0 server authentication framework,
  * A JSON Web Token (JWT) support with HS256, RS256, EdDSA and ES256 signatures,
  * A policy based security framework to protect the resources

![Ada Security Overview](https://github.com/stcarrez/ada-security/wiki/images/AdaSecurity.jpg)

## JSON Web Token

The `Security.JWT` package decodes and encodes JSON Web Tokens
([RFC 7519](https://tools.ietf.org/html/rfc7519)) and provides accessors for the
registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `auth_time`, `jti`, `azp`)
as well as any custom claim.  The signature algorithms are provided by child packages
which verify the signature on the exact received token bytes and check that the `alg`
header matches the expected algorithm:

* `Security.JWT.HS256`: HMAC-SHA-256 with a shared secret,
* `Security.JWT.RS256`: RSA RSASSA-PKCS1-v1_5 with SHA-256,
* `Security.JWT.EdDSA`: Ed25519 ([RFC 8037](https://tools.ietf.org/html/rfc8037)),
* `Security.JWT.ES256`: ECDSA over P-256 with SHA-256 (raw `r || s` JWS form).

```
declare
   Token : constant Security.JWT.Token := Security.JWT.Decode (Jwt_Token);
begin
   if Security.JWT.RS256.Verify (Token, Public_Key) then
      --  The signature is valid.
   end if;
end;
```


