# Integracja aplikacji-klienta

Przewodnik dla autorów aplikacji, które logują użytkowników przez SekankoAuth.

| Element | Wartość |
|---|---|
| Issuer | `PUBLIC_URL` (np. `https://auth.example.com`) |
| Discovery | `{issuer}/.well-known/openid-configuration` |
| JWKS (klucze publiczne) | `{issuer}/oauth2/jwks` |
| Autoryzacja | `{issuer}/oauth2/authorize` |
| Token | `{issuer}/oauth2/token` |
| UserInfo | `{issuer}/userinfo` |
| Wylogowanie (RP-initiated) | `{issuer}/connect/logout` |

Klient powinien korzystać z discovery - adresy endpointów nie muszą być wpisywane ręcznie.

## Przepływ: authorization code + PKCE

Jedyny obsługiwany przepływ logowania użytkownika to **authorization code z PKCE (S256)**, wymagany dla
**wszystkich** klientów. Dodatkowo klient może używać `refresh_token`.

1. Przekieruj użytkownika na `/oauth2/authorize` z `response_type=code`, `client_id`, `redirect_uri`, `scope`,
   `state`, `code_challenge`, `code_challenge_method=S256`.
2. Użytkownik loguje się w SekankoAuth i (jeśli klient wymaga zgody) zatwierdza uprawnienia.
3. Wymień `code` na tokeny w `/oauth2/token` (`grant_type=authorization_code`, `code_verifier`).

Rodzaje klientów:

- **poufny** (confidential): ma sekret, uwierzytelnia się na endpoincie tokenu (`client_secret_basic`);
- **publiczny** (np. SPA, aplikacja mobilna): metoda uwierzytelniania `none`, bez sekretu - bezpieczeństwo
  zapewnia wyłącznie PKCE.

Klienta rejestruje administrator. Poza standardowymi ustawieniami (`requireAuthorizationConsent`, `requireProofKey`)
klient ma dwa własne:

- `sekanko.required-role` - tylko użytkownicy z tą rolą mogą korzystać z klienta (reszta dostaje błąd `access_denied`;
  rola jest sprawdzana też przy odświeżaniu tokenu, więc odebranie roli działa od razu przy najbliższym odświeżeniu);
- `sekanko.disabled` - wyłączony klient nie dostaje nowych autoryzacji ani tokenów (odświeżanie przestaje działać).

## Scope'y i `aud`

- Standardowe: `openid` (tożsamość), `profile` (nazwa wyświetlana, awatar), `email` (adres i `email_verified`).
- Własne: `<zasób>.<uprawnienie>`, np. `hub.read`, `hub.write`. Klient musi mieć je dozwolone w rejestracji.
  Własne scope'y wymagają zgody użytkownika (strona zgody pokazuje ich nazwę, o ile nie dodano opisu
  `scope.<nazwa>` w `messages.properties`).
- Claim `aud` access tokenu to `client_id` oraz zasoby z przyznanych scope'ów z kropką (scope `hub.read` dodaje
  audience `hub`). Serwer zasobów powinien sprawdzać, że `aud` zawiera jego nazwę.

## Claims

Access token (JWT):

| Claim | Znaczenie |
|---|---|
| `sub` | UUID użytkownika (stały, w odróżnieniu od loginu) |
| `login` | login użytkownika |
| `roles` | lista ról, np. `["ROLE_USER", "ROLE_ADMIN"]` |
| `aud` | patrz wyżej |
| `scope`, `iss`, `exp`, `iat` | standardowe |

ID token zawiera `sub` (UUID). Endpoint `/userinfo` zwraca dane zależnie od scope'ów (`profile`, `email`).

## Serwer zasobów w Spring Security: role jako uprawnienia

```java
@Bean
JwtAuthenticationConverter jwtAuthenticationConverter() {
    JwtGrantedAuthoritiesConverter authorities = new JwtGrantedAuthoritiesConverter();
    authorities.setAuthoritiesClaimName("roles");
    authorities.setAuthorityPrefix("");            // role już mają prefiks ROLE_
    JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
    converter.setJwtGrantedAuthoritiesConverter(authorities);
    return converter;
}
```

Wystarczy `spring.security.oauth2.resourceserver.jwt.issuer-uri={issuer}`; walidację `aud` dodaj własnym
`OAuth2TokenValidator<Jwt>`.

## Czas życia tokenów i odświeżanie

Wartości domyślne (`application.properties`, `sekanko.authserver.token.*`):

- access token: 15 minut (JWT, nie da się go unieważnić przed wygaśnięciem);
- refresh token: 30 dni, **rotowany** - każde odświeżenie zwraca nowy refresh token, a poprzedni przestaje działać
  (skradziony token jest bezużyteczny, gdy tylko prawowity klient odświeży własny);
- kod autoryzacji: 5 minut.

Odświeżenie jest odrzucane (`invalid_grant`), gdy konto jest zablokowane lub bez potwierdzonego e-maila po terminie,
gdy użytkownik traci rolę wymaganą przez klienta albo gdy klient jest wyłączony.

## Wylogowanie (RP-initiated logout)

Przekieruj przeglądarkę na `{issuer}/connect/logout?id_token_hint=<id_token>&post_logout_redirect_uri=<uri>&state=<state>`.
`post_logout_redirect_uri` musi być zarejestrowany dla klienta. Wylogowanie kończy sesję w SekankoAuth i **unieważnia
tokeny klienta** (refresh token przestaje działać); wydany access token działa do wygaśnięcia.

## Zgody i „Połączone aplikacje”

Jeśli klient wymaga zgody (`requireAuthorizationConsent`), użytkownik zatwierdza scope'y na stronie `/oauth2/consent`.
Na stronie `/account` w sekcji „Połączone aplikacje” użytkownik widzi aplikacje z dostępem i może go odebrać
(„Odbierz dostęp”): usuwane są autoryzacje i zgoda danego klienta, więc jego refresh tokeny przestają działać,
a kolejne logowanie wymaga ponownej zgody.

## Klucze podpisujące (JWKS i `kid`)

Klucze publiczne są dostępne w `{issuer}/oauth2/jwks`.

`kid` tokenu to alias klucza (serwer nie używa ponownie aliasu dla innego klucza).

Rotacja kluczy po stronie serwera (konfiguracja `sekanko.jwt.*` i procedura): [Klucze podpisujące i ich rotacja](wdrozenie.md#klucze-podpisujące-i-ich-rotacja).

## Powiadomienie aplikacji o usunięciu konta

Gdy klient ma w `/admin/clients` ustawiony „adres powiadomień o usunięciu konta”, po usunięciu konta (przez użytkownika,
administratora albo automatycznie) SekankoAuth wysyła tam `POST` z `Content-Type: application/secevent+jwt`, a treścią jest Security
Event Token (RFC 8417/8935). Aplikacja weryfikuje podpis kluczem z `/oauth2/jwks` (nagłówek `typ: secevent+jwt`),
`iss` = issuer, `aud` = własny `client_id` i zdarzenie `https://schemas.sekankodev.pl/secevent/account-deleted`
w `events`, usuwa wszystkie dane konta `sub` i odpowiada `202` (`jti` pozwala rozpoznać powtórzenie). Inna odpowiedź
lub brak odpowiedzi w 5 s = ponowienie z rosnącym odstępem (do 6 h) przez 7 dni (`sekanko.client-notification.max-age`).
Odbiorca **musi** sprawdzić nagłówek `typ` = `secevent+jwt` i obecność claimu `events` oraz odrzucić token z claimem
`nonce` - inaczej podpisany tym samym kluczem ID token (albo access token) dałoby się podsunąć jako zdarzenie usunięcia.
