# SekankoAuth

Mikroserwis autoryzacji dla moich pozostałych aplikacji: serwer OAuth2 / OpenID Connect (Spring Authorization Server)
z własnymi kontami (login + hasło, logowanie przez Discord), rolami i stroną konta użytkownika. Aplikacje-klienci
nie przechowują haseł - logują użytkowników przez SekankoAuth i dostają tokeny JWT.

## Uruchomienie lokalne

Wymagania: JDK 25, Docker (baza PostgreSQL i Mailpit z `compose.local.yaml`; testy używają Testcontainers).

```sh
docker compose -f compose.local.yaml up -d          # PostgreSQL + Mailpit (podgląd maili)
export JAVA_HOME=/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home   # ścieżka zależy od systemu
export DISCORD_CLIENT_ID=dummy DISCORD_CLIENT_SECRET=dummy   # prawdziwe wartości tylko do logowania przez Discord
sh mvnw spring-boot:run -Dspring-boot.run.profiles=local
```

- Profil `local` zakłada konto testowe (`sekanko` / `1234`) i klienta `hoi4dle` / `hoi4dle-secret` dla Hoidle na
  `127.0.0.1:3000` i `localhost:3000` (`LocalDataInitializer`) oraz używa lokalnego magazynu kluczy `sekanko-keys.p12`.
- Port domyślny to 8080. Gdy jest zajęty, uruchom z `--server.port=8081` i ustaw `PUBLIC_URL=http://localhost:8081`
  (issuer tokenów musi zgadzać się z adresem, pod którym serwer jest widoczny).
- Testy: `sh mvnw test` (potrzebny działający Docker).

## Integracja aplikacji-klienta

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

### Przepływ: authorization code + PKCE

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

### Scope'y i `aud`

- Standardowe: `openid` (tożsamość), `profile` (nazwa wyświetlana, awatar), `email` (adres i `email_verified`).
- Własne: `<zasób>.<uprawnienie>`, np. `hub.read`, `hub.write`. Klient musi mieć je dozwolone w rejestracji.
  Własne scope'y wymagają zgody użytkownika (strona zgody pokazuje ich nazwę, o ile nie dodano opisu
  `scope.<nazwa>` w `messages.properties`).
- Claim `aud` access tokenu to `client_id` oraz zasoby z przyznanych scope'ów z kropką (scope `hub.read` dodaje
  audience `hub`). Serwer zasobów powinien sprawdzać, że `aud` zawiera jego nazwę.

### Claims

Access token (JWT):

| Claim | Znaczenie |
|---|---|
| `sub` | UUID użytkownika (stały, w odróżnieniu od loginu) |
| `login` | login użytkownika |
| `roles` | lista ról, np. `["ROLE_USER", "ROLE_ADMIN"]` |
| `aud` | patrz wyżej |
| `scope`, `iss`, `exp`, `iat` | standardowe |

ID token zawiera `sub` (UUID). Endpoint `/userinfo` zwraca dane zależnie od scope'ów (`profile`, `email`).

### Serwer zasobów w Spring Security: role jako uprawnienia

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

### Czas życia tokenów i odświeżanie

Wartości domyślne (`application.properties`, `sekanko.authserver.token.*`):

- access token: 15 minut (JWT, nie da się go unieważnić przed wygaśnięciem);
- refresh token: 30 dni, **rotowany** - każde odświeżenie zwraca nowy refresh token, a poprzedni przestaje działać
  (skradziony token jest bezużyteczny, gdy tylko prawowity klient odświeży własny);
- kod autoryzacji: 5 minut.

Odświeżenie jest odrzucane (`invalid_grant`), gdy konto jest zablokowane lub bez potwierdzonego e-maila po terminie,
gdy użytkownik traci rolę wymaganą przez klienta albo gdy klient jest wyłączony.

### Wylogowanie (RP-initiated logout)

Przekieruj przeglądarkę na `{issuer}/connect/logout?id_token_hint=<id_token>&post_logout_redirect_uri=<uri>&state=<state>`.
`post_logout_redirect_uri` musi być zarejestrowany dla klienta. Wylogowanie kończy sesję w SekankoAuth i **unieważnia
tokeny klienta** (refresh token przestaje działać); wydany access token działa do wygaśnięcia.

### Zgody i „Połączone aplikacje”

Jeśli klient wymaga zgody (`requireAuthorizationConsent`), użytkownik zatwierdza scope'y na stronie `/oauth2/consent`.
Na stronie `/account` w sekcji „Połączone aplikacje” użytkownik widzi aplikacje z dostępem i może go odebrać
(„Odbierz dostęp”): usuwane są autoryzacje i zgoda danego klienta, więc jego refresh tokeny przestają działać,
a kolejne logowanie wymaga ponownej zgody.

## Klucze podpisujące i ich rotacja

Klucze RSA leżą w jednym magazynie PKCS12 i są konfigurowane przez `sekanko.jwt.*`:

```properties
sekanko.jwt.keystore=file:/etc/sekanko/keys.p12      # także classpath:...
sekanko.jwt.keystore-password=...
sekanko.jwt.keys[0].alias=sekanko-2027                # PODPISUJE nowe tokeny
sekanko.jwt.keys[0].password=...
sekanko.jwt.keys[1].alias=sekanko-2026                # tylko weryfikacja (publikowany w JWKS)
sekanko.jwt.keys[1].password=...
```

`kid` tokenu to alias klucza - nie używaj ponownie aliasu dla innego klucza. Brak klucza o podanym aliasie
przerywa start aplikacji z komunikatem nazywającym alias.

Procedura rotacji:

1. Dodaj nowy klucz do magazynu i do listy jako **drugi** (`keys[1]`); wdróż. Nowy klucz trafia do JWKS, ale jeszcze
   nie podpisuje - klienci zdążą pobrać go z JWKS.
2. Po odświeżeniu cache JWKS przez klientów zamień kolejność (nowy klucz jako `keys[0]`); wdróż.
3. Po upływie czasu życia access tokenu (domyślnie 15 minut) usuń stary klucz z listy.

## Produkcja

Aplikacja działa w kontenerze (`Dockerfile`, profil `prod`) za reverse proxy, które kończy TLS. Konfiguracja profilu
`prod` (`application-prod.properties`) nie zawiera żadnych sekretów ani domyślnych haseł - wszystko pochodzi ze
zmiennych środowiskowych.

### Zmienne środowiskowe

Przy uruchomieniu przez `compose.prod.yaml` wpisz je do pliku `.env` obok pliku compose (nie trafia do gita).

| Zmienna | Znaczenie | Przykład |
|---|---|---|
| `DB_NAME` | nazwa bazy (opcjonalna, domyślnie `sekanko_auth`) | `sekanko_auth` |
| `DB_USERNAME` | użytkownik bazy (tworzony przez kontener postgres) | `sekanko` |
| `DB_PASSWORD` | hasło bazy | (losowe, długie) |
| `SMTP_HOST` | serwer SMTP (wymagany STARTTLS) | `smtp.example.com` |
| `SMTP_PORT` | port SMTP (opcjonalny, domyślnie 587) | `587` |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | dane konta SMTP | |
| `MAIL_FROM` | nadawca maili (opcjonalny) | `SekankoAuth <no-reply@example.com>` |
| `PUBLIC_URL` | publiczny adres serwera = issuer tokenów, bez `/` na końcu | `https://auth.example.com` |
| `DISCORD_CLIENT_ID` / `DISCORD_CLIENT_SECRET` | aplikacja Discord (redirect: `{PUBLIC_URL}/login/oauth2/code/discord`) | |
| `SEKANKO_JWT_KEYSTORE` | ścieżka magazynu kluczy w kontenerze (opcjonalna) | `file:/run/secrets/sekanko-keys.p12` |
| `SEKANKO_JWT_KEYSTORE_PASSWORD` | hasło magazynu kluczy | |
| `SEKANKO_JWT_KEYS_0_ALIAS` / `SEKANKO_JWT_KEYS_0_PASSWORD` | alias i hasło klucza podpisującego (pierwszy podpisuje) | `sekanko-jwt-2026` |
| `BOOTSTRAP_ADMIN_LOGIN` / `BOOTSTRAP_ADMIN_EMAIL` | login i zweryfikowany e-mail istniejącego konta, które dostaje rolę admina przy starcie (oba wymagane; tylko gdy nie ma jeszcze żadnego admina) | `jan` / `jan@example.com` |
| `CONTACT_EMAIL`, `HOSTING_PROVIDER`, `MAIL_PROVIDER` | dane do regulaminu i polityki prywatności | |
| `TRUSTED_PROXIES` | regex adresów zaufanych proxy (opcjonalny, domyślnie sieci prywatne i loopback) | |
| `BACKUP_RETENTION_DAYS` | ile dni trzymać zrzuty bazy w `./backups` (opcjonalna, domyślnie 14). Wpisz ją do `.env`, nie tylko jako domyślną w compose: z `.env` czyta ją także aplikacja i podaje ten okres w polityce prywatności | `14` |

### Klucze podpisujące

Do produkcji wygeneruj osobny magazyn kluczy (nie używaj `sekanko-keys.p12` z repozytorium) i połóż go w
`secrets/sekanko-keys.p12` obok `compose.prod.yaml` (katalog `secrets/` nie powinien trafić do gita):

```sh
mkdir -p secrets
keytool -genkeypair -alias sekanko-jwt-2026 -keyalg RSA -keysize 2048 -validity 3650 \
  -storetype PKCS12 -keystore secrets/sekanko-keys.p12 -dname "CN=SekankoAuth"
```

Hasła podaj interaktywnie (hasło magazynu i klucza muszą odpowiadać `SEKANKO_JWT_KEYSTORE_PASSWORD` i
`SEKANKO_JWT_KEYS_0_PASSWORD`). Rotacja kluczy: sekcja „Klucze podpisujące i ich rotacja”.

### Uruchomienie

```sh
mkdir -m 700 backups   # przed pierwszym uruchomieniem: katalog zrzutów bazy, dostępny tylko dla właściciela
docker compose -f compose.prod.yaml up -d --build
```

- Aplikacja nasłuchuje na `127.0.0.1:8080`, baza nie jest publikowana na zewnątrz.
- **Reverse proxy jest wymagane**: kończy TLS i przekazuje nagłówki `X-Forwarded-For`, `X-Forwarded-Proto`,
  `X-Forwarded-Host`. Ciasteczko sesji ma flagę `Secure`, więc bez HTTPS logowanie nie zadziała. Nagłówki są brane pod
  uwagę tylko od zaufanych proxy (`TRUSTED_PROXIES`) - inaczej każdy mógłby podszyć się pod dowolny adres IP
  (obejście limitów żądań, sfałszowany dziennik zdarzeń). Nie wystawiaj portu aplikacji bezpośrednio do internetu.
- Pierwszy administrator: załóż konto przez `/register` i potwierdź jego adres e-mail, ustaw `BOOTSTRAP_ADMIN_LOGIN`
  (login) oraz `BOOTSTRAP_ADMIN_EMAIL` (ten sam adres) i zrestartuj aplikację (`docker compose -f compose.prod.yaml up -d`).
  Rola jest nadawana przy starcie tylko wtedy, gdy żadne konto nie jest jeszcze administratorem, a konto ma
  zweryfikowany e-mail równy `BOOTSTRAP_ADMIN_EMAIL` (ochrona przed zajęciem loginu przez kogoś innego). Po pierwszym
  udanym starcie **usuń obie zmienne**.
- Klientów (aplikacje) rejestruje administrator w panelu `/admin/clients`.
- Panel `/admin/**` wymaga roli administratora **i passkey** potwierdzonego w bieżącej sesji (drugi składnik po haśle
  lub Discordzie; bez niego przekierowanie na `/login/passkey`). Potwierdzenie ważne jest 2 godziny
  (`sekanko.admin.passkey-factor-validity`), potem panel prosi o nie ponownie. Odebranie roli administratora usuwa
  passkeys konta. Pierwszy passkey dodaj na `/account` po nadaniu roli;
  kolejne dodasz lub usuniesz dopiero po potwierdzeniu istniejącego. Passkey jest związany z domeną (rpId = host
  `PUBLIC_URL`): utworzony na `localhost` nie działa na `sekankodev.pl` i odwrotnie. Gdy administrator straci wszystkie
  passkeys, usuń je w bazie na serwerze - `DELETE FROM user_entities WHERE name = '<login>';` (wiersze `user_credentials`
  usuwa kaskada) - i zarejestruj nowy na `/account`.
- Health check: `GET /actuator/health` (publiczny, bez szczegółów; jedyny wystawiony endpoint Actuatora).
- Logi: wolumen `sekanko-auth-logs` (`/var/log/sekankoauth`), rotowane, przechowywane 90 dni (zgodnie z polityką prywatności) -
  to jest log miarodajny, z poziomem INFO. Konsola, czyli `docker compose logs`, pokazuje **tylko WARN i wyżej** i jest
  rotowana tylko rozmiarem (5 x 10 MB w `compose.prod.yaml`), więc mieści znacznie mniej niż 90 dni. Pełny log:
  `docker compose -f compose.prod.yaml exec sekankoauth sh -c 'zgrep -h "" /var/log/sekankoauth/sekankoauth.log*' | less`.
- Usunięcie konta na prośbę wysłaną e-mailem (albo za naruszenie Regulaminu, § 5 ust. 3): `/admin/users` -> konto ->
  „Usuń konto” (wpisz login, opcjonalnie przyczynę). Działa jak usunięcie przez użytkownika: sesje, zgody, passkeys,
  powiadomienie aplikacji i e-mail do użytkownika; w dzienniku zdarzeń administrator jest wykonawcą. Własnego konta
  administrator usuwa na `/account`.
- Ograniczenie: **tylko jedna instancja**. Sesje, ich lista urządzeń i liczniki limitów żądań są w pamięci procesu;
  skalowanie poziome wymagałoby Spring Session (JDBC/Redis) i współdzielonych liczników.

### Konfiguracja na VPS OVH

**Serwer.** Wybierz centrum danych w UE (polityka prywatności mówi, że dane zostają w UE). Zainstaluj Docker i Caddy
(`apt install caddy`). Zapora: tylko 22, 80 i 443 (`ufw allow 22,80,443/tcp && ufw enable`); port 8080 jest
opublikowany wyłącznie na `127.0.0.1`.

**DNS** (domena w OVH):

| Rekord | Wartość |
|---|---|
| `A` / `AAAA` dla `sekankodev.pl`, `www`, `hoidle` | adres IPv4 / IPv6 VPS |
| `TXT` SPF dla `sekankodev.pl` | `v=spf1 include:mx.ovh.com ~all` (jeden rekord SPF na domenę - scal z istniejącym) |
| DKIM | włącz w panelu OVH (poczta e-mail -> domena -> DKIM); OVH sam dodaje rekordy |
| `TXT` `_dmarc.sekankodev.pl` | `v=DMARC1; p=quarantine; rua=mailto:kontakt@sekankodev.pl` |

**Poczta.** `SMTP_HOST=ssl0.ovh.net`, `SMTP_PORT=587` (STARTTLS, tak jak wymaga profil `prod`), `SMTP_USERNAME` /
`SMTP_PASSWORD` to dane skrzynki OVH, `MAIL_FROM` musi być adresem z domeny `sekankodev.pl` (najlepiej tej samej
skrzynki), np. `SekankoAuth <no-reply@sekankodev.pl>`; inaczej OVH odrzuci wiadomość lub trafi do spamu.

**Reverse proxy (Caddy).** `sudo cp deploy/Caddyfile /etc/caddy/Caddyfile && sudo systemctl reload caddy`. Plik obsługuje
`sekankodev.pl` -> `127.0.0.1:8080` (SekankoAuth), `hoidle.sekankodev.pl` -> `127.0.0.1:3000` (Hoi4dle) oraz przekierowanie
`www` na domenę główną; certyfikaty Let's Encrypt Caddy wystawia sam. Nagłówki bezpieczeństwa wysyła aplikacja, nie dubluj
ich w Caddy. Ruch z Caddy z hosta do opublikowanego portu Dockera dociera z adresu bramy mostu Dockera (`172.x.0.1`), który
mieści się w domyślnym `TRUSTED_PROXIES` (`172.16.0.0/12`) - zmiennej nie trzeba ustawiać; nie zawężaj jej do `127.0.0.1`.

**Ustawienia aplikacji i integracje.**

- `PUBLIC_URL=https://sekankodev.pl`.
- Discord (portal deweloperski): redirect URI `https://sekankodev.pl/login/oauth2/code/discord`.
- Hoi4dle zarejestruj w `/admin/clients` jako **klienta poufnego** (z sekretem; Hoi4dle loguje po stronie serwera):
  redirect URI `https://hoidle.sekankodev.pl/api/auth/callback/sekanko`, post-logout URI `https://hoidle.sekankodev.pl/`,
  scope'y `openid profile`. Pokazany raz `client_id` i sekret wpisz do ustawień `AUTH_SEKANKO_*` Hoi4dle (jego `.env` na
  serwerze). W polu „adres powiadomień o usunięciu konta” formularza klienta podaj endpoint Hoi4dle - po usunięciu konta
  SekankoAuth wysyła tam metodą POST podpisany Security Event Token (JWT), a Hoi4dle powinien usunąć dane tego konta.
- Pierwszy administrator: kroki z sekcji „Uruchomienie”. Panel `/admin/**` wymaga dodatkowo passkey jako drugiego składnika -
  po nadaniu roli zarejestruj passkey na stronie `/account`, inaczej nie wejdziesz do panelu.

### Kopie zapasowe

Usługa `backup` w `compose.prod.yaml` raz na dobę robi skompresowany `pg_dump` do katalogu `./backups` (plik powstaje jako
`.tmp` i dostaje docelową nazwę dopiero po powodzeniu zrzutu) i usuwa zrzuty starsze niż `BACKUP_RETENTION_DAYS`.
Sprawdź: `docker compose -f compose.prod.yaml logs backup`. Katalog `backups/` nie może trafić do gita.

Odtwarzanie (do świeżej bazy):

```sh
docker compose -f compose.prod.yaml stop sekankoauth
docker compose -f compose.prod.yaml exec postgres sh -c 'dropdb -U "$POSTGRES_USER" "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
gunzip -c backups/sekanko_auth-RRRRMMDD-GGMMSS.sql.gz | docker compose -f compose.prod.yaml exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
docker compose -f compose.prod.yaml start sekankoauth
```

**Po odtworzeniu usuń ponownie konta usunięte po czasie zrzutu** - inaczej ich dane wracają (a obiecaliśmy je usunąć).
Każde usunięcie (przez użytkownika, administratora i automatyczne) jest w logu aplikacji w wolumenie `sekanko-auth-logs`
(identyfikator i login konta, czas wpisu):

```sh
docker compose -f compose.prod.yaml exec sekankoauth sh -c 'zgrep -h "Account .* deleted" /var/log/sekankoauth/sekankoauth.log*' | sort
```

Każde konto z wpisu nowszego niż zrzut (`RRRRMMDD-GGMMSS` w nazwie pliku, czas UTC) usuń ponownie w `/admin/users`
(„Usuń konto”; aplikacje dostaną powiadomienie jeszcze raz, użytkownik drugi e-mail). Kontrola na koniec:
`SELECT id, login FROM sekanko_users WHERE id IN (...)` z identyfikatorami z logu musi zwrócić pusty wynik.

Test odtworzenia (rób go okresowo): przywróć zrzut do tymczasowej bazy (`createdb -U ... test_restore`, `psql -d test_restore`),
sprawdź `select count(*) from sekanko_users;` i usuń ją (`dropdb`). Kopia, której nie próbowano
odtworzyć, to nie kopia.

**Kopia poza serwerem to zadanie właściciela** - zrzuty na tym samym VPS nie chronią przed jego utratą. Skopiuj `./backups`
np. do OVH Backup Storage lub do object storage w UE (`rclone`, cron). Polityka prywatności mówi o 14 dniach, więc kopie
zdalne muszą mieć ten sam okres przechowywania (reguła cyklu życia lub `rclone delete --min-age 14d`).

### Monitoring

- Zewnętrzny test dostępności `https://sekankodev.pl/actuator/health` (np. UptimeRobot, plan darmowy) z powiadomieniem na e-mail.
- Alerty OVH na dysk i CPU VPS; sprawdzaj też wolne miejsce na dysku (katalog `backups/`, wolumeny Dockera).
- Logi: `docker compose -f compose.prod.yaml logs -f sekankoauth` (tylko WARN i wyżej); INFO jest w pliku w wolumenie
  `sekanko-auth-logs` (sekcja „Uruchomienie”).

### Powiadomienie aplikacji o usunięciu konta

Gdy klient ma w `/admin/clients` ustawiony „adres powiadomień o usunięciu konta”, po usunięciu konta (przez użytkownika,
administratora albo automatycznie) SekankoAuth wysyła tam `POST` z `Content-Type: application/secevent+jwt`, a treścią jest Security
Event Token (RFC 8417/8935). Aplikacja weryfikuje podpis kluczem z `/oauth2/jwks` (nagłówek `typ: secevent+jwt`),
`iss` = issuer, `aud` = własny `client_id` i zdarzenie `https://schemas.sekankodev.pl/secevent/account-deleted`
w `events`, usuwa wszystkie dane konta `sub` i odpowiada `202` (`jti` pozwala rozpoznać powtórzenie). Inna odpowiedź
lub brak odpowiedzi w 5 s = ponowienie z rosnącym odstępem (do 6 h) przez 7 dni (`sekanko.client-notification.max-age`).
Odbiorca **musi** sprawdzić nagłówek `typ` = `secevent+jwt` i obecność claimu `events` oraz odrzucić token z claimem
`nonce` - inaczej podpisany tym samym kluczem ID token (albo access token) dałoby się podsunąć jako zdarzenie usunięcia.

### Lista przed uruchomieniem

1. VPS w UE, Docker, Caddy, zapora (22/80/443).
2. DNS: A/AAAA, SPF, DKIM, DMARC; poczta OVH działa (`MAIL_FROM` z domeny `sekankodev.pl`).
3. `.env` na serwerze, osobny magazyn kluczy w `secrets/` (sekcja „Klucze podpisujące”).
4. `deploy/Caddyfile` na miejscu, `docker compose -f compose.prod.yaml up -d --build`.
5. Discord: redirect URI; test logowania przez Discord i rejestracji z mailem weryfikacyjnym.
6. Pierwszy admin + passkey na `/account`; usuń `BOOTSTRAP_ADMIN_*`.
7. Klient Hoi4dle (poufny) w `/admin/clients`, `client_id` i sekret w `AUTH_SEKANKO_*` Hoi4dle; test logowania w Hoi4dle.
   **Wymagane przed publicznym startem:** Hoi4dle obsługuje powiadomienie o usunięciu konta (endpoint wdrożony
   i ustawiony w `/admin/clients`); test: usuń konto testowe i sprawdź, że jego dane zniknęły z Hoi4dle. Bez tego
   polityka prywatności (pkt 7) i Regulamin (§ 7 ust. 4) obiecują usuwanie, którego nie ma.
8. Kopia zapasowa: `mkdir -m 700 backups` przed pierwszym `up`, pierwszy zrzut w `./backups`, test odtworzenia, kopia
   poza serwerem.
9. Monitoring (UptimeRobot, alerty OVH).
10. Uzupełnij `CONTACT_EMAIL`, `HOSTING_PROVIDER`, `MAIL_PROVIDER`; przejrzyj regulamin i politykę prywatności.

Dokumenty RODO: `docs/rodo/rejestr-czynnosci.md` (rejestr czynności przetwarzania) i `docs/procedura-naruszen.md`
(postępowanie przy naruszeniu ochrony danych).
