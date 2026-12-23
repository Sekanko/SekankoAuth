# SekankoAuth

Centralny serwis logowania dla moich aplikacji w domenie `*.sekankodev.pl` (np. Hoi4dle): serwer OAuth2 / OpenID Connect
(Spring Authorization Server) z własnymi kontami, rolami i stroną konta użytkownika. Aplikacje-klienci nie przechowują
haseł - logują użytkowników przez SekankoAuth i dostają tokeny JWT.

## Funkcje

- logowanie loginem i hasłem oraz przez Discord (także łączenie kont), potwierdzanie e-maila, reset hasła;
- OAuth2 / OIDC: authorization code + PKCE, rotowane refresh tokeny, wylogowanie RP-initiated, zgody użytkownika;
- panel administratora (użytkownicy, role, klienci OAuth, komunikaty serwisowe) zabezpieczony passkey;
- RODO: eksport danych, usuwanie konta z powiadomieniem aplikacji, dziennik zdarzeń bezpieczeństwa, regulamin i polityka prywatności.

## Stos technologiczny

Spring Boot 4, Spring Security 7 (Authorization Server), Java 25, PostgreSQL + Liquibase, Thymeleaf, Docker.

## Uruchomienie lokalne

Wymagania: JDK 25, Docker (baza PostgreSQL i Mailpit z `compose.local.yaml`; testy używają Testcontainers).

```sh
docker compose -f compose.local.yaml up -d          # PostgreSQL + Mailpit (podgląd maili)
export JAVA_HOME=/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home   # ścieżka zależy od systemu
export DISCORD_CLIENT_ID=dummy DISCORD_CLIENT_SECRET=dummy   # prawdziwe wartości tylko do logowania przez Discord
sh mvnw spring-boot:run -Dspring-boot.run.profiles=local
```

- Profil `local` zakłada konto testowe (`sekanko` / `1234`) i klienta `hoi4dle` / `hoi4dle-secret` dla Hoidle na
  `127.0.0.1:3000` i `localhost:3000` oraz `venicevote` / `venicevote-secret` dla VeniceVote na `localhost:4200`
  (`LocalDataInitializer`), a także używa lokalnego magazynu kluczy `sekanko-keys.p12`.
- Port domyślny to 8080. Gdy jest zajęty, uruchom z `--server.port=8081` i ustaw `PUBLIC_URL=http://localhost:8081`
  (issuer tokenów musi zgadzać się z adresem, pod którym serwer jest widoczny).
- Testy: `sh mvnw test` (potrzebny działający Docker).

## Struktura projektu

Kod w `src/main/java/sekankodev/pl/sekankoauth/`:

| Pakiet | Zawartość |
|---|---|
| `account` | strona konta: profil, zmiana e-maila i hasła, łączenie Discorda, połączone aplikacje, sesje, passkeys, usunięcie konta |
| `admin` | panel administratora (użytkownicy, role, klienci OAuth, komunikaty), bootstrap pierwszego admina |
| `announcement` | komunikaty serwisowe wysyłane mailem do wszystkich |
| `audit` | dziennik zdarzeń bezpieczeństwa |
| `auth` | logowanie i rejestracja (strony) |
| `authserver` | serwer autoryzacji OAuth2/OIDC: tokeny, claims, zgody i strona zgody, odbieranie dostępu, wylogowanie OIDC; podpakiet `client` (rejestr i ustawienia klientów) |
| `clientnotification` | powiadamianie aplikacji o usunięciu konta (Security Event Token) |
| `common` | wspólne narzędzia, adnotacje walidacji i okresy przechowywania danych |
| `config` | konfiguracja aplikacji, dane lokalne |
| `discord` | logowanie i łączenie konta Discord |
| `emailverification`, `passwordreset` | potwierdzanie e-maila, reset hasła |
| `gdpr` | eksport danych osobowych |
| `legal` | regulamin, polityka prywatności, akceptacja regulaminu |
| `mail` | wysyłka maili i powiadomienia o zmianach na koncie |
| `role` | role użytkowników |
| `security` | konfiguracja Spring Security, nagłówki, polityka haseł, filtry wymuszające potwierdzenie e-maila i akceptację regulaminu; podpakiety `passkey`, `ratelimit`, `session` |
| `user` | konto użytkownika: rejestracja, zmiana hasła, usuwanie, zdarzenia cyklu życia konta (`user/event`) |

Zdarzenia domenowe leżą w pakiecie, który je publikuje (np. `role`, `discord`, `security/passkey`).

Większe pakiety (`admin`, `audit`, `authserver`, `discord`, `security` z `passkey` i `session`, `user`) dzielą się na
podpakiety warstw: `controller`, `service`, `repository`, `model`, `event`, `listener`, `job`, `config`, `dto`,
`exception` (w `security` dodatkowo `filter` na filtry servletowe); mniejsze pakiety są płaskie.

Zasoby w `src/main/resources/`: `templates/` (podkatalogi `account/`, `admin/`, `auth/`, `authserver/`, `legal/`),
`db/changelog` (Liquibase), `static/`. W katalogu głównym: `compose.local.yaml`, `compose.prod.yaml`, `Dockerfile`,
`deploy/Caddyfile`, `.github/` (CI), `docs/`.

## Dokumentacja

- [docs/integracja-aplikacji.md](docs/integracja-aplikacji.md) - jak podłączyć aplikację-klienta: endpointy, PKCE, scope'y, claims, tokeny, wylogowanie, JWKS, powiadomienie o usunięciu konta;
- [docs/wdrozenie.md](docs/wdrozenie.md) - produkcja: zmienne środowiskowe, klucze i ich rotacja, uruchomienie, VPS OVH, kopie zapasowe, monitoring, lista przed uruchomieniem;
- [docs/rodo/rejestr-czynnosci.md](docs/rodo/rejestr-czynnosci.md) - rejestr czynności przetwarzania (RODO);
- [docs/rodo/procedura-naruszen.md](docs/rodo/procedura-naruszen.md) - postępowanie przy naruszeniu ochrony danych.
