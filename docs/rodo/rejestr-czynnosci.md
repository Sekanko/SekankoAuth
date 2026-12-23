# Rejestr czynności przetwarzania (art. 30 ust. 1 RODO)

Dokument prowadzony przez właściciela. Ostatnia aktualizacja: 2026-12-23. Aktualizuj go przy każdej zmianie
zakresu przetwarzania, dostawców lub okresów przechowywania (razem z polityką prywatności i `sekanko.terms.version`).

**Administrator:** Oskar Tarka (osoba fizyczna), kontakt: kontakt@sekankodev.pl. Brak inspektora ochrony danych
(nie jest wymagany) i brak współadministratorów.

**Podmiot przetwarzający:** OVH (hosting VPS, domena, poczta e-mail; dane w UE - wybrane centrum danych w UE).
Umowa powierzenia: warunki OVH (Data Processing Agreement).

**Odbiorca będący odrębnym administratorem:** Discord - tylko gdy użytkownik sam wybierze logowanie lub powiązanie
konta przez Discord, przy wyświetlaniu awatarów w VeniceVote oraz gdy właściciel
ankiety wyśle na Discorda jej wynik (punkt 7).

**Przekazywanie poza EOG:** wyłącznie Discord (USA): przy logowaniu przez Discord, przy pobieraniu awatarów
w VeniceVote i przy wysyłaniu wyników ankiet na Discorda; poza tym brak.

Wspólne środki bezpieczeństwa (art. 32 RODO), poza wymienionymi przy czynnościach: szyfrowanie transmisji (TLS,
HTTPS wymuszone przez reverse proxy), zapora (otwarte tylko porty 22, 80, 443), ograniczone uprawnienia kont
w systemie (zasada najmniejszych uprawnień), aktualizacje zależności (Dependabot), sekrety wyłącznie w zmiennych
środowiskowych i poza repozytorium.

## 1. Konta użytkowników i logowanie (SekankoAuth)

| Pole | Opis |
|---|---|
| Cel | założenie i obsługa konta, uwierzytelnianie, wydawanie tokenów aplikacjom powiązanym (m.in. Hoi4dle), obsługa uprawnień i blokad |
| Podstawa prawna | art. 6 ust. 1 lit. b RODO (wykonanie umowy - Regulamin); w zakresie zabezpieczenia konta i przeciwdziałania nadużyciom art. 6 ust. 1 lit. f (prawnie uzasadniony interes) |
| Osoby, których dane dotyczą | użytkownicy z kontem; administratorzy serwisu |
| Kategorie danych | login, nazwa wyświetlana, adres e-mail i stan jego weryfikacji, skrót hasła (bcrypt), role, data utworzenia, zaakceptowana wersja regulaminu i data akceptacji, identyfikator konta Discord i awatar (przy powiązaniu), lista udzielonych zgód aplikacjom, lista sesji/urządzeń (adres IP, przeglądarka); passkeys - wyłącznie konta administratorów (tabele `user_entities` i `user_credentials`: identyfikator WebAuthn konta, klucz publiczny, identyfikator i nazwa passkey, daty utworzenia i użycia, licznik); kolejka powiadomień aplikacji o usunięciu konta (tabela `client_notification`: identyfikator usuniętego konta i `client_id` aplikacji) |
| Odbiorcy | OVH (podmiot przetwarzający); Discord (odrębny administrator, przy logowaniu przez Discord); aplikacje powiązane (ten sam administrator) otrzymują przy logowaniu identyfikator konta (`sub`), login i role oraz dane z przyznanych zakresów (nazwa, awatar, ewentualnie e-mail); aplikacje z ustawionym adresem powiadomień otrzymują po usunięciu konta jego identyfikator (Security Event Token) |
| Przekazanie poza EOG | tylko Discord, na zasadach Discorda, wyłącznie gdy użytkownik wybierze to logowanie |
| Okres przechowywania | do usunięcia konta (przez użytkownika, także na prośbę e-mailem, lub przez administratora przy naruszeniu regulaminu - „Usuń konto” w panelu); passkeys do ich usunięcia, odebrania roli administratora lub usunięcia konta; powiadomienie o usunięciu konta (identyfikator usuniętego konta) do dostarczenia, najdłużej 7 dni (`sekanko.client-notification.max-age`); konto z niepotwierdzonym e-mailem: ograniczenie po 7 dniach, usunięcie po 37 dniach (bez konta powiązanego z Discordem); tokeny dostępu 15 min, tokeny odświeżania 30 dni, kody autoryzacji 5 min, tokeny weryfikacji e-mail 24 h, tokeny resetu hasła 1 h; sesja wygasa po 30 min bezczynności; porzucone autoryzacje usuwane po 24 h |
| Środki bezpieczeństwa | hasła haszowane bcrypt, PKCE wymagany dla wszystkich klientów, rotacja refresh tokenów, ograniczanie liczby żądań (logowanie, rejestracja, reset hasła) i czasowa blokada po nieudanych próbach, ciasteczka `Secure`/`HttpOnly`/`SameSite`, nagłówki bezpieczeństwa (CSP, HSTS), passkeys jako drugi składnik dla panelu administratora, podpisywanie tokenów kluczem RSA poza repozytorium |

## 2. Dziennik zdarzeń bezpieczeństwa

| Pole | Opis |
|---|---|
| Cel | wykrywanie nadużyć i naruszeń bezpieczeństwa, rozliczalność, wyjaśnianie incydentów |
| Podstawa prawna | art. 6 ust. 1 lit. f RODO (prawnie uzasadniony interes: bezpieczeństwo usługi) |
| Osoby, których dane dotyczą | użytkownicy i osoby próbujące się zalogować |
| Kategorie danych | rodzaj zdarzenia (logowanie, błąd logowania, zmiana hasła, blokada, usunięcie konta - także przez administratora, dodanie i usunięcie passkey, wysłanie komunikatu serwisowego itp.), identyfikator konta i login, login administratora, który wykonał działanie, krótki opis (szczegóły, np. przyczyna blokady, temat komunikatu; adresy e-mail zamaskowane), adres IP, przeglądarka, czas |
| Odbiorcy | OVH (podmiot przetwarzający) |
| Przekazanie poza EOG | brak |
| Okres przechowywania | 365 dni (`sekanko.audit.retention`), starsze wpisy usuwa zadanie cykliczne |
| Środki bezpieczeństwa | dostęp tylko dla administratora, adres IP klienta brany z zaufanego proxy (brak możliwości podszycia), kopie zapasowe objęte okresem z pkt 5 |

## 3. Logi serwera

| Pole | Opis |
|---|---|
| Cel | diagnostyka i utrzymanie usługi, wykrywanie błędów i ataków |
| Podstawa prawna | art. 6 ust. 1 lit. f RODO (prawnie uzasadniony interes: sprawne i bezpieczne działanie usługi) |
| Osoby, których dane dotyczą | osoby korzystające z serwisu |
| Kategorie danych | adres IP, czas, adres żądania, komunikaty błędów (mogą zawierać identyfikator konta), identyfikator i login usuniętych kont (do powtórzenia usunięć po odtworzeniu kopii zapasowej) |
| Odbiorcy | OVH (podmiot przetwarzający) |
| Przekazanie poza EOG | brak |
| Okres przechowywania | 90 dni (rotacja plikowa w woluminie aplikacji); log Dockera (WARN i wyżej) rotowany rozmiarem, krócej niż 90 dni |
| Środki bezpieczeństwa | logi poza obrazem aplikacji, bez haseł i tokenów, dostęp tylko przez konto administratora serwera |

## 4. Wiadomości e-mail i komunikaty serwisowe

| Pole | Opis |
|---|---|
| Cel | wiadomości transakcyjne (weryfikacja adresu, reset hasła), powiadomienia bezpieczeństwa o zdarzeniach na koncie (zmiana hasła lub e-maila, Discord, passkeys, blokada, usunięcie konta) oraz komunikaty serwisowe (zakończenie usługi z wyprzedzeniem, zawiadomienie o naruszeniu ochrony danych); bez marketingu |
| Podstawa prawna | art. 6 ust. 1 lit. b RODO (wykonanie umowy); powiadomienia bezpieczeństwa art. 6 ust. 1 lit. f (prawnie uzasadniony interes: wykrycie przejęcia konta); zawiadomienie o naruszeniu art. 6 ust. 1 lit. c w związku z art. 34 RODO (obowiązek prawny) |
| Osoby, których dane dotyczą | użytkownicy z potwierdzonym adresem e-mail (komunikaty), użytkownicy rejestrujący się (maile transakcyjne) |
| Kategorie danych | adres e-mail, login, treść wiadomości, historia wysyłek komunikatów (kto, kiedy, temat, treść, liczba odbiorców, wysłane/nieudane) |
| Odbiorcy | OVH (poczta i serwer SMTP - podmiot przetwarzający) |
| Przekazanie poza EOG | brak |
| Okres przechowywania | tokeny weryfikacji i resetu hasła: 24 h / 1 h; historia komunikatów jako dowód zawiadomienia: do czasu, gdy jest potrzebna do wykazania wykonania obowiązku (przegląd co najmniej raz w roku); wiadomości w skrzynce nadawczej OVH według ustawień skrzynki |
| Środki bezpieczeństwa | SMTP z wymuszonym STARTTLS, SPF/DKIM/DMARC dla domeny, ograniczenie liczby żądań wysyłki maili, linki jednorazowe z krótkim terminem ważności |

## 5. Kopie zapasowe

| Pole | Opis |
|---|---|
| Cel | odtworzenie danych po awarii lub błędzie, ciągłość działania (art. 32 ust. 1 lit. c RODO) |
| Podstawa prawna | art. 6 ust. 1 lit. f RODO (prawnie uzasadniony interes: ochrona danych przed utratą) |
| Osoby, których dane dotyczą | jak w pkt 1, 2 i 4 (kopia całej bazy SekankoAuth) |
| Kategorie danych | wszystkie dane z bazy SekankoAuth |
| Odbiorcy | OVH (serwer, ewentualnie OVH Backup Storage lub inna przestrzeń w UE - podmiot przetwarzający) |
| Przekazanie poza EOG | brak (kopie wyłącznie w UE) |
| Okres przechowywania | 14 dni (codzienny zrzut `pg_dump`, starsze usuwane automatycznie; kopie poza serwerem z tym samym okresem) |
| Środki bezpieczeństwa | katalog kopii dostępny tylko dla właściciela (uprawnienia 600/700), zapis do pliku tymczasowego i zmiana nazwy po sukcesie, kopie poza serwerem w UE z ograniczonym dostępem, okresowy test odtworzenia |

## 6. Hoi4dle: profile i wyniki gry

Hoi4dle to osobna aplikacja (ten sam administrator, ta sama infrastruktura OVH) korzystająca z SekankoAuth do
logowania. Gra jest dostępna także bez konta - wtedy dane nie są zapisywane po stronie serwera.

| Pole | Opis |
|---|---|
| Cel | prowadzenie profilu gracza, zapisywanie wyników i serii, wyświetlanie ich użytkownikowi |
| Podstawa prawna | art. 6 ust. 1 lit. b RODO (wykonanie umowy - korzystanie z gry po zalogowaniu) |
| Osoby, których dane dotyczą | gracze zalogowani przez SekankoAuth |
| Kategorie danych | nazwa wyświetlana i adres awatara (zakres `openid profile`, bez e-maila), identyfikator konta (`sub`), login i role (`auth_accounts`), token odświeżania i token ID, sesje (`auth_sessions`, skrót tokenu), historia gier (`game_results`: tryb, dzień, wskazane państwa - czyli liczba prób, wygrana lub przegrana; na tej podstawie wyliczane wygrane i serie); w przeglądarce (localStorage): stan planszy (`hoidle:classic`, `hoidle:borders`, klucze per konto) i informacja o zapoznaniu się z niezbędnymi cookies (`hoidle:cookie-consent`); ciasteczka Auth.js (sesja 30 dni, callback, csrf, pkce, state, nonce) |
| Odbiorcy | OVH (podmiot przetwarzający); brak analityki i zewnętrznych usług |
| Przekazanie poza EOG | brak |
| Okres przechowywania | sesje 30 dni; profil, dane logowania i historia gier do usunięcia konta w SekankoAuth - usuwane automatycznie po powiadomieniu o usunięciu konta (Security Event Token), gdy Hoi4dle obsługuje to powiadomienie (warunek publicznego uruchomienia, [wdrozenie.md](../wdrozenie.md#lista-przed-uruchomieniem), „Lista przed uruchomieniem”); dane w przeglądarce do wyczyszczenia przez użytkownika |
| Środki bezpieczeństwa | logowanie przez OAuth2 z PKCE, TLS, baza MongoDB niedostępna z internetu, ciasteczka sesyjne `Secure`/`HttpOnly` |

*Uwaga: obsługa powiadomienia o usunięciu konta po stronie Hoi4dle jest realizowana w osobnym repozytorium. Jej
wdrożenie (endpoint ustawiony w `/admin/clients` i sprawdzony na koncie testowym) jest warunkiem publicznego
uruchomienia; od tej chwili dane gracza są usuwane automatycznie.*

## 7. VeniceVote: ankiety i wspólne losowanie

VeniceVote to osobna aplikacja (ten sam administrator, ta sama infrastruktura OVH) korzystająca z SekankoAuth do
logowania. Bez konta nie da się z niej korzystać.

| Pole | Opis |
|---|---|
| Cel | tworzenie ankiet dla wskazanych osób, głosowanie, rozmowa w pokoju ankiety, losowanie wyniku, historia i szablony; wysyłanie wyników na Discorda; przyjmowanie i rozpatrywanie zgłoszeń treści |
| Podstawa prawna | art. 6 ust. 1 lit. b RODO (wykonanie umowy - korzystanie z aplikacji po zalogowaniu); zgłoszenia treści: lit. c (art. 16-18 rozporządzenia 2022/2065), a po decyzji lit. f (obrona przed roszczeniami) |
| Osoby, których dane dotyczą | użytkownicy zalogowani do VeniceVote przez SekankoAuth; osoby zgłaszające treści, także bez konta; osoby opisane w treściach |
| Kategorie danych | nazwa wyświetlana i adres awatara (zakres `openid profile`, bez e-maila), identyfikator konta (`sub`), sesje (skrót tokenu, zaszyfrowany token odświeżania), ankiety, szablony i przypisania osób, oddane głosy, wiadomości na czacie, wyniki losowań; rola administratora; serwery i kanały Discorda podłączone przez użytkownika; zgłoszenia: opis, kopia treści, autor, decyzja oraz dobrowolnie imię, nazwisko i e-mail zgłaszającego; ciasteczka: sesja (30 dni) i ochrona logowania (10 minut) |
| Odbiorcy | OVH (podmiot przetwarzający); inni użytkownicy: nazwę i awatar może wyszukać każdy zalogowany, głosy i czat widzą uczestnicy i właściciel ankiety; Discord - wyniki ankiet wysłane przez właściciela (bez nazw głosujących i ich głosów); OVH jako dostawca poczty - potwierdzenia i decyzje w sprawie zgłoszeń; Discord - przeglądarka pobiera awatary z `cdn.discordapp.com`, więc Discord poznaje adres IP oglądającego; brak analityki |
| Przekazanie poza EOG | Discord (USA) przy pobieraniu awatarów i wysyłaniu wyników; poza tym brak |
| Okres przechowywania | sesje 30 dni; pozostałe dane do usunięcia konta w SekankoAuth - po powiadomieniu (Security Event Token) automatycznie znikają profil, sesje, wiadomości, szablony i ankiety danej osoby, a w zakończonych ankietach innych osób zostaje anonimowy głos „Dawny gracz”; zgłoszenia 12 miesięcy od decyzji (po usunięciu konta autora bez powiązania z nim); kopie zapasowe i logi dostępu 14 dni |
| Środki bezpieczeństwa | logowanie przez OAuth2 z PKCE, TLS, baza SQLite niedostępna z sieci, ciasteczka `__Host-` z `Secure`/`HttpOnly`, tokeny szyfrowane w bazie, kontener bez uprawnień roota |

*Warunek publicznego uruchomienia: adres powiadomień `https://venicevote.sekankodev.pl/api/auth/account-deleted`
ustawiony w `/admin/clients` i sprawdzony na koncie testowym.*
