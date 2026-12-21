# Procedura postępowania w razie naruszenia ochrony danych osobowych

Administrator: Oskar Tarka, kontakt: kontakt@sekankodev.pl. Podstawa: art. 33 i 34 RODO. Naruszenie to każde
zdarzenie prowadzące do przypadkowego lub bezprawnego zniszczenia, utraty, zmiany, nieuprawnionego ujawnienia danych
albo dostępu do nich (np. wyciek bazy lub kopii zapasowej, przejęcie serwera, wyciek klucza podpisującego lub sekretu,
wysłanie maila do niewłaściwych osób).

## 1. Wykrycie i powstrzymanie

Zapisz moment wykrycia (od niego liczy się 72 h) i od razu ogranicz szkody:

1. Zabezpiecz dowody: logi (`docker compose -f compose.prod.yaml logs`, wolumen `sekanko-auth-logs`), dziennik
   zdarzeń bezpieczeństwa, stan serwera. Nie nadpisuj ich.
2. Zablokuj podejrzane konta i unieważnij sesje/dostęp w panelu admina (`/admin/users`, `/admin/clients` -
   wyłączenie klienta).
3. Gdy możliwy jest wyciek sekretów: zmień hasło bazy, hasło SMTP, sekret Discorda, sekrety klientów i hasła
   magazynu kluczy; zrotuj klucz podpisujący JWT według [wdrozenie.md](../wdrozenie.md#klucze-podpisujące-i-ich-rotacja) (sekcja „Klucze podpisujące i ich rotacja”),
   a przy kompromitacji klucza prywatnego usuń stary klucz od razu.
4. Gdy serwer został przejęty: odizoluj go (zapora/wyłączenie), odtwórz na czystej maszynie z kopii zapasowej,
   zmień wszystkie sekrety.
5. Usuń przyczynę (łatka, zamknięcie luki, zmiana konfiguracji).

## 2. Ocena ryzyka

Ustal: jakie dane (loginy, e-maile, skróty haseł, dane Hoi4dle), ilu użytkowników, jak długo trwało, czy dane były
zaszyfrowane lub nieczytelne dla atakującego (skróty bcrypt zmniejszają ryzyko, ale go nie wykluczają), jakie są
możliwe skutki (podszycie się, phishing, utrata dostępu). Zakwalifikuj:

- **brak ryzyka dla osób** (np. natychmiast zablokowany dostęp do danych nieczytelnych dla atakującego) - tylko wpis
  do rejestru,
- **ryzyko** - zgłoszenie do organu nadzorczego,
- **wysokie ryzyko** - zgłoszenie do organu i zawiadomienie osób.

## 3. Zgłoszenie do PUODO (art. 33)

Gdy naruszenie może powodować ryzyko dla praw lub wolności osób: zgłoś **bez zbędnej zwłoki, w miarę możliwości
w ciągu 72 godzin** od stwierdzenia naruszenia, przez formularz na biznes.gov.pl (usługa zgłoszenia naruszenia
ochrony danych osobowych do Prezesa UODO). Zgłoszenie po 72 h wymaga podania przyczyn opóźnienia. Jeśli nie wszystkie
informacje są znane, zgłoś to, co wiadomo, i uzupełnij później. Zgłoszenie obejmuje: charakter naruszenia (kategorie
i przybliżoną liczbę osób i wpisów), dane kontaktowe, możliwe skutki, zastosowane i planowane środki.

## 4. Zawiadomienie osób (art. 34)

Gdy ryzyko jest **wysokie**: zawiadom osoby, których dane dotyczą, **bez zbędnej zwłoki**, jasnym językiem: co się
stało, jakie dane, jakie mogą być skutki, co zrobiono, co użytkownik powinien zrobić (np. zmienić hasło), kontakt.
Użyj panelu admina: strona „Komunikaty” (`/admin/announcements`) wysyła wiadomość do kont z potwierdzonym adresem
e-mail i zachowuje historię wysyłek (dowód zawiadomienia). Zawiadomienie nie jest wymagane, gdy dane były
zabezpieczone tak, że są nieczytelne dla osób nieuprawnionych, gdy środki następcze eliminują wysokie ryzyko albo
gdy wymagałoby niewspółmiernie dużego wysiłku (wtedy komunikat publiczny).

Jeśli naruszenie dotyczy też Hoi4dle lub innej aplikacji powiązanej, uwzględnij jej dane w ocenie i zawiadomieniu
(ten sam administrator).

## 5. Dokumentacja (art. 33 ust. 5)

**Każde** naruszenie, także niezgłaszane, wpisz do rejestru (np. plik `docs/rejestr-naruszen.md` lub osobny
prywatny arkusz - rejestr może zawierać dane wrażliwe, więc nie publikuj go w publicznym repozytorium). Po incydencie
wyciągnij wnioski i zaktualizuj środki bezpieczeństwa oraz rejestr czynności (`docs/rodo/rejestr-czynnosci.md`).

### Szablon rejestru naruszeń

| Nr | Data i godzina wykrycia | Data naruszenia | Opis (co się stało, przyczyna) | Dane i liczba osób | Skutki | Zastosowane środki | Ocena ryzyka (brak / ryzyko / wysokie) | Zgłoszenie do PUODO (data, nr lub uzasadnienie braku) | Zawiadomienie osób (data, sposób lub uzasadnienie braku) | Wnioski i działania naprawcze |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | | | | | | | | | | |
