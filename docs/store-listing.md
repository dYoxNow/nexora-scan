# Opis w Microsoft Store (materiał dla wydawcy)

Materiał do wklejenia w Partner Center. Nie zawiera kodu.

## Nazwa

Nexora Scan

(Bez haseł reklamowych, zgodnie z zasadą 10.1.1.)

## Krótki opis (do 200 znaków)

Inwentaryzacja i przegląd sieci OT i IT bez uprawnień administratora. Zbiera dowody do oceny ryzyka (NIS2) i porównuje kolejne przeglądy.

## Opis

Nexora Scan to aplikacja do inwentaryzacji sieci w zakładach przemysłowych, farmach PV i wiatrowych, podstacjach, biurach, serwerowniach i sieciach domowych.

Co robi:
- skanuje wybrany zakres adresów z bezpiecznymi limitami (profil OT: 20 pakietów na sekundę, 4 hosty naraz),
- rozpoznaje urządzenia i usługi po ich odpowiedziach (ARP, ICMP, TCP, SNMP v1/v2c/v3, LLDP, CDP, TLS),
- obsługuje kilka odseparowanych sieci (VLAN, sieci za routerem, VPN, sieci bez połączenia) i składa je w jeden przegląd,
- zbiera ustalenia z odniesieniem do art. 21 dyrektywy NIS2, prowadzi plan działań i rejestr zasobów,
- porównuje kolejne przeglądy i tworzy raporty PDF, CSV i JSON,
- zapisuje projekt w jednym pliku, który można zaszyfrować hasłem.

Czego nie robi i ograniczenia:
- nie potwierdza zgodności z przepisami. Program podaje dowody, a ocenę wykonuje człowiek,
- nie wysyła zapytań do sterowników OT, dopóki ich nie włączysz, i wysyła je tylko na porty, które znalazł otwarte,
- nie wymaga uprawnień administratora, nie instaluje sterowników ani usług i nie zmienia ustawień sieci systemu,
- nie wysyła danych do wydawcy. Nie ma telemetrii.

Skanuj wyłącznie sieci, do których masz zgodę właściciela. Program przy pierwszym skanie wizyty prosi o potwierdzenie takiej zgody.

## Wymagania

- Windows 10 (wersja 2004) lub Windows 11, 64-bit.
- Karta sieciowa podłączona do badanej sieci.

## Słowa kluczowe (maksymalnie 7)

skaner sieci, inwentaryzacja sieci, OT, NIS2, audyt sieci, SNMP, przegląd sieci

## Polityka prywatności

Adres URL do wpisania w Partner Center: opublikuj `docs/prywatnosc.md` (polska) i `docs/privacy.md` (angielska) pod adresem wydawcy. Zasada 10.5.1 wymaga działającego linku.

## Kwestionariusz IARC (wiek)

Aplikacja narzędziowa. Brak przemocy, treści seksualnych, hazardu, ocen użytkowników, komunikacji między użytkownikami i zakupów w aplikacji. Brak treści generowanych przez użytkowników udostępnianych innym. Aplikacja łączy się z siecią lokalną wskazaną przez użytkownika i, po jego włączeniu, z publicznymi adresami w teście wyjścia. Oczekiwana klasyfikacja: dla wszystkich.

## Uwagi dla certyfikacji

- Pakiet MSIX deklaruje `runFullTrust`, `internetClient` i `privateNetworkClientServer`. Program używa tylko gniazd wychodzących (ICMP przez API systemu, TCP i UDP) i nie nasłuchuje na portach. Zdolność `privateNetworkClientServer` dotyczy połączeń z sieciami prywatnymi, które program skanuje.
- Program działa jako `asInvoker`, bez podniesienia uprawnień. Projekty zapisuje w folderach wybranych przez użytkownika, ustawienia w `%APPDATA%`.
- Skojarzenie plików `.nexora` otwiera projekt w programie.
