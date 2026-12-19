# Polityka prywatności Nexora Scan

Ostatnia aktualizacja: grudzień 2026

## Skrót

Nexora Scan działa lokalnie na Twoim komputerze. Program nie ma telemetrii, nie wysyła danych do wydawcy i nie łączy się z żadnym serwerem wydawcy.

## Jakie dane przetwarza program

- Dane o sieci, którą skanujesz: adresy IP i MAC, nazwy hostów, otwarte porty, banery usług, odpowiedzi SNMP i certyfikaty. Dane powstają na Twoim komputerze i zostają w pliku projektu `.nexora`, który zapisujesz w wybranym przez siebie folderze.
- Dane operatora wpisane przez Ciebie: nazwa wykonawcy, nazwa klienta, numer zlecenia, uwagi i potwierdzenie zgody właściciela sieci.
- Ustawienia programu w `%APPDATA%\nexora-scan`: motyw, ostatnio otwarte projekty, profile i szablony użytkownika oraz ustawienia okna. Profile i szablony nie zawierają community SNMP ani haseł.

## Czego program nie zapisuje

Community SNMP i dane SNMPv3 są tylko w pamięci, dopóki program działa. Nie trafiają do projektu, ustawień, profilu, szablonu, raportu ani dziennika.

## Połączenia sieciowe

Program łączy się wyłącznie z adresami, które sam wskażesz do skanowania. Test wyjścia do Internetu (zapytania do publicznych adresów DNS i TCP) działa tylko po jego włączeniu. Baza podatności i baza producentów są wbudowane w program, więc nie są pobierane z Internetu.

## Szyfrowanie

Projekt możesz zabezpieczyć hasłem. Plik jest wtedy szyfrowany, a hasło nie jest nigdzie zapisywane. Utrata hasła oznacza utratę dostępu do projektu.

## Raporty

Raporty (PDF, CSV, JSON, ZIP) zawierają dane z Twojego skanu: hosty, usługi, ustalenia, plan działań i rejestr zasobów. Zapisujesz je sam i sam decydujesz, komu je przekażesz. Raport przeglądu ma obok plik `.sha256`, który pozwala sprawdzić, że plik nie został zmieniony.

## Usuwanie danych

Usuń plik projektu, aby usunąć dane skanu. Ustawienia usuniesz, kasując folder `%APPDATA%\nexora-scan` albo odinstalowując wersję ze sklepu Microsoft Store (odinstalowanie nie usuwa Twoich projektów w Dokumentach).

## Odpowiedzialność użytkownika

Skanuj wyłącznie sieci, do których masz zgodę właściciela. Program przy pierwszym skanie wizyty prosi o potwierdzenie takiej zgody i zapisuje je w projekcie.

## Kontakt

Pytania o prywatność kieruj do wydawcy programu pod adresem podanym w opisie w sklepie Microsoft Store.
