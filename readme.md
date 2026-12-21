# Nexora Scan 3.5.1

Nexora Scan to przenośna aplikacja dla Windows x64 do inwentaryzacji sieci w obiektach przemysłowych i biurowych. Skanuje wybraną sieć z bezpiecznymi limitami, rozpoznaje urządzenia i usługi po ich odpowiedziach, rysuje mapę podsieci i połączeń między przełącznikami i porównuje kolejne przeglądy ze sobą. Wyniki zapisuje w jednym pliku projektu `.nexora` i eksportuje do PDF, CSV oraz JSON.

## Zmiany w 3.5.1

- Podczas wykrywania TCP pasek pokazuje postęp i liczbę sprawdzonych adresów. Po 15 sekundach bez nowego wyniku w dzienniku pojawia się komunikat.
- Gdy nowe urządzenie przejmuje adres IP w tym samym segmencie, tabela pokazuje bieżący wpis. Historia zachowuje poprzednie urządzenie.
- W karcie hosta możesz usunąć go z wybranego przeglądu. Menu **Edytuj** pozwala przywrócić usunięte hosty.

## Nowe w 3.5

- **Projekty (Ctrl+4)** łączą drzewo folderów z wyszukiwaniem, sortowaniem i zarządzaniem projektami. Przy imporcie możesz zaktualizować istniejący projekt albo zapisać osobną kopię pod inną nazwą.
- **PIN aplikacji** ma 4 lub 6 cyfr. Po 15 minutach bezczynności aplikacja blokuje dostęp. W ustawieniach możesz zarządzać zapamiętanymi hasłami projektów i kopiami zapasowymi.
- **Wyszukiwarka (Ctrl+F)** obsługuje działania i zakresy widoków. Wpisz **Sieć:**, aby przeglądać wyniki z tej sekcji.
- **Tabele** pozwalają zaznaczać tekst. Do otwarcia karty hosta służy przycisk **Szczegóły**.

## Nowe w 3.1

- **Segmenty i wizyty.** Każdy skan należy do segmentu sieci (LAN, VLAN, routowany, VPN albo offline). Kilka skanów w różnych segmentach składa się w jeden przegląd. Ta sama adresacja w dwóch odseparowanych sieciach nie tworzy konfliktów, a segment, którego nie zbadano, jest oznaczony jako „Nie sprawdzono”. Projekty 3.0 otwierają się w segmencie „Sieć główna”.
- **Profile.** OT i IT są stałe. Własny profil możesz zapisać pod inną nazwą, zmienić nazwę, zduplikować, wyeksportować i zaimportować. Profil nie zawiera community ani haseł SNMP.
- **Wykrywanie.** Hosty bez ICMP znajdziesz przez TCP, druga runda ICMP łapie wolno odpowiadające, zapisywany jest czas odpowiedzi, a nazwy pochodzą z PTR w DNS karty. Zakres spoza podsieci karty jest sprawdzany pod kątem trasy, z podpowiedzią właściwej karty.
- **Usługi.** TLS 1.3, zestaw szyfrów, szczegóły certyfikatu, sprawdzenie TLS 1.0, porty UDP z listy operatora.
- **SNMP.** Wersje v1, v2c i v3 (uwierzytelnianie SHA-1 i SHA-256, prywatność AES-128), do pięciu community próbowanych po kolei. Dane dostępu są tylko w pamięci. Z przełączników czytane są stan i prędkość portów, VLAN oraz sąsiedzi CDP.
- **IPv6 i DHCP.** Sąsiedzi IPv6 karty LAN są znajdowani przez mDNS i LLMNR. Serwer DHCP karty jest odczytywany z konfiguracji systemu bez wysyłania pakietów DHCP.
- **Podpowiedź systemu.** Karta hosta proponuje system lub rodzaj urządzenia i czeka na **Przyjmij**.

## Nowe w 3.2

- **Ustalenia.** Przeglądy → **Ustalenia** zbiera problemy z katalogu reguł (Telnet, TLS, certyfikaty, SNMP, usługi zdalnego dostępu, usługi OT osiągalne z IT i inne) z dowodem, zaleceniem i literami art. 21 ust. 2 dyrektywy NIS2. Ryzyko możesz zaakceptować albo oznaczyć jako fałszywy alarm z uzasadnieniem. Program podaje dowody i niczego nie potwierdza.
- **Plan działań.** Ustalenie jednym kliknięciem trafia do planu z odpowiedzialnym i terminem. Po kolejnym przeglądzie zamknięte działanie z powracającym ustaleniem wraca jako otwarte, a działanie, którego ustalenia już nie ma, dostaje znacznik „można zamknąć”.
- **Rejestr zasobów.** Karta hosta ma właściciela, krytyczność, funkcję, koniec wsparcia i numer inwentarzowy.
- **Separacja.** Zakładka **Separacja** sprawdza z bieżącego miejsca, czy hosty z innych segmentów odpowiadają na ICMP i znane otwarte porty TCP. Test jest uruchamiany ręcznie, korzysta z limitów profilu i nie wysyła zapytań OT.
- **Hosty łączące segmenty.** Urządzenie widziane w dwóch segmentach z tym samym numerem seryjnym albo tym samym globalnym adresem MAC jest zgłaszane jako most. Sama zgodność nazwy nie wystarcza.
- **Podatności offline.** Baza w `assets/vulns.tsv` jest wbudowana, a program nie łączy się z Internetem po aktualizacje. Obecna zawartość to wpisy testowe do czasu zbudowania bazy skryptem `scripts/build-vulns.ps1`.
- **Zgoda i raport.** Przed pierwszym skanem wizyty program prosi o potwierdzenie zgody właściciela sieci i numer zlecenia. **Raport przeglądu** (ZIP z PDF, CSV i JSON) ma obok plik `.sha256`, a suma jest zapisana w projekcie.

## Nowe w 3.3 i 3.4

- **Szablony i kreator.** Przy nowym projekcie kreator „3 kroki” pyta, co badasz (Zakład przemysłowy, Farma PV, Farma wiatrowa, Energetyka i podstacja, Biuro, Serwerownia i DC, Sieć domowa albo Bez szablonu), gdzie jesteś podłączony i pokazuje podsumowanie z szacowanym czasem. Szablon ustawia profil, segmenty wizyty, zmiany ważności reguł i wymagane pola rejestru zasobów. Pełne opcje są pod przyciskiem **Opcje zaawansowane**.
- **Podsumowanie.** Po skanie otwiera się karta **Podsumowanie** z liczbami, listą rzeczy wymagających uwagi i tym, czego nie zbadano. Gdy okno nie ma fokusu, ikona na pasku zadań miga (do wyłączenia w **Ustawienia → Powiadomienia**), a komunikat o końcu skanu jest w dolnym pasku.
- **Microsoft Store.** W `packaging` jest szablon manifestu MSIX, a `scripts/package-msix.ps1` buduje pakiet z parametrami z Partner Center. Pakiet instaluje się bez uprawnień administratora. Polityka prywatności: `docs/prywatnosc.md` i `docs/privacy.md`, materiał do sklepu: `docs/store-listing.md`.
- **Pierwsze uruchomienie.** Trzy karty o przeznaczeniu programu, zgodzie właściciela sieci i miejscu zapisu danych. Wrócisz do nich z **Pomoc → O programie**.
- **Strefy i kolumny.** Sieć → **Strefy** pokazuje segmenty jako strefy z połączeniami między nimi (mosty i wyniki testu separacji). Dwuklik strefy otwiera listę hostów tego segmentu. Kolumny listy hostów wybierzesz z menu nagłówka albo **Widok → Kolumny listy hostów** (m.in. system, VLAN, czas odpowiedzi, krytyczność, właściciel, segment, liczba ustaleń).
- **Wznawianie.** Przerwany skan wznowisz przyciskiem **Wznów** w tym samym segmencie i przeglądzie. Hosty znalezione w fazie 1 są widoczne od razu, a faza 2 pokazuje szacowany pozostały czas.
- **Test separacji po skanie.** Przełącznik **Test separacji po skanie** w opcjach (domyślnie włączony w szablonach przemysłowych) uruchamia test sam po zakończeniu skanu.
- **Raport przeglądu.** ZIP zawiera `raport.pdf`, `przeglad.json`, `ustalenia.csv`, `dzialania.csv`, `aktywa.csv`, `segmenty.csv` i `separacja.csv` oraz plik `.sha256` obok. Każdy raport ma zastrzeżenie: „Raport dokumentuje stan techniczny w chwili badania i stanowi materiał dowodowy. Nie jest potwierdzeniem zgodności z UKSC/NIS2.”
- **Karta hosta i plan.** Zakładka **Ustalenia** na karcie hosta prowadzi do audytu. Plan działań można ułożyć wg terminu. Filtr **Rejestr zasobów → Braki** pokazuje hosty bez pól wymaganych w szablonie. Ctrl+Tab przełącza karty przeglądu.
- **Własne szablony.** **Plik → Zapisz projekt jako szablon…** zapisuje segmenty, profil i test separacji do `%APPDATA%\nexora-scan\szablony`. Szablony można importować i eksportować jako `.json`. Hasła i community nigdy nie trafiają do szablonu.
- **Język.** **Ustawienia → Język interfejsu** przełącza menu, nawigację i główne karty między polskim i angielskim. Bez wyboru program bierze język systemu.
- **Bez administratora.** Test statyczny pilnuje, że kod nie używa mechanizmów wymagających podniesienia uprawnień, a zadanie CI `standard-user` uruchamia program na koncie bez grupy Administratorzy.

Wszystkie funkcje działają bez uprawnień administratora.

## Co zmieniło się w 3.0

- Ciemny motyw obejmuje całe okno. Menu aplikacji, przyciski nawigacji i sterowanie oknem znajdują się na jednym pasku. W panelu bocznym przypniesz projekty z listy ostatnio otwieranych plików.

- Ctrl+1, Ctrl+2 i Ctrl+3 otwierają osobne strony Skan, Sieć i Przeglądy. Przycisk Skanuj oraz F5 działają na stronie Skan. Alt+← i Alt+→ prowadzą przez historię projektów, sekcji i hostów.
- W **Edytuj → Ustawienia** wybierzesz folder zapisów. W drzewie **Foldery** utworzysz podfoldery, przeniesiesz folder lub projekt przeciągnięciem albo skrótem Ctrl+M, otworzysz projekt i wyświetlisz szczegóły hosta w prawym panelu.
- Kategorię urządzenia wybierasz samodzielnie. Dostępne są m.in. przełącznik, router, router LTE, komputer, Edge i serwer. Nowe urządzenia pozostają bez kategorii.
- Możesz poprawić opis urządzenia, IP i MAC. Wyczyszczenie pola przywraca dane z przeglądu. Korekty nie zmieniają zapisanych obserwacji.
- Dolny pasek pokazuje postęp. Polecenie **Edytuj → Kopiuj dziennik** kopiuje szczegóły do schowka.

## Wymagania

- Windows 10 lub 11, 64-bit.
- Konto zwykłego użytkownika. Program nie wymaga uprawnień administratora ani instalacji specjalnych sterowników.
- Karta sieciowa podłączona do badanej sieci.

## Uruchomienie

1. Rozpakuj `nexora-scan-portable.zip` do lokalnego folderu i porównaj sumę `nexora-scan.exe` z plikiem `SHA256SUMS.txt`.
2. Uruchom `nexora-scan.exe`. Utwórz lub otwórz projekt. Wpisz nazwę obiektu w górnym pasku, w sekcji **Skan** wybierz kartę sieciową, zakres i profil (OT, IT albo Własny), a potem naciśnij **Skanuj** (F5).
3. Wyniki zobaczysz w sekcjach **Sieć** (hosty i połączenia L2) i **Przeglądy**. Zapisz projekt (Ctrl+S), aby przy następnej wizycie porównać nowy przegląd z poprzednim.

Pełny opis pracy z programem znajduje się w [instrukcji](docs/instrukcja.md).

## Co robi skan

| Etap | Co jest wysyłane |
|---|---|
| Wykrywanie hostów | ARP w sieci lokalnej karty, ICMP echo do adresów za bramą. |
| Porty TCP | Połączenie TCP do portów z listy profilu lub z listy operatora, tylko na hostach, które odpowiedziały. Po zakończeniu jeden RST. |
| Rozpoznawanie usług | Odczyt powitania usługi, a potem do czterech krótkich zapytań na port (np. TLS, HTTP, RDP, SMB, RTSP). Zapytania do sterowników OT (Modbus, S7, OPC UA, IEC 104, DNP3, EtherNet/IP i inne) są tylko do odczytu i domyślnie wyłączone. |
| UDP | SNMP v1, v2c i v3 (GET), NetBIOS, porty UDP z listy operatora, w profilu IT także DNS i NTP. WS-Discovery, SSDP i mDNS raz na skan, tylko w podsieci karty. |
| Mapa L2 | Odczyt tablic IF-MIB, BRIDGE-MIB, Q-BRIDGE i LLDP-MIB z przełączników, które odpowiedziały na SNMP. |
| Test wyjścia | Po włączeniu aplikacja zapamiętuje wybór. Sprawdza DNS karty, DNS i TCP 443 do 1.1.1.1 i 9.9.9.9, TCP po rozwiązaniu nazw oraz trasę ICMP do 8 skoków. |

Każdy pakiet przechodzi przez ogranicznik tempa:

| Profil | Pakiety na sekundę | Hosty naraz | Połączenia na host |
|---|---|---|---|
| OT (domyślny) | 20 | 4 | 1 |
| IT | 200 | 32 | 4 |
| Własny | 1–100 | 1–32 | 1–4 |

Esc zatrzymuje skan w ciągu sekundy. Odłączenie kabla przerywa skan bez przełączania na inną kartę. Zakres ponad 1024 adresy wyświetla ostrzeżenie, a górny limit to 65 536 adresów.

## Bezpieczeństwo danych

- Plik projektu i raporty zawierają adresy, nazwy i szczegóły infrastruktury. Nowe pliki .nexora są szyfrowane hasłem projektu. Raporty i wcześniejsze pliki pozostają jawne. Przechowuj projekty i raporty na dysku chronionym przez BitLocker (lub inne szyfrowanie całego dysku) i w folderze z ograniczonym dostępem.
- Community SNMP nie jest zapisywane w projekcie.
- Uruchamiaj skan tylko w sieci, na której badanie masz zgodę właściciela. Zapytania OT i test wyjścia włączaj wyłącznie po uzgodnieniu z właścicielem instalacji, bo systemy IDS mogą je zgłosić.

## Ograniczenia

- Brak odpowiedzi nie dowodzi braku urządzenia. Zapora może ukrywać host lub port.
- Mapa L2 wymaga odczytu SNMP z przełączników. Bez niego program pokazuje tylko podsieci L3 i informuje o braku danych L2.
- Rozpoznawanie producenta po adresie MAC jest wskazówką, nie dowodem.
- Testy automatyczne działają na symulowanej sieci i na nagraniach odpowiedzi zbudowanych według specyfikacji protokołów. Zachowanie z konkretnymi urządzeniami trzeba potwierdzić w terenie.

## Budowanie

Instrukcja budowania i weryfikacji wersji przenośnej jest w [docs/build.md](docs/build.md). W skrócie:

```powershell
cargo test --locked
cargo build --release --locked
```

## Licencja

Copyright 2026 dYoxNow. Nexora Scan jest udostępniana na licencji [Apache License 2.0](LICENSE). Program jest dostarczany „tak jak jest”, bez żadnych gwarancji, a odpowiedzialność za skanowanie sieci spoczywa na osobie, która je uruchamia.

Archiwum przenośne zawiera wykaz składników `SBOM.cdx.json`, informacje o pochodzeniu `THIRD_PARTY_NOTICES.txt` oraz teksty licencji w folderze `LICENSES/`. Te same teksty można zapisać z **Ustawień** programu.
